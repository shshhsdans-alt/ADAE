from __future__ import annotations

import os
import ssl
import tempfile
from collections.abc import Callable
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.x509 import verification
from cryptography.x509.oid import ExtendedKeyUsageOID

from .interop import InteropCredentialError, SpiffeId, parse_spiffe_id
from .x509_crl import X509CrlValidationError, X509CrlVerifier


class SpiffeX509SvidError(InteropCredentialError):
    """A TLS peer did not present the configured SPIFFE X.509-SVID."""


@dataclass(frozen=True)
class VerifiedSpiffeX509Svid:
    """Identity and certificate metadata extracted from a verified TLS peer."""

    spiffe_id: SpiffeId
    serial_number: int
    not_before: datetime
    not_after: datetime
    sha256_fingerprint: str


class SpiffeX509SvidVerifier:
    """Verify a client certificate against a pinned SPIFFE bundle and exact ID.

    The returned SSLContext performs certificate-chain and certificate-validity
    verification during the TLS handshake. `verify_ssl_object` then extracts the
    SPIFFE URI SAN from that exact context's live peer certificate. It deliberately
    accepts no HTTP headers, forwarded identity fields, or arbitrary DER bytes.
    """

    def __init__(
        self,
        *,
        trust_bundle_pem: str | bytes,
        trust_domain: str,
        expected_spiffe_id: str | None = None,
        allowed_spiffe_ids: tuple[str, ...] | None = None,
        crls: tuple[x509.CertificateRevocationList, ...] = (),
        require_crl: bool = False,
        clock: Callable[[], datetime] | None = None,
        crl_verifier: X509CrlVerifier | None = None,
    ) -> None:
        configured_ids = tuple(allowed_spiffe_ids or (() if expected_spiffe_id is None else (expected_spiffe_id,)))
        if not configured_ids:
            raise ValueError("at least one allowed SPIFFE workload ID is required")
        parsed_ids = tuple(parse_spiffe_id(value) for value in configured_ids)
        if any(identity.trust_domain != trust_domain or not identity.path for identity in parsed_ids):
            raise ValueError("allowed SPIFFE IDs must include paths in the configured trust domain")
        if len({identity.value for identity in parsed_ids}) != len(parsed_ids):
            raise ValueError("allowed SPIFFE IDs must be unique")
        if isinstance(trust_bundle_pem, bytes):
            try:
                trust_bundle_pem = trust_bundle_pem.decode("ascii")
            except UnicodeDecodeError as exc:
                raise ValueError("SPIFFE X.509 trust bundle must be PEM text") from exc
        if not isinstance(trust_bundle_pem, str) or "-----BEGIN CERTIFICATE-----" not in trust_bundle_pem:
            raise ValueError("SPIFFE X.509 trust bundle must contain PEM certificates")
        self.trust_domain = trust_domain
        self._trust_bundle_pem = trust_bundle_pem
        self.allowed_spiffe_ids = frozenset(identity.value for identity in parsed_ids)
        self.expected_spiffe_id = parsed_ids[0].value if len(parsed_ids) == 1 else None
        try:
            self._trust_roots = tuple(x509.load_pem_x509_certificates(trust_bundle_pem.encode("ascii")))
        except (ValueError, TypeError) as exc:
            raise ValueError("SPIFFE X.509 trust bundle contains invalid PEM certificates") from exc
        if not self._trust_roots:
            raise ValueError("SPIFFE X.509 trust bundle must contain at least one certificate")
        for root in self._trust_roots:
            try:
                if not root.extensions.get_extension_for_class(x509.BasicConstraints).value.ca:
                    raise ValueError("SPIFFE X.509 trust bundle entries must be CA certificates")
            except x509.ExtensionNotFound as exc:
                raise ValueError("SPIFFE X.509 trust bundle CA certificate lacks BasicConstraints") from exc
        if not isinstance(require_crl, bool):
            raise TypeError("require_crl must be a boolean")
        if not isinstance(crls, tuple) or any(not isinstance(item, x509.CertificateRevocationList) for item in crls):
            raise TypeError("crls must be a tuple of X.509 certificate revocation lists")
        self._crls = crls
        self._require_crl = require_crl
        self._clock = clock or (lambda: datetime.now(UTC))
        self._crl_verifier = crl_verifier or X509CrlVerifier.from_environment()
        self._server_context: ssl.SSLContext | None = None

    def create_server_context(
        self,
        *,
        certificate_chain_file: str | Path,
        private_key_file: str | Path,
    ) -> ssl.SSLContext:
        """Create a TLS server context that requires a trusted client certificate."""
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        context.minimum_version = ssl.TLSVersion.TLSv1_2
        context.verify_mode = ssl.CERT_REQUIRED
        context.check_hostname = False
        context.load_cert_chain(str(certificate_chain_file), str(private_key_file))
        if self._require_crl and not self._crls:
            raise SpiffeX509SvidError(
                "no current CRL is available for the required inbound peer-revocation policy"
            )
        trust_pem = self._trust_bundle_pem.encode("ascii")
        crl_pem = b"".join(item.public_bytes(serialization.Encoding.PEM) for item in self._crls)
        try:
            with tempfile.TemporaryDirectory(prefix="adae-x509-svid-trust-") as directory:
                os.chmod(directory, 0o700)
                trust_file = Path(directory) / "peer-trust-and-crls.pem"
                trust_file.write_bytes(trust_pem + crl_pem)
                trust_file.chmod(0o600)
                context.load_verify_locations(cafile=str(trust_file))
            if self._crls or self._require_crl:
                required_flag = getattr(ssl, "VERIFY_CRL_CHECK_CHAIN", None)
                if required_flag is None:
                    raise SpiffeX509SvidError(
                        "this OpenSSL build does not support chain-wide CRL verification"
                    )
                context.verify_flags |= required_flag
        except (OSError, ssl.SSLError) as exc:
            raise SpiffeX509SvidError(
                "SPIFFE X.509 trust bundle or CRL could not be loaded by OpenSSL"
            ) from exc
        self._server_context = context
        return context

    def verify_ssl_object(self, ssl_object: Any) -> VerifiedSpiffeX509Svid:
        """Verify the peer on a live TLS connection created by this verifier."""
        context = self._server_context
        if context is None or getattr(ssl_object, "context", None) is not context:
            raise SpiffeX509SvidError("TLS peer was not established by the pinned SPIFFE mTLS context")
        if context.verify_mode != ssl.CERT_REQUIRED:
            raise SpiffeX509SvidError("SPIFFE mTLS context does not require a client certificate")
        try:
            certificate_der = ssl_object.getpeercert(binary_form=True)
        except (AttributeError, ssl.SSLError) as exc:
            raise SpiffeX509SvidError("TLS peer certificate is unavailable") from exc
        if not isinstance(certificate_der, bytes) or not certificate_der:
            raise SpiffeX509SvidError("TLS peer did not present a client certificate")
        return self._verify_leaf_certificate(certificate_der)

    def verify_asgi_tls_scope(self, scope: Any) -> VerifiedSpiffeX509Svid:
        """Validate the TLS peer chain exposed by the ASGI TLS extension 0.3.

        The extension is populated by the TLS server from the accepted socket.
        No HTTP header or forwarded certificate field is inspected. The first
        PEM certificate is the leaf; the remainder are untrusted intermediates.
        The chain is independently built to this verifier's pinned trust bundle.
        """
        if not isinstance(scope, dict) or scope.get("type") != "http":
            raise SpiffeX509SvidError("a live ASGI HTTP TLS scope is required")
        extensions = scope.get("extensions")
        tls_extension = extensions.get("tls") if isinstance(extensions, dict) else None
        if not isinstance(tls_extension, dict):
            raise SpiffeX509SvidError("request did not arrive through a TLS transport")
        spec_version = tls_extension.get("spec_version")
        # Anycorn 0.20.1 emits the live chain but does not yet populate the
        # ASGI 0.3 spec_version field. Its server-generated 0.2-shaped scope
        # includes TLS version/cipher/server-cert metadata; accept that exact
        # adapter contract while still requiring a real non-empty peer chain.
        anycorn_compat = (
            spec_version is None
            and {"tls_version", "cipher_suite", "server_cert"}.issubset(tls_extension)
        )
        if spec_version != "0.3" and not anycorn_compat:
            raise SpiffeX509SvidError("ASGI TLS extension 0.3 or the pinned Anycorn peer-chain adapter is required")
        chain_pem = tls_extension.get("client_cert_chain")
        if not isinstance(chain_pem, (list, tuple)) or not chain_pem:
            raise SpiffeX509SvidError("TLS peer did not present a client certificate chain")
        if any(not isinstance(item, str) or "-----BEGIN CERTIFICATE-----" not in item for item in chain_pem):
            raise SpiffeX509SvidError("ASGI TLS peer certificate chain must be PEM encoded")
        try:
            certificates = tuple(
                x509.load_pem_x509_certificate(item.encode("ascii")) for item in chain_pem
            )
            leaf, *intermediates = certificates
            now = self._clock()
            if now.tzinfo is None:
                raise ValueError("clock must return a timezone-aware datetime")
            now = now.astimezone(UTC)
            verifier = (
                verification.PolicyBuilder()
                .store(verification.Store(self._trust_roots))
                .time(now)
                .build_client_verifier()
            )
            verifier.verify(leaf, intermediates)
        except SpiffeX509SvidError:
            raise
        except (ValueError, TypeError, x509.DuplicateExtension, verification.VerificationError) as exc:
            raise SpiffeX509SvidError("TLS peer certificate chain is not trusted by the pinned SPIFFE bundle") from exc
        self._verify_chain_revocation((leaf, *intermediates), now)
        return self._validate_leaf_certificate(leaf, now)

    def verify_peer_certificate_chain_der(
        self, certificate_chain_der: tuple[bytes, ...]
    ) -> VerifiedSpiffeX509Svid:
        """Independently verify a Go-terminated peer chain and its CRL state.

        The input must be the TLS peer chain (leaf first, then intermediates)
        from the accepted Go connection. Roots are never accepted from the
        forwarded proof; path building is anchored only in this verifier's
        deployment-pinned trust bundle.
        """
        if not isinstance(certificate_chain_der, tuple) or not 1 <= len(certificate_chain_der) <= 8:
            raise SpiffeX509SvidError("Go TLS peer certificate chain has an invalid length")
        if any(not isinstance(item, bytes) or not item or len(item) > 64 * 1024 for item in certificate_chain_der):
            raise SpiffeX509SvidError("Go TLS peer certificate chain contains invalid DER")
        if sum(len(item) for item in certificate_chain_der) > 512 * 1024:
            raise SpiffeX509SvidError("Go TLS peer certificate chain exceeds its size limit")
        try:
            certificates = tuple(x509.load_der_x509_certificate(item) for item in certificate_chain_der)
            leaf, *intermediates = certificates
            # Go's VerifiedChains includes its trust anchor. Remove only roots
            # already present in this independent verifier's pinned bundle;
            # never trust a root supplied solely by the proxy proof.
            trusted_root_fingerprints = {root.fingerprint(hashes.SHA256()) for root in self._trust_roots}
            intermediates = [
                certificate for certificate in intermediates
                if certificate.fingerprint(hashes.SHA256()) not in trusted_root_fingerprints
            ]
            now = self._clock()
            if now.tzinfo is None:
                raise ValueError("clock must return a timezone-aware datetime")
            now = now.astimezone(UTC)
            chain_verifier = (
                verification.PolicyBuilder()
                .store(verification.Store(self._trust_roots))
                .time(now)
                .build_client_verifier()
            )
            chain_verifier.verify(leaf, intermediates)
        except SpiffeX509SvidError:
            raise
        except (ValueError, TypeError, x509.DuplicateExtension, verification.VerificationError) as exc:
            raise SpiffeX509SvidError("Go TLS peer certificate chain is not trusted by the pinned SPIFFE bundle") from exc
        self._verify_chain_revocation((leaf, *intermediates), now)
        return self._validate_leaf_certificate(leaf, now)

    def _verify_chain_revocation(
        self, chain: tuple[x509.Certificate, ...], now: datetime
    ) -> None:
        try:
            revoked = self._crl_verifier.verify_chain(
                chain,
                trust_roots=self._trust_roots,
                crls=self._crls,
                now=now,
                require_crl=self._require_crl,
            )
        except X509CrlValidationError as exc:
            raise SpiffeX509SvidError(str(exc)) from exc
        if revoked:
            raise SpiffeX509SvidError("TLS peer certificate is revoked")

    def _verify_leaf_certificate(self, certificate_der: bytes) -> VerifiedSpiffeX509Svid:
        try:
            certificate = x509.load_der_x509_certificate(certificate_der)
            now = self._clock()
            if now.tzinfo is None:
                raise ValueError("clock must return a timezone-aware datetime")
            now = now.astimezone(UTC)
            self._verify_chain_revocation((certificate,), now)
            return self._validate_leaf_certificate(certificate, now)
        except SpiffeX509SvidError:
            raise
        except (ValueError, x509.ExtensionNotFound, x509.DuplicateExtension) as exc:
            raise SpiffeX509SvidError("TLS peer certificate is not a valid SPIFFE X.509-SVID") from exc

    def _validate_leaf_certificate(
        self, certificate: x509.Certificate, now: datetime
    ) -> VerifiedSpiffeX509Svid:
        try:
            if now.tzinfo is None:
                raise ValueError("clock must return a timezone-aware datetime")
            now = now.astimezone(UTC)
            not_before = certificate.not_valid_before_utc
            not_after = certificate.not_valid_after_utc
            if now < not_before or now >= not_after:
                raise SpiffeX509SvidError("SPIFFE X.509-SVID is outside its validity interval")
            basic_constraints = certificate.extensions.get_extension_for_class(x509.BasicConstraints).value
            if basic_constraints.ca:
                raise SpiffeX509SvidError("SPIFFE X.509-SVID leaf certificate must not be a CA")
            key_usage = certificate.extensions.get_extension_for_class(x509.KeyUsage).value
            if not key_usage.digital_signature:
                raise SpiffeX509SvidError("SPIFFE X.509-SVID must permit digital signatures")
            extended_key_usage = certificate.extensions.get_extension_for_class(x509.ExtendedKeyUsage).value
            if ExtendedKeyUsageOID.CLIENT_AUTH not in extended_key_usage:
                raise SpiffeX509SvidError("SPIFFE X.509-SVID must be valid for TLS client authentication")
            san = certificate.extensions.get_extension_for_class(x509.SubjectAlternativeName).value
            spiffe_uris = [uri for uri in san.get_values_for_type(x509.UniformResourceIdentifier)
                           if uri.startswith("spiffe://")]
            if len(spiffe_uris) != 1:
                raise SpiffeX509SvidError("TLS peer certificate must contain exactly one SPIFFE URI SAN")
            identity = parse_spiffe_id(spiffe_uris[0])
            if identity.trust_domain != self.trust_domain:
                raise SpiffeX509SvidError("TLS peer SPIFFE ID belongs to an untrusted trust domain")
            if identity.value not in self.allowed_spiffe_ids:
                raise SpiffeX509SvidError("TLS peer SPIFFE ID is not in the configured workload allowlist")
            fingerprint = certificate.fingerprint(hashes.SHA256())
            return VerifiedSpiffeX509Svid(
                spiffe_id=identity,
                serial_number=certificate.serial_number,
                not_before=not_before,
                not_after=not_after,
                sha256_fingerprint=fingerprint.hex(),
            )
        except SpiffeX509SvidError:
            raise
        except (ValueError, x509.ExtensionNotFound, x509.DuplicateExtension) as exc:
            raise SpiffeX509SvidError("TLS peer certificate is not a valid SPIFFE X.509-SVID") from exc
