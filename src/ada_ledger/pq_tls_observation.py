from __future__ import annotations

import asyncio
import base64
import hashlib
import heapq
import hmac
import os
import re
import stat
import time
from collections.abc import Awaitable, Callable, Mapping
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

from .canonical_json import canonicalize_json, parse_json_strict
from .crypto_policy import (
    CryptoPolicyError,
    CryptoPolicyVerifier,
    TrustedCryptoPolicyKey,
    TrustedTransportObserverKey,
    VerifiedCryptoPolicy,
    VerifiedTransportAttestation,
    verify_transport_observer_attestation,
)
from .interop import SpiffeId, parse_spiffe_id
from .x509_crl import PemFileX509CrlProvider, X509CrlFileError, X509CrlVerifier
from .x509_svid import SpiffeX509SvidError, SpiffeX509SvidVerifier


class PQTLSObservationError(ValueError):
    """A Go TLS-terminator observation is missing, invalid, stale or replayed."""


_SHA256 = re.compile(r"^sha256:[0-9a-f]{64}$")
_NONCE = re.compile(r"^[0-9a-f]{64}$")
_FIELDS = frozenset(
    {
        "schema_version",
        "issued_at_ms",
        "expires_at_ms",
        "nonce",
        "connection_id",
        "request_method",
        "request_path",
        "query_sha256",
        "body_sha256",
        "proxy_spiffe_id",
        "peer_spiffe_id",
        "peer_certificate_sha256",
        "peer_certificate_chain",
        "tls_version",
        "negotiated_group",
        "policy_digest",
        "observer_attestation",
    }
)


@dataclass(frozen=True, slots=True)
class VerifiedPQTLSObservation:
    """A process-boundary-authenticated observation from the Go TLS terminator."""

    issued_at_ms: int
    expires_at_ms: int
    nonce: str
    connection_id: str
    request_method: str
    request_path: str
    query_sha256: str
    body_sha256: str
    proxy_spiffe_id: str
    peer_spiffe_id: str
    peer_certificate_sha256: str
    tls_version: str
    negotiated_group: str
    policy_digest: str
    observer_attestation: VerifiedTransportAttestation | None = None

    @property
    def spiffe_id(self) -> SpiffeId:
        return parse_spiffe_id(self.peer_spiffe_id)

    @property
    def sha256_fingerprint(self) -> str:
        return self.peer_certificate_sha256.removeprefix("sha256:")

    @property
    def trust_domain(self) -> str:
        return self.spiffe_id.trust_domain


class PQTLSObservationVerifier:
    """Verify one-time, request-bound evidence issued by the trusted Go proxy.

    The HMAC authenticates the Go-to-ASGI process boundary only. The Go proxy
    must independently verify the signed ML-DSA policy and the live client
    certificate before issuing this proof.
    """

    def __init__(
        self,
        *,
        shared_secret: bytes,
        expected_proxy_spiffe_id: str,
        expected_peer_spiffe_id: str,
        expected_policy_digest: str,
        allowed_groups: tuple[str, ...] = ("X25519MLKEM768",),
        max_age_ms: int = 5_000,
        max_body_bytes: int = 4 * 1024 * 1024,
        replay_capacity: int = 100_000,
        clock_ms: Callable[[], int] | None = None,
        peer_chain_verifier: SpiffeX509SvidVerifier | None = None,
        require_peer_chain_verification: bool = False,
        verified_crypto_policy: VerifiedCryptoPolicy | None = None,
        policy_signer_key_id: str | None = None,
        policy_signer_algorithm: str | None = None,
        policy_signer_public_key_bytes: bytes | None = None,
        trusted_observer_keys: Mapping[str, TrustedTransportObserverKey] | None = None,
        require_signed_attestation: bool = False,
        require_persistent_replay: bool = False,
    ) -> None:
        if not isinstance(shared_secret, bytes) or len(shared_secret) < 32:
            raise ValueError("PQ TLS bridge secret must contain at least 32 bytes")
        proxy = parse_spiffe_id(expected_proxy_spiffe_id)
        peer = parse_spiffe_id(expected_peer_spiffe_id)
        if proxy.value != expected_proxy_spiffe_id or peer.value != expected_peer_spiffe_id:
            raise ValueError("PQ TLS proxy and peer SPIFFE IDs must be canonical")
        if not isinstance(expected_policy_digest, str) or not _SHA256.fullmatch(expected_policy_digest):
            raise ValueError("PQ TLS policy digest must be a sha256 digest")
        if (
            not isinstance(allowed_groups, tuple)
            or not allowed_groups
            or any(group not in {"X25519MLKEM768", "SecP256r1MLKEM768", "SecP384r1MLKEM1024"} for group in allowed_groups)
            or len(allowed_groups) != len(set(allowed_groups))
        ):
            raise ValueError("PQ TLS allowed groups must be a non-empty unique supported group tuple")
        if isinstance(max_age_ms, bool) or not 1_000 <= max_age_ms <= 10_000:
            raise ValueError("PQ TLS observation max age must be between 1000 and 10000 ms")
        if isinstance(max_body_bytes, bool) or not 1 <= max_body_bytes <= 16 * 1024 * 1024:
            raise ValueError("PQ TLS request body limit must be between 1 byte and 16 MiB")
        if isinstance(replay_capacity, bool) or not 1 <= replay_capacity <= 1_000_000:
            raise ValueError("PQ TLS replay capacity must be between 1 and 1000000")
        self._secret = bytes(shared_secret)
        self.expected_proxy_spiffe_id = proxy.value
        self.expected_peer_spiffe_id = peer.value
        self.expected_policy_digest = expected_policy_digest
        self.allowed_groups = allowed_groups
        self.max_age_ms = max_age_ms
        self.max_body_bytes = max_body_bytes
        self.replay_capacity = replay_capacity
        if not isinstance(require_peer_chain_verification, bool):
            raise TypeError("require_peer_chain_verification must be boolean")
        if require_peer_chain_verification and peer_chain_verifier is None:
            raise ValueError("independent peer-chain verification requires a pinned SPIFFE verifier")
        if peer_chain_verifier is not None:
            if peer_chain_verifier.trust_domain != peer.trust_domain:
                raise ValueError("independent peer-chain verifier trust domain does not match the expected peer")
            if peer_chain_verifier.allowed_spiffe_ids != frozenset((peer.value,)):
                raise ValueError("independent peer-chain verifier must allow exactly the expected peer SPIFFE ID")
        if not isinstance(require_signed_attestation, bool) or not isinstance(require_persistent_replay, bool):
            raise TypeError("signed attestation and persistent replay requirements must be booleans")
        observer_keys = dict(trusted_observer_keys or {})
        if require_signed_attestation:
            if verified_crypto_policy is None or not isinstance(verified_crypto_policy, VerifiedCryptoPolicy):
                raise ValueError("signed PQ TLS mode requires an independently verified crypto policy")
            if (
                verified_crypto_policy.policy_digest != expected_policy_digest
                or verified_crypto_policy.target_spiffe_id != peer.value
                or verified_crypto_policy.signing_kid != policy_signer_key_id
                or verified_crypto_policy.signing_algorithm != policy_signer_algorithm
            ):
                raise ValueError("signed PQ TLS policy digest, target or signing identity does not match the configured transport peer")
            if (
                not isinstance(policy_signer_public_key_bytes, bytes)
                or not policy_signer_public_key_bytes
            ):
                raise ValueError("signed PQ TLS mode requires the exact trusted policy signer public key bytes")
            if not observer_keys:
                raise ValueError("signed PQ TLS mode requires an independently trusted observer public key")
            if not require_peer_chain_verification or peer_chain_verifier is None:
                raise ValueError("signed PQ TLS mode requires independent peer SVID chain verification")
            for kid, observer_key in observer_keys.items():
                if not isinstance(observer_key, TrustedTransportObserverKey) or kid != observer_key.kid:
                    raise ValueError("trusted observer key map is malformed")
                if observer_key.tenant_id != verified_crypto_policy.tenant_id:
                    raise ValueError("trusted observer key tenant does not match the verified policy")
        if require_persistent_replay and not require_signed_attestation:
            raise ValueError("persistent observer replay admission requires signed transport attestations")
        self._peer_chain_verifier = peer_chain_verifier
        self._require_peer_chain_verification = require_peer_chain_verification
        self._verified_crypto_policy = verified_crypto_policy
        self._policy_signer_key_id = policy_signer_key_id
        self._policy_signer_algorithm = policy_signer_algorithm
        self._policy_signer_public_key_bytes = bytes(policy_signer_public_key_bytes or b"")
        self._trusted_observer_keys = observer_keys
        self._require_signed_attestation = require_signed_attestation
        self._require_persistent_replay = require_persistent_replay
        self._clock_ms = clock_ms or (lambda: time.time_ns() // 1_000_000)
        self._seen_nonces: dict[str, int] = {}
        self._nonce_expiry_heap: list[tuple[int, str]] = []
        self._nonce_lock = asyncio.Lock()

    @property
    def trust_domain(self) -> str:
        return parse_spiffe_id(self.expected_peer_spiffe_id).trust_domain

    @property
    def requires_peer_chain_verification(self) -> bool:
        return self._require_peer_chain_verification and self._peer_chain_verifier is not None

    @property
    def requires_persistent_replay(self) -> bool:
        return self._require_persistent_replay

    @property
    def requires_signed_attestation(self) -> bool:
        return self._require_signed_attestation

    @property
    def allowed_spiffe_ids(self) -> frozenset[str]:
        return frozenset((self.expected_peer_spiffe_id,))

    @staticmethod
    def _parse_required_utc(env: Mapping[str, str], name: str) -> datetime:
        value = env.get(name, "")
        if not value.endswith("Z"):
            raise ValueError(f"{name} must be an explicit UTC RFC 3339 timestamp ending in Z")
        try:
            parsed = datetime.fromisoformat(value)
        except ValueError as exc:
            raise ValueError(f"{name} is malformed") from exc
        if parsed.tzinfo is None or parsed.utcoffset() is None:
            raise ValueError(f"{name} must include a UTC offset")
        return parsed.astimezone(UTC)

    @staticmethod
    def _parse_required_bool(env: Mapping[str, str], name: str) -> bool:
        value = env.get(name, "").lower()
        if value not in {"true", "false"}:
            raise ValueError(f"{name} must be explicitly set to true or false")
        return value == "true"

    @staticmethod
    def _decode_key_file(path: Path, *, maximum_bytes: int, label: str) -> bytes:
        encoded = PQTLSObservationVerifier._read_protected_file(path, maximum_bytes=maximum_bytes)
        try:
            value = encoded.decode("ascii").strip()
        except UnicodeDecodeError as exc:
            raise ValueError(f"{label} must contain base64url ASCII") from exc
        return PQTLSObservationVerifier._decode_b64url(value, label)

    @classmethod
    def from_env(cls, environ: Mapping[str, str] | None = None) -> PQTLSObservationVerifier:
        env = os.environ if environ is None else environ
        path_value = env.get("ADAE_PQ_TLS_SHARED_SECRET_FILE", "")
        path = Path(path_value)
        if not path_value or not path.is_absolute():
            raise ValueError("ADAE_PQ_TLS_SHARED_SECRET_FILE must be an absolute path")
        descriptor = os.open(path, os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0))
        try:
            info = os.fstat(descriptor)
            if not stat.S_ISREG(info.st_mode) or not 32 <= info.st_size <= 4096:
                raise ValueError("PQ TLS bridge secret file has an invalid type or size")
            if stat.S_IMODE(info.st_mode) not in {0o400, 0o600}:
                raise ValueError("PQ TLS bridge secret file must have mode 0400 or 0600")
            chunks: list[bytes] = []
            remaining = info.st_size
            while remaining:
                chunk = os.read(descriptor, min(4096, remaining))
                if not chunk:
                    break
                chunks.append(chunk)
                remaining -= len(chunk)
            secret = b"".join(chunks)
            if len(secret) != info.st_size or len(secret) > 4096:
                raise ValueError("PQ TLS bridge secret file changed while being read")
        finally:
            os.close(descriptor)
        trust_bundle_path_value = env.get("ADAE_PQ_TLS_PEER_TRUST_BUNDLE_FILE", "")
        trust_bundle_path = Path(trust_bundle_path_value)
        if not trust_bundle_path_value or not trust_bundle_path.is_absolute():
            raise ValueError("ADAE_PQ_TLS_PEER_TRUST_BUNDLE_FILE must be an absolute path")
        trust_bundle_pem = cls._read_protected_file(trust_bundle_path, maximum_bytes=512 * 1024)
        peer_id = env.get("ADAE_PQ_TLS_PEER_SPIFFE_ID", "")
        peer = parse_spiffe_id(peer_id)
        crl_required_value = env.get("ADAE_PQ_TLS_REQUIRE_PEER_CRL", "true").lower()
        if crl_required_value not in {"true", "false", "1", "0", "yes", "no"}:
            raise ValueError("ADAE_PQ_TLS_REQUIRE_PEER_CRL must be true or false")
        crl_required = crl_required_value in {"true", "1", "yes"}
        crl_path_value = env.get("ADAE_PQ_TLS_PEER_CRL_FILE", "")
        crls = ()
        if crl_path_value:
            crl_path = Path(crl_path_value)
            if not crl_path.is_absolute():
                raise ValueError("ADAE_PQ_TLS_PEER_CRL_FILE must be an absolute path")
            try:
                crls = PemFileX509CrlProvider(crl_path)()
            except (OSError, ValueError, X509CrlFileError) as exc:
                raise ValueError("configured PQ peer CRL file is invalid or unavailable") from exc
        if crl_required and not crls:
            raise ValueError("ADAE_PQ_TLS_REQUIRE_PEER_CRL=true requires ADAE_PQ_TLS_PEER_CRL_FILE")
        state_file = env.get("ADAE_SPIFFE_X509_CRL_STATE_FILE", "")
        state_database = env.get("ADAE_SPIFFE_X509_CRL_STATE_DATABASE_URL", "")
        if crls and not (bool(state_file) ^ bool(state_database)):
            raise ValueError(
                "PQ TLS peer CRL enforcement requires exactly one persistent CRL-number state backend"
            )
        try:
            peer_chain_verifier = SpiffeX509SvidVerifier(
                trust_bundle_pem=trust_bundle_pem,
                trust_domain=peer.trust_domain,
                allowed_spiffe_ids=(peer.value,),
                crls=crls,
                require_crl=crl_required,
                crl_verifier=X509CrlVerifier.from_environment(),
            )
        except (OSError, TypeError, ValueError, RuntimeError) as exc:
            raise ValueError("configured PQ peer trust or CRL state is invalid") from exc
        hmac_only_value = env.get("ADAE_PQ_TLS_ALLOW_HMAC_ONLY", "false").lower()
        if hmac_only_value not in {"true", "false"}:
            raise ValueError("ADAE_PQ_TLS_ALLOW_HMAC_ONLY must be true or false")
        verified_policy = None
        trusted_observer_keys: dict[str, TrustedTransportObserverKey] = {}
        require_signed = hmac_only_value != "true"
        if require_signed:
            policy_jws_path = env.get("ADAE_PQ_TLS_POLICY_JWS_FILE", "")
            policy_pub_path = env.get("ADAE_PQ_TLS_POLICY_PUBLIC_KEY_FILE", "")
            observer_pub_path = env.get("ADAE_PQ_TLS_OBSERVER_PUBLIC_KEY_FILE", "")
            for name, value in (
                ("ADAE_PQ_TLS_POLICY_JWS_FILE", policy_jws_path),
                ("ADAE_PQ_TLS_POLICY_PUBLIC_KEY_FILE", policy_pub_path),
                ("ADAE_PQ_TLS_OBSERVER_PUBLIC_KEY_FILE", observer_pub_path),
            ):
                if not value or not Path(value).is_absolute():
                    raise ValueError(f"{name} must be an absolute path")
            policy_jws_raw = cls._read_protected_file(Path(policy_jws_path), maximum_bytes=1_048_576)
            try:
                policy_jws = policy_jws_raw.decode("ascii").strip()
            except UnicodeDecodeError as exc:
                raise ValueError("signed crypto-policy JWS must be ASCII") from exc
            policy_key_id = env.get("ADAE_PQ_TLS_POLICY_KEY_ID", "")
            policy_key_algorithm = env.get("ADAE_PQ_TLS_POLICY_KEY_ALGORITHM", "")
            policy_key_issuer = env.get("ADAE_PQ_TLS_POLICY_KEY_ISSUER", "")
            tenant_id = env.get("ADAE_PQ_TLS_TENANT_ID", "")
            try:
                minimum_epoch = int(env.get("ADAE_PQ_TLS_MINIMUM_POLICY_EPOCH", ""))
            except ValueError as exc:
                raise ValueError("ADAE_PQ_TLS_MINIMUM_POLICY_EPOCH must be a positive integer") from exc
            if minimum_epoch < 1 or not policy_key_id or not policy_key_issuer or not tenant_id:
                raise ValueError("signed PQ TLS policy trust metadata is incomplete")
            policy_key = TrustedCryptoPolicyKey(
                kid=policy_key_id,
                algorithm=policy_key_algorithm,
                issuer=policy_key_issuer,
                public_key_bytes=cls._decode_key_file(Path(policy_pub_path), maximum_bytes=16 * 1024, label="policy public key"),
                not_before=cls._parse_required_utc(env, "ADAE_PQ_TLS_POLICY_KEY_NOT_BEFORE"),
                not_after=cls._parse_required_utc(env, "ADAE_PQ_TLS_POLICY_KEY_NOT_AFTER"),
                revoked=cls._parse_required_bool(env, "ADAE_PQ_TLS_POLICY_KEY_REVOKED"),
            )
            policy_verifier = CryptoPolicyVerifier({policy_key.kid: policy_key})
            try:
                verified_policy = policy_verifier.verify(
                    policy_jws,
                    expected_tenant_id=tenant_id,
                    expected_target_spiffe_id=peer.value,
                    minimum_epoch=minimum_epoch,
                    expected_parent_digest=env.get("ADAE_PQ_TLS_PARENT_POLICY_DIGEST") or None,
                )
            except CryptoPolicyError as exc:
                raise ValueError("signed transport crypto policy is invalid or not current") from exc
            if verified_policy.policy_digest != env.get("ADAE_PQ_TLS_POLICY_DIGEST"):
                raise ValueError("verified signed policy digest does not match ADAE_PQ_TLS_POLICY_DIGEST")
            observer_key = TrustedTransportObserverKey(
                kid=env.get("ADAE_PQ_TLS_OBSERVER_KEY_ID", ""),
                tenant_id=tenant_id,
                algorithm=env.get("ADAE_PQ_TLS_OBSERVER_KEY_ALGORITHM", ""),
                public_key_bytes=cls._decode_key_file(Path(observer_pub_path), maximum_bytes=16 * 1024, label="observer public key"),
                not_before=cls._parse_required_utc(env, "ADAE_PQ_TLS_OBSERVER_KEY_NOT_BEFORE"),
                not_after=cls._parse_required_utc(env, "ADAE_PQ_TLS_OBSERVER_KEY_NOT_AFTER"),
                revoked=cls._parse_required_bool(env, "ADAE_PQ_TLS_OBSERVER_KEY_REVOKED"),
            )
            if observer_key.revoked:
                raise ValueError("configured transport observer key is revoked")
            evidence_policy = verified_policy.purposes["evidence_signature"]
            if (
                tuple(evidence_policy["required_algorithms"]) != (observer_key.algorithm,)
                or observer_key.algorithm not in evidence_policy["allowed_algorithms"]
            ):
                raise ValueError("observer key algorithm does not satisfy signed policy evidence-signature requirements")
            trusted_observer_keys[observer_key.kid] = observer_key

        groups = tuple(item.strip() for item in env.get("ADAE_PQ_TLS_ALLOWED_GROUPS", "X25519MLKEM768").split(",") if item.strip())
        try:
            max_age = int(env.get("ADAE_PQ_TLS_MAX_AGE_MS", "5000"))
        except ValueError as exc:
            raise ValueError("ADAE_PQ_TLS_MAX_AGE_MS must be an integer") from exc
        return cls(
            shared_secret=secret,
            expected_proxy_spiffe_id=env.get("ADAE_PQ_TLS_PROXY_SPIFFE_ID", ""),
            expected_peer_spiffe_id=peer.value,
            expected_policy_digest=env.get("ADAE_PQ_TLS_POLICY_DIGEST", ""),
            allowed_groups=groups,
            max_age_ms=max_age,
            peer_chain_verifier=peer_chain_verifier,
            require_peer_chain_verification=True,
            verified_crypto_policy=verified_policy,
            policy_signer_key_id=policy_key.kid if require_signed else None,
            policy_signer_algorithm=policy_key.algorithm if require_signed else None,
            policy_signer_public_key_bytes=policy_key.public_key_bytes if require_signed else None,
            trusted_observer_keys=trusted_observer_keys,
            require_signed_attestation=require_signed,
            require_persistent_replay=require_signed,
        )

    @staticmethod
    def _read_protected_file(path: Path, *, maximum_bytes: int) -> bytes:
        descriptor = os.open(path, os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0))
        try:
            info = os.fstat(descriptor)
            if not stat.S_ISREG(info.st_mode) or not 1 <= info.st_size <= maximum_bytes:
                raise ValueError("trusted SPIFFE file has an invalid type or size")
            if info.st_mode & 0o022:
                raise ValueError("trusted SPIFFE file must not be group/world writable")
            chunks: list[bytes] = []
            remaining = info.st_size
            while remaining:
                chunk = os.read(descriptor, min(65536, remaining))
                if not chunk:
                    break
                chunks.append(chunk)
                remaining -= len(chunk)
            content = b"".join(chunks)
            if len(content) != info.st_size or len(content) > maximum_bytes:
                raise ValueError("trusted SPIFFE file changed while being read")
            return content
        finally:
            os.close(descriptor)

    @staticmethod
    def _decode_b64url(value: str, label: str) -> bytes:
        if not value or not re.fullmatch(r"[A-Za-z0-9_-]+", value):
            raise PQTLSObservationError(f"PQ TLS proof {label} encoding is invalid")
        padded = value + "=" * ((4 - len(value) % 4) % 4)
        try:
            decoded = base64.b64decode(padded.encode("ascii"), altchars=b"-_", validate=True)
        except Exception as exc:
            raise PQTLSObservationError(f"PQ TLS proof {label} encoding is invalid") from exc
        if base64.urlsafe_b64encode(decoded).rstrip(b"=").decode("ascii") != value:
            raise PQTLSObservationError(f"PQ TLS proof {label} encoding is not canonical")
        return decoded

    def _decode_and_validate(self, proof: str) -> dict[str, Any]:
        if not isinstance(proof, str) or len(proof) > 32 * 1024:
            raise PQTLSObservationError("PQ TLS proof is missing or exceeds its size limit")
        parts = proof.split(".")
        if len(parts) != 3 or parts[0] != "v1":
            raise PQTLSObservationError("PQ TLS proof version or framing is invalid")
        signature = self._decode_b64url(parts[2], "signature")
        if len(signature) != hashlib.sha256().digest_size:
            raise PQTLSObservationError("PQ TLS proof signature has an invalid length")
        signing_input = f"v1.{parts[1]}".encode("ascii")
        expected = hmac.new(self._secret, signing_input, hashlib.sha256).digest()
        if not hmac.compare_digest(signature, expected):
            raise PQTLSObservationError("PQ TLS proof authentication failed")
        payload = self._decode_b64url(parts[1], "payload")
        try:
            claims = parse_json_strict(payload)
        except (TypeError, ValueError) as exc:
            raise PQTLSObservationError("PQ TLS proof payload is not strict JSON") from exc
        if not isinstance(claims, dict) or set(claims) != _FIELDS:
            raise PQTLSObservationError("PQ TLS proof payload has an unsupported schema")
        for name in ("issued_at_ms", "expires_at_ms"):
            if isinstance(claims[name], bool) or not isinstance(claims[name], int):
                raise PQTLSObservationError("PQ TLS proof timestamps must be integers")
        for name in (
            "schema_version", "nonce", "connection_id", "request_method", "request_path",
            "query_sha256", "body_sha256", "proxy_spiffe_id", "peer_spiffe_id",
            "peer_certificate_sha256", "tls_version", "negotiated_group", "policy_digest", "observer_attestation",
        ):
            if not isinstance(claims[name], str):
                raise PQTLSObservationError(f"PQ TLS proof {name} must be a string")
        if claims["schema_version"] != "adae-pq-tls-observation/1":
            raise PQTLSObservationError("PQ TLS proof schema version is unsupported")
        if not _NONCE.fullmatch(claims["nonce"]) or not _NONCE.fullmatch(claims["connection_id"]):
            raise PQTLSObservationError("PQ TLS proof nonce or connection identifier is invalid")
        for name in ("query_sha256", "body_sha256", "peer_certificate_sha256", "policy_digest"):
            if not _SHA256.fullmatch(claims[name]):
                raise PQTLSObservationError(f"PQ TLS proof {name} is invalid")
        chain_values = claims["peer_certificate_chain"]
        if not isinstance(chain_values, list) or not 1 <= len(chain_values) <= 8:
            raise PQTLSObservationError("PQ TLS proof peer certificate chain has an invalid length")
        chain_size = 0
        for value in chain_values:
            if not isinstance(value, str):
                raise PQTLSObservationError("PQ TLS proof peer certificate chain is malformed")
            chain_size += len(self._decode_b64url(value, "peer certificate"))
            if chain_size > 16 * 1024:
                raise PQTLSObservationError("PQ TLS proof peer certificate chain exceeds its size limit")
        if claims["proxy_spiffe_id"] != self.expected_proxy_spiffe_id:
            raise PQTLSObservationError("PQ TLS proof was issued by an unexpected proxy identity")
        if claims["peer_spiffe_id"] != self.expected_peer_spiffe_id:
            raise PQTLSObservationError("PQ TLS proof peer identity does not match the configured workload")
        if claims["policy_digest"] != self.expected_policy_digest:
            raise PQTLSObservationError("PQ TLS proof was measured under an unexpected crypto policy")
        if claims["tls_version"] != "TLSv1.3" or claims["negotiated_group"] not in self.allowed_groups:
            raise PQTLSObservationError("PQ TLS proof does not satisfy the configured PQ transport policy")
        try:
            proxy = parse_spiffe_id(claims["proxy_spiffe_id"])
            peer = parse_spiffe_id(claims["peer_spiffe_id"])
        except ValueError as exc:
            raise PQTLSObservationError("PQ TLS proof contains an invalid SPIFFE identity") from exc
        if proxy.value != claims["proxy_spiffe_id"] or peer.value != claims["peer_spiffe_id"]:
            raise PQTLSObservationError("PQ TLS proof contains a non-canonical SPIFFE identity")
        method, path = claims["request_method"], claims["request_path"]
        if not re.fullmatch(r"[A-Z]{1,16}", method) or not path.startswith("/") or len(path) > 4096:
            raise PQTLSObservationError("PQ TLS proof request binding is invalid")
        return claims

    async def verify_asgi_request(
        self,
        scope: Mapping[str, Any],
        receive: Callable[[], Awaitable[dict[str, Any]]],
        *,
        nonce_consumer: Callable[..., Awaitable[bool]] | None = None,
    ) -> tuple[VerifiedPQTLSObservation, Callable[[], Awaitable[dict[str, Any]]]]:
        headers = scope.get("headers") or []
        proof_values = [value for name, value in headers if name.lower() == b"x-adae-pq-tls-observation"]
        if len(proof_values) != 1:
            raise PQTLSObservationError("exactly one Go PQ TLS observation header is required")
        try:
            proof = proof_values[0].decode("ascii", errors="strict")
        except (AttributeError, UnicodeDecodeError) as exc:
            raise PQTLSObservationError("PQ TLS observation header must be ASCII") from exc
        claims = self._decode_and_validate(proof)
        if claims["request_method"] != scope.get("method"):
            raise PQTLSObservationError("PQ TLS proof method does not match the ASGI request")
        if claims["request_path"] != scope.get("path"):
            raise PQTLSObservationError("PQ TLS proof path does not match the ASGI request")
        query = scope.get("query_string", b"")
        if not isinstance(query, bytes):
            raise PQTLSObservationError("ASGI query string is unavailable")
        if claims["query_sha256"] != "sha256:" + hashlib.sha256(query).hexdigest():
            raise PQTLSObservationError("PQ TLS proof query binding does not match the ASGI request")

        now_ms = self._clock_ms()
        issued_at = claims["issued_at_ms"]
        expires_at = claims["expires_at_ms"]
        if issued_at > now_ms + 1_000 or now_ms - issued_at > self.max_age_ms:
            raise PQTLSObservationError("PQ TLS proof is stale or from the future")
        if expires_at <= now_ms or expires_at <= issued_at or expires_at - issued_at > self.max_age_ms:
            raise PQTLSObservationError("PQ TLS proof has an invalid or expired lifetime")

        chain_der = tuple(self._decode_b64url(value, "peer certificate") for value in claims["peer_certificate_chain"])
        verified_peer = None
        if self._require_peer_chain_verification and self._peer_chain_verifier is None:
            raise PQTLSObservationError("independent SPIFFE peer-chain verifier is unavailable")
        if self._peer_chain_verifier is not None:
            try:
                verified_peer = self._peer_chain_verifier.verify_peer_certificate_chain_der(chain_der)
            except SpiffeX509SvidError as exc:
                raise PQTLSObservationError("Go TLS peer certificate chain or CRL validation failed") from exc
            if verified_peer.spiffe_id.value != claims["peer_spiffe_id"]:
                raise PQTLSObservationError("independently verified peer SPIFFE ID does not match the proof")
            if verified_peer.sha256_fingerprint != claims["peer_certificate_sha256"].removeprefix("sha256:"):
                raise PQTLSObservationError("independently verified peer certificate fingerprint does not match the proof")

        body_chunks: list[bytes] = []
        body_size = 0
        while True:
            message = await receive()
            message_type = message.get("type")
            if message_type == "http.disconnect":
                raise PQTLSObservationError("client disconnected before the request body was verified")
            if message_type != "http.request":
                raise PQTLSObservationError("ASGI request stream contains an unexpected message")
            chunk = message.get("body", b"")
            if not isinstance(chunk, bytes):
                raise PQTLSObservationError("ASGI request body is malformed")
            body_size += len(chunk)
            if body_size > self.max_body_bytes:
                raise PQTLSObservationError("ASGI request body exceeds the PQ TLS verification limit")
            body_chunks.append(chunk)
            if not message.get("more_body", False):
                break
        body = b"".join(body_chunks)
        if claims["body_sha256"] != "sha256:" + hashlib.sha256(body).hexdigest():
            raise PQTLSObservationError("PQ TLS proof body binding does not match the ASGI request")

        verified_attestation = None
        if self._require_signed_attestation:
            if self._verified_crypto_policy is None or verified_peer is None:
                raise PQTLSObservationError("independent signed observer or peer SVID verifier is unavailable")
            content_types = [value for name, value in headers if name.lower() == b"content-type"]
            if len(content_types) > 1:
                raise PQTLSObservationError("multiple content-type headers cannot be signed unambiguously")
            try:
                content_type = content_types[0].decode("ascii") if content_types else ""
            except UnicodeDecodeError as exc:
                raise PQTLSObservationError("content-type must be ASCII for request binding") from exc
            if "\r" in content_type or "\n" in content_type:
                raise PQTLSObservationError("content-type contains a prohibited line break")
            request_document = {
                "profile": "adae-transport-request-binding/1",
                "method": scope.get("method"),
                "path": scope.get("path"),
                "query_sha256": claims["query_sha256"],
                "body_sha256": claims["body_sha256"],
                "content_type": content_type,
            }
            try:
                request_digest = "sha256:" + hashlib.sha256(canonicalize_json(request_document)).hexdigest()
                verified_attestation = verify_transport_observer_attestation(
                    claims["observer_attestation"],
                    policy=self._verified_crypto_policy,
                    trusted_observer_keys=self._trusted_observer_keys,
                    expected_connection_id=claims["connection_id"],
                    expected_request_nonce=claims["nonce"],
                    expected_request_digest=request_digest,
                    peer_svid_expires_at=verified_peer.not_after,
                    now=datetime.fromtimestamp(self._clock_ms() / 1000, UTC),
                    max_age=timedelta(milliseconds=self.max_age_ms),
                )
            except (CryptoPolicyError, ValueError, TypeError) as exc:
                raise PQTLSObservationError("independent ML-DSA transport observer attestation verification failed") from exc
            if verified_attestation.peer_certificate_sha256 != claims["peer_certificate_sha256"]:
                raise PQTLSObservationError("signed observer fingerprint does not match the independently verified peer SVID")
            if verified_attestation.peer_spiffe_id != claims["peer_spiffe_id"]:
                raise PQTLSObservationError("signed observer identity does not match the proxy process-boundary proof")

        # Body buffering and independent certificate-chain verification may
        # await or consume meaningful time. Recheck freshness only after both
        # finish, and again under the replay lock, so a proof cannot expire
        # while its request body is being received or while nonce admission
        # waits behind another request.
        admission_now_ms = self._clock_ms()
        if issued_at > admission_now_ms + 1_000 or admission_now_ms - issued_at > self.max_age_ms:
            raise PQTLSObservationError("PQ TLS proof became stale while the request body was being verified")
        if expires_at <= admission_now_ms or expires_at <= issued_at or expires_at - issued_at > self.max_age_ms:
            raise PQTLSObservationError("PQ TLS proof expired before transport admission completed")
        if self._require_persistent_replay:
            if nonce_consumer is None or verified_attestation is None:
                raise PQTLSObservationError("durable observer nonce store is required for signed transport admission")
            try:
                trusted_observer_key = self._trusted_observer_keys[verified_attestation.observer_kid]
                consumed = await nonce_consumer(
                    tenant_id=verified_attestation.tenant_id,
                    observer_kid=verified_attestation.observer_kid,
                    observer_key_sha256=hashlib.sha256(trusted_observer_key.public_key_bytes).hexdigest(),
                    target_spiffe_id=verified_attestation.peer_spiffe_id,
                    policy_epoch=verified_attestation.policy_epoch,
                    policy_digest=verified_attestation.policy_digest,
                    policy_signer_key_id=self._policy_signer_key_id,
                    policy_signer_algorithm=self._policy_signer_algorithm,
                    policy_signer_public_key_bytes=self._policy_signer_public_key_bytes,
                    nonce=verified_attestation.request_nonce,
                    expires_at=verified_attestation.expires_at,
                )
            except Exception as exc:
                raise PQTLSObservationError("durable observer nonce store is unavailable") from exc
            if consumed is not True:
                raise PQTLSObservationError("PQ TLS observer nonce has already been consumed")
        else:
            async with self._nonce_lock:
                admission_now_ms = self._clock_ms()
                if issued_at > admission_now_ms + 1_000 or admission_now_ms - issued_at > self.max_age_ms:
                    raise PQTLSObservationError("PQ TLS proof became stale while waiting for nonce admission")
                if expires_at <= admission_now_ms:
                    raise PQTLSObservationError("PQ TLS proof expired before nonce admission completed")
                while self._nonce_expiry_heap and self._nonce_expiry_heap[0][0] <= admission_now_ms:
                    deadline, nonce = heapq.heappop(self._nonce_expiry_heap)
                    if self._seen_nonces.get(nonce) == deadline:
                        self._seen_nonces.pop(nonce, None)
                if claims["nonce"] in self._seen_nonces:
                    raise PQTLSObservationError("PQ TLS proof nonce has already been used")
                if len(self._seen_nonces) >= self.replay_capacity:
                    raise PQTLSObservationError("PQ TLS replay cache is full; transport verification is fail-closed")
                self._seen_nonces[claims["nonce"]] = expires_at
                heapq.heappush(self._nonce_expiry_heap, (expires_at, claims["nonce"]))

        verified = VerifiedPQTLSObservation(
            issued_at_ms=issued_at,
            expires_at_ms=expires_at,
            nonce=claims["nonce"],
            connection_id=claims["connection_id"],
            request_method=claims["request_method"],
            request_path=claims["request_path"],
            query_sha256=claims["query_sha256"],
            body_sha256=claims["body_sha256"],
            proxy_spiffe_id=claims["proxy_spiffe_id"],
            peer_spiffe_id=claims["peer_spiffe_id"],
            peer_certificate_sha256=claims["peer_certificate_sha256"],
            tls_version=claims["tls_version"],
            negotiated_group=claims["negotiated_group"],
            policy_digest=claims["policy_digest"],
            observer_attestation=verified_attestation,
        )
        delivered = False

        async def replay_receive() -> dict[str, Any]:
            nonlocal delivered
            if not delivered:
                delivered = True
                return {"type": "http.request", "body": body, "more_body": False}
            return await receive()

        return verified, replay_receive
