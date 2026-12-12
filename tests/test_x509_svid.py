from __future__ import annotations

import asyncio
import ssl
from datetime import UTC, datetime, timedelta
from pathlib import Path

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID

from ada_ledger.x509_svid import SpiffeX509SvidError, SpiffeX509SvidVerifier

TRUST_DOMAIN = "example.org"
SPIFFE_ID = "spiffe://example.org/ns/production/sa/adae-gateway"


def _key():
    return rsa.generate_private_key(public_exponent=65537, key_size=2048)


def _name(common_name: str):
    return x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, common_name)])


def _issue_cert(*, subject, public_key, issuer, issuer_key, is_ca: bool,
                eku: ExtendedKeyUsageOID | None = None, uri: str | None = None,
                dns: str | None = None, expired: bool = False):
    now = datetime.now(UTC)
    not_before = now - timedelta(days=3)
    not_after = now + timedelta(days=3)
    if expired:
        not_before = now - timedelta(days=4)
        not_after = now - timedelta(days=2)
    builder = (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(issuer.subject)
        .public_key(public_key)
        .serial_number(x509.random_serial_number())
        .not_valid_before(not_before.replace(tzinfo=None))
        .not_valid_after(not_after.replace(tzinfo=None))
        .add_extension(x509.BasicConstraints(ca=is_ca, path_length=1 if is_ca else None), critical=True)
        .add_extension(x509.SubjectKeyIdentifier.from_public_key(public_key), critical=False)
        .add_extension(x509.AuthorityKeyIdentifier.from_issuer_public_key(issuer_key.public_key()), critical=False)
    )
    if is_ca:
        builder = builder.add_extension(
            x509.KeyUsage(digital_signature=True, content_commitment=False, key_encipherment=False,
                          data_encipherment=False, key_agreement=False, key_cert_sign=True,
                          crl_sign=True, encipher_only=False, decipher_only=False), critical=True,
        )
    else:
        builder = builder.add_extension(
            x509.KeyUsage(digital_signature=True, content_commitment=False, key_encipherment=True,
                          data_encipherment=False, key_agreement=False, key_cert_sign=False,
                          crl_sign=False, encipher_only=False, decipher_only=False), critical=True,
        )
        if eku is not None:
            builder = builder.add_extension(x509.ExtendedKeyUsage([eku]), critical=False)
        names = []
        if uri is not None:
            names.append(x509.UniformResourceIdentifier(uri))
        if dns is not None:
            names.append(x509.DNSName(dns))
        if names:
            builder = builder.add_extension(x509.SubjectAlternativeName(names), critical=False)
    return builder.sign(issuer_key, hashes.SHA256())


class Pki:
    def __init__(self, directory: Path, *, client_id: str = SPIFFE_ID,
                 client_eku: ExtendedKeyUsageOID | None = ExtendedKeyUsageOID.CLIENT_AUTH,
                 client_uri: str | None = None, client_expired: bool = False,
                 separate_client_ca: bool = False):
        directory.mkdir(parents=True, exist_ok=True)
        self.root_key = _key()
        self.root = self._root("example.org root", self.root_key)
        self.client_root_key = _key() if separate_client_ca else self.root_key
        self.client_root = self._root("other root", self.client_root_key) if separate_client_ca else self.root
        server_key = _key()
        server_cert = _issue_cert(
            subject=_name("localhost"), public_key=server_key.public_key(), issuer=self.root,
            issuer_key=self.root_key, is_ca=False, eku=ExtendedKeyUsageOID.SERVER_AUTH, dns="localhost",
        )
        client_key = _key()
        client_cert = _issue_cert(
            subject=_name("ADAE client workload"), public_key=client_key.public_key(), issuer=self.client_root,
            issuer_key=self.client_root_key, is_ca=False, eku=client_eku,
            uri=client_id if client_uri is None else client_uri, expired=client_expired,
        )
        self.root_pem = self.root.public_bytes(serialization.Encoding.PEM)
        self.server_cert = self._write(directory / "server.pem", server_cert.public_bytes(serialization.Encoding.PEM))
        self.server_key = self._write(directory / "server-key.pem", server_key.private_bytes(
            serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()))
        self.client_cert = self._write(directory / "client.pem", client_cert.public_bytes(serialization.Encoding.PEM))
        self.client_key = self._write(directory / "client-key.pem", client_key.private_bytes(
            serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()))
        self.root_file = self._write(directory / "root.pem", self.root_pem)

    @staticmethod
    def _root(name: str, key):
        now = datetime.now(UTC)
        return (
            x509.CertificateBuilder().subject_name(_name(name)).issuer_name(_name(name))
            .public_key(key.public_key()).serial_number(x509.random_serial_number())
            .not_valid_before((now - timedelta(days=10)).replace(tzinfo=None))
            .not_valid_after((now + timedelta(days=365)).replace(tzinfo=None))
            .add_extension(x509.BasicConstraints(ca=True, path_length=1), critical=True)
            .add_extension(x509.SubjectKeyIdentifier.from_public_key(key.public_key()), critical=False)
            .add_extension(x509.AuthorityKeyIdentifier.from_issuer_public_key(key.public_key()), critical=False)
            .add_extension(x509.KeyUsage(digital_signature=True, content_commitment=False,
                          key_encipherment=False, data_encipherment=False, key_agreement=False,
                          key_cert_sign=True, crl_sign=True, encipher_only=False, decipher_only=False), critical=True)
            .sign(key, hashes.SHA256())
        )

    @staticmethod
    def _write(path: Path, data: bytes) -> Path:
        path.write_bytes(data)
        path.chmod(0o600)
        return path


def _client_context(pki: Pki, *, include_client_cert: bool = True) -> ssl.SSLContext:
    context = ssl.create_default_context(ssl.Purpose.SERVER_AUTH, cafile=str(pki.root_file))
    if include_client_cert:
        context.load_cert_chain(str(pki.client_cert), str(pki.client_key))
    return context


async def _exercise_peer(verifier: SpiffeX509SvidVerifier, pki: Pki, *,
                         forged_header: str | None = None, include_client_cert: bool = True):
    observed = asyncio.get_running_loop().create_future()
    server_context = verifier.create_server_context(
        certificate_chain_file=pki.server_cert, private_key_file=pki.server_key,
    )

    async def handle(reader: asyncio.StreamReader, writer: asyncio.StreamWriter):
        try:
            header = await reader.readline()
            peer = writer.get_extra_info("ssl_object")
            identity = verifier.verify_ssl_object(peer)
            if not observed.done():
                observed.set_result((header.decode("ascii").strip(), identity))
        except (SpiffeX509SvidError, OSError, UnicodeError, AttributeError) as exc:  # surface peer rejection
            if not observed.done():
                observed.set_exception(exc)
        finally:
            writer.close()
            await writer.wait_closed()

    server = await asyncio.start_server(handle, "127.0.0.1", 0, ssl=server_context)
    port = server.sockets[0].getsockname()[1]
    try:
        _reader, writer = await asyncio.open_connection(
            "127.0.0.1", port, ssl=_client_context(pki, include_client_cert=include_client_cert),
            server_hostname="localhost",
        )
        writer.write(f"X-SPIFFE-ID: {forged_header or 'spiffe://example.org/ns/forged/sa/agent'}\n".encode("ascii"))
        await writer.drain()
        result = await asyncio.wait_for(observed, timeout=3)
        writer.close()
        await writer.wait_closed()
        return result
    finally:
        server.close()
        await server.wait_closed()


@pytest.mark.asyncio
async def test_live_mtls_peer_identity_comes_from_tls_certificate_not_forged_header(tmp_path: Path):
    pki = Pki(tmp_path)
    verifier = SpiffeX509SvidVerifier(
        trust_bundle_pem=pki.root_pem, trust_domain=TRUST_DOMAIN, expected_spiffe_id=SPIFFE_ID,
    )
    header, identity = await _exercise_peer(
        verifier, pki, forged_header="spiffe://example.org/ns/attacker/sa/forged",
    )
    assert header.endswith("spiffe://example.org/ns/attacker/sa/forged")
    assert identity.spiffe_id.value == SPIFFE_ID
    assert len(identity.sha256_fingerprint) == 64
    assert identity.not_after > identity.not_before


@pytest.mark.asyncio
async def test_live_mtls_rejects_trusted_certificate_with_wrong_spiiffe_identity(tmp_path: Path):
    pki = Pki(tmp_path, client_id="spiffe://example.org/ns/staging/sa/other")
    verifier = SpiffeX509SvidVerifier(
        trust_bundle_pem=pki.root_pem, trust_domain=TRUST_DOMAIN, expected_spiffe_id=SPIFFE_ID,
    )
    with pytest.raises(SpiffeX509SvidError, match="allowlist"):
        await _exercise_peer(verifier, pki)


@pytest.mark.asyncio
async def test_live_mtls_rejects_certificate_without_client_auth_eku(tmp_path: Path):
    pki = Pki(tmp_path, client_eku=ExtendedKeyUsageOID.SERVER_AUTH)
    verifier = SpiffeX509SvidVerifier(
        trust_bundle_pem=pki.root_pem, trust_domain=TRUST_DOMAIN, expected_spiffe_id=SPIFFE_ID,
    )
    # OpenSSL may reject this EKU during the handshake, before the Python
    # connection callback receives an SSLObject; either outcome is a hard deny.
    with pytest.raises((SpiffeX509SvidError, TimeoutError, ssl.SSLError, ConnectionError, OSError)):
        await _exercise_peer(verifier, pki)


@pytest.mark.asyncio
async def test_live_mtls_rejects_certificate_from_untrusted_bundle(tmp_path: Path):
    pki = Pki(tmp_path, separate_client_ca=True)
    verifier = SpiffeX509SvidVerifier(
        trust_bundle_pem=pki.root_pem, trust_domain=TRUST_DOMAIN, expected_spiffe_id=SPIFFE_ID,
    )
    with pytest.raises((ssl.SSLError, ConnectionError, OSError)):
        await _exercise_peer(verifier, pki)


@pytest.mark.asyncio
async def test_live_mtls_rejects_expired_certificate_during_tls_handshake(tmp_path: Path):
    pki = Pki(tmp_path, client_expired=True)
    verifier = SpiffeX509SvidVerifier(
        trust_bundle_pem=pki.root_pem, trust_domain=TRUST_DOMAIN, expected_spiffe_id=SPIFFE_ID,
    )
    with pytest.raises((ssl.SSLError, ConnectionError, OSError)):
        await _exercise_peer(verifier, pki)


@pytest.mark.asyncio
async def test_live_mtls_requires_client_certificate(tmp_path: Path):
    pki = Pki(tmp_path)
    verifier = SpiffeX509SvidVerifier(
        trust_bundle_pem=pki.root_pem, trust_domain=TRUST_DOMAIN, expected_spiffe_id=SPIFFE_ID,
    )
    with pytest.raises((ssl.SSLError, ConnectionError, OSError)):
        await _exercise_peer(verifier, pki, include_client_cert=False)


def _asgi_tls_scope(pki: Pki, *, spec_version: str = "0.3"):
    return {
        "type": "http",
        "extensions": {
            "tls": {
                "spec_version": spec_version,
                "client_cert_chain": [pki.client_cert.read_text(encoding="ascii")],
            },
        },
        "headers": [(b"x-spiffe-id", b"spiffe://example.org/ns/attacker/sa/header-only")],
        "state": {},
    }


def test_asgi_tls_extension_verifies_peer_chain_and_ignores_identity_headers(tmp_path: Path):
    pki = Pki(tmp_path)
    verifier = SpiffeX509SvidVerifier(
        trust_bundle_pem=pki.root_pem,
        trust_domain=TRUST_DOMAIN,
        allowed_spiffe_ids=(SPIFFE_ID,),
    )
    scope = _asgi_tls_scope(pki)
    verified = verifier.verify_asgi_tls_scope(scope)
    assert verified.spiffe_id.value == SPIFFE_ID
    assert scope["headers"][0][1].decode() != verified.spiffe_id.value
    assert len(verified.sha256_fingerprint) == 64


def test_asgi_tls_extension_enforces_allowlist_for_multiple_workloads(tmp_path: Path):
    pki = Pki(tmp_path, client_id="spiffe://example.org/ns/staging/sa/agent")
    verifier = SpiffeX509SvidVerifier(
        trust_bundle_pem=pki.root_pem,
        trust_domain=TRUST_DOMAIN,
        allowed_spiffe_ids=(SPIFFE_ID, "spiffe://example.org/ns/production/sa/another-agent"),
    )
    with pytest.raises(SpiffeX509SvidError, match="allowlist"):
        verifier.verify_asgi_tls_scope(_asgi_tls_scope(pki))


def test_asgi_tls_extension_requires_v03_and_live_certificate_chain(tmp_path: Path):
    pki = Pki(tmp_path)
    verifier = SpiffeX509SvidVerifier(
        trust_bundle_pem=pki.root_pem, trust_domain=TRUST_DOMAIN, expected_spiffe_id=SPIFFE_ID,
    )
    old_spec = _asgi_tls_scope(pki, spec_version="0.2")
    with pytest.raises(SpiffeX509SvidError, match="0.3"):
        verifier.verify_asgi_tls_scope(old_spec)
    no_tls = {"type": "http", "extensions": {}, "headers": []}
    with pytest.raises(SpiffeX509SvidError, match="TLS transport"):
        verifier.verify_asgi_tls_scope(no_tls)
    no_peer = _asgi_tls_scope(pki)
    no_peer["extensions"]["tls"]["client_cert_chain"] = []
    with pytest.raises(SpiffeX509SvidError, match="did not present"):
        verifier.verify_asgi_tls_scope(no_peer)


def test_asgi_tls_extension_rejects_chain_from_untrusted_root(tmp_path: Path):
    pki = Pki(tmp_path, separate_client_ca=True)
    verifier = SpiffeX509SvidVerifier(
        trust_bundle_pem=pki.root_pem, trust_domain=TRUST_DOMAIN, expected_spiffe_id=SPIFFE_ID,
    )
    with pytest.raises(SpiffeX509SvidError, match="pinned SPIFFE bundle"):
        verifier.verify_asgi_tls_scope(_asgi_tls_scope(pki))


@pytest.mark.asyncio
async def test_anycorn_mtls_host_uses_live_asgi_tls_peer_not_identity_header(tmp_path: Path):
    import socket

    from anycorn import serve
    from anycorn.config import Config

    from ada_ledger.connection_guard import with_anycorn_connection_state
    from ada_ledger.host import ManagedRuntimeASGI

    pki = Pki(tmp_path)
    verifier = SpiffeX509SvidVerifier(
        trust_bundle_pem=pki.root_pem, trust_domain=TRUST_DOMAIN, expected_spiffe_id=SPIFFE_ID,
    )

    class FakeLedger:
        async def health_check(self):
            return True

    class FakeRuntime:
        def __init__(self):
            self.ledger = FakeLedger()
            self.received_scope = None

        async def app(self, scope, receive, send):
            if scope["type"] == "lifespan":
                while True:
                    event = await receive()
                    if event["type"] == "lifespan.startup":
                        await send({"type": "lifespan.startup.complete"})
                    elif event["type"] == "lifespan.shutdown":
                        await send({"type": "lifespan.shutdown.complete"})
                        return
            else:
                self.received_scope = scope
                await send({"type": "http.response.start", "status": 200, "headers": []})
                await send({"type": "http.response.body", "body": b"accepted"})

        async def close(self):
            return None

    runtime = FakeRuntime()
    app = ManagedRuntimeASGI(lambda: runtime, transport_peer_verifier=verifier)
    with socket.socket() as reserved:
        reserved.bind(("127.0.0.1", 0))
        port = reserved.getsockname()[1]
    config = Config()
    config.bind = [f"127.0.0.1:{port}"]
    config.certfile = str(pki.server_cert)
    config.keyfile = str(pki.server_key)
    config.ca_certs = str(pki.root_file)
    config.verify_mode = ssl.CERT_REQUIRED
    config.alpn_protocols = ["http/1.1"]
    stopped = asyncio.Event()
    serving = asyncio.create_task(serve(with_anycorn_connection_state(app), config, shutdown_trigger=stopped.wait))

    client_context = _client_context(pki)
    writer = None
    try:
        last_error = None
        for _ in range(50):
            try:
                reader, writer = await asyncio.open_connection(
                    "127.0.0.1", port, ssl=client_context, server_hostname="localhost",
                )
                break
            except (OSError, ssl.SSLError) as exc:
                last_error = exc
                await asyncio.sleep(0.05)
        else:
            raise AssertionError("Anycorn mTLS listener did not become available") from last_error
        writer.write(b"GET /mcp HTTP/1.1\r\nHost: localhost\r\n\r\n")
        await writer.drain()
        response = await asyncio.wait_for(reader.readuntil(b"0\r\n\r\n"), timeout=5)
        assert response.startswith(b"HTTP/1.1 200")
        connection = runtime.received_scope["extensions"]["adae.connection_state"]

        writer.write(
            b"GET /mcp HTTP/1.1\r\nHost: localhost\r\n"
            b"X-SPIFFE-ID: spiffe://example.org/ns/attacker/sa/header-only\r\n"
            b"Connection: close\r\n\r\n"
        )
        await writer.drain()
        response = await asyncio.wait_for(reader.read(), timeout=5)
        assert response.startswith(b"HTTP/1.1 200")
        assert b"8\r\naccepted\r\n" in response
        assert runtime.received_scope["extensions"]["adae.connection_state"] is connection
        peer = runtime.received_scope["state"]["adae_verified_transport_peer"]
        assert peer.spiffe_id.value == SPIFFE_ID
        assert peer.spiffe_id.value != "spiffe://example.org/ns/attacker/sa/header-only"
        connection_id = runtime.received_scope["state"]["adae_transport_connection_id"]
        assert isinstance(connection_id, str) and len(connection_id) == 64
    finally:
        if writer is not None:
            writer.close()
            await writer.wait_closed()
        stopped.set()
        await asyncio.wait_for(serving, timeout=10)


@pytest.mark.asyncio
async def test_anycorn_mtls_host_rejects_trusted_certificate_with_non_allowlisted_spiiffe_id(tmp_path: Path):
    import socket

    from anycorn import serve
    from anycorn.config import Config

    from ada_ledger.host import ManagedRuntimeASGI

    pki = Pki(tmp_path, client_id="spiffe://example.org/ns/staging/sa/other")
    verifier = SpiffeX509SvidVerifier(
        trust_bundle_pem=pki.root_pem, trust_domain=TRUST_DOMAIN, expected_spiffe_id=SPIFFE_ID,
    )

    class FakeLedger:
        async def health_check(self):
            return True

    class FakeRuntime:
        def __init__(self):
            self.ledger = FakeLedger()
            self.called = False

        async def app(self, scope, receive, send):
            if scope["type"] == "lifespan":
                while True:
                    event = await receive()
                    if event["type"] == "lifespan.startup":
                        await send({"type": "lifespan.startup.complete"})
                    elif event["type"] == "lifespan.shutdown":
                        await send({"type": "lifespan.shutdown.complete"})
                        return
            self.called = True
            await send({"type": "http.response.start", "status": 200, "headers": []})
            await send({"type": "http.response.body", "body": b"should-not-run"})

        async def close(self):
            return None

    runtime = FakeRuntime()
    app = ManagedRuntimeASGI(lambda: runtime, transport_peer_verifier=verifier)
    with socket.socket() as reserved:
        reserved.bind(("127.0.0.1", 0))
        port = reserved.getsockname()[1]
    config = Config()
    config.bind = [f"127.0.0.1:{port}"]
    config.certfile = str(pki.server_cert)
    config.keyfile = str(pki.server_key)
    config.ca_certs = str(pki.root_file)
    config.verify_mode = ssl.CERT_REQUIRED
    config.alpn_protocols = ["http/1.1"]
    stopped = asyncio.Event()
    serving = asyncio.create_task(serve(app, config, shutdown_trigger=stopped.wait))
    writer = None
    try:
        last_error = None
        for _ in range(50):
            try:
                reader, writer = await asyncio.open_connection(
                    "127.0.0.1", port, ssl=_client_context(pki), server_hostname="localhost",
                )
                break
            except (OSError, ssl.SSLError) as exc:
                last_error = exc
                await asyncio.sleep(0.05)
        else:
            raise AssertionError("Anycorn mTLS listener did not become available") from last_error
        writer.write(b"GET /mcp HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")
        await writer.drain()
        response = await asyncio.wait_for(reader.read(), timeout=5)
        assert response.startswith(b"HTTP/1.1 403")
        assert runtime.called is False
    finally:
        if writer is not None:
            writer.close()
            await writer.wait_closed()
        stopped.set()
        await asyncio.wait_for(serving, timeout=10)


@pytest.mark.asyncio
async def test_anycorn_mtls_host_requires_a_client_certificate(tmp_path: Path):
    import socket

    from anycorn import serve
    from anycorn.config import Config

    from ada_ledger.host import ManagedRuntimeASGI

    pki = Pki(tmp_path)
    verifier = SpiffeX509SvidVerifier(
        trust_bundle_pem=pki.root_pem, trust_domain=TRUST_DOMAIN, expected_spiffe_id=SPIFFE_ID,
    )
    runtime = type("Runtime", (), {"ledger": type("Ledger", (), {"health_check": lambda self: True})(),
                                   "app": None, "close": lambda self: None})()
    async def inner_app(scope, receive, send):
        if scope["type"] == "lifespan":
            while True:
                event = await receive()
                if event["type"] == "lifespan.startup":
                    await send({"type": "lifespan.startup.complete"})
                elif event["type"] == "lifespan.shutdown":
                    await send({"type": "lifespan.shutdown.complete"})
                    return
        await send({"type": "http.response.start", "status": 200, "headers": []})
        await send({"type": "http.response.body", "body": b"should-not-run"})
    runtime.app = inner_app
    async def close_runtime():
        return None
    runtime.close = close_runtime
    app = ManagedRuntimeASGI(lambda: runtime, transport_peer_verifier=verifier)
    with socket.socket() as reserved:
        reserved.bind(("127.0.0.1", 0))
        port = reserved.getsockname()[1]
    config = Config()
    config.bind = [f"127.0.0.1:{port}"]
    config.certfile = str(pki.server_cert)
    config.keyfile = str(pki.server_key)
    config.ca_certs = str(pki.root_file)
    config.verify_mode = ssl.CERT_REQUIRED
    config.alpn_protocols = ["http/1.1"]
    stopped = asyncio.Event()
    serving = asyncio.create_task(serve(app, config, shutdown_trigger=stopped.wait))
    writer = None
    try:
        no_cert_context = ssl.create_default_context(ssl.Purpose.SERVER_AUTH, cafile=str(pki.root_file))
        with pytest.raises((ssl.SSLError, OSError, ConnectionError)):
            reader, writer = await asyncio.open_connection(
                "127.0.0.1", port, ssl=no_cert_context, server_hostname="localhost",
            )
            writer.write(b"GET /mcp HTTP/1.1\r\nHost: localhost\r\n\r\n")
            await writer.drain()
            await asyncio.wait_for(reader.read(), timeout=3)
    finally:
        if writer is not None:
            writer.close()
            await writer.wait_closed()
        stopped.set()
        await asyncio.wait_for(serving, timeout=10)


def test_host_factory_loads_mtls_identity_and_trust_files(tmp_path: Path, monkeypatch):
    from ada_ledger.host import create_host_app_from_env

    pki = Pki(tmp_path)
    monkeypatch.setenv("ADAE_HOST_FACTORY", "math:sqrt")
    monkeypatch.setenv("ADAE_REQUIRE_EDGE_AUTH", "false")
    monkeypatch.setenv("ADAE_REQUIRE_MTLS", "true")
    monkeypatch.setenv("ADAE_MTLS_SERVER_CERTFILE", str(pki.server_cert))
    monkeypatch.setenv("ADAE_MTLS_SERVER_KEYFILE", str(pki.server_key))
    monkeypatch.setenv("ADAE_MTLS_CA_FILE", str(pki.root_file))
    monkeypatch.setenv("ADAE_TRANSPORT_TRUST_DOMAIN", TRUST_DOMAIN)
    monkeypatch.setenv("ADAE_TRANSPORT_ALLOWED_SPIFFE_IDS", SPIFFE_ID)
    app = create_host_app_from_env()
    assert app._transport_peer_verifier is not None
    assert app._transport_peer_verifier.allowed_spiffe_ids == frozenset({SPIFFE_ID})


def test_host_factory_rejects_group_world_accessible_mtls_private_key(tmp_path: Path, monkeypatch):
    from ada_ledger.host import HostStartupError, create_host_app_from_env

    pki = Pki(tmp_path)
    pki.server_key.chmod(0o644)
    monkeypatch.setenv("ADAE_HOST_FACTORY", "math:sqrt")
    monkeypatch.setenv("ADAE_REQUIRE_EDGE_AUTH", "false")
    monkeypatch.setenv("ADAE_REQUIRE_MTLS", "true")
    monkeypatch.setenv("ADAE_MTLS_SERVER_CERTFILE", str(pki.server_cert))
    monkeypatch.setenv("ADAE_MTLS_SERVER_KEYFILE", str(pki.server_key))
    monkeypatch.setenv("ADAE_MTLS_CA_FILE", str(pki.root_file))
    monkeypatch.setenv("ADAE_TRANSPORT_TRUST_DOMAIN", TRUST_DOMAIN)
    monkeypatch.setenv("ADAE_TRANSPORT_ALLOWED_SPIFFE_IDS", SPIFFE_ID)
    with pytest.raises(HostStartupError, match="private key"):
        create_host_app_from_env()



def test_standalone_server_context_loads_signed_crls_and_enables_chain_checks(tmp_path):
    pki = Pki(tmp_path / "pki")
    now = datetime.now(UTC)
    crl = (
        x509.CertificateRevocationListBuilder()
        .issuer_name(pki.root.subject)
        .last_update((now - timedelta(minutes=1)).replace(tzinfo=None))
        .next_update((now + timedelta(hours=1)).replace(tzinfo=None))
        .add_extension(x509.CRLNumber(1), critical=False)
        .add_extension(
            x509.AuthorityKeyIdentifier.from_issuer_public_key(pki.root_key.public_key()),
            critical=False,
        )
        .sign(pki.root_key, hashes.SHA256())
    )
    verifier = SpiffeX509SvidVerifier(
        trust_bundle_pem=pki.root_pem,
        trust_domain=TRUST_DOMAIN,
        allowed_spiffe_ids=(SPIFFE_ID,),
        crls=(crl,),
        require_crl=True,
    )
    context = verifier.create_server_context(
        certificate_chain_file=pki.server_cert,
        private_key_file=pki.server_key,
    )
    assert context.verify_mode == ssl.CERT_REQUIRED
    assert context.verify_flags & ssl.VERIFY_CRL_CHECK_CHAIN
    assert context.cert_store_stats()["crl"] == 1


@pytest.mark.asyncio
async def test_container_readiness_uses_verified_mtls_and_the_readiness_status(tmp_path: Path):
    from ada_ledger.healthcheck import _check

    pki = Pki(tmp_path)
    context = ssl.create_default_context(ssl.Purpose.CLIENT_AUTH, cafile=str(pki.root_file))
    context.load_cert_chain(str(pki.server_cert), str(pki.server_key))
    context.verify_mode = ssl.CERT_REQUIRED
    status = 200

    async def handle(reader, writer):
        try:
            request = await reader.readuntil(b"\r\n\r\n")
            assert request.startswith(b"GET /health/ready HTTP/1.1\r\n")
            writer.write(f"HTTP/1.1 {status} Result\r\nContent-Length: 0\r\n\r\n".encode())
            await writer.drain()
        finally:
            writer.close()
            await writer.wait_closed()

    async with await asyncio.start_server(handle, "127.0.0.1", 0, ssl=context) as server:
        env = {
            "PORT": str(server.sockets[0].getsockname()[1]),
            "ADAE_REQUIRE_MTLS": "true",
            "ADAE_MTLS_SERVER_NAME": "localhost",
            "ADAE_HEALTH_CA_FILE": str(pki.root_file),
            "ADAE_HEALTH_CLIENT_CERT_FILE": str(pki.client_cert),
            "ADAE_HEALTH_CLIENT_KEY_FILE": str(pki.client_key),
        }
        assert await asyncio.to_thread(_check, env)
        status = 503
        assert not await asyncio.to_thread(_check, env)
        with pytest.raises(ssl.SSLCertVerificationError):
            await asyncio.to_thread(_check, {**env, "ADAE_MTLS_SERVER_NAME": "wrong.example"})


@pytest.mark.asyncio
async def test_anycorn_http2_revocation_denies_streams_on_same_socket(tmp_path: Path):
    import socket

    import httpx2
    from anycorn import serve
    from anycorn.config import Config

    from ada_ledger.connection_guard import (
        RevocationConnectionGuard,
        with_anycorn_connection_state,
    )
    from ada_ledger.revocation_subjects import principal_subject_digest

    pki = Pki(tmp_path)
    subject = principal_subject_digest(SPIFFE_ID)
    seen = []

    class Oracle:
        async def revoked_subjects(self, *, tenant_id, subject_digests):
            return set()

        async def current_epoch(self, *, tenant_id):
            return 0

    async def app(scope, receive, send):
        seen.append(scope["extensions"]["adae.connection_state"].id)
        await send({"type": "http.response.start", "status": 200, "headers": []})
        await send({"type": "http.response.body", "body": b"ok"})

    guard = RevocationConnectionGuard(app, oracle=Oracle(), trust_domain_tenants={TRUST_DOMAIN: "tenant"})

    async def served(scope, receive, send):
        if scope["type"] == "http":
            await guard(scope, receive, send)
        else:
            event = await receive()
            await send({"type": event["type"] + ".complete"})
            event = await receive()
            await send({"type": event["type"] + ".complete"})

    with socket.socket() as reserved:
        reserved.bind(("127.0.0.1", 0))
        port = reserved.getsockname()[1]
    config = Config()
    config.bind = [f"127.0.0.1:{port}"]
    config.certfile = str(pki.server_cert)
    config.keyfile = str(pki.server_key)
    config.ca_certs = str(pki.root_file)
    config.verify_mode = ssl.CERT_REQUIRED
    config.alpn_protocols = ["h2"]
    stopped = asyncio.Event()
    serving = asyncio.create_task(serve(with_anycorn_connection_state(served), config, shutdown_trigger=stopped.wait))
    try:
        async with httpx2.AsyncClient(
            verify=_client_context(pki), http2=True, trust_env=False, timeout=5,
        ) as client:
            url = f"https://localhost:{port}/mcp"
            for attempt in range(50):
                try:
                    first = await client.get(url)
                    break
                except httpx2.ConnectError:
                    if attempt == 49:
                        raise
                    await asyncio.sleep(0.05)
            assert first.http_version == "HTTP/2" and first.status_code == 200
            assert await guard.on_revocation([subject]) == seen
            for result in await asyncio.gather(client.get(url), client.get(url)):
                assert result.http_version == "HTTP/2" and result.status_code == 403
                assert result.json()["reason"] == "connection_revoked"
                assert "connection" not in result.headers
            assert len(seen) == 1
            assert guard.checks == 1
    finally:
        stopped.set()
        await asyncio.wait_for(serving, timeout=10)


def test_independent_go_peer_chain_verification_uses_pinned_bundle(tmp_path: Path):
    from cryptography.hazmat.primitives.serialization import Encoding

    pki = Pki(tmp_path)
    certificate = x509.load_pem_x509_certificate(pki.client_cert.read_bytes())
    verifier = SpiffeX509SvidVerifier(
        trust_bundle_pem=pki.root_pem,
        trust_domain=TRUST_DOMAIN,
        allowed_spiffe_ids=(SPIFFE_ID,),
    )

    verified = verifier.verify_peer_certificate_chain_der((certificate.public_bytes(Encoding.DER),))

    assert verified.spiffe_id.value == SPIFFE_ID
    assert verified.sha256_fingerprint == certificate.fingerprint(hashes.SHA256()).hex()


def test_independent_go_peer_chain_verification_rejects_crl_revoked_certificate(tmp_path: Path):
    from cryptography.hazmat.primitives.serialization import Encoding

    pki = Pki(tmp_path)
    certificate = x509.load_pem_x509_certificate(pki.client_cert.read_bytes())
    now = datetime.now(UTC)
    revoked = (
        x509.RevokedCertificateBuilder()
        .serial_number(certificate.serial_number)
        .revocation_date((now - timedelta(minutes=1)).replace(tzinfo=None))
        .build()
    )
    crl = (
        x509.CertificateRevocationListBuilder()
        .issuer_name(pki.root.subject)
        .last_update((now - timedelta(minutes=1)).replace(tzinfo=None))
        .next_update((now + timedelta(hours=1)).replace(tzinfo=None))
        .add_revoked_certificate(revoked)
        .add_extension(x509.CRLNumber(1), critical=False)
        .add_extension(
            x509.AuthorityKeyIdentifier.from_issuer_public_key(pki.root_key.public_key()),
            critical=False,
        )
        .sign(pki.root_key, hashes.SHA256())
    )
    verifier = SpiffeX509SvidVerifier(
        trust_bundle_pem=pki.root_pem,
        trust_domain=TRUST_DOMAIN,
        allowed_spiffe_ids=(SPIFFE_ID,),
        crls=(crl,),
        require_crl=True,
    )

    with pytest.raises(SpiffeX509SvidError, match="revoked"):
        verifier.verify_peer_certificate_chain_der((certificate.public_bytes(Encoding.DER),))
