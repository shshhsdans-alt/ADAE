from __future__ import annotations

import base64
import hashlib
import hmac
import json
from pathlib import Path

import pytest

from ada_ledger.host import ManagedRuntimeASGI
from ada_ledger.pq_tls_observation import (
    PQTLSObservationError,
    PQTLSObservationVerifier,
    VerifiedPQTLSObservation,
)

SECRET = b"pq-transport-bridge-test-key-32-bytes-minimum"
PROXY_ID = "spiffe://example.org/ns/prod/sa/adae-pq-proxy"
PEER_ID = "spiffe://example.org/ns/prod/sa/agent-a"
POLICY_DIGEST = "sha256:" + "a" * 64
NOW_MS = 1_800_000_000_000


def digest(value: bytes) -> str:
    return "sha256:" + hashlib.sha256(value).hexdigest()


def make_claims(
    *,
    body: bytes = b'{"action":"read"}',
    method: str = "POST",
    path: str = "/mcp",
    query: bytes = b"tenant=one",
    issued_at_ms: int = NOW_MS,
    expires_at_ms: int = NOW_MS + 5_000,
    nonce: str = "1" * 64,
    connection_id: str = "2" * 64,
    peer: str = PEER_ID,
    proxy: str = PROXY_ID,
    group: str = "X25519MLKEM768",
    policy_digest: str = POLICY_DIGEST,
    peer_certificate_sha256: str | None = None,
    peer_certificate_chain: list[str] | None = None,
) -> dict[str, object]:
    return {
        "schema_version": "adae-pq-tls-observation/1",
        "issued_at_ms": issued_at_ms,
        "expires_at_ms": expires_at_ms,
        "nonce": nonce,
        "connection_id": connection_id,
        "request_method": method,
        "request_path": path,
        "query_sha256": digest(query),
        "body_sha256": digest(body),
        "proxy_spiffe_id": proxy,
        "peer_spiffe_id": peer,
        "peer_certificate_sha256": peer_certificate_sha256 or ("sha256:" + "b" * 64),
        "peer_certificate_chain": peer_certificate_chain or [base64.urlsafe_b64encode(b"test-certificate-der").rstrip(b"=").decode()],
        "tls_version": "TLSv1.3",
        "negotiated_group": group,
        "policy_digest": policy_digest,
        "observer_attestation": "test-only-placeholder",
    }


def sign_claims(claims: dict[str, object], secret: bytes = SECRET) -> str:
    payload = json.dumps(claims, separators=(",", ":"), ensure_ascii=True).encode()
    encoded = base64.urlsafe_b64encode(payload).rstrip(b"=").decode()
    signing_input = f"v1.{encoded}".encode("ascii")
    signature = hmac.new(secret, signing_input, hashlib.sha256).digest()
    signature_encoded = base64.urlsafe_b64encode(signature).rstrip(b"=").decode()
    return f"v1.{encoded}.{signature_encoded}"


def make_verifier(
    *,
    capacity: int = 100,
    now_ms: int = NOW_MS,
    peer_chain_verifier=None,
    require_peer_chain_verification: bool = False,
) -> PQTLSObservationVerifier:
    return PQTLSObservationVerifier(
        shared_secret=SECRET,
        expected_proxy_spiffe_id=PROXY_ID,
        expected_peer_spiffe_id=PEER_ID,
        expected_policy_digest=POLICY_DIGEST,
        allowed_groups=("X25519MLKEM768",),
        max_age_ms=5_000,
        replay_capacity=capacity,
        clock_ms=lambda: now_ms,
        peer_chain_verifier=peer_chain_verifier,
        require_peer_chain_verification=require_peer_chain_verification,
    )


async def request_receiver(body: bytes, chunk_at: int = 0):
    chunks = [body] if not chunk_at else [body[:chunk_at], body[chunk_at:]]
    messages = [
        {"type": "http.request", "body": chunk, "more_body": index < len(chunks) - 1}
        for index, chunk in enumerate(chunks)
    ]

    async def receive():
        if messages:
            return messages.pop(0)
        return {"type": "http.disconnect"}

    return receive


def make_scope(proof: str, *, body: bytes = b'{"action":"read"}', method: str = "POST", path: str = "/mcp", query: bytes = b"tenant=one"):
    return {
        "type": "http",
        "method": method,
        "path": path,
        "query_string": query,
        "headers": [(b"x-adae-pq-tls-observation", proof.encode("ascii"))],
    }, body


@pytest.mark.asyncio
async def test_verifier_accepts_go_wire_profile_and_replays_buffered_body():
    body = b'{"action":"read"}'
    proof = sign_claims(make_claims(body=body))
    scope, _ = make_scope(proof, body=body)
    receive = await request_receiver(body, chunk_at=7)

    verified, replay_receive = await make_verifier().verify_asgi_request(scope, receive)

    assert isinstance(verified, VerifiedPQTLSObservation)
    assert verified.peer_spiffe_id == PEER_ID
    assert verified.negotiated_group == "X25519MLKEM768"
    assert verified.policy_digest == POLICY_DIGEST
    assert verified.sha256_fingerprint == "b" * 64
    assert verified.spiffe_id.value == PEER_ID
    assert (await replay_receive()) == {"type": "http.request", "body": body, "more_body": False}


@pytest.mark.asyncio
async def test_verifier_rejects_missing_duplicate_and_tampered_proofs():
    verifier = make_verifier()
    proof = sign_claims(make_claims())
    scope, body = make_scope(proof)
    receive = await request_receiver(body)

    with pytest.raises(PQTLSObservationError, match="exactly one"):
        await verifier.verify_asgi_request({**scope, "headers": []}, receive)
    with pytest.raises(PQTLSObservationError, match="exactly one"):
        await verifier.verify_asgi_request({**scope, "headers": scope["headers"] * 2}, receive)

    tampered = proof[:-1] + ("A" if proof[-1] != "A" else "B")
    tampered_scope, tampered_body = make_scope(tampered)
    with pytest.raises(PQTLSObservationError, match="authentication"):
        await verifier.verify_asgi_request(tampered_scope, await request_receiver(tampered_body))


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "claims,scope_overrides,body,expected",
    [
        (make_claims(method="GET"), {}, b'{"action":"read"}', "method"),
        (make_claims(path="/other"), {}, b'{"action":"read"}', "path"),
        (make_claims(query=b"tenant=two"), {}, b'{"action":"read"}', "query binding"),
        (make_claims(body=b"different"), {}, b'{"action":"read"}', "body binding"),
        (make_claims(peer="spiffe://example.org/ns/prod/sa/attacker"), {}, b'{"action":"read"}', "peer identity"),
        (make_claims(proxy="spiffe://example.org/ns/prod/sa/other-proxy"), {}, b'{"action":"read"}', "proxy identity"),
        (make_claims(group="X25519"), {}, b'{"action":"read"}', "PQ transport policy"),
        (make_claims(policy_digest="sha256:" + "c" * 64), {}, b'{"action":"read"}', "unexpected crypto policy"),
    ],
)
async def test_verifier_rejects_request_or_policy_binding_mismatches(claims, scope_overrides, body, expected):
    proof = sign_claims(claims)
    scope, _ = make_scope(proof, body=body)
    scope.update(scope_overrides)
    with pytest.raises(PQTLSObservationError, match=expected):
        await make_verifier().verify_asgi_request(scope, await request_receiver(body))


@pytest.mark.asyncio
async def test_verifier_rejects_stale_future_expired_and_replayed_proofs():
    body = b'{"action":"read"}'
    stale = make_claims(issued_at_ms=NOW_MS - 5_001, expires_at_ms=NOW_MS + 1)
    scope, _ = make_scope(sign_claims(stale), body=body)
    with pytest.raises(PQTLSObservationError, match="stale"):
        await make_verifier().verify_asgi_request(scope, await request_receiver(body))

    future = make_claims(issued_at_ms=NOW_MS + 1_001, expires_at_ms=NOW_MS + 5_000)
    scope, _ = make_scope(sign_claims(future), body=body)
    with pytest.raises(PQTLSObservationError, match="future"):
        await make_verifier().verify_asgi_request(scope, await request_receiver(body))

    expired = make_claims(issued_at_ms=NOW_MS - 5_000, expires_at_ms=NOW_MS)
    scope, _ = make_scope(sign_claims(expired), body=body)
    with pytest.raises(PQTLSObservationError, match="expired"):
        await make_verifier().verify_asgi_request(scope, await request_receiver(body))

    verifier = make_verifier()
    replay_proof = sign_claims(make_claims(nonce="3" * 64))
    scope, _ = make_scope(replay_proof, body=body)
    await verifier.verify_asgi_request(scope, await request_receiver(body))
    with pytest.raises(PQTLSObservationError, match="already been used"):
        await verifier.verify_asgi_request(scope, await request_receiver(body))


@pytest.mark.asyncio
async def test_verifier_rechecks_proof_expiry_after_body_buffering_before_nonce_admission():
    body = b'{"action":"read"}'
    nonce = "8" * 64
    proof = sign_claims(make_claims(nonce=nonce))
    scope, _ = make_scope(proof, body=body)
    clock = [NOW_MS]
    verifier = PQTLSObservationVerifier(
        shared_secret=SECRET,
        expected_proxy_spiffe_id=PROXY_ID,
        expected_peer_spiffe_id=PEER_ID,
        expected_policy_digest=POLICY_DIGEST,
        allowed_groups=("X25519MLKEM768",),
        max_age_ms=5_000,
        clock_ms=lambda: clock[0],
    )

    async def delayed_receive():
        clock[0] = NOW_MS + 5_000
        return {"type": "http.request", "body": body, "more_body": False}

    with pytest.raises(PQTLSObservationError, match="expired before transport admission"):
        await verifier.verify_asgi_request(scope, delayed_receive)

    assert nonce not in verifier._seen_nonces


@pytest.mark.asyncio
async def test_verifier_fails_closed_when_replay_cache_is_full_or_body_is_too_large():
    verifier = make_verifier(capacity=1)
    body = b'{"action":"read"}'
    proof = sign_claims(make_claims(nonce="4" * 64))
    scope, _ = make_scope(proof, body=body)
    await verifier.verify_asgi_request(scope, await request_receiver(body))

    second_proof = sign_claims(make_claims(nonce="5" * 64))
    second_scope, _ = make_scope(second_proof, body=body)
    with pytest.raises(PQTLSObservationError, match="cache is full"):
        await verifier.verify_asgi_request(second_scope, await request_receiver(body))

    limited = PQTLSObservationVerifier(
        shared_secret=SECRET,
        expected_proxy_spiffe_id=PROXY_ID,
        expected_peer_spiffe_id=PEER_ID,
        expected_policy_digest=POLICY_DIGEST,
        max_body_bytes=4,
        clock_ms=lambda: NOW_MS,
    )
    large_body = b"larger"
    large_proof = sign_claims(make_claims(body=large_body, nonce="6" * 64))
    large_scope, _ = make_scope(large_proof, body=large_body)
    with pytest.raises(PQTLSObservationError, match="body exceeds"):
        await limited.verify_asgi_request(large_scope, await request_receiver(large_body))


@pytest.mark.asyncio
async def test_managed_host_requires_proof_and_attaches_verified_peer_state(tmp_path):
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization

    from ada_ledger.x509_svid import SpiffeX509SvidVerifier
    from tests.test_x509_svid import Pki

    pki = Pki(tmp_path / "pki", client_id=PEER_ID)
    certificate = x509.load_pem_x509_certificate(pki.client_cert.read_bytes())
    certificate_der = certificate.public_bytes(serialization.Encoding.DER)
    peer_chain_verifier = SpiffeX509SvidVerifier(
        trust_bundle_pem=pki.root_pem,
        trust_domain="example.org",
        allowed_spiffe_ids=(PEER_ID,),
    )
    body = b'{"action":"read"}'
    proof = sign_claims(make_claims(
        body=body,
        nonce="7" * 64,
        peer_certificate_sha256="sha256:" + certificate.fingerprint(hashes.SHA256()).hex(),
        peer_certificate_chain=[
            base64.urlsafe_b64encode(certificate_der).rstrip(b"=").decode(),
            base64.urlsafe_b64encode(pki.root.public_bytes(serialization.Encoding.DER)).rstrip(b"=").decode(),
        ],
    ))
    scope, _ = make_scope(proof, body=body)
    scope.update({
        "asgi": {"version": "3.0"},
        "http_version": "1.1",
        "scheme": "http",
        "raw_path": b"/mcp",
        "server": None,
        "client": None,
        "state": {},
        "extensions": {},
    })
    seen: dict[str, object] = {}

    class Runtime:
        async def app(self, received_scope, receive, send):
            seen.update(received_scope["state"])
            message = await receive()
            seen["body"] = message["body"]
            await send({"type": "http.response.start", "status": 200, "headers": []})
            await send({"type": "http.response.body", "body": b"ok"})

    runtime = Runtime()
    app = ManagedRuntimeASGI(
        lambda: runtime,
        pq_tls_observation_verifier=make_verifier(
            peer_chain_verifier=peer_chain_verifier,
            require_peer_chain_verification=True,
        ),
        require_pq_tls_observation=True,
    )
    app._runtime = runtime
    sent = []

    async def send(message):
        sent.append(message)

    await app(scope, await request_receiver(body), send)

    assert sent[0]["status"] == 200
    assert seen["adae_transport_connection_id"] == "2" * 64
    assert isinstance(seen["adae_verified_transport_peer"], VerifiedPQTLSObservation)
    assert seen["body"] == body


@pytest.mark.asyncio
async def test_managed_host_rejects_direct_or_unproved_requests_when_proxy_is_required(tmp_path):
    from ada_ledger.x509_svid import SpiffeX509SvidVerifier
    from tests.test_x509_svid import Pki

    pki = Pki(tmp_path / "pki", client_id=PEER_ID)
    peer_chain_verifier = SpiffeX509SvidVerifier(
        trust_bundle_pem=pki.root_pem,
        trust_domain="example.org",
        allowed_spiffe_ids=(PEER_ID,),
    )

    class Runtime:
        async def app(self, scope, receive, send):
            pytest.fail("request without trusted transport proof reached the runtime")

    app = ManagedRuntimeASGI(
        lambda: Runtime(),
        pq_tls_observation_verifier=make_verifier(
            peer_chain_verifier=peer_chain_verifier,
            require_peer_chain_verification=True,
        ),
        require_pq_tls_observation=True,
    )
    app._runtime = Runtime()
    sent = []

    async def receive():
        return {"type": "http.request", "body": b"", "more_body": False}

    async def send(message):
        sent.append(message)

    await app({"type": "http", "path": "/mcp", "method": "POST", "headers": [], "state": {}}, receive, send)
    assert sent[0]["status"] == 403
    websocket_sent = []

    async def websocket_send(message):
        websocket_sent.append(message)

    await app({"type": "websocket", "path": "/mcp", "headers": [], "state": {}}, receive, websocket_send)
    assert websocket_sent == [{
        "type": "websocket.close",
        "code": 1008,
        "reason": "PQ TLS bridge supports HTTP requests only",
    }]


def test_environment_config_requires_pinned_peer_bundle_and_builds_independent_verifier(tmp_path: Path, monkeypatch):
    from tests.test_x509_svid import SPIFFE_ID, TRUST_DOMAIN, Pki

    pki = Pki(tmp_path / "pki")
    secret_path = tmp_path / "bridge.secret"
    secret_path.write_bytes(SECRET)
    secret_path.chmod(0o600)
    trust_path = tmp_path / "trust-bundle.pem"
    trust_path.write_bytes(pki.root_pem)
    trust_path.chmod(0o600)
    env = {
        "ADAE_PQ_TLS_SHARED_SECRET_FILE": str(secret_path),
        "ADAE_PQ_TLS_ALLOW_HMAC_ONLY": "true",
        "ADAE_PQ_TLS_PROXY_SPIFFE_ID": PROXY_ID,
        "ADAE_PQ_TLS_PEER_SPIFFE_ID": SPIFFE_ID,
        "ADAE_PQ_TLS_POLICY_DIGEST": POLICY_DIGEST,
        "ADAE_PQ_TLS_PEER_TRUST_BUNDLE_FILE": str(trust_path),
        "ADAE_PQ_TLS_ALLOWED_GROUPS": "X25519MLKEM768",
        "ADAE_PQ_TLS_REQUIRE_PEER_CRL": "false",
    }
    for name in ("ADAE_SPIFFE_X509_CRL_STATE_FILE", "ADAE_SPIFFE_X509_CRL_STATE_DATABASE_URL"):
        monkeypatch.delenv(name, raising=False)

    default_crl_env = dict(env)
    default_crl_env.pop("ADAE_PQ_TLS_REQUIRE_PEER_CRL")
    with pytest.raises(ValueError, match="requires ADAE_PQ_TLS_PEER_CRL_FILE"):
        PQTLSObservationVerifier.from_env(default_crl_env)

    verifier = PQTLSObservationVerifier.from_env(env)

    secret_path.chmod(0o700)
    with pytest.raises(ValueError, match="mode 0400 or 0600"):
        PQTLSObservationVerifier.from_env(env)
    secret_path.chmod(0o400)
    assert PQTLSObservationVerifier.from_env(env)._require_peer_chain_verification is True

    assert verifier._require_peer_chain_verification is True
    assert verifier._peer_chain_verifier is not None
    assert verifier._peer_chain_verifier.trust_domain == TRUST_DOMAIN
    assert verifier._peer_chain_verifier.allowed_spiffe_ids == frozenset((SPIFFE_ID,))


def test_environment_config_rejects_required_crl_without_current_crl_file(tmp_path: Path):
    from tests.test_x509_svid import SPIFFE_ID, Pki

    pki = Pki(tmp_path / "pki")
    secret_path = tmp_path / "bridge.secret"
    secret_path.write_bytes(SECRET)
    secret_path.chmod(0o600)
    trust_path = tmp_path / "trust-bundle.pem"
    trust_path.write_bytes(pki.root_pem)
    trust_path.chmod(0o600)
    env = {
        "ADAE_PQ_TLS_SHARED_SECRET_FILE": str(secret_path),
        "ADAE_PQ_TLS_ALLOW_HMAC_ONLY": "true",
        "ADAE_PQ_TLS_PROXY_SPIFFE_ID": PROXY_ID,
        "ADAE_PQ_TLS_PEER_SPIFFE_ID": SPIFFE_ID,
        "ADAE_PQ_TLS_POLICY_DIGEST": POLICY_DIGEST,
        "ADAE_PQ_TLS_PEER_TRUST_BUNDLE_FILE": str(trust_path),
        "ADAE_PQ_TLS_REQUIRE_PEER_CRL": "true",
    }

    with pytest.raises(ValueError, match="requires ADAE_PQ_TLS_PEER_CRL_FILE"):
        PQTLSObservationVerifier.from_env(env)

    from datetime import UTC, datetime, timedelta

    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization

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
    crl_path = tmp_path / "current.crl.pem"
    crl_path.write_bytes(crl.public_bytes(serialization.Encoding.PEM))
    crl_path.chmod(0o600)
    env["ADAE_PQ_TLS_PEER_CRL_FILE"] = str(crl_path)
    with pytest.raises(ValueError, match="persistent CRL-number state backend"):
        PQTLSObservationVerifier.from_env(env)

    state_directory = tmp_path / "state"
    state_directory.mkdir(mode=0o700)
    env["ADAE_SPIFFE_X509_CRL_STATE_FILE"] = str(state_directory / "crl-state.json")
    verifier = PQTLSObservationVerifier.from_env(env)
    assert verifier._peer_chain_verifier is not None


@pytest.mark.asyncio
async def test_observation_verifier_rebuilds_peer_chain_and_checks_crl_revocation(tmp_path):
    from datetime import UTC, datetime, timedelta

    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization

    from ada_ledger.x509_crl import X509CrlVerifier
    from ada_ledger.x509_svid import SpiffeX509SvidVerifier
    from tests.test_x509_svid import Pki

    pki = Pki(tmp_path / "pki", client_id=PEER_ID)
    certificate = x509.load_pem_x509_certificate(pki.client_cert.read_bytes())
    certificate_der = certificate.public_bytes(serialization.Encoding.DER)
    root_der = pki.root.public_bytes(serialization.Encoding.DER)
    chain_encoded = [
        base64.urlsafe_b64encode(certificate_der).rstrip(b"=").decode(),
        base64.urlsafe_b64encode(root_der).rstrip(b"=").decode(),
    ]
    peer_verifier = SpiffeX509SvidVerifier(
        trust_bundle_pem=pki.root_pem,
        trust_domain="example.org",
        allowed_spiffe_ids=(PEER_ID,),
    )
    verifier = PQTLSObservationVerifier(
        shared_secret=SECRET,
        expected_proxy_spiffe_id=PROXY_ID,
        expected_peer_spiffe_id=PEER_ID,
        expected_policy_digest=POLICY_DIGEST,
        peer_chain_verifier=peer_verifier,
        require_peer_chain_verification=True,
        clock_ms=lambda: NOW_MS,
    )
    claims = make_claims(
        body=b'{"action":"read"}',
        peer_certificate_sha256=digest(certificate_der),
        peer_certificate_chain=chain_encoded,
    )
    proof = sign_claims(claims)
    scope, body = make_scope(proof)
    observed, _ = await verifier.verify_asgi_request(scope, await request_receiver(body))
    assert observed.peer_spiffe_id == PEER_ID

    now = datetime.now(UTC)
    revoked_entry = (
        x509.RevokedCertificateBuilder()
        .serial_number(certificate.serial_number)
        .revocation_date((now - timedelta(minutes=1)).replace(tzinfo=None))
        .build()
    )
    revoked_crl = (
        x509.CertificateRevocationListBuilder()
        .issuer_name(pki.root.subject)
        .last_update((now - timedelta(minutes=1)).replace(tzinfo=None))
        .next_update((now + timedelta(hours=1)).replace(tzinfo=None))
        .add_revoked_certificate(revoked_entry)
        .add_extension(x509.CRLNumber(1), critical=False)
        .add_extension(
            x509.AuthorityKeyIdentifier.from_issuer_public_key(pki.root_key.public_key()),
            critical=False,
        )
        .sign(pki.root_key, hashes.SHA256())
    )
    revoked_verifier = SpiffeX509SvidVerifier(
        trust_bundle_pem=pki.root_pem,
        trust_domain="example.org",
        allowed_spiffe_ids=(PEER_ID,),
        crls=(revoked_crl,),
        require_crl=True,
        crl_verifier=X509CrlVerifier(),
    )
    revoked_observation_verifier = PQTLSObservationVerifier(
        shared_secret=SECRET,
        expected_proxy_spiffe_id=PROXY_ID,
        expected_peer_spiffe_id=PEER_ID,
        expected_policy_digest=POLICY_DIGEST,
        peer_chain_verifier=revoked_verifier,
        require_peer_chain_verification=True,
        clock_ms=lambda: NOW_MS,
    )
    with pytest.raises(PQTLSObservationError, match="chain or CRL validation failed"):
        await revoked_observation_verifier.verify_asgi_request(scope, await request_receiver(body))


def test_managed_host_refuses_pq_observations_without_independent_chain_verification():
    from ada_ledger.host import ManagedRuntimeASGI

    with pytest.raises(ValueError, match="independently verifying SPIFFE peer-chain verifier"):
        ManagedRuntimeASGI(
            lambda: object(),
            pq_tls_observation_verifier=make_verifier(),
            require_pq_tls_observation=True,
        )


@pytest.mark.asyncio
async def test_signed_observer_attestation_is_verified_and_consumed_durably(tmp_path):
    import time
    from datetime import UTC, datetime, timedelta

    from cryptography import x509
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric.mldsa import MLDSA65PrivateKey

    from ada_ledger.canonical_json import canonicalize_json
    from ada_ledger.crypto_policy import (
        JWS_TYPE,
        CryptoPolicyVerifier,
        TrustedCryptoPolicyKey,
        TrustedTransportObserverKey,
    )
    from ada_ledger.x509_svid import SpiffeX509SvidVerifier
    from tests.test_x509_svid import Pki

    now_ms = int(time.time_ns() // 1_000_000)
    now = datetime.fromtimestamp(now_ms / 1000, UTC)
    issued = (now - timedelta(minutes=1)).replace(microsecond=0)
    policy_expiry = (now + timedelta(days=1)).replace(microsecond=0)
    stamp = lambda value: value.isoformat(timespec="seconds").replace("+00:00", "Z")

    policy_private = MLDSA65PrivateKey.generate()
    policy_kid = "pqtls-policy-test"
    policy_issuer = "urn:adae:crypto-policy-authority:pqtls-test"
    tenant_id = "adae-pqtls-tenant-test"
    policy_payload = {
        "schema_version": "adae-crypto-policy/1",
        "policy_id": "pqtls-end-to-end-test",
        "issuer": policy_issuer,
        "tenant_id": tenant_id,
        "target_spiffe_id": PEER_ID,
        "epoch": 1,
        "issued_at": stamp(issued),
        "not_before": stamp(issued),
        "expires_at": stamp(policy_expiry),
        "parent_policy_digest": None,
        "purposes": {
            "tls_key_establishment": {
                "allowed_groups": ["X25519MLKEM768"],
                "allow_classical_fallback": False,
            },
            "delegation_signature": {
                "required_algorithms": ["ML-DSA-65"],
                "allowed_algorithms": ["ML-DSA-65"],
                "legacy_allowed_until": None,
            },
            "revocation_signature": {
                "required_algorithms": ["ML-DSA-65"],
                "allowed_algorithms": ["ML-DSA-65"],
                "legacy_allowed_until": None,
            },
            "evidence_signature": {
                "required_algorithms": ["ML-DSA-65"],
                "allowed_algorithms": ["ML-DSA-65"],
                "legacy_allowed_until": None,
            },
        },
    }
    policy_header = {
        "alg": "ML-DSA-65",
        "kid": policy_kid,
        "typ": JWS_TYPE,
    }
    policy_protected = base64.urlsafe_b64encode(canonicalize_json(policy_header)).rstrip(b"=").decode()
    policy_body = base64.urlsafe_b64encode(canonicalize_json(policy_payload)).rstrip(b"=").decode()
    policy_input = f"{policy_protected}.{policy_body}".encode("ascii")
    policy_token = f"{policy_protected}.{policy_body}.{base64.urlsafe_b64encode(policy_private.sign(policy_input, context=b'')).rstrip(b'=').decode()}"
    trusted_policy_key = TrustedCryptoPolicyKey(
        kid=policy_kid,
        algorithm="ML-DSA-65",
        issuer=policy_issuer,
        public_key_bytes=policy_private.public_key().public_bytes_raw(),
        not_before=issued - timedelta(minutes=1),
        not_after=policy_expiry,
    )
    verified_policy = CryptoPolicyVerifier({policy_kid: trusted_policy_key}).verify(
        policy_token,
        expected_tenant_id=tenant_id,
        expected_target_spiffe_id=PEER_ID,
        minimum_epoch=1,
        now=now,
    )

    pki = Pki(tmp_path / "pki", client_id=PEER_ID)
    certificate = x509.load_pem_x509_certificate(pki.client_cert.read_bytes())
    certificate_der = certificate.public_bytes(serialization.Encoding.DER)
    root_der = pki.root.public_bytes(serialization.Encoding.DER)
    chain_encoded = [
        base64.urlsafe_b64encode(certificate_der).rstrip(b"=").decode(),
        base64.urlsafe_b64encode(root_der).rstrip(b"=").decode(),
    ]
    peer_chain_verifier = SpiffeX509SvidVerifier(
        trust_bundle_pem=pki.root_pem,
        trust_domain="example.org",
        allowed_spiffe_ids=(PEER_ID,),
    )

    body = b'{"action":"read"}'
    query = b"tenant=one"
    content_type = "application/json"
    request_document = {
        "profile": "adae-transport-request-binding/1",
        "method": "POST",
        "path": "/mcp",
        "query_sha256": digest(query),
        "body_sha256": digest(body),
        "content_type": content_type,
    }
    request_digest = digest(canonicalize_json(request_document))
    observer_private = MLDSA65PrivateKey.generate()
    observer_kid = "pqtls-observer-test"
    observer_key = TrustedTransportObserverKey(
        kid=observer_kid,
        tenant_id=tenant_id,
        algorithm="ML-DSA-65",
        public_key_bytes=observer_private.public_key().public_bytes_raw(),
        not_before=issued,
        not_after=policy_expiry,
    )
    connection_id = "2" * 64
    nonce = "1" * 64
    observed_at = int(now.timestamp())
    attestation_payload = {
        "profile": "adae-transport-observer-attestation/1",
        "observer_kid": observer_kid,
        "tenant_id": tenant_id,
        "policy_id": verified_policy.policy_id,
        "policy_epoch": verified_policy.epoch,
        "policy_digest": verified_policy.policy_digest,
        "transport_connection_id": connection_id,
        "request_nonce": nonce,
        "request_digest": request_digest,
        "peer_spiffe_id": PEER_ID,
        "peer_certificate_sha256": digest(certificate_der),
        "tls_version": "TLSv1.3",
        "negotiated_group": "X25519MLKEM768",
        "observed_at": observed_at,
        "expires_at": observed_at + 5,
    }
    observer_header = {
        "alg": "ML-DSA-65",
        "kid": observer_kid,
        "typ": "application/adae-transport-observer+jws",
    }
    observer_protected = base64.urlsafe_b64encode(canonicalize_json(observer_header)).rstrip(b"=").decode()
    observer_body = base64.urlsafe_b64encode(canonicalize_json(attestation_payload)).rstrip(b"=").decode()
    observer_input = f"{observer_protected}.{observer_body}".encode("ascii")
    observer_token = (
        f"{observer_protected}.{observer_body}."
        f"{base64.urlsafe_b64encode(observer_private.sign(observer_input, context=b'')).rstrip(b'=').decode()}"
    )

    verifier = PQTLSObservationVerifier(
        shared_secret=SECRET,
        expected_proxy_spiffe_id=PROXY_ID,
        expected_peer_spiffe_id=PEER_ID,
        expected_policy_digest=verified_policy.policy_digest,
        allowed_groups=("X25519MLKEM768",),
        max_age_ms=5_000,
        clock_ms=lambda: now_ms,
        peer_chain_verifier=peer_chain_verifier,
        require_peer_chain_verification=True,
        verified_crypto_policy=verified_policy,
        policy_signer_key_id=policy_kid,
        policy_signer_algorithm="ML-DSA-65",
        policy_signer_public_key_bytes=policy_private.public_key().public_bytes_raw(),
        trusted_observer_keys={observer_kid: observer_key},
        require_signed_attestation=True,
        require_persistent_replay=True,
    )
    claims = make_claims(
        body=body,
        query=query,
        nonce=nonce,
        connection_id=connection_id,
        issued_at_ms=now_ms,
        expires_at_ms=now_ms + 5_000,
        policy_digest=verified_policy.policy_digest,
        peer_certificate_sha256=digest(certificate_der),
        peer_certificate_chain=chain_encoded,
    )
    claims["observer_attestation"] = observer_token
    proof = sign_claims(claims)
    scope, _ = make_scope(proof, body=body, query=query)
    scope["headers"].append((b"content-type", content_type.encode()))
    called = []

    async def consume(**kwargs):
        called.append(kwargs)
        return True

    observed, replay_receive = await verifier.verify_asgi_request(
        scope,
        await request_receiver(body),
        nonce_consumer=consume,
    )

    assert observed.observer_attestation is not None
    assert observed.observer_attestation.observer_kid == observer_kid
    assert observed.observer_attestation.request_digest == request_digest
    assert called[0]["tenant_id"] == tenant_id
    assert called[0]["observer_kid"] == observer_kid
    assert called[0]["nonce"] == nonce
    assert called[0]["policy_epoch"] == verified_policy.epoch
    assert called[0]["policy_digest"] == verified_policy.policy_digest
    assert called[0]["policy_signer_key_id"] == policy_kid
    assert called[0]["policy_signer_algorithm"] == "ML-DSA-65"
    assert called[0]["policy_signer_public_key_bytes"] == policy_private.public_key().public_bytes_raw()
    assert called[0]["observer_key_sha256"] == hashlib.sha256(observer_private.public_key().public_bytes_raw()).hexdigest()
    replayed = await replay_receive()
    assert replayed["body"] == body
