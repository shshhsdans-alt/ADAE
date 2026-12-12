from __future__ import annotations

import base64
import copy
import hashlib
import json
from datetime import UTC, datetime, timedelta
from pathlib import Path

import pytest
from cryptography.hazmat.primitives.asymmetric.mldsa import MLDSA65PrivateKey

from ada_ledger.canonical_json import canonicalize_json
from ada_ledger.crypto_policy import (
    JWS_TYPE,
    CryptoPolicyDenied,
    CryptoPolicySignatureError,
    CryptoPolicyValidationError,
    CryptoPolicyVerifier,
    TrustedCryptoPolicyKey,
    VerifiedCryptoPolicy,
    check_signature_algorithms,
    check_tls_negotiation,
    crypto_policy_signing_kid,
)

NOW = datetime(2026, 12, 9, 6, 0, tzinfo=UTC)
ISSUER = "urn:adae:crypto-policy-authority:test"
TENANT = "tenant-a"
TARGET = "spiffe://example.org/ns/prod/sa/payment-agent"
KID = "test-pq-policy-key-1"


def _b64url(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def _jws(payload: dict, private_key, *, alg: str = "ML-DSA-65", kid: str = KID, header: dict | None = None) -> str:
    protected = {"alg": alg, "kid": kid, "typ": JWS_TYPE}
    if header:
        protected.update(header)
    protected_segment = _b64url(canonicalize_json(protected))
    payload_segment = _b64url(canonicalize_json(payload))
    signing_input = f"{protected_segment}.{payload_segment}".encode("ascii")
    signature = private_key.sign(signing_input, context=b"")
    return f"{protected_segment}.{payload_segment}.{_b64url(signature)}"


def _raw_jws(payload_bytes: bytes, private_key, *, header_bytes: bytes | None = None) -> str:
    protected = header_bytes or canonicalize_json({"alg": "ML-DSA-65", "kid": KID, "typ": JWS_TYPE})
    protected_segment = _b64url(protected)
    payload_segment = _b64url(payload_bytes)
    signing_input = f"{protected_segment}.{payload_segment}".encode("ascii")
    signature = private_key.sign(signing_input, context=b"")
    return f"{protected_segment}.{payload_segment}.{_b64url(signature)}"


def _purpose() -> dict:
    return {
        "required_algorithms": ["ML-DSA-65"],
        "allowed_algorithms": ["ML-DSA-65"],
        "legacy_allowed_until": None,
    }


def _policy(**overrides) -> dict:
    payload = {
        "schema_version": "adae-crypto-policy/1",
        "policy_id": "prod-crypto-policy",
        "issuer": ISSUER,
        "tenant_id": TENANT,
        "target_spiffe_id": TARGET,
        "epoch": 1,
        "issued_at": "2026-12-09T05:59:00Z",
        "not_before": "2026-12-09T05:59:00Z",
        "expires_at": "2026-12-11T05:59:00Z",
        "parent_policy_digest": None,
        "purposes": {
            "tls_key_establishment": {
                "allowed_groups": ["X25519MLKEM768"],
                "allow_classical_fallback": False,
            },
            "delegation_signature": _purpose(),
            "revocation_signature": _purpose(),
            "evidence_signature": _purpose(),
        },
    }
    for key, value in overrides.items():
        payload[key] = value
    return payload


@pytest.fixture()
def authority():
    private_key = MLDSA65PrivateKey.generate()
    public_key_bytes = private_key.public_key().public_bytes_raw()
    trusted_key = TrustedCryptoPolicyKey(
        kid=KID,
        algorithm="ML-DSA-65",
        issuer=ISSUER,
        public_key_bytes=public_key_bytes,
    )
    return private_key, trusted_key


def _verify(token: str, trusted_key: TrustedCryptoPolicyKey, **overrides):
    verifier = CryptoPolicyVerifier({trusted_key.kid: trusted_key})
    arguments = {
        "expected_tenant_id": TENANT,
        "expected_target_spiffe_id": TARGET,
        "minimum_epoch": 1,
        "now": NOW,
    }
    arguments.update(overrides)
    return verifier.verify(token, **arguments)


def test_accepts_ml_dsa_signed_canonical_policy_and_freezes_result(authority):
    private_key, trusted_key = authority
    policy = _policy()
    token = _jws(policy, private_key)

    verified = _verify(token, trusted_key)

    assert verified.epoch == 1
    assert verified.issuer == ISSUER
    assert verified.signing_algorithm == "ML-DSA-65"
    assert verified.policy_digest == "sha256:" + hashlib.sha256(canonicalize_json(policy)).hexdigest()
    with pytest.raises(TypeError):
        verified.purposes["tls_key_establishment"]["allow_classical_fallback"] = True
    with pytest.raises((AttributeError, TypeError)):
        verified.purposes["tls_key_establishment"]["allowed_groups"].append("secp256r1")


def test_rejects_signature_tampering_and_payload_tampering(authority):
    private_key, trusted_key = authority
    token = _jws(_policy(), private_key)
    parts = token.split(".")
    parts[2] = _b64url(b"x" * 3309)
    with pytest.raises(CryptoPolicySignatureError, match="signature is invalid"):
        _verify(".".join(parts), trusted_key)
    parts = token.split(".")
    parts[1] = _b64url(canonicalize_json(_policy(policy_id="tampered")))
    with pytest.raises(CryptoPolicySignatureError, match="signature is invalid"):
        _verify(".".join(parts), trusted_key)


def test_rejects_unknown_kid_revoked_key_and_algorithm_confusion(authority):
    private_key, trusted_key = authority
    token = _jws(_policy(), private_key, kid="attacker-key")
    with pytest.raises(CryptoPolicySignatureError, match="not trusted"):
        _verify(token, trusted_key)

    revoked = TrustedCryptoPolicyKey(
        kid=KID,
        algorithm="ML-DSA-65",
        issuer=ISSUER,
        public_key_bytes=trusted_key.public_key_bytes,
        revoked=True,
    )
    with pytest.raises(CryptoPolicySignatureError, match="revoked"):
        _verify(_jws(_policy(), private_key), revoked)

    with pytest.raises(CryptoPolicySignatureError, match="must use an RFC 9964 ML-DSA"):
        _verify(_jws(_policy(), private_key, alg="EdDSA"), trusted_key)
    with pytest.raises(CryptoPolicySignatureError, match="unsupported members"):
        _verify(_jws(_policy(), private_key, header={"crit": ["b64"]}), trusted_key)

    malformed_alg_header = canonicalize_json({
        "alg": [], "kid": KID, "typ": JWS_TYPE
    })
    with pytest.raises(CryptoPolicySignatureError, match="must use an RFC 9964 ML-DSA"):
        _verify(_raw_jws(canonicalize_json(_policy()), private_key, header_bytes=malformed_alg_header), trusted_key)


def test_rejects_duplicate_or_noncanonical_jws_headers(authority):
    private_key, trusted_key = authority
    duplicate = b'{"alg":"ML-DSA-65","alg":"EdDSA","kid":"test-pq-policy-key-1","typ":"application/adae-crypto-policy+jws"}'
    with pytest.raises(CryptoPolicySignatureError, match="invalid base64url or protected JSON"):
        _verify(_raw_jws(canonicalize_json(_policy()), private_key, header_bytes=duplicate), trusted_key)

    noncanonical = b'{ "alg" : "ML-DSA-65", "kid":"test-pq-policy-key-1", "typ":"application/adae-crypto-policy+jws" }'
    with pytest.raises(CryptoPolicySignatureError, match="protected header must be canonical"):
        _verify(_raw_jws(canonicalize_json(_policy()), private_key, header_bytes=noncanonical), trusted_key)


def test_rejects_duplicate_and_noncanonical_payload_json(authority):
    private_key, trusted_key = authority
    duplicate = b'{"schema_version":"adae-crypto-policy/1","schema_version":"adae-crypto-policy/1"}'
    with pytest.raises(CryptoPolicyValidationError, match="strict canonical JSON"):
        _verify(_raw_jws(duplicate, private_key), trusted_key)

    noncanonical = b'{ "schema_version":"adae-crypto-policy/1" }'
    with pytest.raises(CryptoPolicyValidationError, match="RFC 8785 JCS"):
        _verify(_raw_jws(noncanonical, private_key), trusted_key)


def test_rejects_wrong_tenant_workload_or_untrusted_issuer(authority):
    private_key, trusted_key = authority
    token = _jws(_policy(), private_key)
    with pytest.raises(CryptoPolicyValidationError, match="tenant scope"):
        _verify(token, trusted_key, expected_tenant_id="tenant-b")
    with pytest.raises(CryptoPolicyValidationError, match="SPIFFE target"):
        _verify(token, trusted_key, expected_target_spiffe_id="spiffe://example.org/ns/prod/sa/other")

    payload = _policy(issuer="urn:attacker:issuer")
    with pytest.raises(CryptoPolicyValidationError, match="issuer does not match"):
        _verify(_jws(payload, private_key), trusted_key)


def test_rejects_policy_epoch_rollback_and_bad_parent_digest(authority):
    private_key, trusted_key = authority
    token = _jws(_policy(), private_key)
    with pytest.raises(CryptoPolicyValidationError, match="below the trusted high-water mark"):
        _verify(token, trusted_key, minimum_epoch=2)

    parent = "sha256:" + "a" * 64
    child = _policy(epoch=2, parent_policy_digest=parent)
    token = _jws(child, private_key)
    verified = _verify(token, trusted_key, minimum_epoch=2, expected_parent_digest=parent)
    assert verified.epoch == 2
    with pytest.raises(CryptoPolicyValidationError, match="does not match trusted state"):
        _verify(token, trusted_key, minimum_epoch=2, expected_parent_digest="sha256:" + "b" * 64)
    with pytest.raises(CryptoPolicyValidationError, match="trusted parent digest is required"):
        _verify(token, trusted_key, minimum_epoch=2)


def test_rejects_incomplete_or_unknown_policy_fields(authority):
    private_key, trusted_key = authority
    policy = _policy()
    del policy["purposes"]["evidence_signature"]
    with pytest.raises(CryptoPolicyValidationError, match="every required purpose"):
        _verify(_jws(policy, private_key), trusted_key)

    policy = _policy()
    policy["agent_may_approve"] = True
    with pytest.raises(CryptoPolicyValidationError, match="unsupported top-level fields"):
        _verify(_jws(policy, private_key), trusted_key)


def test_rejects_tls_classical_fallback_and_unknown_group(authority):
    private_key, trusted_key = authority
    policy = _policy()
    policy["purposes"]["tls_key_establishment"]["allow_classical_fallback"] = True
    with pytest.raises(CryptoPolicyValidationError, match="fallback is prohibited"):
        _verify(_jws(policy, private_key), trusted_key)

    policy = _policy()
    policy["purposes"]["tls_key_establishment"]["allowed_groups"] = ["secp256r1"]
    with pytest.raises(CryptoPolicyValidationError, match="RFC 10024 hybrid group"):
        _verify(_jws(policy, private_key), trusted_key)


def test_rejects_missing_pq_signature_requirement_and_invalid_legacy_deadline(authority):
    private_key, trusted_key = authority
    policy = _policy()
    signature_policy = policy["purposes"]["delegation_signature"]
    signature_policy["required_algorithms"] = ["EdDSA"]
    signature_policy["allowed_algorithms"] = ["EdDSA"]
    signature_policy["legacy_allowed_until"] = "2026-12-10T00:00:00Z"
    with pytest.raises(CryptoPolicyValidationError, match="must require one or more PQ"):
        _verify(_jws(policy, private_key), trusted_key)

    policy = _policy()
    signature_policy = policy["purposes"]["delegation_signature"]
    signature_policy["allowed_algorithms"].append("EdDSA")
    signature_policy["legacy_allowed_until"] = "2026-12-12T00:00:00Z"
    with pytest.raises(CryptoPolicyValidationError, match="outlives the policy"):
        _verify(_jws(policy, private_key), trusted_key)


def test_expired_legacy_deadline_only_disables_legacy_for_its_purpose(authority):
    private_key, trusted_key = authority
    policy = _policy()
    policy["purposes"]["delegation_signature"]["allowed_algorithms"].append("EdDSA")
    policy["purposes"]["delegation_signature"]["legacy_allowed_until"] = "2026-12-09T05:59:59Z"
    verified = _verify(_jws(policy, private_key), trusted_key)

    # A PQ-only evidence check remains valid after delegation's legacy window closes.
    check_signature_algorithms(
        verified, purpose="evidence_signature", observed_algorithms=["ML-DSA-65"], now=NOW
    )
    with pytest.raises(CryptoPolicyDenied, match="after its approved transition deadline"):
        check_signature_algorithms(
            verified,
            purpose="delegation_signature",
            observed_algorithms=["ML-DSA-65", "EdDSA"],
            now=NOW,
        )


def test_rejects_expired_not_yet_valid_and_overlong_policies(authority):
    private_key, trusted_key = authority
    policy = _policy(expires_at="2026-12-09T05:59:59Z")
    with pytest.raises(CryptoPolicyValidationError, match="has expired"):
        _verify(_jws(policy, private_key), trusted_key)

    policy = _policy(not_before="2026-12-09T06:01:00Z", issued_at="2026-12-09T06:00:00Z")
    with pytest.raises(CryptoPolicyValidationError, match="not yet valid"):
        _verify(_jws(policy, private_key), trusted_key)

    policy = _policy(expires_at="2027-02-10T05:59:00Z")
    with pytest.raises(CryptoPolicyValidationError, match="lifetime exceeds"):
        _verify(_jws(policy, private_key), trusted_key)


def test_rejects_invalid_signing_key_validity_window(authority):
    private_key, trusted_key = authority
    not_yet_valid = TrustedCryptoPolicyKey(
        kid=KID,
        algorithm="ML-DSA-65",
        issuer=ISSUER,
        public_key_bytes=trusted_key.public_key_bytes,
        not_before=NOW + timedelta(minutes=1),
    )
    with pytest.raises(CryptoPolicySignatureError, match="not yet valid"):
        _verify(_jws(_policy(), private_key), not_yet_valid)

    expired = TrustedCryptoPolicyKey(
        kid=KID,
        algorithm="ML-DSA-65",
        issuer=ISSUER,
        public_key_bytes=trusted_key.public_key_bytes,
        not_after=NOW,
    )
    with pytest.raises(CryptoPolicySignatureError, match="expired"):
        _verify(_jws(_policy(), private_key), expired)


def test_tls_observation_requires_actual_tls13_hybrid_group(authority):
    private_key, trusted_key = authority
    verified = _verify(_jws(_policy(), private_key), trusted_key)

    check_tls_negotiation(verified, tls_version="TLSv1.3", negotiated_group="X25519MLKEM768", now=NOW)
    with pytest.raises(CryptoPolicyDenied, match="not TLS 1.3"):
        check_tls_negotiation(verified, tls_version="TLSv1.2", negotiated_group="X25519MLKEM768", now=NOW)
    with pytest.raises(CryptoPolicyDenied, match="not an allowed PQ/T hybrid"):
        check_tls_negotiation(verified, tls_version="TLSv1.3", negotiated_group="secp256r1", now=NOW)
    with pytest.raises(CryptoPolicyDenied, match="not TLS 1.3"):
        check_tls_negotiation(verified, tls_version=None, negotiated_group=None, now=NOW)
    with pytest.raises(CryptoPolicyDenied, match="not currently valid"):
        check_tls_negotiation(verified, tls_version="TLSv1.3", negotiated_group="X25519MLKEM768", now=NOW + timedelta(days=3))


def test_signature_algorithm_policy_requires_all_pq_signatures_and_expires_legacy(authority):
    private_key, trusted_key = authority
    policy = _policy()
    signature_policy = policy["purposes"]["delegation_signature"]
    signature_policy["allowed_algorithms"].append("EdDSA")
    signature_policy["legacy_allowed_until"] = "2026-12-10T00:00:00Z"
    verified = _verify(_jws(policy, private_key), trusted_key)

    check_signature_algorithms(
        verified,
        purpose="delegation_signature",
        observed_algorithms=["ML-DSA-65", "EdDSA"],
        now=NOW,
    )
    with pytest.raises(CryptoPolicyDenied, match="not currently valid"):
        check_signature_algorithms(
            verified, purpose="delegation_signature", observed_algorithms=["ML-DSA-65"], now=NOW + timedelta(days=3)
        )
    with pytest.raises(CryptoPolicyDenied, match="required PQ signatures are missing"):
        check_signature_algorithms(
            verified, purpose="delegation_signature", observed_algorithms=["EdDSA"], now=NOW
        )
    with pytest.raises(CryptoPolicyDenied, match="not allowed by policy"):
        check_signature_algorithms(
            verified, purpose="delegation_signature", observed_algorithms=["ML-DSA-65", "RS256"], now=NOW
        )
    with pytest.raises(CryptoPolicyDenied, match="after its approved transition deadline"):
        check_signature_algorithms(
            verified,
            purpose="delegation_signature",
            observed_algorithms=["ML-DSA-65", "EdDSA"],
            now=NOW + timedelta(hours=18),
        )


def test_verifier_rejects_bad_jws_structure_and_size_limit(authority):
    _private_key, trusted_key = authority
    with pytest.raises(CryptoPolicySignatureError, match="compact JWS"):
        _verify("a.b", trusted_key)
    with pytest.raises(CryptoPolicySignatureError, match="non-ASCII"):
        _verify("\ud800", trusted_key)

    verifier = CryptoPolicyVerifier({KID: trusted_key}, max_token_bytes=1024)
    with pytest.raises(CryptoPolicySignatureError, match="size limit"):
        verifier.verify(
            "x" * 1025,
            expected_tenant_id=TENANT,
            expected_target_spiffe_id=TARGET,
            minimum_epoch=1,
            now=NOW,
        )


def test_crypto_policy_schema_matches_runtime_accepted_document(authority):
    jsonschema = pytest.importorskip("jsonschema")
    import json
    from pathlib import Path

    schema_path = Path(__file__).resolve().parents[1] / "schemas/crypto-policy-v1.schema.json"
    schema = jsonschema.Draft202012Validator(
        json.loads(schema_path.read_text()), format_checker=jsonschema.FormatChecker()
    )
    policy = _policy()
    assert list(schema.iter_errors(policy)) == []
    private_key, trusted_key = authority
    assert _verify(_jws(policy, private_key), trusted_key).policy_id == policy["policy_id"]

    pathless = copy.deepcopy(policy)
    pathless["target_spiffe_id"] = "spiffe://example.org"
    assert list(schema.iter_errors(pathless)) == []
    assert _verify(
        _jws(pathless, private_key), trusted_key, expected_target_spiffe_id="spiffe://example.org"
    ).target_spiffe_id == "spiffe://example.org"

    oversized_epoch = copy.deepcopy(policy)
    oversized_epoch["epoch"] = 9_007_199_254_740_992
    assert list(schema.iter_errors(oversized_epoch))
    with pytest.raises(CryptoPolicyValidationError, match="exactly representable"):
        _verify(_jws(oversized_epoch, private_key), trusted_key)

    invalid = copy.deepcopy(policy)
    invalid["purposes"]["tls_key_establishment"]["allowed_groups"] = ["secp256r1"]
    assert list(schema.iter_errors(invalid))


@pytest.mark.asyncio
async def test_postgres_trust_key_registration_rejects_revoked_keys_before_database_io(authority):
    from ada_ledger.postgres import PostgresLedger

    _, trusted_key = authority
    revoked_key = TrustedCryptoPolicyKey(
        kid=trusted_key.kid,
        algorithm=trusted_key.algorithm,
        issuer=trusted_key.issuer,
        public_key_bytes=trusted_key.public_key_bytes,
        revoked=True,
    )
    ledger = PostgresLedger(
        "postgresql://unused.invalid/adae",
        pool_factory=lambda *args, **kwargs: None,
    )
    with pytest.raises(CryptoPolicyValidationError, match="revoked policy keys"):
        await ledger.register_crypto_policy_trust_key(
            tenant_id="12345678-1234-5678-1234-567812345678",
            trusted_key=revoked_key,
        )


def test_crypto_policy_signing_kid_is_only_extracted_from_a_canonical_valid_header(authority):
    private_key, _ = authority
    token = _jws(_policy(), private_key)
    assert crypto_policy_signing_kid(token) == KID
    malformed = _b64url(canonicalize_json({"alg": "ML-DSA-65", "kid": {"nested": []}, "typ": JWS_TYPE}))
    with pytest.raises(CryptoPolicySignatureError, match="kid is invalid"):
        crypto_policy_signing_kid(".".join((malformed, token.split(".")[1], token.split(".")[2])))


def test_rejects_malformed_timestamps_and_invalid_trust_key_configuration(authority):
    private_key, trusted_key = authority
    for invalid_timestamp in ("2026-12-09T06:00Z", "2026-12-09 06:00:00Z", "2026-12-09T06:00:00+00:00"):
        policy = _policy(issued_at=invalid_timestamp)
        with pytest.raises(CryptoPolicyValidationError, match="RFC 3339 UTC timestamp"):
            _verify(_jws(policy, private_key), trusted_key)

    with pytest.raises(CryptoPolicyValidationError, match="ML-DSA algorithm"):
        TrustedCryptoPolicyKey(kid=KID, algorithm=[], issuer=ISSUER, public_key_bytes=trusted_key.public_key_bytes)
    with pytest.raises(CryptoPolicyValidationError, match="validity timestamps"):
        TrustedCryptoPolicyKey(kid=KID, algorithm="ML-DSA-65", issuer=ISSUER, public_key_bytes=trusted_key.public_key_bytes, not_before="now")
    with pytest.raises(CryptoPolicyValidationError, match="positive timedelta"):
        CryptoPolicyVerifier({KID: trusted_key}, max_policy_lifetime=0)


def test_signature_policy_rejects_non_string_purpose(authority):
    private_key, trusted_key = authority
    verified = _verify(_jws(_policy(), private_key), trusted_key)
    with pytest.raises(CryptoPolicyDenied, match="unknown signature purpose"):
        check_signature_algorithms(verified, purpose=[], observed_algorithms=["ML-DSA-65"], now=NOW)


def test_python_verifies_shared_cross_language_ml_dsa_vector():
    vector_path = Path(__file__).resolve().parents[1] / "interop/go/testdata/crypto_policy_v1.json"
    vector = json.loads(vector_path.read_text())
    public_key = base64.urlsafe_b64decode(
        vector["public_key_b64u"] + "=" * ((4 - len(vector["public_key_b64u"]) % 4) % 4)
    )
    trusted_key = TrustedCryptoPolicyKey(
        kid=vector["kid"],
        algorithm=vector["algorithm"],
        issuer=vector["issuer"],
        public_key_bytes=public_key,
    )
    verifier = CryptoPolicyVerifier({trusted_key.kid: trusted_key})
    verified = verifier.verify(
        vector["compact_jws"],
        expected_tenant_id=vector["tenant_id"],
        expected_target_spiffe_id=vector["target_spiffe_id"],
        minimum_epoch=vector["minimum_epoch"],
        now=datetime.fromisoformat(vector["now"]),
    )
    assert verified.policy_id == "interop-ml-dsa-65-vector"
    assert verified.signing_algorithm == "ML-DSA-65"


def test_python_verifies_go_generated_ml_dsa_vector():
    vector_path = Path(__file__).resolve().parents[1] / "interop/go/testdata/crypto_policy_v1_go.json"
    vector = json.loads(vector_path.read_text())
    public_key = base64.urlsafe_b64decode(
        vector["public_key_b64u"] + "=" * ((4 - len(vector["public_key_b64u"]) % 4) % 4)
    )
    trusted_key = TrustedCryptoPolicyKey(
        kid=vector["kid"],
        algorithm=vector["algorithm"],
        issuer=vector["issuer"],
        public_key_bytes=public_key,
    )
    verifier = CryptoPolicyVerifier({trusted_key.kid: trusted_key})
    verified = verifier.verify(
        vector["compact_jws"],
        expected_tenant_id=vector["tenant_id"],
        expected_target_spiffe_id=vector["target_spiffe_id"],
        minimum_epoch=vector["minimum_epoch"],
        now=datetime.fromisoformat(vector["now"]),
    )
    assert verified.policy_id == "interop-go-ml-dsa-65-vector"
    assert verified.signing_algorithm == "ML-DSA-65"


def test_signature_policy_rejects_non_sequence_observations(authority):
    private_key, trusted_key = authority
    verified = _verify(_jws(_policy(), private_key), trusted_key)
    with pytest.raises(CryptoPolicyDenied, match="must be a sequence"):
        check_signature_algorithms(verified, purpose="delegation_signature", observed_algorithms=None, now=NOW)
    with pytest.raises(CryptoPolicyDenied, match="must be a sequence"):
        check_signature_algorithms(verified, purpose="delegation_signature", observed_algorithms="ML-DSA-65", now=NOW)


def test_verified_policy_cannot_be_forged_by_direct_construction():
    with pytest.raises(TypeError, match="must be created by CryptoPolicyVerifier"):
        VerifiedCryptoPolicy(
            policy_id="forged",
            issuer=ISSUER,
            tenant_id=TENANT,
            target_spiffe_id=TARGET,
            epoch=1,
            issued_at=NOW,
            not_before=NOW,
            expires_at=NOW + timedelta(days=1),
            parent_policy_digest=None,
            policy_digest="sha256:" + "0" * 64,
            signing_kid=KID,
            signing_algorithm="ML-DSA-65",
            purposes={},
            _verification_seal=object(),
        )

def test_enforcement_helpers_reject_unverified_policy_objects():
    with pytest.raises(CryptoPolicyDenied, match="successful cryptographic verification"):
        check_tls_negotiation(None, tls_version="TLSv1.3", negotiated_group="X25519MLKEM768", now=NOW)
    with pytest.raises(CryptoPolicyDenied, match="successful cryptographic verification"):
        check_signature_algorithms(
            None, purpose="delegation_signature", observed_algorithms=["ML-DSA-65"], now=NOW
        )


def _transport_attestation_payload(policy, *, observed_at=None, expires_at=None, **overrides):
    payload = {
        "profile": "adae-transport-observer-attestation/1",
        "observer_kid": "observer-test-key-1",
        "tenant_id": policy.tenant_id,
        "policy_id": policy.policy_id,
        "policy_epoch": policy.epoch,
        "policy_digest": policy.policy_digest,
        "transport_connection_id": "a" * 32,
        "request_nonce": "A1234567890123456789012345678901",
        "request_digest": "sha256:" + "c" * 64,
        "peer_spiffe_id": TARGET,
        "peer_certificate_sha256": "sha256:" + "b" * 64,
        "tls_version": "TLSv1.3",
        "negotiated_group": "X25519MLKEM768",
        "observed_at": int((observed_at or NOW).timestamp()),
        "expires_at": int((expires_at or (NOW + timedelta(seconds=20))).timestamp()),
    }
    payload.update(overrides)
    return payload


def _signed_transport_attestation(payload, private_key, *, kid="observer-test-key-1", alg="ML-DSA-65"):
    protected = {
        "alg": alg,
        "kid": kid,
        "typ": "application/adae-transport-observer+jws",
    }
    protected_segment = _b64url(canonicalize_json(protected))
    payload_segment = _b64url(canonicalize_json(payload))
    signing_input = f"{protected_segment}.{payload_segment}".encode("ascii")
    signature = private_key.sign(signing_input, context=b"")
    return f"{protected_segment}.{payload_segment}.{_b64url(signature)}"


def test_verifies_independently_signed_transport_observer_attestation(authority):
    from cryptography.hazmat.primitives.asymmetric.mldsa import MLDSA65PrivateKey

    from ada_ledger.crypto_policy import (
        TrustedTransportObserverKey,
        verify_transport_observer_attestation,
    )

    policy_private, policy_trusted = authority
    policy = _verify(_jws(_policy(), policy_private), policy_trusted)
    observer_private = MLDSA65PrivateKey.generate()
    observer_trusted = TrustedTransportObserverKey(
        kid="observer-test-key-1",
        tenant_id=TENANT,
        algorithm="ML-DSA-65",
        public_key_bytes=observer_private.public_key().public_bytes_raw(),
    )
    token = _signed_transport_attestation(_transport_attestation_payload(policy), observer_private)

    verified = verify_transport_observer_attestation(
        token,
        policy=policy,
        trusted_observer_keys={observer_trusted.kid: observer_trusted},
        expected_connection_id="a" * 32,
        expected_request_nonce="A1234567890123456789012345678901",
        expected_request_digest="sha256:" + "c" * 64,
        peer_svid_expires_at=NOW + timedelta(hours=1),
        now=NOW + timedelta(seconds=5),
    )

    assert verified.observer_kid == observer_trusted.kid
    assert verified.request_nonce == "A1234567890123456789012345678901"
    assert verified.request_digest == "sha256:" + "c" * 64
    assert verified.policy_digest == policy.policy_digest
    assert verified.peer_spiffe_id == TARGET
    assert verified.negotiated_group == "X25519MLKEM768"


def test_verified_transport_attestation_cannot_be_forged_by_direct_construction():
    from datetime import UTC, datetime

    from ada_ledger.crypto_policy import VerifiedTransportAttestation

    now = datetime.now(UTC)
    with pytest.raises(TypeError, match="must be created by verify_transport_observer_attestation"):
        VerifiedTransportAttestation(
            observer_kid="untrusted",
            tenant_id="tenant-a",
            policy_id="policy-1",
            policy_epoch=1,
            policy_digest="sha256:" + "1" * 64,
            transport_connection_id="connection-0123456789",
            request_nonce="A1234567890123456789012345678901",
            request_digest="sha256:" + "c" * 64,
            peer_spiffe_id="spiffe://example.org/ns/prod/sa/worker",
            peer_certificate_sha256="sha256:" + "2" * 64,
            tls_version="TLSv1.3",
            negotiated_group="X25519MLKEM768",
            observed_at=now,
            expires_at=now.replace(second=(now.second + 1) % 60),
            _verification_seal=object(),
        )


def test_transport_observer_attestation_fails_closed_on_binding_and_time_errors(authority):
    from cryptography.hazmat.primitives.asymmetric.mldsa import MLDSA65PrivateKey

    from ada_ledger.crypto_policy import (
        CryptoPolicyDenied,
        TrustedTransportObserverKey,
        verify_transport_observer_attestation,
    )

    policy_private, policy_trusted = authority
    policy = _verify(_jws(_policy(), policy_private), policy_trusted)
    observer_private = MLDSA65PrivateKey.generate()
    observer_trusted = TrustedTransportObserverKey(
        kid="observer-test-key-1",
        tenant_id=TENANT,
        algorithm="ML-DSA-65",
        public_key_bytes=observer_private.public_key().public_bytes_raw(),
    )
    trusted = {observer_trusted.kid: observer_trusted}
    base = _transport_attestation_payload(policy)

    def verify(
        payload, *, connection_id="a" * 32, nonce="A1234567890123456789012345678901",
        digest="sha256:" + "c" * 64, now=NOW + timedelta(seconds=5), peer_expiry=NOW + timedelta(hours=1),
    ):
        token = _signed_transport_attestation(payload, observer_private)
        return verify_transport_observer_attestation(
            token, policy=policy, trusted_observer_keys=trusted,
            expected_connection_id=connection_id,
            expected_request_nonce=nonce,
            expected_request_digest=digest,
            peer_svid_expires_at=peer_expiry, now=now,
        )

    with pytest.raises(CryptoPolicyDenied, match="connection binding"):
        verify(base, connection_id="c" * 32)
    with pytest.raises(CryptoPolicyDenied, match="request nonce mismatch"):
        verify(base, nonce="B1234567890123456789012345678901")
    with pytest.raises(CryptoPolicyDenied, match="request digest mismatch"):
        verify(base, digest="sha256:" + "d" * 64)
    with pytest.raises(CryptoPolicyDenied, match="policy binding mismatch"):
        verify({**base, "tenant_id": "other-tenant"})
    with pytest.raises(CryptoPolicyDenied, match="hybrid policy"):
        verify({**base, "negotiated_group": "secp256r1"})
    with pytest.raises(CryptoPolicyDenied, match="stale or from the future"):
        verify({**base, "observed_at": int((NOW - timedelta(minutes=1)).timestamp())})
    with pytest.raises(CryptoPolicyDenied, match="outlives policy or peer SVID"):
        verify(base, peer_expiry=NOW + timedelta(seconds=10))
    with pytest.raises(CryptoPolicySignatureError, match="signature is invalid"):
        token = _signed_transport_attestation(base, observer_private)
        parts = token.split(".")
        parts[2] = _b64url(b"x" * 3309)
        verify_transport_observer_attestation(
            ".".join(parts), policy=policy, trusted_observer_keys=trusted,
            expected_connection_id="a" * 32,
            expected_request_nonce="A1234567890123456789012345678901",
            expected_request_digest="sha256:" + "c" * 64,
            peer_svid_expires_at=NOW + timedelta(hours=1),
            now=NOW + timedelta(seconds=5),
        )


def test_transport_observer_attestation_rejects_revoked_and_unknown_keys(authority):
    from cryptography.hazmat.primitives.asymmetric.mldsa import MLDSA65PrivateKey

    from ada_ledger.crypto_policy import (
        TrustedTransportObserverKey,
        verify_transport_observer_attestation,
    )

    policy_private, policy_trusted = authority
    policy = _verify(_jws(_policy(), policy_private), policy_trusted)
    observer_private = MLDSA65PrivateKey.generate()
    token = _signed_transport_attestation(_transport_attestation_payload(policy), observer_private)
    revoked = TrustedTransportObserverKey(
        kid="observer-test-key-1", tenant_id=TENANT, algorithm="ML-DSA-65",
        public_key_bytes=observer_private.public_key().public_bytes_raw(), revoked=True,
    )
    wrong_tenant = TrustedTransportObserverKey(
        kid="observer-test-key-1", tenant_id="other-tenant", algorithm="ML-DSA-65",
        public_key_bytes=observer_private.public_key().public_bytes_raw(),
    )
    with pytest.raises(CryptoPolicySignatureError, match="not trusted for this tenant"):
        verify_transport_observer_attestation(
            token, policy=policy, trusted_observer_keys={wrong_tenant.kid: wrong_tenant},
            expected_connection_id="a" * 32,
            expected_request_nonce="A1234567890123456789012345678901",
            expected_request_digest="sha256:" + "c" * 64,
            peer_svid_expires_at=NOW + timedelta(hours=1), now=NOW + timedelta(seconds=5),
        )
    with pytest.raises(CryptoPolicySignatureError, match="revoked"):
        verify_transport_observer_attestation(
            token, policy=policy, trusted_observer_keys={revoked.kid: revoked},
            expected_connection_id="a" * 32,
            expected_request_nonce="A1234567890123456789012345678901",
            expected_request_digest="sha256:" + "c" * 64,
            peer_svid_expires_at=NOW + timedelta(hours=1),
            now=NOW + timedelta(seconds=5),
        )
    with pytest.raises(CryptoPolicyValidationError, match="trusted transport observer keys"):
        verify_transport_observer_attestation(
            token, policy=policy, trusted_observer_keys={},
            expected_connection_id="a" * 32,
            expected_request_nonce="A1234567890123456789012345678901",
            expected_request_digest="sha256:" + "c" * 64,
            peer_svid_expires_at=NOW + timedelta(hours=1),
            now=NOW + timedelta(seconds=5),
        )


def test_python_verifies_go_signed_live_hybrid_transport_attestation_vector():
    import json

    from ada_ledger.crypto_policy import (
        CryptoPolicyVerifier,
        TrustedCryptoPolicyKey,
        TrustedTransportObserverKey,
        verify_transport_observer_attestation,
    )

    go_vector_path = Path(__file__).parents[1] / "interop" / "go" / "testdata" / "crypto_transport_observer_attestation_v1.json"
    policy_vector_path = Path(__file__).parents[1] / "interop" / "go" / "testdata" / "crypto_policy_v1.json"
    go_vector = json.loads(go_vector_path.read_text())
    policy_vector = json.loads(policy_vector_path.read_text())
    policy_key = TrustedCryptoPolicyKey(
        kid=policy_vector["kid"], algorithm=policy_vector["algorithm"],
        issuer=policy_vector["issuer"], public_key_bytes=base64.urlsafe_b64decode(policy_vector["public_key_b64u"] + "=="),
    )
    policy_now = datetime.fromisoformat(policy_vector["now"])
    policy = CryptoPolicyVerifier({policy_key.kid: policy_key}).verify(
        policy_vector["compact_jws"], expected_tenant_id=policy_vector["tenant_id"],
        expected_target_spiffe_id=policy_vector["target_spiffe_id"],
        minimum_epoch=policy_vector["minimum_epoch"], now=policy_now,
    )
    observer_key = TrustedTransportObserverKey(
        kid=go_vector["observer_kid"], tenant_id=policy_vector["tenant_id"], algorithm=go_vector["observer_algorithm"],
        public_key_bytes=base64.urlsafe_b64decode(go_vector["observer_public_key_b64u"] + "=="),
    )
    attestation_now = datetime.fromisoformat(go_vector["now"]) + timedelta(seconds=5)
    peer_expiry = datetime.fromisoformat(go_vector["peer_svid_expires_at"])

    verified = verify_transport_observer_attestation(
        go_vector["compact_jws"], policy=policy,
        trusted_observer_keys={observer_key.kid: observer_key},
        expected_connection_id=go_vector["expected_connection_id"],
        expected_request_nonce=go_vector["expected_request_nonce"],
        expected_request_digest=go_vector["expected_request_digest"],
        peer_svid_expires_at=peer_expiry, now=attestation_now,
    )

    assert verified.negotiated_group == "X25519MLKEM768"
    assert verified.peer_spiffe_id == policy_vector["target_spiffe_id"]
    assert verified.observer_kid == go_vector["observer_kid"]


def test_transport_observer_attestation_rejects_boolean_epoch_and_out_of_range_time(authority):
    from cryptography.hazmat.primitives.asymmetric.mldsa import MLDSA65PrivateKey

    from ada_ledger.crypto_policy import (
        TrustedTransportObserverKey,
        verify_transport_observer_attestation,
    )

    policy_private, policy_trusted = authority
    policy = _verify(_jws(_policy(), policy_private), policy_trusted)
    observer_private = MLDSA65PrivateKey.generate()
    observer_trusted = TrustedTransportObserverKey(
        kid="observer-test-key-1", tenant_id=TENANT, algorithm="ML-DSA-65",
        public_key_bytes=observer_private.public_key().public_bytes_raw(),
    )
    common = {
        "policy": policy,
        "trusted_observer_keys": {observer_trusted.kid: observer_trusted},
        "expected_connection_id": "a" * 32,
        "expected_request_nonce": "A1234567890123456789012345678901",
        "expected_request_digest": "sha256:" + "c" * 64,
        "peer_svid_expires_at": NOW + timedelta(hours=1),
        "now": NOW + timedelta(seconds=5),
    }
    for payload in (
        _transport_attestation_payload(policy, policy_epoch=True),
        _transport_attestation_payload(policy, observed_at=datetime.max.replace(tzinfo=UTC)),
    ):
        token = _signed_transport_attestation(payload, observer_private)
        with pytest.raises((CryptoPolicyDenied, CryptoPolicyValidationError)):
            verify_transport_observer_attestation(token, **common)
