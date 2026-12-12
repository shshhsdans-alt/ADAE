from __future__ import annotations

import asyncio
import hashlib
import os
from datetime import UTC, datetime, timedelta

import pytest

try:
    import psycopg
except ImportError:  # pragma: no cover
    psycopg = None

DSN = os.getenv("ADA_TEST_SCHEMA_DSN")
if not DSN:
    pytest.skip("set ADA_TEST_SCHEMA_DSN to run durable observer nonce tests", allow_module_level=True)
if psycopg is None:
    raise pytest.UsageError("psycopg is required for durable transport observer nonce tests")

from adae_testkit import new_tenant

from ada_ledger.crypto_policy import (
    CryptoPolicyValidationError,
    TrustedTransportObserverKey,
)
from ada_ledger.postgres import PostgresLedger


def _run(coro):
    return asyncio.run(coro)


def _seed_policy(tenant_id: str, *, target: str, epoch: int, digest: str, parent: str | None) -> None:
    now = datetime.now(UTC)
    with psycopg.connect(DSN) as conn:
        conn.execute(
            """INSERT INTO public.ada_crypto_policy_trust_keys
               (tenant_id,key_id,issuer,algorithm,public_key_bytes,not_before,not_after)
               VALUES (%s::uuid,%s,%s,%s,%s,%s,%s)
               ON CONFLICT (tenant_id,key_id) DO NOTHING""",
            (
                tenant_id,
                "policy-signing-test",
                "observer-test-issuer",
                "ML-DSA-65",
                b"p" * 1952,
                now - timedelta(days=1),
                now + timedelta(days=1),
            ),
        )
        conn.execute(
            """INSERT INTO public.ada_crypto_policy_versions
               (tenant_id,target_spiffe_id,epoch,policy_id,policy_digest,parent_policy_digest,
                issuer,signing_key_id,signing_algorithm,compact_jws,issued_at,not_before,expires_at)
               VALUES (%s::uuid,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s)""",
            (
                tenant_id,
                target,
                epoch,
                "observer-test-policy",
                digest,
                parent,
                "observer-test-issuer",
                "policy-signing-test",
                "ML-DSA-65",
                "test-only-compact-jws",
                now - timedelta(minutes=2),
                now - timedelta(minutes=1),
                now + timedelta(days=1),
            ),
        )


async def _register_observer(ledger: PostgresLedger, tenant: str, kid: str, public: bytes) -> str:
    key = TrustedTransportObserverKey(
        kid=kid,
        tenant_id=tenant,
        algorithm="ML-DSA-65",
        public_key_bytes=public,
        not_before=datetime.now(UTC) - timedelta(minutes=1),
        not_after=datetime.now(UTC) + timedelta(days=1),
    )
    await ledger.register_transport_observer_key(tenant_id=tenant, trusted_key=key)
    return hashlib.sha256(public).hexdigest()


def test_observer_nonce_requires_current_registered_observer_and_policy_state():
    tenant = new_tenant(DSN)
    tenant_other = new_tenant(DSN)
    target = "spiffe://example.org/ns/prod/sa/observer-test"
    policy_digest_1 = "sha256:" + "1" * 64
    policy_digest_2 = "sha256:" + "2" * 64
    public_1 = b"o" * 1952
    public_2 = b"q" * 1952
    now = datetime.now(UTC)
    expires_at = now + timedelta(seconds=8)
    _seed_policy(tenant, target=target, epoch=1, digest=policy_digest_1, parent=None)
    _seed_policy(tenant_other, target=target, epoch=1, digest=policy_digest_1, parent=None)

    async def run():
        ledger = PostgresLedger(DSN, min_size=1, max_size=12)
        await ledger.open()
        try:
            key_1_hash = await _register_observer(ledger, tenant, "observer-pg-test", public_1)
            key_2_hash = await _register_observer(ledger, tenant, "observer-pg-test-2", public_2)
            other_key_hash = await _register_observer(ledger, tenant_other, "observer-pg-test", public_1)

            kwargs = {
                "tenant_id": tenant,
                "observer_kid": "observer-pg-test",
                "observer_key_sha256": key_1_hash,
                "target_spiffe_id": target,
                "policy_epoch": 1,
                "policy_digest": policy_digest_1,
                "policy_signer_key_id": "policy-signing-test",
                "policy_signer_algorithm": "ML-DSA-65",
                "policy_signer_public_key_bytes": b"p" * 1952,
                "expires_at": expires_at,
            }
            barrier = asyncio.Barrier(8)

            async def consume_same():
                await barrier.wait()
                return await ledger.consume_transport_observer_nonce(nonce="a" * 64, **kwargs)

            outcomes = await asyncio.gather(*(consume_same() for _ in range(8)))
            assert outcomes.count(True) == 1
            assert outcomes.count(False) == 7

            # The same nonce is acceptable in a different tenant or observer-key namespace.
            assert await ledger.consume_transport_observer_nonce(
                tenant_id=tenant_other,
                observer_kid="observer-pg-test",
                observer_key_sha256=other_key_hash,
                target_spiffe_id=target,
                policy_epoch=1,
                policy_digest=policy_digest_1,
                policy_signer_key_id="policy-signing-test",
                policy_signer_algorithm="ML-DSA-65",
                policy_signer_public_key_bytes=b"p" * 1952,
                nonce="a" * 64,
                expires_at=expires_at,
            ) is True
            assert await ledger.consume_transport_observer_nonce(
                tenant_id=tenant,
                observer_kid="observer-pg-test-2",
                observer_key_sha256=key_2_hash,
                target_spiffe_id=target,
                policy_epoch=1,
                policy_digest=policy_digest_1,
                policy_signer_key_id="policy-signing-test",
                policy_signer_algorithm="ML-DSA-65",
                policy_signer_public_key_bytes=b"p" * 1952,
                nonce="a" * 64,
                expires_at=expires_at,
            ) is True

            # Public key fingerprint must match the registered immutable key.
            with pytest.raises(psycopg.Error):
                await ledger.consume_transport_observer_nonce(
                    **{**kwargs, "observer_key_sha256": "f" * 64},
                    nonce="b" * 64,
                )

            # A later policy epoch invalidates otherwise-unexpired attestations
            # under the previous signed epoch.
            _seed_policy(tenant, target=target, epoch=2, digest=policy_digest_2, parent=policy_digest_1)
            with pytest.raises(psycopg.Error):
                await ledger.consume_transport_observer_nonce(
                    **{**kwargs, "policy_epoch": 1, "policy_digest": policy_digest_1},
                    nonce="c" * 64,
                )
            assert await ledger.consume_transport_observer_nonce(
                **{**kwargs, "policy_epoch": 2, "policy_digest": policy_digest_2},
                nonce="e" * 64,
            ) is True

            # The supplied signer identity and key bytes must exactly match
            # the key bound to the durable current policy.
            with pytest.raises(psycopg.Error):
                await ledger.consume_transport_observer_nonce(
                    **{
                        **kwargs,
                        "policy_epoch": 2,
                        "policy_digest": policy_digest_2,
                        "policy_signer_public_key_bytes": b"x" * 1952,
                    },
                    nonce="6" * 64,
                )
            with pytest.raises(psycopg.Error):
                await ledger.consume_transport_observer_nonce(
                    **{
                        **kwargs,
                        "policy_epoch": 2,
                        "policy_digest": policy_digest_2,
                        "policy_signer_key_id": "different-policy-key",
                    },
                    nonce="5" * 64,
                )

            # Revoking the policy signer invalidates even the current policy
            # bundle for subsequent transport admissions.
            await ledger.revoke_crypto_policy_trust_key(
                tenant_id=tenant,
                key_id="policy-signing-test",
            )
            with pytest.raises(psycopg.Error):
                await ledger.consume_transport_observer_nonce(
                    **{
                        **kwargs,
                        "observer_kid": "observer-pg-test-2",
                        "observer_key_sha256": key_2_hash,
                        "policy_epoch": 2,
                        "policy_digest": policy_digest_2,
                    },
                    nonce="7" * 64,
                )

            # Terminal observer-key revocation is rechecked by the nonce RPC.
            await ledger.revoke_transport_observer_key(
                tenant_id=tenant,
                observer_kid="observer-pg-test",
            )
            with pytest.raises(CryptoPolicyValidationError):
                await _register_observer(ledger, tenant, "observer-pg-test", public_1)
            with pytest.raises(psycopg.Error):
                await ledger.consume_transport_observer_nonce(
                    **{**kwargs, "policy_epoch": 2, "policy_digest": policy_digest_2},
                    nonce="f" * 64,
                )

            with pytest.raises(psycopg.Error):
                await ledger.consume_transport_observer_nonce(
                    **{
                        **kwargs,
                        "policy_epoch": 2,
                        "policy_digest": policy_digest_2,
                        "expires_at": datetime.now(UTC) - timedelta(seconds=1),
                    },
                    nonce="9" * 64,
                )
            with pytest.raises(psycopg.Error):
                await ledger.consume_transport_observer_nonce(
                    **{
                        **kwargs,
                        "policy_epoch": 2,
                        "policy_digest": policy_digest_2,
                        "expires_at": datetime.now(UTC) + timedelta(minutes=1),
                    },
                    nonce="8" * 64,
                )
        finally:
            await ledger.close()

    _run(run())

    # The backend role can execute the consume RPC but has no direct table read.
    with psycopg.connect(DSN, autocommit=True) as conn:
        conn.execute("SET ROLE service_role")
        consumed = conn.execute(
            """SELECT public.ada_transport_observer_consume_nonce_v1(
                   %s::uuid,%s,%s,%s,%s::bigint,%s,%s,%s,%s::bytea,%s,%s::timestamptz
               )""",
            (
                tenant_other,
                "observer-pg-test",
                hashlib.sha256(public_1).hexdigest(),
                target,
                1,
                policy_digest_1,
                "policy-signing-test",
                "ML-DSA-65",
                b"p" * 1952,
                "d" * 64,
                datetime.now(UTC) + timedelta(seconds=8),
            ),
        ).fetchone()[0]
        assert consumed is True
        with pytest.raises(psycopg.errors.InsufficientPrivilege):
            conn.execute("SELECT count(*) FROM public.ada_transport_observer_nonces")
        with pytest.raises(psycopg.errors.InsufficientPrivilege):
            conn.execute("SELECT count(*) FROM public.ada_transport_observer_trust_keys")
