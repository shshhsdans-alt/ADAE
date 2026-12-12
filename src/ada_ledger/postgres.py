from __future__ import annotations

import hashlib
import inspect
import json
import re
import uuid
from collections.abc import Callable
from datetime import UTC, datetime
from typing import Any
from urllib.parse import parse_qs, urlsplit

from .canonical_json import canonicalize_json, canonicalize_json_text, sha256_json
from .crypto_policy import (
    CryptoPolicyValidationError,
    CryptoPolicyVerifier,
    TrustedCryptoPolicyKey,
    TrustedTransportObserverKey,
    VerifiedCryptoPolicy,
    crypto_policy_signing_kid,
)
from .http_signatures import (
    ADAE_HTTP_SIGNATURE_TAG,
    HttpSignatureResult,
    verify_http_message,
)
from .interop import VerifiedSpiffeJwtSvid
from .receipts import (
    EVIDENCE_TYP,
    RECEIPT_TYP,
    receipt_digest,
    receipt_leaf_text,
    receipt_payload,
    sign_jws,
)
from .request_path import (
    REQUEST_PROFILE,
    AcceptanceRequest,
    RequestDenied,
    RevocationEpochClaim,
    reason_from_database_error,
    validate_amount,
    verify_chain_for_request,
)
from .revocation_delivery import (
    RevocationDeliveryClaim,
    RevocationDeliveryHealth,
    RevocationEpochChainSnapshot,
    RevocationEvent,
    RevocationFreshnessStatus,
)
from .revocation_subjects import (
    RevocationSubject,
    cascade_for_chain,
    principal_subject_digest,
)
from .trust import ed25519_public_key_from_jwk, jwk_thumbprint


class LedgerConflict(RuntimeError):
    """A durable ledger conflict that must not be retried unchanged."""


class ReplayDetected(LedgerConflict):
    """The nonce or a signed receipt has already been accepted."""


class LedgerRejected(LedgerConflict):
    """The database rejected the action chain or a durable policy ceiling."""

    def __init__(self, message: str = "", *, reason: str = "ledger_rejected") -> None:
        super().__init__(message or reason)
        self.reason = reason


_BARE_SHA256 = re.compile(r"^[0-9a-f]{64}$")


def _ledger_verification_record(verification: dict[str, Any]) -> dict[str, Any]:
    """Normalize verification-result digests to the deployed sha256: format."""
    record = dict(verification)
    for field in ("bundle_digest", "result_digest"):
        value = record.get(field)
        if isinstance(value, str) and _BARE_SHA256.fullmatch(value):
            record[field] = "sha256:" + value
    return record


class PostgresLedger:
    """Multi-process-safe adapter; correctness is enforced inside PostgreSQL.

    The adapter deliberately makes one function call per bundle. PostgreSQL's
    function invocation is the atomic commit boundary; Python never performs
    partial writes to ledger tables.
    """

    def __init__(
        self,
        conninfo: str,
        *,
        min_size: int = 1,
        max_size: int = 10,
        pool_factory: Callable[..., Any] | None = None,
        password_provider: Callable[[], Any] | None = None,
        receipt_signer: Any | None = None,
        log_origin_prefix: str = "adae.local/tlog",
    ) -> None:
        self.receipt_signer = receipt_signer
        if not isinstance(log_origin_prefix, str) or not log_origin_prefix or "\n" in log_origin_prefix:
            raise ValueError("log_origin_prefix must be a single-line string")
        self.log_origin_prefix = log_origin_prefix
        if not conninfo or not conninfo.strip():
            raise ValueError("PostgreSQL connection string is required")
        if min_size < 1 or max_size < min_size:
            raise ValueError("pool sizes must satisfy 1 <= min_size <= max_size")
        if pool_factory is None:
            try:
                from psycopg_pool import AsyncConnectionPool
            except ImportError as exc:  # pragma: no cover
                raise RuntimeError(
                    "Install the package dependency: pip install agent-delegation-attestation-ledger"
                ) from exc
            pool_factory = AsyncConnectionPool
        # Psycopg's pool resolves callable kwargs for every new connection. This
        # supports short-lived cloud DB credentials (for example RDS IAM tokens)
        # without caching a token in the pool's static connection parameters.
        if password_provider is not None:
            if not callable(password_provider):
                raise TypeError("password_provider must be callable")
            parsed_url = urlsplit(conninfo) if conninfo.startswith(("postgres://", "postgresql://")) else None
            url_has_password = bool(parsed_url and (parsed_url.password is not None or "password" in parse_qs(parsed_url.query)))
            if re.search(r"(?i)(?:^|\s)password\s*=", conninfo) or url_has_password:
                raise ValueError("do not embed a static password when password_provider is configured")

            async def resolve_connection_kwargs() -> dict[str, Any]:
                password = password_provider()
                if inspect.isawaitable(password):
                    password = await password
                if not isinstance(password, str) or not password:
                    raise ValueError("database password provider returned an empty or invalid password")
                return {"prepare_threshold": None, "password": password}

            pool_kwargs: Any = resolve_connection_kwargs
        else:
            pool_kwargs = {"prepare_threshold": None}
        # prepare_threshold=None is compatible with Supavisor transaction pooling.
        self._pool = pool_factory(
            conninfo,
            min_size=min_size,
            max_size=max_size,
            kwargs=pool_kwargs,
            open=False,
        )

    async def open(self) -> None:
        await self._pool.open()
        await self._pool.wait()

    async def close(self) -> None:
        await self._pool.close()

    async def health_check(self) -> bool:
        """Return a boolean readiness signal without exposing database errors."""
        from psycopg import Error as PsycopgError
        from psycopg_pool import PoolTimeout

        try:
            async with self._pool.connection() as conn:
                cursor = await conn.execute("SELECT 1")
                row = await cursor.fetchone()
            return row == (1,)
        except (PsycopgError, PoolTimeout, TimeoutError, OSError):
            return False

    async def assert_runtime_schema_ready(self, *, require_tls: bool = True) -> dict[str, Any]:
        """Fail startup unless the PostgreSQL v4 schema, signer, TLS and RPC ACLs are ready."""
        async with self._pool.connection() as conn:
            cursor = await conn.execute(
                """SELECT current_setting('server_version_num')::integer,
                          COALESCE((SELECT ssl FROM pg_stat_ssl WHERE pid=pg_backend_pid()),false)"""
            )
            version_num, tls_active = await cursor.fetchone()
            if int(version_num) < 150000:
                raise LedgerRejected("ADAE requires PostgreSQL 15 or newer")
            if require_tls and not tls_active:
                raise LedgerRejected("database connection is not protected by PostgreSQL TLS")

            required_relations = (
                "ada_trust_anchors",
                "ada_principal_policies",
                "ada_revocations",
                "ada_revocation_events",
                "ada_revocation_epochs",
                "ada_revocation_consumers",
                "ada_revocation_consumer_keys",
                "ada_accepted_actions",
                "ada_action_receipt_context",
                "ada_action_execution_attempts",
                "ada_action_execution_events",
                "ada_action_receipt_bindings",
                "ada_liability_statements",
                "ada_liability_terms",
                "ada_log_checkpoints",
                "ada_merkle_leaf_texts",
                "ada_principal_workload_bindings",
                "ada_revocation_authorizations",
                "ada_signed_receipts",
                "ada_tenant_trust_domains",
            )
            missing_relations: list[str] = []
            for relation in required_relations:
                cursor = await conn.execute(
                    "SELECT to_regclass(%s) IS NOT NULL", (f"public.{relation}",)
                )
                exists, = await cursor.fetchone()
                if not exists:
                    missing_relations.append(relation)

            required_functions = (
                "ada_accept_action_v4",
                "ada_append_authorized_revocation_v1",
                "ada_claim_action_execution_v1",
                "ada_complete_action_execution_v1",
                "ada_store_log_checkpoint_v1",
            )
            missing_functions: list[str] = []
            for function in required_functions:
                cursor = await conn.execute(
                    """SELECT EXISTS(
                         SELECT 1 FROM pg_proc p
                         JOIN pg_namespace n ON n.oid=p.pronamespace
                         WHERE n.nspname='public' AND p.proname=%s
                       )""",
                    (function,),
                )
                exists, = await cursor.fetchone()
                if not exists:
                    missing_functions.append(function)
            cursor = await conn.execute(
                """SELECT
                       has_function_privilege('service_role','public.ada_accept_action_v4(jsonb)','EXECUTE'),
                       has_function_privilege('service_role','public.ada_consume_action_bundle_v3(uuid,text,timestamptz,jsonb,jsonb,text,jsonb,jsonb)','EXECUTE')"""
            )
            v4_service_role_exec, legacy_service_role_exec = await cursor.fetchone()
            if not v4_service_role_exec:
                missing_functions.append("service_role_execute:ada_accept_action_v4")
            if legacy_service_role_exec:
                missing_functions.append("legacy_v3_still_executable:ada_consume_action_bundle_v3")
        if missing_relations or missing_functions:
            missing = [*(f"table:{item}" for item in missing_relations),
                       *(f"function:{item}" for item in missing_functions)]
            raise LedgerRejected("ADAE database migrations are incomplete: " + ", ".join(missing))
        return {
            "postgres_version_num": int(version_num),
            "tls_active": bool(tls_active),
            "relations_checked": list(required_relations),
            "functions_checked": list(required_functions),
        }

    async def resolve_delegation_root_keys(
        self, *, tenant_id: str, issuer: str
    ) -> dict[str, dict[str, str]]:
        """Load active, tenant-bound root-authority public keys for one issuer."""
        if not tenant_id or not issuer:
            raise ValueError("tenant_id and root issuer are required")
        async with self._pool.connection() as conn:
            cursor = await conn.execute(
                """SELECT key_id,public_jwk,jwk_thumbprint
                   FROM public.ada_trust_anchors
                   WHERE tenant_id=%s::uuid AND key_type='root_authority'
                     AND subject=%s AND status='active'
                     AND (valid_from IS NULL OR valid_from<=now())
                     AND (valid_until IS NULL OR valid_until>now())
                   ORDER BY key_id""",
                (tenant_id, issuer),
            )
            rows = await cursor.fetchall()
        public_keys: dict[str, dict[str, str]] = {}
        for key_id, public_jwk, stored_thumbprint in rows:
            if not isinstance(key_id, str) or not key_id or not isinstance(public_jwk, dict):
                raise LedgerRejected("root-authority trust anchor has an invalid key record")
            if public_jwk.get("kid") != key_id or public_jwk.get("alg") not in {None, "EdDSA"}:
                raise LedgerRejected("root-authority key ID or algorithm does not match its JWK")
            sanitized = {
                "kty": public_jwk.get("kty"),
                "crv": public_jwk.get("crv"),
                "kid": key_id,
                "x": public_jwk.get("x"),
            }
            if not stored_thumbprint or jwk_thumbprint(sanitized) != stored_thumbprint:
                raise LedgerRejected("root-authority JWK thumbprint mismatch")
            if key_id in public_keys:
                raise LedgerRejected("duplicate active root-authority key ID")
            public_keys[key_id] = sanitized
        if not public_keys:
            raise LedgerRejected("no active root-authority key is registered for this issuer")
        return public_keys

    async def get_principal_policy(
        self, *, tenant_id: str, principal_id: str
    ) -> dict[str, Any] | None:
        """Load the current tenant-scoped principal policy without accepting client policy."""
        if not tenant_id or not principal_id:
            raise ValueError("tenant_id and principal_id are required")
        async with self._pool.connection() as conn:
            cursor = await conn.execute(
                """SELECT authority_subjects,approver_subjects,capability_ceiling,
                          organization_id,updated_at
                   FROM public.ada_principal_policies
                   WHERE tenant_id=%s::uuid AND principal_id=%s""",
                (tenant_id, principal_id),
            )
            row = await cursor.fetchone()
        if not row:
            return None
        return {
            "authority_subjects": row[0],
            "approver_subjects": row[1],
            "capability_ceiling": row[2],
            "organization_id": row[3],
            "updated_at": row[4],
        }

    async def get_effective_revoked_digests(
        self, *, tenant_id: str, delegation_digests: list[str]
    ) -> set[str]:
        """Return currently effective direct delegation revocations from both ledgers."""
        if not tenant_id or not delegation_digests:
            raise ValueError("tenant_id and the complete delegation digest list are required")
        for value in delegation_digests:
            self._require_sha256(value, "delegation_digest")
        async with self._pool.connection() as conn:
            cursor = await conn.execute(
                """SELECT revoked_digest
                     FROM public.ada_revocation_events
                    WHERE tenant_id=%s::uuid AND revoked_digest=ANY(%s::text[])
                      AND effective_at<=clock_timestamp()
                   UNION
                   SELECT subject_digest AS revoked_digest
                     FROM public.ada_revocations
                    WHERE tenant_id=%s::uuid AND subject_type='delegation'
                      AND subject_digest=ANY(%s::text[])
                      AND effective_at<=clock_timestamp()""",
                (tenant_id, delegation_digests, tenant_id, delegation_digests),
            )
            rows = await cursor.fetchall()
        return {str(row[0]) for row in rows}

    async def consume_authorized_action(
            self,
            *,
            tenant_id: str,
            nonce: str,
            nonce_expires_at: datetime,
            action: dict[str, Any],
            delegation_chain: list[dict[str, Any]] | tuple[dict[str, Any], ...],
            consumer_id: str,
            verification: dict[str, Any],
            epoch_claim: RevocationEpochClaim | None,
            extra_subjects: tuple[str, ...] | list[str] = (),
            now: datetime | None = None,
            liability_statements: list[str] | tuple[str, ...] = (),
        ) -> dict[str, Any]:
            """Adapter for the MCP/enterprise backend; delegates to :meth:`accept_request`.

            The 0.17 signature accepted caller-built ``delegations`` (digest +
            ceilings) and ``revoked_digests``; both were trusted as data (H2). The
            signed envelopes are now required and everything is derived from them.
            """
            return await self.accept_request(
                tenant_id=tenant_id,
                consumer_id=consumer_id,
                delegation_chain=delegation_chain,
                action=action,
                verification=verification,
                nonce=nonce,
                nonce_expires_at=nonce_expires_at,
                epoch_claim=epoch_claim,
                extra_subjects=extra_subjects,
                now=now,
                liability_statements=liability_statements,
            )

    async def consume_transport_observer_nonce(
        self,
        *,
        tenant_id: str,
        observer_kid: str,
        observer_key_sha256: str,
        target_spiffe_id: str,
        policy_epoch: int,
        policy_digest: str,
        policy_signer_key_id: str,
        policy_signer_algorithm: str,
        policy_signer_public_key_bytes: bytes,
        nonce: str,
        expires_at: datetime,
    ) -> bool:
        """Atomically validate current observer/policy trust and consume a nonce."""
        try:
            tenant = str(uuid.UUID(str(tenant_id)))
        except (ValueError, TypeError, AttributeError) as exc:
            raise ValueError("transport observer tenant_id must be a UUID") from exc
        if not isinstance(observer_kid, str) or not re.fullmatch(r"[A-Za-z0-9._:-]{1,128}", observer_kid):
            raise ValueError("transport observer key ID is invalid")
        if not isinstance(observer_key_sha256, str) or not _BARE_SHA256.fullmatch(observer_key_sha256):
            raise ValueError("transport observer public-key SHA-256 is invalid")
        if not isinstance(target_spiffe_id, str) or not target_spiffe_id.startswith("spiffe://") or len(target_spiffe_id) > 512:
            raise ValueError("transport observer policy target SPIFFE ID is invalid")
        if isinstance(policy_epoch, bool) or not isinstance(policy_epoch, int) or policy_epoch < 1:
            raise ValueError("transport observer policy epoch must be a positive integer")
        if not isinstance(policy_digest, str) or not re.fullmatch(r"sha256:[0-9a-f]{64}", policy_digest):
            raise ValueError("transport observer policy digest is invalid")
        if not isinstance(policy_signer_key_id, str) or not re.fullmatch(r"[A-Za-z0-9._:-]{1,128}", policy_signer_key_id):
            raise ValueError("transport observer policy signer key ID is invalid")
        if policy_signer_algorithm not in {"ML-DSA-44", "ML-DSA-65", "ML-DSA-87"}:
            raise ValueError("transport observer policy signer algorithm is invalid")
        if not isinstance(policy_signer_public_key_bytes, bytes) or len(policy_signer_public_key_bytes) not in {1312, 1952, 2592}:
            raise ValueError("transport observer policy signer public key is invalid")
        if not isinstance(nonce, str) or not re.fullmatch(r"[0-9a-f]{64}", nonce):
            raise ValueError("transport observer nonce is invalid")
        if not isinstance(expires_at, datetime) or expires_at.tzinfo is None or expires_at.utcoffset() is None:
            raise ValueError("transport observer expiry must be timezone-aware")
        async with self._pool.connection() as conn:
            cursor = await conn.execute(
                """SELECT public.ada_transport_observer_consume_nonce_v1(
                       %s::uuid,%s,%s,%s,%s::bigint,%s,%s,%s,%s::bytea,%s,%s::timestamptz
                   )""",
                (
                    tenant,
                    observer_kid,
                    observer_key_sha256,
                    target_spiffe_id,
                    policy_epoch,
                    policy_digest,
                    policy_signer_key_id,
                    policy_signer_algorithm,
                    policy_signer_public_key_bytes,
                    nonce,
                    expires_at.astimezone(UTC),
                ),
            )
            row = await cursor.fetchone()
        if not row or not isinstance(row[0], bool):
            raise LedgerRejected("transport observer nonce RPC returned an invalid result")
        return row[0]

    async def register_transport_observer_key(
        self,
        *,
        tenant_id: str,
        trusted_key: TrustedTransportObserverKey,
    ) -> bool:
        """Register an immutable public-only observer key via a restricted RPC."""
        if not isinstance(trusted_key, TrustedTransportObserverKey):
            raise TypeError("trusted_key must be a validated TrustedTransportObserverKey")
        if trusted_key.revoked:
            raise CryptoPolicyValidationError("revoked observer keys cannot be registered")
        try:
            tenant = str(uuid.UUID(str(tenant_id)))
        except (ValueError, TypeError, AttributeError) as exc:
            raise ValueError("tenant_id must be a UUID") from exc
        if trusted_key.tenant_id != tenant:
            raise ValueError("observer key tenant does not match registration tenant")
        key_digest = hashlib.sha256(trusted_key.public_key_bytes).hexdigest()
        async with self._pool.connection() as conn, conn.transaction():
            await conn.execute(
                "SELECT pg_advisory_xact_lock(hashtextextended(%s,0))",
                (tenant + ":ada-transport-observer",),
            )
            try:
                cursor = await conn.execute(
                    """SELECT public.ada_transport_observer_register_key_v1(
                           %s::uuid,%s,%s,%s,%s,%s,%s
                       )""",
                    (
                        tenant,
                        trusted_key.kid,
                        trusted_key.algorithm,
                        trusted_key.public_key_bytes,
                        key_digest,
                        trusted_key.not_before,
                        trusted_key.not_after,
                    ),
                )
            except Exception as exc:
                if getattr(exc, "sqlstate", None) in {"22023", "55000"}:
                    raise CryptoPolicyValidationError(str(exc).splitlines()[0]) from exc
                raise
            row = await cursor.fetchone()
        if not row or not isinstance(row[0], bool):
            raise CryptoPolicyValidationError("transport observer key registration RPC returned an invalid result")
        return row[0]

    async def revoke_transport_observer_key(
        self,
        *,
        tenant_id: str,
        observer_kid: str,
    ) -> datetime:
        """Permanently revoke an observer key through its restricted RPC."""
        try:
            tenant = str(uuid.UUID(str(tenant_id)))
        except (ValueError, TypeError, AttributeError) as exc:
            raise ValueError("tenant_id must be a UUID") from exc
        if not isinstance(observer_kid, str) or not re.fullmatch(r"[A-Za-z0-9._:-]{1,128}", observer_kid):
            raise ValueError("transport observer key ID is invalid")
        async with self._pool.connection() as conn, conn.transaction():
            await conn.execute(
                "SELECT pg_advisory_xact_lock(hashtextextended(%s,0))",
                (tenant + ":ada-transport-observer",),
            )
            try:
                cursor = await conn.execute(
                    "SELECT public.ada_transport_observer_revoke_key_v1(%s::uuid,%s)",
                    (tenant, observer_kid),
                )
            except Exception as exc:
                if getattr(exc, "sqlstate", None) == "22023":
                    raise CryptoPolicyValidationError(str(exc).splitlines()[0]) from exc
                raise
            row = await cursor.fetchone()
        if not row or not isinstance(row[0], datetime):
            raise CryptoPolicyValidationError("transport observer key revocation RPC returned an invalid result")
        return row[0]

    async def register_crypto_policy_trust_key(
        self,
        *,
        tenant_id: str,
        trusted_key: TrustedCryptoPolicyKey,
    ) -> bool:
        """Register one public-only ML-DSA key through the restricted RPC."""
        if not isinstance(trusted_key, TrustedCryptoPolicyKey):
            raise TypeError("trusted_key must be a validated TrustedCryptoPolicyKey")
        if trusted_key.revoked:
            raise CryptoPolicyValidationError("revoked policy keys must be registered only through explicit terminal revocation")
        try:
            tenant = str(uuid.UUID(str(tenant_id)))
        except (ValueError, TypeError, AttributeError) as exc:
            raise ValueError("tenant_id must be a UUID") from exc
        async with self._pool.connection() as conn, conn.transaction():
            await conn.execute(
                "SELECT pg_advisory_xact_lock(hashtextextended(%s,0))",
                (tenant + ":ada-crypto-policy",),
            )
            try:
                cursor = await conn.execute(
                    """SELECT public.ada_crypto_policy_register_trust_key_v1(
                           %s::uuid,%s,%s,%s,%s,%s,%s
                       )""",
                    (
                        tenant,
                        trusted_key.kid,
                        trusted_key.issuer,
                        trusted_key.algorithm,
                        trusted_key.public_key_bytes,
                        trusted_key.not_before,
                        trusted_key.not_after,
                    ),
                )
            except Exception as exc:
                if getattr(exc, "sqlstate", None) in {"22023", "55000"}:
                    raise CryptoPolicyValidationError(str(exc).splitlines()[0]) from exc
                raise
            row = await cursor.fetchone()
            if not row or not isinstance(row[0], bool):
                raise CryptoPolicyValidationError("crypto policy trust-key RPC returned an invalid result")
            return row[0]

    async def revoke_crypto_policy_trust_key(
        self,
        *,
        tenant_id: str,
        key_id: str,
    ) -> datetime:
        """Permanently revoke a policy key through its restricted RPC."""
        try:
            tenant = str(uuid.UUID(str(tenant_id)))
        except (ValueError, TypeError, AttributeError) as exc:
            raise ValueError("tenant_id must be a UUID") from exc
        if not isinstance(key_id, str) or not key_id:
            raise ValueError("key_id is required")
        async with self._pool.connection() as conn, conn.transaction():
            await conn.execute(
                "SELECT pg_advisory_xact_lock(hashtextextended(%s,0))",
                (tenant + ":ada-crypto-policy",),
            )
            try:
                cursor = await conn.execute(
                    "SELECT public.ada_crypto_policy_revoke_trust_key_v1(%s::uuid,%s)",
                    (tenant, key_id),
                )
            except Exception as exc:
                if getattr(exc, "sqlstate", None) == "22023":
                    raise CryptoPolicyValidationError(str(exc).splitlines()[0]) from exc
                raise
            row = await cursor.fetchone()
            if not row or not isinstance(row[0], datetime):
                raise CryptoPolicyValidationError("crypto policy trust-key revocation RPC returned an invalid result")
            return row[0]

    async def publish_crypto_policy(
        self,
        *,
        tenant_id: str,
        target_spiffe_id: str,
        compact_jws: str,
        now: datetime | None = None,
    ) -> VerifiedCryptoPolicy:
        """Verify and append the exact next signed policy epoch in one DB transaction.

        The tenant advisory lock serializes trust-key registration/revocation and
        policy publication. The DB trigger independently enforces contiguous
        epochs, parent-digest continuity and active signing-key status even when
        another service role writes the history table directly.
        """
        try:
            tenant = str(uuid.UUID(str(tenant_id)))
        except (ValueError, TypeError, AttributeError) as exc:
            raise ValueError("tenant_id must be a UUID") from exc
        current_time = now
        if current_time is not None and (
            not isinstance(current_time, datetime) or current_time.tzinfo is None or current_time.utcoffset() is None
        ):
            raise ValueError("crypto policy publication time must be timezone-aware")
        signing_kid = crypto_policy_signing_kid(compact_jws)

        async with self._pool.connection() as conn, conn.transaction():
            await conn.execute(
                "SELECT pg_advisory_xact_lock(hashtextextended(%s,0))",
                (tenant + ":ada-crypto-policy",),
            )
            key_cursor = await conn.execute(
                "SELECT * FROM public.ada_crypto_policy_list_trust_keys_v1(%s::uuid)",
                (tenant,),
            )
            key_rows = await key_cursor.fetchall()
            signing_row = next((row for row in key_rows if row[0] == signing_kid), None)
            if signing_row is None:
                raise CryptoPolicyValidationError("policy signing key is not independently registered for this tenant")
            trusted_key = TrustedCryptoPolicyKey(
                kid=signing_row[0],
                algorithm=signing_row[1],
                issuer=signing_row[2],
                public_key_bytes=bytes(signing_row[3]),
                not_before=signing_row[4],
                not_after=signing_row[5],
                revoked=signing_row[6] is not None,
            )

            latest_cursor = await conn.execute(
                """SELECT epoch,policy_digest
                     FROM public.ada_crypto_policy_get_latest_v1(%s::uuid,%s)""",
                (tenant, target_spiffe_id),
            )
            latest = await latest_cursor.fetchone()
            minimum_epoch = int(latest[0]) + 1 if latest else 1
            expected_parent = latest[1] if latest else None
            verification_time = current_time if current_time is not None else datetime.now(UTC)
            verifier = CryptoPolicyVerifier({signing_kid: trusted_key})
            verified = verifier.verify(
                compact_jws,
                expected_tenant_id=tenant,
                expected_target_spiffe_id=target_spiffe_id,
                minimum_epoch=minimum_epoch,
                expected_parent_digest=expected_parent,
                now=verification_time,
            )
            if verified.epoch != minimum_epoch:
                raise CryptoPolicyValidationError(
                    "crypto policy epoch must be exactly the next tenant/workload epoch"
                )
            await conn.execute(
                """SELECT public.ada_crypto_policy_append_v1(
                       %s::uuid,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s
                   )""",
                (
                    tenant,
                    target_spiffe_id,
                    verified.epoch,
                    verified.policy_id,
                    verified.policy_digest,
                    verified.parent_policy_digest,
                    verified.issuer,
                    verified.signing_kid,
                    verified.signing_algorithm,
                    compact_jws,
                    verified.issued_at,
                    verified.not_before,
                    verified.expires_at,
                ),
            )
            return verified

    async def load_crypto_policy_for_execution(
        self,
        *,
        tenant_id: str,
        target_spiffe_id: str,
        now: datetime | None = None,
    ) -> VerifiedCryptoPolicy:
        """Load and re-verify the current non-rolled-back policy from PostgreSQL."""
        try:
            tenant = str(uuid.UUID(str(tenant_id)))
        except (ValueError, TypeError, AttributeError) as exc:
            raise ValueError("tenant_id must be a UUID") from exc
        current_time = now
        if current_time is not None and (
            not isinstance(current_time, datetime) or current_time.tzinfo is None or current_time.utcoffset() is None
        ):
            raise ValueError("crypto policy verification time must be timezone-aware")

        async with self._pool.connection() as conn, conn.transaction():
            # READ COMMITTED takes a fresh snapshot for each query. The
            # tenant advisory lock serializes all crypto-policy writers, so a
            # reader that waited for publication sees the just-committed head.
            await conn.execute(
                "SELECT pg_advisory_xact_lock(hashtextextended(%s,0))",
                (tenant + ":ada-crypto-policy",),
            )
            policy_cursor = await conn.execute(
                """SELECT * FROM public.ada_crypto_policy_get_latest_v1(%s::uuid,%s)""",
                (tenant, target_spiffe_id),
            )
            policy_row = await policy_cursor.fetchone()
            if not policy_row:
                raise CryptoPolicyValidationError("no approved crypto policy exists for this workload")
            key_cursor = await conn.execute(
                "SELECT * FROM public.ada_crypto_policy_list_trust_keys_v1(%s::uuid)",
                (tenant,),
            )
            key_rows = await key_cursor.fetchall()
            signing_kid = policy_row[5]
            signing_row = next((row for row in key_rows if row[0] == signing_kid), None)
            if signing_row is None:
                raise CryptoPolicyValidationError("stored crypto policy signing key is no longer registered")
            trusted_key = TrustedCryptoPolicyKey(
                kid=signing_row[0],
                algorithm=signing_row[1],
                issuer=signing_row[2],
                public_key_bytes=bytes(signing_row[3]),
                not_before=signing_row[4],
                not_after=signing_row[5],
                revoked=signing_row[6] is not None,
            )
            parent_digest = policy_row[3]
            verification_time = current_time if current_time is not None else datetime.now(UTC)
            verified = CryptoPolicyVerifier({signing_kid: trusted_key}).verify(
                policy_row[7],
                expected_tenant_id=tenant,
                expected_target_spiffe_id=target_spiffe_id,
                minimum_epoch=int(policy_row[1]),
                expected_parent_digest=parent_digest,
                now=verification_time,
            )
            if (
                verified.epoch != int(policy_row[1])
                or verified.policy_id != policy_row[0]
                or verified.policy_digest != policy_row[2]
                or verified.issuer != policy_row[4]
                or verified.signing_kid != policy_row[5]
                or verified.signing_algorithm != policy_row[6]
            ):
                raise CryptoPolicyValidationError("stored crypto policy metadata does not match its signed contents")
            return verified

    async def claim_action_execution(
        self,
        *,
        tenant_id: str,
        action_jti: str,
        action_digest: str,
        principal_subject: str,
        oauth_client_id: str,
        executor_id: str,
        allowed_audiences: list[str],
        request_peer: str | None = None,
        peer_dependencies: list[str] | None = None,
        peer_expires_at: int | None = None,
    ) -> dict[str, Any]:
        """Verify a durable accepted receipt and claim its one-time execution slot.

        The PostgreSQL function shares the tenant revocation serialization lock
        with authorization and revocation. Its unique attempt key makes replay
        denial cross-process and crash durable.
        """
        return await self._claim_action_execution(
            tenant_id=tenant_id, action_jti=action_jti, action_digest=action_digest,
            principal_subject=principal_subject, oauth_client_id=oauth_client_id,
            executor_id=executor_id, allowed_audiences=allowed_audiences,
            request_peer=request_peer, peer_dependencies=peer_dependencies,
            peer_expires_at=peer_expires_at, preview=False,
        )

    async def preview_action_execution(
        self,
        *,
        tenant_id: str,
        action_jti: str,
        action_digest: str,
        principal_subject: str,
        oauth_client_id: str,
        executor_id: str,
        allowed_audiences: list[str],
        request_peer: str | None = None,
        peer_dependencies: list[str] | None = None,
        peer_expires_at: int | None = None,
    ) -> dict[str, Any]:
        """Check a claim in a rolled-back transaction and return its receipt context.

        The preview is not an execution claim. The gateway must still claim the
        receipt at the side-effect boundary; revocation or replay may race it.
        """
        result = await self._claim_action_execution(
            tenant_id=tenant_id, action_jti=action_jti, action_digest=action_digest,
            principal_subject=principal_subject, oauth_client_id=oauth_client_id,
            executor_id=executor_id, allowed_audiences=allowed_audiences,
            request_peer=request_peer, peer_dependencies=peer_dependencies,
            peer_expires_at=peer_expires_at, preview=True,
        )
        return dict(result["receipt_context"])

    async def _claim_action_execution(
        self, *, tenant_id: str, action_jti: str, action_digest: str,
        principal_subject: str, oauth_client_id: str, executor_id: str,
        allowed_audiences: list[str], request_peer: str | None,
        peer_dependencies: list[str] | None, peer_expires_at: int | None,
        preview: bool,
    ) -> dict[str, Any]:
        required = (tenant_id, action_jti, action_digest, principal_subject, oauth_client_id, executor_id)
        if any(not isinstance(value, str) or not value for value in required):
            raise ValueError("execution receipt and authenticated identity fields are required")
        if not re.fullmatch(r"[a-f0-9]{64}", action_digest):
            raise ValueError("action_digest must be a lowercase SHA-256 digest")
        if not allowed_audiences or any(not isinstance(item, str) or not item for item in allowed_audiences):
            raise ValueError("at least one configured downstream audience is required")
        attempt_id = str(uuid.uuid4())
        claimed_at = datetime.now(UTC)
        idempotency_key = f"adae:{tenant_id}:{action_jti}"
        event_json = {
            "profile": "adae-execution-event/1",
            "event_type": "claimed",
            "tenant_id": tenant_id,
            "action_jti": action_jti,
            "action_digest": action_digest,
            "attempt_id": attempt_id,
            "executor_id": executor_id,
            "idempotency_key": idempotency_key,
            "sequence_id": 1,
            "previous_event_digest": None,
            "created_at": claimed_at.isoformat(),
        }
        if request_peer is not None:
            event_json.update(request_peer=request_peer, peer_dependencies=peer_dependencies or [], peer_expires_at=peer_expires_at)
        event_canonical = canonicalize_json(event_json).decode("utf-8")
        event_digest = sha256_json(event_json)
        async with self._pool.connection() as conn:
            try:
                async with conn.transaction(force_rollback=preview):
                    cursor = await conn.execute(
                        """SELECT public.ada_claim_action_execution_v1(
                               %s::uuid,%s,%s,%s,%s,%s,%s::text[],%s::uuid,
                               %s::timestamptz,%s,%s::jsonb,%s,%s
                           ) AS result""",
                        (
                            tenant_id, action_jti, action_digest, principal_subject,
                            oauth_client_id, executor_id, allowed_audiences, attempt_id,
                            claimed_at, idempotency_key,
                            json.dumps(event_json, separators=(",", ":"), ensure_ascii=False),
                            event_canonical, event_digest,
                        ),
                    )
                    row = await cursor.fetchone()
            except Exception as exc:
                sqlstate = getattr(exc, "sqlstate", None)
                if sqlstate == "23505":
                    raise ReplayDetected("accepted action receipt already has an execution claim") from exc
                if sqlstate in {"P0001", "22023", "23514", "22003", "40001"}:
                    raise LedgerRejected("execution receipt failed durable identity, revocation, or policy checks") from exc
                raise
        if not row or row[0] is None:
            raise RuntimeError("PostgreSQL returned no execution claim")
        result = json.loads(row[0]) if isinstance(row[0], str) else dict(row[0])
        return result

    async def complete_action_execution(
        self,
        *,
        tenant_id: str,
        action_jti: str,
        status: str,
        result: dict[str, Any],
        failure_code: str | None = None,
    ) -> dict[str, Any]:
        """Move a claimed execution once to a terminal state and append evidence."""
        if status not in {"succeeded", "failed", "indeterminate"}:
            raise ValueError("execution completion status must be terminal")
        if not isinstance(result, dict):
            raise TypeError("execution result must be a JSON object")
        if failure_code is not None and not re.fullmatch(r"[a-z][a-z0-9_]{0,63}", failure_code):
            raise ValueError("failure_code must be a stable lowercase code")
        result_digest = sha256_json(result)
        completed_at = datetime.now(UTC)
        async with self._pool.connection() as conn, conn.transaction():
            # Serialize event construction without granting table UPDATE. The
            # completion RPC also locks and rechecks the attempt before writing.
            await conn.execute(
                "SELECT pg_advisory_xact_lock(hashtextextended(%s::uuid::text || ':ada-complete:' || %s::text,0))",
                (tenant_id, action_jti),
            )
            attempt_cursor = await conn.execute(
                """SELECT id,status FROM public.ada_action_execution_attempts
                   WHERE tenant_id=%s::uuid AND action_jti=%s""",
                (tenant_id, action_jti),
            )
            attempt = await attempt_cursor.fetchone()
            if not attempt or attempt[1] != "claimed":
                raise ReplayDetected("execution attempt is missing or already terminal")
            event_cursor = await conn.execute(
                """SELECT sequence_id,event_digest FROM public.ada_action_execution_events
                   WHERE tenant_id=%s::uuid AND action_jti=%s
                   ORDER BY sequence_id DESC LIMIT 1""",
                (tenant_id, action_jti),
            )
            previous = await event_cursor.fetchone()
            if not previous:
                raise LedgerRejected("execution event chain is missing its claim event")
            event_json = {
                "profile": "adae-execution-event/1",
                "event_type": status,
                "tenant_id": tenant_id,
                "action_jti": action_jti,
                "attempt_id": str(attempt[0]),
                "sequence_id": int(previous[0]) + 1,
                "previous_event_digest": str(previous[1]),
                "result_digest": result_digest,
                "failure_code": failure_code,
                "created_at": completed_at.isoformat(),
            }
            event_canonical = canonicalize_json(event_json).decode("utf-8")
            event_digest = sha256_json(event_json)
            cursor = await conn.execute(
                """SELECT public.ada_complete_action_execution_v1(
                       %s::uuid,%s,%s,%s::timestamptz,%s::jsonb,%s,%s,
                       %s::jsonb,%s,%s
                   ) AS result""",
                (
                    tenant_id, action_jti, status, completed_at,
                    json.dumps(result, separators=(",", ":"), ensure_ascii=False),
                    result_digest, failure_code,
                    json.dumps(event_json, separators=(",", ":"), ensure_ascii=False),
                    event_canonical, event_digest,
                ),
            )
            row = await cursor.fetchone()
        if not row or row[0] is None:
            raise RuntimeError("PostgreSQL returned no execution completion receipt")
        return json.loads(row[0]) if isinstance(row[0], str) else dict(row[0])

    async def get_execution_evidence_bundle(self, *, tenant_id: str, action_jti: str) -> dict[str, Any]:
        """Export the immutable authorization context and execution event chain."""
        async with self._pool.connection() as conn:
            receipt_cursor = await conn.execute(
                """SELECT to_jsonb(c) FROM public.ada_action_receipt_context c
                   WHERE tenant_id=%s::uuid AND action_jti=%s""",
                (tenant_id, action_jti),
            )
            receipt_row = await receipt_cursor.fetchone()
            if not receipt_row:
                raise KeyError("accepted action receipt was not found")
            attempt_cursor = await conn.execute(
                """SELECT to_jsonb(a) FROM public.ada_action_execution_attempts a
                   WHERE tenant_id=%s::uuid AND action_jti=%s""",
                (tenant_id, action_jti),
            )
            attempt_row = await attempt_cursor.fetchone()
            event_cursor = await conn.execute(
                """SELECT to_jsonb(e) FROM public.ada_action_execution_events e
                   WHERE tenant_id=%s::uuid AND action_jti=%s ORDER BY sequence_id""",
                (tenant_id, action_jti),
            )
            event_rows = await event_cursor.fetchall()
        return {
            "profile": "adae-execution-evidence/1",
            "tenant_id": tenant_id,
            "action_jti": action_jti,
            "receipt_context": json.loads(receipt_row[0]) if isinstance(receipt_row[0], str) else dict(receipt_row[0]),
            "attempt": None if not attempt_row else (
                json.loads(attempt_row[0]) if isinstance(attempt_row[0], str) else dict(attempt_row[0])
            ),
            "events": [json.loads(row[0]) if isinstance(row[0], str) else dict(row[0]) for row in event_rows],
        }

    async def resolve_executor_public_keys(
        self, *, tenant_id: str, spiffe_id: str
    ) -> dict[str, Any]:
        """Resolve active executor keys bound to a verified SPIFFE workload identity."""
        if not tenant_id or not spiffe_id:
            raise ValueError("tenant_id and verified SPIFFE ID are required")
        async with self._pool.connection() as conn:
            cursor = await conn.execute(
                """SELECT key_id,public_jwk,jwk_thumbprint
                   FROM public.ada_trust_anchors
                   WHERE tenant_id=%s::uuid AND key_type='executor'
                     AND subject=%s AND status='active'
                     AND (valid_from IS NULL OR valid_from<=now())
                     AND (valid_until IS NULL OR valid_until>now())
                   ORDER BY key_id""",
                (tenant_id, spiffe_id),
            )
            rows = await cursor.fetchall()
        public_keys: dict[str, Any] = {}
        for key_id, public_jwk, stored_thumbprint in rows:
            if not isinstance(key_id, str) or not key_id:
                raise LedgerRejected("executor trust anchor has an invalid key ID")
            if public_jwk.get("kid") != key_id or public_jwk.get("alg") != "EdDSA":
                raise LedgerRejected("executor trust anchor key ID or algorithm does not match its JWK")
            if not stored_thumbprint or jwk_thumbprint(public_jwk) != stored_thumbprint:
                raise LedgerRejected("executor trust anchor JWK thumbprint mismatch")
            if key_id in public_keys:
                raise LedgerRejected("duplicate active executor key ID")
            public_keys[key_id] = ed25519_public_key_from_jwk(public_jwk)
        if not public_keys:
            raise LedgerRejected("no active executor trust anchor is bound to this SPIFFE ID")
        return public_keys

    async def verify_and_consume_http_bundle(
        self,
        *,
        message: Any,
        body: bytes,
        transport: Any,
        verified_svid: VerifiedSpiffeJwtSvid,
        access_token_claims: dict[str, Any] | None = None,
        require_certificate_bound_token: bool = True,
        svid_audience: str = "adae-action-api",
        max_age_seconds: int = 300,
        now: datetime | None = None,
    ) -> dict[str, Any]:
        """Verify an RFC 9421-signed HTTP action bundle with dual-layer binding, then accept it.

        * ``transport`` is the :class:`~ada_ledger.connection_guard.TransportIdentity`
          of the live mTLS connection (SPIFFE ID + RFC 8705 ``x5t#S256``);
        * the tenant is the one registered for the peer's SPIFFE trust domain;
        * the JWT-SVID must name the mTLS peer; an access token, if presented,
          must be certificate-bound to the peer certificate;
        * the RFC 9421 signature must verify under the **terminal delegatee's
          delegated signing key** (proof of possession), and the final delegatee
          must be the peer SPIFFE ID or a workload registered for that principal;
        * the signed JSON body is exactly ``{"tenant_id", "action",
          "delegation_chain", "verification", "revocation_epoch"}`` and is accepted
          through :meth:`accept_request`.
        """
        from .binding import CrossLayerBindingError, verify_request_binding
        from .connection_guard import TransportIdentity

        if not isinstance(transport, TransportIdentity):
            raise TypeError("transport must be the verified TransportIdentity of the mTLS connection")
        if not isinstance(verified_svid, VerifiedSpiffeJwtSvid):
            raise TypeError("verified_svid must be produced by verify_jwt_svid()")
        if verified_svid.audience != (svid_audience,):
            raise LedgerRejected("SPIFFE JWT-SVID must have only the ADAE action API audience", reason="svid_audience")
        current = now or datetime.now(UTC)
        if verified_svid.expires_at.tzinfo is None or verified_svid.expires_at <= current:
            raise LedgerRejected("SPIFFE JWT-SVID is expired", reason="svid_expired")
        tenant_id = await self.resolve_tenant_for_trust_domain(trust_domain=transport.trust_domain)
        try:
            unverified = json.loads(body.decode("utf-8"))
            terminal_key = unverified["delegation_chain"][-1]["payload"]["delegatee_signing_key"]
            public_keys = {terminal_key["kid"]: ed25519_public_key_from_jwk(terminal_key)}
        except Exception as exc:
            raise RequestDenied("invalid_delegation_chain", "signed body has no terminal delegatee key") from exc
        verified_signature = verify_http_message(
            message, body=body, public_keys=public_keys,
            max_age_seconds=max_age_seconds, expected_tag=ADAE_HTTP_SIGNATURE_TAG,
        )
        bundle = self._parse_signed_http_bundle(body, verified_signature, tenant_id=tenant_id)
        terminal = bundle["delegation_chain"][-1]["payload"]
        try:
            binding = verify_request_binding(
                tenant_id=tenant_id,
                transport_spiffe_id=transport.spiffe_id,
                transport_cert_thumbprint=transport.cert_thumbprint,
                terminal_payload=terminal,
                pop_method="rfc9421",
                pop_nonce=verified_signature.nonce,
                svid=verified_svid,
                access_token_claims=access_token_claims,
                require_certificate_bound_token=require_certificate_bound_token,
                principal_workloads=await self.get_principal_workloads(
                    tenant_id=tenant_id, principal=str(terminal.get("delegatee"))),
                now=current,
            )
        except CrossLayerBindingError as exc:
            raise RequestDenied("binding_mismatch", str(exc)) from exc
        principal_identity = {
            "spiffe_id": verified_svid.spiffe_id.value,
            "trust_domain": verified_svid.spiffe_id.trust_domain,
            "svid_audience": list(verified_svid.audience),
            "svid_expires_at": int(verified_svid.expires_at.timestamp()),
            "svid_key_id": verified_svid.key_id,
            "svid_jti": verified_svid.jwt_id,
        }
        verification_record = dict(bundle["verification"])
        verification_record["spiffe_identity"] = principal_identity
        verification_record["request_binding"] = binding.evidence()
        verification_record["http_signature"] = {
            "profile": ADAE_HTTP_SIGNATURE_TAG,
            "key_id": verified_signature.key_id,
            "nonce": verified_signature.nonce,
            "created": verified_signature.created,
            "expires": verified_signature.expires,
            "body_sha256": verified_signature.body_sha256,
            "covered_components": list(verified_signature.covered_components),
        }
        return await self.accept_request(
            tenant_id=tenant_id,
            consumer_id=verified_svid.spiffe_id.value,
            delegation_chain=bundle["delegation_chain"],
            action=bundle["action"],
            verification=verification_record,
            nonce=verified_signature.nonce,
            nonce_expires_at=datetime.fromtimestamp(verified_signature.expires, tz=UTC),
            epoch_claim=bundle["epoch_claim"],
            extra_subjects=tuple(transport.subject_digests()),
            request_profile="adae-http-bundle/2",
            now=current,
            liability_statements=bundle["liability_statements"],
        )

    async def _consume_signed_bundle(
        self,
        *,
        tenant_id: str,
        verified_signature: HttpSignatureResult,
        body: bytes,
        actions: list[dict[str, Any]],
        delegations: list[dict[str, Any]],
        evidence: list[dict[str, Any]] | None = None,
        verification: dict[str, Any] | None = None,
        principal_identity: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        """Bind a verified HTTP request body and nonce to atomic ledger acceptance.

        The caller must obtain verified_signature from verify_http_message().
        This method independently checks its body digest and compares the strict
        JCS representation of the signed request body to the supplied ledger
        bundle before consuming the signed nonce inside the database transaction.
        """
        if not isinstance(verified_signature, HttpSignatureResult):
            raise TypeError("verified_signature must be an HttpSignatureResult")
        if verified_signature.tag != ADAE_HTTP_SIGNATURE_TAG:
            raise ValueError("HTTP signature tag is not the ADAE action-evidence profile")
        if not verified_signature.nonce or not verified_signature.key_id:
            raise ValueError("verified HTTP signature is missing its key ID or nonce")
        if verified_signature.expires <= verified_signature.created:
            raise ValueError("verified HTTP signature has an invalid time window")
        if not isinstance(body, bytes):
            raise TypeError("signed HTTP body must be bytes")
        body_digest = hashlib.sha256(body).hexdigest()
        if body_digest != verified_signature.body_sha256:
            raise ValueError("signed HTTP body digest does not match the verified signature result")

        evidence_value = evidence or []
        verification_value = verification or {}
        if "http_signature" in verification_value or "spiffe_identity" in verification_value:
            raise ValueError("verification metadata cannot override cryptographic identity evidence")
        signed_payload = {
            "tenant_id": tenant_id,
            "actions": actions,
            "delegations": delegations,
            "evidence": evidence_value,
            "verification": verification_value,
        }
        if canonicalize_json_text(body) != canonicalize_json(signed_payload):
            raise ValueError("signed HTTP body does not represent the supplied ledger bundle")

        try:
            nonce_expires_at = datetime.fromtimestamp(
                verified_signature.expires, tz=UTC
            )
        except (OverflowError, OSError, ValueError) as exc:
            raise ValueError("verified HTTP signature expiry is outside the supported range") from exc
        verification_record = dict(verification_value)
        if principal_identity is not None:
            verification_record["spiffe_identity"] = dict(principal_identity)
        verification_record["http_signature"] = {
            "profile": ADAE_HTTP_SIGNATURE_TAG,
            "key_id": verified_signature.key_id,
            "nonce": verified_signature.nonce,
            "created": verified_signature.created,
            "expires": verified_signature.expires,
            "body_sha256": verified_signature.body_sha256,
            "covered_components": list(verified_signature.covered_components),
        }
        return await self.consume_bundle(
            tenant_id=tenant_id,
            nonce=verified_signature.nonce,
            nonce_expires_at=nonce_expires_at,
            actions=actions,
            delegations=delegations,
            consumer_id=(principal_identity or {}).get("spiffe_id", ""),
            evidence=evidence_value,
            verification=verification_record,
        )

    @staticmethod
    def _require_sha256(value: str, field: str) -> None:
        if not isinstance(value, str) or len(value) != 64 or any(c not in "0123456789abcdef" for c in value):
            raise ValueError(f"{field} must be a lowercase SHA-256 hex digest")

    @staticmethod
    def _json_result(row: Any, operation: str) -> dict[str, Any]:
        if not row or row[0] is None:
            raise RuntimeError(f"PostgreSQL returned no {operation} receipt")
        value = row[0]
        return json.loads(value) if isinstance(value, str) else value

    async def append_delegation_edge(
        self, *, tenant_id: str, parent_delegation_digest: str,
        child_delegation_digest: str, parent_issuer: str, child_subject: str,
        edge_digest: str,
    ) -> str:
        """Persist a verified parent/child delegation edge; cycles are rejected in PostgreSQL."""
        if not tenant_id or not parent_issuer or not child_subject:
            raise ValueError("tenant, parent issuer, and child subject are required")
        for value, field in ((parent_delegation_digest, "parent_delegation_digest"),
                             (child_delegation_digest, "child_delegation_digest"),
                             (edge_digest, "edge_digest")):
            self._require_sha256(value, field)
        if parent_delegation_digest == child_delegation_digest:
            raise ValueError("a delegation edge cannot point to itself")
        async with self._pool.connection() as conn:
            cursor = await conn.execute(
                """INSERT INTO public.ada_delegation_edges(
                    tenant_id,parent_delegation_digest,child_delegation_digest,
                    parent_issuer,child_subject,edge_digest
                ) VALUES (%s::uuid,%s,%s,%s,%s,%s) RETURNING id""",
                (tenant_id, parent_delegation_digest, child_delegation_digest,
                 parent_issuer, child_subject, edge_digest),
            )
            row = await cursor.fetchone()
        if not row or row[0] is None:
            raise RuntimeError("PostgreSQL returned no delegation edge identifier")
        return str(row[0])

    async def append_hop_receipt(
        self, *, tenant_id: str, chain_digest: str, hop_index: int,
        delegation_digest: str, transport_peer_spiffe_id: str,
        application_principal: str, transport_connection_id: str,
        binding_digest: str, receipt_digest: str,
    ) -> str:
        """Persist a hop receipt after the trusted mTLS and SVID adapters verify its identities."""
        if not tenant_id or hop_index < 0 or not transport_peer_spiffe_id or not application_principal or not transport_connection_id:
            raise ValueError("tenant, non-negative hop index, and verified hop identities are required")
        for value, field in ((chain_digest, "chain_digest"), (delegation_digest, "delegation_digest"),
                             (binding_digest, "binding_digest"), (receipt_digest, "receipt_digest")):
            self._require_sha256(value, field)
        async with self._pool.connection() as conn:
            cursor = await conn.execute(
                """INSERT INTO public.ada_hop_receipts(
                    tenant_id,chain_digest,hop_index,delegation_digest,
                    transport_peer_spiffe_id,application_principal,transport_connection_id,
                    binding_digest,receipt_digest
                ) VALUES (%s::uuid,%s,%s,%s,%s,%s,%s,%s,%s) RETURNING id""",
                (tenant_id, chain_digest, hop_index, delegation_digest,
                 transport_peer_spiffe_id, application_principal, transport_connection_id,
                 binding_digest, receipt_digest),
            )
            row = await cursor.fetchone()
        if not row or row[0] is None:
            raise RuntimeError("PostgreSQL returned no hop receipt identifier")
        return str(row[0])

    async def append_responsibility_binding(
        self, *, tenant_id: str, delegation_digest: str, statement_digest: str,
        acceptance_digest: str, delegator_key_id: str, delegatee_key_id: str,
        terms_digest: str, terms_version: str, statement_jws: str,
        acceptance_jws: str,
    ) -> str:
        """Persist both signed responsibility statements after dual-signature verification."""
        if not all((tenant_id, delegator_key_id, delegatee_key_id, terms_version, statement_jws, acceptance_jws)):
            raise ValueError("tenant, key IDs, terms version, and both signed JWS values are required")
        for value, field in ((delegation_digest, "delegation_digest"),
                             (statement_digest, "statement_digest"),
                             (acceptance_digest, "acceptance_digest"),
                             (terms_digest, "terms_digest")):
            self._require_sha256(value, field)
        async with self._pool.connection() as conn:
            cursor = await conn.execute(
                """INSERT INTO public.ada_responsibility_bindings(
                    tenant_id,delegation_digest,statement_digest,acceptance_digest,
                    delegator_key_id,delegatee_key_id,terms_digest,terms_version,
                    statement_jws,acceptance_jws
                ) VALUES (%s::uuid,%s,%s,%s,%s,%s,%s,%s,%s,%s) RETURNING id""",
                (tenant_id, delegation_digest, statement_digest, acceptance_digest,
                 delegator_key_id, delegatee_key_id, terms_digest, terms_version,
                 statement_jws, acceptance_jws),
            )
            row = await cursor.fetchone()
        if not row or row[0] is None:
            raise RuntimeError("PostgreSQL returned no responsibility binding identifier")
        return str(row[0])

    async def append_revocation_event(
        self, *, tenant_id: str, expected_epoch: int, revoked_digest: str,
        reason_code: str, effective_at: datetime, event_digest: str,
        signed_event: str,
    ) -> dict[str, Any]:
        """Atomically append a verified revocation event at the expected tenant epoch."""
        if not tenant_id or expected_epoch < 0 or effective_at.tzinfo is None or not reason_code or not signed_event:
            raise ValueError("tenant, non-negative expected epoch, aware effective time, reason, and signed event are required")
        self._require_sha256(revoked_digest, "revoked_digest")
        self._require_sha256(event_digest, "event_digest")
        async with self._pool.connection() as conn:
            try:
                async with conn.transaction():
                    cursor = await conn.execute(
                        "SELECT public.ada_append_revocation_event(%s::uuid,%s,%s,%s,%s,%s,%s)",
                        (tenant_id, expected_epoch, revoked_digest, reason_code,
                         effective_at, event_digest, signed_event),
                    )
                    row = await cursor.fetchone()
            except Exception as exc:
                sqlstate = getattr(exc, "sqlstate", None)
                if sqlstate == "40001":
                    raise LedgerConflict("revocation epoch is stale; reload the latest epoch before retrying") from exc
                if sqlstate in {"22023", "23514", "23503"}:
                    raise LedgerRejected("PostgreSQL rejected the revocation event") from exc
                raise
        return self._json_result(row, "revocation event")

    async def register_revocation_consumer(
        self, *, tenant_id: str, consumer_id: str, display_name: str,
        key_id: str, public_jwk: dict[str, Any],
    ) -> str:
        """Register a tenant consumer and its public-only Ed25519 acknowledgement key.

        Call only after tenant-administrator authorization and any required
        out-of-band proof of control. The service-role database credential is
        not itself a consumer registration approval workflow.
        """
        if not tenant_id or not consumer_id or not display_name or not key_id:
            raise ValueError("tenant, consumer identity, display name and key ID are required")
        if public_jwk.get("kid") != key_id or public_jwk.get("alg") != "EdDSA":
            raise ValueError("consumer public JWK kid and algorithm must match the registration")
        if "d" in public_jwk:
            raise ValueError("consumer registration accepts public JWK material only")
        ed25519_public_key_from_jwk(public_jwk)
        thumbprint = jwk_thumbprint(public_jwk)
        async with self._pool.connection() as conn:
            try:
                cursor = await conn.execute(
                    "SELECT public.ada_register_revocation_consumer_v1(%s::uuid,%s,%s,%s,%s::jsonb,%s)",
                    (tenant_id, consumer_id, display_name, key_id,
                     json.dumps(public_jwk, separators=(",", ":")), thumbprint),
                )
                row = await cursor.fetchone()
            except Exception as exc:
                if getattr(exc, "sqlstate", None) in {"22023", "23505", "23503"}:
                    raise LedgerRejected("PostgreSQL rejected the revocation consumer registration") from exc
                raise
        if not row or row[0] is None:
            raise RuntimeError("PostgreSQL returned no revocation consumer identifier")
        return str(row[0])

    async def get_active_revocation_consumer_keys(
        self, *, tenant_id: str, consumer_id: str
    ) -> dict[str, dict[str, Any]]:
        """Load active consumer public keys and revalidate their stored thumbprints."""
        if not tenant_id or not consumer_id:
            raise ValueError("tenant_id and consumer_id are required")
        async with self._pool.connection() as conn:
            cursor = await conn.execute(
                """SELECT k.key_id,k.public_jwk,k.jwk_thumbprint
                   FROM public.ada_revocation_consumer_keys k
                   JOIN public.ada_revocation_consumers c
                     ON c.tenant_id=k.tenant_id AND c.consumer_id=k.consumer_id
                   WHERE k.tenant_id=%s::uuid AND k.consumer_id=%s
                     AND k.status='active' AND c.status='active'
                     AND k.valid_from<=clock_timestamp()
                     AND (k.valid_until IS NULL OR k.valid_until>clock_timestamp())
                   ORDER BY k.key_id""",
                (tenant_id, consumer_id),
            )
            rows = await cursor.fetchall()
        keys: dict[str, dict[str, Any]] = {}
        for key_id, public_jwk, stored_thumbprint in rows:
            if not isinstance(public_jwk, dict) or public_jwk.get("kid") != key_id:
                raise LedgerRejected("registered revocation consumer key ID does not match its JWK")
            if public_jwk.get("alg") != "EdDSA" or "d" in public_jwk:
                raise LedgerRejected("registered revocation consumer key is not public Ed25519 material")
            try:
                ed25519_public_key_from_jwk(public_jwk)
                actual_thumbprint = jwk_thumbprint(public_jwk)
            except (TypeError, ValueError) as exc:
                raise LedgerRejected("registered revocation consumer JWK is invalid") from exc
            if actual_thumbprint != stored_thumbprint:
                raise LedgerRejected("registered revocation consumer JWK thumbprint mismatch")
            if key_id in keys:
                raise LedgerRejected("duplicate active revocation consumer key ID")
            keys[key_id] = public_jwk
        if not keys:
            raise LedgerRejected("revocation consumer has no active trusted acknowledgement keys")
        return keys

    async def set_revocation_consumer_status(
        self, *, tenant_id: str, consumer_id: str, status: str
    ) -> None:
        if status not in {"active", "suspended", "revoked"}:
            raise ValueError("status must be active, suspended or revoked")
        async with self._pool.connection() as conn:
            try:
                await conn.execute(
                    "SELECT public.ada_set_revocation_consumer_status_v1(%s::uuid,%s,%s)",
                    (tenant_id, consumer_id, status),
                )
            except Exception as exc:
                if getattr(exc, "sqlstate", None) in {"22023", "23514", "P0002"}:
                    raise LedgerRejected("PostgreSQL rejected the revocation consumer status change") from exc
                raise

    async def set_revocation_consumer_key_status(
        self, *, tenant_id: str, consumer_id: str, key_id: str, status: str
    ) -> None:
        if status not in {"active", "retired", "revoked"}:
            raise ValueError("key status must be active, retired or revoked")
        async with self._pool.connection() as conn:
            try:
                await conn.execute(
                    "SELECT public.ada_set_revocation_consumer_key_status_v1(%s::uuid,%s,%s,%s)",
                    (tenant_id, consumer_id, key_id, status),
                )
            except Exception as exc:
                if getattr(exc, "sqlstate", None) in {"22023", "23514", "P0002"}:
                    raise LedgerRejected("PostgreSQL rejected the revocation consumer key status change") from exc
                raise

    async def claim_revocation_deliveries(
        self, *, tenant_id: str, consumer_id: str, worker_id: str,
        batch_size: int = 50, lease_seconds: int = 60,
    ) -> list[RevocationDeliveryClaim]:
        if not tenant_id or not consumer_id or not worker_id:
            raise ValueError("tenant, consumer and worker identities are required")
        if isinstance(batch_size, bool) or not isinstance(batch_size, int) or not 1 <= batch_size <= 1000:
            raise ValueError("batch_size must be between 1 and 1000")
        if isinstance(lease_seconds, bool) or not isinstance(lease_seconds, int) or not 1 <= lease_seconds <= 3600:
            raise ValueError("lease_seconds must be between 1 and 3600")
        async with self._pool.connection() as conn:
            try:
                cursor = await conn.execute(
                    """SELECT delivery_id,tenant_id,consumer_id,epoch,revoked_digest,
                              reason_code,effective_at,event_digest,previous_epoch_digest,
                              signed_event,created_at,attempt_count,lease_until
                       FROM public.ada_claim_revocation_deliveries_v1(%s::uuid,%s,%s,%s,%s)""",
                    (tenant_id, consumer_id, worker_id, batch_size, lease_seconds),
                )
                rows = await cursor.fetchall()
            except Exception as exc:
                if getattr(exc, "sqlstate", None) in {"22023", "P0001"}:
                    raise LedgerRejected("PostgreSQL rejected the revocation delivery claim") from exc
                raise
        claims: list[RevocationDeliveryClaim] = []
        for row in rows:
            event = RevocationEvent(
                tenant_id=row[1], epoch=int(row[3]), revoked_digest=row[4],
                reason_code=row[5], effective_at=row[6], event_digest=row[7],
                previous_epoch_digest=row[8], signed_event=row[9], created_at=row[10],
            )
            claims.append(RevocationDeliveryClaim(
                delivery_id=str(row[0]), consumer_id=consumer_id,
                worker_id=worker_id, event=event,
                attempt_count=int(row[11]), lease_until=row[12],
            ))
        return claims

    async def complete_revocation_delivery(
        self, *, claim: RevocationDeliveryClaim, ack_digest: str, signed_ack: str
    ) -> str:
        self._require_sha256(ack_digest, "ack_digest")
        if not signed_ack:
            raise ValueError("signed_ack is required")
        async with self._pool.connection() as conn:
            try:
                cursor = await conn.execute(
                    """SELECT public.ada_complete_revocation_delivery_v1(
                        %s::uuid,%s::uuid,%s,%s,%s,%s,%s,%s)""",
                    (claim.event.tenant_id, claim.delivery_id, claim.worker_id,
                     claim.consumer_id, claim.event.event_digest,
                     claim.event.epoch, ack_digest, signed_ack),
                )
                row = await cursor.fetchone()
            except Exception as exc:
                if getattr(exc, "sqlstate", None) in {"23514", "23503", "40001", "P0002"}:
                    raise LedgerRejected("PostgreSQL rejected completion of the revocation delivery lease") from exc
                raise
        if not row or row[0] is None:
            raise RuntimeError("PostgreSQL returned no revocation acknowledgement identifier")
        return str(row[0])

    async def fail_revocation_delivery(
        self, *, claim: RevocationDeliveryClaim, error_code: str,
        error_digest: str, retry_after_seconds: int, max_attempts: int = 12,
    ) -> str:
        self._require_sha256(error_digest, "error_digest")
        if not re.fullmatch(r"[a-z][a-z0-9_]{0,63}", error_code or ""):
            raise ValueError("error_code must be a normalized lowercase code")
        async with self._pool.connection() as conn:
            try:
                cursor = await conn.execute(
                    """SELECT public.ada_fail_revocation_delivery_v1(
                        %s::uuid,%s::uuid,%s,%s,%s,%s,%s)""",
                    (claim.event.tenant_id, claim.delivery_id, claim.worker_id,
                     error_code, error_digest, retry_after_seconds, max_attempts),
                )
                row = await cursor.fetchone()
            except Exception as exc:
                if getattr(exc, "sqlstate", None) in {"22023", "40001", "P0002"}:
                    raise LedgerRejected("PostgreSQL rejected the revocation delivery failure transition") from exc
                raise
        if not row or row[0] not in {"pending", "dead_letter"}:
            raise RuntimeError("PostgreSQL returned an invalid revocation delivery state")
        return str(row[0])

    async def requeue_revocation_dead_letter(
        self, *, tenant_id: str, delivery_id: str, operator_id: str
    ) -> None:
        if not operator_id:
            raise ValueError("operator_id is required")
        async with self._pool.connection() as conn:
            try:
                await conn.execute(
                    "SELECT public.ada_requeue_revocation_dead_letter_v1(%s::uuid,%s::uuid,%s)",
                    (tenant_id, delivery_id, operator_id),
                )
            except Exception as exc:
                if getattr(exc, "sqlstate", None) in {"22023", "P0002"}:
                    raise LedgerRejected("PostgreSQL rejected the dead-letter requeue") from exc
                raise

    async def get_revocation_delivery_health(
        self, *, tenant_id: str, consumer_id: str | None = None
    ) -> RevocationDeliveryHealth:
        if not tenant_id:
            raise ValueError("tenant_id is required")
        async with self._pool.connection() as conn:
            cursor = await conn.execute(
                "SELECT * FROM public.ada_revocation_delivery_health_v1(%s::uuid,%s)",
                (tenant_id, consumer_id),
            )
            row = await cursor.fetchone()
        if not row:
            raise RuntimeError("PostgreSQL returned no revocation delivery health row")
        return RevocationDeliveryHealth(
            pending_count=int(row[0]), in_flight_count=int(row[1]),
            expired_lease_count=int(row[2]), delivered_count=int(row[3]),
            dead_letter_count=int(row[4]), oldest_pending_at=row[5],
            next_attempt_at=row[6], checked_at=row[7],
        )

    async def append_revocation_ack(
        self, *, tenant_id: str, event_digest: str, consumer_id: str,
        consumer_epoch: int, ack_digest: str, signed_ack: str,
    ) -> str:
        """Reject the legacy unleased acknowledgement path.

        Use claim_revocation_deliveries() and complete_revocation_delivery();
        the v1 direct insert path is intentionally disabled by migration 005.
        """
        raise LedgerRejected(
            "direct acknowledgement insertion is disabled; complete a claimed outbox lease"
        )

    async def list_pending_revocation_events(
        self, *, tenant_id: str, consumer_id: str, limit: int = 100
    ) -> list[RevocationEvent]:
        """Read unacknowledged events in epoch order for an idempotent consumer."""
        if not tenant_id or not consumer_id:
            raise ValueError("tenant_id and consumer_id are required")
        if isinstance(limit, bool) or not isinstance(limit, int) or not 1 <= limit <= 1000:
            raise ValueError("limit must be between 1 and 1000")
        async with self._pool.connection() as conn:
            cursor = await conn.execute(
                """SELECT e.tenant_id::text,e.epoch,e.revoked_digest,e.reason_code,
                          e.effective_at,e.event_digest,ep.previous_epoch_digest,
                          e.signed_event,e.created_at
                   FROM public.ada_revocation_events e
                   JOIN public.ada_revocation_epochs ep
                     ON ep.tenant_id=e.tenant_id AND ep.epoch=e.epoch
                    AND ep.event_digest=e.event_digest
                   WHERE e.tenant_id=%s::uuid
                     AND NOT EXISTS (
                       SELECT 1 FROM public.ada_revocation_delivery_acks a
                       WHERE a.tenant_id=e.tenant_id AND a.event_digest=e.event_digest
                         AND a.consumer_id=%s
                     )
                   ORDER BY e.epoch ASC LIMIT %s""",
                (tenant_id, consumer_id, limit),
            )
            rows = await cursor.fetchall()
        return [RevocationEvent(*row) for row in rows]

    async def get_revocation_epoch_chain(
        self, *, tenant_id: str
    ) -> RevocationEpochChainSnapshot:
        """Export epoch and event rows from one consistent PostgreSQL snapshot.

        The result can be passed to the independent Go epoch-chain verifier.
        A full history snapshot is intentionally separate from the small
        freshness watermark query used on the protected-action hot path.
        """
        if not tenant_id:
            raise ValueError("tenant_id is required")
        async with self._pool.connection() as conn:
            cursor = await conn.execute(
                """SELECT clock_timestamp(),
                          coalesce((
                            SELECT jsonb_agg(jsonb_build_object(
                              'tenant_id',tenant_id::text,'epoch',epoch,
                              'event_digest',event_digest,
                              'previous_epoch_digest',previous_epoch_digest
                            ) ORDER BY epoch)
                            FROM public.ada_revocation_epochs WHERE tenant_id=%s::uuid
                          ), '[]'::jsonb) AS epochs,
                          coalesce((
                            SELECT jsonb_agg(jsonb_build_object(
                              'tenant_id',tenant_id::text,'epoch',epoch,
                              'event_digest',event_digest
                            ) ORDER BY epoch)
                            FROM public.ada_revocation_events WHERE tenant_id=%s::uuid
                          ), '[]'::jsonb) AS events""",
                (tenant_id, tenant_id),
            )
            row = await cursor.fetchone()
        if not row:
            raise RuntimeError("PostgreSQL returned no revocation epoch-chain snapshot")
        return RevocationEpochChainSnapshot(
            tenant_id=tenant_id,
            epochs=tuple(row[1]),
            events=tuple(row[2]),
            checked_at=row[0],
        )

    async def get_revocation_freshness(
        self, *, tenant_id: str, consumer_id: str
    ) -> RevocationFreshnessStatus:
        """Read the durable head and the consumer's contiguous acknowledged prefix.

        A single database statement provides one consistent snapshot. Missing
        acknowledgement rows, deleted/gapped history, or a broken digest chain
        are represented as not-fresh state and must block protected actions.
        """
        if not tenant_id or not consumer_id:
            raise ValueError("tenant_id and consumer_id are required")
        async with self._pool.connection() as conn:
            cursor = await conn.execute(
                """WITH epoch_chain AS (
                     SELECT epoch,event_digest,previous_epoch_digest,
                            lag(event_digest) OVER (ORDER BY epoch) AS prior_digest
                     FROM public.ada_revocation_epochs WHERE tenant_id=%s::uuid
                   ), epoch_summary AS (
                     SELECT count(*)::bigint AS epoch_count,
                            coalesce(max(epoch),0)::bigint AS latest_epoch,
                            (array_agg(event_digest ORDER BY epoch DESC))[1] AS latest_digest,
                            count(*) FILTER (
                              WHERE (epoch=1 AND previous_epoch_digest IS NOT NULL)
                                 OR (epoch>1 AND previous_epoch_digest IS DISTINCT FROM prior_digest)
                            )::bigint AS broken_links
                     FROM epoch_chain
                   ), event_summary AS (
                     SELECT count(*)::bigint AS event_count
                     FROM public.ada_revocation_events WHERE tenant_id=%s::uuid
                   ), pending AS (
                     SELECT min(e.epoch)::bigint AS pending_epoch
                     FROM public.ada_revocation_events e
                     WHERE e.tenant_id=%s::uuid
                       AND NOT EXISTS (
                         SELECT 1 FROM public.ada_revocation_delivery_acks a
                         WHERE a.tenant_id=e.tenant_id AND a.event_digest=e.event_digest
                           AND a.consumer_id=%s
                       )
                   ), acknowledgements AS (
                     SELECT max(received_at) AS last_ack_received_at
                     FROM public.ada_revocation_delivery_acks
                     WHERE tenant_id=%s::uuid AND consumer_id=%s
                   )
                   SELECT s.latest_epoch,
                          CASE WHEN p.pending_epoch IS NULL THEN s.latest_epoch
                               ELSE p.pending_epoch-1 END AS acknowledged_epoch,
                          s.latest_digest,clock_timestamp() AS checked_at,
                          (s.epoch_count=s.latest_epoch
                           AND es.event_count=s.epoch_count
                           AND s.broken_links=0) AS history_integrity_ok,
                          p.pending_epoch,a.last_ack_received_at
                   FROM epoch_summary s CROSS JOIN event_summary es
                   CROSS JOIN pending p CROSS JOIN acknowledgements a""",
                (tenant_id, tenant_id, tenant_id, consumer_id, tenant_id, consumer_id),
            )
            row = await cursor.fetchone()
        if not row:
            raise RuntimeError("PostgreSQL returned no revocation freshness status")
        return RevocationFreshnessStatus(
            tenant_id=tenant_id,
            consumer_id=consumer_id,
            current_epoch=int(row[0]),
            acknowledged_epoch=int(row[1]),
            latest_event_digest=row[2],
            checked_at=row[3],
            history_integrity_ok=bool(row[4]),
            pending_epoch=None if row[5] is None else int(row[5]),
            last_ack_received_at=row[6],
        )

    async def require_revocation_freshness(
        self, *, tenant_id: str, consumer_id: str,
        max_cache_age_seconds: int = 5,
    ) -> RevocationFreshnessStatus:
        """Fail closed unless this consumer has the current durable revocation head."""
        status = await self.get_revocation_freshness(
            tenant_id=tenant_id, consumer_id=consumer_id
        )
        status.assert_fresh(max_cache_age_seconds=max_cache_age_seconds)
        return status

    async def append_merkle_leaf(
        self, *, tenant_id: str, expected_tree_size: int, leaf_hash_value: str,
        record_kind: str, record_digest: str,
    ) -> dict[str, Any]:
        """Atomically allocate the next tenant leaf index after computing its domain-separated hash."""
        if not tenant_id or expected_tree_size < 0 or not record_kind:
            raise ValueError("tenant, non-negative expected tree size, and record kind are required")
        self._require_sha256(leaf_hash_value, "leaf_hash")
        self._require_sha256(record_digest, "record_digest")
        async with self._pool.connection() as conn:
            try:
                async with conn.transaction():
                    cursor = await conn.execute(
                        "SELECT public.ada_append_merkle_leaf(%s::uuid,%s,%s,%s,%s)",
                        (tenant_id, expected_tree_size, leaf_hash_value, record_kind, record_digest),
                    )
                    row = await cursor.fetchone()
            except Exception as exc:
                sqlstate = getattr(exc, "sqlstate", None)
                if sqlstate == "40001":
                    raise LedgerConflict("Merkle tree size is stale; reload the current tree size before retrying") from exc
                if sqlstate == "22023":
                    raise LedgerRejected("PostgreSQL rejected the Merkle leaf") from exc
                raise
        return self._json_result(row, "Merkle leaf")

    async def append_witness_checkpoint(
        self, *, tenant_id: str, tree_size: int, root_hash: str,
        previous_checkpoint_digest: str | None, checkpoint_digest_value: str,
        witness_id: str, witness_key_id: str, signature: str,
        signed_at: datetime,
    ) -> str:
        """Persist a witness checkpoint after independent signature and trust-anchor verification."""
        if not tenant_id or tree_size < 1 or not witness_id or not witness_key_id or not signature or signed_at.tzinfo is None:
            raise ValueError("tenant, positive tree size, witness identity/key, signature, and aware signing time are required")
        self._require_sha256(root_hash, "root_hash")
        self._require_sha256(checkpoint_digest_value, "checkpoint_digest")
        if previous_checkpoint_digest is not None:
            self._require_sha256(previous_checkpoint_digest, "previous_checkpoint_digest")
        async with self._pool.connection() as conn:
            try:
                cursor = await conn.execute(
                    """INSERT INTO public.ada_witness_checkpoints(
                        tenant_id,tree_size,root_hash,previous_checkpoint_digest,checkpoint_digest,
                        witness_id,witness_key_id,signature,signed_at
                    ) VALUES (%s::uuid,%s,%s,%s,%s,%s,%s,%s,%s) RETURNING id""",
                    (tenant_id, tree_size, root_hash, previous_checkpoint_digest,
                     checkpoint_digest_value, witness_id, witness_key_id, signature, signed_at),
                )
                row = await cursor.fetchone()
            except Exception as exc:
                if getattr(exc, "sqlstate", None) == "23514":
                    raise LedgerRejected("PostgreSQL rejected the witness checkpoint transition") from exc
                raise
        if not row or row[0] is None:
            raise RuntimeError("PostgreSQL returned no witness checkpoint identifier")
        return str(row[0])

    async def get_effective_revoked_subjects(
        self, *, tenant_id: str, subject_digests: list[str]
    ) -> set[str]:
        """Return effective revocations for any typed subject digest (H3)."""
        if not tenant_id or not subject_digests:
            raise ValueError("tenant_id and subject digests are required")
        for value in subject_digests:
            if not isinstance(value, str) or not re.fullmatch(r"(sha256:)?[a-f0-9]{64}", value):
                raise ValueError("subject digests must be lowercase SHA-256 hex")
        async with self._pool.connection() as conn:
            cursor = await conn.execute(
                """SELECT revoked_digest FROM public.ada_revocation_events
                    WHERE tenant_id=%s::uuid AND revoked_digest=ANY(%s::text[])
                      AND effective_at<=clock_timestamp()
                   UNION
                   SELECT subject_digest FROM public.ada_revocations
                    WHERE tenant_id=%s::uuid AND effective_at<=clock_timestamp()
                      AND (subject_digest=ANY(%s::text[])
                           OR regexp_replace(subject_digest,'^sha256:','')=ANY(%s::text[]))""",
                (tenant_id, subject_digests, tenant_id, subject_digests, subject_digests),
            )
            rows = await cursor.fetchall()
        return {str(row[0]) for row in rows}

    async def get_revocation_epoch(self, *, tenant_id: str) -> RevocationEpochClaim:
        """Current durable revocation head, observed now (for per-request epoch claims)."""
        if not tenant_id:
            raise ValueError("tenant_id is required")
        async with self._pool.connection() as conn:
            cursor = await conn.execute(
                """SELECT coalesce(max(epoch),0)::bigint,
                          floor(extract(epoch FROM clock_timestamp()))::bigint
                     FROM public.ada_revocation_epochs WHERE tenant_id=%s::uuid""",
                (tenant_id,),
            )
            row = await cursor.fetchone()
        return RevocationEpochClaim(epoch=int(row[0]), observed_at=int(row[1]))

    async def accept_request(
        self,
        *,
        tenant_id: str,
        consumer_id: str,
        delegation_chain: list[dict[str, Any]] | tuple[dict[str, Any], ...],
        action: dict[str, Any],
        verification: dict[str, Any],
        nonce: str,
        nonce_expires_at: datetime,
        epoch_claim: RevocationEpochClaim | None,
        extra_subjects: tuple[str, ...] | list[str] = (),
        request_profile: str = REQUEST_PROFILE,
        max_epoch_staleness_seconds: int = 5,
        execute_within_seconds: int = 300,
        now: datetime | None = None,
        liability_statements: list[str] | tuple[str, ...] = (),
    ) -> dict[str, Any]:
        """The single hardened acceptance path (see ``ada_ledger.request_path``).

        Re-verifies the complete signed chain against tenant root keys, derives
        ceilings and the revocation dependency set from the signed envelopes,
        and accepts through ``ada_accept_action_v4`` under the tenant
        revocation lock. No caller-supplied digest, ceiling or subject list is
        trusted.
        """
        if not isinstance(action, dict):
            raise TypeError("action must be a JSON object")
        if epoch_claim is not None and not isinstance(epoch_claim, RevocationEpochClaim):
            raise TypeError("epoch_claim must be a RevocationEpochClaim")
        for field in ("action", "resource", "audience"):
            if not isinstance(action.get(field), str) or not action[field]:
                raise RequestDenied("invalid_action", f"action.{field} is required")
        verified = await verify_chain_for_request(
            self,
            tenant_id=tenant_id,
            chain=delegation_chain,
            action=action["action"],
            resource=action["resource"],
            audience=action["audience"],
            now=now,
        )
        extra = tuple(extra_subjects)
        revoked = await self.get_effective_revoked_subjects(
            tenant_id=tenant_id,
            subject_digests=sorted({*verified.subject_digests(), *extra, principal_subject_digest(consumer_id)}),
        )
        if revoked:
            # Fast, explainable denial; the SQL repeats the check under the lock.
            impacts = cascade_for_chain(
                verified.envelopes,
                [item for item in verified.subjects if item.label.startswith("root_key")]
                + [RevocationSubject("principal", principal_subject_digest(consumer_id), "consumer")]
                + [RevocationSubject("extra", digest, "extra") for digest in extra],
                {digest: 0 for digest in revoked},
                tenant_id=tenant_id,
                now_epoch=int((now or datetime.now(UTC)).timestamp()),
            )
            raise LedgerRejected(
                "a dependency of this request is revoked: "
                + ", ".join(f"hop {verified.digests.index(node)}" for node in impacts) if impacts
                else "a dependency of this request is revoked",
                reason="revoked",
            )
        liability = await self._verify_cross_org_liability(
            verified, liability_statements, now=int((now or datetime.now(UTC)).timestamp()))
        return await self._accept_verified(AcceptanceRequest(
            tenant_id=tenant_id,
            consumer_id=consumer_id,
            chain=verified,
            attachments={"liability": liability},
            action=action,
            verification=verification,
            nonce=nonce,
            nonce_expires_at=nonce_expires_at,
            epoch_claim=epoch_claim,
            extra_subjects=extra,
            request_profile=request_profile,
            max_epoch_staleness_seconds=max_epoch_staleness_seconds,
            execute_within_seconds=execute_within_seconds,
        ))

    async def get_principal_organizations(self, *, tenant_id: str, principals: list[str]) -> dict[str, str]:
        async with self._pool.connection() as conn:
            cursor = await conn.execute(
                """SELECT principal_id,organization_id FROM public.ada_principal_policies
                    WHERE tenant_id=%s::uuid AND principal_id=ANY(%s::text[])""",
                (tenant_id, principals),
            )
            rows = await cursor.fetchall()
        return {str(row[0]): str(row[1]) for row in rows}

    async def resolve_organization_keys(self, *, tenant_id: str, organization_id: str) -> dict[str, dict[str, str]]:
        async with self._pool.connection() as conn:
            cursor = await conn.execute(
                """SELECT key_id,public_jwk,jwk_thumbprint FROM public.ada_trust_anchors
                    WHERE tenant_id=%s::uuid AND key_type='organization' AND subject=%s AND status='active'
                      AND (valid_from IS NULL OR valid_from<=now()) AND (valid_until IS NULL OR valid_until>now())""",
                (tenant_id, organization_id),
            )
            rows = await cursor.fetchall()
        keys: dict[str, dict[str, str]] = {}
        for key_id, public_jwk, stored in rows:
            sanitized = {"kty": public_jwk.get("kty"), "crv": public_jwk.get("crv"), "kid": key_id, "x": public_jwk.get("x")}
            if public_jwk.get("kid") != key_id or jwk_thumbprint(sanitized) != stored:
                raise LedgerRejected("organization key record is inconsistent", reason="trust_anchor_invalid")
            keys[key_id] = sanitized
        return keys

    async def get_registered_terms(self, *, tenant_id: str) -> dict[tuple[str, str], str]:
        async with self._pool.connection() as conn:
            cursor = await conn.execute(
                """SELECT terms_id,terms_version,terms_digest FROM public.ada_liability_terms
                    WHERE tenant_id=%s::uuid AND status='active'""",
                (tenant_id,),
            )
            rows = await cursor.fetchall()
        return {(str(a), str(b)): str(c) for a, b, c in rows}

    async def _verify_cross_org_liability(
        self, chain: Any, statements: list[str] | tuple[str, ...], *, now: int
    ) -> list[dict[str, Any]]:
        """Require and verify a dual-signed liability statement for every cross-org hop."""
        from .liability import LiabilityStatementError, verify_liability_statement

        tenant_id = chain.tenant_id
        payloads = [item["payload"] for item in chain.envelopes]
        principals = sorted({p["issuer"] for p in payloads} | {p["delegatee"] for p in payloads})
        orgs = await self.get_principal_organizations(tenant_id=tenant_id, principals=principals)
        cross = [i for i, p in enumerate(payloads)
                 if orgs.get(p["issuer"]) and orgs.get(p["delegatee"]) and orgs[p["issuer"]] != orgs[p["delegatee"]]]
        if not cross:
            return []
        terms = await self.get_registered_terms(tenant_id=tenant_id)
        verified: list[dict[str, Any]] = []
        for hop in cross:
            payload = payloads[hop]
            issuer_org, delegatee_org = orgs[payload["issuer"]], orgs[payload["delegatee"]]
            issuer_keys = await self.resolve_organization_keys(tenant_id=tenant_id, organization_id=issuer_org)
            delegatee_keys = await self.resolve_organization_keys(tenant_id=tenant_id, organization_id=delegatee_org)
            match = None
            errors = []
            for statement in statements:
                try:
                    match = verify_liability_statement(
                        statement, tenant_id=tenant_id, hop_index=hop, hop_digest=chain.digests[hop],
                        delegator_principal=payload["issuer"], delegatee_principal=payload["delegatee"],
                        delegator_org=issuer_org, delegatee_org=delegatee_org,
                        delegator_org_keys=issuer_keys, delegatee_org_keys=delegatee_keys,
                        registered_terms=terms, currency=payload["currency"], now=now,
                    )
                    break
                except LiabilityStatementError as exc:
                    errors.append(str(exc))
            if match is None:
                reason = "liability_statement_invalid" if statements else "liability_statement_required"
                raise RequestDenied(reason, f"cross-organization hop {hop}: " + "; ".join(errors[-3:]))
            verified.append({
                "hop_index": hop, "hop_digest": chain.digests[hop], "statement": statement,
                "statement_digest": match.statement_digest, "payload_text": match.payload_text,
            })
        return verified

    async def _accept_verified(self, request: AcceptanceRequest) -> dict[str, Any]:
        """Private: commit one verified request through ``ada_accept_action_v4``."""
        tenant_id = request.tenant_id
        if self.receipt_signer is None:
            raise RuntimeError("a receipt signer is required: every accepted action is signed and logged")
        if not tenant_id or not isinstance(request.nonce, str) or not 16 <= len(request.nonce) <= 256:
            raise ValueError("tenant_id and a 16..256 character nonce are required")
        if not isinstance(request.consumer_id, str) or not 1 <= len(request.consumer_id) <= 512:
            raise ValueError("consumer_id must be an authenticated workload identity")
        if request.nonce_expires_at.tzinfo is None:
            raise ValueError("nonce_expires_at must be timezone-aware")
        verification = dict(request.verification)
        if not verification or not isinstance(verification.get("result_digest"), str):
            raise ValueError("verification evidence with a result digest is required")
        chain = request.chain
        terminal = chain.terminal
        amount, currency = validate_amount(
            request.action.get("amount_minor", 0), request.action.get("currency"), terminal["currency"]
        )
        parameters = request.action.get("parameters", {}) or {}
        if not isinstance(parameters, dict):
            raise TypeError("action parameters must be a JSON object")
        parameters_digest = sha256_json(parameters)
        supplied_parameters_digest = request.action.get("parameters_digest")
        if supplied_parameters_digest not in {None, parameters_digest}:
            raise ValueError("action parameters digest does not match the payload")
        action_record: dict[str, Any] = {
            key: value for key, value in request.action.items()
            if key not in {"action_digest", "previous_action_digest", "delegation_digest", "agent_id"}
        }
        action_record.setdefault("jti", str(uuid.uuid4()))
        action_record.update({
            "agent_id": terminal["delegatee"],
            "delegation_digest": chain.terminal_digest,
            "amount_minor": amount,
            "currency": currency,
            "parameters": parameters,
            "parameters_digest": parameters_digest,
        })
        extra = sorted(set(request.extra_subjects) | {
            item.digest for item in chain.subjects
            if item.label.startswith(("root_key:", "root_key_legacy:"))
        })
        async with self._pool.connection() as conn:
            try:
                async with conn.transaction():
                    await conn.execute(
                        "SELECT pg_advisory_xact_lock(hashtextextended(%s::uuid::text || ':ada-revocation-epoch',0))",
                        (tenant_id,),
                    )
                    # The tenant lock serializes this read with v4 acceptance;
                    # v4 rechecks the head under lock before it writes. Taking a
                    # row lock here would require UPDATE on the append-only ledger.
                    head_cursor = await conn.execute(
                        """SELECT action_digest FROM public.ada_accepted_actions
                           WHERE tenant_id=%s::uuid AND agent_id=%s AND delegation_digest=%s
                           ORDER BY sequence_id DESC LIMIT 1""",
                        (tenant_id, action_record["agent_id"], action_record["delegation_digest"]),
                    )
                    head_row = await head_cursor.fetchone()
                    action_record["previous_action_digest"] = head_row[0] if head_row else None
                    action_record.pop("action_digest", None)
                    action_record["action_digest"] = sha256_json(action_record)
                    receipt_jws = sign_jws(receipt_payload(
                        tenant_id=tenant_id, action_record=action_record, chain_digests=list(chain.digests),
                        consumer_id=request.consumer_id, verification_digest=sha256_json(verification),
                        epoch=None if request.epoch_claim is None else request.epoch_claim.epoch,
                        issued_at=int(datetime.now(UTC).timestamp()), log_origin=self.log_origin(tenant_id),
                        binding_digest=(verification.get("request_binding") or {}).get("binding_digest"),
                    ), self.receipt_signer, RECEIPT_TYP)
                    signer_jwk = self.receipt_signer.public_jwk()
                    payload = {
                        "tenant_id": tenant_id,
                        "nonce": request.nonce,
                        "nonce_expires_at": request.nonce_expires_at.astimezone(UTC).isoformat(),
                        "consumer_id": request.consumer_id,
                        "action": action_record,
                        "chain": chain.ledger_chain(),
                        "extra_subjects": extra,
                        "verification": verification,
                        "verification_canonical": canonicalize_json(verification).decode("utf-8"),
                        "epoch_claim": None if request.epoch_claim is None else request.epoch_claim.as_json(),
                        "request_profile": request.request_profile,
                        "max_epoch_staleness_seconds": request.max_epoch_staleness_seconds,
                        "execute_within_seconds": request.execute_within_seconds,
                        "liability": list(request.attachments.get("liability", [])),
                        "receipt": {
                            "receipt_jws": receipt_jws,
                            "receipt_digest": receipt_digest(receipt_jws),
                            "signer_kid": signer_jwk["kid"],
                            "signer_thumbprint": jwk_thumbprint(signer_jwk),
                            "leaf_text": receipt_leaf_text(tenant_id=tenant_id,
                                                           action_digest=action_record["action_digest"],
                                                           receipt_jws=receipt_jws),
                        },
                    }
                    result_cursor = await conn.execute(
                        "SELECT public.ada_accept_action_v4(%s::jsonb) AS result",
                        (json.dumps(payload, separators=(",", ":"), ensure_ascii=False),),
                    )
                    row = await result_cursor.fetchone()
                    if not row or row[0] is None:
                        raise RuntimeError("PostgreSQL ledger returned no authorization receipt")
                    if row[0].get("receipt_context_stored") is not True:
                        raise LedgerRejected("database migration for atomic v4 receipt context is required")
            except (LedgerRejected, RequestDenied):
                raise
            except Exception as exc:
                sqlstate = getattr(exc, "sqlstate", None)
                if sqlstate == "23505":
                    raise ReplayDetected("nonce or action receipt was already consumed") from exc
                if sqlstate in {"P0001", "22023", "23514", "22003", "40001"}:
                    raise LedgerRejected(
                        "PostgreSQL rejected the request against durable policy",
                        reason=reason_from_database_error(exc, "ledger_rejected"),
                    ) from exc
                raise
        result = json.loads(row[0]) if isinstance(row[0], str) else dict(row[0])
        result["action_jti"] = action_record["jti"]
        result["action_digest"] = action_record["action_digest"]
        result["previous_action_digest"] = action_record["previous_action_digest"]
        result["delegation_digests"] = list(chain.digests)
        result["receipt_jws"] = receipt_jws
        return result

    async def resolve_tenant_for_trust_domain(self, *, trust_domain: str) -> str:
        """Tenant registered for a verified SPIFFE trust domain (M3: never a raw IdP claim)."""
        async with self._pool.connection() as conn:
            cursor = await conn.execute(
                "SELECT tenant_id::text FROM public.ada_tenant_trust_domains WHERE trust_domain=%s AND status='active'",
                (trust_domain,),
            )
            row = await cursor.fetchone()
        if not row:
            raise LedgerRejected("SPIFFE trust domain is not registered to a tenant", reason="trust_domain_not_registered")
        return str(row[0])

    async def get_principal_workloads(self, *, tenant_id: str, principal: str) -> list[str]:
        async with self._pool.connection() as conn:
            cursor = await conn.execute(
                """SELECT spiffe_id FROM public.ada_principal_workload_bindings
                    WHERE tenant_id=%s::uuid AND principal=%s AND status='active'""",
                (tenant_id, principal),
            )
            rows = await cursor.fetchall()
        return [str(row[0]) for row in rows]

    @staticmethod
    def _parse_signed_http_bundle(
        body: bytes, verified_signature: HttpSignatureResult, *, tenant_id: str
    ) -> dict[str, Any]:
        if not isinstance(verified_signature, HttpSignatureResult):
            raise TypeError("verified_signature must be an HttpSignatureResult")
        if verified_signature.tag != ADAE_HTTP_SIGNATURE_TAG or not verified_signature.nonce:
            raise ValueError("HTTP signature is not the ADAE action-evidence profile")
        if verified_signature.expires <= verified_signature.created:
            raise ValueError("verified HTTP signature has an invalid time window")
        if not isinstance(body, bytes) or hashlib.sha256(body).hexdigest() != verified_signature.body_sha256:
            raise ValueError("signed HTTP body digest does not match the verified signature result")
        try:
            document = json.loads(body.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError) as exc:
            raise ValueError("signed HTTP body is not JSON") from exc
        expected = {"tenant_id", "action", "delegation_chain", "verification", "revocation_epoch"}
        if not isinstance(document, dict) or not expected <= set(document) <= expected | {"liability_statements"}:
            raise ValueError("signed HTTP body must contain exactly " + ", ".join(sorted(expected)))
        if canonicalize_json_text(body) != canonicalize_json(document):
            raise ValueError("signed HTTP body is not strict JSON")
        if document["tenant_id"] != tenant_id:
            raise LedgerRejected("signed body names a different tenant", reason="cross_tenant")
        verification = document["verification"]
        if not isinstance(verification, dict) or "http_signature" in verification or "spiffe_identity" in verification:
            raise ValueError("verification metadata cannot override cryptographic identity evidence")
        epoch = document["revocation_epoch"]
        if not isinstance(epoch, dict) or set(epoch) != {"epoch", "observed_at"}:
            raise RequestDenied("revocation_epoch_required")
        return {
            "action": document["action"],
            "delegation_chain": document["delegation_chain"],
            "verification": verification,
            "epoch_claim": RevocationEpochClaim(epoch=epoch["epoch"], observed_at=epoch["observed_at"]),
            "liability_statements": tuple(document.get("liability_statements") or ()),
        }

    async def resolve_revocation_authority_keys(self, *, tenant_id: str) -> tuple[dict[str, dict[str, str]], dict[str, str]]:
        """Active tenant authority public keys and their registered subject identities."""
        async with self._pool.connection() as conn:
            cursor = await conn.execute(
                """SELECT key_id,subject,public_jwk,jwk_thumbprint FROM public.ada_trust_anchors
                    WHERE tenant_id=%s::uuid AND key_type='revocation_authority' AND status='active'
                      AND (valid_from IS NULL OR valid_from<=now())
                      AND (valid_until IS NULL OR valid_until>now())""",
                (tenant_id,),
            )
            rows = await cursor.fetchall()
        keys: dict[str, dict[str, str]] = {}
        subjects: dict[str, str] = {}
        for key_id, subject, public_jwk, stored in rows:
            sanitized = {"kty": public_jwk.get("kty"), "crv": public_jwk.get("crv"), "kid": key_id, "x": public_jwk.get("x")}
            if public_jwk.get("kid") != key_id or jwk_thumbprint(sanitized) != stored:
                raise LedgerRejected("revocation authority key record is inconsistent", reason="trust_anchor_invalid")
            keys[key_id] = sanitized
            subjects[key_id] = subject
        return keys, subjects

    async def append_scoped_revocation(
        self, *, tenant_id: str, signed_request: str,
        scope_chain: list[dict[str, Any]] | None = None, now: datetime | None = None,
    ) -> dict[str, Any]:
        """Verify a scoped revocation request (M6) and append it atomically with its authorization."""
        from .revocation_authority import verify_revocation_request

        authority_keys, authority_subjects = await self.resolve_revocation_authority_keys(tenant_id=tenant_id)
        root_keys = None
        if scope_chain:
            root_keys = await self.resolve_delegation_root_keys(
                tenant_id=tenant_id, issuer=scope_chain[0]["payload"]["issuer"])
        verified = verify_revocation_request(
            signed_request, tenant_id=tenant_id, tenant_authority_keys=authority_keys,
            tenant_authority_subjects=authority_subjects, scope_chain=scope_chain,
            trusted_root_keys=root_keys, now=now,
        )
        authorization = {
            "tenant_id": tenant_id,
            "event_digest": verified.event_digest, "jti": verified.jti, "subject_type": verified.subject_type,
            "subject_digest": verified.subject_digest, "authority": verified.authority,
            "revoker": verified.revoker, "revoker_key_id": verified.revoker_key_id,
            "revoker_key_thumbprint": verified.revoker_key_thumbprint, "reason_code": verified.reason_code,
            "effective_at": verified.effective_at, "scope_chain_digest": verified.scope_chain_digest,
            "scope_hop": verified.scope_hop,
        }
        for _attempt in range(5):
            epoch = await self.get_revocation_epoch(tenant_id=tenant_id)
            async with self._pool.connection() as conn:
                try:
                    async with conn.transaction():
                        cursor = await conn.execute(
                            "SELECT public.ada_append_authorized_revocation_v1(%s::uuid,%s,%s::jsonb,%s)",
                            (tenant_id, epoch.epoch, json.dumps(authorization), signed_request),
                        )
                        row = await cursor.fetchone()
                    return self._json_result(row, "scoped revocation")
                except Exception as exc:
                    sqlstate = getattr(exc, "sqlstate", None)
                    if sqlstate == "40001":
                        continue
                    if sqlstate == "23505":
                        raise ReplayDetected("revocation request was already applied") from exc
                    if sqlstate in {"22023", "23514", "23503", "P0001"}:
                        raise LedgerRejected("PostgreSQL rejected the scoped revocation",
                                             reason=reason_from_database_error(exc, "revocation_rejected")) from exc
                    raise
        raise LedgerConflict("revocation epoch kept moving; retry later")

    def log_origin(self, tenant_id: str) -> str:
        return f"{self.log_origin_prefix}/{tenant_id}"

    async def get_log_leaf_hashes(self, *, tenant_id: str, tree_size: int | None = None) -> list[str]:
        async with self._pool.connection() as conn:
            cursor = await conn.execute(
                """SELECT leaf_hash FROM public.ada_merkle_leaves WHERE tenant_id=%s::uuid
                    AND (%s::bigint IS NULL OR leaf_index < %s::bigint) ORDER BY leaf_index""",
                (tenant_id, tree_size, tree_size),
            )
            rows = await cursor.fetchall()
        hashes = [str(row[0]) for row in rows]
        if tree_size is not None and len(hashes) != tree_size:
            raise LedgerRejected("log is shorter than the requested tree size", reason="log_truncated")
        return hashes

    async def latest_log_checkpoint(self, *, tenant_id: str, min_tree_size: int = 1) -> dict[str, Any] | None:
        async with self._pool.connection() as conn:
            cursor = await conn.execute(
                """SELECT tree_size,root_hash,origin,note,witnesses FROM public.ada_log_checkpoints
                    WHERE tenant_id=%s::uuid AND tree_size>=%s ORDER BY tree_size DESC LIMIT 1""",
                (tenant_id, min_tree_size),
            )
            row = await cursor.fetchone()
        if not row:
            return None
        return {"tree_size": int(row[0]), "root_hash": row[1], "origin": row[2], "note": row[3], "witnesses": list(row[4])}

    async def publish_checkpoint(
        self, *, tenant_id: str, log_signer: Any, log_name: str, witnesses: list[Any],
        witness_verifiers: list[Any], quorum: int,
    ) -> dict[str, Any]:
        """Sign a C2SP checkpoint, gather tlog-witness cosignatures, verify quorum, store it.

        ``witnesses`` expose ``add_checkpoint(request_text) -> (status, body)``
        (an :class:`~ada_ledger.witness.HttpWitnessClient` or an in-process
        :class:`~ada_ledger.witness.Witness`). The checkpoint is stored only if
        a quorum of distinct configured witness keys (never the log key)
        cosigned it.
        """
        import inspect as _inspect

        from .tlog import (
            add_signature_lines,
            checkpoint_body,
            consistency_proof,
            root_from_leaf_hashes,
            sign_checkpoint,
            verifier_for,
            verify_checkpoint,
        )
        from .witness import build_add_checkpoint_request

        leaves = await self.get_log_leaf_hashes(tenant_id=tenant_id)
        if not leaves:
            raise LedgerRejected("log is empty", reason="log_empty")
        size, root = len(leaves), root_from_leaf_hashes(leaves)
        origin = self.log_origin(tenant_id)
        note = sign_checkpoint(checkpoint_body(origin, size, root), log_signer, log_name)
        previous = await self.latest_log_checkpoint(tenant_id=tenant_id)
        lines: list[str] = []
        failures: dict[str, str] = {}
        for index, witness in enumerate(witnesses):
            old = previous["tree_size"] if previous else 0
            for _attempt in range(2):
                if old > size:
                    failures[str(index)] = "witness is ahead of this log (split view?)"
                    break
                request = build_add_checkpoint_request(old, consistency_proof(leaves, old), note)
                result = witness.add_checkpoint(request)
                status, body = await result if _inspect.isawaitable(result) else result
                if status == 409:
                    old = int(body.strip())
                    continue
                if status == 200:
                    lines.append(body)
                else:
                    failures[str(index)] = f"{status}: {body.strip()}"
                break
        cosigned = add_signature_lines(note, lines)
        verified = verify_checkpoint(
            cosigned, log_verifier=verifier_for(log_signer, log_name), witness_verifiers=witness_verifiers,
            quorum=quorum, expected_origin=origin,
        )
        async with self._pool.connection() as conn:
            await conn.execute(
                "SELECT public.ada_store_log_checkpoint_v1(%s::uuid,%s,%s,%s,%s,%s::text[])",
                (tenant_id, size, root, origin, cosigned, list(verified.witnesses)),
            )
        return {"tree_size": size, "root_hash": root, "origin": origin, "note": cosigned,
                "witnesses": list(verified.witnesses), "failures": failures}

    async def get_provenance_evidence(self, *, tenant_id: str, action_jti: str) -> dict[str, Any]:
        """Export a signed, offline-verifiable evidence bundle for one action.

        Contains the signed receipt, its log leaf and inclusion proof against
        the latest witness-cosigned checkpoint, the execution evidence chain,
        and an EdDSA signature over the whole bundle by the receipt key.
        """
        from .tlog import inclusion_proof

        if self.receipt_signer is None:
            raise RuntimeError("a receipt signer is required to sign evidence")
        async with self._pool.connection() as conn:
            cursor = await conn.execute(
                """SELECT r.receipt_jws,r.leaf_index,t.leaf_text FROM public.ada_signed_receipts r
                     JOIN public.ada_merkle_leaf_texts t ON t.tenant_id=r.tenant_id AND t.leaf_index=r.leaf_index
                    WHERE r.tenant_id=%s::uuid AND r.action_jti=%s""",
                (tenant_id, action_jti),
            )
            row = await cursor.fetchone()
        if not row:
            raise KeyError("signed receipt not found")
        receipt_jws, leaf_index, leaf_text = row[0], int(row[1]), row[2]
        checkpoint = await self.latest_log_checkpoint(tenant_id=tenant_id, min_tree_size=leaf_index + 1)
        if checkpoint is None:
            raise LedgerRejected("no witnessed checkpoint covers this receipt yet", reason="checkpoint_pending")
        leaves = await self.get_log_leaf_hashes(tenant_id=tenant_id, tree_size=checkpoint["tree_size"])
        bundle: dict[str, Any] = {
            "profile": "adae-provenance-evidence/1",
            "tenant_id": tenant_id,
            "action_jti": action_jti,
            "receipt_jws": receipt_jws,
            "receipt_key": self.receipt_signer.public_jwk(),
            "leaf": {"index": leaf_index, "text": leaf_text},
            "inclusion_proof": inclusion_proof(leaves, leaf_index),
            "checkpoint": checkpoint["note"],
            "execution": await self.get_execution_evidence_bundle(tenant_id=tenant_id, action_jti=action_jti),
        }
        bundle["signature"] = sign_jws(
            {"profile": "adae-provenance-evidence/1", "bundle_digest": sha256_json(bundle)},
            self.receipt_signer, EVIDENCE_TYP,
        )
        return bundle

    async def consume_bundle(
            self,
            *,
            tenant_id: str,
            nonce: str,
            nonce_expires_at: datetime,
            actions: list[dict[str, Any]],
            delegation_chain: list[dict[str, Any]] | tuple[dict[str, Any], ...],
            consumer_id: str,
            verification: dict[str, Any],
            epoch_claim: RevocationEpochClaim | None,
            now: datetime | None = None,
        ) -> dict[str, Any]:
            """Low-level adapter kept for API continuity; delegates to :meth:`accept_request`.

            Exactly one action per request. ``consumer_id`` must come from an
            authenticated workload identity. Caller-supplied delegation records
            (digest + ceilings) are no longer accepted (H2).
            """
            if not isinstance(actions, list) or len(actions) != 1 or not isinstance(actions[0], dict):
                raise ValueError("the hardened request path accepts exactly one action per request")
            return await self.accept_request(
                tenant_id=tenant_id,
                consumer_id=consumer_id,
                delegation_chain=delegation_chain,
                action=dict(actions[0]),
                verification=verification,
                nonce=nonce,
                nonce_expires_at=nonce_expires_at,
                epoch_claim=epoch_claim,
                now=now,
            )

