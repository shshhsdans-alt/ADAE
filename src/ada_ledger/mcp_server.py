from __future__ import annotations

import copy
import re
import uuid
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from datetime import datetime
from typing import Any, Literal, Protocol
from urllib.parse import urlsplit

from ._mcp_identity import ADAE_SCOPE_EXECUTE, McpPrincipal
from .binding import (
    CrossLayerBindingVerifier,
    VerifiedCrossLayerBinding,
    VerifiedTransportIdentityBinding,
)
from .canonical_json import canonicalize_json, sha256_json
from .pq_tls_observation import VerifiedPQTLSObservation
from .x509_svid import VerifiedSpiffeX509Svid

try:
    from mcp.server import MCPServer
    from mcp.server.auth.middleware.auth_context import get_access_token
    from mcp.server.auth.provider import AccessToken, TokenVerifier
    from mcp.server.auth.routes import (
        build_resource_metadata_url,
        create_protected_resource_routes,
    )
    from mcp.server.auth.settings import AuthSettings
    from mcp.server.mcpserver import Context
    from mcp.server.transport_security import TransportSecuritySettings
    from pydantic import AnyHttpUrl
except ImportError as exc:  # pragma: no cover - covered by optional-extra install test
    raise ImportError(
        "ADAE's MCP server integration requires the optional 'mcp' extra: "
        "pip install 'agent-delegation-attestation-ledger[mcp]'"
    ) from exc


ADAE_SCOPE_CONNECT = "adae:connect"
ADAE_SCOPE_AUTHORIZE = "adae:authorize"
ADAE_SCOPE_REVOCATION_READ = "adae:revocation:read"
_MAX_CHAIN_LENGTH = 16
_MAX_CHAIN_BYTES = 256 * 1024
_SHA256_RE = re.compile(r"^[a-f0-9]{64}$")


class McpIntegrationError(RuntimeError):
    """An invalid ADAE MCP integration contract or backend response."""


class _ADAEHTTPServer(MCPServer):
    """MCP server with DNS-rebinding allowlists derived from its public URL."""

    def __init__(
        self,
        *,
        public_resource_url: str,
        issuer_url: str,
        scopes_supported: Sequence[str],
        **kwargs: Any,
    ) -> None:
        super().__init__(**kwargs)
        self._adae_public_resource_url = AnyHttpUrl(public_resource_url)
        self._adae_issuer_url = AnyHttpUrl(issuer_url)
        self._adae_scopes_supported = list(scopes_supported)
        parsed = urlsplit(public_resource_url)
        allowed_hosts = list(dict.fromkeys((parsed.netloc, parsed.hostname or "")))
        self._adae_transport_security = TransportSecuritySettings(
            enable_dns_rebinding_protection=True,
            allowed_hosts=[host for host in allowed_hosts if host],
            allowed_origins=[f"{parsed.scheme}://{parsed.netloc}"],
        )

    def streamable_http_app(
        self,
        *,
        transport_security: TransportSecuritySettings | None = None,
        **kwargs: Any,
    ):
        app = super().streamable_http_app(
            transport_security=transport_security or self._adae_transport_security,
            **kwargs,
        )
        metadata_path = urlsplit(
            str(build_resource_metadata_url(self._adae_public_resource_url))
        ).path
        app.router.routes[:] = [
            route for route in app.router.routes if getattr(route, "path", None) != metadata_path
        ]
        app.router.routes.extend(
            create_protected_resource_routes(
                resource_url=self._adae_public_resource_url,
                authorization_servers=[self._adae_issuer_url],
                scopes_supported=self._adae_scopes_supported,
                resource_name="ADAE Delegated Authority Gateway",
            )
        )
        return app


@dataclass(frozen=True, slots=True)
class McpActionRequest:
    """Bound request passed to the host's live authorization backend."""

    principal: McpPrincipal
    action: str
    resource: str
    audience: str
    delegation_chain: tuple[Mapping[str, Any], ...]
    delegation_digest: str
    request_id: str
    amount_minor: int = 0
    currency: str | None = None
    parameters: Mapping[str, Any] | None = None
    cross_layer_identity: VerifiedTransportIdentityBinding | None = None
    cross_layer_binding: VerifiedCrossLayerBinding | None = None
    revocation_epoch: int | None = None
    revocation_epoch_observed_at: int | None = None
    delegatee_proof: str | None = None
    liability_statements: tuple[str, ...] = ()
    argument_constraints_chain: tuple[Mapping[str, Any], ...] | None = None


@dataclass(frozen=True, slots=True)
class McpRevocationRequest:
    """Read-only revocation request for the complete supplied delegation chain."""

    principal: McpPrincipal
    delegation_chain: tuple[Mapping[str, Any], ...]
    delegation_digest: str
    request_id: str
    cross_layer_identity: VerifiedTransportIdentityBinding | None = None
    cross_layer_binding: VerifiedCrossLayerBinding | None = None


@dataclass(frozen=True, slots=True)
class McpAuthorizationDecision:
    """Evidence-backed result returned by an ADAE authorization backend."""

    allowed: bool
    decision_id: str
    tenant_id: str
    subject: str
    action: str
    resource: str
    audience: str
    delegation_digest: str
    evidence_digest: str
    policy_version: str
    revocation_current_epoch: int
    revocation_acknowledged_epoch: int
    revocation_fresh: bool
    reason: str | None = None
    action_jti: str | None = None
    action_digest: str | None = None

    def validate(self, request: McpActionRequest) -> None:
        if not isinstance(self.allowed, bool):
            raise McpIntegrationError("backend decision allowed flag must be boolean")
        expected = {
            "tenant_id": request.principal.tenant_id,
            "subject": request.principal.subject,
            "action": request.action,
            "resource": request.resource,
            "audience": request.audience,
            "delegation_digest": request.delegation_digest,
        }
        for field, value in expected.items():
            if getattr(self, field) != value:
                raise McpIntegrationError(f"backend decision is not bound to request {field}")
        if (
            not isinstance(self.decision_id, str)
            or not self.decision_id
            or not isinstance(self.policy_version, str)
            or not self.policy_version
        ):
            raise McpIntegrationError("backend decision is missing its identifier or policy version")
        if not _SHA256_RE.fullmatch(self.delegation_digest):
            raise McpIntegrationError("backend decision delegation digest is not SHA-256")
        if not _SHA256_RE.fullmatch(self.evidence_digest):
            raise McpIntegrationError("backend decision evidence digest is not SHA-256")
        for field in ("revocation_current_epoch", "revocation_acknowledged_epoch"):
            value = getattr(self, field)
            if isinstance(value, bool) or not isinstance(value, int) or value < 0:
                raise McpIntegrationError(f"backend {field} must be a non-negative integer")
        if not isinstance(self.revocation_fresh, bool):
            raise McpIntegrationError("backend revocation_fresh flag must be boolean")
        if self.allowed and (
            not self.revocation_fresh
            or self.revocation_acknowledged_epoch != self.revocation_current_epoch
        ):
            raise McpIntegrationError("backend attempted to allow an action with stale revocation state")
        if self.allowed and (
            not isinstance(self.action_jti, str)
            or not self.action_jti
            or not isinstance(self.action_digest, str)
            or not _SHA256_RE.fullmatch(self.action_digest)
        ):
            raise McpIntegrationError("allowed decisions must include a durable action receipt")
        if not self.allowed and (not isinstance(self.reason, str) or not self.reason):
            raise McpIntegrationError("denied decisions must include a reason code")


@dataclass(frozen=True, slots=True)
class McpRevocationStatus:
    """Tenant-scoped revocation state for the complete chain, never a caller subset."""

    tenant_id: str
    subject: str
    delegation_digest: str
    state: Literal["clear", "revoked", "unknown"]
    current_epoch: int
    acknowledged_epoch: int
    fresh: bool
    checked_at: str
    reason: str | None = None

    def validate(self, request: McpRevocationRequest) -> None:
        if (self.tenant_id, self.subject, self.delegation_digest) != (
            request.principal.tenant_id,
            request.principal.subject,
            request.delegation_digest,
        ):
            raise McpIntegrationError("revocation response is not bound to the requested tenant, subject, and chain")
        if self.state not in {"clear", "revoked", "unknown"}:
            raise McpIntegrationError("backend returned an unsupported revocation state")
        for field in ("current_epoch", "acknowledged_epoch"):
            value = getattr(self, field)
            if isinstance(value, bool) or not isinstance(value, int) or value < 0:
                raise McpIntegrationError(f"backend {field} must be a non-negative integer")
        if not isinstance(self.fresh, bool) or not self.checked_at:
            raise McpIntegrationError("revocation response is missing freshness evidence")
        if self.fresh and self.acknowledged_epoch != self.current_epoch:
            raise McpIntegrationError("backend marked a non-matching revocation epoch as fresh")
        try:
            checked_at = datetime.fromisoformat(self.checked_at)
        except (AttributeError, TypeError, ValueError) as exc:
            raise McpIntegrationError("revocation checked_at must be an ISO-8601 timestamp") from exc
        if checked_at.tzinfo is None:
            raise McpIntegrationError("revocation checked_at must include a timezone")


class McpAuthorizationBackend(Protocol):
    """Host-owned bridge to ADAE policy, trust roots, and durable Postgres state.

    Implementations MUST verify the complete delegation chain against server-managed
    trust roots, enforce current policy and budgets, check revocation/freshness, and
    linearize the action reservation through the tenant-scoped ledger transaction.
    When an argument-constraint companion chain is supplied, the backend MUST verify
    every signed hop and enforce its terminal argument map before action reservation.
    Caller-supplied roots, tenant IDs, executor identities, or policy overrides are
    deliberately absent from these request types.
    """

    supports_argument_constraints: bool

    async def authorize_action(self, request: McpActionRequest) -> McpAuthorizationDecision:
        """Verify and reserve one action, failing closed on any uncertain state."""
        ...

    async def check_revocation(self, request: McpRevocationRequest) -> McpRevocationStatus:
        """Check every delegation in the chain and return a fresh, bound status."""
        ...


def _safe_url(value: str, *, label: str, allow_insecure_localhost: bool) -> AnyHttpUrl:
    if not isinstance(value, str) or not value:
        raise ValueError(f"{label} must be an absolute HTTPS URL")
    parts = urlsplit(value)
    if not parts.hostname or parts.username or parts.password or parts.query or parts.fragment:
        raise ValueError(f"{label} must not contain credentials, query parameters, or a fragment")
    local_http = (
        allow_insecure_localhost
        and parts.scheme == "http"
        and parts.hostname in {"localhost", "127.0.0.1", "::1"}
    )
    if parts.scheme != "https" and not local_http:
        raise ValueError(f"{label} must use HTTPS; insecure HTTP is limited to explicit localhost development")
    return AnyHttpUrl(value)


def _principal_from_token(token: AccessToken | None, *, resource_server_url: str) -> McpPrincipal | None:
    if token is None:
        return None
    claims = token.claims or {}
    if not isinstance(claims, Mapping):
        return None
    scopes = token.scopes
    if not isinstance(scopes, list) or any(not isinstance(scope, str) or not scope for scope in scopes):
        return None
    subject = token.subject or claims.get("sub")
    tenant_id = claims.get("tenant_id")
    if (
        not isinstance(subject, str)
        or not subject
        or len(subject) > 256
        or not isinstance(tenant_id, str)
        or not tenant_id
        or len(tenant_id) > 128
        or any(ch.isspace() for ch in tenant_id)
        or not isinstance(token.client_id, str)
        or not token.client_id
        or len(token.client_id) > 256
        or token.resource != resource_server_url
    ):
        return None
    claim_subject = claims.get("sub")
    if claim_subject is not None and claim_subject != subject:
        return None
    cnf = claims.get("cnf")
    thumbprint = cnf.get("x5t#S256") if isinstance(cnf, Mapping) else None
    if thumbprint is not None and (
        not isinstance(thumbprint, str) or len(thumbprint) != 43
        or any(ch not in "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_" for ch in thumbprint)
    ):
        return None
    return McpPrincipal(
        tenant_id=tenant_id,
        subject=subject,
        client_id=token.client_id,
        scopes=frozenset(token.scopes),
        cnf_x5t_s256=thumbprint,
    )


_SENSITIVE_PARAMETER_KEYS = frozenset({
    "password", "passwd", "secret", "client_secret", "access_token", "refresh_token",
    "authorization", "api_key", "apikey", "private_key", "privatekey", "secret_key",
})


def _validated_action_parameters(parameters: Mapping[str, Any]) -> dict[str, Any]:
    if not isinstance(parameters, Mapping):
        raise TypeError("action parameters must be an object")

    def inspect(value: Any, path: str = "$") -> None:
        if isinstance(value, Mapping):
            for key, item in value.items():
                if not isinstance(key, str) or key.lower().replace("-", "_") in _SENSITIVE_PARAMETER_KEYS:
                    raise ValueError(f"sensitive or invalid action parameter key at {path}")
                inspect(item, f"{path}.{key}")
        elif isinstance(value, list):
            for index, item in enumerate(value):
                inspect(item, f"{path}[{index}]")

    copied = copy.deepcopy(dict(parameters))
    inspect(copied)
    encoded = canonicalize_json(copied)
    if len(encoded) > 64 * 1024:
        raise ValueError("action parameters exceed the 64 KiB tool boundary limit")
    return copied


def _validated_argument_constraints_chain(
    chain: Sequence[Mapping[str, Any]] | None,
) -> tuple[Mapping[str, Any], ...] | None:
    if chain is None:
        return None
    if isinstance(chain, (str, bytes)) or not isinstance(chain, Sequence):
        raise TypeError("argument_constraints_chain must be an array of signed companion envelopes")
    if not 1 <= len(chain) <= _MAX_CHAIN_LENGTH:
        raise ValueError(f"argument_constraints_chain must contain between 1 and {_MAX_CHAIN_LENGTH} envelopes")
    if any(not isinstance(item, Mapping) for item in chain):
        raise ValueError("every argument-constraint envelope must be an object")
    encoded = canonicalize_json(list(chain))
    if len(encoded) > _MAX_CHAIN_BYTES:
        raise ValueError("argument_constraints_chain exceeds the 256 KiB MCP integration limit")
    return tuple(copy.deepcopy(dict(item)) for item in chain)


def _validated_chain(chain: Sequence[Mapping[str, Any]]) -> tuple[tuple[Mapping[str, Any], ...], str]:
    if isinstance(chain, (str, bytes)) or not isinstance(chain, Sequence):
        raise TypeError("delegation_chain must be an array of signed delegation envelopes")
    if not 1 <= len(chain) <= _MAX_CHAIN_LENGTH:
        raise ValueError(f"delegation_chain must contain between 1 and {_MAX_CHAIN_LENGTH} envelopes")
    if any(not isinstance(item, Mapping) for item in chain):
        raise ValueError("every delegation envelope must be an object")
    encoded = canonicalize_json(list(chain))
    if len(encoded) > _MAX_CHAIN_BYTES:
        raise ValueError("delegation_chain exceeds the 256 KiB MCP integration limit")
    copied = tuple(copy.deepcopy(dict(item)) for item in chain)
    return copied, sha256_json(list(copied))


def create_adae_mcp_server(
    *,
    backend: McpAuthorizationBackend,
    token_verifier: TokenVerifier,
    issuer_url: str,
    resource_server_url: str,
    version: str = "0.20.0",
    allow_insecure_localhost: bool = False,
    execution_gateway: Any | None = None,
    cross_layer_verifier: CrossLayerBindingVerifier | None = None,
    require_cross_layer_binding: bool = False,
) -> MCPServer:
    """Create an OAuth-protected MCP server backed by ADAE's live authorization service.

    The token verifier is supplied by the deploying organization (OIDC/JWT or
    introspection). Its AccessToken must contain a verified `subject`, `tenant_id`
    claim, client ID, scopes, and the exact resource-server URL.
    """
    if require_cross_layer_binding and cross_layer_verifier is None:
        raise ValueError("production MCP server requires a cross-layer identity verifier")
    issuer = _safe_url(issuer_url, label="issuer_url", allow_insecure_localhost=allow_insecure_localhost)
    resource = _safe_url(
        resource_server_url,
        label="resource_server_url",
        allow_insecure_localhost=allow_insecure_localhost,
    )
    resource_value = str(resource)

    server = _ADAEHTTPServer(
        public_resource_url=resource_value,
        issuer_url=str(issuer),
        scopes_supported=[
            ADAE_SCOPE_CONNECT,
            ADAE_SCOPE_AUTHORIZE,
            ADAE_SCOPE_REVOCATION_READ,
            *([ADAE_SCOPE_EXECUTE] if execution_gateway is not None else []),
        ],
        name="ADAE",
        title="ADAE Delegated Authority Gateway",
        description="Verifies delegated authority and checks revocation through ADAE.",
        instructions=(
            "ADAE is a fail-closed authorization resource server. Never treat a missing, "
            "denied, indeterminate, or stale result as permission to act. The host backend "
            "owns tenant isolation, trust roots, live policy, revocation checks, and action "
            "reservation. Do not submit secrets or private keys as tool arguments."
        ),
        version=version,
        token_verifier=token_verifier,
        auth=AuthSettings(
            issuer_url=issuer,
            resource_server_url=resource,
            required_scopes=[ADAE_SCOPE_CONNECT],
            validate_token_resource=True,
        ),
    )

    def verified_request_transport(ctx: Context) -> tuple[str, str, str]:
        """Read only the host-attached TLS identity and the signed SVID credential."""
        if cross_layer_verifier is None:
            raise McpIntegrationError("cross-layer identity verification is not configured")
        try:
            request = ctx.request_context.request
            scope = request.scope
            state = scope.get("state")
            if not isinstance(state, Mapping):
                raise TypeError("trusted ASGI request state is unavailable")
            peer = state.get("adae_verified_transport_peer")
            if not isinstance(peer, (VerifiedSpiffeX509Svid, VerifiedPQTLSObservation)):
                raise TypeError("live TLS peer certificate was not verified by the ADAE host or Go PQ proxy")
            connection_id = state.get("adae_transport_connection_id")
            if not isinstance(connection_id, str) or not connection_id:
                raise ValueError("trusted transport connection identifier is unavailable")
            headers = request.headers.getlist("x-spiffe-jwt-svid")
            if len(headers) != 1 or not headers[0] or len(headers[0]) > 16 * 1024:
                raise ValueError("exactly one bounded SPIFFE JWT-SVID header is required")
            return peer.spiffe_id.value, headers[0], connection_id
        except Exception as exc:
            raise McpIntegrationError("trusted transport identity is unavailable") from exc

    def verify_transport_identity(ctx: Context, principal: McpPrincipal) -> VerifiedTransportIdentityBinding:
        peer_id, jwt_svid, connection_id = verified_request_transport(ctx)
        try:
            return cross_layer_verifier.verify_identity(
                token=jwt_svid,
                transport_peer_spiffe_id=peer_id,
                application_principal=principal.subject,
                transport_connection_id=connection_id,
            )
        except Exception as exc:
            raise McpIntegrationError("transport, JWT-SVID and OAuth subject are not bound") from exc

    def verify_delegation_binding(
        ctx: Context,
        principal: McpPrincipal,
        chain: Sequence[Mapping[str, Any]],
        *,
        action: str,
        resource: str,
    ) -> tuple[VerifiedTransportIdentityBinding, VerifiedCrossLayerBinding]:
        peer_id, jwt_svid, connection_id = verified_request_transport(ctx)
        try:
            return cross_layer_verifier.verify_delegation(
                token=jwt_svid,
                transport_peer_spiffe_id=peer_id,
                application_principal=principal.subject,
                transport_connection_id=connection_id,
                delegation_chain=chain,
                action=action,
                resource=resource,
            )
        except Exception as exc:
            raise McpIntegrationError("transport, JWT-SVID and delegation principal are not bound") from exc

    @server.tool(name="adae_authorize_action")
    async def adae_authorize_action(
        ctx: Context,
        action: str,
        resource: str,
        audience: str,
        delegation_chain: list[dict[str, Any]],
        amount_minor: int = 0,
        currency: str | None = None,
        parameters: dict[str, Any] | None = None,
        revocation_epoch: int | None = None,
        revocation_epoch_observed_at: int | None = None,
        delegatee_proof: str | None = None,
        liability_statements: list[str] | None = None,
        argument_constraints_chain: list[dict[str, Any]] | None = None,
    ) -> dict[str, object]:
        """Authorize one exact action against a signed delegation chain and live revocation state."""
        principal = _principal_from_token(get_access_token(), resource_server_url=resource_value)
        if principal is None:
            return {"decision": "indeterminate", "allowed": False, "reason": "authenticated_tenant_subject_required", "fail_closed": True}
        if ADAE_SCOPE_AUTHORIZE not in principal.scopes:
            return {"decision": "denied", "allowed": False, "reason": "missing_scope", "fail_closed": True}
        if any(not isinstance(value, str) or not value or len(value) > 256 for value in (action, resource, audience)):
            return {"decision": "denied", "allowed": False, "reason": "invalid_action_resource_or_audience", "fail_closed": True}
        if (
            isinstance(amount_minor, bool)
            or not isinstance(amount_minor, int)
            or amount_minor < 0
            or amount_minor > 10**24 - 1
            or (amount_minor > 0 and (not isinstance(currency, str) or len(currency) != 3))
        ):
            return {"decision": "denied", "allowed": False, "reason": "invalid_amount_or_currency", "fail_closed": True}
        try:
            safe_parameters = _validated_action_parameters(parameters or {})
            for field_name, value in (
                ("revocation_epoch", revocation_epoch),
                ("revocation_epoch_observed_at", revocation_epoch_observed_at),
            ):
                if value is not None and (isinstance(value, bool) or not isinstance(value, int) or value < 0):
                    raise ValueError(f"{field_name} must be a non-negative integer")
            if delegatee_proof is not None and (
                not isinstance(delegatee_proof, str) or not delegatee_proof or len(delegatee_proof) > 8192
            ):
                raise ValueError("delegatee_proof must be a bounded compact JWS")
            if liability_statements is None:
                safe_liability_statements: tuple[str, ...] = ()
            elif (
                not isinstance(liability_statements, list)
                or len(liability_statements) > 16
                or any(not isinstance(item, str) or not item or len(item) > 65_536 for item in liability_statements)
            ):
                raise ValueError("liability_statements must be at most 16 bounded signed COSE strings")
            else:
                safe_liability_statements = tuple(liability_statements)
            chain, chain_digest = _validated_chain(delegation_chain)
            safe_argument_constraints_chain = _validated_argument_constraints_chain(argument_constraints_chain)
            if safe_argument_constraints_chain is not None and len(safe_argument_constraints_chain) != len(chain):
                raise ValueError("argument_constraints_chain must contain one envelope per delegation hop")
            identity_binding = None
            delegation_binding = None
            if require_cross_layer_binding:
                identity_binding, delegation_binding = verify_delegation_binding(
                    ctx, principal, chain, action=action, resource=resource
                )
            request = McpActionRequest(
                principal=principal,
                action=action,
                resource=resource,
                audience=audience,
                delegation_chain=chain,
                delegation_digest=chain_digest,
                request_id=str(uuid.uuid4()),
                amount_minor=amount_minor,
                currency=currency,
                parameters=safe_parameters,
                cross_layer_identity=identity_binding,
                cross_layer_binding=delegation_binding,
                revocation_epoch=revocation_epoch,
                revocation_epoch_observed_at=revocation_epoch_observed_at,
                delegatee_proof=delegatee_proof,
                liability_statements=safe_liability_statements,
                argument_constraints_chain=safe_argument_constraints_chain,
            )
            if (
                safe_argument_constraints_chain is not None
                and getattr(backend, "supports_argument_constraints", False) is not True
            ):
                raise McpIntegrationError(
                    "configured authorization backend does not advertise argument-constraint enforcement"
                )
            decision = await backend.authorize_action(request)
            if not isinstance(decision, McpAuthorizationDecision):
                raise McpIntegrationError("backend returned an invalid decision type")
            decision.validate(request)
        except Exception:  # noqa: BLE001 - authorization uncertainty must fail closed
            return {"decision": "indeterminate", "allowed": False, "reason": "authorization_backend_unavailable_or_invalid", "fail_closed": True}
        return {
            "decision": "allowed" if decision.allowed else "denied",
            "allowed": decision.allowed,
            "decision_id": decision.decision_id,
            "evidence_digest": decision.evidence_digest,
            "delegation_digest": decision.delegation_digest,
            "policy_version": decision.policy_version,
            "revocation_current_epoch": decision.revocation_current_epoch,
            "revocation_acknowledged_epoch": decision.revocation_acknowledged_epoch,
            "revocation_fresh": decision.revocation_fresh,
            "action_jti": decision.action_jti,
            "action_digest": decision.action_digest,
            "reason": decision.reason,
            "fail_closed": not decision.allowed,
        }

    if execution_gateway is not None:
        @server.tool(name="adae_execute_action")
        async def adae_execute_action(
            ctx: Context, action_jti: str, action_digest: str
        ) -> dict[str, object]:
            """Execute only an action whose receipt is re-verified and atomically claimed."""
            principal = _principal_from_token(get_access_token(), resource_server_url=resource_value)
            if principal is None:
                return {"decision": "indeterminate", "executed": False,
                        "reason": "authenticated_tenant_subject_required", "fail_closed": True}
            if ADAE_SCOPE_EXECUTE not in principal.scopes:
                return {"decision": "denied", "executed": False,
                        "reason": "missing_scope", "fail_closed": True}
            if (not isinstance(action_jti, str) or not action_jti or len(action_jti) > 256
                    or not isinstance(action_digest, str) or not _SHA256_RE.fullmatch(action_digest)):
                return {"decision": "denied", "executed": False,
                        "reason": "invalid_receipt_reference", "fail_closed": True}
            identity_binding = None
            if require_cross_layer_binding:
                try:
                    identity_binding = verify_transport_identity(ctx, principal)
                except McpIntegrationError:
                    return {"decision": "denied", "executed": False,
                            "reason": "transport_identity_binding_failed", "fail_closed": True}
            try:
                execution_arguments = {
                    "principal": principal,
                    "action_jti": action_jti,
                    "action_digest": action_digest,
                }
                if identity_binding is not None:
                    execution_arguments["cross_layer_identity"] = identity_binding
                outcome = await execution_gateway.execute(**execution_arguments)
            except Exception:  # noqa: BLE001 - execution uncertainty must fail closed
                return {"decision": "indeterminate", "executed": False,
                        "reason": "execution_gateway_unavailable_or_rejected", "fail_closed": True}
            return {
                "decision": "executed" if outcome.status == "succeeded" else outcome.status,
                "executed": outcome.status == "succeeded",
                "action_jti": outcome.action_jti,
                "action_digest": outcome.action_digest,
                "attempt_id": outcome.attempt_id,
                "idempotency_key": outcome.idempotency_key,
                "result": dict(outcome.result),
                "result_digest": outcome.result_digest,
                "event_digest": outcome.event_digest,
                "fail_closed": outcome.status != "succeeded",
            }

    @server.tool(name="adae_check_revocation")
    async def adae_check_revocation(
        ctx: Context,
        delegation_chain: list[dict[str, Any]],
    ) -> dict[str, object]:
        """Check revocation state for every delegation in the supplied signed chain."""
        principal = _principal_from_token(get_access_token(), resource_server_url=resource_value)
        if principal is None:
            return {"state": "unknown", "fresh": False, "reason": "authenticated_tenant_subject_required", "fail_closed": True}
        if ADAE_SCOPE_REVOCATION_READ not in principal.scopes:
            return {"state": "unknown", "fresh": False, "reason": "missing_scope", "fail_closed": True}
        try:
            chain, chain_digest = _validated_chain(delegation_chain)
            identity_binding = None
            delegation_binding = None
            if require_cross_layer_binding:
                terminal = chain[-1].get("payload")
                actions = terminal.get("actions") if isinstance(terminal, Mapping) else None
                resources = terminal.get("resources") if isinstance(terminal, Mapping) else None
                if not isinstance(actions, list) or not actions or not isinstance(resources, list) or not resources:
                    raise McpIntegrationError("delegation chain does not contain a bounded action/resource set")
                identity_binding, delegation_binding = verify_delegation_binding(
                    ctx, principal, chain, action=min(actions), resource=min(resources)
                )
            request = McpRevocationRequest(
                principal=principal,
                delegation_chain=chain,
                delegation_digest=chain_digest,
                request_id=str(uuid.uuid4()),
                cross_layer_identity=identity_binding,
                cross_layer_binding=delegation_binding,
            )
            status = await backend.check_revocation(request)
            if not isinstance(status, McpRevocationStatus):
                raise McpIntegrationError("backend returned an invalid revocation status type")
            status.validate(request)
        except Exception:  # noqa: BLE001 - revocation uncertainty must fail closed
            return {"state": "unknown", "fresh": False, "reason": "revocation_backend_unavailable_or_invalid", "fail_closed": True}
        effective_state = status.state
        if effective_state == "clear" and not status.fresh:
            effective_state = "unknown"
        return {
            "state": effective_state,
            "fresh": status.fresh,
            "current_epoch": status.current_epoch,
            "acknowledged_epoch": status.acknowledged_epoch,
            "delegation_digest": status.delegation_digest,
            "checked_at": status.checked_at,
            "reason": status.reason,
            "fail_closed": effective_state != "clear" or not status.fresh,
        }

    return server
