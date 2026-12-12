from __future__ import annotations

import asyncio
import base64
import importlib
import inspect
import logging
import os
import secrets
import socket
import ssl
import stat
from collections.abc import Awaitable, Callable
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from .canonical_json import sha256_json
from .connection_guard import (
    LedgerRevocationOracle,
    RevocationConnectionGuard,
    TransportIdentity,
    with_anycorn_connection_state,
)
from .host_runtime import ProductionHostRuntime
from .interop import parse_spiffe_id
from .pq_tls_observation import PQTLSObservationError, PQTLSObservationVerifier
from .x509_crl import PemFileX509CrlProvider
from .x509_svid import SpiffeX509SvidError, SpiffeX509SvidVerifier
from .x509_tls_rotation import ReloadableSpiffeTlsContext, SpiffeTlsRouterConfigMixin

logger = logging.getLogger(__name__)


class HostStartupError(RuntimeError):
    """The configured production runtime factory is invalid or unavailable."""


RuntimeFactory = Callable[[], ProductionHostRuntime | Awaitable[ProductionHostRuntime]]


@dataclass(frozen=True, slots=True)
class HostMtlsConfig:
    server_certfile: str | None
    server_keyfile: str | None
    trust_bundle_file: str | None
    verifier: SpiffeX509SvidVerifier | None
    rotation_enabled: bool = False
    server_spiffe_id: str | None = None
    server_name: str | None = None
    trust_domain: str | None = None
    allowed_peer_spiffe_ids: tuple[str, ...] = ()
    require_crl: bool = False
    crl_file: str | None = None


def _read_host_identity_file(path_value: str, *, secret: bool, maximum_bytes: int = 512 * 1024) -> bytes:
    path = Path(path_value)
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0)
    try:
        descriptor = os.open(path, flags)
    except OSError as exc:
        raise HostStartupError(f"ADAE mTLS identity file {path.name} is unavailable") from exc
    try:
        info = os.fstat(descriptor)
        if not stat.S_ISREG(info.st_mode) or not 1 <= info.st_size <= maximum_bytes:
            raise HostStartupError(f"ADAE mTLS identity file {path.name} has an invalid type or size")
        if secret and info.st_mode & 0o077:
            raise HostStartupError(f"ADAE mTLS private key {path.name} must not be group/world accessible")
        if not secret and info.st_mode & 0o022:
            raise HostStartupError(f"ADAE mTLS trust/certificate file {path.name} must not be group/world writable")
        chunks: list[bytes] = []
        remaining = maximum_bytes + 1
        while remaining:
            chunk = os.read(descriptor, min(65536, remaining))
            if not chunk:
                break
            chunks.append(chunk)
            remaining -= len(chunk)
        content = b"".join(chunks)
        if len(content) > maximum_bytes:
            raise HostStartupError(f"ADAE mTLS identity file {path.name} exceeds its size limit")
        return content
    finally:
        os.close(descriptor)


def _load_host_mtls_config(environ: dict[str, str] | os._Environ[str] | None = None) -> HostMtlsConfig | None:
    env = os.environ if environ is None else environ
    enabled = env.get("ADAE_REQUIRE_MTLS", "false").lower()
    if enabled not in {"true", "false", "1", "0", "yes", "no"}:
        raise HostStartupError("ADAE_REQUIRE_MTLS must be true or false")
    if enabled not in {"true", "1", "yes"}:
        return None
    server_spiffe_id = env.get("ADAE_SPIFFE_X509_SVID_ID")
    if server_spiffe_id:
        required_rotation = (
            "ADAE_SPIFFE_WORKLOAD_API_SOCKET",
            "ADAE_MTLS_SERVER_NAME",
            "ADAE_TRANSPORT_TRUST_DOMAIN",
            "ADAE_TRANSPORT_ALLOWED_SPIFFE_IDS",
        )
        missing_rotation = [name for name in required_rotation if not env.get(name)]
        if missing_rotation:
            raise HostStartupError("SPIRE-backed mTLS rotation is missing: " + ", ".join(missing_rotation))
        socket_path = Path(env["ADAE_SPIFFE_WORKLOAD_API_SOCKET"])
        if not socket_path.is_absolute():
            raise HostStartupError("ADAE_SPIFFE_WORKLOAD_API_SOCKET must be an absolute Unix socket path")
        trust_domain = env["ADAE_TRANSPORT_TRUST_DOMAIN"]
        try:
            server_identity = parse_spiffe_id(server_spiffe_id)
        except ValueError as exc:
            raise HostStartupError("ADAE_SPIFFE_X509_SVID_ID is not a valid SPIFFE workload ID") from exc
        if server_identity.trust_domain != trust_domain or not server_identity.path:
            raise HostStartupError("ADAE_SPIFFE_X509_SVID_ID must be a workload ID in ADAE_TRANSPORT_TRUST_DOMAIN")
        allowed_ids = tuple(item.strip() for item in env["ADAE_TRANSPORT_ALLOWED_SPIFFE_IDS"].split(",") if item.strip())
        if not allowed_ids:
            raise HostStartupError("ADAE_TRANSPORT_ALLOWED_SPIFFE_IDS must contain at least one SPIFFE ID")
        try:
            for value in allowed_ids:
                peer = parse_spiffe_id(value)
                if peer.trust_domain != trust_domain or not peer.path:
                    raise ValueError("peer identity must be a workload ID in the configured trust domain")
        except ValueError as exc:
            raise HostStartupError("ADAE_TRANSPORT_ALLOWED_SPIFFE_IDS contains an invalid or cross-domain identity") from exc
        crl_value = env.get("ADAE_REQUIRE_SPIFFE_X509_CRL", "false").lower()
        if crl_value not in {"true", "false", "1", "0", "yes", "no"}:
            raise HostStartupError("ADAE_REQUIRE_SPIFFE_X509_CRL must be true or false")
        require_crl = crl_value in {"true", "1", "yes"}
        crl_file = env.get("ADAE_SPIFFE_X509_CRL_FILE") or None
        if crl_file is not None and not Path(crl_file).is_absolute():
            raise HostStartupError("ADAE_SPIFFE_X509_CRL_FILE must be an absolute path")
        return HostMtlsConfig(
            server_certfile=None,
            server_keyfile=None,
            trust_bundle_file=None,
            verifier=None,
            rotation_enabled=True,
            server_spiffe_id=server_identity.value,
            server_name=env["ADAE_MTLS_SERVER_NAME"],
            trust_domain=trust_domain,
            allowed_peer_spiffe_ids=allowed_ids,
            require_crl=require_crl,
            crl_file=crl_file,
        )
    if env.get("ADAE_SPIFFE_X509_CRL_FILE"):
        raise HostStartupError(
            "ADAE_SPIFFE_X509_CRL_FILE is supported only with SPIRE-managed X.509 mode"
        )
    static_crl_value = env.get("ADAE_REQUIRE_SPIFFE_X509_CRL", "false").lower()
    if static_crl_value not in {"true", "false", "1", "0", "yes", "no"}:
        raise HostStartupError("ADAE_REQUIRE_SPIFFE_X509_CRL must be true or false")
    if static_crl_value in {"true", "1", "yes"}:
        raise HostStartupError(
            "ADAE_REQUIRE_SPIFFE_X509_CRL requires SPIRE-managed X.509 mode; "
            "static certificate-file mTLS has no configured CRL distribution source"
        )
    required = (
        "ADAE_MTLS_SERVER_CERTFILE", "ADAE_MTLS_SERVER_KEYFILE",
        "ADAE_MTLS_CA_FILE", "ADAE_TRANSPORT_TRUST_DOMAIN",
        "ADAE_TRANSPORT_ALLOWED_SPIFFE_IDS",
    )
    missing = [name for name in required if not env.get(name)]
    if missing:
        raise HostStartupError("missing mTLS host settings: " + ", ".join(missing))
    certfile = env["ADAE_MTLS_SERVER_CERTFILE"]
    keyfile = env["ADAE_MTLS_SERVER_KEYFILE"]
    trust_file = env["ADAE_MTLS_CA_FILE"]
    trust_bundle = _read_host_identity_file(trust_file, secret=False)
    _read_host_identity_file(certfile, secret=False)
    _read_host_identity_file(keyfile, secret=True)
    allowed_ids = tuple(item.strip() for item in env["ADAE_TRANSPORT_ALLOWED_SPIFFE_IDS"].split(",") if item.strip())
    if not allowed_ids:
        raise HostStartupError("ADAE_TRANSPORT_ALLOWED_SPIFFE_IDS must contain at least one SPIFFE ID")
    try:
        verifier = SpiffeX509SvidVerifier(
            trust_bundle_pem=trust_bundle,
            trust_domain=env["ADAE_TRANSPORT_TRUST_DOMAIN"],
            allowed_spiffe_ids=allowed_ids,
        )
    except (ValueError, TypeError) as exc:
        raise HostStartupError("ADAE mTLS SPIFFE trust settings are invalid") from exc
    return HostMtlsConfig(
        server_certfile=certfile,
        server_keyfile=keyfile,
        trust_bundle_file=trust_file,
        verifier=verifier,
    )


def _bind_private_host_unix_socket(socket_path: Path) -> tuple[socket.socket, int, int]:
    """Bind the local Go-proxy hop with owner-only socket permissions."""
    if not socket_path.is_absolute():
        raise HostStartupError("ADAE_HOST_UNIX_SOCKET must be an absolute path")
    parent = socket_path.parent
    try:
        parent_info = parent.lstat()
        resolved_parent = parent.resolve(strict=True)
        if (
            not stat.S_ISDIR(parent_info.st_mode)
            or resolved_parent != parent
            or parent_info.st_uid != os.geteuid()
            or parent_info.st_mode & 0o077
            or parent_info.st_mode & 0o300 != 0o300
        ):
            raise HostStartupError("ASGI Unix-socket directory must be canonical, service-owned, private and writable only by the service user")
        if socket_path.exists() or socket_path.is_symlink():
            raise HostStartupError("ASGI Unix-socket path already exists; remove only a confirmed stale socket before startup")
    except OSError as exc:
        raise HostStartupError("ASGI Unix-socket directory is unavailable") from exc
    listener = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    created_identity: tuple[int, int] | None = None
    try:
        listener.bind(str(socket_path))
        created_info = socket_path.lstat()
        created_identity = (created_info.st_dev, created_info.st_ino)
        os.chmod(socket_path, 0o600)
        listener.listen(2048)
        socket_info = socket_path.lstat()
        if (
            not stat.S_ISSOCK(socket_info.st_mode)
            or stat.S_IMODE(socket_info.st_mode) != 0o600
            or (socket_info.st_dev, socket_info.st_ino) != created_identity
        ):
            raise HostStartupError("ASGI Unix socket did not retain owner-only permissions and identity")
        return listener, socket_info.st_dev, socket_info.st_ino
    except Exception:
        listener.close()
        if created_identity is not None:
            _remove_private_host_unix_socket(socket_path, *created_identity)
        raise


def _remove_private_host_unix_socket(socket_path: Path, device: int, inode: int) -> None:
    """Remove only the exact socket inode created by this host process."""
    try:
        current = socket_path.lstat()
    except FileNotFoundError:
        return
    if stat.S_ISSOCK(current.st_mode) and current.st_dev == device and current.st_ino == inode:
        socket_path.unlink()


def load_runtime_factory(specification: str) -> RuntimeFactory:
    """Load a trusted deployment-owned module:function runtime factory."""
    if not isinstance(specification, str) or specification.count(":") != 1:
        raise HostStartupError("ADAE_HOST_FACTORY must use the module:function format")
    module_name, attribute_name = specification.split(":", 1)
    if not module_name or not attribute_name or any(not part.isidentifier() for part in module_name.split(".")) or not attribute_name.isidentifier():
        raise HostStartupError("ADAE_HOST_FACTORY must identify a Python module and callable")
    try:
        module = importlib.import_module(module_name)
        factory = getattr(module, attribute_name)
    except (ImportError, AttributeError) as exc:
        raise HostStartupError("configured ADAE host factory could not be loaded") from exc
    if not callable(factory):
        raise HostStartupError("configured ADAE host factory is not callable")
    return factory


class ManagedRuntimeASGI:
    """Serve a host-built ADAE runtime with explicit ASGI lifespan ownership.

    The factory is deployment-owned because customer execution adapters,
    identity sources and trust configuration must never be guessed by ADAE.
    The inner MCP ASGI lifespan is forwarded so its session manager starts and
    shuts down normally. Database readiness errors are intentionally generic.
    """

    def __init__(
        self,
        runtime_factory: RuntimeFactory,
        *,
        edge_secret: str | None = None,
        transport_peer_verifier: SpiffeX509SvidVerifier | None = None,
        require_cross_layer_binding: bool = False,
        x509_server_spiffe_id: str | None = None,
        x509_server_name: str | None = None,
        x509_trust_domain: str | None = None,
        x509_allowed_peer_spiffe_ids: tuple[str, ...] = (),
        x509_require_crl: bool = False,
        x509_crl_file: str | None = None,
        require_connection_revocation_guard: bool = False,
        require_revocation_epoch_header: bool = False,
        pq_tls_observation_verifier: PQTLSObservationVerifier | None = None,
        require_pq_tls_observation: bool = False,
    ) -> None:
        if not callable(runtime_factory):
            raise TypeError("runtime_factory must be callable")
        if edge_secret is not None and (not isinstance(edge_secret, str) or not edge_secret.isascii() or len(edge_secret) < 32):
            raise ValueError('edge_secret must contain at least 32 ASCII characters')
        self._runtime_factory = runtime_factory
        self._edge_secret = edge_secret
        self._transport_peer_verifier = transport_peer_verifier
        if not isinstance(require_cross_layer_binding, bool):
            raise TypeError("require_cross_layer_binding must be boolean")
        self._require_cross_layer_binding = require_cross_layer_binding
        if not isinstance(require_pq_tls_observation, bool):
            raise TypeError("require_pq_tls_observation must be boolean")
        if require_pq_tls_observation and (
            pq_tls_observation_verifier is None
            or not pq_tls_observation_verifier.requires_peer_chain_verification
        ):
            raise ValueError("required PQ TLS observations need an independently verifying SPIFFE peer-chain verifier")
        self._pq_tls_observation_verifier = pq_tls_observation_verifier
        self._require_pq_tls_observation = require_pq_tls_observation
        self._x509_server_spiffe_id = x509_server_spiffe_id
        self._x509_server_name = x509_server_name
        self._x509_trust_domain = x509_trust_domain
        self._x509_allowed_peer_spiffe_ids = tuple(x509_allowed_peer_spiffe_ids)
        self._x509_require_crl = x509_require_crl
        self._x509_crl_file = x509_crl_file
        if not isinstance(require_connection_revocation_guard, bool) or not isinstance(require_revocation_epoch_header, bool):
            raise TypeError("connection revocation guard settings must be booleans")
        if require_revocation_epoch_header and not require_connection_revocation_guard:
            raise ValueError("revocation epoch header enforcement requires the connection revocation guard")
        if (
            require_connection_revocation_guard
            and self._transport_peer_verifier is None
            and self._x509_server_spiffe_id is None
            and self._pq_tls_observation_verifier is None
        ):
            raise ValueError("connection revocation guard requires verified mTLS or Go PQ TLS transport identity")
        self._require_connection_revocation_guard = require_connection_revocation_guard
        self._require_revocation_epoch_header = require_revocation_epoch_header
        self._connection_guard: RevocationConnectionGuard | None = None
        if self._x509_server_spiffe_id is not None:
            if not self._x509_server_name:
                raise ValueError("SPIRE TLS rotation requires an exact server DNS name")
            server_identity = parse_spiffe_id(self._x509_server_spiffe_id)
            if not self._x509_trust_domain or server_identity.trust_domain != self._x509_trust_domain:
                raise ValueError("X.509 server identity must match the configured transport trust domain")
            if not self._x509_allowed_peer_spiffe_ids:
                raise ValueError("X.509 rotation requires an explicit client SPIFFE allowlist")
        self._tls_rotation: ReloadableSpiffeTlsContext | None = None
        self._runtime: ProductionHostRuntime | Any | None = None

    async def on_revocation(self, subject_digests: Any) -> list[str]:
        """Invalidate live HTTP connections bound to newly revoked subjects.

        The revocation worker/stream consumer owned by the deployment should call
        this after committing a verified revocation event. Future requests are
        also checked synchronously by the guard, even if no close hook exists.
        """
        if self._connection_guard is None:
            return []
        return await self._connection_guard.on_revocation(subject_digests)

    @staticmethod
    def _connection_identity_resolver(runtime: Any):
        async def resolve(scope: dict[str, Any]) -> TransportIdentity | None:
            state = scope.get("state")
            if not isinstance(state, dict):
                return None
            peer = state.get("adae_verified_transport_peer")
            connection_id = state.get("adae_transport_connection_id")
            if peer is None or not isinstance(connection_id, str) or not connection_id:
                return None
            spiffe_id = getattr(peer, "spiffe_id", None)
            fingerprint = getattr(peer, "sha256_fingerprint", None)
            if spiffe_id is None or not isinstance(fingerprint, str):
                return None
            raw_fingerprint = bytes.fromhex(fingerprint)
            cert_thumbprint = base64.urlsafe_b64encode(raw_fingerprint).rstrip(b"=").decode("ascii")
            trust_domain = getattr(spiffe_id, "trust_domain", None)
            value = getattr(spiffe_id, "value", None)
            if not isinstance(trust_domain, str) or not isinstance(value, str):
                return None
            tenant_id = await runtime.ledger.resolve_tenant_for_trust_domain(trust_domain=trust_domain)
            return TransportIdentity(
                connection_id=connection_id,
                spiffe_id=value,
                cert_thumbprint=cert_thumbprint,
                tenant_id=tenant_id,
            )

        return resolve

    def create_tls_router_context(self, config: Any) -> ssl.SSLContext:
        rotation = self._tls_rotation
        if rotation is None:
            raise HostStartupError("SPIRE TLS rotation has not completed startup")
        return rotation.create_router_context(
            ciphers=getattr(config, "ciphers", "ECDHE+AESGCM"),
            alpn_protocols=tuple(getattr(config, "alpn_protocols", ("h2", "http/1.1"))),
        )

    async def __call__(self, scope: dict[str, Any], receive: Any, send: Any) -> None:
        scope_type = scope.get("type")
        if scope_type == "lifespan":
            await self._run_lifespan(scope, receive, send)
            return
        if scope_type == "websocket" and self._require_pq_tls_observation:
            await send({"type": "websocket.close", "code": 1008, "reason": "PQ TLS bridge supports HTTP requests only"})
            return
        if scope_type == "http":
            path = scope.get("path", "")
            method = scope.get("method", "GET")
            if path == "/health/live" and method == "GET":
                await self._respond(send, 200, b"ok")
                return
            if path == "/health/ready" and method == "GET":
                runtime = self._runtime
                if runtime is None:
                    await self._respond(send, 503, b"not ready")
                    return
                ready = await runtime.ledger.health_check()
                await self._respond(send, 200 if ready else 503, b"ready" if ready else b"not ready")
                return
            if self._require_pq_tls_observation:
                verifier = self._pq_tls_observation_verifier
                if verifier is None:
                    await self._respond(send, 503, b"PQ TLS transport verifier unavailable")
                    return
                try:
                    observation, replay_receive = await verifier.verify_asgi_request(
                        scope,
                        receive,
                        nonce_consumer=self._consume_pq_tls_nonce,
                    )
                    state = scope.setdefault("state", {})
                    if not isinstance(state, dict):
                        raise PQTLSObservationError("ASGI request state is unavailable")
                    state["adae_pq_tls_observation"] = observation
                    state["adae_verified_transport_peer"] = observation
                    state["adae_transport_connection_id"] = observation.connection_id
                    receive = replay_receive
                except PQTLSObservationError:
                    await self._respond(send, 403, b"authenticated PQ TLS transport required")
                    return
            if self._edge_secret is not None:
                edge_headers = [
                    value for name, value in scope.get("headers", [])
                    if name.lower() == b"x-adae-edge-authorization"
                ]
                if len(edge_headers) != 1:
                    await self._respond(send, 403, b"edge authorization required")
                    return
                try:
                    supplied_secret = edge_headers[0].decode("utf-8")
                except UnicodeDecodeError:
                    await self._respond(send, 403, b"edge authorization required")
                    return
                if not secrets.compare_digest(supplied_secret, self._edge_secret):
                    await self._respond(send, 403, b"edge authorization required")
                    return
            if self._transport_peer_verifier is not None:
                try:
                    verified_peer = self._transport_peer_verifier.verify_asgi_tls_scope(scope)
                    state = scope.setdefault("state", {})
                    if not isinstance(state, dict):
                        raise SpiffeX509SvidError("ASGI request state is unavailable")
                    client_endpoint = scope.get("client")
                    server_endpoint = scope.get("server")
                    if (
                        not isinstance(client_endpoint, (tuple, list))
                        or len(client_endpoint) < 2
                        or not isinstance(server_endpoint, (tuple, list))
                        or len(server_endpoint) < 2
                    ):
                        raise SpiffeX509SvidError("live TLS socket endpoints are unavailable")
                    observation = state.get("adae_pq_tls_observation")
                    if observation is not None and observation.peer_spiffe_id != verified_peer.spiffe_id.value:
                        raise SpiffeX509SvidError("Go PQ TLS observation and ASGI TLS peer identities disagree")
                    state["adae_verified_transport_peer"] = verified_peer
                    state["adae_transport_connection_id"] = sha256_json({
                        "client": [str(client_endpoint[0]), int(client_endpoint[1])],
                        "server": [str(server_endpoint[0]), int(server_endpoint[1])],
                        "peer_sha256": verified_peer.sha256_fingerprint,
                    })
                except SpiffeX509SvidError:
                    await self._respond(send, 403, b"mutual TLS workload identity required")
                    return
            runtime = self._runtime
            if runtime is None:
                await self._respond(send, 503, b"service unavailable")
                return
            if self._require_connection_revocation_guard:
                guard = self._connection_guard
                if guard is None:
                    await self._respond(send, 503, b"revocation guard unavailable")
                    return
                await guard(scope, receive, send)
            else:
                await runtime.app(scope, receive, send)
            return
        raise RuntimeError(f"unsupported ASGI scope type: {scope_type!r}")

    async def _consume_pq_tls_nonce(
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
        expires_at: Any,
    ) -> bool:
        runtime = self._runtime
        ledger = getattr(runtime, "ledger", None) if runtime is not None else None
        consumer = getattr(ledger, "consume_transport_observer_nonce", None)
        if not callable(consumer):
            raise HostStartupError("durable observer nonce storage is unavailable")
        return await consumer(
            tenant_id=tenant_id,
            observer_kid=observer_kid,
            observer_key_sha256=observer_key_sha256,
            target_spiffe_id=target_spiffe_id,
            policy_epoch=policy_epoch,
            policy_digest=policy_digest,
            policy_signer_key_id=policy_signer_key_id,
            policy_signer_algorithm=policy_signer_algorithm,
            policy_signer_public_key_bytes=policy_signer_public_key_bytes,
            nonce=nonce,
            expires_at=expires_at,
        )

    @staticmethod
    async def _respond(send: Any, status: int, body: bytes) -> None:
        headers = [
            (b"content-type", b"text/plain; charset=utf-8"),
            (b"cache-control", b"no-store"),
            (b"x-content-type-options", b"nosniff"),
        ]
        await send({"type": "http.response.start", "status": status, "headers": headers})
        await send({"type": "http.response.body", "body": body})

    async def _run_lifespan(self, scope: dict[str, Any], receive: Any, send: Any) -> None:
        runtime = None
        child_task: asyncio.Task[None] | None = None
        child_receive: asyncio.Queue[dict[str, Any]] | None = None
        child_send: asyncio.Queue[dict[str, Any]] | None = None

        while True:
            event = await receive()
            event_type = event.get("type")
            if event_type == "lifespan.startup":
                try:
                    candidate = self._runtime_factory()
                    runtime = await candidate if inspect.isawaitable(candidate) else candidate
                    if runtime is None or not callable(getattr(runtime, "close", None)) or not callable(getattr(runtime, "app", None)):
                        raise HostStartupError("runtime factory must return an object with an ASGI app and close method")
                    runtime_ledger = getattr(runtime, "ledger", None)
                    if not callable(getattr(runtime_ledger, "health_check", None)):
                        raise HostStartupError("runtime factory must return a ledger with a health check")
                    if self._x509_server_spiffe_id is not None:
                        workload_client = getattr(runtime, "x509_workload_api_client", None)
                        if workload_client is None:
                            raise HostStartupError("SPIRE-backed mTLS rotation requires a live X.509 Workload API client in the runtime")
                        rotation = ReloadableSpiffeTlsContext(
                            trust_domain=str(self._x509_trust_domain),
                            server_spiffe_id=self._x509_server_spiffe_id,
                            server_name=str(self._x509_server_name),
                            allowed_peer_spiffe_ids=self._x509_allowed_peer_spiffe_ids,
                            require_server_crl=self._x509_require_crl,
                            require_peer_crl=self._x509_require_crl,
                            additional_crl_provider=(
                                PemFileX509CrlProvider(self._x509_crl_file)
                                if self._x509_crl_file else None
                            ),
                        )
                        await rotation.start(workload_client)
                        self._tls_rotation = rotation
                        self._transport_peer_verifier = rotation.peer_verifier
                    if self._require_cross_layer_binding:
                        transport_verifier = self._transport_peer_verifier or self._pq_tls_observation_verifier
                        if transport_verifier is None:
                            raise HostStartupError("cross-layer runtime requires a live mTLS or Go PQ TLS transport verifier")
                        cross_layer = getattr(runtime, "cross_layer_verifier", None)
                        if cross_layer is None:
                            raise HostStartupError("cross-layer runtime factory did not install a trusted binding verifier")
                        if getattr(cross_layer, "trust_domain", None) != transport_verifier.trust_domain:
                            raise HostStartupError("cross-layer and authenticated transport trust domains do not match")
                        relay_peers = set(getattr(cross_layer, "relay_policy", {}))
                        if not relay_peers or not relay_peers.issubset(transport_verifier.allowed_spiffe_ids):
                            raise HostStartupError("authenticated transport allowlist does not cover the configured relay policy peers")
                    if (
                        self._pq_tls_observation_verifier is not None
                        and self._pq_tls_observation_verifier.requires_persistent_replay
                        and not callable(getattr(runtime_ledger, "consume_transport_observer_nonce", None))
                    ):
                        raise HostStartupError(
                            "signed PQ TLS observation mode requires the durable PostgreSQL observer nonce RPC"
                        )
                    if self._require_connection_revocation_guard:
                        required_ledger_methods = (
                            "get_effective_revoked_subjects",
                            "get_revocation_epoch",
                            "resolve_tenant_for_trust_domain",
                        )
                        if any(not callable(getattr(runtime_ledger, method, None)) for method in required_ledger_methods):
                            raise HostStartupError("runtime ledger lacks the v4 per-connection revocation contract")
                        self._connection_guard = RevocationConnectionGuard(
                            runtime.app,
                            oracle=LedgerRevocationOracle(runtime_ledger),
                            identity_resolver=self._connection_identity_resolver(runtime),
                            require_identity=True,
                            require_epoch_header=self._require_revocation_epoch_header,
                            require_certificate_bound_token=True,
                        )
                    child_receive = asyncio.Queue()
                    child_send = asyncio.Queue()
                    child_task = asyncio.create_task(runtime.app(scope, child_receive.get, child_send.put))
                    self._runtime = runtime
                    await child_receive.put(event)
                    child_event = await child_send.get()
                    if child_event.get("type") == "lifespan.startup.failed":
                        if self._tls_rotation is not None:
                            await self._tls_rotation.close()
                            self._tls_rotation = None
                        await runtime.close()
                        self._runtime = None
                    await send(child_event)
                    if child_event.get("type") != "lifespan.startup.complete":
                        if child_task is not None:
                            await child_task
                        return
                except Exception as exc:  # noqa: BLE001 - any host dependency failure must fail startup closed
                    self._runtime = None
                    self._connection_guard = None
                    if self._tls_rotation is not None:
                        try:
                            await self._tls_rotation.close()
                        except Exception as cleanup_exc:  # noqa: BLE001 - preserve original startup failure
                            logger.error("ADAE TLS rotation cleanup failed (%s)", type(cleanup_exc).__name__)
                        self._tls_rotation = None
                    if runtime is not None:
                        try:
                            await runtime.close()
                        except Exception as cleanup_exc:  # noqa: BLE001 - preserve the original startup failure
                            logger.error("ADAE runtime cleanup failed (%s)", type(cleanup_exc).__name__)
                    await send({
                        "type": "lifespan.startup.failed",
                        "message": f"ADAE host startup failed ({type(exc).__name__})",
                    })
                    return
            elif event_type == "lifespan.shutdown":
                if runtime is None or child_receive is None or child_send is None or child_task is None:
                    await send({"type": "lifespan.shutdown.complete"})
                    return
                await child_receive.put(event)
                child_event = await child_send.get()
                await child_task
                try:
                    if self._tls_rotation is not None:
                        await self._tls_rotation.close()
                        self._tls_rotation = None
                    await runtime.close()
                    response = child_event
                except Exception as exc:  # noqa: BLE001 - cleanup failure must not be reported as healthy shutdown
                    response = {
                        "type": "lifespan.shutdown.failed",
                        "message": f"ADAE host shutdown failed ({type(exc).__name__})",
                    }
                self._runtime = None
                self._connection_guard = None
                await send(response)
                return
            else:
                await send({
                    "type": "lifespan.startup.failed",
                    "message": "unsupported ASGI lifespan event",
                })
                return


def create_host_app_from_env() -> ManagedRuntimeASGI:
    """Construct the serving app from a deployment-owned runtime factory."""
    specification = os.environ.get("ADAE_HOST_FACTORY", "")
    if not specification:
        raise HostStartupError("ADAE_HOST_FACTORY is required; supply a trusted module:function factory")
    edge_auth_required = os.environ.get("ADAE_REQUIRE_EDGE_AUTH", "true").lower()
    if edge_auth_required not in {"true", "false"}:
        raise HostStartupError("ADAE_REQUIRE_EDGE_AUTH must be true or false")
    edge_secret = os.environ.get("ADAE_EDGE_SHARED_SECRET")
    if edge_auth_required == "true" and (edge_secret is None or not edge_secret.isascii() or len(edge_secret) < 32):
        raise HostStartupError("ADAE_EDGE_SHARED_SECRET must contain at least 32 ASCII characters when edge authorization is required")
    mtls = _load_host_mtls_config()
    pq_observation_required_value = os.environ.get("ADAE_REQUIRE_PQ_TLS_OBSERVATION", "false").lower()
    if pq_observation_required_value not in {"true", "false", "1", "0", "yes", "no"}:
        raise HostStartupError("ADAE_REQUIRE_PQ_TLS_OBSERVATION must be true or false")
    pq_observation_required = pq_observation_required_value in {"true", "1", "yes"}
    try:
        pq_observation_verifier = PQTLSObservationVerifier.from_env() if pq_observation_required else None
    except (OSError, TypeError, ValueError) as exc:
        raise HostStartupError("trusted Go PQ TLS observation configuration is invalid") from exc
    if pq_observation_required and (
        pq_observation_verifier is None
        or not pq_observation_verifier.requires_signed_attestation
        or not pq_observation_verifier.requires_persistent_replay
    ):
        raise HostStartupError(
            "ADAE_REQUIRE_PQ_TLS_OBSERVATION requires independently signed observer attestations and durable replay storage"
        )
    cross_layer_required = os.environ.get("ADAE_REQUIRE_CROSS_LAYER_BINDING", "false").lower()
    if cross_layer_required not in {"true", "false", "1", "0", "yes", "no"}:
        raise HostStartupError("ADAE_REQUIRE_CROSS_LAYER_BINDING must be true or false")
    if cross_layer_required in {"true", "1", "yes"} and mtls is None and pq_observation_verifier is None:
        raise HostStartupError("cross-layer identity enforcement requires ADAE_REQUIRE_MTLS=true or trusted Go PQ TLS observations")
    connection_guard_value = os.environ.get("ADAE_REQUIRE_CONNECTION_REVOCATION_GUARD", "false").lower()
    if connection_guard_value not in {"true", "false", "1", "0", "yes", "no"}:
        raise HostStartupError("ADAE_REQUIRE_CONNECTION_REVOCATION_GUARD must be true or false")
    connection_guard_enabled = connection_guard_value in {"true", "1", "yes"}
    if connection_guard_enabled and mtls is None and pq_observation_verifier is None:
        raise HostStartupError("connection revocation guard requires ADAE_REQUIRE_MTLS=true or trusted Go PQ TLS observations")
    epoch_header_value = os.environ.get("ADAE_REQUIRE_REVOCATION_EPOCH_HEADER", "false").lower()
    if epoch_header_value not in {"true", "false", "1", "0", "yes", "no"}:
        raise HostStartupError("ADAE_REQUIRE_REVOCATION_EPOCH_HEADER must be true or false")
    epoch_header_required = epoch_header_value in {"true", "1", "yes"}
    if epoch_header_required and not connection_guard_enabled:
        raise HostStartupError("revocation epoch header enforcement requires ADAE_REQUIRE_CONNECTION_REVOCATION_GUARD=true")
    return ManagedRuntimeASGI(
        load_runtime_factory(specification),
        edge_secret=edge_secret if edge_auth_required == "true" else None,
        transport_peer_verifier=mtls.verifier if mtls is not None else None,
        require_cross_layer_binding=cross_layer_required in {"true", "1", "yes"},
        x509_server_spiffe_id=(mtls.server_spiffe_id if mtls and mtls.rotation_enabled else None),
        x509_server_name=(mtls.server_name if mtls and mtls.rotation_enabled else None),
        x509_trust_domain=(mtls.trust_domain if mtls and mtls.rotation_enabled else None),
        x509_allowed_peer_spiffe_ids=(mtls.allowed_peer_spiffe_ids if mtls and mtls.rotation_enabled else ()),
        x509_require_crl=(mtls.require_crl if mtls and mtls.rotation_enabled else False),
        x509_crl_file=(mtls.crl_file if mtls and mtls.rotation_enabled else None),
        require_connection_revocation_guard=connection_guard_enabled,
        require_revocation_epoch_header=epoch_header_required,
        pq_tls_observation_verifier=pq_observation_verifier,
        require_pq_tls_observation=pq_observation_required,
    )


def main() -> None:
    """Run ADAE's MCP host under Uvicorn."""
    try:
        import uvicorn
    except ImportError as exc:  # pragma: no cover - exercised in host extra environments
        raise RuntimeError("Install ADAE with the [host] extra to run the ASGI host") from exc
    port_text = os.environ.get("PORT", "8080")
    try:
        port = int(port_text)
    except ValueError as exc:
        raise HostStartupError("PORT must be an integer") from exc
    if not 1 <= port <= 65535:
        raise HostStartupError("PORT must be between 1 and 65535")
    app = create_host_app_from_env()
    mtls = _load_host_mtls_config()
    pq_required = os.environ.get("ADAE_REQUIRE_PQ_TLS_OBSERVATION", "false").lower() in {"true", "1", "yes"}
    host = os.environ.get("HOST", "0.0.0.0")
    if pq_required and mtls is not None:
        raise HostStartupError("use one TLS terminator: disable direct ADAE mTLS when the Go PQ proxy is enabled")
    if pq_required:
        socket_value = os.environ.get("ADAE_HOST_UNIX_SOCKET", "")
        if not socket_value:
            raise HostStartupError("ADAE_HOST_UNIX_SOCKET must be an absolute path when Go PQ TLS observations are required")
        socket_path = Path(socket_value)
        listener, socket_device, socket_inode = _bind_private_host_unix_socket(socket_path)
        try:
            # Passing an already-bound fd avoids Uvicorn's path-based UDS
            # helper, which chmods sockets to 0666 regardless of the umask.
            uvicorn.run(
                app,
                fd=listener.fileno(),
                lifespan="on",
                proxy_headers=False,
                access_log=False,
                h11_max_incomplete_event_size=64 * 1024,
            )
        finally:
            listener.close()
            _remove_private_host_unix_socket(socket_path, socket_device, socket_inode)
        return
    if mtls is not None:
        try:
            import anyio
            from anycorn import serve
            from anycorn.config import Config
        except ImportError as exc:  # pragma: no cover - exercised in mTLS host-extra environments
            raise RuntimeError("Install ADAE with the [host] extra to serve mTLS requests") from exc
        if mtls.rotation_enabled:
            class RotatingConfig(SpiffeTlsRouterConfigMixin, Config):
                pass

            config = RotatingConfig(app)
            config.bind = [f"{host}:{port}"]
        else:
            config = Config()
            config.bind = [f"{host}:{port}"]
            config.certfile = mtls.server_certfile
            config.keyfile = mtls.server_keyfile
            config.ca_certs = mtls.trust_bundle_file
            config.verify_mode = ssl.CERT_REQUIRED
        anyio.run(serve, with_anycorn_connection_state(app), config)
        return
    uvicorn.run(
        app,
        host=host,
        port=port,
        lifespan="on",
        proxy_headers=False,
        access_log=False,
    )
