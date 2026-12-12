# Go PQ TLS transport observer

This milestone adds a Go TLS termination adapter for deployments where the
ASGI server cannot expose the negotiated TLS named group. It does not claim
that Python `scope["extensions"]["tls"]` contains a post-quantum group; the
measurement is taken from the accepted Go `*tls.Conn`.

## Request path

1. A workload connects to the Go proxy over TLS 1.3 with a client X.509-SVID.
   The Go proxy requires and verifies the client certificate against the current
   SPIFFE X.509 trust bundle.
2. The proxy reads the signed ML-DSA crypto-policy JWS and verifies its
   signature, tenant, exact target SPIFFE ID, validity interval, minimum epoch,
   parent digest and TLS group allowlist. The policy inputs and trusted public
   key are deployment-owned files; the agent does not supply them.
3. The proxy restricts negotiation to TLS 1.3 and the named groups implemented
   by this Go build. At present this executable implements
   `X25519MLKEM768`. A policy naming another hybrid group fails startup; it
   never falls back to a classical group.
4. For each accepted request, the Go middleware reads the negotiated group,
   peer certificate, peer SPIFFE URI SAN and verified chain from the actual
   server-side TLS connection. It binds the method, decoded path, raw query,
   body digest and exact single Content-Type value into a canonical request
   digest. Requests declaring or carrying HTTP trailers are rejected because
   trailer fields are outside this profile. The proxy signs the measured TLS
   facts and request digest as a compact ML-DSA observer JWS using a dedicated
   observer key. A short-lived HMAC-SHA-256 envelope additionally protects the
   local Go-proxy-to-ASGI process boundary and carries the peer certificate
   chain for independent reconstruction. Any client-supplied observation
   header is removed and replaced.
5. The Go reverse proxy forwards to ADAE over a Unix-domain socket and injects
   the separate edge-authorization secret. The ASGI host independently
   verifies the signed crypto-policy JWS, trusted observer-key status, ML-DSA
   signature, policy epoch/digest/target, request digest, TLS 1.3 hybrid group,
   peer certificate fingerprint and SVID lifetime. It rebuilds the peer chain
   against its independently pinned trust bundle and checks CRLs. After
   buffering the exact request body, it atomically consumes the observer nonce
   through a restricted PostgreSQL RPC before passing the body to the MCP app.
   The ASGI host refuses HMAC-only production mode and direct TCP serving when
   this mode is enabled.

The ML-DSA JWS independently authenticates the observer's signed record of
the TLS and request measurements. The HMAC remains a separate local
process-boundary integrity mechanism; it is not the independent observer
signature and does not replace X.509/SPIFFE verification. Both verifier key
sets are deployment-owned and provisioned independently of the requesting
workload.

The current observer private key is loaded by the Go proxy from a protected
seed file. This is a distinct signing identity from the crypto-policy issuer,
but it is not protected by a KMS/HSM or remote attestation boundary in this
milestone. A compromised proxy process or observer seed can therefore forge
observer statements. Treat this as a cryptographically signed, host-measured
transport record—not as a hardware-backed measurement or a workload signature.
The Go proxy and ASGI host must still run on a controlled machine, the HMAC
secret and observer seed must be protected, and the ASGI Unix socket directory
must remain private.

## Required host environment

```sh
ADAE_REQUIRE_PQ_TLS_OBSERVATION=true
ADAE_PQ_TLS_SHARED_SECRET_FILE=/etc/adae/pq-bridge.secret
ADAE_PQ_TLS_PROXY_SPIFFE_ID=spiffe://example.org/ns/prod/sa/adae-pq-proxy
ADAE_PQ_TLS_PEER_SPIFFE_ID=spiffe://example.org/ns/prod/sa/agent-workload
ADAE_PQ_TLS_POLICY_DIGEST=sha256:<64-lowercase-hex-digits>
ADAE_PQ_TLS_POLICY_JWS_FILE=/etc/adae/crypto-policy.jws
ADAE_PQ_TLS_POLICY_PUBLIC_KEY_FILE=/etc/adae/policy-mldsa65.pub
ADAE_PQ_TLS_POLICY_KEY_ID=crypto-policy-root-2026
ADAE_PQ_TLS_POLICY_KEY_ALGORITHM=ML-DSA-65
ADAE_PQ_TLS_POLICY_KEY_ISSUER=adae-security-root
ADAE_PQ_TLS_POLICY_KEY_NOT_BEFORE=2026-01-01T00:00:00Z
ADAE_PQ_TLS_POLICY_KEY_NOT_AFTER=2027-01-01T00:00:00Z
ADAE_PQ_TLS_POLICY_KEY_REVOKED=false
ADAE_PQ_TLS_TENANT_ID=00000000-0000-4000-8000-000000000123
ADAE_PQ_TLS_MINIMUM_POLICY_EPOCH=1
ADAE_PQ_TLS_PARENT_POLICY_DIGEST=
ADAE_PQ_TLS_OBSERVER_PUBLIC_KEY_FILE=/etc/adae/observer-mldsa65.pub
ADAE_PQ_TLS_OBSERVER_KEY_ID=adae-observer-2026
ADAE_PQ_TLS_OBSERVER_KEY_ALGORITHM=ML-DSA-65
ADAE_PQ_TLS_OBSERVER_KEY_NOT_BEFORE=2026-01-01T00:00:00Z
ADAE_PQ_TLS_OBSERVER_KEY_NOT_AFTER=2027-01-01T00:00:00Z
ADAE_PQ_TLS_OBSERVER_KEY_REVOKED=false
ADAE_PQ_TLS_ALLOWED_GROUPS=X25519MLKEM768
ADAE_PQ_TLS_MAX_AGE_MS=5000
ADAE_PQ_TLS_PEER_TRUST_BUNDLE_FILE=/etc/adae/spiffe-trust-bundle.pem
ADAE_PQ_TLS_PEER_CRL_FILE=/etc/adae/spiffe-current.crl.pem
ADAE_PQ_TLS_REQUIRE_PEER_CRL=true
ADAE_SPIFFE_X509_CRL_STATE_FILE=/var/lib/adae/crl-state.json
ADAE_HOST_UNIX_SOCKET=/run/adae/asgi.sock
ADAE_REQUIRE_MTLS=false
ADAE_REQUIRE_CROSS_LAYER_BINDING=true
ADAE_REQUIRE_EDGE_AUTH=true
ADAE_EDGE_SHARED_SECRET=<the exact ASCII value held in edge-authorization.secret>
```

Install the Python package and configure the protected host environment, then
start the ASGI host first with `adae-host`. Build the separate Go terminator
from the repository root and start it as the **same operating-system user**:

```sh
cd interop/go
go build -trimpath -ldflags="-s -w" -o /usr/local/bin/adae-pq-tls-proxy ./cmd/adae-pq-tls-proxy
/usr/local/bin/adae-pq-tls-proxy --config /etc/adae/pq-tls-proxy.json
```

Apply the mirrored
20261212050000_adae_transport_observer_nonce_v1.sql migration before
starting the host. It creates the tenant-scoped, RLS-protected nonce table and
grants the backend role only the atomic consume RPC; direct table access is
revoked. The host requires a ledger exposing that RPC and fails startup if it
is absent. Register each observer public key through the observer-key
registration RPC before enabling the proxy; revoke it through the terminal
observer-key revocation RPC when rotating or responding to compromise. Every
request compares the configured key fingerprint to the durable registry and
checks that the signed policy epoch/digest remains the latest published
policy and that its signing key is still active. PostgreSQL serializes these
checks against policy publication and key revocation, and uses its own clock
to validate the short expiry window.

Run both as supervised services with restart-on-failure and protected secret
injection. The proxy must have read access to the SPIRE Workload API socket,
policy/key files and both secret files. The host must have read access to the
pinned peer trust bundle and CRL, plus write access to its persistent CRL
high-water store. Do not expose the ASGI Unix socket or the SPIRE socket to
untrusted containers or workloads.

Create `/run/adae` before startup with mode `0700`, owned by the service user.
The host binds the UDS with mode `0600` and passes the already-bound file
descriptor to Uvicorn (rather than Uvicorn's path-based binder, which sets
`0666`). It refuses an existing socket path and on shutdown removes only the
same socket inode it created. Start the host first so the UDS exists; the Go
proxy verifies the parent directory is private, the socket mode is `0600`, and
the socket owner is the same service user. Set
`ADAE_HOST_UNIX_SOCKET` to the same path as the proxy's
`upstream_unix_socket`.

The bridge secret file must contain 32–4096 raw bytes, with mode `0400` or
`0600`, and no group/world permissions. The Go proxy reads the same file as
`bridge_secret_file`. The edge secret is a separate ASCII value of at least 32
bytes without line breaks; the host receives that value in
`ADAE_EDGE_SHARED_SECRET`, and the proxy reads the same bytes from
`edge_authorization_secret_file`. Never put either value in source control or
pass them as command-line arguments.

The ASGI-side peer trust bundle is independently used to rebuild the exact
DER chain carried inside the HMAC proof. Keep this bundle synchronized with
the SPIRE trust domain and update it before activating a CA rollover.
`ADAE_PQ_TLS_REQUIRE_PEER_CRL` defaults to `true`. A current PEM CRL bundle is mandatory and
must include an applicable CRL for each non-root certificate issuer. CRL
signatures, issuer/AKI binding, freshness, CRL numbers, and revocation entries
are checked by ADAE's existing `X509CrlVerifier`. Configure either
`ADAE_SPIFFE_X509_CRL_STATE_FILE` or
`ADAE_SPIFFE_X509_CRL_STATE_DATABASE_URL` for persisted monotonic CRL-number
state. The ASGI host refuses CRL-enabled startup unless exactly one persistent
state backend is configured. The CRL file and peer trust bundle are loaded at host startup, so
update them through a controlled deployment and restart the host to activate
new material.

## Proxy config

Run `adae-pq-tls-proxy --config /etc/adae/pq-tls-proxy.json` with this shape;
all paths must be absolute and all referenced files must be provisioned by the
deployment operator. The config file must be a regular file not writable by
group/other. Unknown JSON properties are rejected.

```json
{
  "listen_address": "0.0.0.0:8443",
  "upstream_unix_socket": "/run/adae/asgi.sock",
  "spiffe_workload_api_socket": "/run/spire/sockets/agent.sock",
  "server_spiffe_id": "spiffe://example.org/ns/prod/sa/adae-pq-proxy",
  "server_name": "adae-proxy.example.org",
  "trust_domain": "example.org",
  "policy_jws_file": "/etc/adae/crypto-policy.jws",
  "policy_public_key_file": "/etc/adae/policy-mldsa65.pub",
  "policy_key_id": "crypto-policy-root-2026",
  "policy_key_algorithm": "ML-DSA-65",
  "policy_key_issuer": "adae-security-root",
  "policy_key_not_before": "2026-01-01T00:00:00Z",
  "policy_key_not_after": "2027-01-01T00:00:00Z",
  "policy_key_revoked": false,
  "tenant_id": "tenant-123",
  "peer_spiffe_id": "spiffe://example.org/ns/prod/sa/agent-workload",
  "minimum_policy_epoch": 1,
  "parent_policy_digest": "",
  "bridge_secret_file": "/etc/adae/pq-bridge.secret",
  "observer_key_id": "adae-observer-2026",
  "observer_key_algorithm": "ML-DSA-65",
  "observer_private_key_file": "/etc/adae/observer-mldsa65.seed",
  "edge_authorization_secret_file": "/etc/adae/edge-authorization.secret",
  "policy_max_lifetime_seconds": 2592000
}
```

The policy and observer public-key files contain unpadded base64url-encoded
ML-DSA public-key bytes. The Go proxy's observer private-key file contains the
raw 32-byte ML-DSA seed and must have mode 0400 or 0600; never copy it to the
ASGI host. The selected observer public key is configured independently
on the ASGI host. The policy JWS file contains the compact JWS on one line.
The selected trusted
key must match the protected JWS `kid`, `alg` and issuer, and its validity
window and explicit non-revoked state are checked on startup. Epoch and parent
values are deployment-provisioned anti-rollback inputs; this executable does
not yet own a durable monotonic policy high-water store. Production policy
rotation must update those inputs through an independently protected control
plane and must not lower the stored minimum epoch.

The proxy refreshes its server X.509-SVID and the SPIFFE trust bundle for each
new TLS handshake. It rejects WebSocket upgrades and CONNECT tunnels; only
HTTP action requests are forwarded through this proof path. It negotiates
HTTP/1.1 only and disables TLS session tickets so each connection performs a
fresh client-certificate handshake. Use the patched Go 1.27.5 toolchain to
build this executable; CI pins that version. The Uvicorn h11
incomplete-event limit and Go HTTP header limit are both 64 KiB to accommodate
the bounded certificate-chain proof, SPIFFE JWT-SVID and ordinary request
headers. Go's current TLS implementation exposed to this adapter implements
`X25519MLKEM768`; other
policy groups are rejected at startup until the Go TLS stack implements and
independently tests them.

## Explicit limits

- ADAE_PQ_TLS_ALLOW_HMAC_ONLY=true exists only for isolated tests and
  development compatibility. The application factory rejects it when
  ADAE_REQUIRE_PQ_TLS_OBSERVATION=true; do not configure it in production.
- This is a host-controlled TLS termination/proxy pattern. It is not a
  transparent observer of arbitrary existing client sockets or third-party
  TLS stacks.
- The bridge HMAC key is shared by the Go proxy and ASGI service. Compromise
  of either process or its secret defeats the process-boundary proof.
- Signed observer replay protection uses the PostgreSQL atomic consume RPC
  shared across host processes. The database migration must be applied before
  enabling strict host mode; unavailable storage, invalid expiry or nonce
  reuse fails closed.
- The proxy and ASGI host currently load signed policy, trust-bundle and CRL
  material at startup. Live crypto-policy/key rotation, a shared monotonic
  policy-epoch store, synchronized root rotation and policy-key revocation
  propagation still require a host-owned control-plane integration.
- No live customer SPIRE deployment, production certificate rotation,
  distributed proxy deployment, KMS/HSM, or FIPS validation is demonstrated by
  these repository tests. Do not describe this milestone as certification or
  as proof that every agent or application is quantum-safe.
