# ADAE 0.19.0 — Supabase and Cloudflare hosting profile

## Decision

ADAE no longer requires AWS. The recommended no-AWS hosting profile is:

- **Supabase Postgres** for the durable authorization, revocation, execution-attempt, receipt, and audit ledger.
- **Cloudflare Workers + Access + WAF/rate limiting** as the public edge gate for the MCP HTTP endpoint.
- **A separate Python ASGI host** for the ADAE MCP server and execution gateway. Cloudflare Worker code is not a replacement for this Python runtime.
- **Supabase Auth or another customer OIDC provider** may authenticate users/clients, but ADAE continues to validate its own issuer, audience, tenant, client, scopes, delegation evidence, workload SVID, and revocation state.

The Worker verifies the incoming Access token and adds a separate private origin secret header. The Python host requires that header by default, preventing callers from bypassing the Cloudflare Access policy by calling the host's Railway URL directly. ADAE still verifies the customer's OIDC token and its own workload identity. The shared secret is not an authorization grant; it only proves that the request passed through the configured edge.

## Supabase database connection

For the persistent Python MCP service, use either:

1. Supabase direct Postgres endpoint on port 5432, where the host network supports IPv6; or
2. Supavisor shared pooler **session mode** on port 5432, when the host is IPv4-only.

Do not use transaction pooler port 6543 for this persistent service profile. ADAE uses a bounded Psycopg connection pool and durable transaction boundaries. Supabase documents transaction mode for temporary/serverless connections and warns that transaction mode does not support prepared statements; ADAE's PostgreSQL adapter disables prepared statements already, but session mode remains the simpler fit for this long-lived MCP process.

Set the database URL as a deployment secret:

```bash
SUPABASE_DB_URL='postgresql://postgres:<password>@db.<project-ref>.supabase.co:5432/postgres?sslmode=verify-full'
ADAE_DB_POOL_MIN=2
ADAE_DB_POOL_MAX=12
```

For IPv4-only runtime hosting, use the exact Supavisor session-mode connection string shown in the Supabase project's Connect panel, with port 5432 and `sslmode=verify-full`. Never paste the password into source control, logs, or a public client. The `SupabasePostgresConfig` validator rejects non-Supabase hosts, non-verified TLS, missing passwords, and transaction-pooler port 6543. The production host accepts `SUPABASE_DB_URL` as the database URL.


**Important for the ADAE TLS startup check:** Supavisor terminates the client TLS connection. Supabase documents that the Postgres backend session can still show `pg_stat_ssl.ssl = false` when SSL enforcement is disabled, even when the application connects to the pooler using TLS. ADAE's startup preflight checks the database-side session TLS state, so an IPv4 session-pooler deployment must have Supabase's **Enforce SSL on incoming connections** setting enabled before ADAE can pass readiness. Enabling that setting restarts the database and disconnects existing clients; schedule it with the database owner and verify after the restart. Do not assume `sslmode=verify-full` alone satisfies this server-side check.

The existing ADAE migrations remain PostgreSQL migrations; no Supabase-specific schema fork is needed. Apply migrations only to a newly provisioned or explicitly approved ADAE database after backup and schema review. This code milestone does not touch any connected Supabase project or run migrations.

## Identity and authorization

Configure `ADAE_OIDC_ISSUER_URL`, `ADAE_OIDC_JWKS_URL`, `ADAE_RESOURCE_SERVER_URL`, `ADAE_EXECUTOR_TRUST_DOMAIN`, `ADAE_EXECUTOR_SPIFFE_ID`, and `ADAE_EXECUTOR_SVID_AUDIENCE` as deployment secrets/configuration. Use Supabase Auth only if it is the selected issuer for the client identity token. The existing verifier expects explicit tenant, client and scope claims; confirm the exact claim mapping in a test IdP before onboarding a customer. Supabase user metadata is user-editable and must never be used for authorization. If app metadata is used, token claims may be stale until refresh; keep sensitive ADAE policy and trust anchors in the server-side ledger.

## Cloudflare edge gateway

The source under `cloudflare/adae-edge/` validates Cloudflare Access JWT assertions independently using RS256/JWKS, exact team issuer, exact Access audience, subject and expiry. It proxies `/mcp` and the exact OAuth protected-resource metadata GET route `/.well-known/oauth-protected-resource/mcp` to a fixed HTTPS origin, preserves the customer's OIDC bearer token for ADAE's own verifier, strips the Access assertion before forwarding, injects the private origin secret, and does not cache MCP traffic.

Configure these Worker variables after creating an Access application:

- `CF_ACCESS_TEAM_DOMAIN`
- `CF_ACCESS_AUD`
- `ADAE_ORIGIN`
- `ADAE_EDGE_SHARED_SECRET` — a random 32-character-or-longer secret stored as a Worker secret and Railway service secret; never commit it to Git.

Restrict the Access application to approved customer identities. Configure WAF and rate limits on the MCP route. The Python host requires `X-ADAE-Edge-Authorization` by default; direct calls to the Railway origin without the secret receive 403. The Worker `/health/live` route reports only Worker liveness, not origin or database readiness.

## What remains deployment-specific

The Python service still needs a host capable of running Python 3.11.4+ and the MCP SDK, a trusted SPIRE JWT-SVID source, customer-approved execution adapters, secrets, and a private network path to Supabase. A Cloudflare Worker does not run this Python ASGI service. No hosting platform, Supabase project, Cloudflare Worker, Access application, DNS record, secret, or customer integration was created in this code-only milestone.

## Python service host

The Dockerfile and managed ASGI host are documented in `docs/python-container-hosting-v1.md`. Deploy the container as a persistent service, not a short-lived edge function. The host requires a trusted customer factory to provide the SVID source and explicitly approved adapters.

## Verification

- Python config tests validate Supabase direct and session-pooler endpoints and reject transaction mode or insecure URLs.
- Node tests verify missing Access assertions are rejected, a signed Access assertion is verified before proxying, the customer OIDC token is preserved, and an insecure origin is rejected.

See Supabase's current [Postgres connection guide](https://supabase.com/docs/guides/database/connecting-to-postgres) and [SSL enforcement guide](https://supabase.com/docs/guides/platform/ssl-enforcement).
