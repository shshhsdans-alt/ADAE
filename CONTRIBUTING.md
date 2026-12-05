# Contributing to ADAE

Thank you for helping. ADAE is security software, so the bar for changes is careful review, tests that try to break things, and documentation that says exactly what is and is not enforced.

By participating you agree to follow the [Code of Conduct](CODE_OF_CONDUCT.md).

## Security issues

Do **not** open a public issue or pull request for a vulnerability. Follow [SECURITY.md](SECURITY.md).

## Developer Certificate of Origin (DCO)

ADAE is licensed under [Apache-2.0](LICENSE). We do not use a CLA. Instead, every commit must carry a `Signed-off-by` line certifying the [Developer Certificate of Origin 1.1](https://developercertificate.org/):

```
Developer's Certificate of Origin 1.1

By making a contribution to this project, I certify that:

(a) The contribution was created in whole or in part by me and I
    have the right to submit it under the open source license
    indicated in the file; or

(b) The contribution is based upon previous work that, to the best
    of my knowledge, is covered under an appropriate open source
    license and I have the right under that license to submit that
    work with modifications, whether created in whole or in part
    by me, under the same open source license (unless I am
    permitted to submit under a different license), as indicated
    in the file; or

(c) The contribution was provided directly to me by some other
    person who certified (a), (b) or (c) and I have not modified
    it.

(d) I understand and agree that this project and the contribution
    are public and that a record of the contribution (including all
    personal information I submit with it, including my sign-off) is
    maintained indefinitely and may be redistributed consistent with
    this project or the open source license(s) involved.
```

Add the line with `git commit -s`. It must match the commit author:

```
Signed-off-by: Your Name <you@example.com>
```

You may use your GitHub no-reply address. To fix commits you already made on your branch: `git rebase --signoff main`, then push to your branch.

Contributions are accepted under Apache-2.0 (section 5 of the license), including its patent grant.

## Development setup

Requirements: Python 3.11.4 or later, and Docker (or a local PostgreSQL 17 instance) for the database tests.

<!-- coderabbit-ai-generated:v1 -->

<!-- coderabbit-ai-generated-section:v1:8e07c0194a895219017cce5f2a5278cda92164efd21a2a0745f8bdaf7dbdde75 -->

```bash
python -m venv .venv && . .venv/bin/activate
make install
make lint
make test
```

For database integration, set `ADA_TEST_DATABASE_URL` to an empty, disposable PostgreSQL 17 database before running `make test`, or pass the URL as `TEST_DB_URL` to `make test-pg`. The quickstart migrates its `adae` database for the demo; use a separate database for tests. The Supabase layout check in [CI](.github/workflows/ci.yml) provisions and tests a separate migrated schema using `ADA_TEST_BASE_DATABASE_URL`.

<!-- /coderabbit-ai-generated:v1 -->

See the [README quickstart](README.md#quickstart) for the full local environment.

## What a good pull request looks like

- **Small and focused.** One logical change per pull request. Large stacked changes are hard for outsiders to review and trust.
- **Tests that attack.** For every security-relevant behaviour, add a negative test that shows the attack is rejected (escalation, replay, tampering, cross-tenant access, revocation bypass), not only the happy path.
- **Fail closed.** New error paths must reject. Never default to allow when a check cannot be completed.
- **Specs move with code.** A change to a wire format updates `docs/protocol-profile-*.md`, `schemas/*.json` and the tests in the same pull request. An incompatible change needs a new version identifier (for example `adae-delegation/2`). Run `python tools/check_delegation_schema.py`.
- **SQL.** Migrations are append-only (never edit a merged migration). `SECURITY DEFINER` functions must pin `SET search_path = pg_catalog, pg_temp` and schema-qualify every table and function, including pgcrypto calls (`extensions.digest`) or use built-ins such as `pg_catalog.sha256`. Grant `EXECUTE` only to the role that needs it.
- **Honest docs.** If something is a library capability but not enforced on the default request path, say so. Update `docs/threat-model.md` when you change a trust boundary or mitigation.
- **Dependencies.** Avoid new runtime dependencies. If one is needed, explain why in the pull request; CI runs `pip-audit` and dependency review.
- **No secrets or real identifiers** in code, tests, fixtures or docs.

## Review and merge

- `main` accepts changes only through pull requests. The repository ruleset requires every listed CI check and CodeQL security scanning to pass.
- Every pull request requires at least one approval from someone other than the author. The most recent reviewable push must be approved by someone other than the person who pushed it, stale approvals are dismissed, and review conversations must be resolved.
- Maintainers squash or rebase-merge; merge commits are disabled. Do not bypass the required review or checks.
- **DCO sign-off is required on every commit that enters `main`.** Add `Signed-off-by: Full Name <email>` using `git commit -s`. For existing commits, sign them during an interactive rebase (for example, `git rebase --signoff`) before opening or updating the pull request. The final squash commit must retain a sign-off.
- Version tags must be annotated and cryptographically signed with a key GitHub verifies. The release workflow rejects lightweight, unsigned, invalid, or non-main tags. Published releases are immutable once repository release immutability is enabled.
- Signed commits (GPG, SSH or Sigstore gitsign) are recommended; a DCO sign-off is a contribution attestation and is not a substitute for a cryptographic signature.

## Releases

See [RELEASING.md](RELEASING.md).
