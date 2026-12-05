# ADAE security audit findings — PR A working report

**Repository:** `shshhsdans-alt/New-project-`
**Audit branch:** `milestone/audit-hardening-v1`
**Base:** PR #9 head `5c007e8d6b53845b40b2bfc8e7ba807484f4fa1cc39ad7ce082d2a0a819c5e0e`
**Verified source commit:** `5ec93a21b4942fd8a189a698b6568b8e473d6d40e7648ef6091600f8cb6ed758`
**GitHub Actions:** run #161 (`46792739375`) completed successfully on branch head `fe7f9edbf47bb7672d67264eae7664607b4d59848f35d488b5f89add7bd4a124`.
**Date:** 2026-12-02
**Mode:** source review, read-only live Supabase catalog inspection, and isolated local tests. No production DDL, deployment, merge, or data write was performed.

## Executive status

PR A has closed two confirmed defects in this branch: the cryptography dependency range and the Wrangler/Node CI mismatch. It also adds regression checks for the dependency floor, Worker lockfile/runtime, PostgreSQL 17 CI service, schema CREATE grants, and effective default ACLs. Focused tests and a disposable PostgreSQL 17 bootstrap are passing. The full project test matrix and CI artifact upload have not yet been completed, so this is an interim report—not a release approval or a claim that ADAE is secure against all attacks.

## Findings

### ADAE-001 — Cryptography manifest admitted vulnerable versions

- **Severity:** High
- **Component:** Python runtime dependency / X.509 and SPIFFE verification
- **Evidence:** Base `pyproject.toml` declared `cryptography>=45,<47`; the range allowed versions covered by multiple published advisories. The project contains X.509/SPIFFE certificate verification code. The new test failed against the old constraint and the sandbox's initial installed cryptography 38.0.4.
- **Exploit preconditions:** A deployment resolves an affected cryptography version and processes attacker-controlled certificate or key material along a vulnerable path.
- **Impact:** Depending on the specific advisory and affected path, denial of service or other cryptographic verification weakness.
- **Remediation:** Branch now requires `cryptography>=50.0.2,<51`. Resolved 50.0.2 in the isolated Python 3.11 sandbox.
- **Verification:** Dependency-policy tests pass; 46 focused signing, X.509, CRL, TLS rotation, and SPIFFE tests pass. `pip-audit . --strict` reports no known vulnerabilities for the project dependency graph.
- **Status:** Remediated in branch; awaiting full CI and review.
- **Residual risk:** Full compatibility and dependency resolution must be confirmed in GitHub CI; transitive runtime risk can change as advisories are published.

### ADAE-002 — GitHub Actions used Node 20 with Wrangler requiring Node 22.12+

- **Severity:** Medium
- **Component:** `.github/workflows/ci.yml` Worker deployment validation
- **Evidence:** Failed CI log for run `46786040918` reported Wrangler 4.170.0 requires Node >=22.12.0 while the job used Node 20. The Wrangler validation step could not execute.
- **Exploit preconditions:** CI runs the Worker build/deploy dry-run under the unsupported Node runtime.
- **Impact:** Worker configuration validation is skipped by failure; this reduces confidence in the release gate but is not itself proof of a runtime protocol vulnerability.
- **Remediation:** Branch pins `.node-version` to 22.23.5, pins npm 11.6.4 after reproducing an npm 10.9.9 lockfile resolver crash, commits npm lockfile v3, and uses `npm ci`.
- **Verification:** Clean install, 15 Worker tests, Wrangler 4.170.0 dry-run, and npm audit all passed in the sandbox.
- **Status:** Remediated in branch; awaiting GitHub CI.
- **Residual risk:** CI runner action behavior and registry availability still need confirmation on the actual GitHub runner.

### ADAE-003 — Transitive `ws` dependency was vulnerable

- **Severity:** High
- **Component:** Cloudflare Worker test/development dependency tree
- **Evidence:** Initial `npm audit` found `ws` 8.21.0 in the resolved tree, within the published GHSA-37g9-w4hg-h9qr affected range (<8.23.0). npm audit reported four high findings through Miniflare/Wrangler/plugin dependency paths.
- **Exploit preconditions:** The affected WebSocket dependency is exercised with attacker-controlled WebSocket ping/pong behavior in a reachable test/development runtime.
- **Impact:** Memory-exhaustion denial of service in affected `ws` paths.
- **Remediation:** Added a narrow package override `ws:^8.23.0`; the lockfile resolves 8.23.1.
- **Verification:** Clean npm 11.6.4 install; `npm audit --audit-level=high` reports zero vulnerabilities; 15 Worker tests and Wrangler dry-run pass.
- **Status:** Remediated in branch; awaiting CI.
- **Residual risk:** The override should be re-evaluated when Cloudflare's dependency graph updates; compatibility is currently covered by the Worker suite, not an independent upstream compatibility certification.

### ADAE-004 — Static scanner reported missing RLS on 12 system tables

- **Severity:** Informational (scanner disagreement)
- **Component:** Supabase RLS configuration / static scanner accuracy
- **Evidence:** VisionEdge's initial scan labeled 12 core tables as missing RLS. Read-only live PostgreSQL catalog inspection confirmed RLS enabled on all 33 of 33 public ADAE tables. The bootstrap security verifier independently reproduced the 33/33 result. The migrations enable RLS through dynamic/looped SQL, which the scanner's per-table migration parsing did not recognize.
- **Exploit preconditions:** None established; the scanner's specific missing-RLS claim is contradicted by live catalog state.
- **Impact:** Blindly applying scanner-suggested `user_id` policies to system tables could break the intended tenant/service model or introduce incorrect access semantics.
- **Remediation:** Do not apply scanner-generated policies blindly. Keep the catalog-backed regression test and investigate each remaining scanner finding on its own evidence.
- **Verification:** Live catalog and fresh PostgreSQL 17 bootstrap both confirm 33/33 RLS enabled; 32 client-facing policy sets plus the intentionally private TUS checkpoint table.
- **Status:** The 12-table RLS claim is a validated false positive. The remaining 18 scanner findings were not fully triaged in this interim report.
- **Residual risk:** Scanner coverage and all remaining findings require separate reconciliation before final sign-off.

### ADAE-005 — Fifteen foreign-key index recommendations

- **Severity:** Informational / performance
- **Component:** Supabase Postgres schema
- **Evidence:** Supabase Performance Advisor reported 15 foreign keys without covering indexes. A read-only catalog comparison confirmed the ordered FK columns and absence of a valid index with the FK columns as the leading key prefix for each listed recommendation.
- **Exploit preconditions:** Not a security exploit; impact depends on table growth, join/delete/update workload, and query plans.
- **Impact:** Potentially slower joins and referenced-row delete/update checks as data volume grows.
- **Remediation:** All 15 candidates are recorded in `docs/security/index-review.md` as `candidate_needs_workload`. No index was added because representative workload and before/after `EXPLAIN (ANALYZE, BUFFERS)` evidence are unavailable.
- **Verification:** All 15 advisor findings are listed with table, FK columns, existing index coverage, and a workload-specific validation requirement.
- **Status:** Dispositioned; workload-gated.
- **Residual risk:** Performance degradation remains possible at production scale until measured workloads justify index changes.

### ADAE-006 — Thirty-seven indexes reported unused

- **Severity:** Informational / performance
- **Component:** Supabase Postgres schema
- **Evidence:** Supabase Performance Advisor reported 37 unused indexes. The project has little representative workload, so usage counters are not sufficient to infer these indexes are unnecessary.
- **Exploit preconditions:** None established.
- **Impact:** Retaining unnecessary indexes can add write/storage overhead; dropping a needed but infrequently used index can degrade revocation, recovery, cleanup, or administrative paths.
- **Remediation:** All 37 are enumerated and retained in `docs/security/index-review.md`. No index drops are included.
- **Verification:** All 37 advisor names are captured.
- **Status:** Dispositioned; retain pending representative workload review.
- **Residual risk:** Index set may contain unused write/storage overhead; removal requires measured workload and explicit review.

### ADAE-007 — Duplicate hosted migration revision mapping

- **Severity:** Informational / migration history hygiene
- **Component:** Supabase migration history
- **Evidence:** Two hosted revisions with the same logical atomic-revocation migration name have byte-identical SQL. The repository migration mirror test explicitly maps both hosted revisions to the same source SQL. The SQL is idempotent function/permission definition, not a table/trigger insert side effect.
- **Exploit preconditions:** None established.
- **Impact:** Confusing migration history and future migration bookkeeping.
- **Remediation:** Preserve applied history; do not rewrite hosted revisions. Keep explicit mirror mapping.
- **Verification:** Existing migration mirror test.
- **Status:** Known history duplication; no runtime defect demonstrated.
- **Residual risk:** Future tooling may need to preserve the duplicate mapping when comparing hosted history.

### ADAE-010 — Base Python environment contained vulnerable setuptools build tooling

- **Severity:** High (build/CI supply-chain exposure)
- **Component:** Python packaging toolchain used to install/build ADAE
- **Evidence:** A clean Python 3.11 virtual environment initially contained setuptools 66.1.1. The full installed-environment pip-audit found seven advisories affecting that one package, including path traversal and remote-code-execution conditions in package-index/build tooling. The project-only scan did not include bootstrap tooling, which exposed a coverage gap in the original CI audit command.
- **Exploit preconditions:** An attacker can influence a package index/download or build input processed through the affected setuptools functionality in the CI/build environment.
- **Impact:** Potential path traversal or code execution in the build environment; this is a build-chain risk, not evidence of a deployed ADAE runtime compromise.
- **Remediation:** CI now pins `pip==26.3` and `setuptools==84.2.1`, freezes all installed dependencies after installing test/host/SPIRE extras and the scanner, excludes only ADAE's editable local package line, and audits that complete pinned requirements inventory with `pip-audit --strict`.
- **Verification:** In a clean Python 3.11 venv, the frozen inventory contained 81 packages. After upgrading setuptools to 84.2.1, the strict requirements audit reported no known vulnerabilities and the CycloneDX SBOM contained 81 components.
- **Status:** Remediated in branch; awaiting GitHub CI confirmation.
- **Residual risk:** Future runner base-image and build-tool updates must keep this explicit floor or a newer patched version.

### ADAE-009 — Supabase-admin has broader future-object default ACLs than the ADAE migration owner

- **Severity:** Informational (latent ownership/configuration risk; no current ADAE exposure established)
- **Component:** Supabase role ownership and default privileges
- **Evidence:** Read-only live catalog inspection found all 33 ADAE tables/sequences and 37 ADAE functions are owned by `postgres`. The `postgres` role's public-schema default ACLs are restricted to `postgres`. The platform `supabase_admin` role has broader defaults that grant API/runtime roles privileges on future tables, sequences, and functions created under that owner. `anon` and `authenticated` currently have `USAGE` but not `CREATE` on `public`.
- **Exploit preconditions:** A future ADAE object is created under `supabase_admin` rather than the currently observed `postgres` owner, and it is not separately hardened.
- **Impact:** A future object may inherit broader grants than intended, particularly function EXECUTE. Current ADAE objects are not owned by `supabase_admin`, so this does not establish a present access-control breach.
- **Remediation:** Keep ADAE migrations and objects `postgres`-owned unless an explicitly reviewed ownership/default-privilege model is introduced. The bootstrap regression suite now requires postgres ownership and verifies effective ACLs on newly created objects.
- **Verification:** Live owner query found 33 ADAE tables and 37 ADAE functions owned by `postgres`; fresh PostgreSQL 17 bootstrap passes the owner and default-ACL checks.
- **Status:** Current ADAE objects verified; latent platform-role risk documented.
- **Residual risk:** Future migrations or administrative tooling that create ADAE objects under another owner must be reviewed against that owner's default ACLs.

### ADAE-008 — Independent assurance and remaining scanner review are incomplete

- **Severity:** Medium (release-readiness gap)
- **Component:** Security assurance process
- **Evidence:** The full PR A test matrix has not yet run. The remaining VisionEdge findings are not fully triaged; Semgrep and CodeRabbit review have not been confirmed for this branch; no independent penetration test has been completed.
- **Exploit preconditions:** Unknown; this is a coverage gap, not a confirmed vulnerability.
- **Impact:** Current evidence cannot support a claim of exhaustive security review or customer certification.
- **Remediation:** Finish PR A CI and final code review; PR B will add independent cross-language conformance vectors, adversarial/fault tests, reproducible benchmarks, and customer evidence. Commission a scoped independent penetration test before making certification/security assurance claims.
- **Verification:** Tracked as an explicit open finding.
- **Status:** Open.
- **Residual risk:** Unknown vulnerabilities and untested operational paths remain.

## Verified test evidence to date

| Check | Result |
|---|---|
| Full Python suite on disposable PostgreSQL 17 | 423 passed, 0 failed |
| Ruff | All checks passed |
| Python compileall | Passed |
| Cryptography policy + signing/X.509/CRL/TLS/SPIFFE focused suite | 46 passed |
| Worker toolchain policy | 2 passed |
| Worker clean install with npm 11.6.4 | Passed |
| Worker npm audit, high severity threshold | 0 vulnerabilities |
| Cloudflare Worker tests | 15 passed |
| Wrangler 4.170.0 deploy dry-run | Passed |
| CI database contract and schema-ownership policy tests | Passed |
| Disposable PostgreSQL 17 bootstrap/RLS/default ACL verifier | Passed: 33 tables, 32 policies, 37 functions |
| Full frozen Python environment audit | 81 packages inventoried; no known vulnerabilities after setuptools 84.2.1 |
| Python CycloneDX SBOM | 81 components |
| Worker CycloneDX SBOM | 130 components |
| Encrypted local PostgreSQL 17.12 PITR drill | Passed; measured restore 1.1424 seconds (lab-only; see limitations) |
| MCP server-initialize and tools-list conformance | 1/1 each, no warnings |
| GitHub Actions run #161 | All 27 workflow steps passed; job conclusion `success` |
| Uploaded CI evidence artifact | ID `15562820775`; SHA-256 `f15b48b5df747e78c0c848adf8dadbd0f069785d0288187113dbd0fa9e6f9c1b`; expires 2026-12-16 |
| ADAE conformance vectors | 103/103 passed across four profiles |

The full Python suite passed 423 tests on disposable PostgreSQL 17. Conformance profiles passed 22/22 SPIFFE JWT-SVID, 29/29 delegation-chain, 17/17 cross-layer binding, and 35/35 revocation-freshness vectors (103 total). The encrypted local PITR drill passed on PostgreSQL 17.12 with a measured restore of 1.1424 seconds, but its report explicitly limits that result to a single ephemeral local timeline/key and does not establish production RTO, KMS custody, object lock, or multi-region recovery. MCP initialize and tools-list scenarios each passed 1/1. GitHub Actions run #161 also passed on the reviewed branch head and uploaded the dependency audit and SBOM evidence artifact. The artifact was inspected: Python audit JSON lists 81 dependencies with zero vulnerable records; npm audit reports zero vulnerabilities; Python SBOM contains 81 components; Worker SBOM contains 130 components.

## Explicit limitations

- No promise of “100% secure,” bug-free software, or immunity to penetration testing.
- No independent penetration test or third-party protocol audit has been completed.
- No production data or production DDL was changed during this branch work.
- The Supabase platform role `supabase_admin` has broader default ACLs than `postgres`; current ADAE objects are all `postgres`-owned, and the bootstrap gate now enforces that ownership contract.
- The local PostgreSQL 17 bootstrap is strong schema/privilege evidence but does not reproduce every Supabase-hosted extension, role, or platform setting.
- Performance advisor findings are not resolved by index changes; representative workload evidence is still needed.
- The remaining 18 VisionEdge findings are not fully reconciled in this interim report.
- No production deployment, merge, or customer pilot is authorized by these test results.
