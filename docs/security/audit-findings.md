# ADAE security and governance assurance status

**Repository:** `shshhsdans-alt/ADAE`
**Audited baseline:** `main` at `55ab0254814939a57966aab7566a859345de94b56be3c1a2b7e75623d569ff3b`
**Audit date:** 2026-12-05
**Mode:** Repository-wide source, workflow, dependency, release-artifact, tag, and governance audit; local verification in an isolated environment. No production deployment or remote repository settings were changed by the audit.

## Executive status

The current `main` baseline has broad automated conformance and security coverage, and the latest observed CI, conformance, CodeQL, and Scorecard runs succeeded. This audit nevertheless found governance and release-control gaps that are important before external security-engineer review: branch protection did not require independent pull-request approval, the active ruleset allowed three integration bypass actors, DCO sign-off was described but not enforced, and the published version tags were unsigned while releases were mutable.

The companion hardening branch addresses repository-controlled parts of these findings and includes an administrator-run script for GitHub-hosted settings. These changes are **not active on `main` until the pull request is independently reviewed and merged and the admin script is run**. The existing historical release tags are not rewritten; future release tags will be verified and protected.

## Findings and remediation

### ADAE-GOV-01 — Main branch did not require independent review

- **Severity:** High
- **Baseline evidence:** The active main ruleset required the `test` status and CodeQL thresholds, but did not require a pull-request approval or resolved review threads. Three integration bypass actors were configured with `always` bypass.
- **Impact:** A change could reach `main` without an independent reviewer, and configured integrations could bypass the ruleset.
- **Remediation in hardening branch:** `.github/rulesets/main-branch.json` requires a pull request, one approval from a non-author, approval of the latest push by someone other than the pusher, stale-review dismissal, review-thread resolution, strict CI statuses, CodeQL and DCO sign-off. The bypass actor list is empty. `scripts/apply_github_governance.sh` updates the active ruleset after merge.
- **Status:** Prepared in branch; awaiting independent PR review, merge, and administrator application.
- **Residual risk:** At least one additional collaborator/reviewer must be available to approve changes. The current CODEOWNERS file has one owner; code-owner approval is not required until a second owner/team is designated.

### ADAE-REL-01 — Release tag signatures and release immutability were not enforced

- **Severity:** High
- **Baseline evidence:** Both published stable release tags were annotated but not cryptographically signed. GitHub release metadata reported `immutable=false`. The workflow's `gh release create --verify-tag` checked tag presence, not the tag's cryptographic signature.
- **Impact:** A tag or release could be changed after reviewers had validated its contents, weakening artifact-to-source integrity.
- **Remediation in hardening branch:** The release workflow requires an annotated tag, GitHub signature verification with reason `valid`, a direct commit target equal to the triggering SHA, and ancestry from `main`. `.github/rulesets/release-tags.json` prevents updating or deleting `v*` tags. The admin script enables immutable releases.
- **Status:** Workflow and policy prepared in branch; tag ruleset and immutable-release setting await administrator application.
- **Residual risk:** GitHub immutable-release mode affects future releases only. Existing releases remain historical mutable releases with unsigned tags; do not present them as retroactively signed or immutable. Use a new version for any corrected release.

### ADAE-GOV-02 — DCO policy was documented but not enforced

- **Severity:** Medium
- **Baseline evidence:** CONTRIBUTING required a sign-off in the final commit message, but the repository setting `web_commit_signoff_required` was false and no branch ruleset checked for the DCO trailer. In the earlier audit sample, 36 of 40 post-policy commits lacked `Signed-off-by`.
- **Impact:** Contribution provenance and Developer Certificate of Origin attestation were inconsistent.
- **Remediation in hardening branch:** Contributor docs and the pull-request template require `Signed-off-by` on every commit; the main ruleset checks for the trailer; the admin script enables GitHub web commit sign-off.
- **Status:** Prepared in branch; enforcement awaits administrator application. Contributors must sign off their own commits; do not add another person's sign-off on their behalf.
- **Residual risk:** A DCO trailer is a contribution attestation, not a cryptographic commit signature or a legal conclusion about liability.

### ADAE-PKG-01 — Documented fresh install omitted SPIRE test dependencies

- **Severity:** Medium
- **Baseline evidence:** `make install` installed only `.[test]` while SPIFFE Workload API tests import `grpc` from the `spire` extra and TLS host tests import `anycorn` from the `host` extra. A fresh documented install failed collection for those modules.
- **Impact:** New contributors could not reproduce the complete test suite from the documented setup.
- **Remediation in hardening branch:** `make install` now installs `.[test,spire,host]`, matching the SPIRE gRPC and ASGI host dependencies exercised by the complete test suite.
- **Status:** Fixed in hardening branch; awaiting CI.
- **Residual risk:** The minimum Python version is now aligned with the standard-library behavior used by the restore tests (see ADAE-PKG-02).

### ADAE-PKG-02 — Python minimum version was too broad for archive-restore code

- **Severity:** Medium
- **Baseline evidence:** The package advertised Python `>=3.11`; the `tarfile` data extraction filter used in PITR restore tests is available in Python 3.11.4 and later, while Python 3.11.0–3.11.3 could fail those tests.
- **Impact:** The advertised minimum did not match the behavior required by the supported test/runtime path.
- **Remediation in hardening branch:** Package metadata and contributor-facing setup documentation now require Python `>=3.11.4`.
- **Status:** Fixed in hardening branch; awaiting CI.

### ADAE-COV-01 — Static analysis did not cover all implementation languages

- **Severity:** Medium
- **Baseline evidence:** CodeQL was configured for Python only, although ADAE also ships a Go verifier and a JavaScript/TypeScript Cloudflare Worker. Go module vulnerability analysis was not a CI gate.
- **Impact:** Static-analysis coverage did not align with the full shipped code surface.
- **Remediation in hardening branch:** CodeQL now analyzes Python, Go, and JavaScript/TypeScript. CI adds `govulncheck -test ./...` using the pinned Go toolchain and pinned scanner release.
- **Status:** Fixed in workflow configuration in branch; awaiting GitHub Actions execution.
- **Residual risk:** Static analyzers are not substitutes for code review, independent penetration testing, or runtime assurance.

## Evidence from the audited baseline

- Main CI run #307: successful.
- Conformance workflow run #43: successful.
- CodeQL run #44: successful for the previously configured Python-only analysis.
- OpenSSF Scorecard run #16: successful.
- Python suite: 686 passed and 19 skipped because the separate 0.21 migrated-schema database was not present in that run.
- Separate migrated 0.21 schema/security integration matrix: 120 passed. This is a separate run and may overlap the baseline suite; the two counts are not presented as unique tests.
- ADAE 0.21 conformance corpus: 58/58 passed.
- Database-backed red-team harness: positive control passed and 16/16 attack cases were blocked.
- Seven published conformance profiles: 174/174 passed.
- Go verifier checks, race tests, fuzz campaigns, and pinned-toolchain `govulncheck`: passed in the isolated audit environment; no known Go vulnerabilities were reported by that scan.
- Release asset SHA-256 digests matched GitHub-published asset digests; Sigstore verification succeeded for all six release subjects (wheel, source archive, SBOM across two releases).
- Current worktree and tracked source on baseline were unchanged by the audit.

## Explicit limitations

- This is an engineering review, not an independent third-party penetration test, protocol certification, or proof of absence of vulnerabilities.
- Governance and GitHub release settings in the hardening branch are declarative until the PR is merged and `scripts/apply_github_governance.sh` is run by an administrator.
- Existing historical release tags are unsigned; immutable-release mode cannot retroactively sign or freeze old release assets.
- Independent witness administration/custody, production customer KMS/HSM custody, production CA/CRL lifecycle, and commercial-provider tenant integrations remain outside the evidence demonstrated by this repository audit.
- A live SPIRE Workload API and CA rollover lab passed, but live CRL publication/leaf revocation remains open where the SPIRE Workload API exposed no CRLs.
- AWS Bedrock AgentCore, Microsoft Entra, Google Cloud, and Aembit interoperability requires provider test tenants; no commercial production interoperability claim is made.
- Production throughput, multi-region recovery, and legal enforceability of responsibility/liability records remain unproven. Signed responsibility evidence does not determine legal liability.
- No IETF standardization, SPIFFE endorsement, government acceptance, or enterprise customer certification is claimed.


## Hardening branch verification

The isolated hardening branch was checked after the edits:

- Regression tests for governance, release controls, and audit metadata: 11 passed.
- `make lint`: Ruff and compile checks passed.
- `make schema-check`: 3 valid envelopes accepted, 16 invalid envelopes rejected, zero disagreement.
- `make install` after adding `test`, `spire`, and `host` extras, followed by `make test`: 667 passed, 23 skipped because PostgreSQL-backed fixtures/databases were not configured in this local run.
- Go 1.26.11: `go mod verify`, `go test -race ./...`, and `go vet ./...` passed; `govulncheck -test ./...` reported no known vulnerabilities.
- Cloudflare Worker: clean `npm ci`, 15/15 tests passed, `npm audit --audit-level=high` reported zero vulnerabilities, and Wrangler deployment dry-run passed.
- Shell syntax check for the admin script passed. GitHub-hosted CI has not yet run on this hardening branch; PR CI is the next remote validation gate.
