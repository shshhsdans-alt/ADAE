# ADAE Governance and Release Controls Hardening Plan

> Implementation record for the isolated `hardening/governance-release-controls` branch.

**Goal:** Close the repository-controlled high/medium governance and release-control findings and provide a verifiable admin procedure for GitHub-hosted settings.

**Architecture:** Harden the release pipeline to reject unverified/untethered version tags, expand CI static analysis to every shipped language, and keep GitHub-hosted settings declarative in repository ruleset JSON applied by an admin-only CLI script. Align contributor setup, DCO policy, and audit metadata with the actual repo.

**Tech Stack:** GitHub Actions, GitHub repository rulesets REST API via `gh`, Python/pytest, Go `govulncheck`, CodeQL.

## Scope and decisions

- Do not make changes directly to `main`; use an isolated branch and pull request.
- Require one independent PR approval; do not require the sole current CODEOWNER to approve their own changes.
- Use an empty ruleset bypass list. Add more CODEOWNERS only when a second maintainer/team is appointed.
- Enforce DCO sign-off trailers on `main` after this PR is merged; do not sign off another person's commits.
- Treat old release tags as historical unsigned artifacts; enforce signed annotated tags and immutable release settings for future releases.
- Do not claim that settings are applied until the administrator script verifies them read-after-write.

## Files

- `.github/workflows/release.yml`: signed tag and main ancestry gate.
- `.github/workflows/codeql.yml`: Python, Go, JavaScript/TypeScript scans.
- `.github/workflows/ci.yml`: pinned Go vulnerability scan.
- `.github/rulesets/*.json`: branch and version-tag policy.
- `scripts/apply_github_governance.sh`: admin-only post-merge settings application and verification.
- `pyproject.toml`, `Makefile`, `CONTRIBUTING.md`, `RELEASING.md`, PR template: setup and policy alignment.
- `docs/security/*`: current audit metadata and dated findings; prior snapshot retained in archive.
- `tests/test_governance_release_controls.py`: regression checks for controls.

## Completion checks

- [ ] Regression tests pass.
- [ ] Local lint, Python tests, Go tests/fuzz/vulnerability scan, and Worker tests pass.
- [ ] GitHub PR CI executes all required jobs and CodeQL languages.
- [ ] An independent reviewer approves the pull request.
- [ ] After merge, an administrator applies the rulesets, DCO setting, and immutable-release mode and confirms read-after-write.
