import json
import tomllib
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


def test_supported_python_floor_matches_tarfile_data_filter_requirement() -> None:
    project = tomllib.loads((ROOT / "pyproject.toml").read_text())["project"]
    assert project["requires-python"] == ">=3.11.4"


def test_make_install_includes_spiffe_workload_api_test_dependencies() -> None:
    makefile = (ROOT / "Makefile").read_text()
    extras = tomllib.loads((ROOT / "pyproject.toml").read_text())["project"]["optional-dependencies"]
    assert "grpcio==1.86.0" in extras["spire"]
    assert '".[test,spire,host]"' in makefile
    assert any(item.startswith("anycorn==") for item in extras["host"])


def test_codeql_covers_every_maintained_implementation_language() -> None:
    workflow = (ROOT / ".github/workflows/codeql.yml").read_text()
    for language in ("python", "go", "javascript-typescript"):
        assert language in workflow
    assert "language: javascript-typescript\n            build-mode: none" in workflow
    assert "${{ matrix.language }}" in workflow


def test_go_vulnerability_scan_runs_in_ci() -> None:
    workflow = (ROOT / ".github/workflows/ci.yml").read_text()
    assert "govulncheck -test ./..." in workflow
    assert 'go-version: "1.26.11"' in workflow


def test_release_workflow_requires_a_verified_signed_tag_on_main() -> None:
    workflow = (ROOT / ".github/workflows/release.yml").read_text()
    assert "git/ref/tags/${GITHUB_REF_NAME}" in workflow
    assert ".verification.verified" in workflow
    assert ".verification.reason" in workflow
    assert "git merge-base --is-ancestor" in workflow
    assert "fetch-depth: 0" in workflow


def test_main_ruleset_requires_independent_review_checks_and_dco() -> None:
    rules = json.loads((ROOT / ".github/rulesets/main-branch.json").read_text())
    assert rules["target"] == "branch"
    assert rules["conditions"]["ref_name"]["include"] == ["refs/heads/main"]
    assert rules["bypass_actors"] == []
    rule_types = {rule["type"] for rule in rules["rules"]}
    assert {"pull_request", "required_status_checks", "code_scanning", "commit_message_pattern"} <= rule_types
    pull_request = next(rule for rule in rules["rules"] if rule["type"] == "pull_request")["parameters"]
    assert pull_request["required_approving_review_count"] == 1
    assert pull_request["require_last_push_approval"] is True
    assert pull_request["dismiss_stale_reviews_on_push"] is True
    assert pull_request["required_review_thread_resolution"] is True
    checks = {item["context"] for item in next(rule for rule in rules["rules"] if rule["type"] == "required_status_checks")["parameters"]["required_status_checks"]}
    assert {"test", "pip-audit", "quickstart", "delegation-walkthrough", "proof-pack", "Ledger proof (depth)", "conformance", "Analyze (python)", "Analyze (go)", "Analyze (javascript-typescript)"} <= checks


def test_release_tag_ruleset_prevents_tag_rewrite_or_deletion() -> None:
    rules = json.loads((ROOT / ".github/rulesets/release-tags.json").read_text())
    assert rules["target"] == "tag"
    assert rules["conditions"]["ref_name"]["include"] == ["refs/tags/v*"]
    assert rules["bypass_actors"] == []
    assert {rule["type"] for rule in rules["rules"]} >= {"update", "deletion"}


def test_admin_script_applies_rulesets_signoff_and_immutable_releases() -> None:
    script = (ROOT / "scripts/apply_github_governance.sh").read_text()
    assert "gh auth status" in script
    assert "web_commit_signoff_required=true" in script
    assert "immutable-releases" in script
    assert "rulesets" in script
    assert "ADAEe" in script
    assert "length == 0" in script


def test_audit_summary_identifies_this_repository_and_current_baseline() -> None:
    summary = json.loads((ROOT / "docs/security/audit-summary.json").read_text())
    assert summary["schema_version"] == "1.0"
    assert summary["repository"] == "shshhsdans-alt/ADAE"
    assert summary["branch"] == "main"
    assert len(summary["commit"]) == 64
    assert summary["findings"]
    assert summary["limitations"]
    ids = [finding["id"] for finding in summary["findings"]]
    assert len(ids) == len(set(ids))
    for finding in summary["findings"]:
        assert {"id", "severity", "status", "component", "evidence", "remediation", "residual_risk"} <= finding.keys()
        assert finding["severity"] in {"critical", "high", "medium", "low", "info"}
