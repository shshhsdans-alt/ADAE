import json
from pathlib import Path


def test_audit_summary_has_versioned_findings_and_explicit_limitations() -> None:
    root = Path(__file__).resolve().parents[1]
    summary = json.loads((root / "docs/security/audit-summary.json").read_text())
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


def test_superseded_audit_report_is_kept_as_history_not_current_status() -> None:
    root = Path(__file__).resolve().parents[1]
    archived = root / "docs/security/archive/2026-12-02-audit-findings.md"
    assert archived.exists()
    assert "shshhsdans-alt/New-project-" in archived.read_text()
    current = (root / "docs/security/audit-findings.md").read_text()
    assert "shshhsdans-alt/ADAE" in current
    assert "superseded" not in current.lower() or "historical" in current.lower()
