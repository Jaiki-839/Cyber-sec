import json
from pathlib import Path

from cybershield.models import Finding, ScanResult, Severity
from cybershield.report_generator import export_json, generate_pdf


def make_result():
    r = ScanResult(target="demo", scan_type="codebase")
    r.add(Finding(title="Issue", severity=Severity.HIGH, category="c", explanation="e", recommendation="r"))
    return r


def test_pdf_report_generated(tmp_path: Path):
    r = make_result()
    out = generate_pdf(r, path=tmp_path / "report.pdf")
    assert out.exists()
    assert out.read_bytes()[:4] == b"%PDF"


def test_json_export_contains_score_and_findings(tmp_path: Path):
    r = make_result()
    out = export_json(r, path=tmp_path / "report.json")
    data = json.loads(out.read_text())
    assert data["summary"]["score"] == 90
    assert len(data["scan"]["findings"]) == 1
    assert "disclaimer" in data
