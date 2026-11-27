from cybershield.models import Finding, ScanResult, Severity
from cybershield.risk_engine import calculate_score, rating_for_score


def make_finding(sev):
    return Finding(title="t", severity=sev, category="c", explanation="e", recommendation="r")


def test_score_starts_at_100_with_no_findings():
    r = ScanResult(target="x", scan_type="codebase")
    assert calculate_score(r) == 100


def test_score_deducts_correct_weights():
    r = ScanResult(target="x", scan_type="codebase")
    r.add(make_finding(Severity.CRITICAL))  # -20
    r.add(Finding(title="t2", severity=Severity.HIGH, category="c", explanation="e", recommendation="r"))  # -10
    assert calculate_score(r) == 70


def test_score_floor_is_zero():
    r = ScanResult(target="x", scan_type="codebase")
    for i in range(10):
        r.add(Finding(title=f"t{i}", severity=Severity.CRITICAL, category="c", explanation="e", recommendation="r"))
    assert calculate_score(r) == 0


def test_dedupe_identical_findings():
    r = ScanResult(target="x", scan_type="codebase")
    f1 = Finding(title="dup", severity=Severity.HIGH, category="c", explanation="e", recommendation="r", file_path="a.py", line_number=1)
    f2 = Finding(title="dup", severity=Severity.HIGH, category="c", explanation="e", recommendation="r", file_path="a.py", line_number=1)
    r.add(f1)
    r.add(f2)
    assert len(r.findings) == 1


def test_rating_bands():
    assert rating_for_score(100) == "GOOD"
    assert rating_for_score(80) == "GOOD"
    assert rating_for_score(79) == "NEEDS IMPROVEMENT"
    assert rating_for_score(50) == "NEEDS IMPROVEMENT"
    assert rating_for_score(49) == "POOR / AT RISK"
    assert rating_for_score(0) == "POOR / AT RISK"
