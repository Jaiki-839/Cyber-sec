from cybershield import ai_assistant, config
from cybershield.models import Finding, ScanResult, Severity


def test_ai_unavailable_when_no_key(monkeypatch):
    monkeypatch.setattr(config, "OPENROUTER_API_KEY", "")
    r = ScanResult(target="t", scan_type="codebase")
    r.add(Finding(title="X", severity=Severity.HIGH, category="c", explanation="e", recommendation="r"))
    try:
        ai_assistant.explain_findings(r)
        assert False, "expected AIUnavailableError"
    except ai_assistant.AIUnavailableError as e:
        assert "OPENROUTER_API_KEY" in str(e)


def test_is_configured_reflects_key(monkeypatch):
    monkeypatch.setattr(config, "OPENROUTER_API_KEY", "")
    assert not ai_assistant.is_configured()
    monkeypatch.setattr(config, "OPENROUTER_API_KEY", "sk-test")
    assert ai_assistant.is_configured()


def test_context_never_includes_full_env_contents():
    r = ScanResult(target="t", scan_type="codebase")
    r.add(Finding(
        title="Possible Exposed Secret: API Key", severity=Severity.CRITICAL,
        category="Hardcoded Secret", explanation="e", recommendation="r",
        evidence="sk-a***************",
    ))
    context = ai_assistant._findings_context(r)
    assert "sk-a***" in context
    assert "DATABASE_URL" not in context
