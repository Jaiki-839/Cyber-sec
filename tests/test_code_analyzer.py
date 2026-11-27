from pathlib import Path

from cybershield.code_analyzer import analyze_codebase, redact, _looks_like_placeholder


def test_redact_keeps_only_prefix():
    assert redact("supersecretvalue").startswith("supe")
    assert "supersecretvalue" not in redact("supersecretvalue")


def test_placeholder_values_not_flagged():
    assert _looks_like_placeholder("your_api_key")
    assert _looks_like_placeholder("xxxxxxxx")
    assert not _looks_like_placeholder("AKIAIOSFODNN7EXAMPLE")


def test_detects_hardcoded_secret(tmp_path: Path):
    f = tmp_path / "config.py"
    f.write_text("API_KEY = 'sk-live-abcdefghijklmnopqrstuvwx'\n")
    findings, _ = analyze_codebase(tmp_path)
    assert any("Secret" in x.title for x in findings)
    # never store the full secret value
    assert all("sk-live-abcdefghijklmnopqrstuvwx" not in (x.evidence or "") for x in findings)


def test_detects_debug_mode(tmp_path: Path):
    f = tmp_path / "settings.py"
    f.write_text("DEBUG = True\n")
    findings, _ = analyze_codebase(tmp_path)
    assert any(x.title == "Debug Mode Enabled" for x in findings)


def test_detects_sql_injection_pattern(tmp_path: Path):
    f = tmp_path / "db.py"
    f.write_text('cursor.execute("SELECT * FROM users WHERE name = \'" + name + "\'")\n')
    findings, _ = analyze_codebase(tmp_path)
    assert any("SQL Injection" in x.title for x in findings)


def test_detects_xss_sink(tmp_path: Path):
    f = tmp_path / "app.jsx"
    f.write_text("const x = <div dangerouslySetInnerHTML={{__html: data}} />;\n")
    findings, _ = analyze_codebase(tmp_path)
    assert any("XSS" in x.title for x in findings)


def test_env_file_not_gitignored_flagged(tmp_path: Path):
    (tmp_path / ".env").write_text("SECRET=abc\n")
    findings, _ = analyze_codebase(tmp_path)
    assert any("Exposed .env" in x.title for x in findings)


def test_env_file_gitignored_not_flagged(tmp_path: Path):
    (tmp_path / ".env").write_text("SECRET=abc\n")
    (tmp_path / ".gitignore").write_text(".env\n")
    findings, _ = analyze_codebase(tmp_path)
    assert not any("Exposed .env" in x.title for x in findings)


def test_scan_does_not_modify_target(tmp_path: Path):
    f = tmp_path / "app.py"
    content = "DEBUG = True\npassword = 'hunter2'\n"
    f.write_text(content)
    before = f.stat().st_mtime
    analyze_codebase(tmp_path)
    assert f.read_text() == content
    assert f.stat().st_mtime == before
