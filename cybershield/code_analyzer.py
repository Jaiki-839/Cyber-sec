"""Local codebase security analysis: secrets, config issues, unsafe patterns.

Combines custom regex-based rules with Bandit (for Python files) where available.
Findings never include the full value of a detected secret — only a redacted form.
"""
from __future__ import annotations

import json
import re
import subprocess
from pathlib import Path
from typing import Iterable

from .models import Finding, Severity

# Directories we never walk into — build artifacts, deps, VCS internals.
IGNORED_DIRS = {
    ".git", "node_modules", "__pycache__", ".venv", "venv", "env",
    "dist", "build", ".next", ".pytest_cache", ".mypy_cache", "coverage",
    ".idea", ".vscode", "vendor", "target", ".tox", "site-packages",
}

CODE_EXTENSIONS = {
    ".py", ".js", ".jsx", ".ts", ".tsx", ".java", ".rb", ".php", ".go",
    ".env", ".yml", ".yaml", ".json", ".ini", ".cfg", ".toml", ".txt",
    ".sh", ".html",
}

MAX_FILE_SIZE = 2_000_000  # skip very large files (likely generated/binary)


def redact(value: str, keep: int = 4) -> str:
    value = value.strip().strip("'\"")
    if len(value) <= keep:
        return "*" * len(value)
    return value[:keep] + "*" * max(4, len(value) - keep)


# --- Secret / credential patterns -------------------------------------------------
SECRET_PATTERNS = [
    ("AWS Access Key", re.compile(r"AKIA[0-9A-Z]{16}")),
    ("Generic API Key Assignment", re.compile(
        r"(?i)(api[_-]?key|apikey|secret[_-]?key|access[_-]?token|auth[_-]?token)"
        r"\s*[:=]\s*['\"]([A-Za-z0-9_\-\.]{16,})['\"]"
    )),
    ("Hardcoded Password", re.compile(
        r"(?i)\bpassword\s*[:=]\s*['\"]([^'\"\s]{4,})['\"]"
    )),
    ("Private Key Block", re.compile(r"-----BEGIN (RSA|EC|OPENSSH|DSA|PGP) PRIVATE KEY-----")),
    ("Slack Token", re.compile(r"xox[baprs]-[0-9A-Za-z-]{10,}")),
    ("Generic Bearer Token", re.compile(r"(?i)bearer\s+[A-Za-z0-9\-_\.]{20,}")),
    ("Stripe Key", re.compile(r"sk_(live|test)_[0-9A-Za-z]{16,}")),
    ("Google API Key", re.compile(r"AIza[0-9A-Za-z\-_]{35}")),
]

# Placeholder values that should NOT be flagged as real secrets.
PLACEHOLDER_HINTS = {
    "changeme", "your_api_key", "your-api-key", "xxxx", "placeholder",
    "example", "dummy", "test", "fake", "insert_key_here", "<your_key>",
    "todo", "none", "null", "",
}


def _looks_like_placeholder(value: str) -> bool:
    v = value.strip().strip("'\"").lower()
    if v in PLACEHOLDER_HINTS:
        return True
    if re.fullmatch(r"\*+", v) or re.fullmatch(r"x+", v):
        return True
    # low entropy / repeated-char strings are rarely real secrets
    if len(set(v)) <= 2 and len(v) > 3:
        return True
    return False


# --- Unsafe pattern rules -----------------------------------------------------------
# Each: (category, severity, compiled regex, explanation, recommendation, file suffixes or None)
PATTERN_RULES = [
    (
        "Unsafe Subprocess/Shell Execution",
        Severity.HIGH,
        re.compile(r"(?i)\b(os\.system|subprocess\.(Popen|call|run)\([^)]*shell\s*=\s*True)"),
        "Code executes a shell command, which can lead to command injection if any part of the command includes untrusted input.",
        "Avoid shell=True; pass arguments as a list to subprocess and validate/sanitize any user-supplied input.",
        {".py"},
    ),
    (
        "Potential SQL Injection",
        Severity.CRITICAL,
        re.compile(
            r"(?i)(execute|cursor\.execute|query)\s*\(\s*[\"']"
            r".*?(%s|\+|format\(|f[\"'])"
        ),
        "SQL query appears to be built using string concatenation/formatting instead of parameterized queries.",
        "Use parameterized queries / prepared statements (e.g. cursor.execute(query, params)) instead of string building.",
        {".py", ".js", ".ts", ".php", ".rb", ".java"},
    ),
    (
        "Unsafe Deserialization",
        Severity.HIGH,
        re.compile(r"(?i)\b(pickle\.loads?|yaml\.load\((?!.*Loader=)|eval\(|exec\()"),
        "Deserializing untrusted data with pickle/yaml.load/eval/exec can lead to arbitrary code execution.",
        "Use safe alternatives: json, yaml.safe_load, or ast.literal_eval. Never eval/exec untrusted input.",
        {".py"},
    ),
    (
        "Potential XSS — Unsafe DOM/Template Sink",
        Severity.HIGH,
        re.compile(r"(?i)(dangerouslySetInnerHTML|innerHTML\s*=|document\.write\()"),
        "Rendering content via innerHTML/dangerouslySetInnerHTML without sanitization can allow cross-site scripting.",
        "Sanitize untrusted HTML (e.g. with DOMPurify) before rendering, or avoid raw HTML injection entirely.",
        {".js", ".jsx", ".ts", ".tsx", ".html"},
    ),
    (
        "Debug Mode Enabled",
        Severity.MEDIUM,
        re.compile(r"(?i)\b(DEBUG\s*=\s*True|app\.debug\s*=\s*true|FLASK_DEBUG\s*=\s*1|NODE_ENV\s*=\s*['\"]?development)"),
        "Debug mode can expose stack traces, source code and internal configuration to attackers.",
        "Disable debug mode in production deployments (DEBUG=False / NODE_ENV=production).",
        None,
    ),
    (
        "Weak Cryptographic Hash",
        Severity.MEDIUM,
        re.compile(r"(?i)\b(hashlib\.(md5|sha1)\(|MD5\(|SHA1\()"),
        "MD5 and SHA1 are cryptographically broken for security purposes (e.g. password hashing, signatures).",
        "Use a modern algorithm: bcrypt/argon2/scrypt for passwords, SHA-256+ for integrity checks.",
        None,
    ),
    (
        "Insecure TLS Verification Disabled",
        Severity.HIGH,
        re.compile(r"(?i)(verify\s*=\s*False|rejectUnauthorized\s*:\s*false|NODE_TLS_REJECT_UNAUTHORIZED\s*=\s*['\"]?0)"),
        "TLS certificate verification is explicitly disabled, allowing man-in-the-middle attacks.",
        "Always verify TLS certificates in production; only disable for local testing with a clear justification.",
        None,
    ),
    (
        "Wildcard CORS Policy",
        Severity.MEDIUM,
        re.compile(r"(?i)Access-Control-Allow-Origin['\"]?\s*[:=]\s*['\"]\*['\"]"),
        "A wildcard CORS policy allows any website to make authenticated cross-origin requests to this API.",
        "Restrict Access-Control-Allow-Origin to a specific allow-list of trusted domains.",
        None,
    ),
]

DEFAULT_CREDENTIAL_PATTERN = re.compile(
    r"(?i)(username|user)\s*[:=]\s*['\"]admin['\"].{0,80}password\s*[:=]\s*['\"](admin|password|123456)['\"]",
    re.DOTALL,
)


def _iter_files(root: Path) -> Iterable[Path]:
    for path in root.rglob("*"):
        if not path.is_file():
            continue
        if any(part in IGNORED_DIRS for part in path.parts):
            continue
        try:
            if path.stat().st_size > MAX_FILE_SIZE:
                continue
        except OSError:
            continue
        if path.name == ".env" or path.suffix.lower() in CODE_EXTENSIONS:
            yield path


def detect_technologies(root: Path) -> list[str]:
    tech = []
    markers = {
        "package.json": "Node.js/JavaScript",
        "requirements.txt": "Python",
        "pyproject.toml": "Python",
        "Pipfile": "Python",
        "go.mod": "Go",
        "pom.xml": "Java (Maven)",
        "build.gradle": "Java (Gradle)",
        "Gemfile": "Ruby",
        "composer.json": "PHP",
        "next.config.js": "Next.js",
        "next.config.ts": "Next.js",
        "angular.json": "Angular",
        "vue.config.js": "Vue.js",
    }
    for fname, label in markers.items():
        if (root / fname).exists() and label not in tech:
            tech.append(label)
    if (root / "src").exists() and any((root / "src").rglob("*.tsx")):
        if "React/TypeScript" not in tech:
            tech.append("React/TypeScript")
    return tech or ["Unknown / generic codebase"]


def _check_env_file(path: Path, root: Path, findings: list[Finding]):
    rel = str(path.relative_to(root))
    is_in_gitignore = False
    gitignore = root / ".gitignore"
    if gitignore.exists():
        try:
            content = gitignore.read_text(errors="ignore")
            is_in_gitignore = ".env" in content
        except OSError:
            pass
    if not is_in_gitignore:
        findings.append(Finding(
            title="Exposed .env File Not Git-Ignored",
            severity=Severity.HIGH,
            category="Sensitive File Exposure",
            explanation="A .env file containing environment configuration (often secrets) is present but not excluded via .gitignore, risking accidental commit.",
            recommendation="Add '.env' to .gitignore and ensure it is never committed. Use .env.example for documentation instead.",
            file_path=rel,
            source="config",
        ))


def _scan_file_for_secrets(path: Path, rel: str, text: str, findings: list[Finding]):
    for line_no, line in enumerate(text.splitlines(), start=1):
        for name, pattern in SECRET_PATTERNS:
            for match in pattern.finditer(line):
                value = match.group(2) if match.groups() and len(match.groups()) >= 2 else match.group(0)
                if _looks_like_placeholder(value):
                    continue
                findings.append(Finding(
                    title=f"Possible Exposed Secret: {name}",
                    severity=Severity.CRITICAL,
                    category="Hardcoded Secret",
                    explanation=f"A pattern matching '{name}' was found, suggesting a credential or key may be hardcoded in source.",
                    recommendation="Remove the secret from source control, rotate the credential immediately, and load secrets from environment variables or a secrets manager.",
                    file_path=rel,
                    line_number=line_no,
                    evidence=redact(value),
                    source="code",
                ))


def _scan_file_for_patterns(path: Path, rel: str, text: str, findings: list[Finding]):
    suffix = path.suffix.lower()
    for title, severity, pattern, explanation, recommendation, suffixes in PATTERN_RULES:
        if suffixes and suffix not in suffixes:
            continue
        for line_no, line in enumerate(text.splitlines(), start=1):
            if pattern.search(line):
                findings.append(Finding(
                    title=title,
                    severity=severity,
                    category="Unsafe Code Pattern",
                    explanation=explanation,
                    recommendation=recommendation,
                    file_path=rel,
                    line_number=line_no,
                    evidence=line.strip()[:120],
                    source="code",
                ))

    if DEFAULT_CREDENTIAL_PATTERN.search(text):
        findings.append(Finding(
            title="Default Credentials Pattern Detected",
            severity=Severity.HIGH,
            category="Default Credentials",
            explanation="Code appears to reference default admin/admin-style credentials.",
            recommendation="Remove default credentials and enforce strong, unique credentials at setup/first run.",
            file_path=rel,
            source="code",
        ))


def run_bandit(root: Path) -> list[Finding]:
    """Run Bandit against Python files, if any exist, and translate results to Findings."""
    findings: list[Finding] = []
    has_python = any(
        p.suffix == ".py" and not any(part in IGNORED_DIRS for part in p.parts)
        for p in root.rglob("*.py")
    )
    if not has_python:
        return findings
    exclude_arg = ",".join(str(root / d) for d in IGNORED_DIRS)
    try:
        proc = subprocess.run(
            ["bandit", "-r", str(root), "-f", "json", "-q", "-x", exclude_arg],
            capture_output=True,
            text=True,
            timeout=120,
        )
        data = json.loads(proc.stdout) if proc.stdout.strip() else {}
    except (FileNotFoundError, subprocess.TimeoutExpired, json.JSONDecodeError):
        return findings

    severity_map = {
        "HIGH": Severity.HIGH,
        "MEDIUM": Severity.MEDIUM,
        "LOW": Severity.LOW,
    }
    for issue in data.get("results", []):
        try:
            rel = str(Path(issue["filename"]).resolve().relative_to(root.resolve()))
        except ValueError:
            rel = issue.get("filename", "")
        if any(part in IGNORED_DIRS for part in Path(rel).parts):
            continue
        findings.append(Finding(
            title=f"Bandit: {issue.get('test_name', 'Issue')}",
            severity=severity_map.get(issue.get("issue_severity", "LOW"), Severity.LOW),
            category="Static Analysis (Bandit)",
            explanation=issue.get("issue_text", ""),
            recommendation="Review the flagged code per Bandit's guidance: " + issue.get("test_id", ""),
            file_path=rel,
            line_number=issue.get("line_number"),
            evidence=(issue.get("code", "") or "").strip()[:150],
            source="code",
        ))
    return findings


def analyze_codebase(root: Path) -> tuple[list[Finding], list[str]]:
    """Walk the target directory and return (findings, technologies)."""
    findings: list[Finding] = []
    technologies = detect_technologies(root)

    for path in _iter_files(root):
        rel = str(path.relative_to(root))
        if path.name == ".env":
            _check_env_file(path, root, findings)
        try:
            text = path.read_text(errors="ignore")
        except OSError:
            continue
        _scan_file_for_secrets(path, rel, text, findings)
        _scan_file_for_patterns(path, rel, text, findings)

    findings.extend(run_bandit(root))
    return findings, technologies
