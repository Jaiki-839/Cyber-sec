"""Dependency manifest discovery and vulnerability checks.

Uses `pip-audit` for Python requirements (if installed) and `npm audit` for
Node projects (if npm is available). Both require network access, so the
caller should confirm with the user before running, and these functions can
be skipped entirely.
"""
from __future__ import annotations

import json
import subprocess
from pathlib import Path

from .models import Finding, Severity

MANIFEST_FILES = [
    "requirements.txt", "Pipfile", "pyproject.toml",
    "package.json", "package-lock.json", "yarn.lock",
    "Gemfile", "Gemfile.lock", "go.mod", "composer.json",
]


def find_manifests(root: Path) -> list[str]:
    found = []
    for name in MANIFEST_FILES:
        if (root / name).exists():
            found.append(name)
    return found


def _npm_audit(root: Path) -> list[Finding]:
    findings: list[Finding] = []
    if not (root / "package.json").exists():
        return findings
    try:
        proc = subprocess.run(
            ["npm", "audit", "--json"],
            cwd=root, capture_output=True, text=True, timeout=120,
        )
        data = json.loads(proc.stdout) if proc.stdout.strip() else {}
    except (FileNotFoundError, subprocess.TimeoutExpired, json.JSONDecodeError):
        return findings

    severity_map = {
        "critical": Severity.CRITICAL, "high": Severity.HIGH,
        "moderate": Severity.MEDIUM, "low": Severity.LOW,
    }
    vulnerabilities = data.get("vulnerabilities", {})
    for name, info in vulnerabilities.items():
        sev = severity_map.get(info.get("severity", "low"), Severity.LOW)
        via = info.get("via", [])
        advisory_titles = [v.get("title") for v in via if isinstance(v, dict) and v.get("title")]
        explanation = "; ".join(advisory_titles) or f"Known vulnerability advisory for package '{name}'."
        findings.append(Finding(
            title=f"Vulnerable Dependency: {name}",
            severity=sev,
            category="Dependency Vulnerability",
            explanation=explanation,
            recommendation=f"Run `npm audit fix` or update '{name}' to a patched version ({info.get('fixAvailable', 'check npm audit output')}).",
            file_path="package.json",
            source="dependency",
        ))
    return findings


def _pip_audit(root: Path) -> list[Finding]:
    findings: list[Finding] = []
    req_file = root / "requirements.txt"
    if not req_file.exists():
        return findings
    try:
        proc = subprocess.run(
            ["pip-audit", "-r", str(req_file), "-f", "json"],
            capture_output=True, text=True, timeout=120,
        )
        data = json.loads(proc.stdout) if proc.stdout.strip() else []
    except (FileNotFoundError, subprocess.TimeoutExpired, json.JSONDecodeError):
        return findings

    # pip-audit JSON format: list of {"name", "version", "vulns": [...]}
    entries = data if isinstance(data, list) else data.get("dependencies", [])
    for dep in entries:
        for vuln in dep.get("vulns", []):
            findings.append(Finding(
                title=f"Vulnerable Dependency: {dep.get('name')} {dep.get('version', '')}",
                severity=Severity.HIGH,
                category="Dependency Vulnerability",
                explanation=vuln.get("description", f"Known vulnerability {vuln.get('id', '')} affects this package version."),
                recommendation=f"Upgrade '{dep.get('name')}' to a fixed version: {', '.join(vuln.get('fix_versions', []) or ['see advisory'])}.",
                file_path="requirements.txt",
                evidence=vuln.get("id"),
                source="dependency",
            ))
    return findings


def check_dependencies(root: Path, allow_network: bool) -> tuple[list[Finding], list[str]]:
    """Returns (findings, skipped_reasons)."""
    manifests = find_manifests(root)
    skipped = []
    findings: list[Finding] = []

    if not manifests:
        return findings, skipped

    if not allow_network:
        skipped.append(
            "Dependency vulnerability lookup skipped (requires network access to query advisory databases)."
        )
        return findings, skipped

    findings.extend(_npm_audit(root))
    findings.extend(_pip_audit(root))
    return findings, skipped
