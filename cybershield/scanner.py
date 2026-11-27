"""Orchestrates individual checker modules into a single ScanResult."""
from __future__ import annotations

from pathlib import Path

from . import code_analyzer, dependency_checker, log_collector, activity_analyzer, web_checker
from .models import ScanResult


def scan_codebase(root: Path, check_dependencies: bool = False, allow_network: bool = False) -> ScanResult:
    result = ScanResult(target=str(root), scan_type="codebase")
    findings, technologies = code_analyzer.analyze_codebase(root)
    result.technologies = technologies
    for f in findings:
        result.add(f)

    if check_dependencies:
        dep_findings, skipped = dependency_checker.check_dependencies(root, allow_network)
        for f in dep_findings:
            result.add(f)
        result.skipped_checks.extend(skipped)
    else:
        manifests = dependency_checker.find_manifests(root)
        if manifests:
            result.notes.append(f"Dependency manifests found: {', '.join(manifests)} (dependency scan not run)")

    return result


def scan_url(url: str, skip_sensitive_paths: bool = False) -> ScanResult:
    result = ScanResult(target=url, scan_type="url")
    findings, skipped = web_checker.scan_url(url, skip_sensitive_paths=skip_sensitive_paths)
    for f in findings:
        result.add(f)
    result.skipped_checks.extend(skipped)
    return result


def scan_logs(log_path: Path) -> ScanResult:
    result = ScanResult(target=str(log_path), scan_type="logs")
    events = log_collector.parse_log_file(log_path)
    findings = activity_analyzer.analyze_events(events)
    for f in findings:
        result.add(f)
    result.notes.append(f"Parsed {len(events)} log event(s).")
    return result
