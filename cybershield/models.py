"""Shared data structures used across CyberShield modules."""
from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime
from enum import Enum
from typing import Optional


class Severity(str, Enum):
    CRITICAL = "Critical"
    HIGH = "High"
    MEDIUM = "Medium"
    LOW = "Low"

    @property
    def weight(self) -> int:
        return {
            Severity.CRITICAL: 20,
            Severity.HIGH: 10,
            Severity.MEDIUM: 5,
            Severity.LOW: 2,
        }[self]

    @property
    def rank(self) -> int:
        # lower is more severe, used for sorting
        return {
            Severity.CRITICAL: 0,
            Severity.HIGH: 1,
            Severity.MEDIUM: 2,
            Severity.LOW: 3,
        }[self]


@dataclass
class Finding:
    """A single security finding from code/config/dependency/web analysis."""

    title: str
    severity: Severity
    category: str  # e.g. "Hardcoded Secret", "Debug Mode", "Dependency", ...
    explanation: str
    recommendation: str
    file_path: Optional[str] = None
    line_number: Optional[int] = None
    evidence: Optional[str] = None  # redacted snippet or reason
    source: str = "code"  # code | dependency | config | web | log

    def dedupe_key(self):
        return (self.title, self.file_path, self.line_number, self.category)

    def to_dict(self) -> dict:
        return {
            "title": self.title,
            "severity": self.severity.value,
            "category": self.category,
            "explanation": self.explanation,
            "recommendation": self.recommendation,
            "file_path": self.file_path,
            "line_number": self.line_number,
            "evidence": self.evidence,
            "source": self.source,
        }


@dataclass
class ActivityEvent:
    """A normalized log event."""

    timestamp: Optional[datetime]
    ip: Optional[str] = None
    user: Optional[str] = None
    action: Optional[str] = None  # e.g. "login_failed", "login_success", "request"
    path: Optional[str] = None
    status: Optional[str] = None
    raw: str = ""


@dataclass
class ScanResult:
    """Aggregated results of a full scan, used for scoring, display and reports."""

    target: str
    scan_type: str  # "codebase" | "url" | "logs"
    started_at: datetime = field(default_factory=datetime.now)
    findings: list = field(default_factory=list)  # list[Finding]
    technologies: list = field(default_factory=list)  # list[str]
    skipped_checks: list = field(default_factory=list)  # list[str]
    notes: list = field(default_factory=list)  # list[str]

    def add(self, finding: Finding):
        key = finding.dedupe_key()
        for existing in self.findings:
            if existing.dedupe_key() == key:
                return
        self.findings.append(finding)

    def count_by_severity(self) -> dict:
        counts = {s: 0 for s in Severity}
        for f in self.findings:
            counts[f.severity] += 1
        return counts

    def to_dict(self) -> dict:
        return {
            "target": self.target,
            "scan_type": self.scan_type,
            "started_at": self.started_at.isoformat(),
            "technologies": self.technologies,
            "skipped_checks": self.skipped_checks,
            "notes": self.notes,
            "findings": [f.to_dict() for f in self.findings],
        }
