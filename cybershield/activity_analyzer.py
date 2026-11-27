"""Suspicious activity detection — rule-based and threshold-based analysis.

Implements the 8 detection rules from the project report:
1. Repeated failed logins (>=5 from same IP within 5 min) — High
2. Unusual login time (outside configured window) — Medium
3. Login from a new location/IP — Medium
4. Request flooding (high rate from one IP) — High
5. Injection patterns in input — Critical
6. Sensitive-path probing — Medium
7. Unexpected privilege escalation — Critical
8. Mass data downloads — High

All findings use cautious language ("suspected"/"potential"/"detected
indicators") rather than asserting a confirmed attack.
"""
from __future__ import annotations

import re
from collections import defaultdict, deque
from datetime import timedelta

from . import config
from .models import ActivityEvent, Finding, Severity

INJECTION_PATTERNS = [
    re.compile(r"(?i)'\s*or\s+1\s*=\s*1"),
    re.compile(r"(?i)union\s+select"),
    re.compile(r"(?i)<script"),
    re.compile(r"(?i)drop\s+table"),
    re.compile(r"(?i)--\s*$"),
    re.compile(r"(?i)\.\./\.\./"),
]

PRIVILEGE_CHANGE_RE = re.compile(r"(?i)role[_\s]?chang\w*.*admin|promoted to admin|privilege.*escalat")


def _redacted_path(path: str) -> str:
    return path[:80]


def detect_failed_logins(events: list[ActivityEvent]) -> list[Finding]:
    findings = []
    by_ip = defaultdict(list)
    for e in events:
        if e.action == "login_failed" and e.ip and e.timestamp:
            by_ip[e.ip].append(e.timestamp)

    window = timedelta(seconds=config.FAILED_LOGIN_WINDOW_SECONDS)
    for ip, timestamps in by_ip.items():
        timestamps.sort()
        q = deque()
        for ts in timestamps:
            q.append(ts)
            while q and (ts - q[0]) > window:
                q.popleft()
            if len(q) >= config.FAILED_LOGIN_THRESHOLD:
                findings.append(Finding(
                    title=f"Suspected Brute-Force Login Attempts from {ip}",
                    severity=Severity.HIGH,
                    category="Repeated Failed Logins",
                    explanation=(
                        f"{len(q)} failed login attempts detected from IP {ip} within "
                        f"{config.FAILED_LOGIN_WINDOW_SECONDS // 60} minute(s), suggesting a possible "
                        "brute-force or password-guessing attempt."
                    ),
                    recommendation="Rate-limit or temporarily lock out the account/IP, enable MFA, and review for credential-stuffing patterns.",
                    evidence=f"IP: {ip}, window ending {ts.isoformat()}",
                    source="log",
                ))
                break  # one finding per IP is enough
    return findings


def detect_unusual_login_time(events: list[ActivityEvent]) -> list[Finding]:
    findings = []
    for e in events:
        if e.action == "login_success" and e.timestamp:
            hour = e.timestamp.hour
            if not (config.NORMAL_LOGIN_HOUR_START <= hour < config.NORMAL_LOGIN_HOUR_END):
                findings.append(Finding(
                    title=f"Login at Unusual Hour for User {e.user or 'unknown'}",
                    severity=Severity.MEDIUM,
                    category="Unusual Login Time",
                    explanation=(
                        f"A successful login by '{e.user or 'unknown'}' occurred at {e.timestamp.strftime('%H:%M')}, "
                        f"outside the configured normal window "
                        f"({config.NORMAL_LOGIN_HOUR_START:02d}:00-{config.NORMAL_LOGIN_HOUR_END:02d}:00). "
                        "This is a potential indicator of account compromise, not a confirmed one."
                    ),
                    recommendation="Verify this login with the account owner; consider alerting on off-hours logins.",
                    evidence=f"IP: {e.ip}, time: {e.timestamp.isoformat()}",
                    source="log",
                ))
    return findings


def detect_new_location(events: list[ActivityEvent]) -> list[Finding]:
    findings = []
    seen_ips_by_user: dict[str, set] = defaultdict(set)
    for e in sorted((e for e in events if e.timestamp), key=lambda e: e.timestamp):
        if e.action == "login_success" and e.user and e.ip:
            known = seen_ips_by_user[e.user]
            if known and e.ip not in known:
                findings.append(Finding(
                    title=f"Login from New IP for User {e.user}",
                    severity=Severity.MEDIUM,
                    category="Login From New Location",
                    explanation=(
                        f"User '{e.user}' successfully logged in from IP {e.ip}, which was not seen for this "
                        "user in prior activity. This is a potential indicator of stolen credentials."
                    ),
                    recommendation="Confirm the login location with the user; consider step-up authentication for new locations.",
                    evidence=f"IP: {e.ip}",
                    source="log",
                ))
            known.add(e.ip)
    return findings


def detect_request_flooding(events: list[ActivityEvent]) -> list[Finding]:
    findings = []
    by_ip = defaultdict(list)
    for e in events:
        if e.ip and e.timestamp:
            by_ip[e.ip].append(e.timestamp)

    window = timedelta(seconds=config.REQUEST_FLOOD_WINDOW_SECONDS)
    flagged = set()
    for ip, timestamps in by_ip.items():
        timestamps.sort()
        q = deque()
        for ts in timestamps:
            q.append(ts)
            while q and (ts - q[0]) > window:
                q.popleft()
            if len(q) >= config.REQUEST_FLOOD_THRESHOLD and ip not in flagged:
                findings.append(Finding(
                    title=f"Possible Request Flooding from {ip}",
                    severity=Severity.HIGH,
                    category="Request Flooding",
                    explanation=(
                        f"{len(q)} requests detected from IP {ip} within "
                        f"{config.REQUEST_FLOOD_WINDOW_SECONDS} second(s), an abnormally high rate "
                        "suggestive of bot activity or a denial-of-service attempt."
                    ),
                    recommendation="Apply rate-limiting for this IP and investigate traffic source; consider a WAF rule.",
                    evidence=f"IP: {ip}",
                    source="log",
                ))
                flagged.add(ip)
    return findings


def detect_injection_patterns(events: list[ActivityEvent]) -> list[Finding]:
    findings = []
    for e in events:
        haystack = " ".join(filter(None, [e.path, e.raw]))
        for pattern in INJECTION_PATTERNS:
            if pattern.search(haystack):
                findings.append(Finding(
                    title="Suspected Injection Attempt Detected",
                    severity=Severity.CRITICAL,
                    category="Injection Pattern",
                    explanation=(
                        f"Request content from IP {e.ip or 'unknown'} contains a pattern consistent with "
                        "SQL injection or cross-site scripting (XSS) payloads."
                    ),
                    recommendation="Ensure parameterized queries and input validation/output encoding are in place; investigate the source IP.",
                    evidence=_redacted_path(e.path or e.raw),
                    source="log",
                ))
                break
    return findings


def detect_sensitive_path_probing(events: list[ActivityEvent]) -> list[Finding]:
    findings = []
    counts = defaultdict(int)
    for e in events:
        if e.path and any(e.path.startswith(p) for p in config.SENSITIVE_PATHS):
            counts[(e.ip, e.path)] += 1

    seen_ips = set()
    for (ip, path), count in counts.items():
        if count >= config.SENSITIVE_PATH_PROBE_THRESHOLD and ip not in seen_ips:
            findings.append(Finding(
                title=f"Sensitive Path Probing from {ip}",
                severity=Severity.MEDIUM,
                category="Sensitive Path Probing",
                explanation=(
                    f"IP {ip} made {count} requests to the sensitive path '{path}', a pattern consistent "
                    "with reconnaissance for exposed configuration or admin endpoints."
                ),
                recommendation="Restrict or remove public access to sensitive paths; consider blocking the source IP.",
                evidence=f"path: {path}",
                source="log",
            ))
            seen_ips.add(ip)
    return findings


def detect_privilege_escalation(events: list[ActivityEvent]) -> list[Finding]:
    findings = []
    for e in events:
        if PRIVILEGE_CHANGE_RE.search(e.raw or ""):
            findings.append(Finding(
                title=f"Unexpected Privilege Escalation for User {e.user or 'unknown'}",
                severity=Severity.CRITICAL,
                category="Privilege Change",
                explanation=(
                    f"Log entry indicates user '{e.user or 'unknown'}' was granted administrator privileges "
                    "unexpectedly, a potential indicator of account compromise or insider misuse."
                ),
                recommendation="Immediately verify this change with an administrator and audit the account's recent activity.",
                evidence=e.raw[:150],
                source="log",
            ))
    return findings


def detect_mass_download(events: list[ActivityEvent]) -> list[Finding]:
    findings = []
    seen_users = set()
    for e in events:
        if e.action == "mass_download" and e.user and e.user not in seen_users:
            findings.append(Finding(
                title=f"Unusually Large Data Export by {e.user}",
                severity=Severity.HIGH,
                category="Mass Data Download",
                explanation=(
                    f"User '{e.user}' performed an unusually large data export/download, a potential "
                    "indicator of data exfiltration or insider threat."
                ),
                recommendation="Review the exported data scope with the user/manager and confirm business justification.",
                evidence=e.raw[:150],
                source="log",
            ))
            seen_users.add(e.user)
    return findings


DETECTORS = [
    detect_failed_logins,
    detect_unusual_login_time,
    detect_new_location,
    detect_request_flooding,
    detect_injection_patterns,
    detect_sensitive_path_probing,
    detect_privilege_escalation,
    detect_mass_download,
]


def analyze_events(events: list[ActivityEvent]) -> list[Finding]:
    findings: list[Finding] = []
    for detector in DETECTORS:
        findings.extend(detector(events))
    return findings
