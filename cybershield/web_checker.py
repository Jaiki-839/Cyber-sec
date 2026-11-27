"""Safe, read-only web application security checks.

Only passive checks against an explicitly authorized target: TLS validity,
HTTP security headers, and probing a small list of commonly-exposed paths
with ordinary GET requests (no exploitation, no payload injection).
"""
from __future__ import annotations

import socket
import ssl
from datetime import datetime
from urllib.parse import urlparse

import requests

from .models import Finding, Severity

REQUEST_TIMEOUT = 6

SECURITY_HEADERS = {
    "Strict-Transport-Security": (
        Severity.MEDIUM,
        "HSTS header missing — browsers will not enforce HTTPS-only connections for this site.",
        "Add 'Strict-Transport-Security: max-age=63072000; includeSubDomains' to all HTTPS responses.",
    ),
    "Content-Security-Policy": (
        Severity.MEDIUM,
        "Content-Security-Policy header missing — increases risk/impact of cross-site scripting.",
        "Define a Content-Security-Policy restricting allowed script/style/content sources.",
    ),
    "X-Frame-Options": (
        Severity.MEDIUM,
        "X-Frame-Options header missing — page can potentially be embedded in a clickjacking iframe.",
        "Add 'X-Frame-Options: DENY' or use CSP 'frame-ancestors'.",
    ),
    "X-Content-Type-Options": (
        Severity.LOW,
        "X-Content-Type-Options header missing — browsers may MIME-sniff responses.",
        "Add 'X-Content-Type-Options: nosniff' to all responses.",
    ),
    "Referrer-Policy": (
        Severity.LOW,
        "Referrer-Policy header missing — full URLs (possibly with sensitive query params) may leak via the Referer header.",
        "Add a 'Referrer-Policy' such as 'strict-origin-when-cross-origin'.",
    ),
}

# Safe, read-only probes — just checks for HTTP 200 on common sensitive paths.
SENSITIVE_PATHS = ["/.env", "/.git/config", "/wp-login.php", "/phpmyadmin", "/admin", "/.aws/credentials"]


def _check_tls(hostname: str, port: int = 443) -> list[Finding]:
    findings: list[Finding] = []
    try:
        ctx = ssl.create_default_context()
        with socket.create_connection((hostname, port), timeout=REQUEST_TIMEOUT) as sock:
            with ctx.wrap_socket(sock, server_hostname=hostname) as ssock:
                cert = ssock.getpeercert()
        not_after = datetime.strptime(cert["notAfter"], "%b %d %H:%M:%S %Y %Z")
        days_left = (not_after - datetime.utcnow()).days
        if days_left < 0:
            findings.append(Finding(
                title="TLS Certificate Expired",
                severity=Severity.CRITICAL,
                category="TLS/HTTPS",
                explanation=f"The TLS certificate for {hostname} expired on {not_after.date()}.",
                recommendation="Renew the TLS certificate immediately.",
                source="web",
            ))
        elif days_left < 14:
            findings.append(Finding(
                title="TLS Certificate Expiring Soon",
                severity=Severity.HIGH,
                category="TLS/HTTPS",
                explanation=f"The TLS certificate for {hostname} expires in {days_left} day(s) ({not_after.date()}).",
                recommendation="Renew the TLS certificate before it expires.",
                source="web",
            ))
    except ssl.SSLCertVerificationError as e:
        findings.append(Finding(
            title="Invalid TLS Certificate",
            severity=Severity.CRITICAL,
            category="TLS/HTTPS",
            explanation=f"TLS certificate verification failed: {e}",
            recommendation="Install a valid certificate from a trusted CA (e.g. Let's Encrypt).",
            source="web",
        ))
    except (socket.timeout, socket.gaierror, ConnectionRefusedError, OSError):
        findings.append(Finding(
            title="HTTPS Not Available",
            severity=Severity.HIGH,
            category="TLS/HTTPS",
            explanation=f"Could not establish a TLS connection to {hostname}:{port}.",
            recommendation="Ensure HTTPS is enabled and the server is reachable on port 443.",
            source="web",
        ))
    return findings


def _check_headers(url: str) -> tuple[list[Finding], dict]:
    findings: list[Finding] = []
    headers = {}
    try:
        resp = requests.get(url, timeout=REQUEST_TIMEOUT, allow_redirects=True)
        headers = resp.headers
        for header, (severity, explanation, recommendation) in SECURITY_HEADERS.items():
            if header not in headers:
                findings.append(Finding(
                    title=f"Missing Security Header: {header}",
                    severity=severity,
                    category="HTTP Security Headers",
                    explanation=explanation,
                    recommendation=recommendation,
                    source="web",
                ))
    except requests.RequestException as e:
        findings.append(Finding(
            title="Website Unreachable",
            severity=Severity.HIGH,
            category="Connectivity",
            explanation=f"Could not connect to {url}: {e}",
            recommendation="Verify the URL is correct and the server is running/reachable.",
            source="web",
        ))
    return findings, dict(headers)


def _check_sensitive_paths(base_url: str) -> list[Finding]:
    findings: list[Finding] = []
    for path in SENSITIVE_PATHS:
        try:
            resp = requests.get(base_url.rstrip("/") + path, timeout=REQUEST_TIMEOUT, allow_redirects=False)
            if resp.status_code == 200:
                findings.append(Finding(
                    title=f"Potentially Exposed Sensitive Path: {path}",
                    severity=Severity.MEDIUM,
                    category="Sensitive File Exposure",
                    explanation=f"A GET request to {path} returned HTTP 200, suggesting it may be publicly accessible.",
                    recommendation="Restrict access to this path at the web server/application level, or remove it from the public web root.",
                    source="web",
                ))
        except requests.RequestException:
            continue
    return findings


def scan_url(url: str, skip_sensitive_paths: bool = False) -> tuple[list[Finding], list[str]]:
    """Run safe, passive checks against an authorized web target."""
    findings: list[Finding] = []
    skipped: list[str] = []
    parsed = urlparse(url if "://" in url else f"https://{url}")
    hostname = parsed.hostname

    if parsed.scheme != "https":
        findings.append(Finding(
            title="Site Not Served Over HTTPS",
            severity=Severity.HIGH,
            category="TLS/HTTPS",
            explanation="The target URL uses plain HTTP; traffic (including credentials) may be sent unencrypted.",
            recommendation="Serve the site exclusively over HTTPS and redirect all HTTP traffic.",
            source="web",
        ))
    elif hostname:
        findings.extend(_check_tls(hostname, parsed.port or 443))

    header_findings, _ = _check_headers(url if "://" in url else f"https://{url}")
    findings.extend(header_findings)

    if skip_sensitive_paths:
        skipped.append("Sensitive-path probing skipped by user request.")
    else:
        findings.extend(_check_sensitive_paths(url if "://" in url else f"https://{url}"))

    return findings, skipped
