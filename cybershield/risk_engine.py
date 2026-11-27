"""Risk scoring engine — implements the scoring model from the project report.

Security Score = 100 - sum(weight for each finding), minimum 0.
Weights: Critical=20, High=10, Medium=5, Low=2.
"""
from __future__ import annotations

from .config import SCORE_RATINGS
from .models import ScanResult, Severity


def calculate_score(result: ScanResult) -> int:
    deduction = sum(f.severity.weight for f in result.findings)
    return max(0, 100 - deduction)


def rating_for_score(score: int) -> str:
    for low, high, label in SCORE_RATINGS:
        if low <= score <= high:
            return label
    return "UNKNOWN"


def summarize(result: ScanResult) -> dict:
    score = calculate_score(result)
    counts = result.count_by_severity()
    sorted_findings = sorted(result.findings, key=lambda f: f.severity.rank)
    top_issues = sorted_findings[:5]
    recommendations = []
    seen = set()
    for f in sorted_findings:
        if f.recommendation not in seen:
            recommendations.append(f"[{f.severity.value}] {f.title}: {f.recommendation}")
            seen.add(f.recommendation)
        if len(recommendations) >= 8:
            break
    return {
        "score": score,
        "rating": rating_for_score(score),
        "critical": counts[Severity.CRITICAL],
        "high": counts[Severity.HIGH],
        "medium": counts[Severity.MEDIUM],
        "low": counts[Severity.LOW],
        "total_findings": len(result.findings),
        "top_issues": top_issues,
        "recommendations": recommendations,
    }
