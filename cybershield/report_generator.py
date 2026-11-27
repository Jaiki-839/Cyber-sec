"""PDF and JSON report generation for scan results."""
from __future__ import annotations

import json
from datetime import datetime
from pathlib import Path

from reportlab.lib import colors
from reportlab.lib.pagesizes import A4
from reportlab.lib.styles import ParagraphStyle, getSampleStyleSheet
from reportlab.lib.units import cm
from reportlab.platypus import (
    Paragraph, SimpleDocTemplate, Spacer, Table, TableStyle, PageBreak,
)

from . import config
from .models import ScanResult, Severity
from .risk_engine import summarize

SEVERITY_COLORS = {
    Severity.CRITICAL: colors.HexColor("#7f1d1d"),
    Severity.HIGH: colors.HexColor("#b91c1c"),
    Severity.MEDIUM: colors.HexColor("#b45309"),
    Severity.LOW: colors.HexColor("#1d4ed8"),
}


def _slugify(name: str) -> str:
    keep = [c if c.isalnum() else "_" for c in name]
    slug = "".join(keep).strip("_")
    return slug[:60] or "target"


def default_report_path(target: str, ext: str) -> Path:
    config.ensure_reports_dir()
    stamp = datetime.now().strftime("%Y%m%d_%H%M%S")
    return config.REPORTS_DIR / f"cybershield_{_slugify(target)}_{stamp}.{ext}"


def export_json(result: ScanResult, path: Path | None = None) -> Path:
    path = path or default_report_path(result.target, "json")
    summary = summarize(result)
    summary_out = dict(summary)
    summary_out["top_issues"] = [f.to_dict() for f in summary["top_issues"]]
    payload = {
        "scan": result.to_dict(),
        "summary": summary_out,
        "disclaimer": (
            "This is a prototype's heuristic security-health score, not a guarantee "
            "that the target system is secure."
        ),
    }
    path.write_text(json.dumps(payload, indent=2))
    return path


def generate_pdf(result: ScanResult, path: Path | None = None) -> Path:
    path = path or default_report_path(result.target, "pdf")
    summary = summarize(result)
    styles = getSampleStyleSheet()
    title_style = ParagraphStyle(
        "CSTitle", parent=styles["Title"], textColor=colors.HexColor("#0f172a"),
    )
    heading_style = ParagraphStyle(
        "CSHeading", parent=styles["Heading2"], textColor=colors.HexColor("#1e3a5f"),
        spaceBefore=14, spaceAfter=6,
    )
    body_style = styles["BodyText"]
    small_style = ParagraphStyle("CSSmall", parent=styles["BodyText"], fontSize=8, textColor=colors.grey)

    doc = SimpleDocTemplate(
        str(path), pagesize=A4,
        leftMargin=2 * cm, rightMargin=2 * cm, topMargin=2 * cm, bottomMargin=2 * cm,
    )
    story = []

    story.append(Paragraph("CyberShield Security Report", title_style))
    story.append(Paragraph("AI-Assisted Security Diagnosis System", body_style))
    story.append(Spacer(1, 12))

    meta_table = Table([
        ["Target", result.target],
        ["Scan Type", result.scan_type],
        ["Scan Date/Time", result.started_at.strftime("%Y-%m-%d %H:%M:%S")],
        ["Technologies Identified", ", ".join(result.technologies) or "N/A"],
    ], colWidths=[5 * cm, 11 * cm])
    meta_table.setStyle(TableStyle([
        ("FONTSIZE", (0, 0), (-1, -1), 9),
        ("BACKGROUND", (0, 0), (0, -1), colors.HexColor("#f1f5f9")),
        ("GRID", (0, 0), (-1, -1), 0.5, colors.HexColor("#cbd5e1")),
        ("VALIGN", (0, 0), (-1, -1), "TOP"),
    ]))
    story.append(meta_table)
    story.append(Spacer(1, 16))

    story.append(Paragraph("Executive Summary", heading_style))
    score_color = (
        colors.HexColor("#15803d") if summary["score"] >= 80
        else colors.HexColor("#b45309") if summary["score"] >= 50
        else colors.HexColor("#b91c1c")
    )
    score_style = ParagraphStyle("Score", parent=styles["Heading1"], textColor=score_color)
    story.append(Paragraph(f"Security Score: {summary['score']} / 100 — {summary['rating']}", score_style))
    story.append(Paragraph(
        f"Critical: {summary['critical']} &nbsp;|&nbsp; High: {summary['high']} &nbsp;|&nbsp; "
        f"Medium: {summary['medium']} &nbsp;|&nbsp; Low: {summary['low']} &nbsp;|&nbsp; "
        f"Total Findings: {summary['total_findings']}",
        body_style,
    ))
    if result.skipped_checks:
        story.append(Spacer(1, 6))
        story.append(Paragraph("Skipped checks: " + "; ".join(result.skipped_checks), small_style))
    story.append(Spacer(1, 10))

    story.append(Paragraph("Prioritized Recommendations", heading_style))
    for rec in summary["recommendations"] or ["No issues found — no immediate action required."]:
        story.append(Paragraph(f"&bull; {rec}", body_style))

    story.append(PageBreak())
    story.append(Paragraph("Detailed Findings", heading_style))

    if not result.findings:
        story.append(Paragraph("No security findings were identified during this scan.", body_style))
    else:
        sorted_findings = sorted(result.findings, key=lambda f: f.severity.rank)
        for f in sorted_findings:
            sev_style = ParagraphStyle(
                "Sev", parent=styles["Heading4"], textColor=SEVERITY_COLORS[f.severity],
            )
            loc = ""
            if f.file_path:
                loc = f.file_path + (f":{f.line_number}" if f.line_number else "")
            story.append(Paragraph(f"[{f.severity.value}] {f.title}", sev_style))
            if loc:
                story.append(Paragraph(f"Location: {loc}", small_style))
            story.append(Paragraph(f"<b>Explanation:</b> {f.explanation}", body_style))
            if f.evidence:
                story.append(Paragraph(f"<b>Evidence:</b> {f.evidence}", small_style))
            story.append(Paragraph(f"<b>Recommended Fix:</b> {f.recommendation}", body_style))
            story.append(Spacer(1, 8))

    story.append(PageBreak())
    story.append(Paragraph("Limitations and Disclaimer", heading_style))
    story.append(Paragraph(
        "CyberShield is a prototype diagnostic tool built for educational demonstration. "
        "It uses rule-based and threshold-based heuristics, not a full professional "
        "penetration test. The security score is a heuristic indicator of security health, "
        "not a guarantee that the target system is secure. Rule-based detection can miss "
        "novel or zero-day attacks, and thresholds may need tuning to avoid false "
        "positives/negatives. Only scan systems you own or have explicit authorization to test.",
        body_style,
    ))

    doc.build(story)
    return path
