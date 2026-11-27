"""AI assistance via OpenRouter — explains findings using only real scan data.

Privacy posture:
 - Never sends the full codebase.
 - Sends only finding metadata (title, severity, category, explanation,
   redacted evidence, file path/line) as context.
 - Never sends .env contents, raw secrets, or credentials.
 - If the API key is missing or a request fails, callers fall back to
   local-only messaging; scanning features are unaffected.
"""
from __future__ import annotations

import requests

from . import config
from .models import ScanResult

SYSTEM_PROMPT = (
    "You are CyberShield AI, an assistant embedded in a terminal security scanner. "
    "You explain security findings in simple, non-alarmist language for students and "
    "small teams. You MUST only discuss the findings provided to you in context — "
    "never invent vulnerabilities that were not detected. Keep answers concise and "
    "practical, prioritizing the most severe issues first. This is a heuristic "
    "security-health assessment, not a guarantee of security."
)


class AIUnavailableError(Exception):
    pass


def is_configured() -> bool:
    return bool(config.OPENROUTER_API_KEY)


def _findings_context(result: ScanResult, limit: int = 25) -> str:
    sorted_findings = sorted(result.findings, key=lambda f: f.severity.rank)[:limit]
    lines = [f"Target: {result.target} | Scan type: {result.scan_type}"]
    for i, f in enumerate(sorted_findings, start=1):
        loc = f.file_path or ""
        if f.line_number:
            loc += f":{f.line_number}"
        entry = (
            f"{i}. [{f.severity.value}] {f.title} ({f.category}) {('@ ' + loc) if loc else ''}\n"
            f"   Explanation: {f.explanation}\n"
            f"   Recommendation: {f.recommendation}"
        )
        if f.evidence:
            entry += f"\n   Evidence (redacted): {f.evidence}"
        lines.append(entry)
    if not sorted_findings:
        lines.append("No findings were detected in this scan.")
    return "\n".join(lines)


def _call_openrouter(messages: list[dict]) -> str:
    if not config.OPENROUTER_API_KEY:
        raise AIUnavailableError(
            "OPENROUTER_API_KEY is not set. AI features are disabled; local scanning is unaffected. "
            "Set it in a .env file (see .env.example) to enable the AI assistant."
        )
    headers = {
        "Authorization": f"Bearer {config.OPENROUTER_API_KEY}",
        "Content-Type": "application/json",
    }
    body = {
        "model": config.OPENROUTER_MODEL,
        "messages": messages,
        "temperature": 0.3,
        "max_tokens": 700,
    }
    try:
        resp = requests.post(config.OPENROUTER_API_URL, headers=headers, json=body, timeout=30)
    except requests.RequestException as e:
        raise AIUnavailableError(f"Could not reach OpenRouter: {e}") from e

    if resp.status_code != 200:
        try:
            msg = resp.json().get("error", {}).get("message", resp.text[:200])
        except ValueError:
            msg = resp.text[:200]
        raise AIUnavailableError(f"OpenRouter request failed ({resp.status_code}): {msg}")

    data = resp.json()
    try:
        return data["choices"][0]["message"]["content"].strip()
    except (KeyError, IndexError) as e:
        raise AIUnavailableError(f"Unexpected OpenRouter response format: {e}") from e


def summarize_posture(result: ScanResult, score: int, rating: str) -> str:
    context = _findings_context(result)
    messages = [
        {"role": "system", "content": SYSTEM_PROMPT},
        {"role": "user", "content": (
            f"Security score: {score}/100 ({rating}).\n\nFindings:\n{context}\n\n"
            "Summarize the overall security posture in 3-5 sentences for a non-technical reader, "
            "then list the single most important fix."
        )},
    ]
    return _call_openrouter(messages)


def explain_findings(result: ScanResult, severities=("Critical", "High")) -> str:
    relevant = [f for f in result.findings if f.severity.value in severities]
    if not relevant:
        return "No findings at the requested severity level(s) were detected."
    temp_result = ScanResult(target=result.target, scan_type=result.scan_type, findings=relevant)
    context = _findings_context(temp_result)
    messages = [
        {"role": "system", "content": SYSTEM_PROMPT},
        {"role": "user", "content": (
            f"Explain each of these findings in simple terms (why it's dangerous) and give a "
            f"prioritized, practical remediation step for each:\n\n{context}"
        )},
    ]
    return _call_openrouter(messages)


def ask_question(result: ScanResult, score: int, rating: str, question: str,
                  history: list[tuple[str, str]] | None = None) -> str:
    context = _findings_context(result)
    messages = [
        {"role": "system", "content": SYSTEM_PROMPT},
        {"role": "user", "content": f"Security score: {score}/100 ({rating}).\n\nFindings:\n{context}"},
    ]
    for user_msg, ai_msg in (history or [])[-6:]:
        messages.append({"role": "user", "content": user_msg})
        messages.append({"role": "assistant", "content": ai_msg})
    messages.append({"role": "user", "content": question})
    return _call_openrouter(messages)
