"""CyberShield command-line interface."""
from __future__ import annotations

import json as json_module
from pathlib import Path
from typing import Optional

import typer
from rich.prompt import Confirm, Prompt

from . import ai_assistant, config, report_generator, scanner, terminal_ui as ui
from .log_collector import follow_log_file
from .models import ScanResult, Severity
from .risk_engine import summarize

app = typer.Typer(
    name="cybershield",
    help="CyberShield — AI-Assisted Security Diagnosis System (terminal-based).",
    add_completion=False,
    no_args_is_help=False,
)

_LAST_RESULT: Optional[ScanResult] = None


def _remember(result: ScanResult):
    global _LAST_RESULT
    _LAST_RESULT = result


@app.callback(invoke_without_command=True)
def main(ctx: typer.Context):
    if ctx.invoked_subcommand is None:
        ui.print_banner()
        interactive_menu()


# --------------------------------------------------------------------------------------
# scan
# --------------------------------------------------------------------------------------
@app.command()
def scan(
    path: str = typer.Argument(".", help="Path to the project directory to scan."),
    deps: bool = typer.Option(False, "--deps/--no-deps", help="Also check dependencies for known vulnerabilities (requires network)."),
    yes_network: bool = typer.Option(False, "--yes-network", help="Allow network access for dependency checks without prompting."),
    pdf: bool = typer.Option(False, "--pdf", help="Also generate a PDF report after scanning."),
    json_out: bool = typer.Option(False, "--json", help="Also export findings as JSON after scanning."),
):
    """Scan a local codebase for common security weaknesses."""
    ui.print_banner()
    root = Path(path).resolve()
    if not root.exists() or not root.is_dir():
        ui.error(f"Target directory does not exist: {root}")
        raise typer.Exit(code=1)

    ui.section("SCAN: LOCAL CODEBASE")
    ui.info(f"Target: {root}")

    allow_network = yes_network
    if deps and not yes_network:
        allow_network = Confirm.ask(
            "[bold yellow]Dependency vulnerability checks require network access to query advisory "
            "databases. Proceed?[/bold yellow]", default=False,
        )

    steps = [
        "Target directory validated",
        "Project structure identified",
        "Configuration inspection running",
        "Security checks running",
    ]
    ui.step_progress(steps[:3], delay=0.25)
    with ui.console.status("[bold cyan]Running security checks...", spinner="dots"):
        result = scanner.scan_codebase(root, check_dependencies=deps, allow_network=allow_network)
    ui.success(steps[3])
    ui.step_progress(["Risk analysis completed"], delay=0.2)

    if ai_assistant.is_configured():
        ui.step_progress(["AI assessment available"], delay=0.15)
    else:
        ui.warning("AI assessment skipped (OPENROUTER_API_KEY not set) — local scanning results are unaffected.")

    ui.step_progress(["Report ready"], delay=0.15)
    _remember(result)
    ui.print_score_panel(result)
    ui.print_findings_table(result, limit=15)

    if pdf:
        out = report_generator.generate_pdf(result)
        ui.success(f"PDF report saved to: {out}")
    if json_out:
        out = report_generator.export_json(result)
        ui.success(f"JSON export saved to: {out}")

    if not pdf and not json_out:
        _post_scan_menu(result)


# --------------------------------------------------------------------------------------
# scan-url
# --------------------------------------------------------------------------------------
@app.command("scan-url")
def scan_url_cmd(
    url: str = typer.Argument(..., help="URL of a website you own or have explicit permission to assess."),
    skip_paths: bool = typer.Option(False, "--skip-paths", help="Skip sensitive-path probing."),
    pdf: bool = typer.Option(False, "--pdf"),
    json_out: bool = typer.Option(False, "--json"),
):
    """Run safe, read-only security checks against an authorized web target."""
    ui.print_banner()
    ui.section("SCAN: WEB APPLICATION")
    ui.warning(
        "This performs read-only checks only (headers, TLS, common path existence). "
        "No exploitation, brute-forcing, or payload injection is performed."
    )
    authorized = Confirm.ask(
        f"[bold yellow]Do you own or have explicit authorization to test {url}?[/bold yellow]", default=False,
    )
    if not authorized:
        ui.error("Authorization not confirmed. Aborting scan.")
        raise typer.Exit(code=1)

    with ui.console.status("[bold cyan]Running web security checks...", spinner="dots"):
        result = scanner.scan_url(url, skip_sensitive_paths=skip_paths)
    ui.success("Web security checks completed")
    _remember(result)
    ui.print_score_panel(result)
    ui.print_findings_table(result)

    if pdf:
        ui.success(f"PDF report saved to: {report_generator.generate_pdf(result)}")
    if json_out:
        ui.success(f"JSON export saved to: {report_generator.export_json(result)}")
    if not pdf and not json_out:
        _post_scan_menu(result)


# --------------------------------------------------------------------------------------
# analyze-logs
# --------------------------------------------------------------------------------------
@app.command("analyze-logs")
def analyze_logs_cmd(
    log_file: str = typer.Argument(..., help="Path to a log file to analyze."),
    pdf: bool = typer.Option(False, "--pdf"),
    json_out: bool = typer.Option(False, "--json"),
):
    """Analyze a log file for suspicious activity patterns."""
    ui.print_banner()
    ui.section("ANALYZE: LOG ACTIVITY")
    path = Path(log_file)
    if not path.exists():
        ui.error(f"Log file not found: {path}")
        raise typer.Exit(code=1)

    with ui.console.status("[bold cyan]Parsing and analyzing log events...", spinner="dots"):
        result = scanner.scan_logs(path)
    ui.success("Log analysis completed")
    _remember(result)
    ui.print_score_panel(result)
    ui.print_findings_table(result)

    if pdf:
        ui.success(f"PDF report saved to: {report_generator.generate_pdf(result)}")
    if json_out:
        ui.success(f"JSON export saved to: {report_generator.export_json(result)}")
    if not pdf and not json_out:
        _post_scan_menu(result)


# --------------------------------------------------------------------------------------
# watch
# --------------------------------------------------------------------------------------
@app.command()
def watch(log_file: str = typer.Argument(..., help="Path to a log file to monitor live.")):
    """Live-follow a log file and display newly detected high/critical events."""
    ui.print_banner()
    ui.section("WATCH: LIVE LOG MONITOR")
    path = Path(log_file)
    if not path.exists():
        ui.error(f"Log file not found: {path}")
        raise typer.Exit(code=1)

    ui.info(f"Watching {path} for new events... (Ctrl+C to stop)")
    from . import activity_analyzer

    buffer = []
    try:
        for event in follow_log_file(path):
            buffer.append(event)
            if len(buffer) > 500:
                buffer = buffer[-500:]
            findings = activity_analyzer.analyze_events(buffer)
            high_crit = [f for f in findings if f.severity in (Severity.CRITICAL, Severity.HIGH)]
            for f in high_crit[-1:]:
                ui.print_finding_detail(f)
    except KeyboardInterrupt:
        ui.info("Stopped watching.")


# --------------------------------------------------------------------------------------
# demo
# --------------------------------------------------------------------------------------
@app.command()
def demo():
    """Run a complete demonstration using bundled sample project and logs."""
    ui.print_banner()
    ui.section("DEMO MODE")
    ui.info("Running a full demonstration using synthetic sample data — no real target required.")

    demo_root = config.PROJECT_ROOT / "demo" / "sample_project"
    demo_logs = config.PROJECT_ROOT / "demo" / "sample_logs" / "access.log"

    ui.section("1/2 — Codebase Scan (demo/sample_project)")
    ui.step_progress(["Target directory validated", "Project structure identified", "Security checks running"], delay=0.2)
    code_result = scanner.scan_codebase(demo_root, check_dependencies=False)
    ui.print_score_panel(code_result)
    ui.print_findings_table(code_result)

    ui.section("2/2 — Log Analysis (demo/sample_logs/access.log)")
    ui.step_progress(["Parsing log events", "Running suspicious-activity detectors"], delay=0.2)
    log_result = scanner.scan_logs(demo_logs)
    ui.print_score_panel(log_result)
    ui.print_findings_table(log_result)

    _remember(code_result)
    ui.success("Demo complete. Use 'cybershield report' or the interactive menu to export a report.")


# --------------------------------------------------------------------------------------
# report
# --------------------------------------------------------------------------------------
@app.command()
def report():
    """Generate (or re-generate) a PDF report from the most recent scan in this session."""
    if _LAST_RESULT is None:
        ui.error("No scan has been run in this session yet. Run 'cybershield scan .' first.")
        raise typer.Exit(code=1)
    out = report_generator.generate_pdf(_LAST_RESULT)
    ui.success(f"PDF report saved to: {out}")


# --------------------------------------------------------------------------------------
# Interactive menu / AI assistant
# --------------------------------------------------------------------------------------
def _post_scan_menu(result: ScanResult):
    while True:
        ui.console.print()
        ui.console.print("[bold]WHAT WOULD YOU LIKE TO DO?[/bold]")
        ui.console.print(
            "[1] View all security findings\n"
            "[2] Explain critical/high findings using AI\n"
            "[3] Ask CyberShield AI a question\n"
            "[4] View recommended fixes\n"
            "[5] Generate PDF report\n"
            "[6] Export findings as JSON\n"
            "[7] Run another scan\n"
            "[8] Exit"
        )
        choice = Prompt.ask("Select an option", choices=[str(i) for i in range(1, 9)], default="8")

        if choice == "1":
            ui.print_findings_table(result)
        elif choice == "2":
            _ai_explain(result)
        elif choice == "3":
            _ai_chat(result)
        elif choice == "4":
            summary = summarize(result)
            for rec in summary["recommendations"] or ["No issues found."]:
                ui.console.print(f"- {rec}")
        elif choice == "5":
            ui.success(f"PDF report saved to: {report_generator.generate_pdf(result)}")
        elif choice == "6":
            ui.success(f"JSON export saved to: {report_generator.export_json(result)}")
        elif choice == "7":
            path = Prompt.ask("Enter a path to scan", default=".")
            scan(path=path, deps=False, yes_network=False, pdf=False, json_out=False)
            return
        else:
            ui.info("Exiting CyberShield. Stay safe.")
            return


def _ai_explain(result: ScanResult):
    if not ai_assistant.is_configured():
        ui.warning(
            "AI assistance is not configured (OPENROUTER_API_KEY missing). "
            "Local scan results above are unaffected — set the key in .env to enable this."
        )
        return
    consent = Confirm.ask(
        "[yellow]This sends finding metadata (titles, severities, redacted evidence) to OpenRouter — "
        "never raw secrets or full source files. Continue?[/yellow]", default=True,
    )
    if not consent:
        return
    try:
        with ui.console.status("[bold magenta]Asking CyberShield AI...", spinner="dots"):
            text = ai_assistant.explain_findings(result)
        ui.print_ai_response(text)
    except ai_assistant.AIUnavailableError as e:
        ui.warning(str(e))


def _ai_chat(result: ScanResult):
    if not ai_assistant.is_configured():
        ui.warning(
            "AI assistance is not configured (OPENROUTER_API_KEY missing). "
            "Local scan results above are unaffected — set the key in .env to enable this."
        )
        return
    consent = Confirm.ask(
        "[yellow]This sends finding metadata (not raw secrets or full source) to OpenRouter. Continue?[/yellow]",
        default=True,
    )
    if not consent:
        return
    summary = summarize(result)
    history: list[tuple[str, str]] = []
    ui.console.print("\n[bold magenta]CyberShield AI Assistant[/bold magenta] (type 'exit' to return to menu)\n")
    while True:
        question = Prompt.ask("You")
        if question.strip().lower() in ("exit", "quit", "back"):
            return
        try:
            with ui.console.status("[bold magenta]Thinking...", spinner="dots"):
                answer = ai_assistant.ask_question(result, summary["score"], summary["rating"], question, history)
            ui.print_ai_response(answer)
            history.append((question, answer))
        except ai_assistant.AIUnavailableError as e:
            ui.warning(str(e))
            return


def interactive_menu():
    ui.console.print("[bold]MAIN MENU[/bold]")
    ui.console.print(
        "[1] Scan a local project\n"
        "[2] Scan a website (authorized target only)\n"
        "[3] Analyze a log file\n"
        "[4] Run demo\n"
        "[5] Exit"
    )
    choice = Prompt.ask("Select an option", choices=["1", "2", "3", "4", "5"], default="5")
    if choice == "1":
        path = Prompt.ask("Enter the path to scan", default=".")
        scan(path=path, deps=False, yes_network=False, pdf=False, json_out=False)
    elif choice == "2":
        url = Prompt.ask("Enter the URL to scan (must be authorized)")
        scan_url_cmd(url=url, skip_paths=False, pdf=False, json_out=False)
    elif choice == "3":
        log_file = Prompt.ask("Enter the path to the log file")
        analyze_logs_cmd(log_file=log_file, pdf=False, json_out=False)
    elif choice == "4":
        demo()
    else:
        ui.info("Goodbye.")


if __name__ == "__main__":
    app()
