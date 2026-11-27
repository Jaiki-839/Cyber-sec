"""Rich-powered terminal presentation layer for CyberShield."""
from __future__ import annotations

import time

from rich import box
from rich.console import Console
from rich.markdown import Markdown
from rich.padding import Padding
from rich.panel import Panel
from rich.progress import BarColumn, Progress, SpinnerColumn, TextColumn, TimeElapsedColumn
from rich.table import Table
from rich.text import Text

from . import config
from .models import ScanResult, Severity
from .risk_engine import summarize

console = Console()

SEVERITY_STYLE = {
    Severity.CRITICAL: "bold white on red3",
    Severity.HIGH: "bold red",
    Severity.MEDIUM: "bold yellow",
    Severity.LOW: "bold cyan",
}

LOGO = r"""
 ██████╗██╗   ██╗██████╗ ███████╗██████╗ ███████╗██╗  ██╗██╗███████╗██╗     ██████╗
██╔════╝╚██╗ ██╔╝██╔══██╗██╔════╝██╔══██╗██╔════╝██║  ██║██║██╔════╝██║     ██╔══██╗
██║      ╚████╔╝ ██████╔╝█████╗  ██████╔╝███████╗███████║██║█████╗  ██║     ██║  ██║
██║       ╚██╔╝  ██╔══██╗██╔══╝  ██╔══██╗╚════██║██╔══██║██║██╔══╝  ██║     ██║  ██║
╚██████╗   ██║   ██████╔╝███████╗██║  ██║███████║██║  ██║██║███████╗███████╗██████╔╝
 ╚═════╝   ╚═╝   ╚═════╝ ╚══════╝╚═╝  ╚═╝╚══════╝╚═╝  ╚═╝╚═╝╚══════╝╚══════╝╚═════╝
"""


def print_banner():
    console.print(Text(LOGO, style="bold cyan"), justify="center")
    console.print(
        Panel(
            Text(f"{config.APP_TAGLINE}\nVersion {config.APP_VERSION}", justify="center", style="bold white"),
            box=box.DOUBLE,
            border_style="cyan",
            padding=(0, 4),
        ),
        justify="center",
    )
    console.print()


def step_progress(steps: list[str], delay: float = 0.35):
    """Show a sequence of checkmarked stages, simulating scan progress."""
    for step in steps:
        with console.status(f"[bold cyan]{step}...", spinner="dots"):
            time.sleep(delay)
        console.print(f"[bold green][✓][/bold green] {step}")


def progress_bar(description: str, total_ticks: int = 20, delay: float = 0.03):
    with Progress(
        SpinnerColumn(),
        TextColumn("[progress.description]{task.description}"),
        BarColumn(),
        TimeElapsedColumn(),
        console=console,
        transient=True,
    ) as progress:
        task = progress.add_task(description, total=total_ticks)
        for _ in range(total_ticks):
            time.sleep(delay)
            progress.update(task, advance=1)


def severity_count_table(summary: dict) -> Table:
    table = Table(box=box.SIMPLE_HEAVY, show_header=True, header_style="bold white")
    table.add_column("Severity")
    table.add_column("Count", justify="right")
    table.add_row(Text("Critical", style=SEVERITY_STYLE[Severity.CRITICAL]), str(summary["critical"]))
    table.add_row(Text("High", style=SEVERITY_STYLE[Severity.HIGH]), str(summary["high"]))
    table.add_row(Text("Medium", style=SEVERITY_STYLE[Severity.MEDIUM]), str(summary["medium"]))
    table.add_row(Text("Low", style=SEVERITY_STYLE[Severity.LOW]), str(summary["low"]))
    return table


def print_score_panel(result: ScanResult):
    summary = summarize(result)
    score = summary["score"]
    rating = summary["rating"]
    color = "green" if score >= 80 else "yellow" if score >= 50 else "red"

    body = Text()
    body.append(f"Security Score: {score}/100\n", style=f"bold {color}")
    body.append(f"Risk Level: {rating}\n", style=f"bold {color}")
    body.append(f"Total Findings: {summary['total_findings']}", style="white")

    console.print()
    console.print(Panel(body, title="RISK ASSESSMENT", border_style=color, box=box.ROUNDED))
    console.print()
    console.print(severity_count_table(summary))

    if result.technologies:
        console.print(f"\n[bold]Technologies identified:[/bold] {', '.join(result.technologies)}")
    if result.skipped_checks:
        console.print(f"\n[dim]Skipped checks: {'; '.join(result.skipped_checks)}[/dim]")
    if result.notes:
        for note in result.notes:
            console.print(f"[dim]Note: {note}[/dim]")
    console.print()


def print_findings_table(result: ScanResult, limit: int | None = None):
    if not result.findings:
        console.print(Panel("[bold green]No security findings detected.[/bold green]", border_style="green"))
        return

    sorted_findings = sorted(result.findings, key=lambda f: f.severity.rank)
    if limit:
        sorted_findings = sorted_findings[:limit]

    table = Table(box=box.ROUNDED, show_lines=True, header_style="bold white on blue")
    table.add_column("Severity", width=10)
    table.add_column("Title", overflow="fold")
    table.add_column("Location", overflow="fold", width=28)
    table.add_column("Recommendation", overflow="fold")

    for f in sorted_findings:
        loc = f.file_path or "-"
        if f.line_number:
            loc += f":{f.line_number}"
        table.add_row(
            Text(f.severity.value, style=SEVERITY_STYLE[f.severity]),
            f.title,
            loc,
            f.recommendation,
        )
    console.print(table)


def print_finding_detail(f):
    loc = f.file_path or ""
    if f.line_number:
        loc += f":{f.line_number}"
    body = Text()
    body.append(f"{f.title}\n", style=f"bold {SEVERITY_STYLE[f.severity]}")
    if loc:
        body.append(f"Location: {loc}\n", style="dim")
    body.append(f"\nExplanation: {f.explanation}\n")
    if f.evidence:
        body.append(f"Evidence: {f.evidence}\n", style="dim italic")
    body.append(f"\nRecommended Fix: {f.recommendation}", style="bold green")
    console.print(Panel(body, border_style="red" if f.severity.rank <= 1 else "yellow"))


def print_ai_response(text: str, speaker: str = "CyberShield AI"):
    console.print(Panel(Markdown(text), title=speaker, border_style="magenta", box=box.ROUNDED))


def success(msg: str):
    console.print(f"[bold green][✓][/bold green] {msg}")


def error(msg: str):
    console.print(f"[bold red][✗][/bold red] {msg}")


def warning(msg: str):
    console.print(f"[bold yellow][!][/bold yellow] {msg}")


def info(msg: str):
    console.print(f"[bold cyan][i][/bold cyan] {msg}")


def section(title: str):
    console.print()
    console.rule(f"[bold white]{title}[/bold white]", style="cyan")
