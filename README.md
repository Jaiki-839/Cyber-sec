# CyberShield — AI-Assisted Security Diagnosis System

A terminal-based security scanner that inspects a local codebase, an authorized
website, or log files for common security weaknesses, scores the result, and
explains findings with optional AI assistance (via OpenRouter). Built as a
one-day college project prototype — see **Limitations** below.

> **New to the command line, or on Windows?** Follow
> **[WINDOWS_GUIDE.md](WINDOWS_GUIDE.md)** instead of this README — it's a
> complete, beginner-friendly, step-by-step walkthrough (no terminal
> experience assumed) with exact commands and what you should expect to see
> after each one.

## Quickstart (clone and run — no manual setup needed)

**macOS / Linux:**
```bash
git clone https://github.com/Jaiki-839/Cyber-sec.git
cd Cyber-sec
./setup.sh
source .venv/bin/activate
cybershield demo
```

**Windows (PowerShell):**
```powershell
git clone https://github.com/Jaiki-839/Cyber-sec.git
cd Cyber-sec
.\setup.ps1
.\.venv\Scripts\Activate.ps1
cybershield demo
```
(For a fully detailed, beginner-friendly version of these steps, see
**[WINDOWS_GUIDE.md](WINDOWS_GUIDE.md)**.)

`setup.sh` / `setup.ps1` create a virtual environment, install everything,
and copy `.env.example` to `.env` for you. `cybershield demo` then runs a
full end-to-end demonstration — codebase scan + log analysis — using the
bundled synthetic sample project and sample logs in `demo/`. **No real
target, API key, or extra setup is required to see the whole tool
working.**

> Note: during setup you may see a yellow/boxed `BuildBackendWarning`
> message about "editable installation" — this is normal and harmless.
> As long as it ends with `Setup complete.`, everything worked.

Requires Python 3.9+ (check with `python3 --version`). Bandit is installed
automatically as part of `setup.sh` and is used internally for Python code
scanning.

### Manual installation (if you don't want to use setup.sh)

```bash
python3 -m venv .venv
source .venv/bin/activate
pip install -e .
```

This installs the `cybershield` command into your virtual environment.

## Configure OpenRouter (optional, for AI features)

```bash
cp .env.example .env
# edit .env and set:
# OPENROUTER_API_KEY=sk-...
# OPENROUTER_MODEL=openai/gpt-4o-mini
```

If the key is missing or a request fails, all local scanning features keep
working — you'll just see a message that AI assistance is unavailable.

## Usage

```bash
cybershield                      # interactive menu
cybershield scan .                # scan the current project directory
cybershield scan /path/to/project --deps --pdf --json
cybershield scan-url https://localhost:3000   # authorized web target only
cybershield analyze-logs ./logs/access.log
cybershield watch ./logs/access.log
cybershield demo                  # full demonstration, no external target needed
cybershield report                # regenerate PDF from last scan in this session
cybershield --help
```

Run the demo first to see everything working end-to-end:

```bash
cybershield demo
```

## What each module does

| Module | Responsibility |
|---|---|
| `cli.py` | Typer command definitions and interactive menu |
| `terminal_ui.py` | Rich-based banner, progress, tables, panels |
| `scanner.py` | Orchestrates checkers into a single `ScanResult` |
| `code_analyzer.py` | Secret/pattern regex rules + Bandit integration, with redaction |
| `dependency_checker.py` | `npm audit` / `pip-audit` wrappers (network, opt-in) |
| `web_checker.py` | TLS validity, HTTP security headers, sensitive-path probing |
| `log_collector.py` | Parses access-log and JSON-lines log formats into events |
| `activity_analyzer.py` | 8 suspicious-activity detection rules |
| `risk_engine.py` | Security score (100 − Σ severity weights) and rating |
| `ai_assistant.py` | OpenRouter integration; sends only finding metadata |
| `report_generator.py` | PDF (ReportLab) and JSON report export |
| `models.py` / `config.py` | Shared data types and configurable thresholds |

## Reports

Saved to `reports/` as `cybershield_<target>_<timestamp>.pdf` / `.json`.

## Demo data (bundled, safe to commit — all fake)

- `demo/sample_project/` — a small intentionally-vulnerable sample codebase
  (hardcoded password/API key, debug mode on, SQL built via string
  concatenation, unsafe `pickle`/`eval`, MD5 password hashing, an un-gitignored
  `.env`). Every secret in it is a fake placeholder value, not a real
  credential.
- `demo/sample_logs/access.log` — synthetic JSON-lines log events covering
  all 8 suspicious-activity rules (brute force, off-hours login, new-IP
  login, request flooding, SQL/XSS injection attempts, sensitive-path
  probing, privilege escalation, mass download) plus normal traffic that
  should NOT trigger any alert.

Run `cybershield scan demo/sample_project` or
`cybershield analyze-logs demo/sample_logs/access.log` individually, or just
run `cybershield demo` to see both at once.

## Genuinely implemented vs. simplified

- **Implemented in full**: regex + Bandit-based code scanning with secret
  redaction, all 8 log-based suspicious-activity detectors, the exact scoring
  formula from the project report, PDF/JSON report generation, OpenRouter AI
  chat with local-only fallback, interactive terminal menu, `watch` live
  log-follow mode.
- **Simplified**: dependency vulnerability scanning delegates to `npm audit`
  / `pip-audit` (industry tools) rather than a custom CVE database, and is
  opt-in/network-gated. Web scanning covers TLS/headers/sensitive-path checks
  only — no port scanning beyond what the report scoped. "New location"
  detection uses IP novelty per user within the parsed log file, not a
  persistent cross-session store.
- **Out of scope** (per the report and by design): active exploitation,
  brute-forcing, payload injection, DoS testing, scanning unauthorized
  targets.

## Tests

```bash
pytest tests/ -q
```

28 tests covering secret detection/redaction, unsafe-pattern rules, each
activity-detection rule plus a normal-traffic/no-false-alarm case, missing
security headers, score calculation/rating bands, AI fallback behavior, and
PDF/JSON report generation.

## Disclaimer

This is a prototype's heuristic security-health score, not a guarantee that
any scanned system is secure. Only scan systems you own or are explicitly
authorized to test.
