# CyberShield one-command setup for Windows (PowerShell).
# Usage: Right-click this file isn't enough — open PowerShell in this folder and run:
#   .\setup.ps1
# If you get a "running scripts is disabled" error, see the WINDOWS_GUIDE.md troubleshooting section.

$ErrorActionPreference = "Stop"

Write-Host "==> Creating virtual environment (.venv)..."
python -m venv .venv

Write-Host "==> Activating virtual environment..."
. .\.venv\Scripts\Activate.ps1

Write-Host "==> Upgrading pip..."
python -m pip install -q --upgrade pip

Write-Host "==> Installing CyberShield and dependencies..."
pip install -q -e .

if (-not (Test-Path ".env")) {
    Write-Host "==> Creating .env from .env.example (AI features optional, add your key later)..."
    Copy-Item ".env.example" ".env"
}

Write-Host ""
Write-Host "Setup complete."
Write-Host ""
Write-Host "Next steps:"
Write-Host "  1. .\.venv\Scripts\Activate.ps1"
Write-Host "  2. cybershield demo        # run the full demo, no setup required"
Write-Host "  3. cybershield --help      # see all commands"
Write-Host ""
