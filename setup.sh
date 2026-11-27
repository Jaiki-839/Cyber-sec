#!/usr/bin/env bash
# CyberShield one-command setup.
# Usage: ./setup.sh
set -e

PYTHON_BIN="${PYTHON_BIN:-python3}"

echo "==> Creating virtual environment (.venv)..."
"$PYTHON_BIN" -m venv .venv

echo "==> Activating virtual environment..."
# shellcheck disable=SC1091
source .venv/bin/activate

echo "==> Upgrading pip..."
pip install -q --upgrade pip

echo "==> Installing CyberShield and dependencies..."
pip install -q -e .

if [ ! -f .env ]; then
  echo "==> Creating .env from .env.example (AI features optional, add your key later)..."
  cp .env.example .env
fi

echo ""
echo "Setup complete."
echo ""
echo "Next steps:"
echo "  1. source .venv/bin/activate"
echo "  2. cybershield demo        # run the full demo, no setup required"
echo "  3. cybershield --help      # see all commands"
echo ""
