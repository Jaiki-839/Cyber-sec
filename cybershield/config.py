"""Configuration and environment loading for CyberShield."""
from __future__ import annotations

import os
from pathlib import Path

from dotenv import load_dotenv

APP_NAME = "CyberShield"
APP_VERSION = "0.1.0"
APP_TAGLINE = "AI-ASSISTED SECURITY DIAGNOSIS SYSTEM"

PROJECT_ROOT = Path(__file__).resolve().parent.parent
REPORTS_DIR = PROJECT_ROOT / "reports"

# Load .env from current working directory first, then project root as fallback.
load_dotenv(Path.cwd() / ".env")
load_dotenv(PROJECT_ROOT / ".env")

OPENROUTER_API_KEY = os.environ.get("OPENROUTER_API_KEY", "").strip()
OPENROUTER_MODEL = os.environ.get("OPENROUTER_MODEL", "openai/gpt-4o-mini").strip()
OPENROUTER_API_URL = "https://openrouter.ai/api/v1/chat/completions"

# --- Suspicious activity detection thresholds (configurable) ---
FAILED_LOGIN_THRESHOLD = int(os.environ.get("CS_FAILED_LOGIN_THRESHOLD", 5))
FAILED_LOGIN_WINDOW_SECONDS = int(os.environ.get("CS_FAILED_LOGIN_WINDOW", 5 * 60))
REQUEST_FLOOD_THRESHOLD = int(os.environ.get("CS_REQUEST_FLOOD_THRESHOLD", 30))
REQUEST_FLOOD_WINDOW_SECONDS = int(os.environ.get("CS_REQUEST_FLOOD_WINDOW", 60))
NORMAL_LOGIN_HOUR_START = int(os.environ.get("CS_NORMAL_LOGIN_START", 7))
NORMAL_LOGIN_HOUR_END = int(os.environ.get("CS_NORMAL_LOGIN_END", 22))
MASS_DOWNLOAD_BYTES_THRESHOLD = int(
    os.environ.get("CS_MASS_DOWNLOAD_BYTES", 50_000_000)
)
SENSITIVE_PATH_PROBE_THRESHOLD = int(os.environ.get("CS_SENSITIVE_PATH_THRESHOLD", 3))

SENSITIVE_PATHS = [
    "/.env",
    "/admin",
    "/wp-login",
    "/wp-login.php",
    "/phpmyadmin",
    "/.git/config",
    "/config.php",
    "/backup",
    "/.aws/credentials",
    "/server-status",
]

# --- Scoring ---
SCORE_RATINGS = (
    (80, 100, "GOOD"),
    (50, 79, "NEEDS IMPROVEMENT"),
    (0, 49, "POOR / AT RISK"),
)


def ensure_reports_dir() -> Path:
    REPORTS_DIR.mkdir(parents=True, exist_ok=True)
    return REPORTS_DIR
