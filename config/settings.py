"""Central configuration for the CyberShop controlled testbed application."""

from pathlib import Path
import os

BASE_DIR = Path(__file__).resolve().parent.parent
DATABASE_DIR = BASE_DIR / "database"
LOGS_DIR = BASE_DIR / "logs"
FRONTEND_DIR = BASE_DIR / "frontend"

DATABASE_PATH = Path(os.environ.get("CYBERSHOP_DB_PATH", DATABASE_DIR / "cybershop.db"))
ACCESS_LOG_PATH = Path(os.environ.get("CYBERSHOP_ACCESS_LOG", LOGS_DIR / "access.log"))

HOST = os.environ.get("CYBERSHOP_HOST", "0.0.0.0")
PORT = int(os.environ.get("PORT", os.environ.get("CYBERSHOP_PORT", "5000")))
DEBUG = os.environ.get("CYBERSHOP_DEBUG", "false").lower() == "true"

# Controlled lab secret key (override via environment variable if desired)
SECRET_KEY = os.environ.get(
    "CYBERSHOP_SECRET_KEY",
    "cybershop-controlled-lab-session-key-change-for-non-lab-use",
)

# Feature flag for Stage 2 isolated vulnerability testing modules (enabled by default in lab mode)
ENABLE_VULN_MODULES = os.environ.get("CYBERSHOP_ENABLE_VULN_MODULES", "true").lower() == "true"

SESSION_COOKIE_NAME = "cybershop_session"
SESSION_COOKIE_HTTPONLY = True
SESSION_COOKIE_SAMESITE = "Lax"
