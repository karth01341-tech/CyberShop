"""CLI utility to safely reset the CyberShop SQLite database and access log."""

import argparse
from pathlib import Path
import sys

PROJECT_ROOT = Path(__file__).resolve().parent.parent
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from config.settings import ACCESS_LOG_PATH, DATABASE_PATH
from database.db import reset_db


def main() -> None:
    parser = argparse.ArgumentParser(description="Reset CyberShop dummy SQLite database.")
    parser.add_argument(
        "--clear-logs",
        action="store_true",
        help="Also truncate logs/access.log during reset.",
    )
    args = parser.parse_args()

    reset_db(DATABASE_PATH)
    print(f"[CyberShop] Database reset complete: {DATABASE_PATH}")

    if args.clear_logs:
        ACCESS_LOG_PATH.parent.mkdir(parents=True, exist_ok=True)
        ACCESS_LOG_PATH.write_text("", encoding="utf-8")
        print(f"[CyberShop] Cleared access log: {ACCESS_LOG_PATH}")


if __name__ == "__main__":
    main()
