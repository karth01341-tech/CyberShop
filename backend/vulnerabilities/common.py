"""Shared helpers and isolation guard for Stage 2 vulnerability-testing blueprints."""

from __future__ import annotations

from pathlib import Path

from flask import Blueprint, current_app, jsonify


def vuln_db_path() -> Path:
    """Return configured SQLite database path."""
    return Path(current_app.config["DATABASE_PATH"])


def attach_module_guard(bp: Blueprint) -> None:
    """Block access to isolated vulnerability routes when CYBERSHOP_ENABLE_VULN_MODULES is false."""

    @bp.before_request
    def _require_enabled():
        if not current_app.config.get("ENABLE_VULN_MODULES", False):
            return (
                jsonify(
                    {
                        "error": "Vulnerability testing modules are disabled.",
                        "hint": "Set CYBERSHOP_ENABLE_VULN_MODULES=true to enable Stage 2 lab endpoints.",
                    }
                ),
                403,
            )
        return None
