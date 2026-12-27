"""Isolated registry for Stage 2 vulnerability-testing modules."""

from __future__ import annotations

from flask import Blueprint, Flask, current_app, jsonify

from backend.vulnerabilities.auth_module import auth_vuln_bp
from backend.vulnerabilities.bac_module import bac_bp
from backend.vulnerabilities.session_module import session_vuln_bp
from backend.vulnerabilities.sqli_module import sqli_bp
from backend.vulnerabilities.validation_module import validation_bp
from backend.vulnerabilities.xss_module import xss_bp

vuln_bp = Blueprint("vulnerabilities", __name__, url_prefix="/api/vuln")

STAGE2_MODULES = [
    {
        "id": "sqli",
        "name": "SQL Injection Testing Module",
        "cwe": "CWE-89",
        "endpoints": ["GET /vuln/sqli/products?q=", "GET /vuln/sqli/order?id="],
        "remediation": "Use parameterized SQLite queries (`?` placeholders), as in /api/products.",
    },
    {
        "id": "xss",
        "name": "Cross-Site Scripting (XSS) Testing Module",
        "cwe": "CWE-79",
        "endpoints": ["GET /vuln/xss/search?q=", "GET/POST /vuln/xss/guestbook"],
        "remediation": "Apply contextual HTML escaping (`escapeHtml` / `markupsafe.escape`) and CSP.",
    },
    {
        "id": "auth",
        "name": "Authentication Weakness Testing Module",
        "cwe": "CWE-204 / CWE-307 / CWE-328",
        "endpoints": ["POST /vuln/auth/login", "GET /vuln/auth/accounts"],
        "remediation": "Use generic login errors, salted PBKDF2/scrypt hashing, and rate limiting.",
    },
    {
        "id": "bac",
        "name": "Broken Access Control Testing Module",
        "cwe": "CWE-639 / CWE-862",
        "endpoints": [
            "GET /vuln/bac/orders/<id>",
            "GET /vuln/bac/users/<id>",
            "GET /vuln/bac/admin-export",
        ],
        "remediation": "Enforce server-side session auth, ownership checks, and @admin_required.",
    },
    {
        "id": "session",
        "name": "Session Management Testing Module",
        "cwe": "CWE-330 / CWE-384 / CWE-1004",
        "endpoints": ["POST /vuln/session/issue", "GET /vuln/session/whoami"],
        "remediation": "Use signed random session cookies with HttpOnly=True, SameSite=Lax, and rotation.",
    },
    {
        "id": "validation",
        "name": "Input Validation Testing Module",
        "cwe": "CWE-20 / CWE-840",
        "endpoints": ["POST /vuln/validation/quote", "POST /vuln/validation/cart-preview"],
        "remediation": "Validate positive integer bounds and fetch authoritative prices from SQLite.",
    },
]


def register_vulnerability_modules(app: Flask) -> None:
    """Register the status API and all 6 isolated Stage 2 vulnerability blueprints."""
    app.register_blueprint(vuln_bp)
    app.register_blueprint(sqli_bp)
    app.register_blueprint(xss_bp)
    app.register_blueprint(auth_vuln_bp)
    app.register_blueprint(bac_bp)
    app.register_blueprint(session_vuln_bp)
    app.register_blueprint(validation_bp)


@vuln_bp.get("/status")
def vulnerability_modules_status():
    """Report Stage 2 vulnerability module isolation and activation state."""
    enabled = bool(current_app.config.get("ENABLE_VULN_MODULES", False))
    status_label = "active_isolated" if enabled else "disabled"
    return jsonify(
        {
            "enabled": enabled,
            "stage": "stage_2_isolated_vuln_modules",
            "modules": [{**m, "status": status_label} for m in STAGE2_MODULES],
        }
    )
