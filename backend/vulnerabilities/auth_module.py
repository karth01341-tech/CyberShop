"""Module 3: Intentionally Vulnerable Authentication Weakness Testing Module (Isolated).

WARNING: Deliberately omits rate limiting, uses verbose user-enumeration
responses, and validates against weak unsalted MD5 hashes in `vuln_lab_accounts`.
"""

from __future__ import annotations

import hashlib

from flask import Blueprint, jsonify, request

from backend.vulnerabilities.common import attach_module_guard, vuln_db_path
from database.db import db_session, utc_now_iso

auth_vuln_bp = Blueprint("vuln_auth", __name__, url_prefix="/vuln/auth")
attach_module_guard(auth_vuln_bp)


def _record_vuln_login(username: str, success: bool, reason: str) -> None:
    forwarded = request.headers.get("X-Forwarded-For", "").split(",")[0].strip()
    ip_addr = forwarded or request.remote_addr or "unknown"
    ua = request.headers.get("User-Agent", "")[:300]
    with db_session(vuln_db_path()) as conn:
        conn.execute(
            """
            INSERT INTO login_activity (
                username, user_id, ip_address, user_agent, success, reason, created_at
            )
            VALUES (?, NULL, ?, ?, ?, ?, ?)
            """,
            (f"[vuln-auth] {username}", ip_addr, ua, 1 if success else 0, reason, utc_now_iso()),
        )


@auth_vuln_bp.post("/login")
def weak_login():
    """Intentionally vulnerable login supporting user enumeration & unlimited brute-force.

    Remediation: Return generic invalid-credential messages, enforce rate limiting/lockout,
    and use salted slow password hashing (PBKDF2/scrypt/Argon2) as in `/api/auth/login`.
    """
    payload = request.get_json(silent=True) or request.form.to_dict() or {}
    username = (payload.get("username") or "").strip()
    password = payload.get("password") or ""

    if not username or not password:
        _record_vuln_login(username or "(empty)", False, "Missing username or password")
        return jsonify({"module": "auth", "error": "Both username and password are required."}), 400

    with db_session(vuln_db_path()) as conn:
        account = conn.execute(
            "SELECT id, username, password_md5, role, email FROM vuln_lab_accounts WHERE username = ?",
            (username,),
        ).fetchone()

    # INTENTIONAL VULNERABILITY (CWE-204 / CWE-307): Verbose username enumeration & no rate limit
    if account is None:
        _record_vuln_login(username, False, "User enumeration: unknown username")
        return (
            jsonify(
                {
                    "module": "auth",
                    "enumerated": True,
                    "error": f"Unknown lab username '{username}'.",
                }
            ),
            404,
        )

    # INTENTIONAL VULNERABILITY (CWE-328 / CWE-521): Unsalted MD5 comparison on weak passwords
    candidate_md5 = hashlib.md5(password.encode("utf-8")).hexdigest()
    if candidate_md5 != account["password_md5"]:
        _record_vuln_login(username, False, "User enumeration: wrong password for valid user")
        return (
            jsonify(
                {
                    "module": "auth",
                    "enumerated": True,
                    "error": f"Incorrect password for existing user '{username}'.",
                }
            ),
            401,
        )

    _record_vuln_login(username, True, "Authenticated via weak MD5 lab endpoint")
    return jsonify(
        {
            "module": "auth",
            "message": "Authenticated via intentionally weak auth module.",
            "account": {
                "id": account["id"],
                "username": account["username"],
                "role": account["role"],
                "email": account["email"],
            },
        }
    )


@auth_vuln_bp.get("/accounts")
def list_lab_account_usernames():
    """Return dummy lab usernames (without hashes) for controlled brute-force tests."""
    with db_session(vuln_db_path()) as conn:
        rows = conn.execute(
            "SELECT id, username, role, email FROM vuln_lab_accounts ORDER BY id ASC"
        ).fetchall()
    return jsonify(
        {
            "module": "auth",
            "note": "Isolated dummy accounts strictly for Stage 2 brute-force/enumeration testing.",
            "accounts": [dict(r) for r in rows],
        }
    )
