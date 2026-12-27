"""Module 5: Intentionally Vulnerable Session Management Testing Module (Isolated).

WARNING: Deliberately demonstrates predictable session IDs, session fixation,
URL session token leakage, and cookies lacking HttpOnly/SameSite protections.
"""

from __future__ import annotations

from flask import Blueprint, jsonify, make_response, request

from backend.vulnerabilities.common import attach_module_guard

session_vuln_bp = Blueprint("vuln_session", __name__, url_prefix="/vuln/session")
attach_module_guard(session_vuln_bp)

_LAB_SEQ = 1000


@session_vuln_bp.post("/issue")
def issue_weak_session():
    """Issue a predictable or attacker-supplied session token without HttpOnly/SameSite.

    Remediation: Generate cryptographically random/signed session cookies (`SECRET_KEY`),
    set `httponly=True` and `samesite="Lax"`, and regenerate session IDs on login.
    """
    global _LAB_SEQ
    payload = request.get_json(silent=True) or {}
    username = (payload.get("username") or "alice_demo").strip()

    # INTENTIONAL VULNERABILITY (CWE-384 / CWE-330): Session fixation (accepts `?sid=`) & predictable token
    supplied_sid = request.args.get("sid") or payload.get("sid")
    if supplied_sid:
        lab_sid = str(supplied_sid)
        fixated = True
    else:
        _LAB_SEQ += 1
        lab_sid = f"{username}-{_LAB_SEQ}"
        fixated = False

    resp = make_response(
        jsonify(
            {
                "module": "session",
                "username": username,
                "lab_sid": lab_sid,
                "session_fixation_accepted": fixated,
                "cookie_flags": {"httponly": False, "samesite": None, "secure": False},
            }
        )
    )
    # INTENTIONAL VULNERABILITY (CWE-1004 / CWE-1275): Cookie exposed to JS (`httponly=False`) & cross-site
    resp.set_cookie("lab_sid", lab_sid, httponly=False, samesite=None, secure=False)
    return resp


@session_vuln_bp.get("/whoami")
def inspect_weak_session():
    """Read `lab_sid` from URL query string or unsigned cookie without verification.

    Remediation: Never accept session tokens in URL query parameters (CWE-598) and always
    verify cryptographic signatures server-side.
    """
    # INTENTIONAL VULNERABILITY (CWE-598 / CWE-565): Accepts token in URL query & trusts unsigned string
    token = request.args.get("lab_sid") or request.cookies.get("lab_sid")
    if not token:
        return jsonify({"module": "session", "authenticated": False, "error": "No lab_sid supplied."}), 401

    claimed_user = token.split("-", 1)[0] if "-" in token else token
    source = "url_query" if request.args.get("lab_sid") else "cookie"
    return jsonify(
        {
            "module": "session",
            "authenticated": True,
            "claimed_user": claimed_user,
            "lab_sid": token,
            "token_source": source,
        }
    )
