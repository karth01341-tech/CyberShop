"""Module 2: Intentionally Vulnerable Cross-Site Scripting (XSS) Testing Module (Isolated).

WARNING: Deliberately reflects and stores unescaped HTML input for controlled
XSS testing in a private lab. Never reuse this pattern in core routes.
"""

from __future__ import annotations

from flask import Blueprint, Response, jsonify, request

from backend.vulnerabilities.common import attach_module_guard, vuln_db_path
from database.db import db_session, utc_now_iso

xss_bp = Blueprint("vuln_xss", __name__, url_prefix="/vuln/xss")
attach_module_guard(xss_bp)


@xss_bp.get("/search")
def xss_reflected_search():
    """Intentionally vulnerable Reflected XSS endpoint (CWE-79).

    Remediation: Escape untrusted input with `markupsafe.escape` or render via `textContent`.
    """
    term = request.args.get("q", "")
    # INTENTIONAL VULNERABILITY (CWE-79): Unescaped reflection into HTML body
    html = f"""<!DOCTYPE html>
<html lang="en">
<head><meta charset="UTF-8"><title>XSS Lab Search | CyberShop</title></head>
<body style="font-family:sans-serif; max-width:720px; margin:40px auto; padding:0 16px;">
  <p><a href="/labs">&larr; Back to Vulnerability Lab Hub</a></p>
  <h1>Reflected XSS Testing Endpoint</h1>
  <form method="get" action="/vuln/xss/search">
    <input type="text" name="q" value="" placeholder="Enter test payload..." style="padding:8px; width:70%;" />
    <button type="submit" style="padding:8px 14px;">Search</button>
  </form>
  <div style="margin-top:20px; padding:14px; border:1px solid #cbd5e1; border-radius:8px;">
    <strong>Search Results For:</strong> {term}
  </div>
</body>
</html>"""
    return Response(html, status=200, mimetype="text/html")


@xss_bp.route("/guestbook", methods=["GET", "POST"])
def xss_stored_guestbook():
    """Intentionally vulnerable Stored XSS guestbook using isolated `vuln_xss_notes` table.

    Remediation: Escape stored values at render time and apply a strict Content-Security-Policy.
    """
    if request.method == "POST":
        if request.is_json:
            payload = request.get_json(silent=True) or {}
            author = str(payload.get("author", "lab_guest"))[:60] or "lab_guest"
            note = str(payload.get("note", ""))[:1000]
        else:
            author = (request.form.get("author") or "lab_guest")[:60]
            note = (request.form.get("note") or "")[:1000]

        if not note.strip():
            return jsonify({"error": "Note cannot be empty."}), 400

        with db_session(vuln_db_path()) as conn:
            cursor = conn.execute(
                "INSERT INTO vuln_xss_notes (author, note, created_at) VALUES (?, ?, ?)",
                (author, note, utc_now_iso()),
            )
            note_id = cursor.lastrowid

        if request.is_json:
            return jsonify({"message": "Stored note saved (unescaped).", "id": note_id}), 201

    with db_session(vuln_db_path()) as conn:
        rows = conn.execute(
            "SELECT id, author, note, created_at FROM vuln_xss_notes ORDER BY id DESC LIMIT 30"
        ).fetchall()

    # INTENTIONAL VULNERABILITY (CWE-79): Stored author & note rendered unescaped in HTML
    items_html = "".join(
        f"<li style='padding:10px 0; border-bottom:1px solid #e2e8f0;'>"
        f"<strong>{r['author']}</strong> <small>({r['created_at']})</small><br />{r['note']}"
        f"</li>"
        for r in rows
    )

    html = f"""<!DOCTYPE html>
<html lang="en">
<head><meta charset="UTF-8"><title>Stored XSS Guestbook | CyberShop</title></head>
<body style="font-family:sans-serif; max-width:720px; margin:40px auto; padding:0 16px;">
  <p><a href="/labs">&larr; Back to Vulnerability Lab Hub</a></p>
  <h1>Stored XSS Guestbook (Isolated Table)</h1>
  <form method="post" action="/vuln/xss/guestbook">
    <div style="margin-bottom:10px;">
      <input type="text" name="author" placeholder="Dummy author" style="padding:8px; width:100%;" />
    </div>
    <div style="margin-bottom:10px;">
      <textarea name="note" placeholder="Enter lab note or XSS payload..." style="padding:8px; width:100%; min-height:80px;"></textarea>
    </div>
    <button type="submit" style="padding:8px 14px;">Post Note</button>
  </form>
  <h2>Stored Notes</h2>
  <ul style="list-style:none; padding:0;">{items_html}</ul>
</body>
</html>"""
    return Response(html, status=200, mimetype="text/html")
