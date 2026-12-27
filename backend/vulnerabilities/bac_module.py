"""Module 4: Intentionally Vulnerable Broken Access Control (BAC / IDOR) Module (Isolated).

WARNING: Deliberately omits authentication, ownership verification, and role checks
on `/vuln/bac/*` routes for controlled IDOR and privilege-escalation testing.
"""

from __future__ import annotations

from flask import Blueprint, jsonify, request

from backend.vulnerabilities.common import attach_module_guard, vuln_db_path
from database.db import db_session

bac_bp = Blueprint("vuln_bac", __name__, url_prefix="/vuln/bac")
attach_module_guard(bac_bp)


@bac_bp.get("/orders/<int:order_id>")
def idor_order_lookup(order_id: int):
    """Intentionally vulnerable IDOR endpoint exposing any dummy order by ID.

    Remediation: Require authentication (`@login_required`) and filter by `user_id = current_user['id']`.
    """
    # INTENTIONAL VULNERABILITY (CWE-639): Missing authentication & ownership check (IDOR)
    with db_session(vuln_db_path()) as conn:
        order = conn.execute(
            """
            SELECT o.id, o.user_id, u.username, u.email, o.total_amount,
                   o.status, o.shipping_label, o.created_at
            FROM orders o
            JOIN users u ON u.id = o.user_id
            WHERE o.id = ?
            """,
            (order_id,),
        ).fetchone()
        if order is None:
            return jsonify({"module": "bac", "error": "Order not found."}), 404

        items = conn.execute(
            """
            SELECT oi.product_id, p.name, oi.quantity, oi.unit_price
            FROM order_items oi
            JOIN products p ON p.id = oi.product_id
            WHERE oi.order_id = ?
            """,
            (order_id,),
        ).fetchall()

    result = dict(order)
    result["items"] = [dict(i) for i in items]
    return jsonify({"module": "bac", "idor_exposed": True, "order": result})


@bac_bp.get("/users/<int:user_id>")
def idor_user_profile(user_id: int):
    """Intentionally vulnerable IDOR endpoint exposing dummy user records without auth.

    Remediation: Enforce session authentication and restrict access to the owner or admin.
    """
    # INTENTIONAL VULNERABILITY (CWE-284): Missing authentication & authorization check
    with db_session(vuln_db_path()) as conn:
        row = conn.execute(
            """
            SELECT id, username, email, full_name, role, bio, created_at
            FROM users
            WHERE id = ?
            """,
            (user_id,),
        ).fetchone()
    if row is None:
        return jsonify({"module": "bac", "error": "Dummy user not found."}), 404
    return jsonify({"module": "bac", "idor_exposed": True, "user": dict(row)})


@bac_bp.get("/admin-export")
def missing_role_check_export():
    """Intentionally vulnerable administrative export trusting client-supplied role or no auth.

    Remediation: Require server-verified `@admin_required` session role as in `/api/admin/dashboard`.
    """
    # INTENTIONAL VULNERABILITY (CWE-862 / CWE-269): Trusts client header/query or allows unauthenticated access
    claimed_role = request.args.get("role") or request.headers.get("X-Lab-Role") or "anonymous"
    with db_session(vuln_db_path()) as conn:
        users = conn.execute(
            "SELECT id, username, email, role FROM users ORDER BY id ASC"
        ).fetchall()
        orders = conn.execute(
            "SELECT id, user_id, total_amount, status, shipping_label FROM orders ORDER BY id ASC"
        ).fetchall()

    return jsonify(
        {
            "module": "bac",
            "claimed_role": claimed_role,
            "missing_authorization": True,
            "dummy_users": [dict(u) for u in users],
            "dummy_orders": [dict(o) for o in orders],
        }
    )
