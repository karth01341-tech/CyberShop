"""Module 1: Intentionally Vulnerable SQL Injection Testing Module (Isolated).

WARNING: Deliberately uses unparameterized string formatting for controlled
SQLi testing in a private lab. Never reuse this pattern in core routes.
"""

from __future__ import annotations

import sqlite3

from flask import Blueprint, jsonify, request

from backend.vulnerabilities.common import attach_module_guard, vuln_db_path
from database.db import db_session

sqli_bp = Blueprint("vuln_sqli", __name__, url_prefix="/vuln/sqli")
attach_module_guard(sqli_bp)


@sqli_bp.get("/products")
def sqli_product_search():
    """Intentionally vulnerable product search using unsafe string interpolation.

    Remediation: Use parameterized SQLite queries (`?` placeholders), as in `/api/products`.
    """
    term = request.args.get("q", "")
    # INTENTIONAL VULNERABILITY (CWE-89): Direct string interpolation into SQL query
    unsafe_sql = (
        "SELECT id, sku, name, category, price, stock "
        "FROM products "
        f"WHERE (name || ' ' || category) LIKE '%{term}%' "
        "ORDER BY id ASC"
    )
    try:
        with db_session(vuln_db_path()) as conn:
            rows = conn.execute(unsafe_sql).fetchall()
        return jsonify(
            {
                "module": "sqli",
                "endpoint": "/vuln/sqli/products",
                "query_executed": unsafe_sql,
                "count": len(rows),
                "results": [dict(r) for r in rows],
            }
        )
    except sqlite3.Error as exc:
        return (
            jsonify(
                {
                    "module": "sqli",
                    "error": f"SQLite syntax/execution error: {exc}",
                    "query_executed": unsafe_sql,
                }
            ),
            500,
        )


@sqli_bp.get("/order")
def sqli_order_lookup():
    """Intentionally vulnerable numeric order lookup without parameterization.

    Remediation: Cast/validate integer IDs and pass parameters via `?` placeholders.
    """
    order_id = request.args.get("id", "1")
    # INTENTIONAL VULNERABILITY (CWE-89): Unsanitized numeric/string interpolation
    unsafe_sql = (
        "SELECT id, user_id, total_amount, status, shipping_label, created_at "
        f"FROM orders WHERE id = {order_id}"
    )
    try:
        with db_session(vuln_db_path()) as conn:
            rows = conn.execute(unsafe_sql).fetchall()
        return jsonify(
            {
                "module": "sqli",
                "endpoint": "/vuln/sqli/order",
                "query_executed": unsafe_sql,
                "count": len(rows),
                "orders": [dict(r) for r in rows],
            }
        )
    except sqlite3.Error as exc:
        return (
            jsonify(
                {
                    "module": "sqli",
                    "error": f"SQLite syntax/execution error: {exc}",
                    "query_executed": unsafe_sql,
                }
            ),
            500,
        )
