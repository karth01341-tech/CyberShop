"""Module 6: Intentionally Vulnerable Input Validation Testing Module (Isolated).

WARNING: Deliberately trusts client-supplied prices, negative quantities, and
unbounded discount percentages on a simulated quote endpoint (no DB mutation).
"""

from __future__ import annotations

from flask import Blueprint, jsonify, request

from backend.vulnerabilities.common import attach_module_guard, vuln_db_path
from database.db import db_session

validation_bp = Blueprint("vuln_validation", __name__, url_prefix="/vuln/validation")
attach_module_guard(validation_bp)


@validation_bp.post("/quote")
def unvalidated_order_quote():
    """Intentionally vulnerable pricing/quantity quote trusting client-side values.

    Remediation: Validate integer bounds (`1 <= quantity <= stock`), reject client-supplied
    unit prices, clamp discount rules server-side, and query authoritative DB prices.
    """
    payload = request.get_json(silent=True) or {}
    product_id = payload.get("product_id", 1)
    # INTENTIONAL VULNERABILITY (CWE-20 / CWE-840): Trusts negative/arbitrary quantity, price, and discount
    quantity = payload.get("quantity", 1)
    client_unit_price = payload.get("unit_price")
    discount_pct = payload.get("discount_pct", 0)

    with db_session(vuln_db_path()) as conn:
        row = conn.execute(
            "SELECT id, name, price, stock FROM products WHERE id = ?",
            (product_id,),
        ).fetchone()

    if row is None:
        return jsonify({"module": "validation", "error": "Product not found."}), 404

    effective_price = float(client_unit_price) if client_unit_price is not None else float(row["price"])
    qty_num = float(quantity)
    disc_num = float(discount_pct)
    raw_total = effective_price * qty_num
    final_total = round(raw_total * (1.0 - disc_num / 100.0), 2)

    return jsonify(
        {
            "module": "validation",
            "simulated_quote_only": True,
            "product_id": row["id"],
            "product_name": row["name"],
            "authoritative_db_price": row["price"],
            "accepted_unit_price": effective_price,
            "accepted_quantity": qty_num,
            "accepted_discount_pct": disc_num,
            "computed_total": final_total,
            "validation_bypassed": (
                client_unit_price is not None or qty_num <= 0 or disc_num < 0 or disc_num > 100
            ),
        }
    )


@validation_bp.post("/cart-preview")
def unvalidated_cart_preview():
    """Intentionally vulnerable multi-item preview accepting negative quantities and prices.

    Remediation: Validate every line item schema strictly before computing totals.
    """
    payload = request.get_json(silent=True) or {}
    items = payload.get("items") or []
    if not isinstance(items, list):
        return jsonify({"module": "validation", "error": "'items' must be a JSON array."}), 400

    # INTENTIONAL VULNERABILITY (CWE-20): No lower-bound or price verification on line items
    total = 0.0
    processed = []
    for item in items:
        qty = float(item.get("quantity", 1))
        unit_price = float(item.get("unit_price", 0))
        line_total = round(qty * unit_price, 2)
        total += line_total
        processed.append(
            {
                "name": str(item.get("name", "Custom Item")),
                "quantity": qty,
                "unit_price": unit_price,
                "line_total": line_total,
            }
        )

    return jsonify(
        {
            "module": "validation",
            "simulated_preview_only": True,
            "items": processed,
            "total": round(total, 2),
        }
    )
