"""REST API blueprint for CyberShop core e-commerce operations."""

from __future__ import annotations

import json
from pathlib import Path
import re
from typing import Any

from flask import Blueprint, current_app, jsonify, request, session
from werkzeug.security import check_password_hash, generate_password_hash

from backend.auth import admin_required, get_current_user, login_required
from database.db import db_session, reset_db, utc_now_iso

api_bp = Blueprint("api", __name__, url_prefix="/api")

USERNAME_RE = re.compile(r"^[a-zA-Z0-9_.-]{3,32}$")
EMAIL_RE = re.compile(r"^[^@\s]+@[^@\s]+\.[^@\s]+$")


def _db_path() -> Path:
    return Path(current_app.config["DATABASE_PATH"])


def _serialize_product(row: Any) -> dict[str, Any]:
    item = dict(row)
    try:
        item["specs"] = json.loads(item.pop("specs_json", "{}") or "{}")
    except json.JSONDecodeError:
        item["specs"] = {}
    return item


def _log_login_attempt(
    username: str,
    user_id: int | None,
    success: bool,
    reason: str,
) -> None:
    forwarded_for = request.headers.get("X-Forwarded-For", "").split(",")[0].strip()
    ip_address = forwarded_for or request.remote_addr or "unknown"
    user_agent = request.headers.get("User-Agent", "")[:300]
    with db_session(_db_path()) as conn:
        conn.execute(
            """
            INSERT INTO login_activity (
                username, user_id, ip_address, user_agent, success, reason, created_at
            )
            VALUES (?, ?, ?, ?, ?, ?, ?)
            """,
            (username, user_id, ip_address, user_agent, 1 if success else 0, reason, utc_now_iso()),
        )


@api_bp.get("/health")
def health():
    """Health check endpoint for monitoring and integration checks."""
    return jsonify(
        {
            "status": "ok",
            "application": "CyberShop",
            "stage": "stage_2_isolated_vuln_modules",
            "vuln_modules_enabled": bool(current_app.config.get("ENABLE_VULN_MODULES", False)),
        }
    )


@api_bp.get("/products")
def list_products():
    """List products with optional keyword search, category filter, and sort order."""
    query = (request.args.get("q") or "").strip()
    category = (request.args.get("category") or "").strip()
    sort = (request.args.get("sort") or "featured").strip()

    sql = "SELECT * FROM products WHERE 1=1"
    params: list[Any] = []

    if query:
        like_q = f"%{query}%"
        sql += " AND (name LIKE ? OR short_desc LIKE ? OR category LIKE ? OR sku LIKE ?)"
        params.extend([like_q, like_q, like_q, like_q])

    if category and category.lower() != "all":
        sql += " AND LOWER(category) = LOWER(?)"
        params.append(category)

    order_map = {
        "featured": "id ASC",
        "price_asc": "price ASC, id ASC",
        "price_desc": "price DESC, id ASC",
        "rating": "rating_avg DESC, id ASC",
        "name": "name ASC",
    }
    sql += f" ORDER BY {order_map.get(sort, 'id ASC')}"

    with db_session(_db_path()) as conn:
        rows = conn.execute(sql, params).fetchall()
        categories = [
            r[0]
            for r in conn.execute(
                "SELECT DISTINCT category FROM products ORDER BY category ASC"
            ).fetchall()
        ]

    return jsonify(
        {
            "products": [_serialize_product(r) for r in rows],
            "categories": categories,
            "count": len(rows),
        }
    )


@api_bp.get("/products/<int:product_id>")
def get_product(product_id: int):
    """Fetch single product details and associated customer reviews."""
    with db_session(_db_path()) as conn:
        product_row = conn.execute(
            "SELECT * FROM products WHERE id = ?",
            (product_id,),
        ).fetchone()
        if product_row is None:
            return jsonify({"error": "Product not found."}), 404

        review_rows = conn.execute(
            """
            SELECT id, product_id, username, rating, comment, created_at
            FROM reviews
            WHERE product_id = ?
            ORDER BY id DESC
            """,
            (product_id,),
        ).fetchall()

    return jsonify(
        {
            "product": _serialize_product(product_row),
            "reviews": [dict(r) for r in review_rows],
        }
    )


@api_bp.post("/products/<int:product_id>/reviews")
@login_required
def add_product_review(product_id: int, current_user: dict[str, Any]):
    """Create a product review and recalculate product average rating."""
    payload = request.get_json(silent=True) or {}
    comment = (payload.get("comment") or "").strip()
    try:
        rating = int(payload.get("rating", 0))
    except (TypeError, ValueError):
        rating = 0

    if rating < 1 or rating > 5:
        return jsonify({"error": "Rating must be an integer between 1 and 5."}), 400
    if len(comment) < 3 or len(comment) > 600:
        return jsonify({"error": "Review comment must be between 3 and 600 characters."}), 400

    with db_session(_db_path()) as conn:
        product = conn.execute("SELECT id FROM products WHERE id = ?", (product_id,)).fetchone()
        if product is None:
            return jsonify({"error": "Product not found."}), 404

        now = utc_now_iso()
        cursor = conn.execute(
            """
            INSERT INTO reviews (product_id, user_id, username, rating, comment, created_at)
            VALUES (?, ?, ?, ?, ?, ?)
            """,
            (product_id, current_user["id"], current_user["username"], rating, comment, now),
        )
        avg_row = conn.execute(
            "SELECT ROUND(AVG(rating), 2) FROM reviews WHERE product_id = ?",
            (product_id,),
        ).fetchone()
        new_avg = float(avg_row[0] or rating)
        conn.execute(
            "UPDATE products SET rating_avg = ? WHERE id = ?",
            (new_avg, product_id),
        )

    return (
        jsonify(
            {
                "message": "Review submitted.",
                "review": {
                    "id": cursor.lastrowid,
                    "product_id": product_id,
                    "username": current_user["username"],
                    "rating": rating,
                    "comment": comment,
                    "created_at": now,
                },
                "rating_avg": new_avg,
            }
        ),
        201,
    )


@api_bp.post("/auth/register")
def register():
    """Register a new dummy customer account."""
    payload = request.get_json(silent=True) or {}
    username = (payload.get("username") or "").strip()
    email = (payload.get("email") or "").strip().lower()
    password = payload.get("password") or ""
    full_name = (payload.get("full_name") or "").strip()

    if not USERNAME_RE.match(username):
        return (
            jsonify(
                {
                    "error": "Username must be 3-32 characters (letters, numbers, underscore, dot, or hyphen)."
                }
            ),
            400,
        )
    if not EMAIL_RE.match(email):
        return jsonify({"error": "Please provide a valid dummy email address."}), 400
    if len(password) < 8:
        return jsonify({"error": "Password must be at least 8 characters long."}), 400
    if len(full_name) < 2 or len(full_name) > 80:
        return jsonify({"error": "Full name must be between 2 and 80 characters."}), 400

    with db_session(_db_path()) as conn:
        existing = conn.execute(
            "SELECT id FROM users WHERE LOWER(username) = LOWER(?) OR LOWER(email) = LOWER(?)",
            (username, email),
        ).fetchone()
        if existing is not None:
            return jsonify({"error": "Username or email is already registered."}), 409

        now = utc_now_iso()
        cursor = conn.execute(
            """
            INSERT INTO users (username, email, password_hash, full_name, role, bio, created_at)
            VALUES (?, ?, ?, ?, 'customer', '', ?)
            """,
            (username, email, generate_password_hash(password), full_name, now),
        )
        new_user_id = cursor.lastrowid

    session.clear()
    session["user_id"] = new_user_id
    return (
        jsonify(
            {
                "message": "Dummy account registered successfully.",
                "user": {
                    "id": new_user_id,
                    "username": username,
                    "email": email,
                    "full_name": full_name,
                    "role": "customer",
                },
            }
        ),
        201,
    )


@api_bp.post("/auth/login")
def login():
    """Authenticate a dummy user and log login activity."""
    payload = request.get_json(silent=True) or {}
    username = (payload.get("username") or "").strip()
    password = payload.get("password") or ""

    if not username or not password:
        _log_login_attempt(username or "(empty)", None, False, "Missing credentials")
        return jsonify({"error": "Username and password are required."}), 400

    with db_session(_db_path()) as conn:
        row = conn.execute(
            "SELECT * FROM users WHERE LOWER(username) = LOWER(?)",
            (username,),
        ).fetchone()

    if row is None or not check_password_hash(row["password_hash"], password):
        _log_login_attempt(username, row["id"] if row else None, False, "Invalid username or password")
        return jsonify({"error": "Invalid username or password."}), 401

    session.clear()
    session["user_id"] = row["id"]
    _log_login_attempt(row["username"], row["id"], True, "Authenticated")

    return jsonify(
        {
            "message": "Login successful.",
            "user": {
                "id": row["id"],
                "username": row["username"],
                "email": row["email"],
                "full_name": row["full_name"],
                "role": row["role"],
                "bio": row["bio"],
            },
        }
    )


@api_bp.post("/auth/logout")
def logout():
    """Clear current user session."""
    session.clear()
    return jsonify({"message": "Logged out."})


@api_bp.get("/auth/me")
def me():
    """Return currently authenticated dummy user, or null."""
    return jsonify({"user": get_current_user()})


@api_bp.get("/profile")
@login_required
def get_profile(current_user: dict[str, Any]):
    """Fetch user profile and simulated order history."""
    with db_session(_db_path()) as conn:
        orders = conn.execute(
            """
            SELECT id, total_amount, status, shipping_label, created_at
            FROM orders
            WHERE user_id = ?
            ORDER BY id DESC
            """,
            (current_user["id"],),
        ).fetchall()

        order_list = []
        for order in orders:
            items = conn.execute(
                """
                SELECT oi.product_id, p.name, p.sku, oi.quantity, oi.unit_price
                FROM order_items oi
                JOIN products p ON p.id = oi.product_id
                WHERE oi.order_id = ?
                """,
                (order["id"],),
            ).fetchall()
            order_dict = dict(order)
            order_dict["items"] = [dict(i) for i in items]
            order_list.append(order_dict)

    return jsonify({"user": current_user, "orders": order_list})


@api_bp.put("/profile")
@login_required
def update_profile(current_user: dict[str, Any]):
    """Update non-sensitive profile display name and bio."""
    payload = request.get_json(silent=True) or {}
    full_name = (payload.get("full_name") or "").strip()
    bio = (payload.get("bio") or "").strip()

    if len(full_name) < 2 or len(full_name) > 80:
        return jsonify({"error": "Full name must be between 2 and 80 characters."}), 400
    if len(bio) > 300:
        return jsonify({"error": "Bio must not exceed 300 characters."}), 400

    with db_session(_db_path()) as conn:
        conn.execute(
            "UPDATE users SET full_name = ?, bio = ? WHERE id = ?",
            (full_name, bio, current_user["id"]),
        )

    updated = {**current_user, "full_name": full_name, "bio": bio}
    return jsonify({"message": "Profile updated.", "user": updated})


@api_bp.get("/cart")
@login_required
def get_cart(current_user: dict[str, Any]):
    """Return shopping cart items and computed totals for current user."""
    with db_session(_db_path()) as conn:
        rows = conn.execute(
            """
            SELECT c.product_id, c.quantity, p.name, p.sku, p.price, p.stock, p.category, p.icon_key
            FROM cart_items c
            JOIN products p ON p.id = c.product_id
            WHERE c.user_id = ?
            ORDER BY c.id ASC
            """,
            (current_user["id"],),
        ).fetchall()

    items = []
    subtotal = 0.0
    total_qty = 0
    for r in rows:
        item = dict(r)
        line_total = round(float(item["price"]) * int(item["quantity"]), 2)
        item["line_total"] = line_total
        subtotal += line_total
        total_qty += int(item["quantity"])
        items.append(item)

    return jsonify(
        {
            "items": items,
            "subtotal": round(subtotal, 2),
            "item_count": total_qty,
        }
    )


@api_bp.post("/cart")
@login_required
def add_to_cart(current_user: dict[str, Any]):
    """Add product quantity to the authenticated user's cart."""
    payload = request.get_json(silent=True) or {}
    try:
        product_id = int(payload.get("product_id", 0))
        quantity = int(payload.get("quantity", 1))
    except (TypeError, ValueError):
        return jsonify({"error": "Valid product_id and quantity are required."}), 400

    if product_id <= 0 or quantity <= 0 or quantity > 50:
        return jsonify({"error": "Quantity must be between 1 and 50."}), 400

    with db_session(_db_path()) as conn:
        product = conn.execute(
            "SELECT id, stock, name FROM products WHERE id = ?",
            (product_id,),
        ).fetchone()
        if product is None:
            return jsonify({"error": "Product not found."}), 404

        existing = conn.execute(
            "SELECT id, quantity FROM cart_items WHERE user_id = ? AND product_id = ?",
            (current_user["id"], product_id),
        ).fetchone()

        new_qty = quantity + (existing["quantity"] if existing else 0)
        if new_qty > product["stock"]:
            return (
                jsonify({"error": f"Only {product['stock']} units of {product['name']} in stock."}),
                400,
            )

        now = utc_now_iso()
        if existing:
            conn.execute(
                "UPDATE cart_items SET quantity = ?, updated_at = ? WHERE id = ?",
                (new_qty, now, existing["id"]),
            )
        else:
            conn.execute(
                """
                INSERT INTO cart_items (user_id, product_id, quantity, updated_at)
                VALUES (?, ?, ?, ?)
                """,
                (current_user["id"], product_id, new_qty, now),
            )

    return jsonify({"message": f"Added {product['name']} to cart."}), 201


@api_bp.put("/cart/<int:product_id>")
@login_required
def update_cart_item(product_id: int, current_user: dict[str, Any]):
    """Set exact quantity for a product in the user's cart (0 removes item)."""
    payload = request.get_json(silent=True) or {}
    try:
        quantity = int(payload.get("quantity", 1))
    except (TypeError, ValueError):
        return jsonify({"error": "Valid quantity integer is required."}), 400

    with db_session(_db_path()) as conn:
        if quantity <= 0:
            conn.execute(
                "DELETE FROM cart_items WHERE user_id = ? AND product_id = ?",
                (current_user["id"], product_id),
            )
            return jsonify({"message": "Item removed from cart."})

        product = conn.execute(
            "SELECT id, stock FROM products WHERE id = ?",
            (product_id,),
        ).fetchone()
        if product is None:
            return jsonify({"error": "Product not found."}), 404
        if quantity > product["stock"]:
            return jsonify({"error": f"Only {product['stock']} units available in stock."}), 400

        updated = conn.execute(
            """
            UPDATE cart_items
            SET quantity = ?, updated_at = ?
            WHERE user_id = ? AND product_id = ?
            """,
            (quantity, utc_now_iso(), current_user["id"], product_id),
        )
        if updated.rowcount == 0:
            return jsonify({"error": "Item not found in cart."}), 404

    return jsonify({"message": "Cart updated."})


@api_bp.delete("/cart/<int:product_id>")
@login_required
def remove_cart_item(product_id: int, current_user: dict[str, Any]):
    """Remove an item from the user's cart."""
    with db_session(_db_path()) as conn:
        conn.execute(
            "DELETE FROM cart_items WHERE user_id = ? AND product_id = ?",
            (current_user["id"], product_id),
        )
    return jsonify({"message": "Item removed from cart."})


@api_bp.post("/checkout")
@login_required
def simulated_checkout(current_user: dict[str, Any]):
    """Create a simulated dummy order without real payment processing."""
    payload = request.get_json(silent=True) or {}
    shipping_label = (payload.get("shipping_label") or "Lab Test Bench (Dummy)").strip()
    if len(shipping_label) < 3 or len(shipping_label) > 120:
        return jsonify({"error": "Shipping label must be 3 to 120 characters."}), 400

    with db_session(_db_path()) as conn:
        cart_rows = conn.execute(
            """
            SELECT c.product_id, c.quantity, p.price, p.stock, p.name
            FROM cart_items c
            JOIN products p ON p.id = c.product_id
            WHERE c.user_id = ?
            """,
            (current_user["id"],),
        ).fetchall()

        if not cart_rows:
            return jsonify({"error": "Your shopping cart is empty."}), 400

        total_amount = 0.0
        for row in cart_rows:
            if row["quantity"] > row["stock"]:
                return (
                    jsonify(
                        {"error": f"Insufficient stock for {row['name']} (available: {row['stock']})."}
                    ),
                    400,
                )
            total_amount += float(row["price"]) * int(row["quantity"])

        now = utc_now_iso()
        order_cursor = conn.execute(
            """
            INSERT INTO orders (user_id, total_amount, status, shipping_label, created_at)
            VALUES (?, ?, 'Confirmed (Simulated)', ?, ?)
            """,
            (current_user["id"], round(total_amount, 2), shipping_label, now),
        )
        order_id = order_cursor.lastrowid

        for row in cart_rows:
            conn.execute(
                """
                INSERT INTO order_items (order_id, product_id, quantity, unit_price)
                VALUES (?, ?, ?, ?)
                """,
                (order_id, row["product_id"], row["quantity"], row["price"]),
            )
            conn.execute(
                "UPDATE products SET stock = stock - ? WHERE id = ?",
                (row["quantity"], row["product_id"]),
            )

        conn.execute("DELETE FROM cart_items WHERE user_id = ?", (current_user["id"],))

    return (
        jsonify(
            {
                "message": "Simulated order confirmed (no payment processed).",
                "order": {
                    "id": order_id,
                    "total_amount": round(total_amount, 2),
                    "status": "Confirmed (Simulated)",
                    "shipping_label": shipping_label,
                    "created_at": now,
                },
            }
        ),
        201,
    )


@api_bp.get("/feedback")
def list_feedback():
    """Return recent customer feedback submissions."""
    with db_session(_db_path()) as conn:
        rows = conn.execute(
            """
            SELECT id, name, subject, message, created_at
            FROM feedback
            ORDER BY id DESC
            LIMIT 25
            """
        ).fetchall()
    return jsonify({"feedback": [dict(r) for r in rows]})


@api_bp.post("/feedback")
def submit_feedback():
    """Submit customer feedback using dummy contact fields."""
    payload = request.get_json(silent=True) or {}
    current_user = get_current_user()

    name = (payload.get("name") or (current_user["full_name"] if current_user else "")).strip()
    email = (payload.get("email") or (current_user["email"] if current_user else "")).strip().lower()
    subject = (payload.get("subject") or "").strip()
    message = (payload.get("message") or "").strip()

    if len(name) < 2 or len(name) > 80:
        return jsonify({"error": "Name must be between 2 and 80 characters."}), 400
    if not EMAIL_RE.match(email):
        return jsonify({"error": "Please enter a valid dummy email address."}), 400
    if len(subject) < 3 or len(subject) > 120:
        return jsonify({"error": "Subject must be between 3 and 120 characters."}), 400
    if len(message) < 5 or len(message) > 1000:
        return jsonify({"error": "Message must be between 5 and 1000 characters."}), 400

    now = utc_now_iso()
    with db_session(_db_path()) as conn:
        cursor = conn.execute(
            """
            INSERT INTO feedback (user_id, name, email, subject, message, created_at)
            VALUES (?, ?, ?, ?, ?, ?)
            """,
            (current_user["id"] if current_user else None, name, email, subject, message, now),
        )

    return (
        jsonify(
            {
                "message": "Feedback submitted successfully.",
                "entry": {
                    "id": cursor.lastrowid,
                    "name": name,
                    "subject": subject,
                    "message": message,
                    "created_at": now,
                },
            }
        ),
        201,
    )


@api_bp.get("/admin/dashboard")
@admin_required
def admin_dashboard(current_user: dict[str, Any]):
    """Admin overview: users, products, requests, login activity, and feedback."""
    with db_session(_db_path()) as conn:
        total_users = conn.execute("SELECT COUNT(*) FROM users").fetchone()[0]
        total_products = conn.execute("SELECT COUNT(*) FROM products").fetchone()[0]
        total_orders = conn.execute("SELECT COUNT(*) FROM orders").fetchone()[0]
        total_feedback = conn.execute("SELECT COUNT(*) FROM feedback").fetchone()[0]

        recent_requests = conn.execute(
            """
            SELECT id, timestamp, client_ip, method, path, query_string, status_code, latency_ms
            FROM request_logs
            ORDER BY id DESC
            LIMIT 50
            """
        ).fetchall()

        login_activity = conn.execute(
            """
            SELECT id, username, ip_address, success, reason, created_at
            FROM login_activity
            ORDER BY id DESC
            LIMIT 50
            """
        ).fetchall()

        feedback_submissions = conn.execute(
            """
            SELECT id, name, email, subject, message, created_at
            FROM feedback
            ORDER BY id DESC
            LIMIT 50
            """
        ).fetchall()

    return jsonify(
        {
            "admin": current_user["username"],
            "summary": {
                "total_users": total_users,
                "total_products": total_products,
                "total_orders": total_orders,
                "total_feedback": total_feedback,
            },
            "recent_requests": [dict(r) for r in recent_requests],
            "login_activity": [dict(r) for r in login_activity],
            "feedback_submissions": [dict(r) for r in feedback_submissions],
        }
    )


@api_bp.post("/admin/reset-db")
@admin_required
def admin_reset_db(current_user: dict[str, Any]):
    """Safely reset SQLite database back to clean dummy seed state."""
    payload = request.get_json(silent=True) or {}
    clear_logs = bool(payload.get("clear_logs", False))

    reset_db(_db_path())

    if clear_logs:
        log_path = Path(current_app.config["ACCESS_LOG_PATH"])
        log_path.parent.mkdir(parents=True, exist_ok=True)
        log_path.write_text("", encoding="utf-8")

    # Preserve admin session if the seeded admin_demo triggered the reset
    with db_session(_db_path()) as conn:
        seeded_admin = conn.execute(
            "SELECT id FROM users WHERE username = ?",
            (current_user["username"],),
        ).fetchone()
    if seeded_admin is not None:
        session["user_id"] = seeded_admin["id"]
    else:
        session.clear()

    return jsonify({"message": "Database reset to initial dummy seed data."})
