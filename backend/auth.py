"""Session and role-based access control helpers for standard e-commerce routes."""

from __future__ import annotations

from functools import wraps
from pathlib import Path
from typing import Any, Callable

from flask import current_app, jsonify, session

from database.db import db_session


def get_current_user() -> dict[str, Any] | None:
    """Return the authenticated dummy user dict from session, or None."""
    user_id = session.get("user_id")
    if not user_id:
        return None
    db_path = Path(current_app.config["DATABASE_PATH"])
    with db_session(db_path) as conn:
        row = conn.execute(
            """
            SELECT id, username, email, full_name, role, bio, created_at
            FROM users
            WHERE id = ?
            """,
            (user_id,),
        ).fetchone()
    if row is None:
        session.clear()
        return None
    return dict(row)


def login_required(view_func: Callable[..., Any]) -> Callable[..., Any]:
    """Require an authenticated session for protected customer API routes."""

    @wraps(view_func)
    def wrapped(*args: Any, **kwargs: Any):
        user = get_current_user()
        if user is None:
            return jsonify({"error": "Authentication required."}), 401
        return view_func(*args, current_user=user, **kwargs)

    return wrapped


def admin_required(view_func: Callable[..., Any]) -> Callable[..., Any]:
    """Require an authenticated admin user for dashboard & reset API routes."""

    @wraps(view_func)
    def wrapped(*args: Any, **kwargs: Any):
        user = get_current_user()
        if user is None:
            return jsonify({"error": "Authentication required."}), 401
        if user["role"] != "admin":
            return jsonify({"error": "Administrator privileges required."}), 403
        return view_func(*args, current_user=user, **kwargs)

    return wrapped
