"""Page-serving routes for the CyberShop HTML frontend."""

from __future__ import annotations

from pathlib import Path

from flask import Blueprint, current_app, send_from_directory

pages_bp = Blueprint("pages", __name__)


def _frontend_dir() -> Path:
    return Path(current_app.config["FRONTEND_DIR"])


@pages_bp.get("/")
def index_page():
    return send_from_directory(_frontend_dir(), "index.html")


@pages_bp.get("/products")
def products_page():
    return send_from_directory(_frontend_dir(), "products.html")


@pages_bp.get("/product/<int:product_id>")
def product_detail_page(product_id: int):
    # Product ID is read by frontend JS from the URL path or query string
    return send_from_directory(_frontend_dir(), "product.html")


@pages_bp.get("/login")
def login_page():
    return send_from_directory(_frontend_dir(), "login.html")


@pages_bp.get("/register")
def register_page():
    return send_from_directory(_frontend_dir(), "register.html")


@pages_bp.get("/cart")
def cart_page():
    return send_from_directory(_frontend_dir(), "cart.html")


@pages_bp.get("/profile")
def profile_page():
    return send_from_directory(_frontend_dir(), "profile.html")


@pages_bp.get("/feedback")
def feedback_page():
    return send_from_directory(_frontend_dir(), "feedback.html")


@pages_bp.get("/admin")
def admin_page():
    return send_from_directory(_frontend_dir(), "admin.html")


@pages_bp.get("/labs")
def labs_page():
    return send_from_directory(_frontend_dir(), "labs.html")


@pages_bp.get("/static/<path:filename>")
def frontend_static(filename: str):
    return send_from_directory(_frontend_dir() / "static", filename)
