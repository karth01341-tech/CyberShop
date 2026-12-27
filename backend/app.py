"""Flask application factory and threaded server entrypoint for CyberShop."""

from __future__ import annotations

from pathlib import Path
import sys

from flask import Flask, jsonify

PROJECT_ROOT = Path(__file__).resolve().parent.parent
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from backend.access_logger import register_access_logger
from backend.routes_api import api_bp
from backend.routes_pages import pages_bp
from backend.vulnerabilities import register_vulnerability_modules
from config import settings
from database.db import init_db


def create_app(
    database_path: Path | str | None = None,
    access_log_path: Path | str | None = None,
    enable_vuln_modules: bool | None = None,
) -> Flask:
    """Create and configure the CyberShop Flask application."""
    app = Flask(__name__, static_folder=None)

    app.config["SECRET_KEY"] = settings.SECRET_KEY
    app.config["DATABASE_PATH"] = str(database_path or settings.DATABASE_PATH)
    app.config["ACCESS_LOG_PATH"] = str(access_log_path or settings.ACCESS_LOG_PATH)
    app.config["FRONTEND_DIR"] = str(settings.FRONTEND_DIR)
    app.config["ENABLE_VULN_MODULES"] = (
        settings.ENABLE_VULN_MODULES if enable_vuln_modules is None else enable_vuln_modules
    )
    app.config["SESSION_COOKIE_NAME"] = settings.SESSION_COOKIE_NAME
    app.config["SESSION_COOKIE_HTTPONLY"] = settings.SESSION_COOKIE_HTTPONLY
    app.config["SESSION_COOKIE_SAMESITE"] = settings.SESSION_COOKIE_SAMESITE

    init_db(Path(app.config["DATABASE_PATH"]))
    register_access_logger(app)

    app.register_blueprint(pages_bp)
    app.register_blueprint(api_bp)
    register_vulnerability_modules(app)

    @app.errorhandler(404)
    def handle_404(_err):
        return jsonify({"error": "Requested resource was not found."}), 404

    @app.errorhandler(500)
    def handle_500(_err):
        return jsonify({"error": "Internal server error."}), 500

    return app


app = create_app()


if __name__ == "__main__":
    print(f"[CyberShop] Listening on http://{settings.HOST}:{settings.PORT} (threaded=True)")
    app.run(
        host=settings.HOST,
        port=settings.PORT,
        debug=settings.DEBUG,
        threaded=True,
    )
