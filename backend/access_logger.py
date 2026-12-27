"""Thread-safe server-side HTTP access logging for network monitoring correlation."""

from __future__ import annotations

from datetime import datetime, timezone
import json
from pathlib import Path
import threading
import time

from flask import Flask, g, request

from database.db import db_session

_LOG_LOCK = threading.Lock()


def register_access_logger(app: Flask) -> None:
    """Attach before/after request hooks to log every HTTP request."""

    @app.before_request
    def _start_timer() -> None:
        g.request_start_time = time.perf_counter()

    @app.after_request
    def _record_access_log(response):
        start_time = getattr(g, "request_start_time", None)
        latency_ms = round((time.perf_counter() - start_time) * 1000.0, 2) if start_time else 0.0
        timestamp = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%fZ")

        forwarded_for = request.headers.get("X-Forwarded-For", "").split(",")[0].strip()
        client_ip = forwarded_for or request.remote_addr or "unknown"
        query_string = request.query_string.decode("utf-8", errors="replace")
        user_agent = request.headers.get("User-Agent", "")[:300]

        entry = {
            "timestamp": timestamp,
            "client_ip": client_ip,
            "method": request.method,
            "path": request.path,
            "query_string": query_string,
            "status_code": int(response.status_code),
            "latency_ms": latency_ms,
            "user_agent": user_agent,
        }

        log_path = Path(app.config["ACCESS_LOG_PATH"])
        try:
            log_path.parent.mkdir(parents=True, exist_ok=True)
            line = json.dumps(entry, ensure_ascii=True)
            with _LOG_LOCK:
                with log_path.open("a", encoding="utf-8") as fp:
                    fp.write(line + "\n")
        except OSError:
            pass

        # Avoid failing responses if the database is temporarily unavailable or reset
        try:
            db_path = Path(app.config["DATABASE_PATH"])
            with db_session(db_path) as conn:
                conn.execute(
                    """
                    INSERT INTO request_logs (
                        timestamp, client_ip, method, path, query_string,
                        status_code, latency_ms, user_agent
                    )
                    VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        timestamp,
                        client_ip,
                        request.method,
                        request.path,
                        query_string,
                        int(response.status_code),
                        latency_ms,
                        user_agent,
                    ),
                )
        except Exception:
            pass

        return response
