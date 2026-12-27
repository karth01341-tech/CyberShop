"""Automated functional, isolation, telemetry, and concurrency tests for CyberShop."""

from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor
import json
from pathlib import Path
import sys
import tempfile
import threading
import unittest
from urllib.request import ProxyHandler, build_opener

from werkzeug.serving import make_server

PROJECT_ROOT = Path(__file__).resolve().parent.parent
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from backend.app import create_app


class CyberShopTestCase(unittest.TestCase):
    def setUp(self) -> None:
        self.tmpdir = tempfile.TemporaryDirectory()
        self.db_path = Path(self.tmpdir.name) / "test_cybershop.db"
        self.log_path = Path(self.tmpdir.name) / "test_access.log"
        self.app = create_app(
            database_path=self.db_path,
            access_log_path=self.log_path,
            enable_vuln_modules=False,
        )
        self.app.config["TESTING"] = True
        self.client = self.app.test_client()

    def tearDown(self) -> None:
        self.tmpdir.cleanup()

    def _login(self, username: str, password: str):
        return self.client.post(
            "/api/auth/login",
            json={"username": username, "password": password},
        )

    def test_frontend_pages_serve_200(self) -> None:
        routes = [
            "/",
            "/products",
            "/product/1",
            "/login",
            "/register",
            "/cart",
            "/profile",
            "/feedback",
            "/admin",
            "/labs",
            "/static/css/styles.css",
            "/static/js/common.js",
        ]
        for route in routes:
            with self.client.get(route) as resp:
                self.assertEqual(resp.status_code, 200, f"Route {route} failed")

    def test_health_and_vuln_status(self) -> None:
        health = self.client.get("/api/health")
        self.assertEqual(health.status_code, 200)
        self.assertEqual(health.get_json()["status"], "ok")

        vuln = self.client.get("/api/vuln/status")
        self.assertEqual(vuln.status_code, 200)
        body = vuln.get_json()
        self.assertFalse(body["enabled"])
        self.assertEqual(len(body["modules"]), 6)

    def test_product_catalog_search_and_sqli_safety(self) -> None:
        all_resp = self.client.get("/api/products")
        self.assertEqual(all_resp.status_code, 200)
        self.assertEqual(all_resp.get_json()["count"], 10)

        search_resp = self.client.get("/api/products?q=NetTap")
        self.assertEqual(search_resp.status_code, 200)
        self.assertEqual(search_resp.get_json()["count"], 1)

        cat_resp = self.client.get("/api/products?category=Networking&sort=price_asc")
        self.assertEqual(cat_resp.status_code, 200)
        items = cat_resp.get_json()["products"]
        self.assertGreaterEqual(len(items), 2)
        self.assertLessEqual(items[0]["price"], items[1]["price"])

        # Core baseline route must treat SQL injection payload strictly as literal text
        sqli_probe = self.client.get("/api/products?q=' OR '1'='1")
        self.assertEqual(sqli_probe.status_code, 200)
        self.assertEqual(sqli_probe.get_json()["count"], 0)

    def test_registration_login_profile_and_reviews(self) -> None:
        reg = self.client.post(
            "/api/auth/register",
            json={
                "username": "dana_demo",
                "email": "dana_demo@cybershop.local",
                "password": "LabPassword123!",
                "full_name": "Dana Demo",
            },
        )
        self.assertEqual(reg.status_code, 201)

        dup = self.client.post(
            "/api/auth/register",
            json={
                "username": "dana_demo",
                "email": "dana_demo@cybershop.local",
                "password": "LabPassword123!",
                "full_name": "Dana Demo",
            },
        )
        self.assertEqual(dup.status_code, 409)

        upd = self.client.put(
            "/api/profile",
            json={"full_name": "Dana Updated", "bio": "Testing profile updates"},
        )
        self.assertEqual(upd.status_code, 200)
        self.assertEqual(upd.get_json()["user"]["full_name"], "Dana Updated")

        rev = self.client.post(
            "/api/products/1/reviews",
            json={"rating": 4, "comment": "Works smoothly in our virtual lab."},
        )
        self.assertEqual(rev.status_code, 201)

    def test_cart_and_simulated_checkout(self) -> None:
        self.assertEqual(self._login("alice_demo", "DemoPass123!").status_code, 200)

        before = self.client.get("/api/products/2").get_json()["product"]["stock"]
        add = self.client.post("/api/cart", json={"product_id": 2, "quantity": 2})
        self.assertEqual(add.status_code, 201)

        cart = self.client.get("/api/cart").get_json()
        self.assertEqual(cart["item_count"], 2)

        upd = self.client.put("/api/cart/2", json={"quantity": 1})
        self.assertEqual(upd.status_code, 200)

        checkout = self.client.post(
            "/api/checkout",
            json={"shipping_label": "Lab Rack 3 (Dummy)"},
        )
        self.assertEqual(checkout.status_code, 201)
        self.assertIn("Confirmed", checkout.get_json()["order"]["status"])

        after = self.client.get("/api/products/2").get_json()["product"]["stock"]
        self.assertEqual(after, before - 1)

    def test_feedback_and_admin_dashboard_and_reset(self) -> None:
        fb = self.client.post(
            "/api/feedback",
            json={
                "name": "Tester Dummy",
                "email": "tester@cybershop.local",
                "subject": "UI Check",
                "message": "Responsive layout tested cleanly.",
            },
        )
        self.assertEqual(fb.status_code, 201)

        # Unauthenticated admin request -> 401
        self.assertEqual(self.client.get("/api/admin/dashboard").status_code, 401)

        # Customer role -> 403
        self._login("alice_demo", "DemoPass123!")
        self.assertEqual(self.client.get("/api/admin/dashboard").status_code, 403)

        # Invalid login creates failed login_activity record
        self.client.post("/api/auth/logout")
        bad_login = self._login("alice_demo", "WrongPass!")
        self.assertEqual(bad_login.status_code, 401)

        # Admin role -> 200
        self.assertEqual(self._login("admin_demo", "AdminPass123!").status_code, 200)
        dash = self.client.get("/api/admin/dashboard")
        self.assertEqual(dash.status_code, 200)
        body = dash.get_json()
        self.assertEqual(body["summary"]["total_users"], 4)
        self.assertEqual(body["summary"]["total_products"], 10)
        self.assertGreaterEqual(len(body["recent_requests"]), 1)
        self.assertGreaterEqual(len(body["login_activity"]), 2)
        self.assertGreaterEqual(len(body["feedback_submissions"]), 3)

        # Access log file records structured JSON lines
        log_lines = self.log_path.read_text(encoding="utf-8").strip().splitlines()
        self.assertGreaterEqual(len(log_lines), 5)
        parsed = json.loads(log_lines[-1])
        for key in ("timestamp", "client_ip", "method", "path", "status_code"):
            self.assertIn(key, parsed)

        # Safe database reset restores seed counts
        reset_resp = self.client.post("/api/admin/reset-db", json={"clear_logs": False})
        self.assertEqual(reset_resp.status_code, 200)
        dash_after = self.client.get("/api/admin/dashboard").get_json()
        self.assertEqual(dash_after["summary"]["total_feedback"], 2)

    def test_concurrent_http_clients(self) -> None:
        server = make_server("127.0.0.1", 0, self.app, threaded=True)
        port = server.server_port
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        try:
            opener = build_opener(ProxyHandler({}))

            def fetch_products(idx: int) -> int:
                with opener.open(f"http://127.0.0.1:{port}/api/products?q=Net", timeout=5) as resp:
                    data = json.loads(resp.read().decode("utf-8"))
                    return resp.status if data["count"] >= 1 else 500

            with ThreadPoolExecutor(max_workers=8) as pool:
                statuses = list(pool.map(fetch_products, range(16)))
            self.assertEqual(statuses, [200] * 16)
        finally:
            server.shutdown()
            server.server_close()


class Stage2VulnerabilityModulesTestCase(unittest.TestCase):
    def setUp(self) -> None:
        self.tmpdir = tempfile.TemporaryDirectory()
        self.db_path = Path(self.tmpdir.name) / "test_stage2.db"
        self.log_path = Path(self.tmpdir.name) / "test_stage2_access.log"
        self.app = create_app(
            database_path=self.db_path,
            access_log_path=self.log_path,
            enable_vuln_modules=True,
        )
        self.app.config["TESTING"] = True
        self.client = self.app.test_client()

    def tearDown(self) -> None:
        self.tmpdir.cleanup()

    def test_module_1_sqli(self) -> None:
        # Boolean SQLi returns all 10 products while core /api/products returns 0
        resp = self.client.get("/vuln/sqli/products?q=' OR '1'='1")
        self.assertEqual(resp.status_code, 200)
        self.assertEqual(resp.get_json()["count"], 10)

        # Syntax error exposes SQLite error for error-based SQLi testing
        err_resp = self.client.get("/vuln/sqli/products?q='")
        self.assertEqual(err_resp.status_code, 500)
        self.assertIn("SQLite", err_resp.get_json()["error"])

        # Order SQLi injection
        order_resp = self.client.get("/vuln/sqli/order?id=1 OR 1=1")
        self.assertEqual(order_resp.status_code, 200)
        self.assertGreaterEqual(order_resp.get_json()["count"], 2)

    def test_module_2_xss(self) -> None:
        payload = "<script>alert('xss_test')</script>"
        reflected = self.client.get(f"/vuln/xss/search?q={payload}")
        self.assertEqual(reflected.status_code, 200)
        self.assertIn(payload, reflected.get_data(as_text=True))

        stored_post = self.client.post(
            "/vuln/xss/guestbook",
            json={"author": "kali_tester", "note": "<img src=x onerror=alert(1)>"},
        )
        self.assertEqual(stored_post.status_code, 201)

        stored_get = self.client.get("/vuln/xss/guestbook")
        self.assertEqual(stored_get.status_code, 200)
        self.assertIn("<img src=x onerror=alert(1)>", stored_get.get_data(as_text=True))

    def test_module_3_auth_weakness(self) -> None:
        # Unknown user -> 404 user enumeration
        unknown = self.client.post(
            "/vuln/auth/login",
            json={"username": "nonexistent_user", "password": "123"},
        )
        self.assertEqual(unknown.status_code, 404)
        self.assertTrue(unknown.get_json()["enumerated"])

        # Valid user, wrong password -> 401 user enumeration + no rate limit across repeated tries
        for _ in range(5):
            wrong = self.client.post(
                "/vuln/auth/login",
                json={"username": "lab_user1", "password": "bad_guess"},
            )
            self.assertEqual(wrong.status_code, 401)
            self.assertTrue(wrong.get_json()["enumerated"])

        # Valid weak credential -> 200
        ok = self.client.post(
            "/vuln/auth/login",
            json={"username": "lab_user1", "password": "123456"},
        )
        self.assertEqual(ok.status_code, 200)
        self.assertEqual(ok.get_json()["account"]["username"], "lab_user1")

    def test_module_4_broken_access_control(self) -> None:
        # Unauthenticated IDOR on another dummy user's order and profile
        order_idor = self.client.get("/vuln/bac/orders/1")
        self.assertEqual(order_idor.status_code, 200)
        self.assertTrue(order_idor.get_json()["idor_exposed"])
        self.assertEqual(order_idor.get_json()["order"]["username"], "alice_demo")

        user_idor = self.client.get("/vuln/bac/users/1")
        self.assertEqual(user_idor.status_code, 200)
        self.assertEqual(user_idor.get_json()["user"]["role"], "admin")

        # Missing function-level access control on admin export
        export_resp = self.client.get("/vuln/bac/admin-export?role=admin")
        self.assertEqual(export_resp.status_code, 200)
        self.assertTrue(export_resp.get_json()["missing_authorization"])
        self.assertGreaterEqual(len(export_resp.get_json()["dummy_users"]), 4)

    def test_module_5_session_management(self) -> None:
        # Predictable token & missing HttpOnly flag
        issued = self.client.post("/vuln/session/issue", json={"username": "bob_demo"})
        self.assertEqual(issued.status_code, 200)
        body = issued.get_json()
        self.assertTrue(body["lab_sid"].startswith("bob_demo-"))
        self.assertFalse(body["cookie_flags"]["httponly"])

        # Session fixation & URL query token acceptance
        fixated = self.client.post(
            "/vuln/session/issue?sid=attacker-chosen-sid",
            json={"username": "alice_demo"},
        )
        self.assertEqual(fixated.status_code, 200)
        self.assertEqual(fixated.get_json()["lab_sid"], "attacker-chosen-sid")

        whoami = self.client.get("/vuln/session/whoami?lab_sid=admin_demo-9999")
        self.assertEqual(whoami.status_code, 200)
        self.assertEqual(whoami.get_json()["claimed_user"], "admin_demo")
        self.assertEqual(whoami.get_json()["token_source"], "url_query")

    def test_module_6_input_validation(self) -> None:
        # Negative quantity and spoofed $0.01 unit price accepted on isolated quote endpoint
        quote = self.client.post(
            "/vuln/validation/quote",
            json={"product_id": 1, "quantity": -3, "unit_price": 0.01, "discount_pct": 150},
        )
        self.assertEqual(quote.status_code, 200)
        qbody = quote.get_json()
        self.assertTrue(qbody["validation_bypassed"])
        self.assertLessEqual(qbody["computed_total"], 0.05)

        preview = self.client.post(
            "/vuln/validation/cart-preview",
            json={"items": [{"name": "Tap", "quantity": -2, "unit_price": 50.0}]},
        )
        self.assertEqual(preview.status_code, 200)
        self.assertEqual(preview.get_json()["total"], -100.0)

    def test_disabled_flag_blocks_all_vuln_routes(self) -> None:
        disabled_app = create_app(
            database_path=self.db_path,
            access_log_path=self.log_path,
            enable_vuln_modules=False,
        )
        disabled_client = disabled_app.test_client()
        for path in (
            "/vuln/sqli/products?q=test",
            "/vuln/xss/search?q=test",
            "/vuln/auth/accounts",
            "/vuln/bac/orders/1",
            "/vuln/session/whoami",
        ):
            resp = disabled_client.get(path)
            self.assertEqual(resp.status_code, 403, f"Expected 403 when disabled for {path}")


if __name__ == "__main__":
    unittest.main()
