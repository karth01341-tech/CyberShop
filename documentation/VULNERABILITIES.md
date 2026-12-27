# Intentionally Vulnerable Modules — Implementation & Remediation Guide

> **Isolation Status:** All core `/api/*` e-commerce routes remain hardened. All 6 intentionally vulnerable testing modules are implemented as separate Flask Blueprints under `backend/vulnerabilities/` (`/vuln/*`) and gated by `CYBERSHOP_ENABLE_VULN_MODULES` (default `true` in Stage 2; set to `false` to block all `/vuln/*` routes with HTTP `403`).

## Safety Boundaries

1. Every vulnerable route is isolated under `/vuln/<module>/...` and listed at `/labs` and `/api/vuln/status`.
2. All testing uses dummy data and isolated tables (`vuln_xss_notes`, `vuln_lab_accounts`).
3. Strictly prohibited and absent: OS command execution, arbitrary file read/write/traversal, reverse shells, or unrestricted RCE.

---

## 1. SQL Injection Testing Module (`backend/vulnerabilities/sqli_module.py`)

- **Endpoints:**
  - `GET /vuln/sqli/products?q=<payload>`
  - `GET /vuln/sqli/order?id=<payload>`
- **Intentional Vulnerability (CWE-89):** Directly interpolates `q` and `id` into SQLite `SELECT` strings via Python f-strings and exposes raw `sqlite3.Error` messages on syntax errors.
- **Controlled Kali Test Example:**
  ```bash
  curl -G "http://<UBUNTU_IP>:5000/vuln/sqli/products" --data-urlencode "q=' OR '1'='1"
  ```
- **Remediation:** Always use parameterized queries (`conn.execute("... WHERE name LIKE ?", (f"%{q}%",))`) as implemented in `/api/products`.

---

## 2. Cross-Site Scripting (XSS) Testing Module (`backend/vulnerabilities/xss_module.py`)

- **Endpoints:**
  - `GET /vuln/xss/search?q=<payload>` (Reflected XSS)
  - `GET /vuln/xss/guestbook` and `POST /vuln/xss/guestbook` (Stored XSS in isolated `vuln_xss_notes` table)
- **Intentional Vulnerability (CWE-79):** Inserts untrusted `q`, `author`, and `note` values directly into `text/html` responses without HTML encoding.
- **Controlled Kali Test Example:**
  ```bash
  curl "http://<UBUNTU_IP>:5000/vuln/xss/search?q=%3Cscript%3Ealert(1)%3C/script%3E"
  ```
- **Remediation:** Escape all untrusted output contextually (`escapeHtml` / `markupsafe.escape` / `textContent`) and apply a strict `Content-Security-Policy` header.

---

## 3. Authentication Weakness Testing Module (`backend/vulnerabilities/auth_module.py`)

- **Endpoints:**
  - `POST /vuln/auth/login`
  - `GET /vuln/auth/accounts`
- **Isolated Dummy Accounts (`vuln_lab_accounts`):**
  - `lab_user1` / `123456`
  - `lab_user2` / `password`
  - `lab_admin` / `admin123`
- **Intentional Vulnerabilities (CWE-204, CWE-307, CWE-328):**
  - No rate limiting or account lockout (supports brute-force / credential-stuffing traffic patterns).
  - Verbose username enumeration (`404` unknown username vs. `401` wrong password).
  - Unsalted MD5 password verification on weak passwords.
- **Remediation:** Return generic invalid-credential messages, enforce rate limiting/lockouts, and use salted slow password hashing (`werkzeug.security.generate_password_hash`) as in `/api/auth/login`.

---

## 4. Broken Access Control Testing Module (`backend/vulnerabilities/bac_module.py`)

- **Endpoints:**
  - `GET /vuln/bac/orders/<order_id>` (IDOR)
  - `GET /vuln/bac/users/<user_id>` (Unauthenticated dummy profile access)
  - `GET /vuln/bac/admin-export` (Missing role enforcement; trusts optional `?role=` / `X-Lab-Role`)
- **Intentional Vulnerabilities (CWE-639, CWE-284, CWE-862):** Omits `@login_required`, `@admin_required`, and `user_id` ownership checks.
- **Remediation:** Enforce server-side session authentication and scope object queries with `WHERE id = ? AND user_id = ?`, as implemented in `/api/profile` and `/api/admin/dashboard`.

---

## 5. Session Management Testing Module (`backend/vulnerabilities/session_module.py`)

- **Endpoints:**
  - `POST /vuln/session/issue` (accepts optional `?sid=` or JSON `sid`)
  - `GET /vuln/session/whoami` (reads `lab_sid` from URL query or cookie)
- **Intentional Vulnerabilities (CWE-330, CWE-384, CWE-598, CWE-1004):**
  - Predictable sequential session IDs (`<username>-1001`).
  - Session fixation (accepts client-supplied `sid` verbatim).
  - Cookie issued with `HttpOnly=False`, `SameSite=None`, `Secure=False`.
  - Accepts `lab_sid` in URL query strings without signature verification.
- **Remediation:** Use cryptographically signed cookies (`SECRET_KEY`), `HttpOnly=True`, `SameSite="Lax"`, rotate session IDs on authentication (`session.clear()`), and never pass session IDs in URLs.

---

## 6. Input Validation Testing Module (`backend/vulnerabilities/validation_module.py`)

- **Endpoints:**
  - `POST /vuln/validation/quote`
  - `POST /vuln/validation/cart-preview`
- **Intentional Vulnerabilities (CWE-20, CWE-840):** Trusts client-supplied `unit_price`, negative `quantity`, and out-of-range `discount_pct` (e.g., `150%` or `-50%`) without server-side validation or authoritative DB price lookup.
- **Remediation:** Validate strict positive integer bounds (`1 <= quantity <= stock`) and compute totals strictly from authoritative SQLite `products.price` values, as implemented in `/api/checkout`.
