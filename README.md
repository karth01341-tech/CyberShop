# CyberShop — Controlled E-Commerce Target for ML-Based NIDS & XAI Research

## 1. Project Description

**CyberShop** is a realistic, small-scale e-commerce web application built as the controlled target application for the final-year project:

> **Machine Learning-Based Network Intrusion Detection System Using Explainable AI (XAI)**

In this setup:
- **CyberShop** runs on an Ubuntu Linux VM on an isolated virtual lab network.
- **Kali Linux** acts as the authorized testing client generating realistic HTTP requests and security test traffic.
- A **separate Defender System** captures network packets (e.g., via `tcpdump` / `CICFlowMeter`), classifies flows using a Decision Tree model trained on CICIDS2017, and explains alerts using **SHAP**.

CyberShop intentionally does **not** include ML prediction logic or fake traffic generators; it records real server-side HTTP access logs (`logs/access.log` and SQLite `request_logs`) separately from packet-capture data.

> **Current Development Stage:** Stage 2 Complete — Full baseline e-commerce application plus 6 isolated, documented vulnerability-testing modules mounted under `/vuln/*` (and viewable via `/labs`).

---

## 2. Technology Stack

- **Frontend:** HTML5, CSS3, Vanilla JavaScript (ES6+), responsive layout, zero external CDN dependencies (offline/isolated-lab ready)
- **Backend:** Python 3.10+, Flask 3.x, Werkzeug, Gunicorn (for multi-worker Ubuntu production/lab serving)
- **Database:** SQLite 3 (WAL mode enabled for concurrent reads/writes)
- **API:** JSON REST API (`/api/...`)
- **Testing:** Python `unittest` / `pytest`

---

## 3. Project Structure

```text
CyberShop/
├── backend/
│   ├── __init__.py
│   ├── access_logger.py         # Thread-safe HTTP access log writer (logs/access.log + DB)
│   ├── app.py                   # Flask app factory & threaded server entrypoint
│   ├── auth.py                  # Session & role-based access control helpers
│   ├── routes_api.py            # Core e-commerce REST API endpoints
│   ├── routes_pages.py          # Frontend HTML & static asset routes
│   └── vulnerabilities/
│       ├── __init__.py          # Isolated Stage 2 vulnerability module registry
│       ├── auth_module.py       # Module 3: Authentication weakness (/vuln/auth)
│       ├── bac_module.py        # Module 4: Broken access control / IDOR (/vuln/bac)
│       ├── common.py            # Shared module guard & DB helper
│       ├── session_module.py    # Module 5: Weak session management (/vuln/session)
│       ├── sqli_module.py       # Module 1: SQL injection (/vuln/sqli)
│       ├── validation_module.py # Module 6: Input validation (/vuln/validation)
│       └── xss_module.py        # Module 2: Reflected & stored XSS (/vuln/xss)
├── config/
│   ├── __init__.py
│   └── settings.py              # Host, port, DB path, log path, and feature flags
├── database/
│   ├── __init__.py
│   ├── db.py                    # SQLite connection helper, schema init, dummy seed data
│   ├── reset_db.py              # CLI tool to safely wipe & reseed dummy data
│   └── schema.sql               # Relational schema
├── documentation/
│   ├── ARCHITECTURE.md          # Network monitoring & API reference
│   └── VULNERABILITIES.md       # Stage 2 module plan, isolation & remediations
├── frontend/
│   ├── static/
│   │   ├── css/styles.css
│   │   └── js/common.js
│   ├── admin.html
│   ├── cart.html
│   ├── feedback.html
│   ├── index.html
│   ├── labs.html                # Stage 2 Security Labs hub UI
│   ├── login.html
│   ├── product.html
│   ├── products.html
│   ├── profile.html
│   └── register.html
├── logs/
│   └── .gitkeep                 # Runtime access logs written to logs/access.log
├── tests/
│   └── test_cybershop.py        # Functional & concurrency tests
├── README.md
├── requirements.txt
└── run_ubuntu.sh                # Convenience Ubuntu startup script
```

---

## 4. Installation & Ubuntu Setup Instructions

### Prerequisites (Ubuntu 22.04 / 24.04 LTS)

```bash
sudo apt update
sudo apt install -y python3 python3-pip python3-venv
```

### Setup Steps

1. Navigate into the `CyberShop` directory:
   ```bash
   cd CyberShop
   ```
2. Create and activate a Python virtual environment:
   ```bash
   python3 -m venv .venv
   source .venv/bin/activate
   ```
3. Install dependencies:
   ```bash
   pip install -r requirements.txt
   ```
4. Initialize the SQLite database with dummy seed data:
   ```bash
   python3 database/reset_db.py
   ```

---

## 5. How to Start and Stop the Application

### Option A: Threaded Flask Server (Quick Lab Mode)

```bash
source .venv/bin/activate
python3 -m backend.app
```

- Listens on `0.0.0.0:5000` with `threaded=True` to support multiple simultaneous connections.
- **Stop:** Press `Ctrl + C` in the terminal.

### Option B: Gunicorn Multi-Worker Server (Recommended for Concurrent Stress / Load Tests)

```bash
chmod +x run_ubuntu.sh
./run_ubuntu.sh
```

Or run manually:

```bash
source .venv/bin/activate
gunicorn --workers 4 --threads 4 --bind 0.0.0.0:5000 backend.app:app
```

- **Stop:** Press `Ctrl + C` (or run `pkill -f "gunicorn.*backend.app:app"`).

### Environment Variables (Optional)

| Variable | Default | Purpose |
| :--- | :--- | :--- |
| `CYBERSHOP_HOST` | `0.0.0.0` | Bind interface |
| `CYBERSHOP_PORT` | `5000` | Listening TCP port |
| `CYBERSHOP_DB_PATH` | `database/cybershop.db` | SQLite database file path |
| `CYBERSHOP_ACCESS_LOG` | `logs/access.log` | JSON-lines HTTP access log file |
| `CYBERSHOP_ENABLE_VULN_MODULES` | `true` | Enable/disable isolated Stage 2 `/vuln/*` endpoints |

---

## 6. Accessing CyberShop from Kali Linux

1. Find the Ubuntu VM's private lab IP address on Ubuntu:
   ```bash
   hostname -I
   ```
   Suppose the Ubuntu private IP is `192.168.56.101`.
2. Ensure Ubuntu's firewall allows port `5000` **only from your isolated lab subnet** (never from the public internet):
   ```bash
   sudo ufw allow from 192.168.56.0/24 to any port 5000 proto tcp
   ```
3. Access URLs:
   - **Local URL (on Ubuntu):** `http://127.0.0.1:5000`
   - **Network URL (from Kali Linux):** `http://<UBUNTU_PRIVATE_IP>:5000` (e.g. `http://192.168.56.101:5000`)

---

## 7. Seeded Dummy Accounts

> **Dummy Data Only:** All seeded accounts use fictional names and `@cybershop.local` addresses.

| Role | Username | Password |
| :--- | :--- | :--- |
| **Admin** | `admin_demo` | `AdminPass123!` |
| **Customer** | `alice_demo` | `DemoPass123!` |
| **Customer** | `bob_demo` | `DemoPass123!` |
| **Customer** | `charlie_demo` | `DemoPass123!` |

---

## 8. Intentionally Vulnerable Modules (Stage 2)

Core e-commerce endpoints (`/api/*`) remain hardened (parameterized SQLite queries, HTML escaping, Werkzeug salted hashes, signed HttpOnly cookies, and role/ownership checks). The six isolated testing modules under `/vuln/*` are viewable at `/labs` (and can be disabled anytime with `CYBERSHOP_ENABLE_VULN_MODULES=false`):

1. **SQL Injection Testing Module (`sqli`):** `GET /vuln/sqli/products?q=...`, `GET /vuln/sqli/order?id=...`
2. **Cross-Site Scripting Testing Module (`xss`):** `GET /vuln/xss/search?q=...`, `GET/POST /vuln/xss/guestbook`
3. **Authentication Weakness Testing Module (`auth`):** `POST /vuln/auth/login` (isolated weak dummy accounts: `lab_user1` / `123456`, `lab_user2` / `password`, `lab_admin` / `admin123`), `GET /vuln/auth/accounts`
4. **Broken Access Control Testing Module (`bac`):** `GET /vuln/bac/orders/<id>`, `GET /vuln/bac/users/<id>`, `GET /vuln/bac/admin-export`
5. **Session Management Testing Module (`session`):** `POST /vuln/session/issue`, `GET /vuln/session/whoami`
6. **Input Validation Testing Module (`validation`):** `POST /vuln/validation/quote`, `POST /vuln/validation/cart-preview`

See [documentation/VULNERABILITIES.md](documentation/VULNERABILITIES.md) for full details, Kali Linux test commands, and remediation guidance.

---

## 9. Testing Environment & Safety Precautions

- **Network Isolation:** Deploy CyberShop strictly inside a Host-Only, Internal Network, or isolated VirtualBox/VMware subnet. **Never expose this application to the public internet or untrusted LANs.**
- **Dummy Data Only:** Never enter real passwords, real emails, real addresses, or payment card numbers. CyberShop uses simulated checkout only.
- **No Dangerous Primitives:** No `os.system`, `subprocess` shell execution, arbitrary file read/write endpoints, or reverse shell code is permitted anywhere in the codebase.
- **Independent Packet Capture:** Run `tcpdump` or `CICFlowMeter` on the monitoring interface of your defender VM/host. Compare packet flow timestamps against `logs/access.log` (UTC ISO-8601 timestamps).

---

## 10. Database Reset Instructions

### Method 1: CLI Reset (Recommended between Kali test runs)

```bash
cd CyberShop
source .venv/bin/activate
python3 database/reset_db.py
```

To also clear `logs/access.log` at the same time:

```bash
python3 database/reset_db.py --clear-logs
```

### Method 2: Admin Dashboard UI

1. Sign in as `admin_demo` at `/login`.
2. Open `/admin`.
3. Click **Reset Dummy Database** and confirm.

---

## 11. Render Deployment (Browser-Based Testing Across Different Networks)

`render.yaml` and `Procfile` are included so you can deploy CyberShop as a free Web Service on [Render](https://render.com/) when testing from another device on a separate network:

1. Sign in to Render using your GitHub account.
2. Choose **New &rarr; Blueprint** (or **New &rarr; Web Service**) and select `karth01341-tech/CyberShop`.
3. Render automatically reads `render.yaml`:
   - **Build Command:** `pip install -r requirements.txt && python database/reset_db.py`
   - **Start Command:** `gunicorn --preload --workers 2 --threads 4 --bind 0.0.0.0:$PORT backend.app:app`
   - **Health Check:** `/api/health`
4. Open the generated `https://<service-name>.onrender.com` URL (and `/labs`) from your testing device's browser.
5. Keep `CYBERSHOP_ENABLE_VULN_MODULES=false` in Render Environment settings whenever you are not actively testing.
