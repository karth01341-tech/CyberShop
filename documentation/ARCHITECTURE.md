# CyberShop Architecture & Network Monitoring Guide

## 1. System Boundary

CyberShop operates strictly as the **HTTP target application** in a three-node controlled lab:

1. **Attacker / Test Client (Kali Linux VM):** Sends normal browsing traffic and controlled security test traffic over HTTP to `<UBUNTU_PRIVATE_IP>:5000`.
2. **Target Application (Ubuntu Linux VM — CyberShop):** Serves HTML pages and JSON REST API responses over standard HTTP/1.1 with concurrent worker/thread support.
3. **Network Defender (Separate System / Interface):** Captures raw packets (`pcap`), extracts bidirectional flow features (`CICFlowMeter`), runs the CICIDS2017 Decision Tree classifier, and computes SHAP feature attributions.

## 2. Server-Side Telemetry (`logs/access.log`)

Every HTTP request handled by Flask triggers `backend/access_logger.py`, appending one JSON object per line to `logs/access.log` and inserting a row into the SQLite `request_logs` table:

```json
{
  "timestamp": "2026-12-27T07:22:16.123456Z",
  "client_ip": "192.168.56.102",
  "method": "GET",
  "path": "/api/products",
  "query_string": "q=network",
  "status_code": 200,
  "latency_ms": 4.18,
  "user_agent": "Mozilla/5.0 ..."
}
```

These logs are strictly application-layer records of real incoming requests and are never mixed with packet-capture (`pcap`) files.

## 3. Core REST API Endpoints (Stage 1)

| Method | Path | Auth | Purpose |
| :--- | :--- | :--- | :--- |
| `GET` | `/api/health` | Public | Server & stage status |
| `GET` | `/api/products` | Public | List, search (`?q=`), filter (`?category=`), sort (`?sort=`) |
| `GET` | `/api/products/<id>` | Public | Product details, specs, and customer reviews |
| `POST` | `/api/products/<id>/reviews` | Customer/Admin | Submit product review and update average rating |
| `POST` | `/api/auth/register` | Public | Register a new dummy customer account |
| `POST` | `/api/auth/login` | Public | Authenticate dummy account and record `login_activity` |
| `POST` | `/api/auth/logout` | Public | Clear session |
| `GET` | `/api/auth/me` | Public | Return active session user or `null` |
| `GET` | `/api/profile` | Customer/Admin | Profile details + simulated order history |
| `PUT` | `/api/profile` | Customer/Admin | Update display name and bio |
| `GET` | `/api/cart` | Customer/Admin | Fetch shopping cart items and totals |
| `POST` | `/api/cart` | Customer/Admin | Add item to cart |
| `PUT` | `/api/cart/<product_id>` | Customer/Admin | Update item quantity |
| `DELETE` | `/api/cart/<product_id>` | Customer/Admin | Remove item from cart |
| `POST` | `/api/checkout` | Customer/Admin | Place simulated order (no payment gateway) |
| `GET` | `/api/feedback` | Public | List recent customer feedback |
| `POST` | `/api/feedback` | Public | Submit customer feedback |
| `GET` | `/api/admin/dashboard` | Admin only | Summary counts, recent requests, login activity, feedback |
| `POST` | `/api/admin/reset-db` | Admin only | Safe database reset to dummy seed state |
| `GET` | `/api/vuln/status` | Public | Stage 2 vulnerability module isolation status |
