"""SQLite connection helpers, initialization, and safe seed/reset utilities."""

from __future__ import annotations

from contextlib import contextmanager
from datetime import datetime, timezone
import hashlib
import json
from pathlib import Path
import sqlite3
from typing import Iterator

from werkzeug.security import generate_password_hash

from config.settings import DATABASE_PATH

SCHEMA_PATH = Path(__file__).resolve().parent / "schema.sql"


def utc_now_iso() -> str:
    """Return an ISO-8601 UTC timestamp string."""
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def get_connection(db_path: Path | None = None) -> sqlite3.Connection:
    """Open a SQLite connection configured for safe concurrent web requests."""
    target = Path(db_path or DATABASE_PATH)
    target.parent.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(str(target), timeout=15.0, check_same_thread=False)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA foreign_keys = ON;")
    conn.execute("PRAGMA journal_mode = WAL;")
    return conn


@contextmanager
def db_session(db_path: Path | None = None) -> Iterator[sqlite3.Connection]:
    """Context manager that commits on success and rolls back on exception."""
    conn = get_connection(db_path)
    try:
        yield conn
        conn.commit()
    except Exception:
        conn.rollback()
        raise
    finally:
        conn.close()


def init_db(db_path: Path | None = None) -> None:
    """Create tables if missing and seed initial dummy data if empty."""
    schema_sql = SCHEMA_PATH.read_text(encoding="utf-8")
    with db_session(db_path) as conn:
        conn.executescript(schema_sql)
        user_count = conn.execute("SELECT COUNT(*) FROM users").fetchone()[0]
        if user_count == 0:
            seed_dummy_data(conn)


def reset_db(db_path: Path | None = None) -> None:
    """Safely wipe and recreate the database with clean dummy seed data."""
    target = Path(db_path or DATABASE_PATH)
    if target.exists():
        # Close WAL sidecar files cleanly if present
        for suffix in ("", "-wal", "-shm"):
            candidate = Path(f"{target}{suffix}")
            if candidate.exists():
                candidate.unlink()
    init_db(target)


def seed_dummy_data(conn: sqlite3.Connection) -> None:
    """Populate database strictly with dummy accounts, products, and sample records."""
    now = utc_now_iso()

    dummy_users = [
        (
            "admin_demo",
            "admin_demo@cybershop.local",
            generate_password_hash("AdminPass123!"),
            "Lab Administrator (Dummy)",
            "admin",
            "Controlled cybersecurity testbed administrator account.",
            now,
        ),
        (
            "alice_demo",
            "alice_demo@cybershop.local",
            generate_password_hash("DemoPass123!"),
            "Alice Mercer (Dummy)",
            "customer",
            "Network researcher testing normal shopping flows.",
            now,
        ),
        (
            "bob_demo",
            "bob_demo@cybershop.local",
            generate_password_hash("DemoPass123!"),
            "Bob Vance (Dummy)",
            "customer",
            "Hardware enthusiast browsing lab gear.",
            now,
        ),
        (
            "charlie_demo",
            "charlie_demo@cybershop.local",
            generate_password_hash("DemoPass123!"),
            "Charlie Kent (Dummy)",
            "customer",
            "Student evaluating e-commerce testbed telemetry.",
            now,
        ),
    ]
    conn.executemany(
        """
        INSERT INTO users (username, email, password_hash, full_name, role, bio, created_at)
        VALUES (?, ?, ?, ?, ?, ?, ?)
        """,
        dummy_users,
    )

    dummy_products = [
        (
            "CS-NET-101",
            "NetTap Pro Dual-Port TAP",
            "Networking",
            149.00,
            18,
            "Passive 1Gbps Ethernet network TAP for non-intrusive packet capture.",
            "Designed for controlled lab traffic mirroring. Duplicates full-duplex traffic to a monitoring NIC without dropping packets or altering flow timing.",
            json.dumps({"Ports": "2x RJ45 Pass-through, 2x Monitor", "Speed": "10/100/1000 Mbps", "Power": "USB-C 5V"}),
            "network",
            4.8,
            now,
        ),
        (
            "CS-KEY-204",
            "SentinelKey FIDO2 USB-C",
            "Hardware Keys",
            59.00,
            42,
            "Hardware security key supporting WebAuthn, FIDO2, and U2F authentication.",
            "Compact anodized aluminum security token built for multi-factor authentication labs and workstation sign-in verification.",
            json.dumps({"Interface": "USB-C + NFC", "Protocols": "FIDO2, U2F, OATH-TOTP", "Rating": "IP68"}),
            "key",
            4.9,
            now,
        ),
        (
            "CS-NET-108",
            "PacketScope USB-C 2.5G NIC",
            "Networking",
            44.50,
            30,
            "Dedicated 2.5GbE USB-C adapter with hardware timestamping support.",
            "Ideal secondary capture interface for Ubuntu and Kali Linux virtual machines running tcpdump, Wireshark, or CICFlowMeter.",
            json.dumps({"Chipset": "RTL8156B", "Throughput": "2.5 Gbps", "OS Support": "Linux, Windows, macOS"}),
            "adapter",
            4.6,
            now,
        ),
        (
            "CS-WKS-301",
            "Aegis Mechanical TKL Keyboard",
            "Workstation Gear",
            129.00,
            14,
            "Tenkeyless tactile mechanical keyboard with programmable QMK firmware.",
            "Built on a CNC aluminum frame with hot-swappable tactile switches and open-source firmware for custom developer macros.",
            json.dumps({"Layout": "87-Key TKL", "Firmware": "QMK / VIA", "Connection": "Detachable USB-C"}),
            "keyboard",
            4.7,
            now,
        ),
        (
            "CS-LAB-402",
            "Faraday Shielded Pouch (Lab Edition)",
            "Lab Accessories",
            28.00,
            65,
            "RF-blocking storage sleeve for isolated mobile and NFC test devices.",
            "Multi-layer nickel-copper shielding blocks Wi-Fi, Bluetooth, cellular, and RFID signals during controlled offline device analysis.",
            json.dumps({"Attenuation": "> 75 dB", "Dimensions": "20 x 11 cm", "Closure": "Dual Magnetic Fold"}),
            "shield",
            4.5,
            now,
        ),
        (
            "CS-WKS-309",
            "Prism 4K USB-C Dock Hub",
            "Workstation Gear",
            89.00,
            22,
            "8-in-1 aluminum workstation dock with Gigabit Ethernet and 100W PD.",
            "Expands single-cable developer laptops with dual HDMI, Gigabit Ethernet, SD reader, and high-speed USB 3.2 ports.",
            json.dumps({"Power Delivery": "100W Pass-Through", "Ethernet": "1000 Mbps RJ45", "Video": "Dual 4K@60Hz"}),
            "hub",
            4.4,
            now,
        ),
        (
            "CS-KEY-211",
            "VaultDrive Hardware Encrypted 256GB",
            "Hardware Keys",
            115.00,
            11,
            "PIN-authenticated AES-256 XTS encrypted USB flash drive.",
            "Onboard keypad unlocks hardware-encrypted storage prior to host mounting, preventing software keylogger exposure.",
            json.dumps({"Capacity": "256 GB", "Encryption": "AES-256 XTS", "Interface": "USB 3.2 Gen 1"}),
            "drive",
            4.8,
            now,
        ),
        (
            "CS-LAB-410",
            "LogicProbe 16-Channel Analyzer",
            "Lab Accessories",
            79.00,
            9,
            "100 MHz 16-channel USB logic analyzer for UART, SPI, and I2C inspection.",
            "Inspect embedded protocol buses directly on Linux with PulseView/sigrok support for hardware security research.",
            json.dumps({"Channels": "16 Digital", "Sample Rate": "100 MS/s", "Protocols": "UART, SPI, I2C, CAN"}),
            "probe",
            4.7,
            now,
        ),
        (
            "CS-NET-115",
            "LabRouter Mini OpenWrt Node",
            "Networking",
            94.00,
            16,
            "Compact dual-band travel and lab router pre-flashed with OpenWrt.",
            "Pre-configured for isolated VLAN subnets, firewall rule testing, and controlled multi-host virtual lab topologies.",
            json.dumps({"LAN/WAN": "3x 1GbE", "OS": "OpenWrt 23.05", "Memory": "512 MB DDR4"}),
            "router",
            4.6,
            now,
        ),
        (
            "CS-WKS-318",
            "ZeroGlare Privacy Monitor Filter 15.6\"",
            "Workstation Gear",
            36.00,
            35,
            "Micro-louver privacy screen filter with anti-blue-light matte finish.",
            "Limits off-axis screen visibility beyond 30 degrees for shared lab environments and dual-sided matte/gloss installation.",
            json.dumps({"Size": "15.6-inch 16:9", "Viewing Angle": "60 deg total", "Mount": "Slide Tabs / Adhesive"}),
            "screen",
            4.3,
            now,
        ),
    ]
    conn.executemany(
        """
        INSERT INTO products (
            sku, name, category, price, stock, short_desc, description,
            specs_json, icon_key, rating_avg, created_at
        )
        VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
        """,
        dummy_products,
    )

    dummy_reviews = [
        (1, 2, "alice_demo", 5, "Clean packet mirroring on Ubuntu 24.04 with zero dropped frames during lab tests.", now),
        (1, 3, "bob_demo", 5, "Compact and works out of the box with standard NICs.", now),
        (2, 2, "alice_demo", 5, "Recognized immediately in Chromium and Firefox on Linux.", now),
        (4, 4, "charlie_demo", 4, "Solid aluminum build and very comfortable for long coding sessions.", now),
    ]
    conn.executemany(
        """
        INSERT INTO reviews (product_id, user_id, username, rating, comment, created_at)
        VALUES (?, ?, ?, ?, ?, ?)
        """,
        dummy_reviews,
    )

    dummy_orders = [
        (2, 208.00, "Confirmed (Simulated)", "Lab Bench A-12 (Dummy Address)", now),
        (3, 44.50, "Confirmed (Simulated)", "Lab Bench B-04 (Dummy Address)", now),
    ]
    conn.executemany(
        """
        INSERT INTO orders (user_id, total_amount, status, shipping_label, created_at)
        VALUES (?, ?, ?, ?, ?)
        """,
        dummy_orders,
    )

    dummy_order_items = [
        (1, 1, 1, 149.00),
        (1, 2, 1, 59.00),
        (2, 3, 1, 44.50),
    ]
    conn.executemany(
        """
        INSERT INTO order_items (order_id, product_id, quantity, unit_price)
        VALUES (?, ?, ?, ?)
        """,
        dummy_order_items,
    )

    dummy_feedback = [
        (
            2,
            "Alice Mercer (Dummy)",
            "alice_demo@cybershop.local",
            "Catalog Search Speed",
            "Category filtering and product detail pages load quickly over the lab LAN.",
            now,
        ),
        (
            3,
            "Bob Vance (Dummy)",
            "bob_demo@cybershop.local",
            "Lab Gear Request",
            "Please add a USB-C serial console cable to the Lab Accessories category.",
            now,
        ),
    ]
    conn.executemany(
        """
        INSERT INTO feedback (user_id, name, email, subject, message, created_at)
        VALUES (?, ?, ?, ?, ?, ?)
        """,
        dummy_feedback,
    )

    dummy_xss_notes = [
        ("alice_demo", "Baseline lab note: testing isolated guestbook rendering.", now),
        ("bob_demo", "Reminder: reset database between Kali XSS test runs.", now),
    ]
    conn.executemany(
        """
        INSERT INTO vuln_xss_notes (author, note, created_at)
        VALUES (?, ?, ?)
        """,
        dummy_xss_notes,
    )

    # Isolated dummy accounts with weak unsalted MD5 hashes strictly for Stage 2 auth module
    dummy_vuln_accounts = [
        (
            "lab_user1",
            hashlib.md5(b"123456").hexdigest(),
            "customer",
            "lab_user1@cybershop.local",
        ),
        (
            "lab_user2",
            hashlib.md5(b"password").hexdigest(),
            "customer",
            "lab_user2@cybershop.local",
        ),
        (
            "lab_admin",
            hashlib.md5(b"admin123").hexdigest(),
            "admin",
            "lab_admin@cybershop.local",
        ),
    ]
    conn.executemany(
        """
        INSERT INTO vuln_lab_accounts (username, password_md5, role, email)
        VALUES (?, ?, ?, ?)
        """,
        dummy_vuln_accounts,
    )
