import streamlit as st
import streamlit.components.v1 as components
import sqlite3
import hashlib
import secrets
import html
import random
import json
import re
import base64
import imaplib
import email
from email.header import decode_header
from datetime import datetime, timedelta
import pandas as pd

# ==============================================================================
# PAGE CONFIGURATION (Must be first Streamlit call)
# ==============================================================================
st.set_page_config(
    page_title="OmniPack AI | Multi-Channel Order Sync, Gmail Parser & Voice Robot",
    page_icon="🤖",
    layout="wide",
    initial_sidebar_state="expanded",
)

DB_PATH = "omnipack_ai.db"


# ==============================================================================
# SAFE HTML RENDERER (Prevents Markdown 4-Space Code-Block Bug Completely)
# ==============================================================================
def render_html(raw_html: str):
    cleaned = "\n".join(line.strip() for line in raw_html.splitlines() if line.strip())
    st.markdown(cleaned, unsafe_allow_html=True)


# ==============================================================================
# SECURITY, PASSWORD HASHING & PERSISTENT SESSION UTILITIES
# ==============================================================================
def hash_password(password: str, salt: str = None) -> tuple[str, str]:
    if salt is None:
        salt = secrets.token_hex(16)
    pwd_hash = hashlib.pbkdf2_hmac(
        "sha256",
        password.encode("utf-8"),
        salt.encode("utf-8"),
        120_000,
    ).hex()
    return pwd_hash, salt


def verify_password(password: str, stored_hash: str, salt: str) -> bool:
    check_hash, _ = hash_password(password, salt)
    return secrets.compare_digest(check_hash, stored_hash)


def password_strength(password: str) -> tuple[str, str]:
    score = 0
    if len(password) >= 8:
        score += 1
    if any(c.isupper() for c in password):
        score += 1
    if any(c.isdigit() for c in password):
        score += 1
    if any(c in "!@#$%^&*()-_=+[]{}|;:,.<>?/" for c in password):
        score += 1
    if score <= 1:
        return "Weak", "#DC2626"
    if score <= 3:
        return "Medium", "#2563EB"
    return "Strong", "#059669"


def create_persistent_session(user_dict: dict):
    token = secrets.token_urlsafe(32)
    with sqlite3.connect(DB_PATH, timeout=30.0) as conn:
        conn.execute(
            "INSERT OR REPLACE INTO sessions (token, user_id, created_at) VALUES (?, ?, ?)",
            (token, user_dict["id"], datetime.now().strftime("%Y-%m-%d %H:%M:%S")),
        )
        conn.commit()
    st.session_state["user"] = user_dict
    st.session_state["session_token"] = token
    try:
        st.query_params["session"] = token
    except Exception:
        pass


def restore_persistent_session():
    if "user" in st.session_state:
        return
    token = None
    try:
        token = st.query_params.get("session")
    except Exception:
        token = None
    if not token:
        return
    with sqlite3.connect(DB_PATH, timeout=30.0) as conn:
        cur = conn.cursor()
        cur.execute(
            """
            SELECT u.id, u.full_name, u.store_name, u.email, u.auth_provider
            FROM sessions s
            JOIN users u ON s.user_id = u.id
            WHERE s.token = ?
            """,
            (token,),
        )
        row = cur.fetchone()
    if row:
        st.session_state["user"] = {
            "id": row[0],
            "full_name": row[1],
            "store_name": row[2],
            "email": row[3],
            "auth_provider": row[4] or "email",
        }
        st.session_state["session_token"] = token


def logout_persistent_session():
    token = st.session_state.get("session_token")
    if not token:
        try:
            token = st.query_params.get("session")
        except Exception:
            token = None
    if token:
        with sqlite3.connect(DB_PATH, timeout=30.0) as conn:
            conn.execute("DELETE FROM sessions WHERE token = ?", (token,))
            conn.commit()
    try:
        st.query_params.clear()
    except Exception:
        pass
    st.session_state.pop("user", None)
    st.session_state.pop("session_token", None)


# ==============================================================================
# DATABASE INITIALIZATION & SEED DATA (Race-Condition & Integrity-Error Safe)
# ==============================================================================
@st.cache_resource
def init_db() -> bool:
    conn = sqlite3.connect(DB_PATH, timeout=30.0)
    try:
        cur = conn.cursor()
        cur.execute("PRAGMA journal_mode=WAL;")
        cur.execute("BEGIN IMMEDIATE;")

        cur.execute("""
            CREATE TABLE IF NOT EXISTS users (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                full_name TEXT NOT NULL,
                store_name TEXT NOT NULL,
                email TEXT UNIQUE NOT NULL,
                pwd_hash TEXT NOT NULL,
                salt TEXT NOT NULL,
                auth_provider TEXT DEFAULT 'email',
                created_at TEXT NOT NULL
            )
        """)

        cur.execute("PRAGMA table_info(users)")
        cols = [r[1] for r in cur.fetchall()]
        if "auth_provider" not in cols:
            cur.execute("ALTER TABLE users ADD COLUMN auth_provider TEXT DEFAULT 'email'")

        cur.execute("""
            CREATE TABLE IF NOT EXISTS sessions (
                token TEXT PRIMARY KEY,
                user_id INTEGER NOT NULL,
                created_at TEXT NOT NULL
            )
        """)

        cur.execute("""
            CREATE TABLE IF NOT EXISTS orders (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                order_id TEXT UNIQUE NOT NULL,
                awb_number TEXT NOT NULL,
                platform TEXT NOT NULL,
                sku TEXT NOT NULL,
                product_name TEXT NOT NULL,
                variant TEXT NOT NULL,
                icon_type TEXT NOT NULL,
                qty INTEGER NOT NULL,
                customer_name TEXT NOT NULL,
                city TEXT NOT NULL,
                pincode TEXT NOT NULL,
                payment_mode TEXT NOT NULL,
                selling_price REAL NOT NULL,
                product_cost REAL NOT NULL,
                packaging_cost REAL NOT NULL,
                platform_fee REAL NOT NULL,
                gst_amount REAL NOT NULL,
                rto_risk TEXT NOT NULL,
                status TEXT NOT NULL,
                packed_by TEXT NOT NULL,
                proof_recorded INTEGER DEFAULT 0,
                created_at TEXT NOT NULL
            )
        """)

        cur.execute("""
            CREATE TABLE IF NOT EXISTS inventory (
                sku TEXT PRIMARY KEY,
                product_name TEXT NOT NULL,
                variant TEXT NOT NULL,
                icon_type TEXT NOT NULL,
                stock_qty INTEGER NOT NULL,
                unit_cost REAL NOT NULL,
                selling_price REAL NOT NULL,
                amazon_active INTEGER DEFAULT 1,
                flipkart_active INTEGER DEFAULT 1,
                meesho_active INTEGER DEFAULT 1,
                web_active INTEGER DEFAULT 1,
                last_synced TEXT NOT NULL
            )
        """)

        cur.execute("""
            CREATE TABLE IF NOT EXISTS devices (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                device_name TEXT NOT NULL,
                role TEXT NOT NULL,
                phone_model TEXT NOT NULL,
                status TEXT NOT NULL,
                last_ping TEXT NOT NULL
            )
        """)

        cur.execute("""
            CREATE TABLE IF NOT EXISTS proof_logs (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                order_id TEXT NOT NULL,
                awb_number TEXT NOT NULL,
                proof_type TEXT NOT NULL,
                file_name TEXT NOT NULL,
                recorded_by TEXT NOT NULL,
                notes TEXT,
                timestamp TEXT NOT NULL
            )
        """)

        p_hash, p_salt = hash_password("Pack@2026")
        cur.execute(
            """
            INSERT OR IGNORE INTO users (full_name, store_name, email, pwd_hash, salt, auth_provider, created_at)
            VALUES (?, ?, ?, ?, ?, ?, ?)
            """,
            (
                "Satyam Retail Hub",
                "OmniStore Direct",
                "seller@omnipack.ai",
                p_hash,
                p_salt,
                "email",
                datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
            ),
        )

        now_str = datetime.now().strftime("%Y-%m-%d %H:%M")
        seed_inv = [
            ("SKU-LED-300", "Warm White Curtain String LED Lights (3x3m)", "Warm White • 8 Modes", "led", 24, 165.0, 449.0, 1, 1, 1, 1, now_str),
            ("SKU-PLT-012", "Artificial Areca Palm Indoor Plant with Pot", "Green • 2.5 Feet", "plant", 4, 210.0, 599.0, 1, 1, 1, 1, now_str),
            ("SKU-JKT-804", "Men Quilted Windproof Bomber Winter Jacket", "Royal Navy • Size L", "jacket", 15, 420.0, 999.0, 1, 1, 1, 1, now_str),
            ("SKU-KID-209", "Kids Fleece Hooded Sweatshirt & Jogger Set", "Navy Blue • 5-6 Yrs", "kids", 9, 260.0, 649.0, 1, 1, 1, 1, now_str),
        ]
        cur.executemany(
            "INSERT OR IGNORE INTO inventory VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
            seed_inv,
        )

        base_time = datetime.now()
        seed_orders = [
            (
                "MSH-90481", "DLV88492011IN", "Meesho", "SKU-LED-300",
                "Warm White Curtain String LED Lights (3x3m)", "Warm White • 8 Modes", "led",
                1, "Aarav Sharma", "Bengaluru, KA", "560034", "Prepaid",
                449.0, 165.0, 18.0, 42.0, 38.0, "Low", "New Alert", "Unassigned", 0,
                (base_time - timedelta(minutes=6)).strftime("%Y-%m-%d %H:%M"),
            ),
            (
                "AMZ-408-7721", "AMZ99201458IN", "Amazon", "SKU-JKT-804",
                "Men Quilted Windproof Bomber Winter Jacket", "Royal Navy • Size L", "jacket",
                1, "Rohan Verma", "New Delhi, DL", "110024", "Prepaid",
                999.0, 420.0, 25.0, 145.0, 85.0, "Low", "New Alert", "Unassigned", 0,
                (base_time - timedelta(minutes=14)).strftime("%Y-%m-%d %H:%M"),
            ),
            (
                "FLK-OD33192", "FMP77301928IN", "Flipkart", "SKU-PLT-012",
                "Artificial Areca Palm Indoor Plant with Pot", "Green • 2.5 Feet", "plant",
                1, "Priya Nair", "Pune, MH", "411001", "COD",
                599.0, 210.0, 22.0, 78.0, 51.0, "Medium", "Packed", "Phone #2 (Packing Desk)", 1,
                (base_time - timedelta(minutes=38)).strftime("%Y-%m-%d %H:%M"),
            ),
            (
                "WEB-10294", "XPR66109482IN", "D2C Website", "SKU-KID-209",
                "Kids Fleece Hooded Sweatshirt & Jogger Set", "Navy Blue • 5-6 Yrs", "kids",
                2, "Karan Mehta", "Jaipur, RJ", "302017", "COD",
                1298.0, 520.0, 25.0, 35.0, 110.0, "High RTO", "New Alert", "Unassigned", 0,
                (base_time - timedelta(minutes=2)).strftime("%Y-%m-%d %H:%M"),
            ),
            (
                "MSH-90475", "SHP55102938IN", "Meesho", "SKU-LED-300",
                "Warm White Curtain String LED Lights (3x3m)", "Warm White • 8 Modes", "led",
                2, "Sneha Gupta", "Lucknow, UP", "226010", "Prepaid",
                898.0, 330.0, 20.0, 75.0, 76.0, "Low", "Dispatched", "Phone #3 (Dispatch)", 1,
                (base_time - timedelta(hours=2)).strftime("%Y-%m-%d %H:%M"),
            ),
        ]
        cur.executemany(
            """
            INSERT OR IGNORE INTO orders (
                order_id, awb_number, platform, sku, product_name, variant, icon_type,
                qty, customer_name, city, pincode, payment_mode, selling_price,
                product_cost, packaging_cost, platform_fee, gst_amount, rto_risk,
                status, packed_by, proof_recorded, created_at
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            seed_orders,
        )

        cur.execute("SELECT COUNT(*) FROM devices")
        if cur.fetchone()[0] == 0:
            time_str = datetime.now().strftime("%H:%M:%S")
            seed_devices = [
                ("Phone #1 • Owner Master", "Admin & Profit Alerts", "Android 15 • 5G", "Online", time_str),
                ("Phone #2 • Packing Desk", "Photo Card & Slip Print", "Android 14 • Wi-Fi", "Online", time_str),
                ("Phone #3 • Dispatch Gate", "Barcode Scan & Handover", "Android 14 • 5G", "Online", time_str),
            ]
            cur.executemany(
                "INSERT INTO devices (device_name, role, phone_model, status, last_ping) VALUES (?, ?, ?, ?, ?)",
                seed_devices,
            )

        conn.commit()
    finally:
        conn.close()
    return True


# ==============================================================================
# GMAIL ORDER EMAIL PARSER ENGINE (IMAP INBOX + RAW EMAIL AUTO-EXTRACTOR)
# ==============================================================================
def parse_order_email_text(raw_text: str, sender_hint: str = "") -> dict:
    combined = f"{sender_hint}\n{raw_text}"
    low = combined.lower()

    if "meesho" in low or "msh-" in low:
        platform = "Meesho"
        prefix = "MSH"
    elif "amazon" in low or "amz-" in low or "408-" in low:
        platform = "Amazon"
        prefix = "AMZ"
    elif "flipkart" in low or "flk-" in low or "od3" in low:
        platform = "Flipkart"
        prefix = "FLK"
    else:
        platform = "D2C Website"
        prefix = "WEB"

    oid_match = re.search(
        r"(?:order\s*(?:id|no|number|#)?\s*[:#-]?\s*)([A-Z0-9-]{6,22})",
        combined,
        re.IGNORECASE,
    )
    order_id = oid_match.group(1).upper() if oid_match else f"{prefix}-{random.randint(10000, 99999)}"

    awb_match = re.search(
        r"(?:awb|tracking|waybill)\s*(?:no|number|id|#)?\s*[:#-]?\s*([A-Z0-9]{8,20})",
        combined,
        re.IGNORECASE,
    )
    awb_number = awb_match.group(1).upper() if awb_match else f"AWB{random.randint(10000000, 99999999)}IN"

    qty_match = re.search(r"(?:qty|quantity|units?)\s*[:=-]?\s*(\d+)", combined, re.IGNORECASE)
    qty = int(qty_match.group(1)) if qty_match else 1
    qty = max(1, min(qty, 50))

    price_match = re.search(r"(?:₹|rs\.?|inr|amount|total|price)\s*[:=-]?\s*([0-9,]+(?:\.\d{1,2})?)", combined, re.IGNORECASE)
    extracted_price = float(price_match.group(1).replace(",", "")) if price_match else 0.0

    pin_match = re.search(r"\b([1-9][0-9]{5})\b", combined)
    pincode = pin_match.group(1) if pin_match else "834001"

    cust_match = re.search(r"(?:customer|buyer|ship\s*to|name)\s*[:=-]\s*([A-Za-z ]{3,32})", combined, re.IGNORECASE)
    customer_name = cust_match.group(1).strip().title() if cust_match else "Online Buyer"

    city_match = re.search(r"(?:city|location|address)\s*[:=-]\s*([A-Za-z ,]{3,32})", combined, re.IGNORECASE)
    city = city_match.group(1).strip().title() if city_match else "Ranchi, JH"

    payment_mode = "COD" if re.search(r"\b(cod|cash on delivery)\b", low) else "Prepaid"
    rto_risk = "High RTO" if (payment_mode == "COD" and platform == "D2C Website") else ("Medium" if payment_mode == "COD" else "Low")

    with sqlite3.connect(DB_PATH, timeout=30.0) as conn:
        inv_df = pd.read_sql_query("SELECT * FROM inventory", conn)

    matched_row = None
    if not inv_df.empty:
        for _, r in inv_df.iterrows():
            if r["sku"].lower() in low:
                matched_row = r
                break
        if matched_row is None:
            for _, r in inv_df.iterrows():
                words = [w for w in r["product_name"].lower().split() if len(w) > 3]
                if any(w in low for w in words):
                    matched_row = r
                    break
        if matched_row is None:
            matched_row = inv_df.iloc[0]

    if matched_row is not None:
        sku = matched_row["sku"]
        product_name = matched_row["product_name"]
        variant = matched_row["variant"]
        icon_type = matched_row["icon_type"]
        unit_cost = float(matched_row["unit_cost"])
        default_sell = float(matched_row["selling_price"]) * qty
    else:
        sku = "SKU-GEN-101"
        product_name = "E-Commerce Catalog Item"
        variant = "Standard"
        icon_type = "led"
        unit_cost = 200.0
        default_sell = 499.0 * qty

    selling_price = extracted_price if extracted_price > 0 else default_sell
    product_cost = round(unit_cost * qty, 2)
    packaging_cost = 20.0
    platform_fee = round(selling_price * (0.09 if platform == "Meesho" else 0.14 if platform in ("Amazon", "Flipkart") else 0.03), 2)
    gst_amount = round(selling_price * 0.085, 2)

    return {
        "order_id": order_id,
        "awb_number": awb_number,
        "platform": platform,
        "sku": sku,
        "product_name": product_name,
        "variant": variant,
        "icon_type": icon_type,
        "qty": qty,
        "customer_name": customer_name,
        "city": city,
        "pincode": pincode,
        "payment_mode": payment_mode,
        "selling_price": selling_price,
        "product_cost": product_cost,
        "packaging_cost": packaging_cost,
        "platform_fee": platform_fee,
        "gst_amount": gst_amount,
        "rto_risk": rto_risk,
    }


def save_parsed_order_to_db(parsed: dict) -> bool:
    with sqlite3.connect(DB_PATH, timeout=30.0) as conn:
        cur = conn.cursor()
        cur.execute("SELECT 1 FROM orders WHERE order_id = ?", (parsed["order_id"],))
        if cur.fetchone():
            return False
        cur.execute(
            """
            INSERT INTO orders (
                order_id, awb_number, platform, sku, product_name, variant, icon_type,
                qty, customer_name, city, pincode, payment_mode, selling_price,
                product_cost, packaging_cost, platform_fee, gst_amount, rto_risk,
                status, packed_by, proof_recorded, created_at
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                parsed["order_id"], parsed["awb_number"], parsed["platform"], parsed["sku"],
                parsed["product_name"], parsed["variant"], parsed["icon_type"],
                parsed["qty"], parsed["customer_name"], parsed["city"], parsed["pincode"],
                parsed["payment_mode"], parsed["selling_price"], parsed["product_cost"],
                parsed["packaging_cost"], parsed["platform_fee"], parsed["gst_amount"],
                parsed["rto_risk"], "New Alert", "Gmail Parser Auto-Sync", 0,
                datetime.now().strftime("%Y-%m-%d %H:%M"),
            ),
        )
        cur.execute(
            "UPDATE inventory SET stock_qty = MAX(0, stock_qty - ?), last_synced = ? WHERE sku = ?",
            (parsed["qty"], datetime.now().strftime("%Y-%m-%d %H:%M"), parsed["sku"]),
        )
        conn.commit()
    return True


def fetch_real_gmail_orders(gmail_user: str, app_password: str, max_emails: int = 15) -> tuple[int, str]:
    imported_count = 0
    try:
        mail = imaplib.IMAP4_SSL("imap.gmail.com", 993)
        mail.login(gmail_user.strip(), app_password.strip().replace(" ", ""))
        mail.select("inbox")

        status, messages = mail.search(None, "ALL")
        if status != "OK" or not messages[0]:
            mail.logout()
            return 0, "Inbox connected, but no messages found."

        mail_ids = messages[0].split()[-max_emails:]
        for mid in reversed(mail_ids):
            res, msg_data = mail.fetch(mid, "(RFC822)")
            if res != "OK":
                continue
            for response_part in msg_data:
                if isinstance(response_part, tuple):
                    msg = email.message_from_bytes(response_part[1])
                    raw_subj = msg.get("Subject", "")
                    decoded_parts = decode_header(raw_subj)
                    subject = ""
                    for part, enc in decoded_parts:
                        if isinstance(part, bytes):
                            subject += part.decode(enc or "utf-8", errors="ignore")
                        else:
                            subject += str(part)
                    sender = str(msg.get("From", ""))

                    check_header = f"{sender} {subject}".lower()
                    if any(k in check_header for k in ["amazon", "flipkart", "meesho", "order", "ship", "dispatch"]):
                        body_text = ""
                        if msg.is_multipart():
                            for part in msg.walk():
                                if part.get_content_type() == "text/plain":
                                    payload = part.get_payload(decode=True)
                                    if payload:
                                        body_text += payload.decode("utf-8", errors="ignore")
                        else:
                            payload = msg.get_payload(decode=True)
                            if payload:
                                body_text = payload.decode("utf-8", errors="ignore")

                        parsed = parse_order_email_text(f"{subject}\n{body_text}", sender)
                        if save_parsed_order_to_db(parsed):
                            imported_count += 1

        mail.logout()
        return imported_count, f"Successfully scanned Gmail & imported {imported_count} new order(s)!"
    except imaplib.IMAP4.error:
        return 0, "Gmail authentication failed. Please verify your 16-digit Google App Password."
    except Exception as ex:
        return 0, f"Connection notice: {ex}"


# ==============================================================================
# ROYAL SAPPHIRE 3D LOGO, 3D GLOSSY WHITE-CYAN ROBOT & PRODUCT CARDS
# ==============================================================================
def get_3d_logo_svg(size: int = 76) -> str:
    return (
        f'<svg width="{size}" height="{size}" viewBox="0 0 110 110" fill="none" xmlns="http://www.w3.org/2000/svg">'
        '<defs>'
        '<linearGradient id="rbTop" x1="15" y1="10" x2="95" y2="50" gradientUnits="userSpaceOnUse">'
        '<stop offset="0%" stop-color="#60A5FA"/><stop offset="55%" stop-color="#2563EB"/><stop offset="100%" stop-color="#1D4ED8"/>'
        '</linearGradient>'
        '<linearGradient id="rbLeft" x1="15" y1="34" x2="55" y2="98" gradientUnits="userSpaceOnUse">'
        '<stop offset="0%" stop-color="#4F46E5"/><stop offset="100%" stop-color="#1E1B4B"/>'
        '</linearGradient>'
        '<linearGradient id="rbRight" x1="55" y1="34" x2="95" y2="98" gradientUnits="userSpaceOnUse">'
        '<stop offset="0%" stop-color="#38BDF8"/><stop offset="100%" stop-color="#0284C7"/>'
        '</linearGradient>'
        '<linearGradient id="rbCheck" x1="66" y1="64" x2="104" y2="102" gradientUnits="userSpaceOnUse">'
        '<stop offset="0%" stop-color="#10B981"/><stop offset="100%" stop-color="#059669"/>'
        '</linearGradient>'
        '</defs>'
        '<circle cx="55" cy="55" r="51" fill="#EFF6FF" stroke="#2563EB" stroke-width="2.5"/>'
        '<polygon points="55,15 91,34 55,53 19,34" fill="url(#rbTop)" stroke="#FFFFFF" stroke-width="1.5"/>'
        '<polygon points="19,34 55,53 55,93 19,74" fill="url(#rbLeft)" stroke="#93C5FD" stroke-width="1.2"/>'
        '<polygon points="91,34 55,53 55,93 91,74" fill="url(#rbRight)" stroke="#E0F2FE" stroke-width="1.2"/>'
        '<polygon points="36,24 74,44 67,48 29,28" fill="rgba(255,255,255,0.75)"/>'
        '<circle cx="84" cy="82" r="18" fill="url(#rbCheck)" stroke="#FFFFFF" stroke-width="3.5"/>'
        '<path d="M76 82L82 88L93 76" stroke="#FFFFFF" stroke-width="3.6" stroke-linecap="round" stroke-linejoin="round"/>'
        '</svg>'
    )


def get_glossy_3d_robot_svg(size: int = 64) -> str:
    """Glossy 3D White & Sky-Blue Floating Robot matching user's reference image."""
    return (
        f'<svg class="bot-float-anim" width="{size}" height="{size}" viewBox="0 0 120 124" fill="none" xmlns="http://www.w3.org/2000/svg">'
        '<defs>'
        '<radialGradient id="whiteSphere" cx="40%" cy="30%" r="65%">'
        '<stop offset="0%" stop-color="#FFFFFF"/>'
        '<stop offset="68%" stop-color="#E2E8F0"/>'
        '<stop offset="100%" stop-color="#94A3B8"/>'
        '</radialGradient>'
        '<linearGradient id="earPod" x1="0" y1="0" x2="1" y2="1">'
        '<stop offset="0%" stop-color="#93C5FD"/>'
        '<stop offset="100%" stop-color="#3B82F6"/>'
        '</linearGradient>'
        '<radialGradient id="visorScreen" cx="50%" cy="35%" r="65%">'
        '<stop offset="0%" stop-color="#1E3A5F"/>'
        '<stop offset="100%" stop-color="#09111E"/>'
        '</radialGradient>'
        '</defs>'
        '<!-- Side Ear Pods -->'
        '<rect x="16" y="34" width="12" height="24" rx="6" fill="url(#earPod)" stroke="#60A5FA" stroke-width="1.2"/>'
        '<rect x="92" y="34" width="12" height="24" rx="6" fill="url(#earPod)" stroke="#60A5FA" stroke-width="1.2"/>'
        '<!-- Glossy Spherical Head -->'
        '<rect x="23" y="14" width="74" height="58" rx="28" fill="url(#whiteSphere)" stroke="#CBD5E1" stroke-width="1.5"/>'
        '<!-- Dark Navy Visor -->'
        '<rect x="32" y="25" width="56" height="36" rx="15" fill="url(#visorScreen)" stroke="#38BDF8" stroke-width="1.6"/>'
        '<!-- Glowing Cyan Eyes -->'
        '<g class="bot-eye-blink">'
        '<circle cx="46" cy="42" r="5" fill="#22D3EE"/>'
        '<circle cx="74" cy="42" r="5" fill="#22D3EE"/>'
        '</g>'
        '<!-- Glowing Cyan Smile -->'
        '<path d="M53 50 Q60 56 67 50" stroke="#22D3EE" stroke-width="3" stroke-linecap="round" fill="none"/>'
        '<!-- Glowing Neck Collar Ring -->'
        '<ellipse cx="60" cy="73" rx="18" ry="4.5" fill="#38BDF8"/>'
        '<!-- Left Arm -->'
        '<path d="M35 79 C22 82, 18 95, 24 100 C29 103, 35 95, 38 88" fill="url(#whiteSphere)" stroke="#CBD5E1" stroke-width="1.2"/>'
        '<!-- Right Waving Arm -->'
        '<g class="bot-wave-arm">'
        '<path d="M84 82 C95 76, 102 64, 96 59 C91 56, 85 65, 81 74" fill="url(#whiteSphere)" stroke="#CBD5E1" stroke-width="1.2"/>'
        '</g>'
        '<!-- Rounded Chubby Body & Stubby Feet -->'
        '<path d="M37 75 C37 71, 83 71, 83 75 L84 96 C84 105, 76 114, 71 114 C67 114, 65 107, 62 107 L58 107 C55 107, 53 114, 49 114 C44 114, 36 105, 36 96 Z" fill="url(#whiteSphere)" stroke="#CBD5E1" stroke-width="1.5"/>'
        '</svg>'
    )


def get_product_card_visual(icon_type: str, tag_text: str = "Verified SKU") -> str:
    if icon_type == "led":
        svg = (
            '<svg width="78" height="78" viewBox="0 0 80 80" xmlns="http://www.w3.org/2000/svg">'
            '<rect width="80" height="80" rx="14" fill="#EEF2FF"/>'
            '<line x1="12" y1="16" x2="68" y2="16" stroke="#4F46E5" stroke-width="3"/>'
            '<line x1="22" y1="16" x2="22" y2="56" stroke="#2563EB" stroke-width="2" stroke-dasharray="3 2"/>'
            '<line x1="40" y1="16" x2="40" y2="64" stroke="#F59E0B" stroke-width="2" stroke-dasharray="3 2"/>'
            '<line x1="58" y1="16" x2="58" y2="52" stroke="#2563EB" stroke-width="2" stroke-dasharray="3 2"/>'
            '<circle cx="22" cy="58" r="6" fill="#F59E0B"/>'
            '<circle cx="40" cy="66" r="6.5" fill="#FBBF24"/>'
            '<circle cx="58" cy="54" r="6" fill="#F59E0B"/>'
            '</svg>'
        )
    elif icon_type == "plant":
        svg = (
            '<svg width="78" height="78" viewBox="0 0 80 80" xmlns="http://www.w3.org/2000/svg">'
            '<rect width="80" height="80" rx="14" fill="#ECFDF5"/>'
            '<polygon points="27,48 53,48 48,70 32,70" fill="#1E293B"/>'
            '<path d="M40 48 C28 36, 18 32, 16 20 C28 24, 36 34, 40 48Z" fill="#10B981"/>'
            '<path d="M40 48 C52 36, 62 32, 64 20 C52 24, 44 34, 40 48Z" fill="#059669"/>'
            '<path d="M40 48 C36 30, 38 18, 40 12 C42 18, 44 30, 40 48Z" fill="#34D399"/>'
            '</svg>'
        )
    elif icon_type == "jacket":
        svg = (
            '<svg width="78" height="78" viewBox="0 0 80 80" xmlns="http://www.w3.org/2000/svg">'
            '<rect width="80" height="80" rx="14" fill="#EFF6FF"/>'
            '<path d="M26 20 L34 15 L46 15 L54 20 L65 34 L57 42 L52 35 L52 64 L28 64 L28 35 L23 42 L15 34 Z" fill="#2563EB"/>'
            '<line x1="40" y1="16" x2="40" y2="64" stroke="#FFFFFF" stroke-width="2.5"/>'
            '<line x1="29" y1="32" x2="51" y2="32" stroke="#93C5FD" stroke-width="2"/>'
            '<line x1="29" y1="46" x2="51" y2="46" stroke="#93C5FD" stroke-width="2"/>'
            '</svg>'
        )
    else:
        svg = (
            '<svg width="78" height="78" viewBox="0 0 80 80" xmlns="http://www.w3.org/2000/svg">'
            '<rect width="80" height="80" rx="14" fill="#F0F9FF"/>'
            '<path d="M26 22 L40 16 L54 22 L60 34 L52 38 L49 32 L49 62 L31 62 L31 32 L28 38 L20 34 Z" fill="#1E3A8A"/>'
            '<circle cx="40" cy="36" r="7" fill="#FFFFFF"/>'
            '</svg>'
        )
    return (
        '<div style="position:relative;background:#F8FAFC;border:1.5px solid #CBD5E1;border-radius:16px;padding:8px;text-align:center;min-width:98px;">'
        f'<div style="background:#2563EB;color:#FFFFFF;font-size:0.65rem;font-weight:900;padding:2px 8px;border-radius:999px;margin-bottom:5px;display:inline-block;">{html.escape(tag_text)}</div>'
        f'<div>{svg}</div>'
        '</div>'
    )


def generate_4x6_slip_html(orders_list: list[dict], store_name: str) -> str:
    labels_html = []
    for o in orders_list:
        labels_html.append(f"""
        <div class="label-sheet">
          <div class="top-row">
            <div>
              <div class="platform-tag">{html.escape(o['platform'].upper())} EXPRESS</div>
              <div class="small-txt">OmniPack AI Verified Thermal Label</div>
            </div>
            <div class="pay-box">{html.escape(o['payment_mode'].upper())}<br><span>INR {o['selling_price']:.0f}</span></div>
          </div>
          <div class="barcode-box">
            <div class="bars">|||| ||| || |||| | ||| |||| || ||| ||||</div>
            <div class="awb">AWB: {html.escape(o['awb_number'])}</div>
          </div>
          <div class="addr-box">
            <div class="lbl">SHIP TO:</div>
            <div class="cust">{html.escape(o['customer_name'])}</div>
            <div>{html.escape(o['city'])} - <strong>{html.escape(o['pincode'])}</strong></div>
          </div>
          <div class="sku-box">
            <table>
              <tr><th>SKU</th><th>ITEM & VARIANT</th><th>QTY</th></tr>
              <tr>
                <td><strong>{html.escape(o['sku'])}</strong></td>
                <td>{html.escape(o['product_name'])}<br><small>{html.escape(o['variant'])}</small></td>
                <td style="font-size:18px;font-weight:900;text-align:center;">{o['qty']}</td>
              </tr>
            </table>
          </div>
          <div class="footer-row">
            <div><strong>Order ID:</strong> {html.escape(o['order_id'])}</div>
            <div><strong>Seller:</strong> {html.escape(store_name)}</div>
          </div>
        </div>
        """)

    joined = "\n".join(labels_html)
    return f"""<!DOCTYPE html>
<html>
<head>
<meta charset="utf-8">
<title>OmniPack AI - 4x6 Thermal Shipping Labels</title>
<style>
  body {{ font-family: Arial, sans-serif; background: #f1f5f9; padding: 16px; }}
  .print-btn {{ background: #2563eb; color: #fff; border: none; padding: 12px 20px; border-radius: 8px; font-weight: 900; cursor: pointer; margin-bottom: 16px; font-size: 15px; }}
  .label-sheet {{
    width: 384px; min-height: 560px; background: #fff; border: 3px solid #000;
    padding: 14px; margin-bottom: 20px; box-sizing: border-box; page-break-after: always;
  }}
  .top-row {{ display: flex; justify-content: space-between; align-items: center; border-bottom: 2px solid #000; padding-bottom: 8px; }}
  .platform-tag {{ font-size: 18px; font-weight: 900; }}
  .small-txt {{ font-size: 11px; color: #333; font-weight: bold; }}
  .pay-box {{ border: 2px solid #000; padding: 6px 10px; text-align: center; font-weight: 900; font-size: 14px; }}
  .barcode-box {{ text-align: center; padding: 14px 0; border-bottom: 2px dashed #000; }}
  .bars {{ font-family: monospace; font-size: 26px; letter-spacing: 2px; font-weight: bold; }}
  .awb {{ font-size: 15px; font-weight: 900; margin-top: 4px; }}
  .addr-box {{ padding: 12px 0; border-bottom: 2px solid #000; font-size: 14px; line-height: 1.5; }}
  .lbl {{ font-size: 11px; font-weight: 900; color: #000; }}
  .cust {{ font-size: 18px; font-weight: 900; }}
  .sku-box {{ padding: 12px 0; border-bottom: 2px solid #000; }}
  table {{ width: 100%; border-collapse: collapse; font-size: 12px; }}
  th, td {{ border: 1.5px solid #000; padding: 6px; text-align: left; font-weight: bold; }}
  .footer-row {{ display: flex; justify-content: space-between; padding-top: 10px; font-size: 12px; font-weight: bold; }}
  @media print {{ .print-btn {{ display: none; }} body {{ background: #fff; padding: 0; }} }}
</style>
</head>
<body>
  <button class="print-btn" onclick="window.print()">🖨️ Print 4x6 Thermal Label(s)</button>
  {joined}
</body>
</html>"""


def generate_profit_report_html(orders_df: pd.DataFrame, store_name: str) -> str:
    gross = float(orders_df["selling_price"].sum()) if not orders_df.empty else 0.0
    fees = float((orders_df["platform_fee"] + orders_df["gst_amount"] + orders_df["packaging_cost"]).sum()) if not orders_df.empty else 0.0
    cost = float(orders_df["product_cost"].sum()) if not orders_df.empty else 0.0
    net = float(orders_df["net_profit"].sum()) if not orders_df.empty else 0.0

    rows_html = ""
    if not orders_df.empty:
        for _, r in orders_df.iterrows():
            rows_html += (
                f"<tr><td>{html.escape(str(r['order_id']))}</td><td>{html.escape(str(r['platform']))}</td>"
                f"<td>{html.escape(str(r['sku']))}</td><td>{int(r['qty'])}</td>"
                f"<td>₹{float(r['selling_price']):.0f}</td><td>₹{float(r['net_profit']):.0f}</td>"
                f"<td>{html.escape(str(r['status']))}</td></tr>"
            )

    return f"""<!DOCTYPE html>
<html>
<head>
<meta charset="utf-8">
<title>OmniPack AI - Net Profit & Sales Report</title>
<style>
  body {{ font-family: Arial, sans-serif; padding: 24px; color: #0f172a; }}
  h1 {{ color: #2563eb; margin-bottom: 4px; }}
  .cards {{ display: flex; gap: 14px; margin: 18px 0; }}
  .card {{ border: 2px solid #cbd5e1; border-radius: 12px; padding: 14px 18px; flex: 1; }}
  table {{ width: 100%; border-collapse: collapse; margin-top: 16px; }}
  th, td {{ border: 1px solid #cbd5e1; padding: 8px 10px; text-align: left; font-size: 13px; }}
  th {{ background: #eff6ff; color: #1e3a8a; }}
</style>
</head>
<body>
  <h1>OmniPack AI — Live Profit & Hisab Statement</h1>
  <p><strong>Store:</strong> {html.escape(store_name)} | <strong>Generated:</strong> {datetime.now().strftime('%d %b %Y, %I:%M %p')}</p>
  <div class="cards">
    <div class="card"><div>Gross Sales</div><h2>₹{gross:,.2f}</h2></div>
    <div class="card"><div>Product Cost</div><h2>₹{cost:,.2f}</h2></div>
    <div class="card"><div>Fees + GST + Pack</div><h2>₹{fees:,.2f}</h2></div>
    <div class="card" style="border-color:#059669;background:#ecfdf5;"><div>Net Profit</div><h2 style="color:#059669;">₹{net:,.2f}</h2></div>
  </div>
  <table>
    <tr><th>Order ID</th><th>Platform</th><th>SKU</th><th>Qty</th><th>Sale</th><th>Net Profit</th><th>Status</th></tr>
    {rows_html}
  </table>
</body>
</html>"""


# ==============================================================================
# SERVER-SIDE VOICE COMMAND EXECUTOR (FOR LIVE DB MUTATIONS FROM LEFT ROBOT)
# ==============================================================================
def execute_robot_server_command(cmd_str: str, current_phone: str) -> str:
    cmd = cmd_str.strip()
    low = cmd.lower()

    with sqlite3.connect(DB_PATH, timeout=30.0) as conn:
        orders_df = pd.read_sql_query("SELECT order_id, status FROM orders", conn)
        all_oids = orders_df["order_id"].tolist() if not orders_df.empty else []

        if ("sab" in low or "all" in low) and "pack" in low:
            cur = conn.cursor()
            cur.execute(
                "UPDATE orders SET status = 'Packed', packed_by = ? WHERE status = 'New Alert'",
                (f"OmniBot Voice ({current_phone})",),
            )
            cnt = cur.rowcount
            conn.commit()
            return f"Done! Maine {cnt} pending orders ko Packed mark kar diya hai aur sabhi phones par sync ho gaya hai!"

        if "pack" in low:
            for oid in all_oids:
                if oid.lower() in low:
                    conn.execute(
                        "UPDATE orders SET status = 'Packed', packed_by = ? WHERE order_id = ?",
                        (f"OmniBot Voice ({current_phone})", oid),
                    )
                    conn.commit()
                    return f"Ho gaya! Order {oid} ko Packed mark kar diya hai aur sabhi phones par update bhej diya hai."

        if "dispatch" in low:
            for oid in all_oids:
                if oid.lower() in low:
                    conn.execute(
                        "UPDATE orders SET status = 'Dispatched', packed_by = ? WHERE order_id = ?",
                        (f"OmniBot Voice ({current_phone})", oid),
                    )
                    conn.commit()
                    return f"Courier handover complete! Order {oid} ab Dispatched ho gaya hai."

    if "simulate" in low or "new order" in low or "naya order" in low:
        simulate_new_incoming_order()
        return "Ek naya live order sabhi connected phones par bhej diya gaya hai!"

    return ""


# ==============================================================================
# FLOATING LEFT-SIDE GLOSSY 3D ROBOT COPILOT (AUTO VOICE + AUTO DOWNLOAD)
# ==============================================================================
def render_floating_left_robot_copilot(
    user: dict,
    orders_df: pd.DataFrame,
    inv_df: pd.DataFrame,
    devices: list,
    proofs_df: pd.DataFrame,
    current_phone: str,
    last_action_feedback: str = "",
):
    total_orders = len(orders_df)
    pending_df = orders_df[orders_df["status"] == "New Alert"] if total_orders else orders_df
    packed_df = orders_df[orders_df["status"] == "Packed"] if total_orders else orders_df
    disp_df = orders_df[orders_df["status"] == "Dispatched"] if total_orders else orders_df
    rto_df = orders_df[orders_df["rto_risk"] == "High RTO"] if total_orders else orders_df
    low_inv = inv_df[inv_df["stock_qty"] <= 5] if not inv_df.empty else inv_df

    gross_sales = float(orders_df["selling_price"].sum()) if total_orders else 0.0
    total_fees = float((orders_df["platform_fee"] + orders_df["gst_amount"] + orders_df["packaging_cost"]).sum()) if total_orders else 0.0
    net_profit = float(orders_df["net_profit"].sum()) if total_orders else 0.0

    channel_profits = {}
    if total_orders:
        for plat, grp in orders_df.groupby("platform"):
            channel_profits[str(plat)] = {
                "orders": int(len(grp)),
                "sales": round(float(grp["selling_price"].sum()), 0),
                "profit": round(float(grp["net_profit"].sum()), 0),
            }

    slip_target_df = pending_df if not pending_df.empty else orders_df
    bulk_slip_html = generate_4x6_slip_html(slip_target_df.to_dict(orient="records"), user["store_name"]) if not slip_target_df.empty else ""
    bulk_slip_b64 = base64.b64encode(bulk_slip_html.encode("utf-8")).decode("ascii") if bulk_slip_html else ""

    individual_slips_b64 = {}
    if not orders_df.empty:
        for _, r in orders_df.iterrows():
            s_html = generate_4x6_slip_html([r.to_dict()], user["store_name"])
            individual_slips_b64[str(r["order_id"]).upper()] = base64.b64encode(s_html.encode("utf-8")).decode("ascii")

    profit_rep_html = generate_profit_report_html(orders_df, user["store_name"])
    profit_rep_b64 = base64.b64encode(profit_rep_html.encode("utf-8")).decode("ascii")

    live_context = {
        "sellerName": str(user["full_name"]),
        "storeName": str(user["store_name"]),
        "activePhone": str(current_phone),
        "connectedPhones": [str(d[1]) for d in devices],
        "totalOrders": int(total_orders),
        "pendingCount": int(len(pending_df)),
        "packedCount": int(len(packed_df)),
        "dispatchedCount": int(len(disp_df)),
        "grossSales": round(gross_sales, 2),
        "totalFees": round(total_fees, 2),
        "netProfit": round(net_profit, 2),
        "channelProfits": channel_profits,
        "pendingOrders": [
            {
                "order_id": str(r["order_id"]),
                "platform": str(r["platform"]),
                "product": str(r["product_name"]),
                "qty": int(r["qty"]),
                "profit": round(float(r["net_profit"]), 0),
                "rto": str(r["rto_risk"]),
            }
            for _, r in pending_df.iterrows()
        ],
        "allOrderIds": [str(x) for x in orders_df["order_id"].tolist()] if total_orders else [],
        "highRtoOrders": [str(x) for x in rto_df["order_id"].tolist()] if not rto_df.empty else [],
        "lowStockSkus": [
            {"sku": str(r["sku"]), "name": str(r["product_name"]), "qty": int(r["stock_qty"])}
            for _, r in low_inv.iterrows()
        ],
        "proofCount": int(len(proofs_df)),
        "bulkSlipB64": bulk_slip_b64,
        "individualSlipsB64": individual_slips_b64,
        "profitReportB64": profit_rep_b64,
        "lastServerReply": str(last_action_feedback),
    }

    context_json = json.dumps(live_context)

    # Pin iframe cleanly to BOTTOM-LEFT of viewport across all Streamlit versions
    render_html("""
        <style>
        div[data-testid="stElementContainer"]:has(iframe[height="468"]),
        div.element-container:has(iframe[height="468"]) {
            position: fixed !important;
            bottom: 12px !important;
            left: 12px !important;
            width: 345px !important;
            max-width: 92vw !important;
            height: 468px !important;
            z-index: 999999 !important;
            background: transparent !important;
            pointer-events: auto !important;
        }
        div[data-testid="stElementContainer"]:has(iframe[height="468"]) iframe,
        div.element-container:has(iframe[height="468"]) iframe {
            width: 100% !important;
            height: 100% !important;
            background: transparent !important;
            border: none !important;
        }
        </style>
    """)

    # Plain raw string (NO f-string) so CSS/JS curly braces NEVER cause ValueError!
    robot_widget_template = """
    <!DOCTYPE html>
    <html>
    <head>
    <meta charset="utf-8">
    <style>
      * { box-sizing: border-box; font-family: system-ui, -apple-system, sans-serif; }
      html, body {
        margin: 0; padding: 0; width: 100%; height: 100%;
        background: transparent; overflow: hidden;
      }
      .dock {
        width: 100%; height: 100%;
        display: flex; flex-direction: column; justify-content: flex-end; align-items: flex-start;
        padding: 4px;
      }

      /* Floating Chat Drawer above Left-Side 3D Robot */
      .chat-drawer {
        width: 100%;
        background: rgba(255, 255, 255, 0.98);
        backdrop-filter: blur(14px);
        border: 2px solid #2563EB;
        border-radius: 22px;
        box-shadow: 0 18px 42px rgba(15, 23, 42, 0.24);
        display: flex;
        flex-direction: column;
        overflow: hidden;
        margin-bottom: 8px;
        max-height: 345px;
      }
      .chat-drawer.minimized {
        display: none;
      }

      .drawer-head {
        background: linear-gradient(135deg, #2563EB 0%, #0284C7 100%);
        color: #FFFFFF;
        padding: 10px 14px;
        display: flex;
        align-items: center;
        justify-content: space-between;
      }
      .drawer-title { font-size: 13.5px; font-weight: 900; color: #FFFFFF; }
      .drawer-sub { font-size: 10.5px; color: #E0F2FE; font-weight: 700; }
      .head-actions { display: flex; gap: 6px; align-items: center; }
      .auto-pill {
        background: rgba(255,255,255,0.22);
        color: #FFFFFF;
        border: 1px solid rgba(255,255,255,0.6);
        border-radius: 999px;
        padding: 3px 9px;
        font-size: 10.5px;
        font-weight: 800;
        cursor: pointer;
      }
      .auto-pill.active {
        background: #10B981;
        border-color: #A7F3D0;
      }
      .close-btn {
        background: rgba(255,255,255,0.2);
        color: #FFFFFF;
        border: none;
        border-radius: 8px;
        width: 24px; height: 24px;
        font-weight: 900; cursor: pointer;
      }

      .msg-feed {
        padding: 10px 12px;
        overflow-y: auto;
        max-height: 190px;
        display: flex;
        flex-direction: column;
        gap: 8px;
        background: #F8FAFC;
      }
      .b-msg {
        background: #FFFFFF;
        border: 1.5px solid #BFDBFE;
        border-radius: 14px 14px 14px 4px;
        padding: 8px 11px;
        font-size: 12px;
        line-height: 1.45;
        color: #0F172A;
        font-weight: 600;
        box-shadow: 0 2px 6px rgba(15,23,42,0.04);
      }
      .u-msg {
        background: #2563EB;
        color: #FFFFFF;
        border-radius: 14px 14px 4px 14px;
        padding: 8px 11px;
        font-size: 12px;
        font-weight: 700;
        align-self: flex-end;
        max-width: 85%;
      }

      .quick-chips {
        display: flex;
        gap: 5px;
        padding: 6px 10px;
        overflow-x: auto;
        background: #EFF6FF;
        border-top: 1px solid #DBEAFE;
      }
      .chip {
        background: #FFFFFF;
        color: #1D4ED8;
        border: 1px solid #93C5FD;
        border-radius: 999px;
        padding: 4px 9px;
        font-size: 10.5px;
        font-weight: 800;
        white-space: nowrap;
        cursor: pointer;
      }
      .chip:hover { background: #2563EB; color: #FFFFFF; }

      .input-bar {
        display: flex;
        gap: 6px;
        padding: 8px 10px;
        background: #FFFFFF;
        border-top: 1px solid #E2E8F0;
      }
      .txt-in {
        flex: 1;
        border: 1.5px solid #CBD5E1;
        border-radius: 999px;
        padding: 6px 12px;
        font-size: 12px;
        font-weight: 700;
        color: #0F172A;
        background: #FFFFFF;
        outline: none;
      }
      .txt-in:focus { border-color: #2563EB; }
      .mic-mini {
        background: #10B981;
        color: #FFFFFF;
        border: none;
        border-radius: 50%;
        width: 32px; height: 32px;
        font-size: 14px;
        cursor: pointer;
        font-weight: 900;
      }
      .mic-mini.listening {
        background: #EF4444;
        animation: ringPulse 1s infinite;
      }
      .send-mini {
        background: #2563EB;
        color: #FFFFFF;
        border: none;
        border-radius: 999px;
        padding: 0 12px;
        font-size: 11.5px;
        font-weight: 800;
        cursor: pointer;
      }

      /* Bottom-Left Glossy 3D White & Cyan Floating Robot Launcher */
      .robot-launcher {
        display: flex;
        align-items: center;
        gap: 10px;
        background: linear-gradient(135deg, #FFFFFF 0%, #EFF6FF 100%);
        border: 2px solid #2563EB;
        border-radius: 999px;
        padding: 5px 15px 5px 7px;
        box-shadow: 0 12px 28px rgba(37, 99, 235, 0.28);
        cursor: pointer;
        user-select: none;
      }
      .robot-launcher:hover { transform: translateY(-2px); }

      .robo-float {
        animation: roboHover 2.2s ease-in-out infinite;
        transform-origin: center bottom;
      }
      @keyframes roboHover {
        0%, 100% { transform: translateY(0px) rotate(0deg); }
        50% { transform: translateY(-6px) rotate(-2deg); }
      }
      .robo-wave {
        transform-origin: 82px 74px;
        animation: roboWaveHand 1.4s ease-in-out infinite;
      }
      @keyframes roboWaveHand {
        0%, 100% { transform: rotate(0deg); }
        50% { transform: rotate(-22deg); }
      }
      .robo-eye {
        transform-origin: center;
        animation: roboEyeBlink 3.2s infinite;
      }
      @keyframes roboEyeBlink {
        0%, 46%, 50%, 100% { transform: scaleY(1); }
        48% { transform: scaleY(0.12); }
      }
      .robo-shadow {
        animation: shadowScale 2.2s ease-in-out infinite;
        transform-origin: center;
      }
      @keyframes shadowScale {
        0%, 100% { transform: scaleX(1); opacity: 0.45; }
        50% { transform: scaleX(0.75); opacity: 0.2; }
      }
      @keyframes ringPulse {
        0% { box-shadow: 0 0 0 0 rgba(239, 68, 68, 0.7); }
        70% { box-shadow: 0 0 0 10px rgba(239, 68, 68, 0); }
        100% { box-shadow: 0 0 0 0 rgba(239, 68, 68, 0); }
      }
    </style>
    </head>
    <body>
      <div class="dock">
        <!-- Expandable Chat & Auto Voice Drawer -->
        <div id="chatDrawer" class="chat-drawer minimized">
          <div class="drawer-head">
            <div>
              <div class="drawer-title">🤖 OmniBot AI • Auto Voice Copilot</div>
              <div id="voiceStateLbl" class="drawer-sub">Ready • Watching All Orders & Profit</div>
            </div>
            <div class="head-actions">
              <button id="autoVoiceBtn" class="auto-pill" onclick="toggleAutoVoice()">🎙️ Auto Voice: OFF</button>
              <button class="close-btn" onclick="toggleDrawer()">−</button>
            </div>
          </div>

          <div id="msgFeed" class="msg-feed">
            <div id="welcomeMsg" class="b-msg"></div>
          </div>

          <div class="quick-chips">
            <button class="chip" onclick="processCommand('Aaj ka net profit nikalo')">💰 Profit Nikalo</button>
            <button class="chip" onclick="processCommand('4x6 slip download karo')">🖨️ Download Slip</button>
            <button class="chip" onclick="processCommand('Profit report download karo')">📄 Profit Report</button>
            <button class="chip" onclick="processCommand('Pending orders batao')">📦 Pending Orders</button>
            <button class="chip" onclick="processCommand('Sab order pack karo')">✅ Sab Pack Karo</button>
            <button class="chip" onclick="processCommand('Ye app kya karta hai?')">ℹ️ App Guide</button>
          </div>

          <div class="input-bar">
            <button id="micBtn" class="mic-mini" title="Tap & Speak" onclick="startSingleListen()">🎙️</button>
            <input id="chatInput" class="txt-in" type="text" placeholder="Bolein ya likhein..." onkeydown="if(event.key==='Enter') sendTyped()">
            <button class="send-mini" onclick="sendTyped()">Send</button>
          </div>
        </div>

        <!-- Always-Moving 3D White & Cyan Floating Robot Launcher (Bottom-Left) -->
        <div class="robot-launcher" onclick="toggleDrawer()" title="Tap to Open OmniBot AI Voice Assistant">
          <svg class="robo-float" width="58" height="60" viewBox="0 0 120 126" fill="none" xmlns="http://www.w3.org/2000/svg">
            <defs>
              <radialGradient id="wSphere" cx="38%" cy="28%" r="68%">
                <stop offset="0%" stop-color="#FFFFFF"/>
                <stop offset="68%" stop-color="#E2E8F0"/>
                <stop offset="100%" stop-color="#94A3B8"/>
              </radialGradient>
              <linearGradient id="ePod" x1="0" y1="0" x2="1" y2="1">
                <stop offset="0%" stop-color="#93C5FD"/>
                <stop offset="100%" stop-color="#2563EB"/>
              </linearGradient>
              <radialGradient id="vDark" cx="50%" cy="35%" r="65%">
                <stop offset="0%" stop-color="#1E3A5F"/>
                <stop offset="100%" stop-color="#09111E"/>
              </radialGradient>
            </defs>
            <!-- Soft Hover Shadow -->
            <ellipse class="robo-shadow" cx="60" cy="120" rx="22" ry="4" fill="#94A3B8"/>
            <!-- Metallic Blue Ear Pods -->
            <rect x="15" y="34" width="12" height="24" rx="6" fill="url(#ePod)" stroke="#60A5FA" stroke-width="1.2"/>
            <rect x="93" y="34" width="12" height="24" rx="6" fill="url(#ePod)" stroke="#60A5FA" stroke-width="1.2"/>
            <!-- Glossy White Spherical Head -->
            <rect x="23" y="14" width="74" height="58" rx="28" fill="url(#wSphere)" stroke="#CBD5E1" stroke-width="1.5"/>
            <!-- Dark Rounded Visor -->
            <rect x="32" y="25" width="56" height="36" rx="15" fill="url(#vDark)" stroke="#38BDF8" stroke-width="1.6"/>
            <!-- Glowing Cyan Eyes -->
            <g class="robo-eye">
              <circle cx="46" cy="42" r="5.2" fill="#22D3EE"/>
              <circle cx="74" cy="42" r="5.2" fill="#22D3EE"/>
            </g>
            <!-- Glowing Cyan Smile -->
            <path d="M53 50 Q60 56 67 50" stroke="#22D3EE" stroke-width="3" stroke-linecap="round" fill="none"/>
            <!-- Glowing Cyan Neck Ring -->
            <ellipse cx="60" cy="73" rx="18" ry="4.5" fill="#38BDF8"/>
            <!-- Left Arm -->
            <path d="M35 79 C22 82, 18 95, 24 100 C29 103, 35 95, 38 88" fill="url(#wSphere)" stroke="#CBD5E1" stroke-width="1.2"/>
            <!-- Right Waving Arm -->
            <g class="robo-wave">
              <path d="M84 82 C95 76, 102 64, 96 59 C91 56, 85 65, 81 74" fill="url(#wSphere)" stroke="#CBD5E1" stroke-width="1.2"/>
            </g>
            <!-- Glossy White Body & Stubby Feet -->
            <path d="M37 75 C37 71, 83 71, 83 75 L84 96 C84 105, 76 114, 71 114 C67 114, 65 107, 62 107 L58 107 C55 107, 53 114, 49 114 C44 114, 36 105, 36 96 Z" fill="url(#wSphere)" stroke="#CBD5E1" stroke-width="1.5"/>
          </svg>
          <div>
            <div style="font-size:13px;font-weight:900;color:#0F172A;line-height:1.15;">OmniBot AI</div>
            <div id="miniBadgeTxt" style="font-size:10.5px;font-weight:800;color:#059669;">● Tap & Speak</div>
          </div>
        </div>
      </div>

      <script>
        const APP_DATA = __APP_DATA_JSON__;
        let autoVoiceEnabled = false;
        let recognition = null;
        let isSpeaking = false;

        window.addEventListener("DOMContentLoaded", () => {
          document.getElementById("voiceStateLbl").innerText =
            `Watching ${APP_DATA.totalOrders} Orders • ₹${APP_DATA.netProfit} Net Profit`;
          document.getElementById("welcomeMsg").innerHTML =
            `👋 Namaste <strong>${APP_DATA.sellerName}</strong>! Main <strong>OmniBot AI</strong> hoon—aapke app ke saare orders (<strong>${APP_DATA.totalOrders}</strong>) aur net profit (<strong>₹${APP_DATA.netProfit}</strong>) ko live dekh raha hoon.<br>` +
            `Mic dabakar bolein: <em>"Profit nikalo"</em>, <em>"Slip download karo"</em>, <em>"Sab order pack karo"</em>, ya app ke baare mein kuch bhi poochein!`;

          if (APP_DATA.lastServerReply) {
            document.getElementById("chatDrawer").classList.remove("minimized");
            appendBotMsg(APP_DATA.lastServerReply);
            speakText(APP_DATA.lastServerReply);
          }
        });

        function toggleDrawer() {
          const d = document.getElementById("chatDrawer");
          d.classList.toggle("minimized");
        }

        function appendUserMsg(txt) {
          const feed = document.getElementById("msgFeed");
          const div = document.createElement("div");
          div.className = "u-msg";
          div.innerText = txt;
          feed.appendChild(div);
          feed.scrollTop = feed.scrollHeight;
        }

        function appendBotMsg(htmlTxt) {
          const feed = document.getElementById("msgFeed");
          const div = document.createElement("div");
          div.className = "b-msg";
          div.innerHTML = htmlTxt;
          feed.appendChild(div);
          feed.scrollTop = feed.scrollHeight;
        }

        function triggerBase64Download(b64Data, filename, mimeType) {
          if (!b64Data) return false;
          const byteChars = atob(b64Data);
          const byteNumbers = new Array(byteChars.length);
          for (let i = 0; i < byteChars.length; i++) {
            byteNumbers[i] = byteChars.charCodeAt(i);
          }
          const byteArray = new Uint8Array(byteNumbers);
          const blob = new Blob([byteArray], { type: mimeType });
          const url = URL.createObjectURL(blob);
          const a = document.createElement("a");
          a.href = url;
          a.download = filename;
          document.body.appendChild(a);
          a.click();
          document.body.removeChild(a);
          setTimeout(() => URL.revokeObjectURL(url), 1500);
          return true;
        }

        function speakText(rawText) {
          if (!("speechSynthesis" in window)) return;
          window.speechSynthesis.cancel();
          const clean = rawText.replace(/<[^>]*>/g, " ").replace(/[*#`_]/g, "").replace(/\s+/g, " ").trim();
          const utter = new SpeechSynthesisUtterance(clean);
          utter.lang = "en-IN";
          utter.pitch = 1.12;
          utter.rate = 1.03;
          isSpeaking = true;
          utter.onend = () => {
            isSpeaking = false;
            if (autoVoiceEnabled) {
              setTimeout(() => startSingleListen(), 400);
            }
          };
          window.speechSynthesis.speak(utter);
        }

        function sendServerAction(cmd) {
          try {
            const url = new URL(window.top.location.href);
            url.searchParams.set("bot_cmd", cmd);
            window.top.location.href = url.toString();
          } catch (e) {
            appendBotMsg("Action ready: " + cmd);
          }
        }

        function sendTyped() {
          const inp = document.getElementById("chatInput");
          const val = inp.value.trim();
          if (!val) return;
          inp.value = "";
          processCommand(val);
        }

        function processCommand(rawCmd) {
          const cmd = rawCmd.trim();
          const low = cmd.toLowerCase();
          document.getElementById("chatDrawer").classList.remove("minimized");
          appendUserMsg(cmd);

          // 1. AUTO DOWNLOAD COMMANDS
          if (low.includes("download") || low.includes("slip") || low.includes("label") || low.includes("report")) {
            if (low.includes("profit") || low.includes("hisab") || low.includes("report")) {
              triggerBase64Download(APP_DATA.profitReportB64, "OmniPack_Net_Profit_Report.html", "text/html");
              const msg = `📄 <strong>Profit Report Downloaded!</strong> Aapka complete Net Profit (₹${APP_DATA.netProfit}) aur sales report download ho gaya hai.`;
              appendBotMsg(msg);
              speakText("Aapka net profit aur sales report download ho gaya hai.");
              return;
            }
            for (const oid of APP_DATA.allOrderIds) {
              if (low.includes(oid.toLowerCase())) {
                const b64 = APP_DATA.individualSlipsB64[oid.toUpperCase()];
                if (triggerBase64Download(b64, `Slip_4x6_${oid}.html`, "text/html")) {
                  const msg = `🖨️ <strong>4×6 Slip Downloaded!</strong> Order <strong>${oid}</strong> ki thermal shipping slip download ho gayi hai.`;
                  appendBotMsg(msg);
                  speakText(`Order ${oid} ki 4 by 6 shipping slip download ho gayi hai.`);
                  return;
                }
              }
            }
            if (triggerBase64Download(APP_DATA.bulkSlipB64, "OmniPack_Bulk_4x6_Slips.html", "text/html")) {
              const msg = `🖨️ <strong>Bulk 4×6 Thermal Slips Downloaded!</strong> Sabhi pending orders ki printing slip download ho gayi hai.`;
              appendBotMsg(msg);
              speakText("Sabhi pending orders ki 4 by 6 thermal shipping slip download ho gayi hai.");
            } else {
              const msg = "Abhi download ke liye koi order available nahi hai.";
              appendBotMsg(msg);
              speakText(msg);
            }
            return;
          }

          // 2. LIVE ORDER PACK / DISPATCH / SIMULATE
          if (low.includes("pack") || low.includes("dispatch") || low.includes("naya order") || low.includes("simulate")) {
            const hasOid = APP_DATA.allOrderIds.some(oid => low.includes(oid.toLowerCase()));
            const isBulkPack = (low.includes("sab") || low.includes("all")) && low.includes("pack");
            const isSim = low.includes("naya order") || low.includes("simulate");
            if (hasOid || isBulkPack || isSim) {
              appendBotMsg("⚡ <strong>Executing Voice Command...</strong> Sabhi connected phones par status update kar raha hoon...");
              sendServerAction(cmd);
              return;
            }
          }

          // 3. PROFIT NIKALNA & CHANNEL BREAKDOWN
          if (low.includes("profit") || low.includes("munafa") || low.includes("kamai") || low.includes("hisab") || low.includes("sales")) {
            let chLines = "";
            for (const [plat, info] of Object.entries(APP_DATA.channelProfits)) {
              chLines += `<br>• <strong>${plat}:</strong> ₹${info.profit} profit (${info.orders} orders)`;
            }
            const msg = `💰 <strong>Live Profit Calculation (${APP_DATA.storeName}):</strong><br>` +
              `• Gross Sales: <strong>₹${APP_DATA.grossSales}</strong><br>` +
              `• Fees + GST + Pack: <strong>₹${APP_DATA.totalFees}</strong><br>` +
              `• <strong>Asli Net Profit: ₹${APP_DATA.netProfit}</strong>` + chLines;
            appendBotMsg(msg);
            speakText(`Aapki total gross sales ${APP_DATA.grossSales} rupaye hai, aur sabhi fees aur GST katne ke baad asli net profit ${APP_DATA.netProfit} rupaye bacha hai.`);
            return;
          }

          // 4. PENDING ORDERS & RTO CHECK
          if (low.includes("pending") || low.includes("order") || low.includes("baki")) {
            if (APP_DATA.pendingCount === 0) {
              const msg = "✅ Abhi koi pending order nahi hai, saare orders pack ya dispatch ho chuke hain!";
              appendBotMsg(msg);
              speakText(msg);
            } else {
              const listStr = APP_DATA.pendingOrders.map(o => `• <strong>${o.order_id}</strong> (${o.platform}) - ${o.product} ×${o.qty}`).join("<br>");
              const msg = `📦 <strong>Total ${APP_DATA.pendingCount} Pending Orders:</strong><br>${listStr}<br><em>"Sab order pack karo"</em> bol kar ek saath pack kar sakte hain!`;
              appendBotMsg(msg);
              speakText(`Abhi ${APP_DATA.pendingCount} orders packing ke liye pending hain. Aap sab order pack karo bol kar unhe pack kar sakte hain.`);
            }
            return;
          }

          if (low.includes("rto") || low.includes("risk") || low.includes("cod")) {
            const msg = APP_DATA.highRtoOrders.length
              ? `⚠️ <strong>High-RTO COD Alert:</strong> Order <strong>${APP_DATA.highRtoOrders.join(", ")}</strong> par high return risk hai. Slip print karne se pehle customer ko call confirm karein.`
              : "🛡️ Abhi koi High-RTO risk order nahi hai.";
            appendBotMsg(msg);
            speakText(APP_DATA.highRtoOrders.length ? `Order ${APP_DATA.highRtoOrders.join(" aur ")} par high R T O risk hai, customer ko call karke confirm karein.` : "Abhi koi high R T O order nahi hai.");
            return;
          }

          if (low.includes("stock") || low.includes("inventory") || low.includes("low")) {
            const msg = APP_DATA.lowStockSkus.length
              ? "🔴 <strong>Low Stock Alert:</strong> " + APP_DATA.lowStockSkus.map(s => `${s.name} (${s.sku}): sirf ${s.qty} bache hain`).join(", ")
              : "🟢 Sabhi products ka stock healthy hai!";
            appendBotMsg(msg);
            speakText(msg);
            return;
          }

          // 5. FULL APP KNOWLEDGE BASE
          if (low.includes("app") || low.includes("kya hai") || low.includes("kaise") || low.includes("gmail") || low.includes("parser") || low.includes("vault") || low.includes("phone")) {
            const msg = `🤖 <strong>OmniPack AI Complete App Guide:</strong><br>` +
              `1. <strong>Gmail Order Parser:</strong> Amazon, Flipkart, Meesho ke order emails se auto order card banata hai.<br>` +
              `2. <strong>Multi-Phone Sync:</strong> Owner, Packing aur Dispatch ke ${APP_DATA.connectedPhones.length} phones ek saath live sync rehte hain.<br>` +
              `3. <strong>4×6 Thermal Slips:</strong> Ek click ya voice command se ready shipping slip download hoti hai.<br>` +
              `4. <strong>Return-Fraud Vault:</strong> Packing photo/video save karke fake return claims se bachata hai.`;
            appendBotMsg(msg);
            speakText("OmniPack AI ek multi-phone e-commerce order sync app hai jo Gmail se Amazon, Flipkart aur Meesho ke orders nikalta hai, 4 by 6 shipping slip download karta hai, asli net profit batata hai, aur return fraud se bachata hai.");
            return;
          }

          const fallback = `🤖 Main aapki sun raha hoon! Abhi store mein <strong>${APP_DATA.totalOrders} orders</strong> hain aur net profit <strong>₹${APP_DATA.netProfit}</strong> hai. Aap bol sakte hain: <em>"Profit nikalo"</em>, <em>"Slip download karo"</em>, ya <em>"Sab order pack karo"</em>.`;
          appendBotMsg(fallback);
          speakText(`Abhi store mein ${APP_DATA.totalOrders} orders hain aur net profit ${APP_DATA.netProfit} rupaye hai. Aap profit nikalo, slip download karo, ya sab order pack karo bol sakte hain.`);
        }

        function toggleAutoVoice() {
          autoVoiceEnabled = !autoVoiceEnabled;
          const btn = document.getElementById("autoVoiceBtn");
          if (autoVoiceEnabled) {
            btn.classList.add("active");
            btn.innerText = "🎙️ Auto Voice: ON";
            startSingleListen();
          } else {
            btn.classList.remove("active");
            btn.innerText = "🎙️ Auto Voice: OFF";
            if (recognition) { recognition.stop(); recognition = null; }
          }
        }

        function startSingleListen() {
          const SpeechRec = window.SpeechRecognition || window.webkitSpeechRecognition;
          if (!SpeechRec) {
            appendBotMsg("Voice recognition ke liye Chrome ya Android browser use karein, ya neeche type karein.");
            return;
          }
          if (isSpeaking) return;
          if (recognition) {
            try { recognition.stop(); } catch(e) {}
            recognition = null;
          }

          recognition = new SpeechRec();
          recognition.lang = "en-IN";
          recognition.interimResults = false;
          recognition.maxAlternatives = 1;

          const micBtn = document.getElementById("micBtn");
          const stateLbl = document.getElementById("voiceStateLbl");
          micBtn.classList.add("listening");
          stateLbl.innerText = "🔴 Listening... Bolein (Profit / Download / Pack)...";

          recognition.onresult = (event) => {
            const transcript = event.results[0][0].transcript;
            micBtn.classList.remove("listening");
            stateLbl.innerText = `Watching ${APP_DATA.totalOrders} Orders • ₹${APP_DATA.netProfit} Net Profit`;
            processCommand(transcript);
          };

          recognition.onerror = (e) => {
            micBtn.classList.remove("listening");
            stateLbl.innerText = `Watching ${APP_DATA.totalOrders} Orders • ₹${APP_DATA.netProfit} Net Profit`;
            recognition = null;
            if (autoVoiceEnabled && e.error === "no-speech") {
              setTimeout(() => startSingleListen(), 500);
            }
          };

          recognition.onend = () => {
            micBtn.classList.remove("listening");
            recognition = null;
            if (autoVoiceEnabled && !isSpeaking) {
              setTimeout(() => startSingleListen(), 600);
            }
          };

          try {
            recognition.start();
          } catch (err) {}
        }
      </script>
    </body>
    </html>
    """

    final_widget_html = robot_widget_template.replace("__APP_DATA_JSON__", context_json)
    components.html(final_widget_html, height=468)


# ==============================================================================
# CRISP LIGHT EXECUTIVE CSS (OVERRIDES DARK MODE ON ALL INPUTS & ALERTS)
# ==============================================================================
def inject_custom_css():
    render_html("""
        <style>
        .stApp {
            background:
                radial-gradient(circle at 12% 8%, rgba(37, 99, 235, 0.08) 0%, transparent 40%),
                radial-gradient(circle at 88% 12%, rgba(16, 185, 129, 0.08) 0%, transparent 40%),
                linear-gradient(180deg, #F1F5F9 0%, #E2E8F0 100%) !important;
            color: #0F172A !important;
            font-weight: 600;
        }

        p, span, label, div, li {
            color: #1E293B;
            font-weight: 600;
        }
        h1, h2, h3, h4, strong, b {
            color: #0F172A !important;
            font-weight: 800 !important;
        }

        /* Force Crisp Light Surfaces on Native Streamlit Inputs, Selectboxes & TextAreas */
        div[data-baseweb="select"] > div,
        div[data-baseweb="input"] > div,
        div[data-baseweb="textarea"] > div,
        input, textarea {
            background-color: #FFFFFF !important;
            color: #0F172A !important;
            border-color: #CBD5E1 !important;
            border-radius: 10px !important;
            font-weight: 700 !important;
        }

        /* Force Crisp Light Surfaces on Streamlit Alerts (st.info / st.success / st.warning) */
        div[data-testid="stAlert"] {
            background-color: #EFF6FF !important;
            border: 1.5px solid #93C5FD !important;
            border-radius: 12px !important;
        }
        div[data-testid="stAlert"] p, div[data-testid="stAlert"] div {
            color: #1E3A8A !important;
            font-weight: 700 !important;
        }

        /* Force Clean Light Expanders */
        details[data-testid="stExpander"] {
            background-color: #FFFFFF !important;
            border: 1.5px solid #CBD5E1 !important;
            border-radius: 14px !important;
        }
        details[data-testid="stExpander"] summary span,
        details[data-testid="stExpander"] summary p {
            color: #0F172A !important;
            font-weight: 800 !important;
        }

        /* Primary Sapphire Buttons */
        .stButton > button, .stDownloadButton > button, .stFormSubmitButton > button {
            background: linear-gradient(135deg, #2563EB 0%, #4F46E5 100%) !important;
            color: #FFFFFF !important;
            font-weight: 800 !important;
            font-size: 0.90rem !important;
            border: none !important;
            border-radius: 12px !important;
            padding: 0.54rem 1rem !important;
            box-shadow: 0 4px 12px rgba(37, 99, 235, 0.25) !important;
            transition: all 0.2s ease !important;
        }
        .stButton > button p, .stDownloadButton > button p, .stFormSubmitButton > button p {
            color: #FFFFFF !important;
            font-weight: 800 !important;
        }
        .stButton > button:hover, .stDownloadButton > button:hover, .stFormSubmitButton > button:hover {
            background: linear-gradient(135deg, #1D4ED8 0%, #4338CA 100%) !important;
            transform: translateY(-2px);
            box-shadow: 0 8px 18px rgba(37, 99, 235, 0.35) !important;
        }

        /* Sidebar Light Theme */
        section[data-testid="stSidebar"] {
            background: linear-gradient(180deg, #FFFFFF 0%, #F8FAFC 100%) !important;
            border-right: 1.5px solid #CBD5E1;
            box-shadow: 4px 0 20px rgba(15, 23, 42, 0.06);
        }

        /* Sidebar Robot Animation Keyframes */
        .bot-float-anim {
            animation: sideBotFloat 2.2s ease-in-out infinite;
            transform-origin: center bottom;
        }
        @keyframes sideBotFloat {
            0%, 100% { transform: translateY(0px) rotate(0deg); }
            50% { transform: translateY(-5px) rotate(-2deg); }
        }
        .bot-wave-arm {
            transform-origin: 82px 74px;
            animation: sideBotWave 1.4s ease-in-out infinite;
        }
        @keyframes sideBotWave {
            0%, 100% { transform: rotate(0deg); }
            50% { transform: rotate(-22deg); }
        }
        .bot-eye-blink {
            transform-origin: center;
            animation: sideBotBlink 3.2s infinite;
        }
        @keyframes sideBotBlink {
            0%, 46%, 50%, 100% { transform: scaleY(1); }
            48% { transform: scaleY(0.12); }
        }

        /* Tabs Bar */
        button[data-baseweb="tab"] {
            font-weight: 800 !important;
            font-size: 0.90rem !important;
            color: #334155 !important;
        }
        button[data-baseweb="tab"][aria-selected="true"] {
            color: #2563EB !important;
            border-bottom-color: #2563EB !important;
        }

        /* Hero Header */
        .hero-header {
            background: #FFFFFF;
            border: 1.5px solid #DBEAFE;
            border-radius: 22px;
            padding: 18px 24px;
            margin-bottom: 16px;
            box-shadow: 0 10px 26px rgba(15, 23, 42, 0.06);
            display: flex;
            flex-wrap: wrap;
            align-items: center;
            justify-content: space-between;
            gap: 14px;
        }

        .brand-wrap {
            display: flex;
            align-items: center;
            gap: 16px;
        }

        .brand-title {
            font-size: 2.05rem;
            font-weight: 900;
            color: #0F172A;
            margin: 0;
            line-height: 1.1;
            letter-spacing: -0.5px;
        }
        .brand-title span {
            color: #2563EB;
            font-weight: 900;
        }

        .brand-sub {
            color: #475569;
            font-size: 0.90rem;
            font-weight: 700;
            margin-top: 3px;
        }

        .pill-row {
            display: flex;
            flex-wrap: wrap;
            gap: 8px;
            align-items: center;
        }

        .status-pill {
            background: #ECFDF5;
            border: 1.5px solid #6EE7B7;
            color: #047857;
            padding: 6px 13px;
            border-radius: 999px;
            font-size: 0.82rem;
            font-weight: 800;
        }

        .channel-pill {
            background: #EFF6FF;
            border: 1.5px solid #BFDBFE;
            color: #1D4ED8;
            padding: 5px 12px;
            border-radius: 999px;
            font-size: 0.80rem;
            font-weight: 800;
        }

        /* KPI Cards */
        .kpi-card {
            background: #FFFFFF;
            border: 1.5px solid #E2E8F0;
            border-radius: 18px;
            padding: 16px 16px;
            margin-bottom: 10px;
            box-shadow: 0 8px 20px rgba(15, 23, 42, 0.05);
            transition: transform 0.2s ease, border-color 0.2s ease;
        }
        .kpi-card:hover {
            transform: translateY(-2px);
            border-color: #2563EB;
        }
        .kpi-icon-badge {
            width: 38px;
            height: 38px;
            border-radius: 11px;
            display: inline-flex;
            align-items: center;
            justify-content: center;
            font-size: 1.15rem;
            margin-bottom: 8px;
        }
        .kpi-val { font-size: 1.75rem; font-weight: 900; color: #0F172A; line-height: 1.15; }
        .kpi-label { font-size: 0.84rem; color: #334155; font-weight: 800; margin-top: 4px; }
        .kpi-delta { font-size: 0.78rem; color: #059669; font-weight: 700; margin-top: 4px; line-height: 1.3; }

        /* Order Cards */
        .order-card {
            background: #FFFFFF;
            border: 1.5px solid #E2E8F0;
            border-radius: 20px;
            padding: 16px 18px;
            margin-bottom: 10px;
            box-shadow: 0 10px 24px rgba(15, 23, 42, 0.06);
        }

        .sale-box-green {
            background: #ECFDF5;
            border: 1.5px solid #A7F3D0;
            border-radius: 14px;
            padding: 10px 14px;
            text-align: center;
            min-width: 132px;
        }
        .sale-box-blue {
            background: #EFF6FF;
            border: 1.5px solid #BFDBFE;
            border-radius: 14px;
            padding: 10px 14px;
            text-align: center;
            min-width: 132px;
        }

        .badge {
            display: inline-block;
            padding: 4px 11px;
            border-radius: 999px;
            font-size: 0.77rem;
            font-weight: 800;
            margin-right: 6px;
            margin-bottom: 4px;
        }
        .b-amazon { background: #FEF3C7; color: #92400E; border: 1px solid #FCD34D; }
        .b-flipkart { background: #DBEAFE; color: #1E40AF; border: 1px solid #93C5FD; }
        .b-meesho { background: #FCE7F3; color: #9D174D; border: 1px solid #F9A8D4; }
        .b-web { background: #E0E7FF; color: #3730A3; border: 1px solid #A5B4FC; }
        .b-rto-high { background: #FEF3C7; color: #B45309; border: 1px solid #F59E0B; }
        .b-status { background: #F1F5F9; color: #334155; border: 1px solid #CBD5E1; }

        /* Promo Banner (Fixed White Pill Text Visibility) */
        .promo-banner {
            margin-top: 26px;
            background: linear-gradient(135deg, #2563EB 0%, #4F46E5 65%, #0EA5E9 100%);
            border-radius: 20px;
            padding: 18px 24px;
            box-shadow: 0 12px 26px rgba(37, 99, 235, 0.25);
            display: flex;
            flex-wrap: wrap;
            justify-content: space-between;
            align-items: center;
            gap: 12px;
        }

        .custom-footer {
            margin-top: 14px;
            margin-bottom: 72px;
            background: #FFFFFF;
            border: 1.5px solid #CBD5E1;
            border-radius: 18px;
            padding: 18px 22px;
            color: #334155;
            font-size: 0.85rem;
            font-weight: 700;
        }
        .footer-grid {
            display: flex;
            flex-wrap: wrap;
            justify-content: space-between;
            align-items: center;
            gap: 12px;
        }
        .footer-badges span {
            background: #EFF6FF;
            border: 1px solid #BFDBFE;
            padding: 5px 11px;
            border-radius: 8px;
            margin-left: 6px;
            color: #1D4ED8;
            font-size: 0.78rem;
            font-weight: 800;
        }
        </style>
    """)


# ==============================================================================
# HEADER & FOOTER RENDERERS
# ==============================================================================
def render_header(active_devices: int = 3):
    logo_svg = get_3d_logo_svg(74)
    render_html(f"""
        <div class="hero-header">
            <div class="brand-wrap">
                <div>{logo_svg}</div>
                <div>
                    <div class="brand-title">OmniPack <span>AI</span></div>
                    <div class="brand-sub">Multi-Channel Order Sync • Gmail Order Parser • Left-Side 3D Voice Copilot</div>
                </div>
            </div>
            <div class="pill-row">
                <span class="status-pill">● {active_devices} Phones Synced Live</span>
                <span class="channel-pill">Amazon</span>
                <span class="channel-pill">Flipkart</span>
                <span class="channel-pill">Meesho</span>
                <span class="channel-pill">D2C Web</span>
            </div>
        </div>
    """)


def render_footer():
    render_html("""
        <div class="promo-banner">
            <div style="display:flex;align-items:center;gap:14px;">
                <div style="font-size:2rem;color:#FFFFFF;">📈</div>
                <div>
                    <div style="font-size:1.18rem;font-weight:900;color:#FFFFFF;">Grow Your Business with OmniPack AI</div>
                    <div style="font-size:0.86rem;color:#E0F2FE;font-weight:700;">Smart • Fast • Reliable — Gmail Auto-Parser + Voice Auto-Action Robot</div>
                </div>
            </div>
            <div style="background:#FFFFFF;color:#2563EB;padding:8px 16px;border-radius:999px;font-weight:900;font-size:0.85rem;box-shadow:0 4px 10px rgba(0,0,0,0.12);">
                ✓ Active Seller Suite 2026
            </div>
        </div>
        <div class="custom-footer">
            <div class="footer-grid">
                <div>
                    <strong style="color:#2563EB !important;font-size:0.98rem;">OmniPack AI</strong> — Intelligent Multi-Phone E-Commerce Operations & Gmail Parser Suite<br>
                    <span>© 2026 OmniPack Technologies. All Rights Reserved.</span>
                </div>
                <div class="footer-badges">
                    <span>🤖 Left-Side 3D Voice Robot</span>
                    <span>📧 Gmail Order Parser</span>
                    <span>🔒 PBKDF2-SHA256 Encrypted</span>
                </div>
            </div>
        </div>
    """)


# ==============================================================================
# AUTHENTICATION VIEW (GMAIL ONE-TAP + EMAIL/PASSWORD + POLICIES)
# ==============================================================================
def handle_gmail_login(gmail_addr: str, seller_name: str, store_title: str):
    clean_email = gmail_addr.strip().lower()
    if "@" not in clean_email or "." not in clean_email.split("@")[-1]:
        st.error("Please enter a valid Gmail or business email address (e.g., yourname@gmail.com).")
        return

    with sqlite3.connect(DB_PATH, timeout=30.0) as conn:
        cur = conn.cursor()
        cur.execute(
            "SELECT id, full_name, store_name, email, auth_provider FROM users WHERE email = ?",
            (clean_email,),
        )
        existing = cur.fetchone()
        if existing:
            user_dict = {
                "id": existing[0],
                "full_name": existing[1],
                "store_name": existing[2],
                "email": existing[3],
                "auth_provider": "gmail",
            }
        else:
            p_hash, p_salt = hash_password(secrets.token_hex(16))
            disp_name = seller_name.strip() or clean_email.split("@")[0].replace(".", " ").title()
            disp_store = store_title.strip() or f"{disp_name} Store"
            cur.execute(
                """
                INSERT INTO users (full_name, store_name, email, pwd_hash, salt, auth_provider, created_at)
                VALUES (?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    disp_name,
                    disp_store,
                    clean_email,
                    p_hash,
                    p_salt,
                    "gmail",
                    datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
                ),
            )
            new_id = cur.lastrowid
            conn.commit()
            user_dict = {
                "id": new_id,
                "full_name": disp_name,
                "store_name": disp_store,
                "email": clean_email,
                "auth_provider": "gmail",
            }

    create_persistent_session(user_dict)
    st.rerun()


def render_auth_screen():
    render_header(active_devices=3)

    col_left, col_right = st.columns([1.15, 1], gap="large")

    with col_left:
        render_html("""
            <div class="order-card" style="padding:22px;">
                <h2 style="margin-top:0;color:#2563EB !important;font-size:1.50rem;">One Unified Alert Across Every Phone in Your Team</h2>
                <p style="color:#334155;line-height:1.65;font-size:0.96rem;">
                    No complicated marketplace API approvals needed. OmniPack AI reads your incoming
                    <strong style="color:#0F172A;">Amazon, Flipkart, Meesho, and Website order emails</strong> via Gmail Parser and pushes
                    an instant card with <strong style="color:#2563EB;">Product Photo</strong>,
                    <strong style="color:#2563EB;">Ready 4×6 Shipping Slip</strong>, <strong style="color:#059669;">Net Profit</strong>, and
                    <strong style="color:#2563EB;">OmniBot Voice AI</strong> across every connected phone.
                </p>
                <ul style="color:#1E293B;line-height:2;font-size:0.94rem;">
                    <li><strong style="color:#2563EB;">Gmail Auto-Order Parser:</strong> Automatically converts order emails into live packing cards.</li>
                    <li><strong style="color:#2563EB;">Left-Side 3D Voice Robot:</strong> Speak hands-free to calculate profit, download slips, or pack orders.</li>
                    <li><strong style="color:#2563EB;">Multi-Phone Team Sync:</strong> When one phone marks an order <em>Packed</em>, every phone updates instantly.</li>
                    <li><strong style="color:#2563EB;">Return-Fraud Proof Vault:</strong> Save barcode-linked packing photos & videos before courier handover.</li>
                </ul>
            </div>
        """)

    with col_right:
        auth_tab1, auth_tab2, auth_tab3, auth_tab4 = st.tabs([
            "🌐 Gmail Login",
            "🔑 Email & Password",
            "🆕 Create Account",
            "🛡️ Policies",
        ])

        with auth_tab1:
            render_html("""
                <div class="order-card" style="padding:14px 16px;margin-bottom:10px;">
                    <div style="font-size:1.05rem;font-weight:900;color:#2563EB;">Continue with Gmail Account</div>
                    <div style="font-size:0.84rem;color:#475569;margin-top:3px;">
                        Sign in with your Gmail ID. Your session stays locked in even if you refresh the page.
                    </div>
                </div>
            """)

            with st.form("gmail_login_form"):
                g_email = st.text_input("Enter Your Gmail Address", placeholder="yourname@gmail.com")
                g_name = st.text_input("Your Name (Optional for first-time login)", placeholder="e.g., Satyam")
                g_store = st.text_input("Store Name (Optional)", placeholder="e.g., OmniStore India")
                g_submit = st.form_submit_button("G  Continue with Gmail", use_container_width=True)
                if g_submit:
                    handle_gmail_login(g_email, g_name, g_store)

        with auth_tab2:
            with st.form("login_form"):
                email = st.text_input("Seller Email", value="seller@omnipack.ai")
                password = st.text_input("Password", type="password", value="Pack@2026")
                submitted = st.form_submit_button("Sign In to OmniPack AI", use_container_width=True)
                if submitted:
                    with sqlite3.connect(DB_PATH, timeout=30.0) as conn:
                        cur = conn.cursor()
                        cur.execute(
                            "SELECT id, full_name, store_name, email, pwd_hash, salt, auth_provider FROM users WHERE email = ?",
                            (email.strip().lower(),),
                        )
                        user = cur.fetchone()
                    if user and verify_password(password, user[4], user[5]):
                        create_persistent_session({
                            "id": user[0],
                            "full_name": user[1],
                            "store_name": user[2],
                            "email": user[3],
                            "auth_provider": user[6] or "email",
                        })
                        st.rerun()
                    else:
                        st.error("Invalid email or password. Use demo credentials or sign in via Gmail.")

        with auth_tab3:
            with st.form("signup_form"):
                full_name = st.text_input("Your Full Name", placeholder="e.g., Satyam Kumar")
                store_name = st.text_input("Store / Brand Name", placeholder="e.g., UrbanCart India")
                new_email = st.text_input("Business / Gmail Email", placeholder="you@gmail.com")
                new_pwd = st.text_input("Create Strong Password", type="password")
                if new_pwd:
                    strength_lbl, strength_clr = password_strength(new_pwd)
                    render_html(f"<small>Password Strength: <strong style='color:{strength_clr};'>{strength_lbl}</strong></small>")
                create_btn = st.form_submit_button("Register & Launch Workspace", use_container_width=True)
                if create_btn:
                    if not (full_name.strip() and store_name.strip() and new_email.strip() and len(new_pwd) >= 6):
                        st.warning("Please fill all fields and use a password of at least 6 characters.")
                    else:
                        try:
                            p_hash, p_salt = hash_password(new_pwd)
                            with sqlite3.connect(DB_PATH, timeout=30.0) as conn:
                                cur = conn.cursor()
                                cur.execute(
                                    """
                                    INSERT INTO users (full_name, store_name, email, pwd_hash, salt, auth_provider, created_at)
                                    VALUES (?, ?, ?, ?, ?, ?, ?)
                                    """,
                                    (
                                        full_name.strip(),
                                        store_name.strip(),
                                        new_email.strip().lower(),
                                        p_hash,
                                        p_salt,
                                        "email",
                                        datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
                                    ),
                                )
                                new_id = cur.lastrowid
                                conn.commit()
                            create_persistent_session({
                                "id": new_id,
                                "full_name": full_name.strip(),
                                "store_name": store_name.strip(),
                                "email": new_email.strip().lower(),
                                "auth_provider": "email",
                            })
                            st.rerun()
                        except sqlite3.IntegrityError:
                            st.error("An account with this email already exists. Please sign in.")

        with auth_tab4:
            st.markdown(
                """
                **Security & Data Privacy Overview**
                - **Persistent Refresh-Safe Login:** Cryptographic session tokens keep you signed in across page reloads until manual sign-out.
                - **Encrypted Passwords:** Salted PBKDF2-HMAC-SHA256 hashing (120,000 iterations).
                - **Gmail App Password Isolation:** Gmail credentials are never shared with third-party advertisers.
                """
            )

    render_footer()


# ==============================================================================
# ORDER SIMULATOR HELPER
# ==============================================================================
def simulate_new_incoming_order():
    with sqlite3.connect(DB_PATH, timeout=30.0) as conn:
        cur = conn.cursor()
        cur.execute("SELECT sku, product_name, variant, icon_type, unit_cost, selling_price FROM inventory")
        items = cur.fetchall()
        if not items:
            return
        sku, prod, var, icon, u_cost, s_price = random.choice(items)
        platform = random.choice(["Amazon", "Flipkart", "Meesho", "D2C Website"])
        prefix = {"Amazon": "AMZ", "Flipkart": "FLK", "Meesho": "MSH", "D2C Website": "WEB"}[platform]
        order_id = f"{prefix}-{random.randint(10000, 99999)}"
        awb = f"AWB{random.randint(10000000, 99999999)}IN"
        qty = random.choice([1, 1, 2])
        total_sell = round(s_price * qty, 2)
        total_cost = round(u_cost * qty, 2)
        pack_cost = 20.0
        fee = round(total_sell * (0.09 if platform == "Meesho" else 0.14 if platform in ("Amazon", "Flipkart") else 0.03), 2)
        gst = round(total_sell * 0.085, 2)
        pay_mode = random.choice(["Prepaid", "COD"])
        rto = "High RTO" if (pay_mode == "COD" and platform == "D2C Website") else ("Medium" if pay_mode == "COD" else "Low")
        cust, city, pin = random.choice([
            ("Ananya Joshi", "Mumbai, MH", "400053"),
            ("Vikram Rathore", "Ahmedabad, GJ", "380015"),
            ("Neha Kulkarni", "Hyderabad, TS", "500081"),
            ("Suresh Yadav", "Ranchi, JH", "834001"),
        ])
        cur.execute(
            """
            INSERT OR IGNORE INTO orders (
                order_id, awb_number, platform, sku, product_name, variant, icon_type,
                qty, customer_name, city, pincode, payment_mode, selling_price,
                product_cost, packaging_cost, platform_fee, gst_amount, rto_risk,
                status, packed_by, proof_recorded, created_at
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                order_id, awb, platform, sku, prod, var, icon,
                qty, cust, city, pin, pay_mode, total_sell,
                total_cost, pack_cost, fee, gst, rto,
                "New Alert", "Unassigned", 0, datetime.now().strftime("%Y-%m-%d %H:%M"),
            ),
        )
        cur.execute(
            "UPDATE inventory SET stock_qty = MAX(0, stock_qty - ?), last_synced = ? WHERE sku = ?",
            (qty, datetime.now().strftime("%Y-%m-%d %H:%M"), sku),
        )
        conn.commit()


# ==============================================================================
# MAIN AUTHENTICATED APPLICATION WORKSPACE
# ==============================================================================
def render_workspace():
    user = st.session_state["user"]

    with sqlite3.connect(DB_PATH, timeout=30.0) as conn:
        cur = conn.cursor()
        cur.execute("SELECT id, device_name, role, phone_model, status, last_ping FROM devices")
        devices = cur.fetchall()

    active_device_names = [d[1] for d in devices] if devices else ["Phone #1 • Owner Master"]
    default_phone = st.session_state.get("selected_phone", active_device_names[0])

    # Handle Server-Side Voice Actions triggered by Left-Side 3D Robot Copilot
    last_action_feedback = ""
    try:
        bot_cmd = st.query_params.get("bot_cmd")
    except Exception:
        bot_cmd = None

    if bot_cmd:
        clean_cmd = str(bot_cmd).strip()
        try:
            del st.query_params["bot_cmd"]
        except Exception:
            pass
        if clean_cmd:
            last_action_feedback = execute_robot_server_command(clean_cmd, default_phone)

    # --------------------------------------------------------------------------
    # SIDEBAR: BRAND + MOVING 3D ROBOT BADGE + MULTI-PHONE SYNC
    # --------------------------------------------------------------------------
    with st.sidebar:
        render_html(f"""
            <div style="display:flex;align-items:center;gap:12px;margin-bottom:12px;padding:10px;background:#EFF6FF;border:1.5px solid #93C5FD;border-radius:14px;">
                {get_3d_logo_svg(50)}
                <div>
                    <div style="font-weight:900;font-size:1.18rem;color:#0F172A;">OmniPack <span style="color:#2563EB;">AI</span></div>
                    <div style="font-size:0.80rem;font-weight:800;color:#475569;">{html.escape(user['store_name'])}</div>
                </div>
            </div>
        """)

        # Animated 3D Glossy White-Cyan Robot inside Left Sidebar as well
        render_html(f"""
            <div style="display:flex;align-items:center;gap:10px;background:#F8FAFC;border:1.5px solid #93C5FD;border-radius:16px;padding:8px 10px;margin-bottom:10px;">
                {get_glossy_3d_robot_svg(58)}
                <div>
                    <div style="font-size:0.92rem;font-weight:900;color:#2563EB;">OmniBot 3D Voice</div>
                    <div style="font-size:0.75rem;color:#059669;font-weight:800;">● Active on Bottom-Left</div>
                    <div style="font-size:0.72rem;color:#475569;">Speak to download slips, pack orders & check profit</div>
                </div>
            </div>
        """)

        st.markdown(f"**👤 {user['full_name']}**")
        st.caption(f"📧 {user['email']}")

        if st.button("⚡ Simulate Incoming Live Order", use_container_width=True):
            simulate_new_incoming_order()
            st.toast("New order pushed to all connected phones with Photo + 4x6 Slip!", icon="📦")
            st.rerun()

        st.markdown("---")
        current_phone = st.selectbox(
            "Active Phone Terminal",
            options=active_device_names,
            index=0,
            key="selected_phone",
            help="Select which team phone is performing packing or dispatch actions right now.",
        )

        st.markdown("**Connected Team Phones**")
        for d in devices:
            render_html(f"""
                <div style="background:#F8FAFC;border:1.5px solid #CBD5E1;border-radius:12px;padding:8px 10px;margin-bottom:6px;font-size:0.78rem;">
                    <strong style="color:#059669 !important;">● {html.escape(d[1])}</strong><br>
                    <span style="color:#334155;font-weight:700;">{html.escape(d[2])} • {html.escape(d[3])}</span>
                </div>
            """)

        st.markdown("---")
        if st.button("🚪 Sign Out", use_container_width=True):
            logout_persistent_session()
            st.rerun()

    render_header(active_devices=len(devices))

    with sqlite3.connect(DB_PATH, timeout=30.0) as conn:
        orders_df = pd.read_sql_query("SELECT * FROM orders ORDER BY id DESC", conn)
        inv_df = pd.read_sql_query("SELECT * FROM inventory ORDER BY stock_qty ASC", conn)
        proofs_df = pd.read_sql_query("SELECT * FROM proof_logs ORDER BY id DESC", conn)

    if not orders_df.empty:
        orders_df["net_profit"] = (
            orders_df["selling_price"]
            - orders_df["product_cost"]
            - orders_df["packaging_cost"]
            - orders_df["platform_fee"]
            - orders_df["gst_amount"]
        ).round(2)
    else:
        orders_df["net_profit"] = []

    total_orders = len(orders_df)
    pending_pack = len(orders_df[orders_df["status"] == "New Alert"]) if total_orders else 0
    packed_ready = len(orders_df[orders_df["status"] == "Packed"]) if total_orders else 0
    total_profit = orders_df["net_profit"].sum() if total_orders else 0.0
    low_stock_cnt = len(inv_df[inv_df["stock_qty"] <= 5]) if not inv_df.empty else 0

    k1, k2, k3, k4 = st.columns(4)
    with k1:
        render_html(f"""
            <div class="kpi-card">
                <div class="kpi-icon-badge" style="background:#DBEAFE;color:#2563EB;">🛒</div>
                <div class="kpi-val">{total_orders}</div>
                <div class="kpi-label">Unified Orders</div>
                <div class="kpi-delta">↑ Synced across {len(devices)} phones</div>
            </div>
        """)
    with k2:
        render_html(f"""
            <div class="kpi-card">
                <div class="kpi-icon-badge" style="background:#FEF3C7;color:#D97706;">🔔</div>
                <div class="kpi-val" style="color:#2563EB;">{pending_pack}</div>
                <div class="kpi-label">Pending Alerts</div>
                <div class="kpi-delta" style="color:#1D4ED8;">📦 {packed_ready} Packed & Ready</div>
            </div>
        """)
    with k3:
        render_html(f"""
            <div class="kpi-card">
                <div class="kpi-icon-badge" style="background:#D1FAE5;color:#059669;">📈</div>
                <div class="kpi-val" style="color:#059669;">₹{total_profit:,.0f}</div>
                <div class="kpi-label">Estimated Profit</div>
                <div class="kpi-delta">After Fees, GST & Packing</div>
            </div>
        """)
    with k4:
        render_html(f"""
            <div class="kpi-card">
                <div class="kpi-icon-badge" style="background:#EDE9FE;color:#6D28D9;">⏸️</div>
                <div class="kpi-val" style="color:#4F46E5;">{low_stock_cnt}</div>
                <div class="kpi-label">Low-Stock SKU</div>
                <div class="kpi-delta" style="color:#6D28D9;">Auto-Pause at 0 Stock</div>
            </div>
        """)

    st.write("")

    tab1, tab2, tab3, tab4, tab5, tab6 = st.tabs([
        "📲 Live Order Feed",
        "📧 Gmail Order Parser",
        "🏷️ SKU Batch & 4×6 Slips",
        "🎥 Return-Fraud Vault",
        "🔄 Inventory & Profit",
        "🛡️ About & Security",
    ])

    # --------------------------------------------------------------------------
    # TAB 1: LIVE MULTI-PHONE ORDER FEED + MANUAL ORDER ENTRY
    # --------------------------------------------------------------------------
    with tab1:
        with st.expander("➕ Add Real Incoming Order Manually (Amazon / Flipkart / Meesho / Website)"):
            with st.form("manual_order_form"):
                mc1, mc2, mc3 = st.columns(3)
                with mc1:
                    m_plat = st.selectbox("Marketplace", ["Meesho", "Amazon", "Flipkart", "D2C Website"])
                    m_oid = st.text_input("Order ID", value=f"ORD-{random.randint(10000,99999)}")
                    m_awb = st.text_input("AWB / Tracking No.", value=f"AWB{random.randint(1000000,9999999)}IN")
                with mc2:
                    sku_list = inv_df["sku"].tolist() if not inv_df.empty else ["SKU-LED-300"]
                    m_sku = st.selectbox("Select Product SKU", sku_list)
                    m_qty = st.number_input("Quantity", min_value=1, max_value=50, value=1)
                    m_pay = st.selectbox("Payment Mode", ["Prepaid", "COD"])
                with mc3:
                    m_cust = st.text_input("Customer Name", placeholder="e.g., Rahul Sharma")
                    m_city = st.text_input("City & State", placeholder="e.g., Ranchi, JH")
                    m_pin = st.text_input("Pincode", placeholder="e.g., 834001")

                if st.form_submit_button("Push Order to All Connected Phones", use_container_width=True):
                    if not (m_cust.strip() and m_city.strip() and m_pin.strip()):
                        st.warning("Please enter Customer Name, City, and Pincode.")
                    else:
                        sku_row = inv_df[inv_df["sku"] == m_sku].iloc[0]
                        t_sell = round(float(sku_row["selling_price"]) * m_qty, 2)
                        t_cost = round(float(sku_row["unit_cost"]) * m_qty, 2)
                        fee = round(t_sell * (0.09 if m_plat == "Meesho" else 0.14 if m_plat in ("Amazon", "Flipkart") else 0.03), 2)
                        gst = round(t_sell * 0.085, 2)
                        rto = "High RTO" if (m_pay == "COD" and m_plat == "D2C Website") else ("Medium" if m_pay == "COD" else "Low")
                        try:
                            with sqlite3.connect(DB_PATH, timeout=30.0) as conn:
                                conn.execute(
                                    """
                                    INSERT INTO orders (
                                        order_id, awb_number, platform, sku, product_name, variant, icon_type,
                                        qty, customer_name, city, pincode, payment_mode, selling_price,
                                        product_cost, packaging_cost, platform_fee, gst_amount, rto_risk,
                                        status, packed_by, proof_recorded, created_at
                                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                                    """,
                                    (
                                        m_oid.strip(), m_awb.strip(), m_plat, m_sku,
                                        sku_row["product_name"], sku_row["variant"], sku_row["icon_type"],
                                        int(m_qty), m_cust.strip(), m_city.strip(), m_pin.strip(), m_pay,
                                        t_sell, t_cost, 20.0, fee, gst, rto,
                                        "New Alert", "Unassigned", 0, datetime.now().strftime("%Y-%m-%d %H:%M"),
                                    ),
                                )
                                conn.execute(
                                    "UPDATE inventory SET stock_qty = MAX(0, stock_qty - ?) WHERE sku = ?",
                                    (int(m_qty), m_sku),
                                )
                                conn.commit()
                            st.success(f"Order {m_oid} pushed live to all phones!")
                            st.rerun()
                        except sqlite3.IntegrityError:
                            st.error("This Order ID already exists.")

        f1, f2, f3 = st.columns([1, 1, 1.4])
        with f1:
            plat_filter = st.selectbox("Filter Marketplace", ["All Channels", "Amazon", "Flipkart", "Meesho", "D2C Website"])
        with f2:
            status_filter = st.selectbox("Filter Status", ["All Statuses", "New Alert", "Packed", "Dispatched"])
        with f3:
            search_q = st.text_input("Search Order ID, AWB, SKU, or City", placeholder="e.g., MSH-90481 or Bengaluru")

        filtered = orders_df.copy()
        if plat_filter != "All Channels":
            filtered = filtered[filtered["platform"] == plat_filter]
        if status_filter != "All Statuses":
            filtered = filtered[filtered["status"] == status_filter]
        if search_q.strip():
            q = search_q.strip().lower()
            filtered = filtered[
                filtered["order_id"].str.lower().str.contains(q)
                | filtered["awb_number"].str.lower().str.contains(q)
                | filtered["sku"].str.lower().str.contains(q)
                | filtered["city"].str.lower().str.contains(q)
            ]

        if filtered.empty:
            st.info("No orders match the current filter. Use Gmail Order Parser or click 'Simulate Incoming Live Order' in the sidebar!")
        else:
            for _, row in filtered.iterrows():
                plat_cls = {
                    "Amazon": "b-amazon",
                    "Flipkart": "b-flipkart",
                    "Meesho": "b-meesho",
                    "D2C Website": "b-web",
                }.get(row["platform"], "b-web")

                rto_badge = (
                    '<span class="badge b-rto-high">⚠️ High RTO Risk</span>'
                    if row["rto_risk"] == "High RTO"
                    else ""
                )
                proof_badge = (
                    '<span class="badge" style="background:#ECFDF5;color:#047857;border:1px solid #6EE7B7;">✅ Proof Saved</span>'
                    if row["proof_recorded"] == 1
                    else '<span class="badge" style="background:#EFF6FF;color:#1D4ED8;border:1px solid #93C5FD;">⏳ Proof Pending</span>'
                )

                sale_box_cls = "sale-box-blue" if row["rto_risk"] == "High RTO" else "sale-box-green"
                sale_txt_clr = "#1D4ED8" if row["rto_risk"] == "High RTO" else "#047857"
                card_tag = "Top Seller" if row["qty"] >= 2 else "Verified SKU"

                render_html(f"""
                    <div class="order-card">
                        <div style="display:flex;flex-wrap:wrap;gap:14px;align-items:center;justify-content:space-between;">
                            <div style="display:flex;gap:14px;align-items:center;flex:1;min-width:260px;">
                                {get_product_card_visual(row['icon_type'], card_tag)}
                                <div>
                                    <div style="margin-bottom:5px;">
                                        <span class="badge {plat_cls}">{html.escape(row['platform'])}</span>
                                        <span class="badge b-status">{html.escape(row['status'])}</span>
                                        {rto_badge}
                                        {proof_badge}
                                    </div>
                                    <div style="font-size:1.08rem;font-weight:900;color:#0F172A;">
                                        {html.escape(row['product_name'])} <span style="color:#2563EB;">| Qty: {row['qty']}</span>
                                    </div>
                                    <div style="font-size:0.85rem;color:#334155;margin-top:4px;font-weight:700;">
                                        <strong style="color:#2563EB !important;">SKU:</strong> {html.escape(row['sku'])} &nbsp;|&nbsp;
                                        <strong>Variant:</strong> {html.escape(row['variant'])}
                                    </div>
                                    <div style="font-size:0.84rem;color:#334155;margin-top:2px;font-weight:700;">
                                        <strong>Order:</strong> {html.escape(row['order_id'])} &nbsp;|&nbsp;
                                        <strong style="color:#2563EB !important;">AWB:</strong> {html.escape(row['awb_number'])}
                                    </div>
                                    <div style="font-size:0.82rem;color:#475569;margin-top:3px;font-weight:700;">
                                        👤 <strong>{html.escape(row['customer_name'])}</strong> ({html.escape(row['city'])} - {html.escape(row['pincode'])}) •
                                        💳 <strong>{html.escape(row['payment_mode'])}</strong> • {html.escape(row['created_at'])}
                                    </div>
                                </div>
                            </div>
                            <div class="{sale_box_cls}">
                                <div style="font-size:0.75rem;font-weight:800;color:{sale_txt_clr};">Sale Value</div>
                                <div style="font-size:1.35rem;font-weight:900;color:{sale_txt_clr};">₹{row['selling_price']:.0f}</div>
                                <div style="font-size:0.80rem;font-weight:800;color:#059669;margin-top:2px;">Profit: ₹{row['net_profit']:.0f}</div>
                                <div style="font-size:0.70rem;color:#475569;margin-top:2px;">{html.escape(row['packed_by'])}</div>
                            </div>
                        </div>
                    </div>
                """)

                b1, b2, b3, b4 = st.columns([1.15, 1, 1, 1.25])
                with b1:
                    slip_html = generate_4x6_slip_html([row.to_dict()], user["store_name"])
                    st.download_button(
                        label="🖨️ Download 4×6 Slip",
                        data=slip_html,
                        file_name=f"Slip_4x6_{row['order_id']}.html",
                        mime="text/html",
                        key=f"dl_{row['order_id']}",
                        use_container_width=True,
                    )
                with b2:
                    if st.button("✅ Mark Packed", key=f"pack_{row['order_id']}", use_container_width=True):
                        with sqlite3.connect(DB_PATH, timeout=30.0) as conn:
                            conn.execute(
                                "UPDATE orders SET status = 'Packed', packed_by = ? WHERE order_id = ?",
                                (current_phone, row["order_id"]),
                            )
                            conn.commit()
                        st.toast(f"{row['order_id']} marked Packed across all phones!", icon="✅")
                        st.rerun()
                with b3:
                    if st.button("🚚 Dispatch Handover", key=f"disp_{row['order_id']}", use_container_width=True):
                        with sqlite3.connect(DB_PATH, timeout=30.0) as conn:
                            conn.execute(
                                "UPDATE orders SET status = 'Dispatched', packed_by = ? WHERE order_id = ?",
                                (current_phone, row["order_id"]),
                            )
                            conn.commit()
                        st.toast(f"{row['order_id']} handed over to courier!", icon="🚚")
                        st.rerun()
                with b4:
                    with st.expander("📲 WhatsApp / Telegram Card"):
                        wa_msg = (
                            f"📦 *NEW ORDER ALERT ({row['platform']})*\n"
                            f"Order ID: `{row['order_id']}` | AWB: `{row['awb_number']}`\n"
                            f"Product: *{row['product_name']}*\n"
                            f"SKU: `{row['sku']}` | Variant: {row['variant']} | Qty: *{row['qty']}*\n"
                            f"Payment: {row['payment_mode']} (₹{row['selling_price']:.0f}) | Net Profit: ₹{row['net_profit']:.0f}\n"
                            f"Ship To: {row['customer_name']}, {row['city']} - {row['pincode']}"
                        )
                        st.code(wa_msg, language="markdown")

    # --------------------------------------------------------------------------
    # TAB 2: REAL GMAIL ORDER EMAIL PARSER
    # --------------------------------------------------------------------------
    with tab2:
        render_html("""
            <div class="order-card" style="padding:18px 20px;">
                <div style="font-size:1.25rem;font-weight:900;color:#2563EB;">📧 Real Gmail Order Email Parser (Zero Marketplace API Needed)</div>
                <div style="font-size:0.88rem;color:#334155;margin-top:4px;">
                    Automatically reads incoming order emails from <strong>Amazon, Flipkart, Meesho, and your Website</strong>, extracts Order ID, SKU, Product Photo, Customer Address, and pushes live cards to all connected phones.
                </div>
            </div>
        """)

        gp_col1, gp_col2 = st.columns([1, 1.15], gap="large")

        with gp_col1:
            st.markdown("### 1. Live Gmail Inbox Auto-Sync (IMAP)")
            st.caption("Enter your seller Gmail and 16-character Google App Password to scan your real inbox for new orders.")
            with st.form("gmail_imap_form"):
                imap_email = st.text_input("Seller Gmail Address", value=user["email"])
                imap_app_pwd = st.text_input("16-Digit Google App Password", type="password", placeholder="xxxx xxxx xxxx xxxx")
                scan_limit = st.slider("Recent Emails to Scan", min_value=5, max_value=40, value=15)
                if st.form_submit_button("🔄 Scan Gmail & Import Real Orders", use_container_width=True):
                    if not (imap_email.strip() and imap_app_pwd.strip()):
                        st.warning("Please enter both your Gmail address and 16-digit Google App Password.")
                    else:
                        with st.spinner("Scanning Gmail inbox for Amazon, Flipkart & Meesho order emails..."):
                            cnt, msg_out = fetch_real_gmail_orders(imap_email, imap_app_pwd, scan_limit)
                        if cnt > 0:
                            st.success(msg_out)
                            st.rerun()
                        else:
                            st.info(msg_out)

            with st.expander("ℹ️ How to get a 16-Digit Google App Password in 30 Seconds"):
                st.markdown(
                    """
                    1. Open your **Google Account → Security → 2-Step Verification** (ensure it is ON).
                    2. Scroll down to **App passwords**, select **Mail**, and click **Generate**.
                    3. Copy the 16-letter code and paste it above—OmniPack AI will safely read order alerts without needing marketplace developer API approvals.
                    """
                )

        with gp_col2:
            st.markdown("### 2. Instant Order Email Text Parser (Test or Paste Any Email)")
            st.caption("Paste the text of any Amazon, Flipkart, or Meesho order email below—the parser will extract all fields and create a live order card immediately.")

            sample_choice = st.selectbox(
                "Load Sample Order Email to Test Parser",
                [
                    "Custom Paste (Type or Paste Below)",
                    "Sample Meesho Order Email",
                    "Sample Amazon Order Email",
                    "Sample Flipkart Order Email",
                ],
            )
            sample_texts = {
                "Custom Paste (Type or Paste Below)": "",
                "Sample Meesho Order Email": (
                    "Congratulations! You have received a new order from Meesho Supplier Panel.\n"
                    "Order ID: MSH-98241\n"
                    "AWB: DLV99283711IN\n"
                    "Product: Warm White Curtain String LED Lights (3x3m) | SKU: SKU-LED-300\n"
                    "Quantity: 2\n"
                    "Selling Price: ₹898\n"
                    "Payment Mode: Prepaid\n"
                    "Customer Name: Ankit Verma\n"
                    "City: Ranchi, Jharkhand - 834001"
                ),
                "Sample Amazon Order Email": (
                    "Amazon Seller Central - Sold, Ship Now!\n"
                    "Order ID: AMZ-408-9182\n"
                    "Tracking AWB: AMZ77412908IN\n"
                    "Item: Men Quilted Windproof Bomber Winter Jacket (SKU-JKT-804)\n"
                    "Qty: 1 | Price: Rs. 999 | Prepaid\n"
                    "Buyer: Neha Singh | City: Patna, Bihar - 800001"
                ),
                "Sample Flipkart Order Email": (
                    "Flipkart Seller Hub: New Order Alert\n"
                    "Order ID: FLK-OD88210\n"
                    "AWB: FMP55192034IN\n"
                    "Product: Artificial Areca Palm Indoor Plant with Pot (SKU-PLT-012)\n"
                    "Quantity: 1 | Amount: ₹599 | COD\n"
                    "Customer: Rohit Das | City: Kolkata, WB - 700091"
                ),
            }

            raw_email_input = st.text_area(
                "Order Email Content",
                value=sample_texts[sample_choice],
                height=190,
                placeholder="Paste your order notification email text here...",
            )

            if st.button("⚡ Parse Email & Push Live Order Card", use_container_width=True):
                if not raw_email_input.strip():
                    st.warning("Please paste an order email or select a sample email above.")
                else:
                    parsed_data = parse_order_email_text(raw_email_input)
                    if save_parsed_order_to_db(parsed_data):
                        st.success(
                            f"✅ Parsed **{parsed_data['platform']}** Order **`{parsed_data['order_id']}`** "
                            f"({parsed_data['product_name']} × {parsed_data['qty']}) and pushed to Live Order Feed!"
                        )
                        st.rerun()
                    else:
                        st.warning(f"Order `{parsed_data['order_id']}` is already imported in your Live Order Feed.")

    # --------------------------------------------------------------------------
    # TAB 3: SMART SKU BATCHING & BULK 4x6 SLIP STUDIO
    # --------------------------------------------------------------------------
    with tab3:
        st.subheader("Smart SKU-Wise Picking Queue & Bulk 4×6 Thermal Label Studio")
        st.caption("Orders are automatically grouped by SKU so packing staff can pick identical items together without warehouse confusion.")

        pending_df = orders_df[orders_df["status"].isin(["New Alert", "Packed"])]
        if pending_df.empty:
            st.success("All orders are already dispatched!")
        else:
            grouped = (
                pending_df.groupby(["sku", "product_name", "variant"], as_index=False)
                .agg(
                    Total_Orders=("order_id", "count"),
                    Total_Units_To_Pick=("qty", "sum"),
                    Platforms=("platform", lambda x: ", ".join(sorted(set(x)))),
                )
                .sort_values(by="Total_Units_To_Pick", ascending=False)
            )
            st.dataframe(grouped, use_container_width=True, hide_index=True)

            bulk_slip_html = generate_4x6_slip_html(pending_df.to_dict(orient="records"), user["store_name"])
            st.download_button(
                label=f"🖨️ Download Combined 4×6 Thermal Slip Sheet ({len(pending_df)} Labels Ready)",
                data=bulk_slip_html,
                file_name=f"OmniPack_Bulk_4x6_Slips_{datetime.now().strftime('%Y%m%d_%H%M')}.html",
                mime="text/html",
                use_container_width=True,
            )

    # --------------------------------------------------------------------------
    # TAB 4: RETURN FRAUD PROOF & COURIER HANDOVER VAULT
    # --------------------------------------------------------------------------
    with tab4:
        st.subheader("Return-Fraud Protection & Barcode Packing Proof Vault")
        st.caption("Capture packing photos or upload 10-second unboxing/packing videos linked to Order ID & AWB to win false return claims.")

        c_left, c_right = st.columns([1.1, 1], gap="large")
        with c_left:
            order_choices = orders_df["order_id"].tolist() if not orders_df.empty else []
            if order_choices:
                selected_oid = st.selectbox("Select Order ID / Scan AWB", order_choices)
                sel_row = orders_df[orders_df["order_id"] == selected_oid].iloc[0]
                st.info(f"**AWB:** {sel_row['awb_number']} | **Item:** {sel_row['product_name']} (Qty: {sel_row['qty']})")

                proof_mode = st.radio("Capture Method", ["Upload Packing Video / Photo File", "Live Smartphone Camera Snapshot"], horizontal=True)
                uploaded_proof = None
                if proof_mode == "Upload Packing Video / Photo File":
                    uploaded_proof = st.file_uploader("Upload Packing Video (MP4/MOV) or Photo (JPG/PNG)", type=["mp4", "mov", "jpg", "jpeg", "png"])
                else:
                    uploaded_proof = st.camera_input("Take Packing Proof Photo")

                notes = st.text_input("Seal / Condition Note", value="Item verified, bubble-wrapped, and thermal slip affixed cleanly.")
                if st.button("🔒 Save Tamper-Timestamped Proof to Vault", use_container_width=True):
                    fname = uploaded_proof.name if uploaded_proof is not None else f"Verified_Log_{selected_oid}.json"
                    with sqlite3.connect(DB_PATH, timeout=30.0) as conn:
                        conn.execute(
                            """
                            INSERT INTO proof_logs (order_id, awb_number, proof_type, file_name, recorded_by, notes, timestamp)
                            VALUES (?, ?, ?, ?, ?, ?, ?)
                            """,
                            (
                                selected_oid,
                                sel_row["awb_number"],
                                proof_mode,
                                fname,
                                current_phone,
                                notes,
                                datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
                            ),
                        )
                        conn.execute("UPDATE orders SET proof_recorded = 1 WHERE order_id = ?", (selected_oid,))
                        conn.commit()
                    st.success(f"Packing proof archived for {selected_oid} ({sel_row['awb_number']})!")
                    st.rerun()

        with c_right:
            st.markdown("**Archived Return-Claim Evidence Logs**")
            if proofs_df.empty:
                st.info("No packing proofs recorded yet. Save your first packing proof on the left.")
            else:
                st.dataframe(
                    proofs_df[["order_id", "awb_number", "file_name", "recorded_by", "timestamp"]],
                    use_container_width=True,
                    hide_index=True,
                )

    # --------------------------------------------------------------------------
    # TAB 5: CROSS-PLATFORM AUTO INVENTORY SYNC & PROFIT ANALYTICS
    # --------------------------------------------------------------------------
    with tab5:
        st.subheader("Real-Time Inventory Control & Channel Profit Breakdown")

        with st.expander("➕ Add New Product / SKU to Catalog"):
            with st.form("add_sku_form"):
                sc1, sc2 = st.columns(2)
                with sc1:
                    new_sku = st.text_input("SKU Code", placeholder="e.g., SKU-LMP-501")
                    new_pname = st.text_input("Product Title", placeholder="e.g., Wooden Wall Sconce LED Night Lamp")
                    new_var = st.text_input("Variant (Color / Size)", placeholder="e.g., Warm Walnut • 12W")
                with sc2:
                    new_icon = st.selectbox("Visual Category Icon", ["led", "plant", "jacket", "kids"])
                    new_stock = st.number_input("Initial Stock Qty", min_value=1, max_value=10000, value=20)
                    new_ucost = st.number_input("Product Manufacturing / Buy Cost (₹)", min_value=1.0, value=220.0)
                    new_sprice = st.number_input("Marketplace Selling Price (₹)", min_value=1.0, value=549.0)
                if st.form_submit_button("Save SKU to Catalog", use_container_width=True):
                    if new_sku.strip() and new_pname.strip():
                        with sqlite3.connect(DB_PATH, timeout=30.0) as conn:
                            conn.execute(
                                "INSERT OR REPLACE INTO inventory VALUES (?, ?, ?, ?, ?, ?, ?, 1, 1, 1, 1, ?)",
                                (
                                    new_sku.strip().upper(),
                                    new_pname.strip(),
                                    new_var.strip() or "Standard",
                                    new_icon,
                                    int(new_stock),
                                    float(new_ucost),
                                    float(new_sprice),
                                    datetime.now().strftime("%Y-%m-%d %H:%M"),
                                ),
                            )
                            conn.commit()
                        st.success(f"SKU {new_sku.upper()} added!")
                        st.rerun()

        for _, item in inv_df.iterrows():
            low_tag = "🔴 LOW STOCK" if item["stock_qty"] <= 5 else "🟢 HEALTHY"
            render_html(f"""
                <div class="order-card" style="padding:14px 16px;margin-bottom:8px;">
                    <div style="display:flex;flex-wrap:wrap;justify-content:space-between;align-items:center;gap:8px;">
                        <div>
                            <strong style="font-size:1.02rem;color:#0F172A;">{html.escape(item['product_name'])}</strong>
                            <span class="badge b-flipkart" style="margin-left:6px;">{html.escape(item['sku'])}</span>
                            <div style="font-size:0.84rem;color:#334155;margin-top:4px;font-weight:700;">
                                {html.escape(item['variant'])} • Cost: <strong>₹{item['unit_cost']:.0f}</strong> •
                                Price: <strong style="color:#059669 !important;">₹{item['selling_price']:.0f}</strong> • {low_tag}
                            </div>
                        </div>
                        <div style="font-size:0.84rem;color:#2563EB;font-weight:800;">
                            Stock: {int(item['stock_qty'])} Units
                        </div>
                    </div>
                </div>
            """)

            ic1, ic2 = st.columns([1.2, 1])
            with ic1:
                new_qty = st.number_input(
                    f"Warehouse Stock ({item['sku']})",
                    min_value=0,
                    max_value=5000,
                    value=int(item["stock_qty"]),
                    key=f"qty_{item['sku']}",
                )
            with ic2:
                st.write("")
                if st.button(f"🔄 Update {item['sku']}", key=f"sync_{item['sku']}", use_container_width=True):
                    with sqlite3.connect(DB_PATH, timeout=30.0) as conn:
                        conn.execute(
                            "UPDATE inventory SET stock_qty = ?, last_synced = ? WHERE sku = ?",
                            (int(new_qty), datetime.now().strftime("%Y-%m-%d %H:%M"), item["sku"]),
                        )
                        conn.commit()
                    st.toast(f"Stock updated to {new_qty}!", icon="🔄")
                    st.rerun()

        st.markdown("---")
        st.markdown("### Channel-Wise Net Profit & Sales Breakdown")
        if not orders_df.empty:
            ch_profit = orders_df.groupby("platform", as_index=False).agg(
                Orders=("order_id", "count"),
                Gross_Sales=("selling_price", "sum"),
                Net_Profit=("net_profit", "sum"),
            )
            max_sale = max(float(ch_profit["Gross_Sales"].max()), 1.0)
            for _, crow in ch_profit.iterrows():
                pct = min(100, int((float(crow["Gross_Sales"]) / max_sale) * 100))
                profit_pct = min(100, int((max(float(crow["Net_Profit"]), 0.0) / max_sale) * 100))
                render_html(f"""
                    <div class="order-card" style="padding:14px 16px;margin-bottom:10px;">
                        <div style="display:flex;justify-content:space-between;align-items:center;margin-bottom:8px;">
                            <strong style="font-size:1.05rem;color:#2563EB !important;">{html.escape(crow['platform'])} ({int(crow['Orders'])} Orders)</strong>
                            <span style="font-size:0.95rem;font-weight:900;color:#0F172A;">
                                Gross: ₹{crow['Gross_Sales']:,.0f} &nbsp;|&nbsp; <span style="color:#059669;">Net Profit: ₹{crow['Net_Profit']:,.0f}</span>
                            </span>
                        </div>
                        <div style="background:#E2E8F0;border-radius:999px;height:12px;overflow:hidden;margin-bottom:6px;">
                            <div style="background:linear-gradient(90deg,#2563EB,#60A5FA);width:{pct}%;height:100%;"></div>
                        </div>
                        <div style="background:#E2E8F0;border-radius:999px;height:10px;overflow:hidden;">
                            <div style="background:linear-gradient(90deg,#059669,#34D399);width:{profit_pct}%;height:100%;"></div>
                        </div>
                    </div>
                """)

    # --------------------------------------------------------------------------
    # TAB 6: ABOUT, PRIVACY POLICY, TERMS & SECURITY CENTER
    # --------------------------------------------------------------------------
    with tab6:
        st.subheader("Platform Governance, Security Center & About OmniPack AI")
        sub1, sub2, sub3, sub4 = st.tabs(["About OmniPack AI", "Privacy Policy", "Terms of Service", "Security & Password"])

        with sub1:
            st.markdown(
                """
                ### About OmniPack AI
                **OmniPack AI** is engineered specifically for modern multi-channel e-commerce sellers operating across
                **Amazon, Flipkart, Meesho, and Direct-to-Consumer (D2C) websites** without requiring complex marketplace developer APIs.

                **Core Mission:**
                - **Left-Side 3D Voice Copilot (OmniBot AI):** Floating white-and-cyan 3D robot watches live orders, answers app questions, calculates profit, downloads 4×6 slips/reports, and updates packing statuses automatically via voice commands.
                - **Gmail Order Email Parser:** Automatically converts order confirmation emails into visual packing alerts across all connected phones.
                - **Eliminate Packing Mistakes:** Every incoming order alert displays the exact product visual, SKU, color/size variant, and a print-ready 4×6 thermal shipping label.
                - **Protect Seller Margins:** Built-in net-profit calculation, high-RTO COD risk detection, and timestamped packing video/photo logs safeguard sellers against false returns.
                """
            )

        with sub2:
            st.markdown(
                """
                ### Privacy Policy (Effective 2026)
                1. **Data Collection Scope:** OmniPack AI processes order emails, SKU catalog details, shipping labels, and packing proof media strictly to fulfill seller operations.
                2. **Customer PII Protection:** Buyer names, addresses, and phone numbers are used solely for generating 4×6 shipping slips and courier handover manifests.
                3. **Zero Third-Party Monetization:** We never sell, rent, or share seller sales figures, supplier costs, or customer records with third-party advertisers.
                4. **User Rights (DPDP & GDPR Compliance):** Sellers retain full ownership of their workspace records and may export or permanently delete their account data at any time.
                """
            )

        with sub3:
            st.markdown(
                """
                ### Terms of Service
                1. **Authorized Seller Email Use:** Sellers must connect only authorized Gmail accounts receiving their own legitimate marketplace order notifications.
                2. **Packing Proof Integrity:** Video and photographic evidence stored in the Return-Fraud Vault must accurately reflect actual dispatched items.
                3. **Service Availability:** OmniPack AI provides real-time multi-device synchronization; sellers should maintain regular backups of thermal manifests and accounting exports.
                """
            )

        with sub4:
            st.markdown("### Update Account Password")
            with st.form("change_pwd_form"):
                cur_p = st.text_input("Current Password", type="password")
                new_p = st.text_input("New Password", type="password")
                conf_p = st.text_input("Confirm New Password", type="password")
                if st.form_submit_button("Update Account Password", use_container_width=True):
                    with sqlite3.connect(DB_PATH, timeout=30.0) as conn:
                        cur = conn.cursor()
                        cur.execute("SELECT pwd_hash, salt FROM users WHERE id = ?", (user["id"],))
                        row_u = cur.fetchone()
                    if not row_u or not verify_password(cur_p, row_u[0], row_u[1]):
                        st.error("Current password is incorrect.")
                    elif len(new_p) < 6 or new_p != conf_p:
                        st.warning("New passwords must match and be at least 6 characters long.")
                    else:
                        nh, ns = hash_password(new_p)
                        with sqlite3.connect(DB_PATH, timeout=30.0) as conn:
                            conn.execute("UPDATE users SET pwd_hash = ?, salt = ? WHERE id = ?", (nh, ns, user["id"]))
                            conn.commit()
                        st.success("Password updated securely with PBKDF2-SHA256 encryption!")

            st.markdown("### Register Additional Team Phone")
            with st.form("add_phone_form"):
                d_name = st.text_input("Phone Label", placeholder="e.g., Phone #4 • Evening Shift Packer")
                d_role = st.text_input("Assigned Role", placeholder="e.g., Slip Printing & Packing")
                d_model = st.text_input("Device Info", value="Android 15 • 5G")
                if st.form_submit_button("Connect Phone to Workspace", use_container_width=True):
                    if d_name.strip():
                        with sqlite3.connect(DB_PATH, timeout=30.0) as conn:
                            conn.execute(
                                "INSERT INTO devices (device_name, role, phone_model, status, last_ping) VALUES (?, ?, ?, ?, ?)",
                                (d_name.strip(), d_role.strip() or "Team Member", d_model.strip(), "Online", datetime.now().strftime("%H:%M:%S")),
                            )
                            conn.commit()
                        st.success(f"{d_name} connected to multi-phone sync!")
                        st.rerun()

    render_footer()

    # Render Always-Active Bottom-Left Floating Glossy 3D White-Cyan Robot Copilot
    render_floating_left_robot_copilot(
        user=user,
        orders_df=orders_df,
        inv_df=inv_df,
        devices=devices,
        proofs_df=proofs_df,
        current_phone=current_phone,
        last_action_feedback=last_action_feedback,
    )


# ==============================================================================
# ENTRY POINT
# ==============================================================================
def main():
    init_db()
    restore_persistent_session()
    inject_custom_css()
    if "user" not in st.session_state:
        render_auth_screen()
    else:
        render_workspace()


if __name__ == "__main__":
    main()
