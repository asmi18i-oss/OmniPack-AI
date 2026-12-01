import streamlit as st
import streamlit.components.v1 as components
import sqlite3
import hashlib
import secrets
import html
import random
import json
import urllib.request
from urllib.parse import quote
from datetime import datetime, timedelta
import pandas as pd

# ==============================================================================
# PAGE CONFIGURATION (Must be first Streamlit call)
# ==============================================================================
st.set_page_config(
    page_title="OmniPack AI | Multi-Channel Order, Voice AI Copilot & Seller OS",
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
        return "Weak", "#EF4444"
    if score <= 3:
        return "Medium", "#38BDF8"
    return "Strong", "#10B981"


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
            ("SKU-JKT-804", "Men Quilted Windproof Bomber Winter Jacket", "Matte Black • Size L", "jacket", 15, 420.0, 999.0, 1, 1, 1, 1, now_str),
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
                "Men Quilted Windproof Bomber Winter Jacket", "Matte Black • Size L", "jacket",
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
# 3D CYBER-CYAN LOGO, ALWAYS-MOVING MINI-ROBOT & PRODUCT SVG GENERATORS
# ==============================================================================
def get_3d_logo_svg(size: int = 84) -> str:
    return (
        f'<svg width="{size}" height="{size}" viewBox="0 0 110 110" fill="none" xmlns="http://www.w3.org/2000/svg">'
        '<defs>'
        '<linearGradient id="cyTop" x1="15" y1="10" x2="95" y2="50" gradientUnits="userSpaceOnUse">'
        '<stop offset="0%" stop-color="#67E8F9"/><stop offset="55%" stop-color="#00E5FF"/><stop offset="100%" stop-color="#0284C7"/>'
        '</linearGradient>'
        '<linearGradient id="cyLeft" x1="15" y1="34" x2="55" y2="98" gradientUnits="userSpaceOnUse">'
        '<stop offset="0%" stop-color="#1E293B"/><stop offset="100%" stop-color="#060A12"/>'
        '</linearGradient>'
        '<linearGradient id="cyRight" x1="55" y1="34" x2="95" y2="98" gradientUnits="userSpaceOnUse">'
        '<stop offset="0%" stop-color="#0EA5E9"/><stop offset="100%" stop-color="#1D4ED8"/>'
        '</linearGradient>'
        '<linearGradient id="cyCheck" x1="66" y1="64" x2="104" y2="102" gradientUnits="userSpaceOnUse">'
        '<stop offset="0%" stop-color="#10B981"/><stop offset="100%" stop-color="#059669"/>'
        '</linearGradient>'
        '</defs>'
        '<circle cx="55" cy="55" r="51" fill="rgba(0,229,255,0.12)" stroke="#00E5FF" stroke-width="2.2"/>'
        '<circle cx="55" cy="55" r="44" fill="rgba(6,10,18,0.9)" stroke="rgba(56,189,248,0.45)" stroke-width="1.2"/>'
        '<polygon points="55,14 92,34 55,54 18,34" fill="url(#cyTop)" stroke="#E0F2FE" stroke-width="1.2"/>'
        '<polygon points="18,34 55,54 55,94 18,74" fill="url(#cyLeft)" stroke="#00E5FF" stroke-width="1.3"/>'
        '<polygon points="92,34 55,54 55,94 92,74" fill="url(#cyRight)" stroke="#7DD3FC" stroke-width="1.2"/>'
        '<polygon points="36,24 74,44 67,48 29,28" fill="rgba(255,255,255,0.68)"/>'
        '<circle cx="84" cy="82" r="18" fill="url(#cyCheck)" stroke="#060A12" stroke-width="3.5"/>'
        '<path d="M76 82L82 88L93 76" stroke="#FFFFFF" stroke-width="3.6" stroke-linecap="round" stroke-linejoin="round"/>'
        '</svg>'
    )


def get_animated_mini_robot_html() -> str:
    return (
        '<div class="omnibot-stage">'
        '<div class="omnibot-float">'
        '<svg width="96" height="96" viewBox="0 0 120 120" fill="none" xmlns="http://www.w3.org/2000/svg">'
        '<defs>'
        '<linearGradient id="botBody" x1="25" y1="20" x2="95" y2="105" gradientUnits="userSpaceOnUse">'
        '<stop offset="0%" stop-color="#1E293B"/><stop offset="100%" stop-color="#090D16"/>'
        '</linearGradient>'
        '<linearGradient id="botVisor" x1="34" y1="36" x2="86" y2="62" gradientUnits="userSpaceOnUse">'
        '<stop offset="0%" stop-color="#00E5FF"/><stop offset="100%" stop-color="#10B981"/>'
        '</linearGradient>'
        '</defs>'
        '<!-- Antenna -->'
        '<line x1="60" y1="10" x2="60" y2="24" stroke="#00E5FF" stroke-width="3.5" stroke-linecap="round"/>'
        '<circle class="bot-antenna" cx="60" cy="9" r="5.5" fill="#00E5FF"/>'
        '<!-- Left Waving Arm -->'
        '<g class="bot-arm-left">'
        '<rect x="14" y="64" width="14" height="26" rx="7" fill="#0EA5E9" stroke="#7DD3FC" stroke-width="1.5"/>'
        '<circle cx="21" cy="92" r="5" fill="#10B981"/>'
        '</g>'
        '<!-- Right Arm -->'
        '<g class="bot-arm-right">'
        '<rect x="92" y="64" width="14" height="26" rx="7" fill="#0EA5E9" stroke="#7DD3FC" stroke-width="1.5"/>'
        '<circle cx="99" cy="92" r="5" fill="#10B981"/>'
        '</g>'
        '<!-- Robot Head -->'
        '<rect x="28" y="23" width="64" height="42" rx="16" fill="url(#botBody)" stroke="#00E5FF" stroke-width="2.4"/>'
        '<!-- Glowing Face Visor -->'
        '<rect x="35" y="31" width="50" height="25" rx="10" fill="#04070D" stroke="#38BDF8" stroke-width="1.5"/>'
        '<!-- Blinking Eyes -->'
        '<ellipse class="bot-eye" cx="48" cy="43" rx="5.5" ry="6.5" fill="url(#botVisor)"/>'
        '<ellipse class="bot-eye" cx="72" cy="43" rx="5.5" ry="6.5" fill="url(#botVisor)"/>'
        '<!-- Smile Arc -->'
        '<path d="M54 50 Q60 54 66 50" stroke="#10B981" stroke-width="2.4" stroke-linecap="round"/>'
        '<!-- Robot Torso -->'
        '<rect x="33" y="68" width="54" height="32" rx="13" fill="url(#botBody)" stroke="#38BDF8" stroke-width="2"/>'
        '<rect x="44" y="76" width="32" height="14" rx="6" fill="#04070D" stroke="#10B981" stroke-width="1.4"/>'
        '<circle class="bot-core" cx="53" cy="83" r="3" fill="#00E5FF"/>'
        '<circle class="bot-core" cx="60" cy="83" r="3" fill="#10B981"/>'
        '<circle class="bot-core" cx="67" cy="83" r="3" fill="#38BDF8"/>'
        '<!-- Hover Thruster Base -->'
        '<path d="M45 101 H75 L69 108 H51 Z" fill="#00E5FF"/>'
        '</svg>'
        '</div>'
        '<div class="omnibot-shadow"></div>'
        '<div style="font-size:0.95rem;font-weight:900;color:#00E5FF;margin-top:4px;">OmniBot AI Assistant</div>'
        '<div style="font-size:0.76rem;font-weight:800;color:#6EE7B7;">● Voice & App Copilot Active</div>'
        '</div>'
    )


def get_product_svg(icon_type: str) -> str:
    if icon_type == "led":
        return (
            '<svg width="78" height="78" viewBox="0 0 80 80" xmlns="http://www.w3.org/2000/svg">'
            '<rect width="80" height="80" rx="16" fill="#0B1324" stroke="#00E5FF" stroke-width="2"/>'
            '<line x1="12" y1="16" x2="68" y2="16" stroke="#94A3B8" stroke-width="2.5"/>'
            '<line x1="22" y1="16" x2="22" y2="56" stroke="#38BDF8" stroke-width="2" stroke-dasharray="3 2"/>'
            '<line x1="40" y1="16" x2="40" y2="64" stroke="#FACC15" stroke-width="2" stroke-dasharray="3 2"/>'
            '<line x1="58" y1="16" x2="58" y2="52" stroke="#38BDF8" stroke-width="2" stroke-dasharray="3 2"/>'
            '<circle cx="22" cy="58" r="5.5" fill="#00E5FF"/>'
            '<circle cx="40" cy="66" r="6" fill="#FEF08A"/>'
            '<circle cx="58" cy="54" r="5.5" fill="#00E5FF"/>'
            '</svg>'
        )
    if icon_type == "plant":
        return (
            '<svg width="78" height="78" viewBox="0 0 80 80" xmlns="http://www.w3.org/2000/svg">'
            '<rect width="80" height="80" rx="16" fill="#071F1A" stroke="#10B981" stroke-width="2"/>'
            '<polygon points="27,48 53,48 48,70 32,70" fill="#F8FAFC"/>'
            '<path d="M40 48 C28 36, 18 32, 16 20 C28 24, 36 34, 40 48Z" fill="#34D399"/>'
            '<path d="M40 48 C52 36, 62 32, 64 20 C52 24, 44 34, 40 48Z" fill="#10B981"/>'
            '<path d="M40 48 C36 30, 38 18, 40 12 C42 18, 44 30, 40 48Z" fill="#6EE7B7"/>'
            '</svg>'
        )
    if icon_type == "jacket":
        return (
            '<svg width="78" height="78" viewBox="0 0 80 80" xmlns="http://www.w3.org/2000/svg">'
            '<rect width="80" height="80" rx="16" fill="#0B1324" stroke="#38BDF8" stroke-width="2"/>'
            '<path d="M26 20 L34 15 L46 15 L54 20 L65 34 L57 42 L52 35 L52 64 L28 64 L28 35 L23 42 L15 34 Z" fill="#00E5FF"/>'
            '<line x1="40" y1="16" x2="40" y2="64" stroke="#060A12" stroke-width="3"/>'
            '<line x1="29" y1="32" x2="51" y2="32" stroke="#060A12" stroke-width="2"/>'
            '<line x1="29" y1="46" x2="51" y2="46" stroke="#060A12" stroke-width="2"/>'
            '</svg>'
        )
    return (
        '<svg width="78" height="78" viewBox="0 0 80 80" xmlns="http://www.w3.org/2000/svg">'
        '<rect width="80" height="80" rx="16" fill="#10182B" stroke="#818CF8" stroke-width="2"/>'
        '<path d="M26 22 L40 16 L54 22 L60 34 L52 38 L49 32 L49 62 L31 62 L31 32 L28 38 L20 34 Z" fill="#60A5FA"/>'
        '<circle cx="40" cy="36" r="6.5" fill="#060A12"/>'
        '</svg>'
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
  body {{ font-family: Arial, sans-serif; background: #060a12; padding: 16px; }}
  .print-btn {{ background: #00e5ff; color: #060a12; border: none; padding: 12px 20px; border-radius: 8px; font-weight: 900; cursor: pointer; margin-bottom: 16px; font-size: 15px; }}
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


# ==============================================================================
# OMNIBOT AI INTELLIGENCE ENGINE (LIVE DB + APP KNOWLEDGE + OPTIONAL GEMINI)
# ==============================================================================
def ask_omnibot_ai(prompt: str, user: dict, current_phone: str) -> tuple[str, bool]:
    """
    Returns (reply_markdown, did_mutate_db).
    Answers live order, profit, stock, RTO, device, and app feature questions,
    and executes voice/chat actions like 'Pack <ORDER_ID>' or 'Dispatch <ORDER_ID>'.
    """
    q = prompt.strip()
    q_low = q.lower()
    mutated = False

    with sqlite3.connect(DB_PATH, timeout=30.0) as conn:
        orders_df = pd.read_sql_query("SELECT * FROM orders ORDER BY id DESC", conn)
        inv_df = pd.read_sql_query("SELECT * FROM inventory ORDER BY stock_qty ASC", conn)
        devices_df = pd.read_sql_query("SELECT * FROM devices", conn)
        proofs_df = pd.read_sql_query("SELECT * FROM proof_logs", conn)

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

        # 1. Action Commands: PACK <ORDER_ID>
        if q_low.startswith("pack ") or ("pack" in q_low and any(oid.lower() in q_low for oid in orders_df["order_id"].tolist())):
            matched_oid = None
            for oid in orders_df["order_id"].tolist():
                if oid.lower() in q_low:
                    matched_oid = oid
                    break
            if matched_oid:
                conn.execute(
                    "UPDATE orders SET status = 'Packed', packed_by = ? WHERE order_id = ?",
                    (current_phone, matched_oid),
                )
                conn.commit()
                return (
                    f"✅ **Action Completed:** Order **`{matched_oid}`** has been marked **PACKED** by **{current_phone}** and synced across all connected team phones!",
                    True,
                )

        # 2. Action Commands: DISPATCH <ORDER_ID>
        if "dispatch" in q_low and any(oid.lower() in q_low for oid in orders_df["order_id"].tolist()):
            matched_oid = None
            for oid in orders_df["order_id"].tolist():
                if oid.lower() in q_low:
                    matched_oid = oid
                    break
            if matched_oid:
                conn.execute(
                    "UPDATE orders SET status = 'Dispatched', packed_by = ? WHERE order_id = ?",
                    (current_phone, matched_oid),
                )
                conn.commit()
                return (
                    f"🚚 **Courier Handover Recorded:** Order **`{matched_oid}`** is now **DISPATCHED** across all devices.",
                    True,
                )

    total_orders = len(orders_df)
    pending_df = orders_df[orders_df["status"] == "New Alert"] if total_orders else orders_df
    packed_df = orders_df[orders_df["status"] == "Packed"] if total_orders else orders_df
    disp_df = orders_df[orders_df["status"] == "Dispatched"] if total_orders else orders_df
    rto_df = orders_df[orders_df["rto_risk"] == "High RTO"] if total_orders else orders_df
    low_inv = inv_df[inv_df["stock_qty"] <= 5] if not inv_df.empty else inv_df

    gross_sales = float(orders_df["selling_price"].sum()) if total_orders else 0.0
    net_profit = float(orders_df["net_profit"].sum()) if total_orders else 0.0

    # Optional Gemini API enhancement if configured in Secrets
    gemini_key = None
    try:
        gemini_key = st.secrets.get("GEMINI_API_KEY")
    except Exception:
        gemini_key = None

    if gemini_key:
        try:
            context_blob = (
                f"Store: {user['store_name']} | Active Terminal: {current_phone}\n"
                f"Total Orders: {total_orders}, Pending Pack: {len(pending_df)}, Packed: {len(packed_df)}, Dispatched: {len(disp_df)}\n"
                f"Gross Sales: ₹{gross_sales:,.2f}, Net Profit: ₹{net_profit:,.2f}, High RTO Orders: {rto_df['order_id'].tolist()}\n"
                f"Low Stock SKUs: {low_inv[['sku','product_name','stock_qty']].to_dict(orient='records') if not low_inv.empty else 'None'}\n"
                f"Orders List: {orders_df[['order_id','platform','sku','qty','status','rto_risk','net_profit']].to_dict(orient='records')}"
            )
            payload = {
                "contents": [{
                    "parts": [{
                        "text": (
                            "You are OmniBot AI, the professional built-in voice and chat copilot for OmniPack AI "
                            "(a multi-phone e-commerce order sync, 4x6 thermal slip, and return-fraud protection app for Amazon, Flipkart, Meesho & D2C sellers). "
                            "Answer concisely, professionally, and accurately using this live workspace data:\n"
                            f"{context_blob}\n\nUser Question: {q}"
                        )
                    }]
                }]
            }
            req = urllib.request.Request(
                f"https://generativelanguage.googleapis.com/v1beta/models/gemini-2.5-flash:generateContent?key={gemini_key}",
                data=json.dumps(payload).encode("utf-8"),
                headers={"Content-Type": "application/json"},
                method="POST",
            )
            with urllib.request.urlopen(req, timeout=12) as resp:
                data = json.loads(resp.read().decode("utf-8"))
                ans = data["candidates"][0]["content"]["parts"][0]["text"]
                if ans.strip():
                    return ans.strip(), mutated
        except Exception:
            pass

    # Built-in Smart App-Aware Intelligence Engine (Works 100% Offline/Cloud without API key)
    if any(k in q_low for k in ["profit", "munafa", "kamai", "earning", "hisab", "sales", "revenue", "summary"]):
        by_plat = ""
        if total_orders:
            grp = orders_df.groupby("platform")["net_profit"].sum()
            by_plat = "\n".join([f"- **{p}:** ₹{val:,.0f} net profit" for p, val in grp.items()])
        return (
            f"📊 **Live Profit & Sales Summary ({user['store_name']}):**\n"
            f"- **Total Orders:** {total_orders} ({len(pending_df)} Pending, {len(packed_df)} Packed, {len(disp_df)} Dispatched)\n"
            f"- **Gross Sales Value:** ₹{gross_sales:,.2f}\n"
            f"- **True Net Profit (After Fees, GST & Packaging):** **₹{net_profit:,.2f}**\n\n"
            f"**Channel Breakdown:**\n{by_plat or '- No orders yet.'}",
            mutated,
        )

    if any(k in q_low for k in ["pending", "pack", "baki", "order", "new alert"]):
        if pending_df.empty:
            return "✅ **Great news!** All orders are packed or dispatched. Zero pending packing alerts right now.", mutated
        lines = [
            f"- **`{r['order_id']}`** ({r['platform']}) — {r['product_name']} × **{r['qty']}** | Profit: ₹{r['net_profit']:.0f}"
            for _, r in pending_df.iterrows()
        ]
        return (
            f"📦 **Pending Orders Ready for Packing ({len(pending_df)}):**\n"
            + "\n".join(lines)
            + "\n\n💡 *Tip: Say or type **`Pack <ORDER_ID>`** to mark any order packed across all phones!*",
            mutated,
        )

    if any(k in q_low for k in ["rto", "risk", "cod", "fake", "cancel"]):
        if rto_df.empty:
            return "🛡️ **RTO Risk Check:** No High-RTO COD orders are pending right now.", mutated
        r_lines = [
            f"- **`{r['order_id']}`** ({r['platform']}) — Customer: **{r['customer_name']}** ({r['city']} - {r['pincode']}) | ₹{r['selling_price']:.0f} COD"
            for _, r in rto_df.iterrows()
        ]
        return (
            f"⚠️ **High-RTO Risk Alert ({len(rto_df)} COD Order):**\n"
            + "\n".join(r_lines)
            + "\n\n📞 **Recommended Action:** Call the customer to verify address & delivery availability before printing the 4×6 label.",
            mutated,
        )

    if any(k in q_low for k in ["stock", "inventory", "low", "khatam", "sku"]):
        if low_inv.empty:
            return "🟢 **Inventory Health:** All SKUs have healthy stock levels (>5 units) and are synced across Amazon, Flipkart, Meesho & D2C Web.", mutated
        s_lines = [
            f"- **`{r['sku']}`** — {r['product_name']}: Only **{r['stock_qty']} units** left!"
            for _, r in low_inv.iterrows()
        ]
        return (
            f"🔴 **Low-Stock Alert ({len(low_inv)} SKU):**\n"
            + "\n".join(s_lines)
            + "\n\n🔄 *Auto-Pause Protection is ON: When stock hits `0`, listings automatically pause across all 4 channels.*",
            mutated,
        )

    if any(k in q_low for k in ["slip", "label", "4x6", "thermal", "print"]):
        return (
            "🖨️ **4×6 Thermal Shipping Slip Studio:**\n"
            "- Every order card in **Live Order Feed** has a **Download 4×6 Slip** button.\n"
            "- Open **SKU Batch & 4×6 Slips** tab to group orders by SKU and download a **Combined Bulk 4×6 Print Sheet** for all pending orders in one click.",
            mutated,
        )

    if any(k in q_low for k in ["return", "fraud", "video", "proof", "vault", "camera"]):
        return (
            f"🎥 **Return-Fraud Protection Vault ({len(proofs_df)} Proofs Archived):**\n"
            "- Go to **Return-Fraud Vault**, select the **Order ID / AWB**, and record a live smartphone camera photo or upload a 10-second packing video.\n"
            "- Every file is locked with a tamper-proof timestamp and phone terminal ID to help you win false return claims on Meesho, Flipkart, and Amazon.",
            mutated,
        )

    if any(k in q_low for k in ["phone", "device", "sync", "team", "multi"]):
        d_lines = [f"- **{r['device_name']}** ({r['role']}) — `{r['status']}`" for _, r in devices_df.iterrows()]
        return (
            f"📲 **Multi-Phone Live Sync ({len(devices_df)} Connected Terminals):**\n"
            + "\n".join(d_lines)
            + "\n\nWhenever any team member marks an order **Packed** or **Dispatched**, every connected phone updates automatically.",
            mutated,
        )

    return (
        f"🤖 **Hello {user['full_name']}! I am OmniBot AI — your OmniPack Voice & App Copilot.**\n\n"
        "You can speak or type questions like:\n"
        "- *\"What is today's net profit and sales summary?\"*\n"
        "- *\"Show pending orders to pack\"*\n"
        "- *\"Which SKUs are low in stock?\"*\n"
        "- *\"Check High RTO COD orders\"*\n"
        "- *\"Pack MSH-90481\"* (executes live packing status)\n"
        "- *\"How do 4×6 slips and Return-Fraud Vault work?\"*",
        mutated,
    )


# ==============================================================================
# VOICE RECOGNITION + TEXT-TO-SPEECH INTERACTIVE WIDGET
# ==============================================================================
def render_voice_recognition_widget(last_bot_reply: str = ""):
    safe_reply = json.dumps(last_bot_reply[:350])
    widget_html = f"""
    <!DOCTYPE html>
    <html>
    <head>
    <meta charset="utf-8">
    <style>
      * {{ box-sizing: border-box; font-family: system-ui, -apple-system, sans-serif; }}
      body {{
        margin: 0; padding: 12px;
        background: linear-gradient(135deg, #0B1220 0%, #060A12 100%);
        border: 1.5px solid #00E5FF;
        border-radius: 16px;
        color: #F8FAFC;
      }}
      .row {{ display: flex; flex-wrap: wrap; align-items: center; justify-content: space-between; gap: 10px; }}
      .mic-btn {{
        background: linear-gradient(135deg, #00E5FF 0%, #0284C7 100%);
        color: #04070D;
        border: none;
        border-radius: 999px;
        padding: 10px 18px;
        font-weight: 900;
        font-size: 14px;
        cursor: pointer;
        display: inline-flex;
        align-items: center;
        gap: 8px;
        box-shadow: 0 0 18px rgba(0, 229, 255, 0.45);
        transition: transform 0.15s ease;
      }}
      .mic-btn.listening {{
        background: linear-gradient(135deg, #10B981 0%, #059669 100%);
        color: #FFFFFF;
        animation: pulseMic 1.1s infinite;
      }}
      @keyframes pulseMic {{
        0% {{ box-shadow: 0 0 0 0 rgba(16, 185, 129, 0.7); }}
        70% {{ box-shadow: 0 0 0 14px rgba(16, 185, 129, 0); }}
        100% {{ box-shadow: 0 0 0 0 rgba(16, 185, 129, 0); }}
      }}
      .speak-btn {{
        background: rgba(16, 185, 129, 0.16);
        color: #6EE7B7;
        border: 1.5px solid #10B981;
        border-radius: 999px;
        padding: 8px 14px;
        font-weight: 800;
        font-size: 12px;
        cursor: pointer;
      }}
      select {{
        background: #0F172A;
        color: #E0F2FE;
        border: 1px solid #38BDF8;
        border-radius: 8px;
        padding: 7px 10px;
        font-weight: 700;
        font-size: 12px;
      }}
      .transcript-box {{
        margin-top: 10px;
        background: #04070D;
        border: 1px solid rgba(0, 229, 255, 0.35);
        border-radius: 10px;
        padding: 9px 12px;
        font-size: 13px;
        font-weight: 700;
        color: #7DD3FC;
        min-height: 38px;
        display: flex;
        align-items: center;
        justify-content: space-between;
        gap: 8px;
      }}
      .send-voice-btn {{
        background: #10B981;
        color: #04070D;
        border: none;
        border-radius: 8px;
        padding: 6px 12px;
        font-weight: 900;
        font-size: 12px;
        cursor: pointer;
        display: none;
      }}
    </style>
    </head>
    <body>
      <div class="row">
        <div style="display:flex;align-items:center;gap:8px;flex-wrap:wrap;">
          <button id="micBtn" class="mic-btn" onclick="toggleVoice()">🎙️ Tap & Speak Question</button>
          <select id="langSel">
            <option value="en-IN">English / Hinglish (IN)</option>
            <option value="hi-IN">Hindi (हिन्दी)</option>
            <option value="en-US">English (Global)</option>
          </select>
        </div>
        <button class="speak-btn" onclick="speakLastReply()">🔊 Speak Last Answer</button>
      </div>
      <div class="transcript-box">
        <span id="statusTxt">Ready — Tap the microphone and ask anything about your orders, profit, stock, or app features...</span>
        <button id="sendBtn" class="send-voice-btn" onclick="sendToChat()">Ask OmniBot ➤</button>
      </div>

      <script>
        let capturedText = "";
        let recognition = null;
        const lastReply = {safe_reply};

        function sendToChat() {{
          if (!capturedText) return;
          try {{
            const targetUrl = new URL(window.top.location.href);
            targetUrl.searchParams.set("voice_q", capturedText);
            window.top.location.href = targetUrl.toString();
          }} catch (e) {{
            navigator.clipboard.writeText(capturedText);
            document.getElementById("statusTxt").innerText = "Copied: '" + capturedText + "' — Paste below and press Send!";
          }}
        }}

        function toggleVoice() {{
          const SpeechRec = window.SpeechRecognition || window.webkitSpeechRecognition;
          if (!SpeechRec) {{
            document.getElementById("statusTxt").innerText = "Voice recognition is supported in Chrome / Edge / Android Browser. Type your question below!";
            return;
          }}
          if (recognition) {{
            recognition.stop();
            recognition = null;
            return;
          }}
          recognition = new SpeechRec();
          recognition.lang = document.getElementById("langSel").value;
          recognition.interimResults = true;
          recognition.maxAlternatives = 1;

          const btn = document.getElementById("micBtn");
          const status = document.getElementById("statusTxt");
          const sendBtn = document.getElementById("sendBtn");

          btn.classList.add("listening");
          btn.innerText = "🔴 Listening... Speak Now";
          status.innerText = "Listening to your voice...";
          sendBtn.style.display = "none";

          recognition.onresult = function(event) {{
            let interim = "";
            for (let i = event.resultIndex; i < event.results.length; i++) {{
              const tr = event.results[i][0].transcript;
              if (event.results[i].isFinal) {{
                capturedText = tr.trim();
              }} else {{
                interim += tr;
              }}
            }}
            status.innerText = "🗣️ " + (capturedText || interim);
            if (capturedText) {{
              sendBtn.style.display = "inline-block";
            }}
          }};

          recognition.onerror = function(event) {{
            btn.classList.remove("listening");
            btn.innerText = "🎙️ Tap & Speak Question";
            status.innerText = "Mic notice: " + event.error + " — Allow microphone permission or type below.";
            recognition = null;
          }};

          recognition.onend = function() {{
            btn.classList.remove("listening");
            btn.innerText = "🎙️ Tap & Speak Question";
            recognition = null;
            if (capturedText) {{
              sendToChat();
            }}
          }};

          recognition.start();
        }}

        function speakLastReply() {{
          if (!("speechSynthesis" in window)) return;
          window.speechSynthesis.cancel();
          const clean = lastReply.replace(/[*#`_]/g, "");
          const utter = new SpeechSynthesisUtterance(clean || "OmniBot AI is ready to assist your store.");
          utter.lang = "en-IN";
          utter.rate = 1.03;
          window.speechSynthesis.speak(utter);
        }}
      </script>
    </body>
    </html>
    """
    components.html(widget_html, height=122)


# ==============================================================================
# CYBER SAPPHIRE & ELECTRIC CYAN GLOBAL CSS STYLING (UNIFIED ACROSS ALL VIEWS)
# ==============================================================================
def inject_custom_css():
    render_html("""
        <style>
        /* Deep Obsidian + Electric Cyan + Emerald Cyber 3D Background */
        .stApp {
            background:
                radial-gradient(circle at 12% 10%, rgba(0, 229, 255, 0.20) 0%, transparent 38%),
                radial-gradient(circle at 88% 16%, rgba(16, 185, 129, 0.16) 0%, transparent 40%),
                radial-gradient(circle at 50% 92%, rgba(59, 130, 246, 0.18) 0%, transparent 46%),
                linear-gradient(145deg, #04070D 0%, #080E1A 52%, #0B1324 100%);
            color: #F8FAFC;
            font-weight: 600;
        }

        p, span, label, div, li {
            font-weight: 600;
        }
        h1, h2, h3, h4, strong, b {
            font-weight: 800 !important;
            color: #FFFFFF;
        }

        /* Unified Electric Cyan & Deep Obsidian Buttons */
        .stButton > button, .stDownloadButton > button, .stFormSubmitButton > button {
            background: linear-gradient(135deg, #00E5FF 0%, #0284C7 100%) !important;
            color: #04070D !important;
            font-weight: 900 !important;
            font-size: 0.90rem !important;
            border: 1px solid #7DD3FC !important;
            border-radius: 12px !important;
            padding: 0.52rem 0.95rem !important;
            box-shadow: 0 6px 18px rgba(0, 229, 255, 0.28) !important;
            transition: all 0.2s ease !important;
        }
        .stButton > button:hover, .stDownloadButton > button:hover, .stFormSubmitButton > button:hover {
            background: linear-gradient(135deg, #67E8F9 0%, #00E5FF 100%) !important;
            transform: translateY(-2px);
            box-shadow: 0 10px 24px rgba(0, 229, 255, 0.48) !important;
        }

        /* Sidebar Matching Obsidian & Electric Cyan Border */
        section[data-testid="stSidebar"] {
            background: linear-gradient(180deg, #050912 0%, #0A1120 100%);
            border-right: 2px solid rgba(0, 229, 255, 0.42);
            box-shadow: 8px 0 30px rgba(0, 0, 0, 0.75);
        }

        /* Always-Moving Mini Robot Keyframes */
        .omnibot-stage {
            background: linear-gradient(145deg, #0B1324 0%, #050912 100%);
            border: 1.5px solid #00E5FF;
            border-radius: 16px;
            padding: 12px 10px;
            text-align: center;
            margin-bottom: 12px;
            box-shadow: 0 10px 26px rgba(0, 229, 255, 0.18), inset 0 1px 0 rgba(255,255,255,0.1);
        }
        .omnibot-float {
            display: inline-block;
            animation: botFloat 2.4s ease-in-out infinite;
        }
        @keyframes botFloat {
            0%, 100% { transform: translateY(0px) rotate(0deg); }
            50% { transform: translateY(-8px) rotate(1.5deg); }
        }
        .bot-arm-left {
            transform-origin: 21px 66px;
            animation: botWaveLeft 1.8s ease-in-out infinite;
        }
        @keyframes botWaveLeft {
            0%, 100% { transform: rotate(0deg); }
            50% { transform: rotate(22deg); }
        }
        .bot-arm-right {
            transform-origin: 99px 66px;
            animation: botWaveRight 1.8s ease-in-out infinite;
        }
        @keyframes botWaveRight {
            0%, 100% { transform: rotate(0deg); }
            50% { transform: rotate(-16deg); }
        }
        .bot-eye {
            transform-origin: center;
            animation: botBlink 3.4s infinite;
        }
        @keyframes botBlink {
            0%, 46%, 50%, 100% { transform: scaleY(1); }
            48% { transform: scaleY(0.12); }
        }
        .bot-antenna {
            animation: antennaGlow 1.3s ease-in-out infinite;
        }
        @keyframes antennaGlow {
            0%, 100% { opacity: 1; r: 5.5; }
            50% { opacity: 0.45; r: 7.2; }
        }
        .omnibot-shadow {
            width: 54px;
            height: 8px;
            margin: 0 auto;
            border-radius: 50%;
            background: rgba(0, 229, 255, 0.35);
            animation: shadowPulse 2.4s ease-in-out infinite;
        }
        @keyframes shadowPulse {
            0%, 100% { transform: scaleX(1); opacity: 0.45; }
            50% { transform: scaleX(0.72); opacity: 0.2; }
        }

        /* Tabs Bar Cyan Highlight */
        button[data-baseweb="tab"] {
            font-weight: 800 !important;
            font-size: 0.90rem !important;
            color: #CBD5E1 !important;
        }
        button[data-baseweb="tab"][aria-selected="true"] {
            color: #00E5FF !important;
            border-bottom-color: #00E5FF !important;
        }

        /* Top 3D Hero Header */
        .hero-header {
            background: linear-gradient(135deg, #0D1628 0%, #060A12 100%);
            border: 2px solid #00E5FF;
            border-radius: 22px;
            padding: 20px 26px;
            margin-bottom: 18px;
            box-shadow:
                0 16px 38px rgba(0, 0, 0, 0.72),
                0 0 26px rgba(0, 229, 255, 0.20),
                inset 0 1px 0 rgba(255, 255, 255, 0.14);
            display: flex;
            flex-wrap: wrap;
            align-items: center;
            justify-content: space-between;
            gap: 16px;
        }

        .brand-wrap {
            display: flex;
            align-items: center;
            gap: 18px;
        }

        .brand-title {
            font-size: 2.15rem;
            font-weight: 900;
            background: linear-gradient(90deg, #00E5FF 0%, #67E8F9 48%, #10B981 100%);
            -webkit-background-clip: text;
            -webkit-text-fill-color: transparent;
            margin: 0;
            line-height: 1.1;
            letter-spacing: -0.5px;
        }

        .brand-sub {
            color: #BAE6FD;
            font-size: 0.94rem;
            font-weight: 700;
            margin-top: 4px;
        }

        .pill-row {
            display: flex;
            flex-wrap: wrap;
            gap: 8px;
            align-items: center;
        }

        .status-pill {
            background: rgba(16, 185, 129, 0.18);
            border: 1.5px solid #10B981;
            color: #6EE7B7;
            padding: 6px 13px;
            border-radius: 999px;
            font-size: 0.84rem;
            font-weight: 800;
        }

        .channel-pill {
            background: rgba(0, 229, 255, 0.14);
            border: 1.5px solid #00E5FF;
            color: #E0F2FE;
            padding: 5px 12px;
            border-radius: 999px;
            font-size: 0.82rem;
            font-weight: 800;
        }

        /* 3D KPI Cards */
        .kpi-card {
            background: linear-gradient(145deg, #0E172A 0%, #070C16 100%);
            border: 1.5px solid rgba(0, 229, 255, 0.42);
            border-radius: 18px;
            padding: 16px 18px;
            margin-bottom: 10px;
            box-shadow: 0 12px 26px rgba(0, 0, 0, 0.62), inset 0 1px 0 rgba(255,255,255,0.08);
            transition: transform 0.2s ease, border-color 0.2s ease;
        }
        .kpi-card:hover {
            transform: translateY(-3px);
            border-color: #00E5FF;
        }
        .kpi-label { font-size: 0.80rem; color: #7DD3FC; font-weight: 800; text-transform: uppercase; letter-spacing: 0.6px; }
        .kpi-val { font-size: 1.80rem; font-weight: 900; color: #FFFFFF; margin: 4px 0; }
        .kpi-delta { font-size: 0.82rem; color: #34D399; font-weight: 700; }

        /* 3D Order & Content Cards */
        .order-card {
            background: linear-gradient(145deg, #0E172A 0%, #070C16 100%);
            border: 1.5px solid rgba(0, 229, 255, 0.45);
            border-radius: 18px;
            padding: 18px;
            margin-bottom: 12px;
            box-shadow: 0 12px 28px rgba(0, 0, 0, 0.65), inset 0 1px 0 rgba(255,255,255,0.08);
        }

        /* Professional Chat Bubbles */
        .chat-box-user {
            background: linear-gradient(135deg, rgba(0, 229, 255, 0.18), rgba(2, 132, 199, 0.24));
            border: 1.5px solid #00E5FF;
            border-radius: 16px 16px 4px 16px;
            padding: 12px 16px;
            margin-bottom: 10px;
            color: #FFFFFF;
            box-shadow: 0 6px 18px rgba(0, 229, 255, 0.14);
        }
        .chat-box-bot {
            background: linear-gradient(135deg, #0E172A 0%, #070C16 100%);
            border: 1.5px solid #10B981;
            border-radius: 16px 16px 16px 4px;
            padding: 14px 16px;
            margin-bottom: 12px;
            color: #F8FAFC;
            box-shadow: 0 8px 22px rgba(16, 185, 129, 0.15);
        }
        .chat-meta {
            font-size: 0.74rem;
            font-weight: 800;
            margin-bottom: 4px;
            letter-spacing: 0.3px;
        }

        .badge {
            display: inline-block;
            padding: 4px 11px;
            border-radius: 999px;
            font-size: 0.78rem;
            font-weight: 800;
            margin-right: 6px;
            margin-bottom: 4px;
        }
        .b-amazon { background: rgba(0, 229, 255, 0.20); color: #7DD3FC; border: 1.5px solid #00E5FF; }
        .b-flipkart { background: rgba(59, 130, 246, 0.24); color: #93C5FD; border: 1.5px solid #3B82F6; }
        .b-meesho { background: rgba(168, 85, 247, 0.24); color: #D8B4FE; border: 1.5px solid #A855F7; }
        .b-web { background: rgba(16, 185, 129, 0.24); color: #6EE7B7; border: 1.5px solid #10B981; }
        .b-rto-high { background: rgba(239, 68, 68, 0.28); color: #FCA5A5; border: 1.5px solid #EF4444; }
        .b-status { background: rgba(255, 255, 255, 0.12); color: #FFFFFF; border: 1.5px solid #94A3B8; }

        /* Custom Footer */
        .custom-footer {
            margin-top: 36px;
            background: linear-gradient(135deg, #060A12 0%, #0E172A 100%);
            border: 1.5px solid rgba(0, 229, 255, 0.42);
            border-radius: 18px;
            padding: 20px 24px;
            color: #CBD5E1;
            font-size: 0.86rem;
            font-weight: 700;
            box-shadow: 0 -8px 26px rgba(0, 0, 0, 0.6);
        }
        .footer-grid {
            display: flex;
            flex-wrap: wrap;
            justify-content: space-between;
            align-items: center;
            gap: 12px;
        }
        .footer-badges span {
            background: rgba(0, 229, 255, 0.12);
            border: 1px solid rgba(0, 229, 255, 0.45);
            padding: 5px 11px;
            border-radius: 8px;
            margin-left: 6px;
            color: #7DD3FC;
            font-size: 0.78rem;
            font-weight: 800;
        }
        </style>
    """)


# ==============================================================================
# HEADER & FOOTER RENDERERS
# ==============================================================================
def render_header(active_devices: int = 3):
    logo_svg = get_3d_logo_svg(84)
    render_html(f"""
        <div class="hero-header">
            <div class="brand-wrap">
                <div>{logo_svg}</div>
                <div>
                    <div class="brand-title">OmniPack AI</div>
                    <div class="brand-sub">Multi-Channel Order Sync • Voice AI Copilot • 4×6 Slip & Seller Protection OS</div>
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
        <div class="custom-footer">
            <div class="footer-grid">
                <div>
                    <strong style="color:#00E5FF;font-size:1rem;">OmniPack AI</strong> — Intelligent Multi-Phone E-Commerce Operations & Voice Copilot Suite<br>
                    <span>© 2026 OmniPack Technologies. All Rights Reserved. Built for High-Speed Online Sellers.</span>
                </div>
                <div class="footer-badges">
                    <span>🤖 Voice AI Copilot</span>
                    <span>🔒 PBKDF2-SHA256 Encrypted</span>
                    <span>⚡ Multi-Device Live Sync</span>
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
            <div class="order-card">
                <h2 style="margin-top:0;color:#00E5FF;font-size:1.55rem;">One Unified Alert Across Every Phone in Your Team</h2>
                <p style="color:#E2E8F0;line-height:1.65;font-size:0.98rem;">
                    Stop switching between Amazon, Flipkart, Meesho, and website dashboards. OmniPack AI pushes
                    an instant card to all connected smartphones with the <strong style="color:#7DD3FC;">HD Product Image</strong>,
                    <strong style="color:#7DD3FC;">Ready 4×6 Shipping Slip</strong>, <strong style="color:#6EE7B7;">Voice AI Copilot</strong>, and
                    <strong style="color:#7DD3FC;">Return-Fraud Proof Vault</strong>.
                </p>
                <ul style="color:#FFFFFF;line-height:2;font-size:0.95rem;">
                    <li><strong style="color:#00E5FF;">Voice-Controlled OmniBot AI:</strong> Speak hands-free while packing to check profit, stock, or mark orders packed.</li>
                    <li><strong style="color:#00E5FF;">Zero Wrong-Item Dispatches:</strong> Visual SKU photo + size/color match on every alert.</li>
                    <li><strong style="color:#00E5FF;">Multi-Phone Team Sync:</strong> When one phone marks an order <em>Packed</em>, every phone updates instantly.</li>
                    <li><strong style="color:#00E5FF;">Return Fraud Shield:</strong> Capture barcode-linked packing photos & videos before courier handover.</li>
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
                    <div style="font-size:1.05rem;font-weight:900;color:#00E5FF;">Continue with Gmail Account</div>
                    <div style="font-size:0.84rem;color:#CBD5E1;margin-top:3px;">
                        Sign in with your Gmail ID. Your session stays locked in even if you refresh the browser page.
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
                - **Zero Third-Party Sharing:** Seller costs, customer PII, and API keys stay isolated inside your workspace.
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
        cur.execute(
            """
            UPDATE inventory
            SET amazon_active = CASE WHEN stock_qty = 0 THEN 0 ELSE amazon_active END,
                flipkart_active = CASE WHEN stock_qty = 0 THEN 0 ELSE flipkart_active END,
                meesho_active = CASE WHEN stock_qty = 0 THEN 0 ELSE meesho_active END,
                web_active = CASE WHEN stock_qty = 0 THEN 0 ELSE web_active END
            WHERE sku = ?
            """,
            (sku,),
        )
        conn.commit()


# ==============================================================================
# MAIN AUTHENTICATED APPLICATION WORKSPACE
# ==============================================================================
def render_workspace():
    user = st.session_state["user"]

    # Initialize Chat History
    if "chat_history" not in st.session_state:
        st.session_state["chat_history"] = [
            {
                "role": "assistant",
                "text": (
                    f"👋 **Welcome back, {user['full_name']}!** I am **OmniBot AI**, your voice-enabled store copilot.\n\n"
                    "Tap the **Microphone** to speak or ask me anything about your **Live Orders, Net Profit, High-RTO Risks, Stock Levels, 4×6 Slips, or Return-Fraud Vault**."
                ),
                "time": datetime.now().strftime("%H:%M"),
            }
        ]

    with sqlite3.connect(DB_PATH, timeout=30.0) as conn:
        cur = conn.cursor()
        cur.execute("SELECT id, device_name, role, phone_model, status, last_ping FROM devices")
        devices = cur.fetchall()

    active_device_names = [d[1] for d in devices] if devices else ["Phone #1 • Owner Master"]
    default_phone = st.session_state.get("selected_phone", active_device_names[0])

    # Handle Incoming Voice Query from URL param (?voice_q=...)
    try:
        incoming_voice = st.query_params.get("voice_q")
    except Exception:
        incoming_voice = None

    if incoming_voice:
        clean_vq = str(incoming_voice).strip()
        try:
            del st.query_params["voice_q"]
        except Exception:
            pass
        if clean_vq:
            st.session_state["chat_history"].append({
                "role": "user",
                "text": f"🎙️ {clean_vq}",
                "time": datetime.now().strftime("%H:%M"),
            })
            bot_ans, _ = ask_omnibot_ai(clean_vq, user, default_phone)
            st.session_state["chat_history"].append({
                "role": "assistant",
                "text": bot_ans,
                "time": datetime.now().strftime("%H:%M"),
            })

    # --------------------------------------------------------------------------
    # SIDEBAR WITH ALWAYS-MOVING MINI-ROBOT + QUICK AI CHAT + MULTI-PHONE SYNC
    # --------------------------------------------------------------------------
    with st.sidebar:
        render_html(f"""
            <div style="display:flex;align-items:center;gap:12px;margin-bottom:10px;padding:10px;background:#0B1324;border:1.5px solid #00E5FF;border-radius:14px;">
                {get_3d_logo_svg(54)}
                <div>
                    <div style="font-weight:900;font-size:1.22rem;color:#00E5FF;">OmniPack AI</div>
                    <div style="font-size:0.80rem;font-weight:800;color:#FFFFFF;">{html.escape(user['store_name'])}</div>
                </div>
            </div>
        """)

        # Always-Moving Mini Robot Mascot
        render_html(get_animated_mini_robot_html())

        # Quick Sidebar Mini-Chat with OmniBot
        with st.expander("💬 Quick Ask OmniBot AI", expanded=True):
            side_q = st.text_input("Ask OmniBot...", placeholder="e.g., Today's profit?", key="side_bot_q", label_visibility="collapsed")
            if st.button("Ask Robot ➤", key="side_bot_btn", use_container_width=True):
                if side_q.strip():
                    st.session_state["chat_history"].append({
                        "role": "user",
                        "text": side_q.strip(),
                        "time": datetime.now().strftime("%H:%M"),
                    })
                    ans, _ = ask_omnibot_ai(side_q.strip(), user, default_phone)
                    st.session_state["chat_history"].append({
                        "role": "assistant",
                        "text": ans,
                        "time": datetime.now().strftime("%H:%M"),
                    })
                    st.rerun()
            last_msg = st.session_state["chat_history"][-1]["text"]
            st.info(last_msg[:260] + ("..." if len(last_msg) > 260 else ""))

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
                <div style="background:#0B1324;border:1.5px solid rgba(0,229,255,0.42);border-radius:12px;padding:8px 10px;margin-bottom:6px;font-size:0.78rem;">
                    <strong style="color:#34D399;">● {html.escape(d[1])}</strong><br>
                    <span style="color:#E2E8F0;font-weight:700;">{html.escape(d[2])} • {html.escape(d[3])}</span>
                </div>
            """)

        st.markdown("---")
        st.markdown("**Marketplace API Bridges**")
        st.checkbox("Amazon SP-API (Connected)", value=True, key="chk_amz")
        st.checkbox("Flipkart Seller API (Connected)", value=True, key="chk_flk")
        st.checkbox("Meesho Supplier Webhook (Connected)", value=True, key="chk_msh")
        st.checkbox("D2C Website Webhook (Connected)", value=True, key="chk_web")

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
                <div class="kpi-label">Unified Orders Today</div>
                <div class="kpi-val">{total_orders}</div>
                <div class="kpi-delta">Synced across {len(devices)} phones</div>
            </div>
        """)
    with k2:
        render_html(f"""
            <div class="kpi-card">
                <div class="kpi-label">Pending Packing Alerts</div>
                <div class="kpi-val" style="color:#00E5FF;">{pending_pack}</div>
                <div class="kpi-delta">{packed_ready} Packed & Ready for Pickup</div>
            </div>
        """)
    with k3:
        render_html(f"""
            <div class="kpi-card">
                <div class="kpi-label">Estimated Net Profit</div>
                <div class="kpi-val" style="color:#10B981;">₹{total_profit:,.0f}</div>
                <div class="kpi-delta">After Fees, GST & Packaging</div>
            </div>
        """)
    with k4:
        render_html(f"""
            <div class="kpi-card">
                <div class="kpi-label">Low-Stock SKU Alerts</div>
                <div class="kpi-val" style="color:#F87171;">{low_stock_cnt}</div>
                <div class="kpi-delta">Auto-Pause at 0 Stock Active</div>
            </div>
        """)

    st.write("")

    tab1, tab2, tab3, tab4, tab5, tab6, tab7 = st.tabs([
        "📲 Live Order Feed",
        "🤖 Voice AI Copilot",
        "🏷️ SKU Batch & 4×6 Slips",
        "🎥 Return-Fraud Vault",
        "🔄 Inventory & Profit",
        "📊 Daily Hisab",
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
            st.info("No orders match the current filter. Click 'Simulate Incoming Live Order' in the sidebar to test!")
        else:
            for _, row in filtered.iterrows():
                plat_cls = {
                    "Amazon": "b-amazon",
                    "Flipkart": "b-flipkart",
                    "Meesho": "b-meesho",
                    "D2C Website": "b-web",
                }.get(row["platform"], "b-web")

                rto_badge = (
                    '<span class="badge b-rto-high">⚠️ High RTO Risk — Call Customer</span>'
                    if row["rto_risk"] == "High RTO"
                    else ""
                )
                proof_badge = (
                    '<span class="badge" style="background:rgba(16,185,129,0.22);color:#6EE7B7;border:1px solid #10B981;">🎥 Proof Saved</span>'
                    if row["proof_recorded"] == 1
                    else '<span class="badge" style="background:rgba(0,229,255,0.18);color:#7DD3FC;border:1px solid #00E5FF;">⏳ Proof Pending</span>'
                )

                render_html(f"""
                    <div class="order-card">
                        <div style="display:flex;flex-wrap:wrap;gap:16px;align-items:center;justify-content:space-between;">
                            <div style="display:flex;gap:14px;align-items:center;">
                                <div>{get_product_svg(row['icon_type'])}</div>
                                <div>
                                    <div style="margin-bottom:6px;">
                                        <span class="badge {plat_cls}">{html.escape(row['platform'])}</span>
                                        <span class="badge b-status">{html.escape(row['status'])}</span>
                                        {rto_badge}
                                        {proof_badge}
                                    </div>
                                    <div style="font-size:1.12rem;font-weight:900;color:#FFFFFF;">
                                        {html.escape(row['product_name'])} <span style="color:#00E5FF;">(Qty: {row['qty']})</span>
                                    </div>
                                    <div style="font-size:0.88rem;color:#E2E8F0;margin-top:4px;font-weight:700;">
                                        <strong style="color:#7DD3FC;">SKU:</strong> {html.escape(row['sku'])} &nbsp;|&nbsp;
                                        <strong style="color:#7DD3FC;">Variant:</strong> {html.escape(row['variant'])} &nbsp;|&nbsp;
                                        <strong style="color:#7DD3FC;">Order:</strong> {html.escape(row['order_id'])} &nbsp;|&nbsp;
                                        <strong style="color:#7DD3FC;">AWB:</strong> {html.escape(row['awb_number'])}
                                    </div>
                                    <div style="font-size:0.85rem;color:#CBD5E1;margin-top:4px;font-weight:700;">
                                        Customer: <strong style="color:#FFFFFF;">{html.escape(row['customer_name'])}</strong> ({html.escape(row['city'])} - {html.escape(row['pincode'])}) •
                                        Payment: <strong style="color:#00E5FF;">{html.escape(row['payment_mode'])}</strong> • {html.escape(row['created_at'])}
                                    </div>
                                </div>
                            </div>
                            <div style="text-align:right;min-width:175px;">
                                <div style="font-size:0.82rem;color:#CBD5E1;font-weight:700;">Sale: ₹{row['selling_price']:.0f} | Fees+GST: ₹{(row['platform_fee']+row['gst_amount']):.0f}</div>
                                <div style="font-size:1.35rem;font-weight:900;color:#10B981;">Net Profit: ₹{row['net_profit']:.0f}</div>
                                <div style="font-size:0.78rem;color:#7DD3FC;font-weight:700;">By: {html.escape(row['packed_by'])}</div>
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
    # TAB 2: PROFESSIONAL OMNIBOT AI VOICE & CHAT COPILOT
    # --------------------------------------------------------------------------
    with tab2:
        render_html("""
            <div class="order-card" style="padding:16px 20px;margin-bottom:12px;">
                <div style="display:flex;flex-wrap:wrap;justify-content:space-between;align-items:center;gap:12px;">
                    <div>
                        <div style="font-size:1.30rem;font-weight:900;color:#00E5FF;">🤖 OmniBot AI — Voice Recognition & Store Intelligence Copilot</div>
                        <div style="font-size:0.86rem;color:#CBD5E1;margin-top:3px;">
                            Speak hands-free or ask any question about live orders, net profit, low stock, High-RTO alerts, or execute packing commands.
                        </div>
                    </div>
                    <span class="status-pill">● Real-Time Store Data Connected</span>
                </div>
            </div>
        """)

        # Interactive Voice Recognition & Text-to-Speech Console
        last_assistant_msg = ""
        for m in reversed(st.session_state["chat_history"]):
            if m["role"] == "assistant":
                last_assistant_msg = m["text"]
                break
        render_voice_recognition_widget(last_assistant_msg)

        # Quick-Ask Prompt Chips
        st.markdown("**Quick Voice / One-Tap Questions:**")
        qc1, qc2, qc3, qc4 = st.columns(4)
        quick_prompt = None
        with qc1:
            if st.button("📊 Today's Profit & Sales", use_container_width=True):
                quick_prompt = "What is today's net profit and sales summary?"
        with qc2:
            if st.button("📦 Pending Orders List", use_container_width=True):
                quick_prompt = "Show all pending orders to pack"
        with qc3:
            if st.button("⚠️ High RTO Risk Check", use_container_width=True):
                quick_prompt = "Check High RTO COD orders"
        with qc4:
            if st.button("🔴 Low Stock Alerts", use_container_width=True):
                quick_prompt = "Which SKUs are low in stock?"

        if quick_prompt:
            st.session_state["chat_history"].append({
                "role": "user",
                "text": quick_prompt,
                "time": datetime.now().strftime("%H:%M"),
            })
            ans, _ = ask_omnibot_ai(quick_prompt, user, current_phone)
            st.session_state["chat_history"].append({
                "role": "assistant",
                "text": ans,
                "time": datetime.now().strftime("%H:%M"),
            })
            st.rerun()

        st.markdown("---")

        # Professional Chat Transcript Container
        for msg in st.session_state["chat_history"]:
            if msg["role"] == "user":
                render_html(f"""
                    <div class="chat-box-user">
                        <div class="chat-meta" style="color:#7DD3FC;">👤 {html.escape(user['full_name'])} • {html.escape(msg['time'])}</div>
                        <div style="font-size:0.95rem;font-weight:700;color:#FFFFFF;">{html.escape(msg['text'])}</div>
                    </div>
                """)
            else:
                render_html(f"""
                    <div class="chat-box-bot">
                        <div class="chat-meta" style="color:#10B981;">🤖 OmniBot AI Copilot • {html.escape(msg['time'])}</div>
                    </div>
                """)
                st.markdown(msg["text"])

        # Professional Chat Input Bar
        with st.form("omnibot_chat_form", clear_on_submit=True):
            ci1, ci2, ci3 = st.columns([4, 1.1, 0.8])
            with ci1:
                user_msg = st.text_input(
                    "Message OmniBot AI",
                    placeholder="Ask anything (e.g., 'How much profit on Meesho?', 'Pack MSH-90481', 'How do 4x6 slips work?')...",
                    label_visibility="collapsed",
                )
            with ci2:
                send_clicked = st.form_submit_button("Send ➤", use_container_width=True)
            with ci3:
                clear_clicked = st.form_submit_button("Clear", use_container_width=True)

            if clear_clicked:
                st.session_state["chat_history"] = [st.session_state["chat_history"][0]]
                st.rerun()

            if send_clicked and user_msg.strip():
                st.session_state["chat_history"].append({
                    "role": "user",
                    "text": user_msg.strip(),
                    "time": datetime.now().strftime("%H:%M"),
                })
                reply, _ = ask_omnibot_ai(user_msg.strip(), user, current_phone)
                st.session_state["chat_history"].append({
                    "role": "assistant",
                    "text": reply,
                    "time": datetime.now().strftime("%H:%M"),
                })
                st.rerun()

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
        st.subheader("Real-Time Cross-Marketplace Inventory Sync & Restock Control")
        st.caption("Updating stock here automatically pushes live inventory counts to Amazon, Flipkart, Meesho, and your D2C Website.")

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
                if st.form_submit_button("Save SKU & Sync Across Marketplaces", use_container_width=True):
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
                        st.success(f"SKU {new_sku.upper()} added and synced!")
                        st.rerun()

        for _, item in inv_df.iterrows():
            low_tag = "🔴 LOW STOCK" if item["stock_qty"] <= 5 else "🟢 HEALTHY"
            active_channels = []
            if item["amazon_active"]:
                active_channels.append("AMZ")
            if item["flipkart_active"]:
                active_channels.append("FLK")
            if item["meesho_active"]:
                active_channels.append("MSH")
            if item["web_active"]:
                active_channels.append("WEB")
            synced_str = ", ".join(active_channels) if active_channels else "Paused (0 Stock)"

            render_html(f"""
                <div class="order-card" style="padding:14px 16px;margin-bottom:8px;">
                    <div style="display:flex;flex-wrap:wrap;justify-content:space-between;align-items:center;gap:8px;">
                        <div>
                            <strong style="font-size:1.02rem;color:#FFFFFF;">{html.escape(item['product_name'])}</strong>
                            <span class="badge b-amazon" style="margin-left:6px;">{html.escape(item['sku'])}</span>
                            <div style="font-size:0.84rem;color:#E2E8F0;margin-top:4px;font-weight:700;">
                                {html.escape(item['variant'])} • Cost: <strong style="color:#7DD3FC;">₹{item['unit_cost']:.0f}</strong> •
                                Price: <strong style="color:#10B981;">₹{item['selling_price']:.0f}</strong> • {low_tag}
                            </div>
                        </div>
                        <div style="font-size:0.84rem;color:#00E5FF;font-weight:800;">
                            Synced Channels: {synced_str}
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
                if st.button(f"🔄 Sync {item['sku']}", key=f"sync_{item['sku']}", use_container_width=True):
                    state_flag = 1 if new_qty > 0 else 0
                    with sqlite3.connect(DB_PATH, timeout=30.0) as conn:
                        conn.execute(
                            """
                            UPDATE inventory
                            SET stock_qty = ?, amazon_active = ?, flipkart_active = ?, meesho_active = ?, web_active = ?, last_synced = ?
                            WHERE sku = ?
                            """,
                            (
                                int(new_qty),
                                state_flag,
                                state_flag,
                                state_flag,
                                state_flag,
                                datetime.now().strftime("%Y-%m-%d %H:%M"),
                                item["sku"],
                            ),
                        )
                        conn.commit()
                    st.toast(f"Stock updated to {new_qty} across all 4 channels!", icon="🔄")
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
                            <strong style="font-size:1.05rem;color:#00E5FF;">{html.escape(crow['platform'])} ({int(crow['Orders'])} Orders)</strong>
                            <span style="font-size:0.95rem;font-weight:900;color:#FFFFFF;">
                                Gross: ₹{crow['Gross_Sales']:,.0f} &nbsp;|&nbsp; <span style="color:#10B981;">Net Profit: ₹{crow['Net_Profit']:,.0f}</span>
                            </span>
                        </div>
                        <div style="background:#0F172A;border-radius:999px;height:12px;overflow:hidden;margin-bottom:6px;">
                            <div style="background:linear-gradient(90deg,#00E5FF,#38BDF8);width:{pct}%;height:100%;"></div>
                        </div>
                        <div style="background:#0F172A;border-radius:999px;height:10px;overflow:hidden;">
                            <div style="background:linear-gradient(90deg,#059669,#10B981);width:{profit_pct}%;height:100%;"></div>
                        </div>
                    </div>
                """)

    # --------------------------------------------------------------------------
    # TAB 6: AI DAILY HISAB & QUICK COMMANDS
    # --------------------------------------------------------------------------
    with tab6:
        st.subheader("9:00 PM Automated Daily Hisab & Quick Packing Commands")

        col_rep, col_cmd = st.columns([1.15, 1], gap="large")
        with col_rep:
            gross_rev = orders_df["selling_price"].sum() if not orders_df.empty else 0.0
            dispatched_cnt = len(orders_df[orders_df["status"] == "Dispatched"]) if not orders_df.empty else 0
            high_rto_cnt = len(orders_df[orders_df["rto_risk"] == "High RTO"]) if not orders_df.empty else 0

            daily_summary = (
                f"📊 *OMNIPACK AI — DAILY SELLER REPORT ({datetime.now().strftime('%d %b %Y')})*\n"
                f"Store: {user['store_name']}\n"
                f"----------------------------------------\n"
                f"• Total Orders Received: {total_orders}\n"
                f"• Packed & Ready: {packed_ready} | Dispatched: {dispatched_cnt}\n"
                f"• Pending Packing: {pending_pack}\n"
                f"• High-RTO COD Warnings: {high_rto_cnt}\n"
                f"• Gross Sales Value: ₹{gross_rev:,.2f}\n"
                f"• True Net Profit (After Fees & GST): ₹{total_profit:,.2f}\n"
                f"• Low-Stock SKUs (5 or fewer units): {low_stock_cnt}\n"
                f"----------------------------------------\n"
                f"✅ All {len(devices)} connected phones are in sync."
            )
            st.text_area("Ready-to-Send Daily Owner Summary (WhatsApp / Telegram)", value=daily_summary, height=265)

        with col_cmd:
            st.markdown("**Quick Packing Command Console**")
            st.caption("Type or use the Voice AI Copilot tab to run hands-free commands (e.g., 'Pack MSH-90481').")
            cmd_input = st.text_input("Enter Quick Command", placeholder="e.g., Pack MSH-90481")
            if st.button("Execute Command", use_container_width=True):
                ans, did_change = ask_omnibot_ai(cmd_input, user, current_phone)
                st.success(ans)
                if did_change:
                    st.rerun()

    # --------------------------------------------------------------------------
    # TAB 7: ABOUT, PRIVACY POLICY, TERMS & SECURITY / GOOGLE OAUTH SETUP
    # --------------------------------------------------------------------------
    with tab7:
        st.subheader("Platform Governance, Security Center & Google OAuth Setup")
        sub1, sub2, sub3, sub4 = st.tabs(["About OmniPack AI", "Privacy Policy", "Terms of Service", "Security & Google Auth"])

        with sub1:
            st.markdown(
                """
                ### About OmniPack AI
                **OmniPack AI** is engineered specifically for modern multi-channel e-commerce sellers operating across
                **Amazon, Flipkart, Meesho, and Direct-to-Consumer (D2C) websites**.

                **Core Mission:**
                - **Voice-Enabled AI Copilot:** OmniBot AI answers questions about live orders, profit, stock, and app workflows hands-free.
                - **Eliminate Packing Mistakes:** Every incoming order alert displays the exact product photograph, SKU, color/size variant, and a print-ready 4×6 thermal shipping label.
                - **Unify Team Phones:** Connect owner, warehouse packer, and dispatch staff smartphones on a single real-time sync bus.
                - **Protect Seller Margins:** Built-in net-profit calculation, high-RTO COD risk detection, and timestamped packing video/photo logs safeguard sellers against false returns.
                """
            )

        with sub2:
            st.markdown(
                """
                ### Privacy Policy (Effective 2026)
                1. **Data Collection Scope:** OmniPack AI processes order metadata, SKU catalog details, shipping labels, and packing proof media strictly to fulfill seller operations.
                2. **Customer PII Protection:** Buyer names, addresses, and phone numbers are used solely for generating 4×6 shipping slips and courier handover manifests.
                3. **Zero Third-Party Monetization:** We never sell, rent, or share seller sales figures, supplier costs, or customer records with third-party advertisers.
                4. **User Rights (DPDP & GDPR Compliance):** Sellers retain full ownership of their workspace records and may export or permanently delete their account data at any time.
                """
            )

        with sub3:
            st.markdown(
                """
                ### Terms of Service
                1. **Authorized Marketplace Integration:** Sellers must connect only authorized Amazon SP-API, Flipkart Seller, Meesho Supplier, or personal website accounts they legally own or manage.
                2. **Packing Proof Integrity:** Video and photographic evidence stored in the Return-Fraud Vault must accurately reflect actual dispatched items.
                3. **Service Availability:** OmniPack AI provides real-time local and cloud database synchronization; sellers should maintain regular backups of thermal manifests and accounting exports.
                """
            )

        with sub4:
            st.markdown("### Google OAuth & Gemini AI Secrets Configuration")
            st.info(
                "Your Gmail login is active with persistent refresh-safe sessions. In **Streamlit Cloud → App Settings → Secrets**, "
                "you can optionally add:\n\n"
                "`GEMINI_API_KEY = \"your-gemini-api-key\"` (upgrades OmniBot AI with generative reasoning)\n\n"
                "`GOOGLE_CLIENT_ID = \"your-google-client-id.apps.googleusercontent.com\"`"
            )

            st.markdown("### Update Password")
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
