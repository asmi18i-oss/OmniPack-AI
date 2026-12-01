import streamlit as st
import sqlite3
import hashlib
import secrets
import html
import random
from datetime import datetime, timedelta
import pandas as pd

# ==============================================================================
# PAGE CONFIGURATION (Must be first Streamlit call)
# ==============================================================================
st.set_page_config(
    page_title="OmniPack AI | Multi-Channel Order, 4x6 Slip & Seller Protection Hub",
    page_icon="📦",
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
        return "Medium", "#F59E0B"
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

        # Ensure auth_provider column exists if upgrading from older DB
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
# LARGE 3D ORANGE & BLACK LOGO + SINGLE-LINE PRODUCT SVG GENERATORS
# ==============================================================================
def get_3d_logo_svg(size: int = 84) -> str:
    return (
        f'<svg width="{size}" height="{size}" viewBox="0 0 110 110" fill="none" xmlns="http://www.w3.org/2000/svg">'
        '<defs>'
        '<linearGradient id="ogTop" x1="15" y1="10" x2="95" y2="50" gradientUnits="userSpaceOnUse">'
        '<stop offset="0%" stop-color="#FFB703"/><stop offset="55%" stop-color="#FF6B00"/><stop offset="100%" stop-color="#EA580C"/>'
        '</linearGradient>'
        '<linearGradient id="ogLeft" x1="15" y1="34" x2="55" y2="98" gradientUnits="userSpaceOnUse">'
        '<stop offset="0%" stop-color="#27272A"/><stop offset="100%" stop-color="#09090B"/>'
        '</linearGradient>'
        '<linearGradient id="ogRight" x1="55" y1="34" x2="95" y2="98" gradientUnits="userSpaceOnUse">'
        '<stop offset="0%" stop-color="#F97316"/><stop offset="100%" stop-color="#9A3412"/>'
        '</linearGradient>'
        '<linearGradient id="ogCheck" x1="66" y1="64" x2="104" y2="102" gradientUnits="userSpaceOnUse">'
        '<stop offset="0%" stop-color="#22C55E"/><stop offset="100%" stop-color="#15803D"/>'
        '</linearGradient>'
        '</defs>'
        '<circle cx="55" cy="55" r="51" fill="rgba(249,115,22,0.14)" stroke="#FF6B00" stroke-width="2.2"/>'
        '<circle cx="55" cy="55" r="44" fill="rgba(9,9,11,0.85)" stroke="rgba(251,146,60,0.45)" stroke-width="1.2"/>'
        '<polygon points="55,14 92,34 55,54 18,34" fill="url(#ogTop)" stroke="#FFF7ED" stroke-width="1.2"/>'
        '<polygon points="18,34 55,54 55,94 18,74" fill="url(#ogLeft)" stroke="#F97316" stroke-width="1.3"/>'
        '<polygon points="92,34 55,54 55,94 92,74" fill="url(#ogRight)" stroke="#FDBA74" stroke-width="1.2"/>'
        '<polygon points="36,24 74,44 67,48 29,28" fill="rgba(255,255,255,0.65)"/>'
        '<circle cx="84" cy="82" r="18" fill="url(#ogCheck)" stroke="#09090B" stroke-width="3.5"/>'
        '<path d="M76 82L82 88L93 76" stroke="#FFFFFF" stroke-width="3.6" stroke-linecap="round" stroke-linejoin="round"/>'
        '</svg>'
    )


def get_product_svg(icon_type: str) -> str:
    if icon_type == "led":
        return (
            '<svg width="78" height="78" viewBox="0 0 80 80" xmlns="http://www.w3.org/2000/svg">'
            '<rect width="80" height="80" rx="16" fill="#18181B" stroke="#F97316" stroke-width="2"/>'
            '<line x1="12" y1="16" x2="68" y2="16" stroke="#A1A1AA" stroke-width="2.5"/>'
            '<line x1="22" y1="16" x2="22" y2="56" stroke="#FB923C" stroke-width="2" stroke-dasharray="3 2"/>'
            '<line x1="40" y1="16" x2="40" y2="64" stroke="#FACC15" stroke-width="2" stroke-dasharray="3 2"/>'
            '<line x1="58" y1="16" x2="58" y2="52" stroke="#FB923C" stroke-width="2" stroke-dasharray="3 2"/>'
            '<circle cx="22" cy="58" r="5.5" fill="#FF6B00"/>'
            '<circle cx="40" cy="66" r="6" fill="#FDE047"/>'
            '<circle cx="58" cy="54" r="5.5" fill="#FF6B00"/>'
            '</svg>'
        )
    if icon_type == "plant":
        return (
            '<svg width="78" height="78" viewBox="0 0 80 80" xmlns="http://www.w3.org/2000/svg">'
            '<rect width="80" height="80" rx="16" fill="#14261C" stroke="#22C55E" stroke-width="2"/>'
            '<polygon points="27,48 53,48 48,70 32,70" fill="#FFF7ED"/>'
            '<path d="M40 48 C28 36, 18 32, 16 20 C28 24, 36 34, 40 48Z" fill="#22C55E"/>'
            '<path d="M40 48 C52 36, 62 32, 64 20 C52 24, 44 34, 40 48Z" fill="#16A34A"/>'
            '<path d="M40 48 C36 30, 38 18, 40 12 C42 18, 44 30, 40 48Z" fill="#86EFAC"/>'
            '</svg>'
        )
    if icon_type == "jacket":
        return (
            '<svg width="78" height="78" viewBox="0 0 80 80" xmlns="http://www.w3.org/2000/svg">'
            '<rect width="80" height="80" rx="16" fill="#18181B" stroke="#FF6B00" stroke-width="2"/>'
            '<path d="M26 20 L34 15 L46 15 L54 20 L65 34 L57 42 L52 35 L52 64 L28 64 L28 35 L23 42 L15 34 Z" fill="#FF6B00"/>'
            '<line x1="40" y1="16" x2="40" y2="64" stroke="#09090B" stroke-width="3"/>'
            '<line x1="29" y1="32" x2="51" y2="32" stroke="#09090B" stroke-width="2"/>'
            '<line x1="29" y1="46" x2="51" y2="46" stroke="#09090B" stroke-width="2"/>'
            '</svg>'
        )
    return (
        '<svg width="78" height="78" viewBox="0 0 80 80" xmlns="http://www.w3.org/2000/svg">'
        '<rect width="80" height="80" rx="16" fill="#1F1610" stroke="#F97316" stroke-width="2"/>'
        '<path d="M26 22 L40 16 L54 22 L60 34 L52 38 L49 32 L49 62 L31 62 L31 32 L28 38 L20 34 Z" fill="#FB923C"/>'
        '<circle cx="40" cy="36" r="6.5" fill="#09090B"/>'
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
  body {{ font-family: Arial, sans-serif; background: #18181b; padding: 16px; }}
  .print-btn {{ background: #ff6b00; color: #000; border: none; padding: 12px 20px; border-radius: 8px; font-weight: 900; cursor: pointer; margin-bottom: 16px; font-size: 15px; }}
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
# 3D ORANGE & CARBON-BLACK BOLD GLOBAL CSS STYLING
# ==============================================================================
def inject_custom_css():
    render_html("""
        <style>
        /* Deep Carbon Black + Glowing Ember Orange 3D Background */
        .stApp {
            background:
                radial-gradient(circle at 14% 12%, rgba(255, 107, 0, 0.24) 0%, transparent 38%),
                radial-gradient(circle at 86% 18%, rgba(234, 88, 12, 0.18) 0%, transparent 40%),
                radial-gradient(circle at 50% 92%, rgba(251, 146, 60, 0.14) 0%, transparent 45%),
                linear-gradient(145deg, #050507 0%, #0C0C10 50%, #131318 100%);
            color: #FFFFFF;
            font-weight: 600;
        }

        /* Make All Streamlit Labels, Tabs & Text Bold & Crisp */
        p, span, label, div, li {
            font-weight: 600;
        }
        h1, h2, h3, h4, strong, b {
            font-weight: 800 !important;
            color: #FFFFFF;
        }

        /* Orange & Black Bold Buttons */
        .stButton > button, .stDownloadButton > button, .stFormSubmitButton > button {
            background: linear-gradient(135deg, #FF6B00 0%, #EA580C 100%) !important;
            color: #FFFFFF !important;
            font-weight: 800 !important;
            font-size: 0.92rem !important;
            border: 1px solid #FDBA74 !important;
            border-radius: 12px !important;
            padding: 0.55rem 1rem !important;
            box-shadow: 0 6px 18px rgba(255, 107, 0, 0.35) !important;
            transition: all 0.2s ease !important;
        }
        .stButton > button:hover, .stDownloadButton > button:hover, .stFormSubmitButton > button:hover {
            background: linear-gradient(135deg, #FB923C 0%, #FF6B00 100%) !important;
            transform: translateY(-2px);
            box-shadow: 0 10px 24px rgba(255, 107, 0, 0.55) !important;
        }

        /* Sidebar Matte Black & Orange Border */
        section[data-testid="stSidebar"] {
            background: linear-gradient(180deg, #09090C 0%, #121217 100%);
            border-right: 2px solid rgba(255, 107, 0, 0.45);
            box-shadow: 8px 0 30px rgba(0, 0, 0, 0.75);
        }

        /* Tabs Bar Orange Highlight */
        button[data-baseweb="tab"] {
            font-weight: 800 !important;
            font-size: 0.92rem !important;
            color: #E4E4E7 !important;
        }
        button[data-baseweb="tab"][aria-selected="true"] {
            color: #FF6B00 !important;
            border-bottom-color: #FF6B00 !important;
        }

        /* Top 3D Orange & Black Hero Header */
        .hero-header {
            background: linear-gradient(135deg, #141419 0%, #09090B 100%);
            border: 2px solid #FF6B00;
            border-radius: 22px;
            padding: 20px 26px;
            margin-bottom: 18px;
            box-shadow:
                0 16px 38px rgba(0, 0, 0, 0.7),
                0 0 24px rgba(255, 107, 0, 0.22),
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
            background: linear-gradient(90deg, #FF6B00 0%, #FDBA74 50%, #FFFFFF 100%);
            -webkit-background-clip: text;
            -webkit-text-fill-color: transparent;
            margin: 0;
            line-height: 1.1;
            letter-spacing: -0.5px;
        }

        .brand-sub {
            color: #FDBA74;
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
            background: rgba(34, 197, 94, 0.18);
            border: 1.5px solid #22C55E;
            color: #86EFAC;
            padding: 6px 13px;
            border-radius: 999px;
            font-size: 0.84rem;
            font-weight: 800;
        }

        .channel-pill {
            background: rgba(255, 107, 0, 0.16);
            border: 1.5px solid #FF6B00;
            color: #FED7AA;
            padding: 5px 12px;
            border-radius: 999px;
            font-size: 0.82rem;
            font-weight: 800;
        }

        /* 3D KPI Cards */
        .kpi-card {
            background: linear-gradient(145deg, #16161D 0%, #0B0B0F 100%);
            border: 1.5px solid rgba(255, 107, 0, 0.45);
            border-radius: 18px;
            padding: 16px 18px;
            margin-bottom: 10px;
            box-shadow: 0 12px 26px rgba(0, 0, 0, 0.6), inset 0 1px 0 rgba(255,255,255,0.08);
            transition: transform 0.2s ease, border-color 0.2s ease;
        }
        .kpi-card:hover {
            transform: translateY(-3px);
            border-color: #FF6B00;
        }
        .kpi-label { font-size: 0.82rem; color: #FDBA74; font-weight: 800; text-transform: uppercase; letter-spacing: 0.6px; }
        .kpi-val { font-size: 1.85rem; font-weight: 900; color: #FFFFFF; margin: 4px 0; }
        .kpi-delta { font-size: 0.82rem; color: #4ADE80; font-weight: 700; }

        /* 3D Order & Content Cards */
        .order-card {
            background: linear-gradient(145deg, #16161D 0%, #0B0B0F 100%);
            border: 1.5px solid rgba(255, 107, 0, 0.48);
            border-radius: 18px;
            padding: 18px;
            margin-bottom: 12px;
            box-shadow: 0 12px 28px rgba(0, 0, 0, 0.65), inset 0 1px 0 rgba(255,255,255,0.08);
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
        .b-amazon { background: rgba(255, 107, 0, 0.24); color: #FDBA74; border: 1.5px solid #FF6B00; }
        .b-flipkart { background: rgba(59, 130, 246, 0.24); color: #93C5FD; border: 1.5px solid #3B82F6; }
        .b-meesho { background: rgba(236, 72, 153, 0.24); color: #F9A8D4; border: 1.5px solid #EC4899; }
        .b-web { background: rgba(34, 197, 94, 0.24); color: #86EFAC; border: 1.5px solid #22C55E; }
        .b-rto-high { background: rgba(239, 68, 68, 0.28); color: #FCA5A5; border: 1.5px solid #EF4444; }
        .b-status { background: rgba(255, 255, 255, 0.12); color: #FFFFFF; border: 1.5px solid #A1A1AA; }

        /* Custom Footer */
        .custom-footer {
            margin-top: 36px;
            background: linear-gradient(135deg, #09090B 0%, #16161D 100%);
            border: 1.5px solid rgba(255, 107, 0, 0.45);
            border-radius: 18px;
            padding: 20px 24px;
            color: #D4D4D8;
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
            background: rgba(255, 107, 0, 0.14);
            border: 1px solid rgba(255, 107, 0, 0.45);
            padding: 5px 11px;
            border-radius: 8px;
            margin-left: 6px;
            color: #FDBA74;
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
                    <div class="brand-sub">Multi-Channel Order Sync • Product Photo + 4×6 Slip • Return-Proof Seller OS</div>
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
                    <strong style="color:#FF6B00;font-size:1rem;">OmniPack AI</strong> — Intelligent Multi-Phone E-Commerce Operations Suite<br>
                    <span>© 2026 OmniPack Technologies. All Rights Reserved. Built for High-Speed Online Sellers.</span>
                </div>
                <div class="footer-badges">
                    <span>🔒 PBKDF2-SHA256 Encrypted</span>
                    <span>🛡️ Persistent Session Lock</span>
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
                <h2 style="margin-top:0;color:#FF6B00;font-size:1.55rem;">One Unified Alert Across Every Phone in Your Team</h2>
                <p style="color:#F4F4F5;line-height:1.65;font-size:0.98rem;">
                    Stop switching between Amazon, Flipkart, Meesho, and website dashboards. OmniPack AI pushes
                    an instant card to all connected smartphones with the <strong style="color:#FDBA74;">HD Product Image</strong>,
                    <strong style="color:#FDBA74;">Ready 4×6 Shipping Slip</strong>, <strong style="color:#FDBA74;">Net Profit Breakdown</strong>, and
                    <strong style="color:#FDBA74;">Return-Fraud Proof Vault</strong>.
                </p>
                <ul style="color:#FFFFFF;line-height:2;font-size:0.95rem;">
                    <li><strong style="color:#FF6B00;">Zero Wrong-Item Dispatches:</strong> Visual SKU photo + size/color match on every alert.</li>
                    <li><strong style="color:#FF6B00;">Multi-Phone Team Sync:</strong> When one phone marks an order <em>Packed</em>, every phone updates instantly.</li>
                    <li><strong style="color:#FF6B00;">Return Fraud Shield:</strong> Capture barcode-linked packing photos & videos before courier handover.</li>
                    <li><strong style="color:#FF6B00;">Cross-Channel Stock Lock:</strong> Auto-sync inventory across marketplaces to avoid out-of-stock penalties.</li>
                </ul>
            </div>
        """)

    with col_right:
        auth_tab1, auth_tab2, auth_tab3, auth_tab4 = st.tabs([
            "🔴 Gmail Login",
            "🔑 Email & Password",
            "🆕 Create Account",
            "🛡️ Policies",
        ])

        with auth_tab1:
            google_oauth_ready = False
            try:
                google_oauth_ready = bool(st.secrets.get("GOOGLE_CLIENT_ID"))
            except Exception:
                google_oauth_ready = False

            render_html("""
                <div class="order-card" style="padding:14px 16px;margin-bottom:10px;">
                    <div style="font-size:1.05rem;font-weight:900;color:#FF6B00;">Continue with Gmail Account</div>
                    <div style="font-size:0.84rem;color:#E4E4E7;margin-top:3px;">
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

            if google_oauth_ready:
                st.success("Google OAuth Client ID detected and active!")
            else:
                st.caption("ℹ️ Google OAuth Ready: Add `GOOGLE_CLIENT_ID` in Streamlit Secrets anytime to switch to Google Cloud redirect.")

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

    with sqlite3.connect(DB_PATH, timeout=30.0) as conn:
        cur = conn.cursor()
        cur.execute("SELECT id, device_name, role, phone_model, status, last_ping FROM devices")
        devices = cur.fetchall()

    # Sidebar Navigation & Multi-Phone Controls (Using render_html so NO raw HTML ever leaks)
    with st.sidebar:
        render_html(f"""
            <div style="display:flex;align-items:center;gap:12px;margin-bottom:12px;padding:10px;background:#14141A;border:1.5px solid #FF6B00;border-radius:14px;">
                {get_3d_logo_svg(56)}
                <div>
                    <div style="font-weight:900;font-size:1.25rem;color:#FF6B00;">OmniPack AI</div>
                    <div style="font-size:0.82rem;font-weight:800;color:#FFFFFF;">{html.escape(user['store_name'])}</div>
                </div>
            </div>
        """)
        auth_tag = "Gmail Connected" if user.get("auth_provider") == "gmail" else "Verified Seller"
        st.markdown(f"**👤 {user['full_name']}** (`{auth_tag}`)")
        st.caption(f"📧 {user['email']}")

        if st.button("⚡ Simulate Incoming Live Order", use_container_width=True):
            simulate_new_incoming_order()
            st.toast("New order pushed to all connected phones with Photo + 4x6 Slip!", icon="📦")
            st.rerun()

        st.markdown("---")
        active_device_names = [d[1] for d in devices] if devices else ["Phone #1 • Owner Master"]
        current_phone = st.selectbox(
            "Active Phone Terminal",
            options=active_device_names,
            index=0,
            help="Select which team phone is performing packing or dispatch actions right now.",
        )

        st.markdown("**Connected Team Phones**")
        for d in devices:
            render_html(f"""
                <div style="background:#16161D;border:1.5px solid rgba(255,107,0,0.45);border-radius:12px;padding:9px 11px;margin-bottom:7px;font-size:0.8rem;">
                    <strong style="color:#4ADE80;">● {html.escape(d[1])}</strong><br>
                    <span style="color:#F4F4F5;font-weight:700;">{html.escape(d[2])} • {html.escape(d[3])}</span>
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
                <div class="kpi-val" style="color:#FF6B00;">{pending_pack}</div>
                <div class="kpi-delta">{packed_ready} Packed & Ready for Pickup</div>
            </div>
        """)
    with k3:
        render_html(f"""
            <div class="kpi-card">
                <div class="kpi-label">Estimated Net Profit</div>
                <div class="kpi-val" style="color:#4ADE80;">₹{total_profit:,.0f}</div>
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

    tab1, tab2, tab3, tab4, tab5, tab6 = st.tabs([
        "📲 Live Order Feed",
        "🏷️ SKU Batch & 4×6 Slips",
        "🎥 Return-Fraud Vault",
        "🔄 Inventory & Profit",
        "🤖 Daily Hisab & Voice",
        "🛡️ About, Security & Google",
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
                    '<span class="badge" style="background:rgba(34,197,94,0.22);color:#86EFAC;border:1px solid #22C55E;">🎥 Proof Saved</span>'
                    if row["proof_recorded"] == 1
                    else '<span class="badge" style="background:rgba(255,107,0,0.22);color:#FDBA74;border:1px solid #FF6B00;">⏳ Proof Pending</span>'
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
                                        {html.escape(row['product_name'])} <span style="color:#FF6B00;">(Qty: {row['qty']})</span>
                                    </div>
                                    <div style="font-size:0.88rem;color:#F4F4F5;margin-top:4px;font-weight:700;">
                                        <strong style="color:#FDBA74;">SKU:</strong> {html.escape(row['sku'])} &nbsp;|&nbsp;
                                        <strong style="color:#FDBA74;">Variant:</strong> {html.escape(row['variant'])} &nbsp;|&nbsp;
                                        <strong style="color:#FDBA74;">Order:</strong> {html.escape(row['order_id'])} &nbsp;|&nbsp;
                                        <strong style="color:#FDBA74;">AWB:</strong> {html.escape(row['awb_number'])}
                                    </div>
                                    <div style="font-size:0.85rem;color:#D4D4D8;margin-top:4px;font-weight:700;">
                                        Customer: <strong style="color:#FFFFFF;">{html.escape(row['customer_name'])}</strong> ({html.escape(row['city'])} - {html.escape(row['pincode'])}) •
                                        Payment: <strong style="color:#FF6B00;">{html.escape(row['payment_mode'])}</strong> • {html.escape(row['created_at'])}
                                    </div>
                                </div>
                            </div>
                            <div style="text-align:right;min-width:175px;">
                                <div style="font-size:0.82rem;color:#D4D4D8;font-weight:700;">Sale: ₹{row['selling_price']:.0f} | Fees+GST: ₹{(row['platform_fee']+row['gst_amount']):.0f}</div>
                                <div style="font-size:1.35rem;font-weight:900;color:#4ADE80;">Net Profit: ₹{row['net_profit']:.0f}</div>
                                <div style="font-size:0.78rem;color:#FDBA74;font-weight:700;">By: {html.escape(row['packed_by'])}</div>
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
    # TAB 2: SMART SKU BATCHING & BULK 4x6 SLIP STUDIO
    # --------------------------------------------------------------------------
    with tab2:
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
    # TAB 3: RETURN FRAUD PROOF & COURIER HANDOVER VAULT
    # --------------------------------------------------------------------------
    with tab3:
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
    # TAB 4: CROSS-PLATFORM AUTO INVENTORY SYNC & PROFIT ANALYTICS
    # --------------------------------------------------------------------------
    with tab4:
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
                                """
                                INSERT OR REPLACE INTO inventory VALUES (?, ?, ?, ?, ?, ?, ?, 1, 1, 1, 1, ?)
                                """,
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
                            <div style="font-size:0.84rem;color:#E4E4E7;margin-top:4px;font-weight:700;">
                                {html.escape(item['variant'])} • Cost: <strong style="color:#FDBA74;">₹{item['unit_cost']:.0f}</strong> •
                                Price: <strong style="color:#4ADE80;">₹{item['selling_price']:.0f}</strong> • {low_tag}
                            </div>
                        </div>
                        <div style="font-size:0.84rem;color:#FF6B00;font-weight:800;">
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
                            <strong style="font-size:1.05rem;color:#FF6B00;">{html.escape(crow['platform'])} ({int(crow['Orders'])} Orders)</strong>
                            <span style="font-size:0.95rem;font-weight:900;color:#FFFFFF;">
                                Gross: ₹{crow['Gross_Sales']:,.0f} &nbsp;|&nbsp; <span style="color:#4ADE80;">Net Profit: ₹{crow['Net_Profit']:,.0f}</span>
                            </span>
                        </div>
                        <div style="background:#27272A;border-radius:999px;height:12px;overflow:hidden;margin-bottom:6px;">
                            <div style="background:linear-gradient(90deg,#FF6B00,#FDBA74);width:{pct}%;height:100%;"></div>
                        </div>
                        <div style="background:#27272A;border-radius:999px;height:10px;overflow:hidden;">
                            <div style="background:linear-gradient(90deg,#16A34A,#4ADE80);width:{profit_pct}%;height:100%;"></div>
                        </div>
                    </div>
                """)

    # --------------------------------------------------------------------------
    # TAB 5: AI DAILY HISAB & VOICE / QUICK COMMAND ASSISTANT
    # --------------------------------------------------------------------------
    with tab5:
        st.subheader("9:00 PM Automated Daily Hisab & Hands-Free Packing Commands")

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
            st.markdown("**Hands-Free Packing Command Console**")
            st.caption("Speak or type quick packing actions while handling parcels (e.g., 'Pack MSH-90481' or 'Check RTO').")
            cmd_input = st.text_input("Enter Quick Command", placeholder="e.g., Pack MSH-90481")
            if st.button("Execute Command", use_container_width=True):
                txt = cmd_input.strip().upper()
                if txt.startswith("PACK "):
                    target_oid = txt.replace("PACK ", "").strip()
                    with sqlite3.connect(DB_PATH, timeout=30.0) as conn:
                        cur = conn.cursor()
                        cur.execute(
                            "UPDATE orders SET status = 'Packed', packed_by = ? WHERE UPPER(order_id) = ?",
                            (current_phone, target_oid),
                        )
                        updated = cur.rowcount
                        conn.commit()
                    if updated:
                        st.success(f"Command executed: {target_oid} marked PACKED across all phones!")
                        st.rerun()
                    else:
                        st.warning(f"Order ID '{target_oid}' not found.")
                elif "RTO" in txt:
                    rto_orders = orders_df[orders_df["rto_risk"] == "High RTO"]["order_id"].tolist()
                    st.warning(f"High-RTO COD Orders requiring phone confirmation: {', '.join(rto_orders) if rto_orders else 'None'}")
                else:
                    st.info("Supported commands: `PACK <ORDER_ID>` or `CHECK RTO`")

    # --------------------------------------------------------------------------
    # TAB 6: ABOUT, PRIVACY POLICY, TERMS & SECURITY / GOOGLE OAUTH SETUP
    # --------------------------------------------------------------------------
    with tab6:
        st.subheader("Platform Governance, Security Center & Google OAuth Setup")
        sub1, sub2, sub3, sub4 = st.tabs(["About OmniPack AI", "Privacy Policy", "Terms of Service", "Security & Google Auth"])

        with sub1:
            st.markdown(
                """
                ### About OmniPack AI
                **OmniPack AI** is engineered specifically for modern multi-channel e-commerce sellers operating across
                **Amazon, Flipkart, Meesho, and Direct-to-Consumer (D2C) websites**.

                **Core Mission:**
                - **Eliminate Packing Mistakes:** Every incoming order alert displays the exact product photograph, SKU, color/size variant, and a print-ready 4×6 thermal shipping label.
                - **Unify Team Phones:** Connect owner, warehouse packer, and dispatch staff smartphones on a single real-time sync bus.
                - **Protect Seller Margins:** Built-in net-profit calculation, high-RTO COD risk detection, and timestamped packing video/photo logs safeguard sellers against false returns and hidden marketplace deductions.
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
            st.markdown("### Google OAuth & Gmail Connection Status")
            st.info(
                "Your Gmail login is active with persistent refresh-safe sessions. When you are ready to attach "
                "Google Cloud OAuth2 redirect, open **Streamlit Cloud → App Settings → Secrets** and add:\n\n"
                "`GOOGLE_CLIENT_ID = \"your-google-client-id.apps.googleusercontent.com\"`\n\n"
                "`GOOGLE_CLIENT_SECRET = \"your-google-client-secret\"`"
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
