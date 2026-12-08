from flask import (Flask, Response, render_template, jsonify,
                   session, redirect, url_for, request, flash, make_response)
from werkzeug.middleware.dispatcher import DispatcherMiddleware
from werkzeug.middleware.proxy_fix import ProxyFix
from werkzeug.wrappers import Response as WerkzeugResponse
import sqlite3
import threading
import json
import os
import re
import hmac
import secrets
import docker
import bcrypt
from collections import deque
from datetime import datetime, timezone, timedelta
from zoneinfo import ZoneInfo
from functools import wraps
from flask_limiter import Limiter
from flask_limiter.util import get_remote_address

# ── App setup ─────────────────────────────────────────────────────────────────

app = Flask(__name__)

VW_URL       = os.getenv("VW_URL", "http://vaultwarden:80")
VW_CONTAINER = os.getenv("VW_CONTAINER", "vw_quick")
DB           = "/app/data/events.db"
AUTH_DB      = "/app/data/auth.db"
VW_DB        = "/vw-data/db.sqlite3"
TZ           = ZoneInfo("Asia/Colombo")
SECRET_FILE  = "/app/data/.secret_key"

# Persistent secret key — survives container restarts
def _load_secret_key():
    os.makedirs(os.path.dirname(SECRET_FILE), exist_ok=True)
    if os.path.exists(SECRET_FILE):
        data = open(SECRET_FILE, 'rb').read()
        if len(data) == 64:
            return data
    key = secrets.token_bytes(64)
    with open(SECRET_FILE, 'wb') as f:
        f.write(key)
    os.chmod(SECRET_FILE, 0o600)
    return key

app.secret_key = _load_secret_key()
app.config.update(
    SESSION_COOKIE_HTTPONLY=True,
    SESSION_COOKIE_SAMESITE='Strict',
    SESSION_COOKIE_SECURE=False,   # set True if behind HTTPS
    APPLICATION_ROOT='/monitor',
)

# Trust proxy headers from nginx (1 hop)
app.wsgi_app = ProxyFix(app.wsgi_app, x_for=1, x_proto=1, x_host=1)

# Rate limiter — shared in-memory store (single process)
limiter = Limiter(
    get_remote_address,
    app=app,
    default_limits=[],
    storage_uri="memory://"
)

@app.context_processor
def inject_session_user():
    return {"session_username": session.get("username", ""), "session_role": session.get("role", "")}

# ── Event map ─────────────────────────────────────────────────────────────────

# Vaultwarden's supported audit-event codes. Unknown future codes are retained
# and shown as "Vaultwarden event <code>" rather than silently dropped.
EVENT_MAP = {
    1000: ("Logged in",                          "success", "Authentication"),
    1001: ("Changed master password",            "warning", "Security"),
    1002: ("Enabled 2FA",                        "info",    "Security"),
    1003: ("Disabled 2FA",                       "danger",  "Security"),
    1004: ("Recovered 2FA",                      "warning", "Security"),
    1005: ("Failed login",                       "danger",  "Authentication"),
    1006: ("Failed 2FA login",                   "danger",  "Authentication"),
    1007: ("Exported vault",                     "danger",  "Security"),
    1010: ("Requested device approval",          "warning", "Security"),
    1100: ("Created item",                       "info",    "Vault data"),
    1101: ("Updated item",                       "info",    "Vault data"),
    1102: ("Deleted item",                       "danger",  "Vault data"),
    1103: ("Created attachment",                 "info",    "Vault data"),
    1104: ("Deleted attachment",                 "warning", "Vault data"),
    1105: ("Shared item",                        "info",    "Vault data"),
    1106: ("Updated item collections",           "info",    "Vault data"),
    1107: ("Viewed item",                        "warning", "Credential access"),
    1108: ("Revealed password",                  "warning", "Credential access"),
    1109: ("Revealed hidden field",              "warning", "Credential access"),
    1110: ("Revealed card CVV",                  "warning", "Credential access"),
    1111: ("Copied password",                    "warning", "Credential access"),
    1112: ("Copied hidden field",                "warning", "Credential access"),
    1113: ("Copied card CVV",                    "warning", "Credential access"),
    1114: ("Autofilled credential",              "warning", "Credential access"),
    1115: ("Soft-deleted item",                  "warning", "Vault data"),
    1116: ("Restored item",                      "info",    "Vault data"),
    1117: ("Revealed card number",               "warning", "Credential access"),
    1133: ("Released HTTP authentication",       "warning", "Credential access"),
    1300: ("Created collection",                 "info",    "Organization"),
    1301: ("Updated collection",                 "info",    "Organization"),
    1302: ("Deleted collection",                 "danger",  "Organization"),
    1400: ("Created group",                      "info",    "Organization"),
    1401: ("Updated group",                      "info",    "Organization"),
    1402: ("Deleted group",                      "danger",  "Organization"),
    1500: ("Invited organization user",          "info",    "Administration"),
    1501: ("Confirmed organization user",        "success", "Administration"),
    1502: ("Updated organization user",          "warning", "Administration"),
    1503: ("Removed organization user",          "danger",  "Administration"),
    1504: ("Updated user groups",                "warning", "Administration"),
    1505: ("Unlinked SSO user",                  "warning", "Administration"),
    1506: ("Enrolled password reset",            "warning", "Administration"),
    1507: ("Withdrew password reset",            "warning", "Administration"),
    1508: ("Admin reset user password",          "danger",  "Administration"),
    1511: ("Revoked organization user",          "danger",  "Administration"),
    1512: ("Restored organization user",         "info",    "Administration"),
    1513: ("Approved login request",             "warning", "Administration"),
    1514: ("Rejected login request",             "warning", "Administration"),
    1515: ("Deleted user and membership",        "danger",  "Administration"),
    1516: ("Left organization",                  "warning", "Administration"),
    1519: ("Admin reset user 2FA",               "danger",  "Administration"),
    1520: ("Revoked user for 2FA noncompliance", "danger",  "Administration"),
    1521: ("Revoked user for org noncompliance", "danger",  "Administration"),
    1522: ("Acknowledged security notification", "info",    "Administration"),
    1600: ("Updated organization",               "info",    "Organization"),
    1601: ("Purged organization vault",          "danger",  "Organization"),
    1602: ("Exported organization vault",        "danger",  "Organization"),
    1700: ("Updated organization policy",        "warning", "Organization"),
    2500: ("Created text Send",                  "info",    "Send"),
    2502: ("Created password-protected text Send","info",   "Send"),
    2503: ("Created file Send",                  "info",    "Send"),
    2505: ("Created password-protected file Send","info",   "Send"),
    2506: ("Edited text Send",                   "info",    "Send"),
    2507: ("Edited file Send",                   "info",    "Send"),
    2508: ("Deleted text Send",                  "warning", "Send"),
    2509: ("Deleted file Send",                  "warning", "Send"),
    2510: ("Accessed text Send",                 "warning", "Send"),
    2511: ("Accessed file Send",                 "warning", "Send"),
}

# Bitwarden/Vaultwarden device type integers → readable labels
DEVICE_MAP = {
    0:  "Android",
    1:  "iOS",
    2:  "Chrome Extension",
    3:  "Opera Extension",
    4:  "Firefox Extension",
    5:  "Yandex Extension",
    6:  "IE Extension",
    7:  "Browser Extension",
    8:  "macOS App",
    9:  "Windows App",
    10: "Linux App",
    11: "CLI",
    12: "Firefox Extension",
    14: "Android (Amazon)",
    15: "Windows UWP",
    16: "Safari Extension",
    17: "Vivaldi Extension",
    18: "Opera Mini",
    19: "Opera Extension",
    20: "API",
    21: "Edge Extension",
    22: "Desktop App",
    23: "Android F-Droid",
    24: "Safari Extension",
    25: "Safari Extension",
}

# Cipher vault item types (atype column in ciphers table)
CIPHER_TYPE_MAP = {
    1: "Login",
    2: "Secure Note",
    3: "Card",
    4: "Identity",
}

LOCKOUT_CODE = 9100
RATE_LIMIT_CODE = 9101
LOCKOUT_ATTEMPTS = max(2, int(os.getenv("LOCKOUT_ALERT_ATTEMPTS", "5")))
LOCKOUT_WINDOW_MINUTES = max(1, int(os.getenv("LOCKOUT_ALERT_WINDOW_MINUTES", "15")))

# Thread-safe state shared between log-watcher and db-poller
_lock           = threading.Lock()
_icon_buffer    = deque(maxlen=500)
_cipher_buffer  = deque(maxlen=200)
_collect_times  = deque(maxlen=200)
_last_user      = {"email": "", "name": "", "ip": "", "time": None}

# Watermark: highest VW event_date (UTC) we have already imported.
# Prevents re-importing history and ensures no event is ever skipped by LIMIT.
_poll_watermark = {"utc": None}

# ── Log patterns ──────────────────────────────────────────────────────────────

FAILED_RE = re.compile(
    r'\[(\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2})'
    r'(?:\.\d+)?\]\[vaultwarden::api::identity\]\[ERROR\]'
    r'.*incorrect.*IP:\s*([\d.a-fA-F:]+)\.\s*Username:\s*([^\s]+)'
)
SUCCESS_RE = re.compile(
    r'\[(\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2})'
    r'(?:\.\d+)?\]\[vaultwarden::api::identity\]\[INFO\]'
    r' User ([^\s]+) logged in successfully\. IP:\s*([\d.a-fA-F:]+)'
)
SYNC_RE = re.compile(
    r'\[(\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2})'
    r'(?:\.\d+)?\]\[response\]\[INFO\] \(sync\) .* => 200'
)
ADMIN_RE = re.compile(
    r'\[(\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2})'
    r'(?:\.\d+)?\]\[response\]\[INFO\] \(admin\) .* => 200'
)
ICON_RE = re.compile(
    r'\[(\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2})'
    r'(?:\.\d+)?\]\[request\]\[INFO\] GET /icons/([^/\s]+)/icon\.png'
)
CIPHER_RE = re.compile(
    r'\[(\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2})'
    r'(?:\.\d+)?\]\[request\]\[INFO\] GET /api/ciphers/([0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12})'
)
COLLECT_RE = re.compile(
    r'\[(\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2})'
    r'(?:\.\d+)?\]\[response\]\[INFO\] \(post_events_collect\) POST /events/collect'
    r'.*=> 200'
)
LOGIN_RATE_LIMIT_RE = re.compile(
    r'\[(\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2})'
    r'(?:\.\d+)?\]\[response\]\[INFO\].*(?:identity/connect/token|connect/token).*=>\s*429\b'
)

# ── Auth DB ───────────────────────────────────────────────────────────────────

def init_auth_db():
    os.makedirs(os.path.dirname(AUTH_DB), exist_ok=True)
    c = sqlite3.connect(AUTH_DB)
    c.execute("""
        CREATE TABLE IF NOT EXISTS auth_users (
            id           INTEGER PRIMARY KEY AUTOINCREMENT,
            username     TEXT NOT NULL UNIQUE,
            password_hash TEXT NOT NULL,
            role         TEXT NOT NULL DEFAULT 'viewer',
            created_at   TEXT NOT NULL,
            last_login   TEXT DEFAULT '',
            created_by   TEXT DEFAULT 'system'
        )
    """)
    c.commit()

    admin_user = os.getenv("DASHBOARD_ADMIN_USER", "admin").strip()
    admin_pass = os.getenv("DASHBOARD_ADMIN_PASS", "").strip()

    count = c.execute("SELECT COUNT(*) FROM auth_users").fetchone()[0]
    if count == 0:
        # First run — create admin user
        if not admin_pass:
            admin_pass = secrets.token_urlsafe(16)
            print(f"[AUTH] *** No DASHBOARD_ADMIN_PASS set — auto-generated password ***", flush=True)
            print(f"[AUTH] *** Username: {admin_user}  Password: {admin_pass} ***", flush=True)
            print(f"[AUTH] *** Set DASHBOARD_ADMIN_PASS in .env.quick to make it permanent ***", flush=True)
        pw_hash = bcrypt.hashpw(admin_pass.encode(), bcrypt.gensalt(rounds=12))
        now = datetime.now(TZ).strftime("%Y-%m-%d %H:%M:%S")
        c.execute(
            "INSERT INTO auth_users(username,password_hash,role,created_at,created_by)"
            " VALUES(?,?,?,?,?)",
            (admin_user, pw_hash.decode(), 'admin', now, 'system')
        )
        c.commit()
        print(f"[AUTH] Admin user '{admin_user}' created.", flush=True)
    elif admin_pass:
        # Env password is set — always sync it to the DB on startup so rebuilds apply it
        pw_hash = bcrypt.hashpw(admin_pass.encode(), bcrypt.gensalt(rounds=12))
        c.execute(
            "UPDATE auth_users SET password_hash=? WHERE username=?",
            (pw_hash.decode(), admin_user)
        )
        c.commit()
        print(f"[AUTH] Admin password synced from DASHBOARD_ADMIN_PASS.", flush=True)
    c.close()

def get_auth_user(username):
    c = sqlite3.connect(AUTH_DB)
    row = c.execute(
        "SELECT id,username,password_hash,role FROM auth_users WHERE username=?",
        (username,)
    ).fetchone()
    c.close()
    return row  # (id, username, password_hash, role) or None

def list_auth_users():
    c = sqlite3.connect(AUTH_DB)
    rows = c.execute(
        "SELECT id,username,role,created_at,last_login,created_by FROM auth_users ORDER BY id"
    ).fetchall()
    c.close()
    return rows

def count_admins():
    c = sqlite3.connect(AUTH_DB)
    n = c.execute("SELECT COUNT(*) FROM auth_users WHERE role='admin'").fetchone()[0]
    c.close()
    return n

# ── CSRF helpers ──────────────────────────────────────────────────────────────

def csrf_token():
    if '_csrf' not in session:
        session['_csrf'] = secrets.token_hex(32)
    return session['_csrf']

def csrf_valid():
    return hmac.compare_digest(
        session.get('_csrf', ''),
        request.form.get('_csrf', '')
    )

# ── Auth decorators ───────────────────────────────────────────────────────────

def login_required(f):
    @wraps(f)
    def decorated(*args, **kwargs):
        if not session.get('user_id'):
            next_url = request.path
            return redirect(url_for('login', next=next_url))
        return f(*args, **kwargs)
    return decorated

def admin_required(f):
    @wraps(f)
    def decorated(*args, **kwargs):
        if not session.get('user_id'):
            return redirect(url_for('login', next=request.path))
        if session.get('role') != 'admin':
            return render_template('error.html', message="Access denied — admin only."), 403
        return f(*args, **kwargs)
    return decorated

# ── Events DB ─────────────────────────────────────────────────────────────────

def init_db():
    os.makedirs(os.path.dirname(DB), exist_ok=True)
    c = sqlite3.connect(DB)
    c.execute("""
        CREATE TABLE IF NOT EXISTS events (
            id               INTEGER PRIMARY KEY AUTOINCREMENT,
            timestamp        TEXT NOT NULL,
            event_type       TEXT NOT NULL,
            event_code       INTEGER DEFAULT 0,
            user_name        TEXT DEFAULT '',
            user_email       TEXT DEFAULT '',
            ip_address       TEXT DEFAULT '',
            source           TEXT DEFAULT 'log',
            badge            TEXT DEFAULT 'info',
            site             TEXT DEFAULT '',
            category         TEXT DEFAULT 'Other',
            target_name      TEXT DEFAULT '',
            target_email     TEXT DEFAULT '',
            vault_event_uuid TEXT DEFAULT '',
            device_type      TEXT DEFAULT '',
            item_type        TEXT DEFAULT '',
            item_uuid        TEXT DEFAULT ''
        )
    """)
    c.execute("""
        CREATE TABLE IF NOT EXISTS cipher_site (
            cipher_uuid TEXT PRIMARY KEY,
            domain      TEXT NOT NULL
        )
    """)
    # Idempotent migrations for older schema versions
    cols = [r[1] for r in c.execute("PRAGMA table_info(events)").fetchall()]
    for col, defval in [
        ("site",             "''"),
        ("category",         "'Other'"),
        ("target_name",      "''"),
        ("target_email",     "''"),
        ("vault_event_uuid", "''"),
        ("device_type",      "''"),
        ("item_type",        "''"),
        ("item_uuid",        "''"),
    ]:
        if col not in cols:
            c.execute(f"ALTER TABLE events ADD COLUMN {col} TEXT DEFAULT {defval}")

    c.execute("CREATE INDEX IF NOT EXISTS idx_events_filters ON events(timestamp, category, event_code, user_email)")
    c.execute("CREATE UNIQUE INDEX IF NOT EXISTS idx_events_vault_uuid "
              "ON events(vault_event_uuid) WHERE vault_event_uuid != ''")
    c.execute("CREATE INDEX IF NOT EXISTS idx_events_item ON events(item_type, item_uuid)")

    # Correct labels written by earlier dashboard versions
    c.execute("UPDATE events SET event_code=1005, category='Authentication' "
              "WHERE source='log' AND event_type='Failed login' AND event_code=1007")
    for code, (label, badge, category) in EVENT_MAP.items():
        c.execute("UPDATE events SET event_type=?, badge=?, category=? "
                  "WHERE source='api' AND event_code=?", (label, badge, category, code))
    c.commit()
    c.close()

def get_cipher_domain(cipher_uuid):
    if not cipher_uuid:
        return ""
    c = sqlite3.connect(DB)
    row = c.execute("SELECT domain FROM cipher_site WHERE cipher_uuid=?", (cipher_uuid,)).fetchone()
    c.close()
    return row[0] if row else ""

def save_cipher_domain(cipher_uuid, domain):
    if not cipher_uuid or not domain:
        return
    c = sqlite3.connect(DB)
    c.execute("INSERT OR REPLACE INTO cipher_site(cipher_uuid,domain) VALUES(?,?)",
              (cipher_uuid, domain))
    c.commit()
    c.close()

def get_user_display_name(email):
    if not email or not os.path.exists(VW_DB):
        return email
    try:
        vw = sqlite3.connect(f"file:{VW_DB}?mode=ro", uri=True)
        row = vw.execute("SELECT name FROM users WHERE email=?", (email,)).fetchone()
        vw.close()
        return row[0] if row else email
    except Exception:
        return email

def event_info(code):
    return EVENT_MAP.get(code, (f"Vaultwarden event {code}", "info", "Other"))

def insert_event(ts, etype, code, badge, name='', email='', ip='', source='log', site='',
                 category='Other', target_name='', target_email='', vault_event_uuid='',
                 device_type='', item_type='', item_uuid=''):
    inserted = False
    c = sqlite3.connect(DB)
    if vault_event_uuid:
        exists = c.execute(
            "SELECT id, site, user_name, ip_address, source, vault_event_uuid,"
            "       device_type, item_type, item_uuid"
            " FROM events WHERE vault_event_uuid=?",
            (vault_event_uuid,)
        ).fetchone()
        if not exists:
            # Adopt records inserted by an earlier version without vault_event_uuid
            exists = c.execute(
                "SELECT id, site, user_name, ip_address, source, vault_event_uuid,"
                "       device_type, item_type, item_uuid"
                " FROM events"
                " WHERE timestamp=? AND event_code=? AND user_email=?",
                (ts, code, email)
            ).fetchone()
    else:
        exists = c.execute(
            "SELECT id, site, user_name, ip_address, source, vault_event_uuid,"
            "       device_type, item_type, item_uuid"
            " FROM events"
            " WHERE timestamp=? AND event_code=? AND user_email=?",
            (ts, code, email)
        ).fetchone()

    if not exists:
        c.execute(
            "INSERT INTO events"
            "(timestamp,event_type,event_code,user_name,user_email,ip_address,source,badge,site,"
            " category,target_name,target_email,vault_event_uuid,device_type,item_type,item_uuid)"
            " VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
            (ts, etype, code, name, email, ip, source, badge, site,
             category, target_name, target_email, vault_event_uuid,
             device_type, item_type, item_uuid)
        )
        c.commit()
        print(f"[EVENT] {ts} | {etype} | {email or '-'} | {item_type or '-'} | {site or '-'}", flush=True)
        inserted = True
    else:
        eid = exists[0]
        updates = []
        vals = []
        if site        and not exists[1]: updates.append("site=?");        vals.append(site)
        if name        and not exists[2]: updates.append("user_name=?");   vals.append(name)
        if ip          and not exists[3]: updates.append("ip_address=?");  vals.append(ip)
        if source == 'api' and exists[4] != 'api':
            updates.append("source=?"); vals.append('api')
        if vault_event_uuid and not exists[5]:
            updates.append("vault_event_uuid=?"); vals.append(vault_event_uuid)
        if device_type and not exists[6]: updates.append("device_type=?"); vals.append(device_type)
        if item_type   and not exists[7]: updates.append("item_type=?");   vals.append(item_type)
        if item_uuid   and not exists[8]: updates.append("item_uuid=?");   vals.append(item_uuid)
        if updates:
            c.execute(f"UPDATE events SET {','.join(updates)} WHERE id=?", vals + [eid])
            c.commit()
    c.close()
    return inserted

def maybe_add_lockout_alert(ts, email, ip):
    """Record a monitor alert for repeated failed logins; Vaultwarden itself does not lock accounts."""
    if not ip:
        return
    try:
        start = (datetime.strptime(ts[:19], "%Y-%m-%d %H:%M:%S")
                 - timedelta(minutes=LOCKOUT_WINDOW_MINUTES)).strftime("%Y-%m-%d %H:%M:%S")
    except ValueError:
        return
    c = sqlite3.connect(DB)
    failures = c.execute(
        "SELECT COUNT(*) FROM events WHERE event_code IN (1005,1006) AND ip_address=? AND timestamp>=?",
        (ip, start)
    ).fetchone()[0]
    already_alerted = c.execute(
        "SELECT 1 FROM events WHERE event_code=? AND ip_address=? AND timestamp>=? LIMIT 1",
        (LOCKOUT_CODE, ip, start)
    ).fetchone()
    c.close()
    if failures >= LOCKOUT_ATTEMPTS and not already_alerted:
        insert_event(
            ts, f"Lockout threshold reached ({failures} failed logins)", LOCKOUT_CODE, "danger",
            email=email, ip=ip, source="monitor", category="Security"
        )

# ── Helpers ───────────────────────────────────────────────────────────────────

def utc_to_local(dt_str):
    if not dt_str:
        return ""
    dt_str = dt_str[:19].replace("T", " ")
    try:
        dt = datetime.strptime(dt_str, "%Y-%m-%d %H:%M:%S").replace(tzinfo=timezone.utc)
        return dt.astimezone(TZ).strftime("%Y-%m-%d %H:%M:%S")
    except Exception:
        return dt_str

def local_log_to_utc(ts_str):
    try:
        local_dt = datetime.strptime(ts_str[:19], "%Y-%m-%d %H:%M:%S").replace(tzinfo=TZ)
        return local_dt.astimezone(timezone.utc)
    except Exception:
        return datetime.now(timezone.utc)

def find_cipher_for_utc(event_utc_str, window_sec=120):
    try:
        event_dt = datetime.strptime(event_utc_str[:19], "%Y-%m-%d %H:%M:%S").replace(tzinfo=timezone.utc)
    except Exception:
        return ""
    best_uuid, best_delta = "", window_sec + 1
    with _lock:
        for (cdt, cuuid) in _cipher_buffer:
            delta = abs((event_dt - cdt).total_seconds())
            if delta < best_delta:
                best_delta = delta
                best_uuid = cuuid
    return best_uuid if best_delta <= window_sec else ""

def find_icon_for_utc(event_utc_str, window_sec=300):
    try:
        event_dt = datetime.strptime(event_utc_str[:19], "%Y-%m-%d %H:%M:%S").replace(tzinfo=timezone.utc)
    except Exception:
        return ""
    best_domain, best_delta = "", window_sec + 1
    with _lock:
        for (icon_dt, domain) in _icon_buffer:
            delta = abs((event_dt - icon_dt).total_seconds())
            if delta < best_delta:
                best_delta = delta
                best_domain = domain
    return best_domain if best_delta <= window_sec else ""

def was_collect_at(event_utc_str, window_sec=60):
    try:
        event_dt = datetime.strptime(event_utc_str[:19], "%Y-%m-%d %H:%M:%S").replace(tzinfo=timezone.utc)
    except Exception:
        return False
    with _lock:
        for cdt in _collect_times:
            if abs((event_dt - cdt).total_seconds()) <= window_sec:
                return True
    return False

# ── Docker log watcher ────────────────────────────────────────────────────────

def parse_line(line):
    m = FAILED_RE.search(line)
    if m:
        ts, ip, email = m.group(1), m.group(2).strip(), m.group(3).strip().rstrip('.')
        if insert_event(ts, "Failed login", 1005, "danger", email=email, ip=ip,
                        category="Authentication"):
            maybe_add_lockout_alert(ts, email, ip)
        return

    m = LOGIN_RATE_LIMIT_RE.search(line)
    if m:
        insert_event(m.group(1), "Login rate limited", RATE_LIMIT_CODE, "danger",
                     source="monitor", category="Security")
        return

    m = SUCCESS_RE.search(line)
    if m:
        email = m.group(2).strip().rstrip('.')
        ip    = m.group(3).strip()
        name  = get_user_display_name(email)
        insert_event(m.group(1), "Logged in", 1000, "success", name=name, email=email, ip=ip,
                     category="Authentication")
        with _lock:
            _last_user["email"] = email
            _last_user["name"]  = name
            _last_user["ip"]    = ip
            _last_user["time"]  = local_log_to_utc(m.group(1))
        return

    m = SYNC_RE.search(line)
    if m:
        insert_event(m.group(1), "Synced vault", 0, "info", category="Monitoring")
        return

    m = ADMIN_RE.search(line)
    if m:
        insert_event(m.group(1), "Admin panel accessed", 9000, "warning", category="Administration")
        return

    m = CIPHER_RE.search(line)
    if m:
        utc_dt = local_log_to_utc(m.group(1))
        with _lock:
            _cipher_buffer.append((utc_dt, m.group(2)))
        return

    m = ICON_RE.search(line)
    if m:
        utc_dt = local_log_to_utc(m.group(1))
        with _lock:
            _icon_buffer.append((utc_dt, m.group(2)))
        return

    m = COLLECT_RE.search(line)
    if m:
        ts      = m.group(1)
        utc_dt  = local_log_to_utc(ts)
        utc_str = utc_dt.strftime("%Y-%m-%d %H:%M:%S")
        with _lock:
            _collect_times.append(utc_dt)

        cipher_uuid = find_cipher_for_utc(utc_str)
        site = get_cipher_domain(cipher_uuid)
        if not site:
            site = find_icon_for_utc(utc_str)
            if site and cipher_uuid:
                save_cipher_domain(cipher_uuid, site)

        with _lock:
            email = _last_user.get("email", "")
            name  = _last_user.get("name", "")
            ip    = _last_user.get("ip", "")
        if email:
            insert_event(ts, "Vault activity (awaiting audit event)", 1114, "warning",
                         name=name, email=email, ip=ip, source="log", site=site,
                         category="Credential access")
        return

def watch_docker_logs():
    while True:
        try:
            client = docker.from_env()
            container = client.containers.get(VW_CONTAINER)
            print(f"[log-watcher] Connected to container: {VW_CONTAINER}", flush=True)
            for raw in container.logs(stream=True, follow=True, tail=500):
                line = raw.decode("utf-8", errors="ignore").strip()
                if line:
                    parse_line(line)
        except Exception as e:
            print(f"[log-watcher] Error: {e} — retrying in 5s", flush=True)
            import time
            time.sleep(5)

# ── Vaultwarden DB poller ─────────────────────────────────────────────────────

def _init_poll_watermark():
    """
    Set the watermark to the highest event_date we have already imported from the
    VW DB, so the poller only fetches new events on startup.  Falls back to the
    beginning of time if no previous API events exist (full history import).
    """
    try:
        if not os.path.exists(VW_DB):
            _poll_watermark["utc"] = "2000-01-01 00:00:00"
            return
        # Collect the vault_event_uuids we already have
        our = sqlite3.connect(DB)
        uuids = [r[0] for r in our.execute(
            "SELECT vault_event_uuid FROM events WHERE source='api' AND vault_event_uuid != ''"
        ).fetchall()]
        our.close()

        vw = sqlite3.connect(f"file:{VW_DB}?mode=ro", uri=True)
        if uuids:
            ph  = ','.join('?' * len(uuids))
            row = vw.execute(
                f"SELECT MAX(event_date) FROM event WHERE uuid IN ({ph})", uuids
            ).fetchone()
            if row and row[0]:
                _poll_watermark["utc"] = row[0][:19]
                vw.close()
                print(f"[db-poll] Watermark initialized to {_poll_watermark['utc']}", flush=True)
                return
        vw.close()
        _poll_watermark["utc"] = "2000-01-01 00:00:00"
        print("[db-poll] No previous API events — importing full VW history", flush=True)
    except Exception as e:
        print(f"[db-poll] Watermark init error: {e}", flush=True)
        _poll_watermark["utc"] = "2000-01-01 00:00:00"


def poll_vw_db():
    import time
    _init_poll_watermark()
    print("[db-poll] Starting Vaultwarden DB poller", flush=True)
    while True:
        time.sleep(5)
        try:
            if not os.path.exists(VW_DB):
                continue
            vw = sqlite3.connect(f"file:{VW_DB}?mode=ro", uri=True)
            vw.row_factory = sqlite3.Row
            watermark = _poll_watermark["utc"] or "2000-01-01 00:00:00"

            rows = vw.execute("""
                SELECT e.uuid,
                       e.event_type,
                       e.ip_address,
                       e.event_date,
                       e.cipher_uuid,
                       e.collection_uuid,
                       e.group_uuid,
                       e.org_user_uuid,
                       e.device_type,
                       actor.email  AS actor_email,
                       actor.name   AS actor_name,
                       target.email AS target_email,
                       target.name  AS target_name,
                       c.atype      AS cipher_atype
                FROM event e
                LEFT JOIN users actor  ON actor.uuid  = e.act_user_uuid
                LEFT JOIN users target ON target.uuid = e.user_uuid
                LEFT JOIN ciphers c    ON c.uuid      = e.cipher_uuid
                WHERE e.event_date > ?
                ORDER BY e.event_date ASC
                LIMIT 500
            """, (watermark,)).fetchall()
            vw.close()

            max_date = watermark
            for row in rows:
                event_uuid   = row["uuid"]           or ""
                code         = row["event_type"]
                event_utc    = (row["event_date"]    or "")[:19].replace("T", " ")
                ts           = utc_to_local(event_utc)
                email        = row["actor_email"]    or ""
                name         = row["actor_name"]     or email
                target_email = row["target_email"]   or ""
                target_name  = row["target_name"]    or target_email
                ip           = row["ip_address"]     or ""
                cipher_uuid  = row["cipher_uuid"]    or ""
                coll_uuid    = row["collection_uuid"] or ""
                group_uuid   = row["group_uuid"]     or ""
                org_user_uuid= row["org_user_uuid"]  or ""
                dev_int      = row["device_type"]
                cipher_atype = row["cipher_atype"]
                etype, badge, category = event_info(code)

                # ── Device type ──
                device_type = ""
                if dev_int is not None:
                    device_type = DEVICE_MAP.get(int(dev_int), f"Device {dev_int}")

                # ── Object type + UUID ──
                # Credential events (1100–1119)
                if 1100 <= code <= 1119 and cipher_uuid:
                    item_type = CIPHER_TYPE_MAP.get(int(cipher_atype), "Item") if cipher_atype is not None else "Item"
                    item_uuid = cipher_uuid
                # Collection events
                elif code in (1300, 1301, 1302):
                    item_type = "Collection"
                    item_uuid = coll_uuid
                # Group events
                elif code in (1400, 1401, 1402):
                    item_type = "Group"
                    item_uuid = group_uuid
                # Org membership events
                elif 1500 <= code <= 1525:
                    item_type = "Member"
                    item_uuid = org_user_uuid
                # Org / policy events
                elif code in (1600, 1601, 1602, 1700):
                    item_type = "Organization"
                    item_uuid = ""
                else:
                    item_type = ""
                    item_uuid = ""

                # ── Site / domain enrichment ──
                # For all cipher events (CRUD + access): look up cached domain first.
                # For access events only: also try log-correlation buffers.
                site = ""
                if cipher_uuid:
                    site = get_cipher_domain(cipher_uuid)
                    if not site and code in (1107,1108,1109,1110,1111,1112,1113,1114,1117,1133):
                        log_cipher = find_cipher_for_utc(event_utc)
                        if log_cipher:
                            site = get_cipher_domain(log_cipher)
                        if not site:
                            site = find_icon_for_utc(event_utc)
                        if site and cipher_uuid:
                            save_cipher_domain(cipher_uuid, site)

                inserted = insert_event(
                    ts, etype, code, badge,
                    name=name, email=email, ip=ip, source="api", site=site,
                    category=category, target_name=target_name, target_email=target_email,
                    vault_event_uuid=event_uuid,
                    device_type=device_type, item_type=item_type, item_uuid=item_uuid
                )
                if inserted and code in (1005, 1006):
                    maybe_add_lockout_alert(ts, email, ip)

                # Remove log-only placeholder records for access events that now
                # have a confirmed API record
                if code in (1107,1108,1109,1110,1111,1112,1113,1114,1117,1133):
                    c = sqlite3.connect(DB)
                    c.execute(
                        "DELETE FROM events WHERE event_type='Vault activity (awaiting audit event)' "
                        "AND source='log' AND user_email=? "
                        "AND ABS(CAST(strftime('%s',timestamp) AS INTEGER)"
                        "      - CAST(strftime('%s',?) AS INTEGER)) < 120",
                        (email, ts)
                    )
                    c.commit()
                    c.close()

                # Advance watermark
                if event_utc and event_utc > max_date:
                    max_date = event_utc

            if rows:
                _poll_watermark["utc"] = max_date

        except Exception as e:
            print(f"[db-poll] Error: {e}", flush=True)

# ── Auth routes ───────────────────────────────────────────────────────────────

@app.route("/login", methods=["GET", "POST"])
@limiter.limit("5 per 15 minutes", methods=["POST"])
def login():
    if session.get('user_id'):
        return redirect(url_for('index'))

    error = None
    if request.method == "POST":
        if not csrf_valid():
            error = "Invalid request. Please try again."
        else:
            username = request.form.get("username", "").strip()
            password = request.form.get("password", "")
            if not username or not password or len(username) > 64 or len(password) > 256:
                error = "Invalid credentials."
            else:
                user = get_auth_user(username)
                dummy_hash = b"$2b$12$invalidhashfortimingnohintabc"
                check_hash = user[2].encode() if user else dummy_hash
                try:
                    match = bcrypt.checkpw(password.encode(), check_hash)
                except Exception:
                    match = False

                if user and match:
                    session.clear()
                    session['user_id']  = user[0]
                    session['username'] = user[1]
                    session['role']     = user[3]
                    now = datetime.now(TZ).strftime("%Y-%m-%d %H:%M:%S")
                    c = sqlite3.connect(AUTH_DB)
                    c.execute("UPDATE auth_users SET last_login=? WHERE id=?", (now, user[0]))
                    c.commit()
                    c.close()
                    print(f"[AUTH] Login: {username} from {request.remote_addr}", flush=True)
                    next_url = request.args.get('next', '')
                    if not next_url or not next_url.startswith('/') or next_url.startswith('//'):
                        next_url = url_for('index')
                    return redirect(next_url)
                else:
                    error = "Invalid credentials."
                    print(f"[AUTH] Failed login attempt: '{username}' from {request.remote_addr}", flush=True)

    token = csrf_token()
    return render_template("login.html", error=error, csrf_token=token)

@app.route("/logout")
def logout():
    username = session.get('username', '?')
    session.clear()
    print(f"[AUTH] Logout: {username}", flush=True)
    return redirect(url_for('login'))

@app.route("/admin/users")
@admin_required
def admin_users():
    users = list_auth_users()
    token = csrf_token()
    return render_template("users.html",
                           users=users,
                           current_user_id=session['user_id'],
                           csrf_token=token)

@app.route("/admin/users/create", methods=["POST"])
@admin_required
def admin_create_user():
    if not csrf_valid():
        return "Invalid CSRF token.", 400

    username = request.form.get("username", "").strip()
    password = request.form.get("password", "")
    role     = request.form.get("role", "viewer")

    errors = []
    if not re.match(r'^[a-zA-Z0-9_]{3,32}$', username):
        errors.append("Username: 3-32 characters, letters/numbers/underscore only.")
    if len(password) < 8:
        errors.append("Password must be at least 8 characters.")
    if role not in ('admin', 'viewer'):
        errors.append("Invalid role.")

    if errors:
        users = list_auth_users()
        token = csrf_token()
        return render_template("users.html",
                               users=users,
                               current_user_id=session['user_id'],
                               csrf_token=token,
                               errors=errors,
                               form_username=username,
                               form_role=role), 422

    if get_auth_user(username):
        users = list_auth_users()
        token = csrf_token()
        return render_template("users.html",
                               users=users,
                               current_user_id=session['user_id'],
                               csrf_token=token,
                               errors=["Username already exists."],
                               form_username=username,
                               form_role=role), 422

    pw_hash = bcrypt.hashpw(password.encode(), bcrypt.gensalt(rounds=12))
    now = datetime.now(TZ).strftime("%Y-%m-%d %H:%M:%S")
    c = sqlite3.connect(AUTH_DB)
    c.execute(
        "INSERT INTO auth_users(username,password_hash,role,created_at,created_by)"
        " VALUES(?,?,?,?,?)",
        (username, pw_hash.decode(), role, now, session['username'])
    )
    c.commit()
    c.close()
    print(f"[AUTH] User '{username}' ({role}) created by '{session['username']}'", flush=True)
    return redirect(url_for('admin_users'))

@app.route("/admin/users/delete/<int:uid>", methods=["POST"])
@admin_required
def admin_delete_user(uid):
    if not csrf_valid():
        return "Invalid CSRF token.", 400
    if uid == session['user_id']:
        users = list_auth_users()
        token = csrf_token()
        return render_template("users.html",
                               users=users,
                               current_user_id=session['user_id'],
                               csrf_token=token,
                               errors=["You cannot delete your own account."]), 422

    c = sqlite3.connect(AUTH_DB)
    row = c.execute("SELECT role FROM auth_users WHERE id=?", (uid,)).fetchone()
    if row and row[0] == 'admin' and count_admins() <= 1:
        c.close()
        users = list_auth_users()
        token = csrf_token()
        return render_template("users.html",
                               users=users,
                               current_user_id=session['user_id'],
                               csrf_token=token,
                               errors=["Cannot delete the last admin account."]), 422

    c.execute("DELETE FROM auth_users WHERE id=?", (uid,))
    c.commit()
    c.close()
    print(f"[AUTH] User id={uid} deleted by '{session['username']}'", flush=True)
    return redirect(url_for('admin_users'))

@app.route("/admin/users/change-password", methods=["POST"])
@admin_required
def admin_change_password():
    if not csrf_valid():
        return "Invalid CSRF token.", 400

    uid      = request.form.get("uid", type=int)
    password = request.form.get("new_password", "")

    if len(password) < 8:
        users = list_auth_users()
        token = csrf_token()
        return render_template("users.html",
                               users=users,
                               current_user_id=session['user_id'],
                               csrf_token=token,
                               errors=["New password must be at least 8 characters."]), 422

    pw_hash = bcrypt.hashpw(password.encode(), bcrypt.gensalt(rounds=12))
    c = sqlite3.connect(AUTH_DB)
    c.execute("UPDATE auth_users SET password_hash=? WHERE id=?", (pw_hash.decode(), uid))
    c.commit()
    c.close()
    print(f"[AUTH] Password changed for user id={uid} by '{session['username']}'", flush=True)
    return redirect(url_for('admin_users'))

# ── Dashboard routes (all protected) ─────────────────────────────────────────

@app.route("/")
@login_required
def index():
    r = make_response(render_template("index.html",
                                      username=session.get('username'),
                                      role=session.get('role')))
    r.headers["Cache-Control"] = "no-store"
    return r

@app.route("/api/events")
@login_required
def api_events():
    since       = request.args.get("since",     0,    type=int)
    time_filter = request.args.get("time",       "all").strip()
    user_email  = request.args.get("email",      "").strip()
    site        = request.args.get("site",        "").strip()
    source      = request.args.get("source",     "").strip()
    category    = request.args.get("category",   "").strip()
    event_code  = request.args.get("event",             type=int)
    item_type   = request.args.get("item_type",  "").strip()
    device      = request.args.get("device",     "").strip()

    conditions, params = [], []

    if since:
        conditions.append("id > ?")
        params.append(since)

    if time_filter == "today":
        conditions.append("timestamp LIKE ?")
        params.append(datetime.now(TZ).strftime("%Y-%m-%d") + "%")
    elif time_filter == "7d":
        conditions.append("timestamp >= ?")
        params.append((datetime.now(TZ) - timedelta(days=7)).strftime("%Y-%m-%d"))
    elif time_filter == "30d":
        conditions.append("timestamp >= ?")
        params.append((datetime.now(TZ) - timedelta(days=30)).strftime("%Y-%m-%d"))
    elif time_filter.startswith("date:"):
        specific_date = time_filter[5:15]
        if specific_date:
            conditions.append("timestamp LIKE ?")
            params.append(specific_date + "%")

    if user_email:
        conditions.append("user_email = ?")
        params.append(user_email)
    if site:
        conditions.append("site = ?")
        params.append(site)
    if source in ("api", "log", "monitor"):
        conditions.append("source = ?")
        params.append(source)
    if category:
        conditions.append("category = ?")
        params.append(category)
    if event_code is not None:
        conditions.append("event_code = ?")
        params.append(event_code)
    if item_type:
        conditions.append("item_type = ?")
        params.append(item_type)
    if device:
        conditions.append("device_type = ?")
        params.append(device)

    where = ("WHERE " + " AND ".join(conditions)) if conditions else ""
    limit = 100 if since else 500

    c = sqlite3.connect(DB)
    c.row_factory = sqlite3.Row
    rows = c.execute(
        f"SELECT * FROM events {where} ORDER BY timestamp DESC, id DESC LIMIT {limit}",
        params
    ).fetchall()
    c.close()
    resp = jsonify([dict(r) for r in rows])
    resp.headers["Cache-Control"] = "no-store"
    return resp

@app.route("/api/filter-options")
@login_required
def api_filter_options():
    # Users from VW DB
    users = []
    if os.path.exists(VW_DB):
        try:
            vw = sqlite3.connect(f"file:{VW_DB}?mode=ro", uri=True)
            rows = vw.execute(
                "SELECT name, email FROM users WHERE enabled=1 ORDER BY name"
            ).fetchall()
            vw.close()
            users = [{"name": r[0] or r[1], "email": r[1]} for r in rows]
        except Exception as e:
            print(f"[filter-options] VW DB error: {e}", flush=True)

    sites, categories, event_types, device_types, item_types = [], [], [], [], []
    try:
        c = sqlite3.connect(DB)
        site_rows     = c.execute("SELECT DISTINCT site       FROM events WHERE site        != '' ORDER BY site").fetchall()
        cs_rows       = c.execute("SELECT DISTINCT domain     FROM cipher_site WHERE domain  != '' ORDER BY domain").fetchall()
        cat_rows      = c.execute("SELECT DISTINCT category   FROM events WHERE category    != '' ORDER BY category").fetchall()
        event_rows    = c.execute("SELECT DISTINCT event_code, event_type FROM events ORDER BY event_type").fetchall()
        device_rows   = c.execute("SELECT DISTINCT device_type FROM events WHERE device_type != '' ORDER BY device_type").fetchall()
        item_rows     = c.execute("SELECT DISTINCT item_type  FROM events WHERE item_type   != '' ORDER BY item_type").fetchall()
        c.close()

        site_set   = {r[0] for r in site_rows} | {r[0] for r in cs_rows}
        sites      = sorted(site_set)
        categories = [r[0] for r in cat_rows]
        event_types = [{"code": r[0], "label": r[1]} for r in event_rows
                       if not (r[0] == 0 and r[1] in ("Synced vault", ""))]  # skip noise
        device_types = [r[0] for r in device_rows]
        item_types   = [r[0] for r in item_rows]
    except Exception as e:
        print(f"[filter-options] events DB error: {e}", flush=True)

    return jsonify({
        "users":        users,
        "sites":        sites,
        "categories":   categories,
        "event_types":  event_types,
        "device_types": device_types,
        "item_types":   item_types,
    })

@app.route("/api/stats")
@login_required
def api_stats():
    today = datetime.now(TZ).strftime("%Y-%m-%d")
    c = sqlite3.connect(DB)
    def q(sql, *a): return c.execute(sql, a).fetchone()[0]
    stats = {
        "logins_today":        q("SELECT COUNT(*) FROM events WHERE event_code=1000 AND timestamp LIKE ?", f"{today}%"),
        "failed_today":        q("SELECT COUNT(*) FROM events WHERE event_code IN (1005,1006) AND timestamp LIKE ?", f"{today}%"),
        "copies_today":        q("SELECT COUNT(*) FROM events WHERE event_code IN (1107,1108,1109,1110,1111,1112,1113,1114,1117,1133) AND timestamp LIKE ?", f"{today}%"),
        "vault_changes_today": q("SELECT COUNT(*) FROM events WHERE event_code IN (1100,1101,1102,1103,1104,1105,1106,1115,1116,1300,1301,1302,1400,1401,1402) AND timestamp LIKE ?", f"{today}%"),
        "total_events":        q("SELECT COUNT(*) FROM events WHERE timestamp LIKE ?", f"{today}%"),
        "total_all":           q("SELECT COUNT(*) FROM events"),
    }
    c.close()
    return jsonify(stats)

@app.route("/stream")
@login_required
def stream():
    def gen():
        last_id = 0
        import time
        while True:
            c = sqlite3.connect(DB)
            c.row_factory = sqlite3.Row
            rows = c.execute(
                "SELECT * FROM events WHERE id>? ORDER BY id ASC LIMIT 20", (last_id,)
            ).fetchall()
            c.close()
            for row in rows:
                last_id = row['id']
                yield f"data: {json.dumps(dict(row))}\n\n"
            time.sleep(2)
    return Response(gen(), mimetype="text/event-stream",
                    headers={"Cache-Control": "no-cache", "X-Accel-Buffering": "no"})

@app.route("/report.pdf")
@login_required
def report_pdf():
    from weasyprint import HTML as WHTML
    from collections import Counter, defaultdict

    time_filter     = request.args.get("time",      "all").strip()
    user_email      = request.args.get("email",     "").strip()
    site_filter     = request.args.get("site",       "").strip()
    source_filt     = request.args.get("source",    "").strip()
    category_filter = request.args.get("category",  "").strip()
    event_code      = request.args.get("event",             type=int)
    item_type_filt  = request.args.get("item_type", "").strip()
    device_filt     = request.args.get("device",    "").strip()

    conditions, params = [], []
    if time_filter == "today":
        conditions.append("timestamp LIKE ?")
        params.append(datetime.now(TZ).strftime("%Y-%m-%d") + "%")
    elif time_filter == "7d":
        conditions.append("timestamp >= ?")
        params.append((datetime.now(TZ) - timedelta(days=7)).strftime("%Y-%m-%d"))
    elif time_filter == "30d":
        conditions.append("timestamp >= ?")
        params.append((datetime.now(TZ) - timedelta(days=30)).strftime("%Y-%m-%d"))
    elif time_filter.startswith("date:"):
        specific_date = time_filter[5:15]
        if specific_date:
            conditions.append("timestamp LIKE ?")
            params.append(specific_date + "%")
    if user_email:
        conditions.append("user_email = ?");    params.append(user_email)
    if site_filter:
        conditions.append("site = ?");          params.append(site_filter)
    if source_filt in ("api", "log", "monitor"):
        conditions.append("source = ?");        params.append(source_filt)
    if category_filter:
        conditions.append("category = ?");      params.append(category_filter)
    if event_code is not None:
        conditions.append("event_code = ?");    params.append(event_code)
    if item_type_filt:
        conditions.append("item_type = ?");     params.append(item_type_filt)
    if device_filt:
        conditions.append("device_type = ?");   params.append(device_filt)

    where = ("WHERE " + " AND ".join(conditions)) if conditions else ""

    filter_labels = []
    if time_filter == "today":           filter_labels.append("Today")
    elif time_filter == "7d":            filter_labels.append("Last 7 Days")
    elif time_filter == "30d":           filter_labels.append("Last 30 Days")
    elif time_filter.startswith("date:"): filter_labels.append("Date: " + time_filter[5:15])
    if user_email:        filter_labels.append(f"User: {user_email}")
    if site_filter:       filter_labels.append(f"Site: {site_filter}")
    if source_filt:       filter_labels.append(f"Source: {source_filt.upper()}")
    if category_filter:   filter_labels.append(f"Category: {category_filter}")
    if event_code is not None: filter_labels.append(f"Event code: {event_code}")
    if item_type_filt:    filter_labels.append(f"Object type: {item_type_filt}")
    if device_filt:       filter_labels.append(f"Device: {device_filt}")
    filter_summary = ", ".join(filter_labels) if filter_labels else "All Events"

    today = datetime.now(TZ).strftime("%Y-%m-%d")
    c = sqlite3.connect(DB)
    # Explicit column list keeps tuple indices stable for the report template
    events = c.execute(
        f"SELECT id, timestamp, event_type, event_code, badge, user_name,"
        f"       user_email, ip_address, site, source,"
        f"       device_type, item_type, item_uuid, target_name, target_email"
        f" FROM events {where} ORDER BY timestamp DESC, id DESC",
        params
    ).fetchall()

    def q(sql, *a): return c.execute(sql, a).fetchone()[0]
    stats = {
        "total_all":           q("SELECT COUNT(*) FROM events"),
        "total_today":         q("SELECT COUNT(*) FROM events WHERE timestamp LIKE ?", f"{today}%"),
        "logins_today":        q("SELECT COUNT(*) FROM events WHERE event_code=1000 AND timestamp LIKE ?", f"{today}%"),
        "failed_today":        q("SELECT COUNT(*) FROM events WHERE event_code IN (1005,1006) AND timestamp LIKE ?", f"{today}%"),
        "copies_today":        q("SELECT COUNT(*) FROM events WHERE event_code IN (1107,1108,1109,1110,1111,1112,1113,1114,1117,1133) AND timestamp LIKE ?", f"{today}%"),
        "vault_changes_today": q("SELECT COUNT(*) FROM events WHERE event_code IN (1100,1101,1102,1103,1104,1105,1106,1115,1116,1300,1301,1302,1400,1401,1402) AND timestamp LIKE ?", f"{today}%"),
        "unique_ips":          q("SELECT COUNT(DISTINCT ip_address) FROM events WHERE ip_address != ''"),
    }
    c.close()

    type_counts = Counter(ev[2] for ev in events if ev[2])
    total_ev    = max(sum(type_counts.values()), 1)
    color_map   = {"Failed login": "red", "Logged in": "grn", "Copied password": "orn",
                   "Autofilled credential": "orn", "Revealed password": "orn"}
    event_breakdown = []
    for label, count in type_counts.most_common(10):
        pct = round(count / total_ev * 100)
        event_breakdown.append({"label": label, "count": count, "pct": pct,
                                 "color": color_map.get(label, "")})

    ip_total = Counter(ev[7] for ev in events if ev[7])
    ip_fails = Counter(ev[7] for ev in events if ev[7] and ev[2] in ("Failed login", "Failed 2FA login"))
    top_ips  = [{"addr": ip, "total": cnt, "fails": ip_fails.get(ip, 0)}
                for ip, cnt in ip_total.most_common(8)]

    # ── Object-type breakdown ──
    obj_counts = Counter(ev[11] for ev in events if ev[11])
    obj_breakdown = [{"label": k, "count": v} for k, v in obj_counts.most_common(10)]

    # ── Device breakdown ──
    dev_counts = Counter(ev[10] for ev in events if ev[10])
    dev_breakdown = [{"label": k, "count": v} for k, v in dev_counts.most_common(10)]

    # ── Suspicious activity ──
    suspicious = []
    for ip, cnt in ip_fails.most_common():
        if cnt >= 3:
            suspicious.append({
                "title": f"Brute-force attempt from {ip}",
                "description": f"{cnt} failed login attempts. Consider blocking this IP at the firewall."
            })
    twofa_off = [ev for ev in events if ev[2] == "Disabled 2FA"]
    if twofa_off:
        users_str = ", ".join(set(ev[6] or "unknown" for ev in twofa_off[:3]))
        suspicious.append({
            "title": f"Two-Factor Authentication disabled ({len(twofa_off)} time{'s' if len(twofa_off)>1 else ''})",
            "description": f"User(s): {users_str}. Disabling 2FA weakens account security."
        })
    daily_copies = Counter(ev[1][:10] for ev in events if ev[3] in (1107,1108,1109,1110,1111,1112,1113,1114,1117,1133))
    for day, cnt in daily_copies.items():
        if cnt > 10:
            suspicious.append({
                "title": f"High credential access volume on {day}",
                "description": f"{cnt} credential access events. Possible data exfiltration."
            })
    deletions = [ev for ev in events if ev[2] in ("Deleted item","Deleted attachment","Deleted collection","Deleted group")]
    if len(deletions) > 5:
        suspicious.append({
            "title": f"Multiple deletions detected ({len(deletions)} objects)",
            "description": "Review these events to ensure no data was maliciously removed."
        })
    total_fails   = sum(ip_fails.values())
    total_success = sum(1 for ev in events if ev[2] == "Logged in")
    if total_fails > 0 and total_success == 0:
        suspicious.append({
            "title": "No successful logins recorded",
            "description": f"{total_fails} failed login attempt(s) with zero successful logins."
        })

    report_date  = datetime.now(TZ).strftime("%B %d, %Y")
    generated_at = datetime.now(TZ).strftime("%Y-%m-%d %H:%M:%S %Z")

    html_str = render_template(
        "report.html",
        events=events,
        stats=stats,
        event_breakdown=event_breakdown,
        obj_breakdown=obj_breakdown,
        dev_breakdown=dev_breakdown,
        top_ips=top_ips,
        suspicious=suspicious,
        report_date=report_date,
        generated_at=generated_at,
        filter_summary=filter_summary,
    )

    pdf_bytes = WHTML(string=html_str).write_pdf()
    fname = f"vaultwarden-report-{datetime.now(TZ).strftime('%Y%m%d-%H%M')}.pdf"
    resp = make_response(pdf_bytes)
    resp.headers["Content-Type"] = "application/pdf"
    resp.headers["Content-Disposition"] = f'attachment; filename="{fname}"'
    resp.headers["Cache-Control"] = "no-store"
    return resp


def _root_redirect(environ, start_response):
    """Redirect bare root (/) to /monitor/."""
    res = WerkzeugResponse(status='302 Found', headers={'Location': '/monitor/'})
    return res(environ, start_response)

# Mount Flask at /monitor — all url_for() calls automatically include the prefix
application = DispatcherMiddleware(_root_redirect, {'/monitor': app})

if __name__ == "__main__":
    init_db()
    init_auth_db()
    threading.Thread(target=watch_docker_logs, daemon=True).start()
    threading.Thread(target=poll_vw_db,        daemon=True).start()
    print("[dashboard] Starting on http://0.0.0.0:5000/monitor/", flush=True)
    from werkzeug.serving import run_simple
    run_simple('0.0.0.0', 5000, application, use_reloader=False, threaded=True)
