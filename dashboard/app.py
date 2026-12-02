from flask import Flask, Response, render_template, jsonify
import sqlite3
import threading
import httpx
import json
import os
import re
import docker
from datetime import datetime

app = Flask(__name__)

VW_URL           = os.getenv("VW_URL", "http://vaultwarden:80")
VW_CLIENT_ID     = os.getenv("VW_CLIENT_ID", "")
VW_CLIENT_SECRET = os.getenv("VW_CLIENT_SECRET", "")
VW_ORG_ID        = os.getenv("VW_ORG_ID", "")
VW_CONTAINER     = os.getenv("VW_CONTAINER", "vw_quick")
DB               = "/app/data/events.db"

EVENT_MAP = {
    1000: ("Logged in",           "success"),
    1001: ("Changed password",    "info"),
    1002: ("Enabled 2FA",         "info"),
    1004: ("Recovered 2FA",       "warning"),
    1007: ("Failed login",        "danger"),
    1008: ("Failed 2FA login",    "danger"),
    1100: ("Created item",        "info"),
    1101: ("Updated item",        "info"),
    1102: ("Deleted item",        "danger"),
    1104: ("Viewed item",         "info"),
    1107: ("Copied password",     "warning"),
    1108: ("Copied hidden field", "warning"),
    1109: ("Copied card number",  "warning"),
    1110: ("Copied card name",    "warning"),
    1300: ("Created collection",  "info"),
    1500: ("Invited user",        "info"),
    1501: ("Confirmed user",      "success"),
    1502: ("Removed user",        "warning"),
}

# ── Log patterns for Vaultwarden 1.37.x ──────────────────────────────────────

# Failed login: [2026-12-02 10:33:52.664][vaultwarden::api::identity][ERROR] Username or password is incorrect. Try again. IP: 1.2.3.4. Username: user@email.com.
FAILED_RE = re.compile(
    r'\[(\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2})'
    r'(?:\.\d+)?\]\[vaultwarden::api::identity\]\[ERROR\]'
    r'.*incorrect.*IP:\s*([\d.a-fA-F:]+)\.\s*Username:\s*([^\s]+)'
)

# Successful login: [timestamp][response][INFO] (login) POST /identity/connect/token => 200 OK
SUCCESS_RE = re.compile(
    r'\[(\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2})'
    r'(?:\.\d+)?\]\[response\]\[INFO\] \(login\) \S+ .* => 200'
)

# Sync (active session): [timestamp][response][INFO] (sync) GET /api/sync => 200 OK
SYNC_RE = re.compile(
    r'\[(\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2})'
    r'(?:\.\d+)?\]\[response\]\[INFO\] \(sync\) .* => 200'
)

# Admin panel access
ADMIN_RE = re.compile(
    r'\[(\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2})'
    r'(?:\.\d+)?\]\[response\]\[INFO\] \(admin\) .* => 200'
)

# ── DB ───────────────────────────────────────────────────────────────────────

def init_db():
    os.makedirs(os.path.dirname(DB), exist_ok=True)
    c = sqlite3.connect(DB)
    c.execute("""
        CREATE TABLE IF NOT EXISTS events (
            id         INTEGER PRIMARY KEY AUTOINCREMENT,
            timestamp  TEXT NOT NULL,
            event_type TEXT NOT NULL,
            event_code INTEGER DEFAULT 0,
            user_name  TEXT DEFAULT '',
            user_email TEXT DEFAULT '',
            ip_address TEXT DEFAULT '',
            source     TEXT DEFAULT 'log',
            badge      TEXT DEFAULT 'info'
        )
    """)
    c.commit()
    c.close()

def insert_event(ts, etype, code, badge, name='', email='', ip='', source='log'):
    c = sqlite3.connect(DB)
    exists = c.execute(
        "SELECT id FROM events WHERE timestamp=? AND event_code=? AND user_email=? AND source=?",
        (ts, code, email, source)
    ).fetchone()
    if not exists:
        c.execute(
            "INSERT INTO events(timestamp,event_type,event_code,user_name,user_email,ip_address,source,badge)"
            " VALUES(?,?,?,?,?,?,?,?)",
            (ts, etype, code, name, email, ip, source, badge)
        )
        c.commit()
        print(f"[EVENT] {ts} | {etype} | {email or '-'} | {ip or '-'}")
    c.close()

# ── Docker log watcher ────────────────────────────────────────────────────────

def parse_line(line):
    # Failed login (has username + IP in log)
    m = FAILED_RE.search(line)
    if m:
        ts    = m.group(1)
        ip    = m.group(2).strip()
        email = m.group(3).strip().rstrip('.')
        insert_event(ts, "Failed login", 1007, "danger", email=email, ip=ip)
        return

    # Successful login
    m = SUCCESS_RE.search(line)
    if m:
        insert_event(m.group(1), "Logged in", 1000, "success")
        return

    # Vault sync (session active)
    m = SYNC_RE.search(line)
    if m:
        insert_event(m.group(1), "Synced vault", 0, "info")
        return

    # Admin panel accessed
    m = ADMIN_RE.search(line)
    if m:
        insert_event(m.group(1), "Admin panel accessed", 9000, "warning")

def watch_docker_logs():
    while True:
        try:
            client = docker.from_env()
            container = client.containers.get(VW_CONTAINER)
            print(f"[log-watcher] Connected to container: {VW_CONTAINER}")
            for raw in container.logs(stream=True, follow=True, tail=500):
                line = raw.decode("utf-8", errors="ignore").strip()
                if line:
                    parse_line(line)
        except Exception as e:
            print(f"[log-watcher] Error: {e} — retrying in 5s")
            import time
            time.sleep(5)

# ── Vaultwarden Events API (org-level, needs credentials) ────────────────────

def get_token():
    if not VW_CLIENT_ID or not VW_CLIENT_SECRET:
        return None
    try:
        r = httpx.post(f"{VW_URL}/identity/connect/token", data={
            "grant_type":    "client_credentials",
            "scope":         "api.organization",
            "client_id":     VW_CLIENT_ID,
            "client_secret": VW_CLIENT_SECRET,
        }, timeout=10)
        if r.status_code == 200:
            return r.json().get("access_token")
    except Exception as e:
        print(f"[api-auth] {e}")
    return None

def get_users(token):
    try:
        r = httpx.get(
            f"{VW_URL}/api/organizations/{VW_ORG_ID}/users",
            headers={"Authorization": f"Bearer {token}"}, timeout=10
        )
        if r.status_code == 200:
            return {u["Id"]: {"email": u["Email"], "name": u.get("Name") or u["Email"]}
                    for u in r.json().get("Data", [])}
    except Exception as e:
        print(f"[api-users] {e}")
    return {}

def poll_events():
    import time
    while True:
        time.sleep(30)
        if not VW_ORG_ID or not VW_CLIENT_ID:
            continue
        token = get_token()
        if not token:
            continue
        users = get_users(token)
        try:
            r = httpx.get(
                f"{VW_URL}/api/organizations/{VW_ORG_ID}/events?limit=100",
                headers={"Authorization": f"Bearer {token}"}, timeout=10
            )
            if r.status_code != 200:
                continue
            for ev in r.json().get("Data", []):
                code  = ev.get("Type", 0)
                uid   = ev.get("ActingUserId") or ev.get("MemberId", "")
                u     = users.get(uid, {})
                etype, badge = EVENT_MAP.get(code, (f"Event {code}", "info"))
                ts    = (ev.get("Date", "")[:19] or "").replace("T", " ")
                insert_event(ts, etype, code, badge,
                             name=u.get("name", ""), email=u.get("email", ""),
                             ip=ev.get("IpAddress", ""), source="api")
        except Exception as e:
            print(f"[api-poll] {e}")

# ── Flask routes ──────────────────────────────────────────────────────────────

@app.route("/")
def index():
    return render_template("index.html")

@app.route("/api/events")
def api_events():
    c = sqlite3.connect(DB)
    c.row_factory = sqlite3.Row
    rows = c.execute("SELECT * FROM events ORDER BY id DESC LIMIT 500").fetchall()
    c.close()
    return jsonify([dict(r) for r in rows])

@app.route("/api/stats")
def api_stats():
    today = datetime.now().strftime("%Y-%m-%d")
    c = sqlite3.connect(DB)
    def q(sql, *a): return c.execute(sql, a).fetchone()[0]
    stats = {
        "logins_today":  q("SELECT COUNT(*) FROM events WHERE event_code=1000 AND timestamp LIKE ?", f"{today}%"),
        "failed_today":  q("SELECT COUNT(*) FROM events WHERE event_code=1007 AND timestamp LIKE ?", f"{today}%"),
        "copies_today":  q("SELECT COUNT(*) FROM events WHERE event_code IN (1107,1108,1109) AND timestamp LIKE ?", f"{today}%"),
        "total_today":   q("SELECT COUNT(*) FROM events WHERE timestamp LIKE ?", f"{today}%"),
        "total_all":     q("SELECT COUNT(*) FROM events"),
    }
    c.close()
    return jsonify(stats)

@app.route("/stream")
def stream():
    def gen():
        last_id = 0
        import time
        while True:
            c = sqlite3.connect(DB)
            rows = c.execute(
                "SELECT * FROM events WHERE id>? ORDER BY id ASC LIMIT 20", (last_id,)
            ).fetchall()
            c.close()
            for row in rows:
                last_id = row[0]
                d = dict(zip(
                    ['id','timestamp','event_type','event_code',
                     'user_name','user_email','ip_address','source','badge'], row
                ))
                yield f"data: {json.dumps(d)}\n\n"
            time.sleep(2)
    return Response(gen(), mimetype="text/event-stream",
                    headers={"Cache-Control": "no-cache", "X-Accel-Buffering": "no"})

if __name__ == "__main__":
    init_db()
    threading.Thread(target=watch_docker_logs, daemon=True).start()
    threading.Thread(target=poll_events, daemon=True).start()
    print("[dashboard] Starting on http://0.0.0.0:5000")
    app.run(host="0.0.0.0", port=5000, threaded=True)
