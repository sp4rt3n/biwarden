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

VW_URL        = os.getenv("VW_URL", "http://vw_quick:80")
VW_CLIENT_ID  = os.getenv("VW_CLIENT_ID", "")
VW_CLIENT_SECRET = os.getenv("VW_CLIENT_SECRET", "")
VW_ORG_ID     = os.getenv("VW_ORG_ID", "")
VW_CONTAINER  = os.getenv("VW_CONTAINER", "vw_quick")
DB            = "/app/data/events.db"

EVENT_MAP = {
    1000: ("Logged in",            "success"),
    1001: ("Changed password",     "info"),
    1002: ("Enabled 2FA",          "info"),
    1004: ("Recovered 2FA",        "warning"),
    1007: ("Failed login",         "danger"),
    1008: ("Failed 2FA login",     "danger"),
    1100: ("Created item",         "info"),
    1101: ("Updated item",         "info"),
    1102: ("Deleted item",         "danger"),
    1104: ("Viewed item",          "info"),
    1107: ("Copied password",      "warning"),
    1108: ("Copied hidden field",  "warning"),
    1109: ("Copied card number",   "warning"),
    1110: ("Copied card name",     "warning"),
    1300: ("Created collection",   "info"),
    1301: ("Updated collection",   "info"),
    1302: ("Deleted collection",   "danger"),
    1500: ("Invited user",         "info"),
    1501: ("Confirmed user",       "success"),
    1502: ("Removed user",         "warning"),
}

LOG_RE = re.compile(
    r'\[(\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2})'
    r'(?:\.\d+)?\]\[response\]\[INFO\] \((\w+)\) \S+ .* => (\d+)'
)

# ── DB ───────────────────────────────────────────────────────────────────────

def init_db():
    os.makedirs(os.path.dirname(DB), exist_ok=True)
    c = sqlite3.connect(DB)
    c.execute("""
        CREATE TABLE IF NOT EXISTS events (
            id          INTEGER PRIMARY KEY AUTOINCREMENT,
            timestamp   TEXT NOT NULL,
            event_type  TEXT NOT NULL,
            event_code  INTEGER DEFAULT 0,
            user_name   TEXT,
            user_email  TEXT,
            ip_address  TEXT,
            source      TEXT DEFAULT 'log',
            badge       TEXT DEFAULT 'info'
        )
    """)
    c.commit()
    c.close()

def insert_event(ts, etype, code, badge, name="", email="", ip="", source="log"):
    c = sqlite3.connect(DB)
    # deduplicate within 5 s window
    exists = c.execute(
        "SELECT id FROM events WHERE timestamp=? AND event_code=? AND source=?",
        (ts, code, source)
    ).fetchone()
    if not exists:
        c.execute(
            "INSERT INTO events(timestamp,event_type,event_code,user_name,user_email,ip_address,source,badge)"
            " VALUES(?,?,?,?,?,?,?,?)",
            (ts, etype, code, name, email, ip, source, badge)
        )
        c.commit()
    c.close()

# ── Docker log watcher ────────────────────────────────────────────────────────

def watch_docker_logs():
    try:
        client = docker.from_env()
        container = client.containers.get(VW_CONTAINER)
        for raw in container.logs(stream=True, follow=True, tail=200):
            line = raw.decode("utf-8", errors="ignore").strip()
            m = LOG_RE.search(line)
            if not m:
                continue
            ts, action, code = m.group(1), m.group(2), int(m.group(3))
            if action == "login" and code == 200:
                insert_event(ts, "Logged in", 1000, "success", source="log")
            elif action == "login" and code == 401:
                insert_event(ts, "Failed login", 1007, "danger", source="log")
            elif action == "sync" and code == 200:
                insert_event(ts, "Synced vault", 0, "info", source="log")
    except Exception as e:
        print(f"[log-watcher] {e}")

# ── Vaultwarden Events API poller ─────────────────────────────────────────────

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
        print(f"[token] {e}")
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
        print(f"[users] {e}")
    return {}

def poll_events():
    import time
    while True:
        time.sleep(30)
        if not VW_ORG_ID:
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
            print(f"[poll] {e}")

# ── API routes ────────────────────────────────────────────────────────────────

@app.route("/")
def index():
    return render_template("index.html")

@app.route("/api/events")
def api_events():
    c = sqlite3.connect(DB)
    c.row_factory = sqlite3.Row
    rows = c.execute("SELECT * FROM events ORDER BY id DESC LIMIT 200").fetchall()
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
        "total_events":  q("SELECT COUNT(*) FROM events WHERE timestamp LIKE ?", f"{today}%"),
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
                yield f"data: {json.dumps(dict(zip(['id','timestamp','event_type','event_code','user_name','user_email','ip_address','source','badge'], row)))}\n\n"
            time.sleep(2)
    return Response(gen(), mimetype="text/event-stream",
                    headers={"Cache-Control": "no-cache", "X-Accel-Buffering": "no"})

if __name__ == "__main__":
    init_db()
    threading.Thread(target=watch_docker_logs, daemon=True).start()
    threading.Thread(target=poll_events, daemon=True).start()
    app.run(host="0.0.0.0", port=5000, threaded=True)
