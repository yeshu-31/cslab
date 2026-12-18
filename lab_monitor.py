#!/usr/bin/env python3
"""
Lab Application Monitoring System  (single file)
=================================================
Workflow
  1. Computer starts            -> (auto-start this script, see notes at bottom)
  2. Monitoring service starts  -> background thread `monitor_loop`
  3. Detect running apps        -> psutil.process_iter
  4. Compare with allow/restrict list (stored in SQLite, editable from dashboard)
  5. Allowed                    -> nothing happens, lab work continues
  6. Restricted                 -> warning popup + alarm sound + event saved to SQLite
  7. Faculty opens dashboard    -> http://<pc-ip>:5000   (login required)
  8. Faculty views details/reports -> stats, filters, CSV export, rule management

Install:   pip install psutil flask
Run all:   python lab_monitor.py
Monitor only (student PCs):    python lab_monitor.py --monitor-only
Dashboard only (faculty PC):   python lab_monitor.py --dashboard-only

Environment variables (optional):
  LAB_ADMIN_PASSWORD   dashboard password (default: admin123  <-- change it!)
  LAB_DB               path to the SQLite file (default: lab_monitor.db)
"""

import argparse
import csv
import io
import os
import platform
import secrets
import sqlite3
import subprocess
import threading
import time
from datetime import datetime, timedelta
from functools import wraps

import psutil
from flask import (Flask, Response, flash, redirect, render_template, request,
                   session, url_for)
from jinja2 import DictLoader

# --------------------------------------------------------------------------- #
# Configuration
# --------------------------------------------------------------------------- #
DB_PATH = os.environ.get("LAB_DB", "lab_monitor.db")
ADMIN_PASSWORD = os.environ.get("LAB_ADMIN_PASSWORD", "admin123")
SCAN_INTERVAL = 3            # seconds between scans
KILL_RESTRICTED = False      # True = also terminate the restricted app
ALERT_COOLDOWN = 60          # seconds before the same app on the same PC re-alerts
HOSTNAME = platform.node()
SYSTEM = platform.system()

DEFAULT_RESTRICTED = [
    "steam", "epicgameslauncher", "discord", "utorrent", "bittorrent",
    "qbittorrent", "telegram", "whatsapp", "spotify", "tor",
]
DEFAULT_ALLOWED = [
    "code", "python", "pycharm64", "idea64", "eclipse", "notepad",
    "devenv", "javac", "java", "gcc", "mysql", "sqlite3",
]


# --------------------------------------------------------------------------- #
# Database
# --------------------------------------------------------------------------- #
def db():
    conn = sqlite3.connect(DB_PATH, timeout=10)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA journal_mode=WAL")
    return conn


def init_db():
    with db() as c:
        c.executescript(
            """
            CREATE TABLE IF NOT EXISTS rules (
                id     INTEGER PRIMARY KEY AUTOINCREMENT,
                name   TEXT UNIQUE NOT NULL,
                status TEXT NOT NULL CHECK(status IN ('allowed','restricted'))
            );
            CREATE TABLE IF NOT EXISTS events (
                id           INTEGER PRIMARY KEY AUTOINCREMENT,
                timestamp    TEXT NOT NULL,
                hostname     TEXT NOT NULL,
                username     TEXT,
                process_name TEXT NOT NULL,
                pid          INTEGER,
                exe_path     TEXT,
                action       TEXT
            );
            CREATE INDEX IF NOT EXISTS idx_events_ts  ON events(timestamp);
            CREATE INDEX IF NOT EXISTS idx_events_app ON events(process_name);
            """
        )
        if c.execute("SELECT COUNT(*) FROM rules").fetchone()[0] == 0:
            c.executemany("INSERT OR IGNORE INTO rules(name,status) VALUES(?,?)",
                          [(n, "restricted") for n in DEFAULT_RESTRICTED] +
                          [(n, "allowed") for n in DEFAULT_ALLOWED])


def normalize(name):
    name = (name or "").strip().lower()
    return name[:-4] if name.endswith(".exe") else name


def load_rules():
    with db() as c:
        rows = c.execute("SELECT name,status FROM rules").fetchall()
    return {r["name"]: r["status"] for r in rows}


def save_event(proc_name, pid, exe, user, action):
    with db() as c:
        c.execute(
            "INSERT INTO events(timestamp,hostname,username,process_name,pid,exe_path,action)"
            " VALUES(?,?,?,?,?,?,?)",
            (datetime.now().strftime("%Y-%m-%d %H:%M:%S"), HOSTNAME, user,
             proc_name, pid, exe, action),
        )


# --------------------------------------------------------------------------- #
# Alerts: warning message + alarm sound
# --------------------------------------------------------------------------- #
def show_warning(app_name):
    msg = (f"WARNING!\n\n'{app_name}' is NOT allowed in this lab.\n"
           f"Please close it immediately. This event has been recorded.")
    try:
        if SYSTEM == "Windows":
            import ctypes
            # MB_ICONWARNING | MB_SETFOREGROUND | MB_TOPMOST
            ctypes.windll.user32.MessageBoxW(0, msg, "Lab Monitor", 0x30 | 0x10000 | 0x40000)
        elif SYSTEM == "Darwin":
            subprocess.run(["osascript", "-e",
                            f'display alert "Lab Monitor" message "{msg}" as critical'],
                           timeout=60)
        else:
            subprocess.run(["notify-send", "-u", "critical", "Lab Monitor", msg], timeout=10)
    except Exception:
        print(msg)


def play_alarm():
    try:
        if SYSTEM == "Windows":
            import winsound
            for _ in range(3):
                winsound.Beep(1200, 350)
                winsound.Beep(800, 350)
        elif SYSTEM == "Darwin":
            subprocess.run(["afplay", "/System/Library/Sounds/Sosumi.aiff"], timeout=10)
        else:
            sound = "/usr/share/sounds/freedesktop/stereo/alarm-clock-elapsed.oga"
            if os.path.exists(sound):
                subprocess.run(["paplay", sound], timeout=10)
            else:
                print("\a\a\a")
    except Exception:
        print("\a\a\a")


def raise_alert(app_name):
    # Run in threads so the popup never blocks the scanner
    threading.Thread(target=play_alarm, daemon=True).start()
    threading.Thread(target=show_warning, args=(app_name,), daemon=True).start()


# --------------------------------------------------------------------------- #
# Monitoring service (steps 2-6)
# --------------------------------------------------------------------------- #
def monitor_loop():
    print(f"[monitor] started on {HOSTNAME} (scan every {SCAN_INTERVAL}s)")
    last_alert = {}                       # name -> last alert time
    seen = set()                          # (pid, create_time) already handled
    while True:
        try:
            rules = load_rules()          # re-read so faculty edits apply live
            alive = set()
            for p in psutil.process_iter(["pid", "name", "exe", "username", "create_time"]):
                info = p.info
                key = (info["pid"], info["create_time"])
                alive.add(key)
                name = normalize(info["name"])
                if rules.get(name) != "restricted":
                    continue              # allowed or unknown -> continue lab work
                if key in seen:
                    continue
                seen.add(key)
                now = time.time()
                if now - last_alert.get(name, 0) < ALERT_COOLDOWN:
                    save_event(name, info["pid"], info["exe"], info["username"], "logged")
                    continue
                last_alert[name] = now
                action = "warned+alarm"
                if KILL_RESTRICTED:
                    try:
                        p.terminate()
                        action += "+terminated"
                    except Exception:
                        pass
                save_event(name, info["pid"], info["exe"], info["username"], action)
                print(f"[monitor] RESTRICTED: {name} (pid {info['pid']})")
                raise_alert(name)
            seen &= alive                 # forget processes that have exited
        except Exception as e:
            print("[monitor] error:", e)
        time.sleep(SCAN_INTERVAL)


# --------------------------------------------------------------------------- #
# Admin dashboard (steps 7-8)
# --------------------------------------------------------------------------- #
app = Flask(__name__)
app.secret_key = os.environ.get("LAB_SECRET", secrets.token_hex(16))

TEMPLATES = {
    "base.html": """<!doctype html><html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Lab Monitor</title>
<style>
 :root{--bg:#f4f6fa;--card:#fff;--ink:#1d2433;--muted:#6b7385;--line:#e3e7ef;--accent:#2b5cff;--bad:#d93a3a;--ok:#1f9d55}
 @media(prefers-color-scheme:dark){:root{--bg:#12151c;--card:#1b2029;--ink:#e8ebf2;--muted:#98a1b3;--line:#2a3140;--accent:#6c8cff}}
 *{box-sizing:border-box}body{margin:0;font-family:system-ui,Segoe UI,Arial,sans-serif;background:var(--bg);color:var(--ink)}
 nav{display:flex;gap:18px;align-items:center;padding:14px 24px;background:var(--card);border-bottom:1px solid var(--line)}
 nav b{margin-right:auto}nav a{color:var(--ink);text-decoration:none;font-size:14px}nav a:hover{color:var(--accent)}
 main{max-width:1100px;margin:24px auto;padding:0 16px}
 .grid{display:grid;grid-template-columns:repeat(auto-fit,minmax(200px,1fr));gap:14px;margin-bottom:18px}
 .card{background:var(--card);border:1px solid var(--line);border-radius:12px;padding:16px;margin-bottom:18px;overflow-x:auto}
 .grid .card{margin:0}.big{font-size:30px;font-weight:700}.muted{color:var(--muted);font-size:13px}
 table{width:100%;border-collapse:collapse;font-size:14px}th,td{text-align:left;padding:8px 10px;border-bottom:1px solid var(--line)}
 th{color:var(--muted);font-weight:600}
 input,select,button{padding:8px 10px;border:1px solid var(--line);border-radius:8px;background:var(--card);color:var(--ink);font-size:14px}
 button,.btn{background:var(--accent);color:#fff;border:0;cursor:pointer;text-decoration:none;display:inline-block;padding:8px 14px;border-radius:8px;font-size:14px}
 .danger{background:var(--bad)}.tag{padding:2px 8px;border-radius:99px;font-size:12px;color:#fff}
 .restricted{background:var(--bad)}.allowed{background:var(--ok)}
 form.inline{display:flex;gap:8px;flex-wrap:wrap;align-items:end}.flash{padding:10px 14px;border-radius:8px;background:#fff3cd;color:#664d03;margin-bottom:14px}
 canvas{max-height:260px}
</style></head><body>
{% if session.get('admin') %}
<nav><b>&#128274; Lab Monitor</b>
<a href="{{ url_for('dashboard') }}">Dashboard</a><a href="{{ url_for('events') }}">Reports</a>
<a href="{{ url_for('rules') }}">App Rules</a><a href="{{ url_for('logout') }}">Logout</a></nav>
{% endif %}
<main>{% for m in get_flashed_messages() %}<div class="flash">{{ m }}</div>{% endfor %}
{% block body %}{% endblock %}</main></body></html>""",

    "login.html": """{% extends 'base.html' %}{% block body %}
<div class="card" style="max-width:360px;margin:80px auto">
<h2>Faculty Login</h2>
<form method="post"><p><input type="password" name="password" placeholder="Admin password" style="width:100%" autofocus></p>
<button>Sign in</button></form></div>{% endblock %}""",

    "dashboard.html": """{% extends 'base.html' %}{% block body %}
<h2>Monitoring Dashboard</h2>
<div class="grid">
 <div class="card"><div class="muted">Violations today</div><div class="big">{{ today }}</div></div>
 <div class="card"><div class="muted">Total violations</div><div class="big">{{ total }}</div></div>
 <div class="card"><div class="muted">Machines reporting</div><div class="big">{{ machines }}</div></div>
 <div class="card"><div class="muted">Restricted apps listed</div><div class="big">{{ n_restricted }}</div></div>
</div>
<div class="grid" style="grid-template-columns:repeat(auto-fit,minmax(320px,1fr))">
 <div class="card"><b>Last 7 days</b><canvas id="c1"></canvas></div>
 <div class="card"><b>Top restricted apps</b><canvas id="c2"></canvas></div>
</div>
<div class="card"><b>Recent events</b>
<table><tr><th>Time</th><th>Machine</th><th>User</th><th>Application</th><th>Action</th></tr>
{% for e in recent %}<tr><td>{{ e.timestamp }}</td><td>{{ e.hostname }}</td><td>{{ e.username }}</td>
<td><span class="tag restricted">{{ e.process_name }}</span></td><td>{{ e.action }}</td></tr>
{% else %}<tr><td colspan="5" class="muted">No violations recorded.</td></tr>{% endfor %}</table></div>
<script src="https://cdnjs.cloudflare.com/ajax/libs/Chart.js/4.4.1/chart.umd.min.js"></script>
<script>
const days={{ days|tojson }}, dcnt={{ day_counts|tojson }}, apps={{ app_names|tojson }}, acnt={{ app_counts|tojson }};
if(window.Chart){
 new Chart(document.getElementById('c1'),{type:'line',data:{labels:days,datasets:[{label:'Violations',data:dcnt,borderColor:'#2b5cff',tension:.3}]}});
 new Chart(document.getElementById('c2'),{type:'bar',data:{labels:apps,datasets:[{label:'Count',data:acnt,backgroundColor:'#d93a3a'}]}});
}
setTimeout(()=>location.reload(),30000);
</script>{% endblock %}""",

    "events.html": """{% extends 'base.html' %}{% block body %}
<h2>Reports</h2>
<div class="card"><form class="inline" method="get">
 <div><div class="muted">Application</div><input name="app" value="{{ f.app }}"></div>
 <div><div class="muted">Machine</div><input name="host" value="{{ f.host }}"></div>
 <div><div class="muted">From</div><input type="date" name="date_from" value="{{ f.date_from }}"></div>
 <div><div class="muted">To</div><input type="date" name="date_to" value="{{ f.date_to }}"></div>
 <button>Filter</button>
 <a class="btn" href="{{ url_for('events_csv', **f) }}">Download CSV</a></form></div>
<div class="card"><div class="muted">{{ rows|length }} event(s) (max 500 shown)</div>
<table><tr><th>ID</th><th>Time</th><th>Machine</th><th>User</th><th>Application</th><th>PID</th><th>Path</th><th>Action</th></tr>
{% for e in rows %}<tr><td>{{ e.id }}</td><td>{{ e.timestamp }}</td><td>{{ e.hostname }}</td><td>{{ e.username }}</td>
<td>{{ e.process_name }}</td><td>{{ e.pid }}</td><td>{{ e.exe_path }}</td><td>{{ e.action }}</td></tr>
{% else %}<tr><td colspan="8" class="muted">No matching events.</td></tr>{% endfor %}</table></div>
{% endblock %}""",

    "rules.html": """{% extends 'base.html' %}{% block body %}
<h2>Allowed / Restricted Applications</h2>
<div class="card"><form class="inline" method="post" action="{{ url_for('rules_add') }}">
 <div><div class="muted">Process name (e.g. steam, chrome.exe)</div><input name="name" required></div>
 <div><div class="muted">Status</div><select name="status"><option value="restricted">restricted</option><option value="allowed">allowed</option></select></div>
 <button>Add / Update</button></form></div>
<div class="card"><table><tr><th>Application</th><th>Status</th><th></th></tr>
{% for r in rules %}<tr><td>{{ r.name }}</td><td><span class="tag {{ r.status }}">{{ r.status }}</span></td>
<td><form method="post" action="{{ url_for('rules_delete', rid=r.id) }}"><button class="danger">Delete</button></form></td></tr>{% endfor %}
</table></div>{% endblock %}""",
}
app.jinja_loader = DictLoader(TEMPLATES)


def login_required(fn):
    @wraps(fn)
    def wrapper(*a, **kw):
        if not session.get("admin"):
            return redirect(url_for("login"))
        return fn(*a, **kw)
    return wrapper


@app.route("/login", methods=["GET", "POST"])
def login():
    if request.method == "POST":
        if secrets.compare_digest(request.form.get("password", ""), ADMIN_PASSWORD):
            session["admin"] = True
            return redirect(url_for("dashboard"))
        flash("Incorrect password.")
    return render_template("login.html")


@app.route("/logout")
def logout():
    session.clear()
    return redirect(url_for("login"))


@app.route("/")
@login_required
def dashboard():
    today_str = datetime.now().strftime("%Y-%m-%d")
    with db() as c:
        total = c.execute("SELECT COUNT(*) FROM events").fetchone()[0]
        today = c.execute("SELECT COUNT(*) FROM events WHERE timestamp LIKE ?",
                          (today_str + "%",)).fetchone()[0]
        machines = c.execute("SELECT COUNT(DISTINCT hostname) FROM events").fetchone()[0]
        n_restricted = c.execute("SELECT COUNT(*) FROM rules WHERE status='restricted'").fetchone()[0]
        recent = c.execute("SELECT * FROM events ORDER BY id DESC LIMIT 15").fetchall()
        top = c.execute("SELECT process_name n, COUNT(*) k FROM events GROUP BY n "
                        "ORDER BY k DESC LIMIT 6").fetchall()
        days, counts = [], []
        for i in range(6, -1, -1):
            d = (datetime.now() - timedelta(days=i)).strftime("%Y-%m-%d")
            days.append(d[5:])
            counts.append(c.execute("SELECT COUNT(*) FROM events WHERE timestamp LIKE ?",
                                    (d + "%",)).fetchone()[0])
    return render_template("dashboard.html", total=total, today=today, machines=machines,
                           n_restricted=n_restricted, recent=recent, days=days,
                           day_counts=counts, app_names=[t["n"] for t in top],
                           app_counts=[t["k"] for t in top])


def query_events():
    f = {k: request.args.get(k, "").strip() for k in ("app", "host", "date_from", "date_to")}
    sql, args = "SELECT * FROM events WHERE 1=1", []
    if f["app"]:
        sql += " AND process_name LIKE ?"; args.append(f"%{f['app']}%")
    if f["host"]:
        sql += " AND hostname LIKE ?"; args.append(f"%{f['host']}%")
    if f["date_from"]:
        sql += " AND timestamp >= ?"; args.append(f["date_from"] + " 00:00:00")
    if f["date_to"]:
        sql += " AND timestamp <= ?"; args.append(f["date_to"] + " 23:59:59")
    sql += " ORDER BY id DESC"
    return f, sql, args


@app.route("/events")
@login_required
def events():
    f, sql, args = query_events()
    with db() as c:
        rows = c.execute(sql + " LIMIT 500", args).fetchall()
    return render_template("events.html", rows=rows, f=f)


@app.route("/events.csv")
@login_required
def events_csv():
    _, sql, args = query_events()
    with db() as c:
        rows = c.execute(sql, args).fetchall()
    out = io.StringIO()
    w = csv.writer(out)
    w.writerow(["id", "timestamp", "hostname", "username", "process_name", "pid", "exe_path", "action"])
    for r in rows:
        w.writerow(list(r))
    return Response(out.getvalue(), mimetype="text/csv",
                   headers={"Content-Disposition": "attachment; filename=lab_report.csv"})


@app.route("/rules")
@login_required
def rules():
    with db() as c:
        rows = c.execute("SELECT * FROM rules ORDER BY status, name").fetchall()
    return render_template("rules.html", rules=rows)


@app.route("/rules/add", methods=["POST"])
@login_required
def rules_add():
    name = normalize(request.form.get("name"))
    status = request.form.get("status")
    if name and status in ("allowed", "restricted"):
        with db() as c:
            c.execute("INSERT INTO rules(name,status) VALUES(?,?) "
                      "ON CONFLICT(name) DO UPDATE SET status=excluded.status", (name, status))
        flash(f"'{name}' set to {status}.")
    return redirect(url_for("rules"))


@app.route("/rules/delete/<int:rid>", methods=["POST"])
@login_required
def rules_delete(rid):
    with db() as c:
        c.execute("DELETE FROM rules WHERE id=?", (rid,))
    return redirect(url_for("rules"))


# --------------------------------------------------------------------------- #
# Entry point
# --------------------------------------------------------------------------- #
def main():
    global DB_PATH
    ap = argparse.ArgumentParser(description="Lab application monitoring system")
    ap.add_argument("--monitor-only", action="store_true", help="run only the monitoring service")
    ap.add_argument("--dashboard-only", action="store_true", help="run only the admin dashboard")
    ap.add_argument("--db", default=DB_PATH, help="SQLite database path")
    ap.add_argument("--port", type=int, default=5000)
    args = ap.parse_args()
    DB_PATH = args.db
    init_db()

    if not args.dashboard_only:
        t = threading.Thread(target=monitor_loop, daemon=True)
        t.start()
        if args.monitor_only:
            while True:
                time.sleep(3600)

    print(f"[dashboard] http://localhost:{args.port}   (password: {ADMIN_PASSWORD})")
    app.run(host="0.0.0.0", port=args.port, debug=False, threaded=True)


if __name__ == "__main__":
    main()

# --------------------------------------------------------------------------- #
# Step 1 - start automatically when the computer boots
#   Windows: Task Scheduler -> Create Task -> Trigger "At startup"
#            Action: pythonw.exe C:\path\lab_monitor.py --monitor-only
#   Linux:   create a systemd service running: python3 /path/lab_monitor.py --monitor-only
# --------------------------------------------------------------------------- #
