"""GPS Beacon + Screen Time HTTP receiver & live dashboard (stdlib only, Python 3.9+).

Works both as:
  1. Standalone HTTP server: python server.py [--host 0.0.0.0] [--port 8765] [--token ...]
  2. WSGI app (PythonAnywhere / gunicorn): see wsgi.py

Environment variables:
  PORT                   listen port in standalone mode (default 8765)
  BEACON_TOKEN           shared secret token for phone + dashboard login (default sprut2026)
  BEACON_AUTH_DASHBOARD  "1" to require token login for web dashboard & read APIs
  BEACON_DB_PATH         custom path to SQLite database file
"""
from __future__ import annotations

import argparse
from contextlib import contextmanager
import hashlib
import hmac
import json
import os
import sqlite3
import threading
import time
from http import HTTPStatus
from http.cookies import SimpleCookie
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import parse_qs, urlparse

BASE_DIR = Path(__file__).resolve().parent
DB_PATH = Path(os.environ.get("BEACON_DB_PATH") or (BASE_DIR / "points.db"))
DASHBOARD_PATH = BASE_DIR / "dashboard.html"
APK_CANDIDATES = [
    BASE_DIR / "GPS_Mayachok_IP.apk",
    Path(r"D:\sprut\apk_ready\GPS_Mayachok_IP.apk"),
]

DEFAULT_TOKEN = os.environ.get("BEACON_TOKEN", "")
DEFAULT_AUTH_DASH = os.environ.get("BEACON_AUTH_DASHBOARD", "0").strip().lower() in ("1", "true", "yes")
DB_LOCK = threading.Lock()
_DB_READY = False

LOGIN_HTML = """<!DOCTYPE html>
<html lang="ru">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>Вход — Семейный Монитор</title>
<style>
  body { margin:0; min-height:100vh; display:flex; align-items:center; justify-content:center;
         font-family:system-ui,-apple-system,Segoe UI,Roboto,sans-serif; background:#f1f5f9; color:#0f172a; }
  .box { width:340px; max-width:92vw; background:#fff; padding:24px; border-radius:14px;
         box-shadow:0 8px 28px rgba(15,23,42,0.12); }
  h1 { margin:0 0 6px; font-size:20px; color:#00695c; }
  p { margin:0 0 16px; font-size:13px; color:#475569; }
  input { width:100%; box-sizing:border-box; padding:11px 12px; border:1px solid #cbd5e1;
          border-radius:8px; font-size:15px; margin-bottom:12px; }
  button { width:100%; padding:11px; border:none; border-radius:8px; background:#00695c;
           color:#fff; font-size:15px; font-weight:600; cursor:pointer; }
  .err { color:#b91c1c; font-size:13px; margin-bottom:10px; }
</style>
</head>
<body>
<form class="box" method="POST" action="/login">
  <h1>Семейный Монитор</h1>
  <p>Введите код доступа (токен сервера):</p>
  {err}
  <input type="password" name="token" placeholder="Код доступа" autofocus required>
  <button type="submit">Войти</button>
</form>
</body>
</html>
"""


def find_apk() -> Path | None:
    for p in APK_CANDIDATES:
        try:
            if p.exists():
                return p
        except OSError:
            pass
    return None


@contextmanager
def _db():
    with DB_LOCK:
        conn = sqlite3.connect(DB_PATH)
        try:
            yield conn
            conn.commit()
        finally:
            conn.close()


def init_db() -> None:
    global _DB_READY
    DB_PATH.parent.mkdir(parents=True, exist_ok=True)
    with _db() as conn:
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS points (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                device TEXT NOT NULL,
                lat REAL NOT NULL,
                lon REAL NOT NULL,
                acc REAL DEFAULT -1,
                bat INTEGER DEFAULT -1,
                charging INTEGER DEFAULT 0,
                provider TEXT DEFAULT '',
                client_ip TEXT DEFAULT '',
                fix_time_ms INTEGER DEFAULT 0,
                received_at REAL NOT NULL
            )
            """
        )
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS usage_reports (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                device TEXT NOT NULL,
                date_str TEXT NOT NULL,
                total_min INTEGER NOT NULL,
                apps_json TEXT NOT NULL,
                received_at REAL NOT NULL
            )
            """
        )
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS rules (
                key TEXT PRIMARY KEY,
                value TEXT NOT NULL
            )
            """
        )
        defaults = {
            "daily_limit_min": "120",
            "bedtime_start": "22:00",
            "bedtime_end": "07:00",
            "rules_enabled": "1",
        }
        for k, v in defaults.items():
            conn.execute("INSERT OR IGNORE INTO rules (key, value) VALUES (?, ?)", (k, v))
        conn.commit()
    _DB_READY = True


def ensure_db() -> None:
    if not _DB_READY:
        init_db()


def insert_point(payload: dict, client_ip: str) -> int:
    ensure_db()
    device = str(payload.get("device") or "Телефон").strip()[:64]
    lat = float(payload["lat"])
    lon = float(payload["lon"])
    if not (-90.0 <= lat <= 90.0 and -180.0 <= lon <= 180.0):
        raise ValueError("coordinates out of range")
    acc = float(payload.get("acc", -1))
    bat = int(payload.get("bat", -1))
    charging = 1 if payload.get("charging") else 0
    provider = str(payload.get("provider") or "")[:32]
    fix_time_ms = int(payload.get("fix_time_ms") or int(time.time() * 1000))
    now = time.time()

    with _db() as conn:
        cur = conn.execute(
            """
            INSERT INTO points (device, lat, lon, acc, bat, charging, provider, client_ip, fix_time_ms, received_at)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (device, lat, lon, acc, bat, charging, provider, client_ip, fix_time_ms, now),
        )
        conn.commit()
        return int(cur.lastrowid)


def fetch_points(limit: int = 100) -> list[dict]:
    ensure_db()
    limit = max(1, min(limit, 500))
    with _db() as conn:
        conn.row_factory = sqlite3.Row
        rows = conn.execute(
            "SELECT * FROM points ORDER BY id DESC LIMIT ?", (limit,)
        ).fetchall()
    return [dict(r) for r in rows]


def clear_points() -> None:
    ensure_db()
    with _db() as conn:
        conn.execute("DELETE FROM points")
        conn.commit()


def save_usage(payload: dict) -> int:
    ensure_db()
    device = str(payload.get("device") or "Телефон").strip()[:64]
    date_str = str(payload.get("date") or time.strftime("%Y-%m-%d"))[:16]
    total_min = max(0, int(payload.get("total_min", 0)))
    apps = payload.get("apps") or []
    if not isinstance(apps, list):
        raise ValueError("apps must be a list")
    cleaned = []
    for item in apps[:100]:
        if not isinstance(item, dict):
            continue
        cleaned.append({
            "pkg": str(item.get("pkg") or "")[:120],
            "label": str(item.get("label") or item.get("pkg") or "App")[:80],
            "minutes": max(0, int(item.get("minutes", 0))),
            "seconds": max(0, int(item.get("seconds", 0))),
        })
    now = time.time()
    with _db() as conn:
        cur = conn.execute(
            """
            INSERT INTO usage_reports (device, date_str, total_min, apps_json, received_at)
            VALUES (?, ?, ?, ?, ?)
            """,
            (device, date_str, total_min, json.dumps(cleaned, ensure_ascii=False), now),
        )
        conn.execute(
            "DELETE FROM usage_reports WHERE id NOT IN (SELECT id FROM usage_reports ORDER BY id DESC LIMIT 30)"
        )
        conn.commit()
        return int(cur.lastrowid)


def fetch_latest_usage() -> dict | None:
    ensure_db()
    with _db() as conn:
        conn.row_factory = sqlite3.Row
        row = conn.execute("SELECT * FROM usage_reports ORDER BY id DESC LIMIT 1").fetchone()
    if not row:
        return None
    d = dict(row)
    try:
        d["apps"] = json.loads(d.pop("apps_json", "[]"))
    except Exception:
        d["apps"] = []
    return d


def get_rules() -> dict:
    ensure_db()
    with _db() as conn:
        rows = conn.execute("SELECT key, value FROM rules").fetchall()
    data = {k: v for k, v in rows}
    return {
        "daily_limit_min": int(data.get("daily_limit_min", "120")),
        "bedtime_start": data.get("bedtime_start", "22:00"),
        "bedtime_end": data.get("bedtime_end", "07:00"),
        "rules_enabled": data.get("rules_enabled", "1") == "1",
    }


def update_rules(payload: dict) -> dict:
    ensure_db()
    cur = get_rules()
    if "daily_limit_min" in payload:
        cur["daily_limit_min"] = max(5, min(1440, int(payload["daily_limit_min"])))
    if "bedtime_start" in payload:
        cur["bedtime_start"] = str(payload["bedtime_start"]).strip()[:5]
    if "bedtime_end" in payload:
        cur["bedtime_end"] = str(payload["bedtime_end"]).strip()[:5]
    if "rules_enabled" in payload:
        cur["rules_enabled"] = bool(payload["rules_enabled"])

    with _db() as conn:
        conn.execute("INSERT OR REPLACE INTO rules (key, value) VALUES ('daily_limit_min', ?)", (str(cur["daily_limit_min"]),))
        conn.execute("INSERT OR REPLACE INTO rules (key, value) VALUES ('bedtime_start', ?)", (cur["bedtime_start"],))
        conn.execute("INSERT OR REPLACE INTO rules (key, value) VALUES ('bedtime_end', ?)", (cur["bedtime_end"],))
        conn.execute("INSERT OR REPLACE INTO rules (key, value) VALUES ('rules_enabled', ?)", ("1" if cur["rules_enabled"] else "0",))
        conn.commit()
    return cur


def _session_cookie_value(token: str) -> str:
    return hashlib.sha256(f"gpsbeacon-session:{token}".encode("utf-8")).hexdigest()[:32]


def _check_cookie_auth(headers: dict[str, str], token: str) -> bool:
    if not token:
        return True
    cookie_hdr = headers.get("cookie") or ""
    if not cookie_hdr:
        return False
    c = SimpleCookie()
    try:
        c.load(cookie_hdr)
    except Exception:
        return False
    morsel = c.get("beacon_auth")
    if not morsel:
        return False
    return hmac.compare_digest(morsel.value, _session_cookie_value(token))


def _check_token(headers: dict[str, str], token: str, payload: dict | None = None, qs: dict | None = None) -> bool:
    if not token:
        return True
    provided = (
        headers.get("x-beacon-token")
        or (payload.get("token") if payload else "")
        or ((qs.get("token") or [""])[0] if qs else "")
        or ""
    )
    return hmac.compare_digest(str(provided).strip(), token)


def _json_resp(data: dict, status: int = 200) -> tuple[int, list[tuple[str, str]], bytes]:
    raw = json.dumps(data, ensure_ascii=False).encode("utf-8")
    headers = [
        ("Content-Type", "application/json; charset=utf-8"),
        ("Content-Length", str(len(raw))),
        ("Access-Control-Allow-Origin", "*"),
    ]
    return status, headers, raw


def _html_resp(html: bytes, status: int = 200, extra_headers: list[tuple[str, str]] | None = None) -> tuple[int, list[tuple[str, str]], bytes]:
    headers = [
        ("Content-Type", "text/html; charset=utf-8"),
        ("Content-Length", str(len(html))),
    ]
    if extra_headers:
        headers.extend(extra_headers)
    return status, headers, html


def dispatch_request(
    method: str,
    path: str,
    query: str,
    headers: dict[str, str],
    body: bytes,
    client_ip: str,
    token: str = DEFAULT_TOKEN,
    require_dash_auth: bool = DEFAULT_AUTH_DASH,
) -> tuple[int, list[tuple[str, str]], bytes]:
    """Framework-agnostic router used by both standalone HTTP server and WSGI."""
    ensure_db()
    qs = parse_qs(query)
    hdrs = {k.lower(): v for k, v in headers.items()}

    if method == "OPTIONS":
        return 204, [
            ("Access-Control-Allow-Origin", "*"),
            ("Access-Control-Allow-Methods", "GET, POST, OPTIONS"),
            ("Access-Control-Allow-Headers", "Content-Type, X-Beacon-Token"),
        ], b""

    if path == "/api/ping":
        return _json_resp({"ok": True, "service": "gpsbeacon_net", "time": int(time.time())})

    # Login / logout for cloud-protected dashboard
    if path == "/login":
        if method == "POST":
            form = parse_qs(body.decode("utf-8", errors="ignore"))
            entered = (form.get("token") or [""])[0].strip()
            if not token or hmac.compare_digest(entered, token):
                val = _session_cookie_value(token)
                return 302, [
                    ("Location", "/"),
                    ("Set-Cookie", f"beacon_auth={val}; Path=/; HttpOnly; SameSite=Lax; Max-Age=2592000"),
                ], b""
            page = LOGIN_HTML.replace("{err}", '<div class="err">Неверный код доступа</div>').encode("utf-8")
            return _html_resp(page, status=401)
        page = LOGIN_HTML.replace("{err}", "").encode("utf-8")
        return _html_resp(page)

    if path == "/logout":
        return 302, [
            ("Location", "/login"),
            ("Set-Cookie", "beacon_auth=; Path=/; Max-Age=0"),
        ], b""

    # Public APK download (convenient for installing on the child's phone)
    if path == "/download/beacon.apk" and method in ("GET", "HEAD"):
        apk = find_apk()
        if not apk:
            return _json_resp({"ok": False, "error": "APK not uploaded to server"}, 404)
        size = apk.stat().st_size
        apk_headers = [
            ("Content-Type", "application/vnd.android.package-archive"),
            ("Content-Disposition", 'attachment; filename="GPS_Mayachok_IP.apk"'),
            ("Content-Length", str(size)),
        ]
        return 200, apk_headers, (b"" if method == "HEAD" else apk.read_bytes())

    is_dash_authed = (
        not require_dash_auth
        or not token
        or _check_cookie_auth(hdrs, token)
        or _check_token(hdrs, token, None, qs)
    )

    if method in ("GET", "HEAD"):
        if path in ("/", "/index.html"):
            if not is_dash_authed:
                return 302, [("Location", "/login")], b""
            html = DASHBOARD_PATH.read_bytes() if DASHBOARD_PATH.exists() else b"<h1>dashboard.html missing</h1>"
            return _html_resp(b"" if method == "HEAD" else html)

        if path in ("/api/history", "/api/latest", "/api/usage", "/api/rules"):
            if not is_dash_authed:
                return _json_resp({"ok": False, "error": "unauthorized"}, 401)
            if path == "/api/history":
                limit = int((qs.get("limit") or ["100"])[0])
                pts = fetch_points(limit)
                return _json_resp({"ok": True, "count": len(pts), "points": pts})
            if path == "/api/latest":
                pts = fetch_points(1)
                return _json_resp({"ok": True, "point": pts[0] if pts else None})
            if path == "/api/usage":
                return _json_resp({"ok": True, "usage": fetch_latest_usage(), "rules": get_rules()})
            if path == "/api/rules":
                return _json_resp({"ok": True, "rules": get_rules()})

        return _json_resp({"ok": False, "error": "not found"}, 404)

    if method == "POST":
        if len(body) > 256 * 1024:
            return _json_resp({"ok": False, "error": "payload too large"}, 413)
        try:
            payload = json.loads(body.decode("utf-8") or "{}")
        except Exception:
            return _json_resp({"ok": False, "error": "invalid json"}, 400)

        if path == "/api/clear":
            if not is_dash_authed and not _check_token(hdrs, token, payload, qs):
                return _json_resp({"ok": False, "error": "unauthorized"}, 401)
            clear_points()
            return _json_resp({"ok": True})

        if path == "/api/rules":
            if not is_dash_authed and not _check_token(hdrs, token, payload, qs):
                return _json_resp({"ok": False, "error": "unauthorized"}, 401)
            try:
                updated = update_rules(payload)
            except Exception as exc:
                return _json_resp({"ok": False, "error": str(exc)}, 400)
            return _json_resp({"ok": True, "rules": updated})

        if path == "/api/location":
            if not _check_token(hdrs, token, payload, qs):
                return _json_resp({"ok": False, "error": "invalid token"}, 401)
            try:
                if isinstance(payload.get("batch"), list):
                    ids = []
                    for item in payload["batch"][:100]:
                        if isinstance(item, dict):
                            ids.append(insert_point(item, client_ip))
                    return _json_resp({"ok": True, "count": len(ids), "rules": get_rules()})
                row_id = insert_point(payload, client_ip)
            except Exception as exc:
                return _json_resp({"ok": False, "error": str(exc)}, 400)
            print(
                f"  >>> FIX #{row_id} [{payload.get('device')}] "
                f"{payload.get('lat')},{payload.get('lon')} acc={payload.get('acc')}m "
                f"bat={payload.get('bat')}%",
                flush=True,
            )
            return _json_resp({"ok": True, "id": row_id, "rules": get_rules()})

        if path == "/api/usage":
            if not _check_token(hdrs, token, payload, qs):
                return _json_resp({"ok": False, "error": "invalid token"}, 401)
            try:
                row_id = save_usage(payload)
            except Exception as exc:
                return _json_resp({"ok": False, "error": str(exc)}, 400)
            print(
                f"  >>> USAGE #{row_id} [{payload.get('device')}] "
                f"total={payload.get('total_min')}m apps={len(payload.get('apps') or [])}",
                flush=True,
            )
            return _json_resp({"ok": True, "id": row_id, "rules": get_rules()})

    return _json_resp({"ok": False, "error": "not found"}, 404)


def make_wsgi_app(token: str | None = None, require_dash_auth: bool = True):
    """Build a PEP 3333 WSGI callable (ideal for PythonAnywhere / gunicorn)."""
    eff_token = DEFAULT_TOKEN if token is None else token

    def application(environ, start_response):
        method = environ.get("REQUEST_METHOD", "GET").upper()
        path = environ.get("PATH_INFO", "/")
        query = environ.get("QUERY_STRING", "")
        headers = {}
        for k, v in environ.items():
            if k.startswith("HTTP_"):
                headers[k[5:].replace("_", "-").lower()] = v
        if "CONTENT_TYPE" in environ:
            headers["content-type"] = environ["CONTENT_TYPE"]
        try:
            length = int(environ.get("CONTENT_LENGTH") or "0")
        except ValueError:
            length = 0
        body = environ["wsgi.input"].read(length) if length > 0 else b""
        client_ip = (
            headers.get("x-forwarded-for", "").split(",")[0].strip()
            or environ.get("REMOTE_ADDR", "")
        )

        status_code, resp_headers, resp_body = dispatch_request(
            method, path, query, headers, body, client_ip,
            token=eff_token, require_dash_auth=require_dash_auth,
        )
        try:
            phrase = HTTPStatus(status_code).phrase
        except ValueError:
            phrase = "OK"
        start_response(f"{status_code} {phrase}", resp_headers)
        return [resp_body]

    return application


class BeaconHandler(BaseHTTPRequestHandler):
    token: str = DEFAULT_TOKEN
    require_dash_auth: bool = DEFAULT_AUTH_DASH

    def log_message(self, fmt: str, *args) -> None:
        ts = time.strftime("%H:%M:%S")
        print(f"[{ts}] {self.client_address[0]} - {fmt % args}", flush=True)

    def _handle(self) -> None:
        parsed = urlparse(self.path)
        headers = {k.lower(): v for k, v in self.headers.items()}
        length = int(headers.get("content-length") or "0")
        body = self.rfile.read(length) if (self.command == "POST" and length > 0) else b""
        client_ip = (
            headers.get("x-forwarded-for", "").split(",")[0].strip()
            or self.client_address[0]
        )
        status, resp_headers, resp_body = dispatch_request(
            self.command, parsed.path, parsed.query, headers, body, client_ip,
            token=self.token, require_dash_auth=self.require_dash_auth,
        )
        self.send_response(status)
        for k, v in resp_headers:
            self.send_header(k, v)
        self.end_headers()
        if resp_body:
            self.wfile.write(resp_body)

    do_GET = _handle
    do_HEAD = _handle
    do_POST = _handle
    do_OPTIONS = _handle


def main() -> None:
    parser = argparse.ArgumentParser(description="GPS Beacon + Screen Time server")
    parser.add_argument("--host", default="0.0.0.0")
    parser.add_argument("--port", type=int, default=int(os.environ.get("PORT", "8765")))
    parser.add_argument("--token", default=DEFAULT_TOKEN)
    parser.add_argument("--auth-dashboard", action="store_true", default=DEFAULT_AUTH_DASH)
    args = parser.parse_args()

    init_db()
    BeaconHandler.token = args.token
    BeaconHandler.require_dash_auth = args.auth_dashboard
    httpd = ThreadingHTTPServer((args.host, args.port), BeaconHandler)
    print(
        f"GPS Beacon Server listening on http://{args.host}:{args.port} "
        f"(token={args.token}, dash_auth={args.auth_dashboard})",
        flush=True,
    )
    try:
        httpd.serve_forever()
    except KeyboardInterrupt:
        print("\nStopping server...", flush=True)
        httpd.shutdown()


if __name__ == "__main__":
    main()
