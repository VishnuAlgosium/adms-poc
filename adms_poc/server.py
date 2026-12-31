"""The HTTP server: device-facing /iclock/* routing and the dashboard's pages/JSON API."""
import http.cookies
import json
import os
import time
import uuid
from http.server import BaseHTTPRequestHandler
from urllib.parse import parse_qs, urlsplit

from . import state
from .actions import ACTIONS, queue_command
from .constants import COOKIE_NAME, MAX_BODY, POLL_DELAY, SESSION_TTL, SIM_SN
from .dashboard_api import api_state, export_csv
from .db import touch_device, write_raw
from .endpoints import ep_command_result, ep_handshake, ep_poll, ep_querydata, ep_upload
from .security import (approve_device, login_blocked, new_session, note_blocked,
                       note_login_fail, password_matches, revoke_device, sn_allowed)
from .utils import body_preview, date_header, is_local, now, redact, say, ts

STATIC_DIR = os.path.join(state.PACKAGE_DIR, "static")
with open(os.path.join(STATIC_DIR, "dashboard.html"), encoding="utf-8") as _f:
    DASHBOARD_HTML = _f.read()
with open(os.path.join(STATIC_DIR, "login.html"), encoding="utf-8") as _f:
    LOGIN_TEMPLATE = _f.read()


def login_page(message=""):
    note = ('<p class="err">%s</p>' % message) if message else ""
    return LOGIN_TEMPLATE % note


class Handler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def log_message(self, fmt, *args):   # we print our own, friendlier log lines
        pass

    def send_response(self, code, message=None):
        # Same as the standard method, except the Date header follows --clock.
        self.send_response_only(code, message)
        self.send_header("Server", "ADMS-POC/1.0")
        date = date_header()
        if date:
            self.send_header("Date", date)

    def reply(self, code, body, ctype="text/plain", headers=None):
        data = body if isinstance(body, bytes) else body.encode("utf-8")
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(data)))
        self.send_header("Connection", "close")
        for k, v in (headers or {}).items():
            self.send_header(k, v)
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(data)

    def read_body(self):
        if "chunked" in (self.headers.get("Transfer-Encoding") or "").lower():
            chunks, total = [], 0
            while True:
                size_line = self.rfile.readline()
                if not size_line:
                    break
                size = int(size_line.split(b";")[0].strip() or b"0", 16)
                if size == 0:
                    while self.rfile.readline() not in (b"\r\n", b"\n", b""):
                        pass
                    break
                total += size
                if total > MAX_BODY:
                    raise ValueError("body too large")
                chunks.append(self.rfile.read(size))
                self.rfile.readline()
            return b"".join(chunks)
        length = int(self.headers.get("Content-Length") or 0)
        if length > MAX_BODY:
            raise ValueError("body too large")
        return self.rfile.read(length) if length > 0 else b""

    def real_ip(self):
        ip = self.client_address[0]
        if is_local(ip):            # behind a local reverse proxy
            fwd = self.headers.get("X-Real-IP") or (self.headers.get("X-Forwarded-For") or "").split(",")[-1]
            if fwd.strip():
                return fwd.strip()
        return ip

    def session_token(self):
        try:
            jar = http.cookies.SimpleCookie(self.headers.get("Cookie") or "")
        except http.cookies.CookieError:
            return ""
        return jar[COOKIE_NAME].value if COOKIE_NAME in jar else ""

    def logged_in(self):
        if not state.PASSWORD:
            return True
        token = self.session_token()
        with state.AUTH_LOCK:
            exp = state.SESSIONS.get(token)
            if exp and exp > time.time():
                return True
            state.SESSIONS.pop(token, None)
        return False

    def cookie(self, value, max_age):
        secure = "; Secure" if (self.headers.get("X-Forwarded-Proto") or "").lower() == "https" else ""
        return "%s=%s; Path=/; HttpOnly; SameSite=Strict; Max-Age=%d%s" % (COOKIE_NAME, value, max_age, secure)

    def handle_auth(self, method, path, body):
        """Login, logout and the session gate. Returns True when it has replied."""
        html, no_store = "text/html; charset=utf-8", {"Cache-Control": "no-store"}
        if path == "/api/health":
            self.reply(200, '{"ok": true}', "application/json", no_store)
            return True
        if not state.PASSWORD:
            return False
        if path == "/login":
            if method != "POST":
                if self.logged_in():
                    self.reply(303, "", headers={"Location": "/"})
                else:
                    self.reply(200, login_page(), html, no_store)
                return True
            ip = self.real_ip()
            if login_blocked(ip):
                self.reply(429, login_page("Too many wrong attempts. Try again in 15 minutes."), html, no_store)
                return True
            form = parse_qs(body.decode("utf-8", "replace"))
            if password_matches((form.get("password") or [""])[0]):
                with state.AUTH_LOCK:
                    state.LOGIN_FAILS.pop(ip, None)
                say("Dashboard login from %s" % ip)
                self.reply(303, "", headers={"Location": "/", "Set-Cookie": self.cookie(new_session(), SESSION_TTL),
                                             "Cache-Control": "no-store"})
                return True
            note_login_fail(ip)
            say("Dashboard login FAILED from %s" % ip)
            time.sleep(1)                       # slows down guessing
            self.reply(401, login_page("Wrong password."), html, no_store)
            return True
        if path == "/logout":
            with state.AUTH_LOCK:
                state.SESSIONS.pop(self.session_token(), None)
            self.reply(303, "", headers={"Location": "/login", "Set-Cookie": self.cookie("", 0)})
            return True
        if path == "/favicon.ico" or self.logged_in():
            return False
        if path.startswith("/api/"):
            self.reply(401, json.dumps({"ok": False, "login": True, "message": "Please log in again."}),
                       "application/json", no_store)
        else:
            self.reply(303, "", headers={"Location": "/login"})
        return True

    def do_GET(self):
        self.route("GET")

    def do_POST(self):
        self.route("POST")

    def route(self, method):
        try:
            body = self.read_body() if method == "POST" else b""
        except ValueError:
            return self.reply(413, "Too large")
        parts = urlsplit(self.path)
        q = {k.lower(): v[-1] for k, v in parse_qs(parts.query, keep_blank_values=True).items()}
        path_l = (parts.path.rstrip("/") or "/").lower()
        if path_l == "/iclock" or path_l.startswith("/iclock/"):
            self.handle_device(method, path_l[len("/iclock"):] or "/", q, body)
        else:
            self.handle_dashboard(method, parts.path.rstrip("/") or "/", q, body)

    # ---- device side
    def handle_device(self, method, endpoint, q, body):
        ip = self.client_address[0]
        if is_local(ip):    # behind a local reverse proxy (Apache/nginx): use the device's own IP
            real_ip = (self.headers.get("X-Real-IP") or "").strip()
            if not real_ip:
                # the proxy appends the real client address last, so take the last entry
                hops = [h.strip() for h in (self.headers.get("X-Forwarded-For") or "").split(",") if h.strip()]
                real_ip = hops[-1] if hops else ""
            if real_ip:
                ip = real_ip
        sn = (q.get("sn") or "").strip()
        text = body.decode("utf-8", errors="replace")
        endpoint = endpoint.replace(".aspx", "")
        if not sn_allowed(sn, ip):
            # Answer like an idle server so the device doesn't retry hard, but store nothing.
            note_blocked(sn, ip, "%s %s" % (method, self.path))
            return self.reply(200, "OK")
        reply, summary = "OK", ""
        try:
            if sn:
                touch_device(sn, ip)
            if endpoint == "/cdata" and method == "GET":
                reply, summary = ep_handshake(sn, q)
            elif endpoint == "/cdata":
                reply, summary = ep_upload(sn, q, body, text)
            elif endpoint == "/getrequest":
                reply, summary = ep_poll(sn, q)
            elif endpoint == "/devicecmd":
                reply, summary = ep_command_result(sn, text)
            elif endpoint == "/querydata":
                reply, summary = ep_querydata(sn, q, text)
            elif endpoint == "/registry":                    # Push 3.x (experimental)
                reply = "RegistryCode=%s" % state.REGISTRY.setdefault(sn, uuid.uuid4().hex[:10].upper())
                summary = "Push 3.x registration (experimental support)"
            elif endpoint == "/push":                        # Push 3.x (experimental)
                reply = "\n".join([
                    "ServerVersion=3.1.2", "ServerName=ADMS-POC", "PushVersion=3.0.1",
                    "ErrorDelay=30", "RequestDelay=%d" % POLL_DELAY, "TransTimes=00:00\t14:00",
                    "TransInterval=1", "TransTables=User\tTransaction", "Realtime=1",
                    "SessionID=%s" % uuid.uuid4().hex, "TimeoutSec=10"]) + "\n"
                summary = "Push 3.x config (experimental support)"
            elif endpoint == "/ping":
                summary = "Ping"
            else:
                summary = "Endpoint not handled yet (logged, answered OK)"
        except Exception as exc:   # never send an error to the device: it would retry the same data forever
            reply, summary = "OK", "ERROR while processing (answered OK, request kept in raw log): %r" % exc
        self.log_device_request(ip, method, sn, body, reply, summary)
        self.reply(200, reply)

    def log_device_request(self, ip, method, sn, body, reply, summary):
        t = ts()
        if summary is None:   # idle poll: one compact line in the raw log, nothing in the dashboard feed
            write_raw("%s | %s | %s %s -> %s (idle poll)\n" % (t, ip, method, self.path, reply.strip()))
            return
        headers = " | ".join("%s: %s" % (k, self.headers.get(k)) for k in
                             ("Host", "User-Agent", "Content-Type", "Content-Length", "Transfer-Encoding")
                             if self.headers.get(k))
        write_raw("===== %s | %s | %s %s\n%s\n--- body (%d bytes) ---\n%s\n--- reply ---\n%s\n--- note ---\n%s\n\n" % (
            t, ip, method, self.path, headers, len(body), redact(body_preview(body, 65536)),
            reply.rstrip(), summary))
        with state.DB_LOCK:
            state.DB.execute("INSERT INTO requests(ts, ip, method, target, sn, body_len, body_preview, summary, reply) "
                       "VALUES(?,?,?,?,?,?,?,?,?)",
                       (t, ip, method, self.path, sn, len(body), redact(body_preview(body, 4000)), summary, reply))
            state.DB.execute("DELETE FROM requests WHERE id <= (SELECT MAX(id) - 2000 FROM requests)")
            state.DB.commit()
        say("%s %s %s | %s" % (ip, method, self.path[:110], summary))

    # ---- dashboard side
    def handle_dashboard(self, method, path, q, body):
        if state.ARGS.dashboard_local and not is_local(self.client_address[0]):
            return self.reply(404, "Not found")
        if self.handle_auth(method, path, body):
            return
        json_type = "application/json"
        no_store = {"Cache-Control": "no-store"}
        if method == "GET" and path in ("/", "/index.html"):
            return self.reply(200, DASHBOARD_HTML, "text/html; charset=utf-8", no_store)
        if method == "GET" and path == "/api/state":
            return self.reply(200, json.dumps(api_state()), json_type, no_store)
        if method == "POST" and path == "/api/command":
            try:
                data = json.loads(body.decode("utf-8") or "{}")
            except ValueError:
                data = {}
            ok, msg = queue_command(str(data.get("sn", "")), str(data.get("kind", "")))
            return self.reply(200 if ok else 400, json.dumps({"ok": ok, "message": msg}), json_type)
        if method == "POST" and path in ("/api/allow", "/api/revoke"):
            try:
                data = json.loads(body.decode("utf-8") or "{}")
            except ValueError:
                data = {}
            act = approve_device if path == "/api/allow" else revoke_device
            ok, msg = act(str(data.get("sn", "")).strip())
            return self.reply(200 if ok else 400, json.dumps({"ok": ok, "message": msg}), json_type)
        if method == "POST" and path.startswith("/api/") and path[5:] in ACTIONS:
            try:
                data = json.loads(body.decode("utf-8") or "{}")
            except ValueError:
                data = {}
            ok, msg = ACTIONS[path[5:]](data if isinstance(data, dict) else {})
            return self.reply(200 if ok else 400, json.dumps({"ok": ok, "message": msg}), json_type)
        if method == "POST" and path == "/api/clear-sim":
            with state.DB_LOCK:
                for table in ("punches", "users", "commands", "requests", "devices"):
                    state.DB.execute("DELETE FROM %s WHERE sn=?" % table, (SIM_SN,))
                state.DB.commit()
            return self.reply(200, json.dumps({"ok": True}), json_type)
        if method == "GET" and path == "/export.csv":
            name = "punches_%s.csv" % now().strftime("%Y%m%d_%H%M")
            return self.reply(200, export_csv(), "text/csv; charset=utf-8",
                              {"Content-Disposition": 'attachment; filename="%s"' % name})
        if path == "/favicon.ico":
            return self.reply(204, b"")
        return self.reply(404, "Not found")
