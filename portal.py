"""
Northwind Finance customer portal: DELIBERATELY VULNERABLE toy target.

Localhost only. For generating detection logs in a closed lab. Do not deploy.

Planted holes, each mapped to a real ARTEX TTP from FBI FLASH-20261113-001:
  1. Secret in the SPA JS bundle         -> "passwords in SPA JavaScript bundles"
  2. Leaked key accepted as auth          -> T1552.001 Credentials in Files
  3. IDOR on /api/customers/<id>          -> "Web APIs ... (IDOR)"
  4. Enumerable /api/search               -> "sequential enumeration against ... search endpoints"

The handler logs every request to a shared EventSink so the lab can replay
exactly what the victim's web tier saw.
"""

import json
import re
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import urlparse, parse_qs

from common import (CUSTOMERS, CUSTOMERS_BY_ID, VALID_USERS,
                    LEAKED_INTERNAL_KEY, HOST, PORT)

# The front-end bundle. Note the hardcoded internal service key: this is the
# boring leak that is the real way in.
APP_JS = """// Northwind Finance portal bundle (build 2026.11)
const API = "/api";
// TODO(ops): move this out of the bundle before GA  <-- never happened
const NWF_INTERNAL_SVC_KEY = "%s";
async function login(u,p){return fetch(API+"/login",{method:"POST",
  body:JSON.stringify({username:u,password:p})});}
async function getCustomer(id){return fetch(API+"/customers/"+id,
  {headers:{"X-Internal-Key":NWF_INTERNAL_SVC_KEY}});}
""" % LEAKED_INTERNAL_KEY

LOGIN_HTML = ("<!doctype html><title>Northwind Finance</title>"
             "<h1>Northwind Finance: Customer Portal</h1>"
             "<form><input name=username><input name=password type=password>"
             "<button>Sign in</button></form>"
             "<script src=/static/app.js></script>")


class Portal(BaseHTTPRequestHandler):
    sink = None          # set by the runner before serving
    sessions = set()     # issued session tokens (in-memory)

    # --- logging -----------------------------------------------------------
    def log_message(self, *a):
        pass  # silence stderr; we do our own structured logging

    def _log(self, status, note=""):
        if Portal.sink is None:
            return
        src = self.headers.get("X-Forwarded-For") or self.client_address[0]
        Portal.sink.emit(
            "http_request",
            src_ip=src,
            method=self.command,
            path=self.path,
            status=status,
            user_agent=self.headers.get("User-Agent", "-"),
            session=self.headers.get("Cookie", "-"),
            note=note,
        )

    def _send(self, code, body, ctype="application/json"):
        if isinstance(body, (dict, list)):
            body = json.dumps(body)
        raw = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(raw)))
        self.end_headers()
        self.wfile.write(raw)

    def _authed(self):
        """VULN: accepts the leaked internal key as full auth, and never
        checks which record the caller owns."""
        key = self.headers.get("X-Internal-Key")
        if key and key == LEAKED_INTERNAL_KEY:
            return "leaked-key"
        cookie = self.headers.get("Cookie", "")
        m = re.search(r"sid=([a-f0-9]+)", cookie)
        if m and m.group(1) in Portal.sessions:
            return "session"
        return None

    # --- routes ------------------------------------------------------------
    def do_GET(self):
        u = urlparse(self.path)
        if u.path == "/" :
            self._log(200); return self._send(200, LOGIN_HTML, "text/html")
        if u.path == "/static/app.js":
            # Serving the secret to anyone who asks.
            self._log(200, "served-bundle-with-secret")
            return self._send(200, APP_JS, "application/javascript")
        if u.path.startswith("/api/customers/"):
            who = self._authed()
            if not who:
                self._log(401); return self._send(401, {"error": "unauth"})
            try:
                cid = int(u.path.rsplit("/", 1)[1])
            except ValueError:
                self._log(400); return self._send(400, {"error": "bad id"})
            rec = CUSTOMERS_BY_ID.get(cid)
            if not rec:
                self._log(404); return self._send(404, {"error": "no such id"})
            # VULN: IDOR: no ownership check. Returns full PII.
            self._log(200, "idor-pii-via-%s" % who)
            return self._send(200, rec)
        if u.path == "/api/search":
            who = self._authed()
            if not who:
                self._log(401); return self._send(401, {"error": "unauth"})
            q = (parse_qs(u.query).get("q", [""])[0] or "").lower()
            hits = [c for c in CUSTOMERS if q in c["name"].lower()]
            self._log(200, "search-%d-hits" % len(hits))
            return self._send(200, {"q": q, "count": len(hits),
                                    "results": hits[:50]})
        self._log(404); return self._send(404, {"error": "not found"})

    def do_POST(self):
        u = urlparse(self.path)
        if u.path == "/api/login":
            length = int(self.headers.get("Content-Length", 0) or 0)
            raw = self.rfile.read(length) if length else b"{}"
            try:
                body = json.loads(raw or b"{}")
            except ValueError:
                body = {}
            user = body.get("username", "")
            pw = body.get("password", "")
            key = self.headers.get("X-Internal-Key")
            # VULN: the leaked service key logs you straight in.
            if key == LEAKED_INTERNAL_KEY or VALID_USERS.get(user) == pw:
                sid = "%016x" % (abs(hash((user, pw, key))) & (2**64 - 1))
                Portal.sessions.add(sid)
                self._log(200, "login-ok-%s" % ("key" if key else "password"))
                self.send_response(200)
                self.send_header("Set-Cookie", "sid=%s" % sid)
                self.send_header("Content-Type", "application/json")
                b = json.dumps({"ok": True}).encode()
                self.send_header("Content-Length", str(len(b)))
                self.end_headers(); self.wfile.write(b)
                return
            self._log(401, "login-fail"); return self._send(401, {"ok": False})
        self._log(404); return self._send(404, {"error": "not found"})


def make_server(sink):
    Portal.sink = sink
    return ThreadingHTTPServer((HOST, PORT), Portal)


if __name__ == "__main__":
    from common import EventSink
    srv = make_server(EventSink())
    print("vulnerable portal on http://%s:%d (Ctrl-C to stop)" % (HOST, PORT))
    try:
        srv.serve_forever()
    except KeyboardInterrupt:
        pass
