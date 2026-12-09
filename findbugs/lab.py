"""FindBugs Lab — a deliberately vulnerable practice target that is safe by construction.

Use it to learn each bug class hands-on, to demo the tool offline, and to
measure detection (``cfb lab verify``) — an evaluation harness that needs no
internet and no permission from anyone.

Safety properties:

* binds to 127.0.0.1 only, never 0.0.0.0;
* path traversal reads a **virtual** in-memory filesystem, never your disk;
* "command injection" is emulated — no subprocess is ever spawned;
* template injection evaluates integer arithmetic with a regex — no eval();
* SQL injection runs against an in-memory SQLite database of fake rows;
* every "secret" is fake and labelled as such.
"""

from __future__ import annotations

import html
import json
import posixpath
import re
import sqlite3
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, unquote, urlsplit

FAKE_FS = {
    "/var/www/files/report.txt": "Quarterly report (lab data)\n",
    "/var/www/files/readme.txt": "Files available for download.\n",
    "/etc/hostname": "findbugs-lab\n",
    "/etc/passwd": "root:x:0:0:root:/root:/bin/sh\nwww-data:x:33:33:www-data:/var/www:/usr/sbin/nologin\n",
}
FAKE_USERS = {
    1: {"id": 1, "name": "Ada (lab user)", "email": "ada@lab.example", "role": "user"},
    2: {"id": 2, "name": "Grace (lab user)", "email": "grace@lab.example", "role": "user"},
    3: {"id": 3, "name": "Admin (lab)", "email": "admin@lab.example", "role": "admin"},
}
# Fake credentials, shaped like real ones so the secret scanner has something to find.
FAKE_JS = """// FindBugs Lab bundle (all values below are FAKE)
const config = {
  awsAccessKeyId: "AKIA2LABFAKE0CFB7Q4Z",
  apiBase: "/api/v1",
};
fetch("/api/v1/users/1");
fetch("/api/v1/invoices/1043?format=pdf");
const adminPanel = "/api/v1/admin/users";
//# sourceMappingURL=app.js.map
"""

# What `cfb lab verify` expects the engine to find. (rule id or secret pattern)
EXPECTED_RULES = {
    "CFB-HDR-003", "CFB-HDR-006", "CFB-HDR-007", "CFB-HDR-008", "CFB-COOKIE-002", "CFB-COOKIE-003",
    "CFB-TLS-001", "CFB-CORS-001", "CFB-CORS-002", "CFB-EXP-001", "CFB-EXP-002", "CFB-EXP-005", "CFB-EXP-006",
    "CFB-EXP-007", "CFB-EXP-011", "CFB-EXP-013", "CFB-EXP-014", "CFB-HOST-001",
    "CFB-SECRET-aws-access-key",
}
# What the classifier should hypothesise for the lab's interactive endpoints.
EXPECTED_HYPOTHESES = {
    "/api/v1/users/2": "idor",
    "/product?id=1": "sqli",
    "/search?q=hello": "xss",
    "/redirect?next=https://example.com/": "open-redirect",
    "/preview?template=Hi": "ssti",
    "/download?file=report.txt": "lfi",
    "/ping?host=127.0.0.1": "rce",
}


def _db() -> sqlite3.Connection:
    con = sqlite3.connect(":memory:", check_same_thread=False)
    con.executescript("""
        CREATE TABLE products(id INTEGER PRIMARY KEY, name TEXT, price REAL);
        INSERT INTO products VALUES (1,'Lab widget',9.99),(2,'Lab gadget',19.99),(3,'Lab gizmo',4.50);
        CREATE TABLE secrets(id INTEGER, flag TEXT);
        INSERT INTO secrets VALUES (1,'CFB{sql_injection_lab_flag}');
    """)
    return con


class LabHandler(BaseHTTPRequestHandler):
    server_version = "LabServer/1.2.3"
    sys_version = ""
    db: sqlite3.Connection
    db_lock = threading.Lock()

    def log_message(self, *a) -> None:  # keep tests quiet
        pass

    # ------------------------------------------------------------ helpers
    def _send(self, status: int, body: str | bytes, ctype: str = "text/html; charset=utf-8",
              extra: dict[str, str] | None = None) -> None:
        data = body.encode() if isinstance(body, str) else body
        self.send_response(status)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(data)))
        self.send_header("X-Powered-By", "PHP/7.4.3")
        origin = self.headers.get("Origin")
        if origin:  # deliberately vulnerable CORS: reflect + credentials
            self.send_header("Access-Control-Allow-Origin", origin)
            self.send_header("Access-Control-Allow-Credentials", "true")
        for k, v in (extra or {}).items():
            self.send_header(k, v)
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(data)

    def _qs(self) -> dict[str, str]:
        return {k: v[0] for k, v in parse_qs(urlsplit(self.path).query, keep_blank_values=True).items()}

    # ------------------------------------------------------------ routes
    def do_GET(self) -> None:  # noqa: C901 - a route table is clearest here
        parts = urlsplit(self.path)
        path, q = parts.path, self._qs()
        if path == "/":
            xfh = self.headers.get("X-Forwarded-Host", self.headers.get("Host", "127.0.0.1"))
            body = f"""<!doctype html><html><head><title>FindBugs Lab</title>
<link rel="canonical" href="http://{html.escape(xfh)}/"></head><body>
<h1>FindBugs Lab</h1><p>A deliberately vulnerable practice target. Everything here is fake.</p>
<ul><li><a href="/search?q=hello">Search</a></li><li><a href="/product?id=1">Product</a></li>
<li><a href="/api/v1/users/1">My profile (API)</a></li><li><a href="/redirect?next=/">Redirect</a></li>
<li><a href="/preview?template=Hi">Template preview</a></li><li><a href="/download?file=report.txt">Download</a></li>
<li><a href="/ping?host=127.0.0.1">Ping tool</a></li></ul>
<script src="/static/app.js"></script></body></html>"""
            return self._send(200, body, extra={"Set-Cookie": "session=lab-session-token; Path=/"})
        if path == "/static/app.js":
            return self._send(200, FAKE_JS, "application/javascript")
        if path == "/search":  # reflected XSS (no encoding)
            return self._send(200, f"<html><body><h2>Results for: {q.get('q', '')}</h2></body></html>")
        if path == "/product":  # SQL injection (string-built query, in-memory fake DB)
            sql = f"SELECT id, name, price FROM products WHERE id = {q.get('id', '1')}"
            try:
                with self.db_lock:
                    rows = self.db.execute(sql).fetchall()
                return self._send(200, json.dumps({"products": rows}), "application/json")
            except sqlite3.Error as exc:
                return self._send(500, f"<pre>SQLSTATE[HY000]: General error: {html.escape(str(exc))}</pre>")
        m = re.fullmatch(r"/api/v1/users/(\d+)", path)
        if m:  # IDOR: no ownership check
            u = FAKE_USERS.get(int(m.group(1)))
            return self._send(200 if u else 404, json.dumps(u or {"error": "not found"}), "application/json")
        if path == "/redirect":  # open redirect
            return self._send(302, "", extra={"Location": q.get("next", "/")})
        if path == "/preview":  # SSTI emulation: integer arithmetic only, no eval
            tpl = q.get("template", "")
            out = re.sub(r"\{\{\s*(\d{1,6})\s*\*\s*(\d{1,6})\s*\}\}", lambda mm: str(int(mm.group(1)) * int(mm.group(2))), tpl)
            return self._send(200, f"<html><body><div class=preview>{out}</div></body></html>")
        if path == "/download":  # path traversal over a VIRTUAL filesystem
            target = posixpath.normpath(posixpath.join("/var/www/files", unquote(q.get("file", ""))))
            if target in FAKE_FS:
                return self._send(200, FAKE_FS[target], "text/plain")
            return self._send(404, "file not found", "text/plain")
        if path == "/ping":  # command injection EMULATION (no subprocess)
            host = q.get("host", "")
            out = f"PING {html.escape(host.split(';')[0].split('|')[0])}: 56 data bytes\n64 bytes: icmp_seq=0 ttl=64\n"
            if re.search(r"[;|&`]|\$\(", host) and re.search(r"\b(id|whoami)\b", host):
                out += "uid=33(www-data) gid=33(www-data) groups=33(www-data)\n"
            return self._send(200, f"<pre>{out}</pre>")
        if path == "/.git/HEAD":
            return self._send(200, "ref: refs/heads/main\n", "text/plain")
        if path == "/.env":
            return self._send(200, "APP_ENV=lab\nAPP_KEY=base64:FAKE-lab-key-not-real\nDB_PASSWORD=FAKE-lab-password\n",
                              "text/plain")
        if path == "/robots.txt":
            return self._send(200, "User-agent: *\nDisallow: /admin\nDisallow: /backup\n", "text/plain")
        if path == "/actuator":
            return self._send(200, json.dumps({"_links": {"self": {"href": "/actuator"}, "env": {"href": "/actuator/env"}}}),
                              "application/json")
        if path == "/actuator/env":
            return self._send(200, json.dumps({"activeProfiles": ["lab"], "propertySources": [
                {"name": "lab", "properties": {"spring.datasource.password": {"value": "******"}}}]}), "application/json")
        if "%ff" in self.path.lower() or "nonexistent" in path:
            tb = ("Traceback (most recent call last):\n  File \"/srv/lab/app.py\", line 42, in handle\n"
                  "    route = ROUTES[path]\nKeyError: '" + html.escape(path) + "'\n")
            return self._send(500, f"<html><body><h1>Internal Server Error</h1><pre>{tb}</pre></body></html>")
        return self._send(404, "<html><body>Not found</body></html>")

    def do_POST(self) -> None:
        length = int(self.headers.get("Content-Length") or 0)
        body = self.rfile.read(min(length, 65536)).decode("utf-8", "replace")
        if urlsplit(self.path).path == "/graphql":
            if "__schema" in body:
                return self._send(200, json.dumps({"data": {"__schema": {"queryType": {"name": "Query"},
                                                                        "types": [{"name": "User"}, {"name": "Invoice"}]}}}),
                                  "application/json")
            return self._send(200, json.dumps({"errors": [{"message": "Must provide query string."}]}), "application/json")
        return self._send(404, "not found", "text/plain")

    do_HEAD = do_GET


class Lab:
    """Run the lab in a background thread: ``with Lab() as lab: ... lab.url``."""

    def __init__(self, port: int = 0) -> None:
        LabHandler.db = _db()
        self.httpd = ThreadingHTTPServer(("127.0.0.1", port), LabHandler)
        self.httpd.daemon_threads = True
        self.port = self.httpd.server_address[1]
        self.url = f"http://127.0.0.1:{self.port}"
        self._t = threading.Thread(target=self.httpd.serve_forever, daemon=True)

    def start(self) -> "Lab":
        self._t.start()
        return self

    def stop(self) -> None:
        self.httpd.shutdown()
        self.httpd.server_close()

    def __enter__(self) -> "Lab":
        return self.start()

    def __exit__(self, *exc) -> None:
        self.stop()


def verify(progress=None) -> dict:
    """Spin up the lab, run the full pipeline against it, and score detection."""
    import tempfile
    from pathlib import Path

    from findbugs.authz import Engagement
    from findbugs.classify import classify
    from findbugs.recon import run

    with Lab() as lab, tempfile.TemporaryDirectory() as tmp:
        root = Path(tmp)
        host = f"127.0.0.1:{lab.port}"
        (root / "scope.txt").write_text(f"+ {host}\n")
        eng = Engagement.from_dict({"name": "findbugs-lab", "platform": "lab", "max_rps": 50,
                                    "authorization": "Local FindBugs Lab — owned by the operator"}, root)
        man = run(eng, passive=False, extra_hosts=[host], workers=2, progress=progress)
        got = {f.rule_id for f in man.findings}
        hits = EXPECTED_RULES & got
        missed = EXPECTED_RULES - got
        hyp_results = {}
        for path, want in EXPECTED_HYPOTHESES.items():
            ranked = [h.class_id for h in classify(lab.url + path)[:3]]
            hyp_results[path] = {"expected": want, "top3": ranked, "hit": want in ranked}
        hyp_hits = sum(1 for v in hyp_results.values() if v["hit"])
        return {
            "lab": lab.url,
            "rules": {"expected": len(EXPECTED_RULES), "detected": len(hits),
                      "recall": round(len(hits) / len(EXPECTED_RULES), 3), "missed": sorted(missed),
                      "extra": sorted(got - EXPECTED_RULES)},
            "classifier": {"expected": len(EXPECTED_HYPOTHESES), "top3_hits": hyp_hits,
                           "accuracy": round(hyp_hits / len(EXPECTED_HYPOTHESES), 3), "detail": hyp_results},
            "endpoints_discovered": man.endpoints,
            "requests": man.stats.get("requests", 0),
        }
