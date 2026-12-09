"""The one door to the network.

Every HTTP request Claude-FindBugs makes goes through :class:`SafeClient`, which

* checks scope on the initial URL **and on every redirect hop** (an in-scope
  host that 302s to an out-of-scope host is a classic way tools wander off
  the reservation — we stop at the boundary and record where it pointed);
* enforces the engagement's requests-per-second ceiling;
* sends the program's identifying header if one is configured;
* caps response bodies and times out slow hosts;
* never sends credentials it was not explicitly given.

Stdlib only (``urllib``) so it works on a fresh machine.
"""

from __future__ import annotations

import http.client
import socket
import ssl
import urllib.error
import urllib.parse
import urllib.request
from dataclasses import dataclass, field

from findbugs import __version__
from findbugs.authz import AuthzError, RateLimiter
from findbugs.scope import Scope

USER_AGENT = f"Claude-FindBugs/{__version__} (+authorised security research)"
MAX_BODY = 1_048_576  # 1 MiB
MAX_REDIRECTS = 5


@dataclass
class Response:
    url: str
    status: int
    headers: list[tuple[str, str]]
    body: bytes
    redirects: list[str] = field(default_factory=list)
    blocked_redirect: str = ""
    error: str = ""
    tls: dict = field(default_factory=dict)

    def header(self, name: str, default: str = "") -> str:
        n = name.lower()
        for k, v in self.headers:
            if k.lower() == n:
                return v
        return default

    def header_all(self, name: str) -> list[str]:
        n = name.lower()
        return [v for k, v in self.headers if k.lower() == n]

    @property
    def text(self) -> str:
        ctype = self.header("content-type")
        charset = "utf-8"
        if "charset=" in ctype:
            charset = ctype.split("charset=", 1)[1].split(";")[0].strip() or "utf-8"
        try:
            return self.body.decode(charset, errors="replace")
        except LookupError:
            return self.body.decode("utf-8", errors="replace")

    @property
    def ok(self) -> bool:
        return not self.error and self.status > 0


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *a, **k):  # noqa: D401 - we follow manually
        return None


class SafeClient:
    def __init__(self, scope: Scope, rps: float = 5.0, identify: str = "", timeout: float = 10.0,
                 verify_tls: bool = True) -> None:
        self.scope = scope
        self.limiter = RateLimiter(rps)
        self.timeout = timeout
        self.extra_headers: dict[str, str] = {}
        if identify and ":" in identify:
            k, v = identify.split(":", 1)
            self.extra_headers[k.strip()] = v.strip()
        ctx = ssl.create_default_context()
        if not verify_tls:
            ctx.check_hostname = False
            ctx.verify_mode = ssl.CERT_NONE
        self._opener = urllib.request.build_opener(
            _NoRedirect(), urllib.request.HTTPSHandler(context=ctx)
        )
        self.requests_made = 0

    @classmethod
    def for_engagement(cls, eng, **kw) -> "SafeClient":
        return cls(eng.scope, rps=eng.max_rps, identify=eng.identify, **kw)

    def get(self, url: str, headers: dict[str, str] | None = None, method: str = "GET",
            follow: bool = True, data: bytes | None = None) -> Response:
        decision = self.scope.check(url)
        if not decision.allowed:
            raise AuthzError(f"refusing out-of-scope request to {url}: {decision.reason}")
        hops: list[str] = []
        current = url
        for _ in range(MAX_REDIRECTS + 1):
            resp = self._one(current, headers or {}, method, data)
            resp.redirects = hops
            loc = resp.header("location")
            if not (follow and resp.status in (301, 302, 303, 307, 308) and loc):
                return resp
            nxt = urllib.parse.urljoin(current, loc)
            if not self.scope.allowed(nxt):
                resp.blocked_redirect = nxt
                return resp
            hops.append(nxt)
            current = nxt
            if resp.status == 303:
                method, data = "GET", None
        resp.error = "too many redirects"
        return resp

    def _one(self, url: str, headers: dict[str, str], method: str, data: bytes | None = None) -> Response:
        self.limiter.acquire()
        self.requests_made += 1
        h = {"User-Agent": USER_AGENT, "Accept": "*/*", **self.extra_headers, **headers}
        req = urllib.request.Request(url, headers=h, method=method, data=data)
        try:
            with self._opener.open(req, timeout=self.timeout) as r:
                body = r.read(MAX_BODY)
                return Response(r.geturl(), r.status, list(r.headers.items()), body)
        except urllib.error.HTTPError as e:
            body = b""
            try:
                body = e.read(MAX_BODY)
            except Exception:  # pragma: no cover - best effort
                pass
            return Response(url, e.code, list(e.headers.items()) if e.headers else [], body)
        except (urllib.error.URLError, socket.timeout, ConnectionError, http.client.HTTPException,
                ssl.SSLError, OSError) as e:
            reason = getattr(e, "reason", e)
            return Response(url, 0, [], b"", error=str(reason))


def tls_info(host: str, port: int = 443, timeout: float = 6.0) -> dict:
    """Fetch certificate + negotiated protocol. Caller must have checked scope."""
    ctx = ssl.create_default_context()
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    out: dict = {"host": host, "port": port}
    try:
        with socket.create_connection((host, port), timeout=timeout) as sock:
            with ctx.wrap_socket(sock, server_hostname=host) as ss:
                out["protocol"] = ss.version()
                out["cipher"] = ss.cipher()[0] if ss.cipher() else ""
                der = ss.getpeercert(binary_form=True)
                out["cert_der_len"] = len(der or b"")
        # second pass with verification to learn whether the chain validates
        vctx = ssl.create_default_context()
        try:
            with socket.create_connection((host, port), timeout=timeout) as sock:
                with vctx.wrap_socket(sock, server_hostname=host) as ss:
                    cert = ss.getpeercert()
                    out["valid"] = True
                    out["not_after"] = cert.get("notAfter", "")
                    out["issuer"] = " ".join("=".join(x) for rdn in cert.get("issuer", ()) for x in rdn)
                    out["san"] = [v for k, v in cert.get("subjectAltName", ()) if k == "DNS"]
        except ssl.SSLCertVerificationError as e:
            out["valid"] = False
            out["verify_error"] = e.verify_message or str(e)
    except (OSError, ssl.SSLError) as e:
        out["error"] = str(e)
    return out
