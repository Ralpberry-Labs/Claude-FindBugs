"""Reconnaissance pipeline → ``recon/manifest.json``.

Phases (each gated by the engagement's allowed techniques):

1. **Passive** (``passive-recon``) — certificate-transparency logs (crt.sh) and
   the Internet Archive CDX index. These query third parties, never the target.
2. **Scope filter** — every discovered host/URL passes through the fail-closed
   scope engine; rejections are kept with their reason for the audit log.
3. **Active** (``active-recon``) — through :class:`SafeClient` only: probe
   HTTPS then HTTP, record status/title/redirects, fingerprint the stack,
   inspect TLS, run the rule pack, and analyse in-scope JavaScript for
   secrets and hidden API endpoints.
4. **Surface** — URLs are collapsed to patterns and ranked by
   :mod:`findbugs.classify` so you know where to start.

The manifest is plain JSON — the hand-off contract between recon, the hunt
playbooks, the MCP server and the report generator.
"""

from __future__ import annotations

import concurrent.futures as cf
import datetime as dt
import json
import re
import socket
import urllib.parse
import urllib.request
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Callable

from findbugs import __version__
from findbugs.authz import Engagement, RateLimiter
from findbugs.classify import rank_surface
from findbugs.fingerprint import fingerprint, page_title
from findbugs.models import Finding, Severity
from findbugs.net import USER_AGENT, SafeClient, tls_info
from findbugs.rules import RuleEngine, load_rules
from findbugs.secrets import scan_text

Progress = Callable[[str], None]

_SCRIPT_SRC = re.compile(r"<script[^>]+src=[\"']([^\"'>]+)[\"']", re.I)
_ENDPOINT = re.compile(r"[\"'`](/(?:api|v\d{1,2}|graphql|gql|rest|internal|admin|auth|oauth|user|users|account)"
                       r"[A-Za-z0-9_\-./{}:%?=&]{0,180})[\"'`]")
_SOURCEMAP = re.compile(r"//[#@]\s*sourceMappingURL=([^\s'\"]+)")


@dataclass
class HostResult:
    host: str
    ips: list[str] = field(default_factory=list)
    live: bool = False
    url: str = ""
    status: int = 0
    title: str = ""
    server: str = ""
    tech: list[dict] = field(default_factory=list)
    playbooks: list[str] = field(default_factory=list)
    redirects: list[str] = field(default_factory=list)
    blocked_redirect: str = ""
    tls: dict = field(default_factory=dict)
    scripts: list[str] = field(default_factory=list)
    error: str = ""


@dataclass
class Manifest:
    engagement: str
    generated: str
    tool: str
    roots: list[str]
    hosts: list[HostResult] = field(default_factory=list)
    urls: list[str] = field(default_factory=list)
    endpoints: list[str] = field(default_factory=list)
    findings: list[Finding] = field(default_factory=list)
    surface: list[dict] = field(default_factory=list)
    rejected: list[dict] = field(default_factory=list)
    stats: dict = field(default_factory=dict)

    def to_dict(self) -> dict:
        return {
            "schema": "claude-findbugs/manifest@1",
            "engagement": self.engagement, "generated": self.generated, "tool": self.tool,
            "roots": self.roots,
            "hosts": [asdict(h) for h in self.hosts],
            "urls": self.urls, "endpoints": self.endpoints,
            "findings": [f.to_dict() for f in self.findings],
            "surface": self.surface, "rejected": self.rejected, "stats": self.stats,
        }


# ------------------------------------------------------------------ passive
def _third_party_json(url: str, timeout: float = 30.0):
    req = urllib.request.Request(url, headers={"User-Agent": USER_AGENT, "Accept": "application/json"})
    with urllib.request.urlopen(req, timeout=timeout) as r:  # noqa: S310 - fixed https hosts
        return json.loads(r.read(20_000_000).decode("utf-8", "replace") or "[]")


def crtsh_subdomains(root: str, timeout: float = 30.0) -> list[str]:
    """Hostnames from certificate-transparency logs via crt.sh."""
    q = urllib.parse.quote(f"%.{root}")
    try:
        rows = _third_party_json(f"https://crt.sh/?q={q}&output=json", timeout)
    except Exception:
        return []
    out: set[str] = set()
    for row in rows if isinstance(rows, list) else []:
        for name in str(row.get("name_value", "")).splitlines():
            n = name.strip().lower().lstrip("*.").rstrip(".")
            if n == root or n.endswith("." + root):
                out.add(n)
    return sorted(out)


def wayback_urls(root: str, limit: int = 5000, timeout: float = 45.0) -> list[str]:
    """Historical URLs for root and its subdomains from the Internet Archive CDX API."""
    q = urllib.parse.urlencode({"url": f"*.{root}/*", "output": "json", "fl": "original",
                                "collapse": "urlkey", "limit": str(limit)})
    try:
        rows = _third_party_json(f"https://web.archive.org/cdx/search/cdx?{q}", timeout)
    except Exception:
        return []
    return [r[0] for r in rows[1:] if r] if isinstance(rows, list) else []


def resolve(host: str) -> list[str]:
    try:
        return sorted({ai[4][0] for ai in socket.getaddrinfo(host, None)})
    except (socket.gaierror, UnicodeError, OSError):
        return []


# ------------------------------------------------------------------ active
def probe_host(client: SafeClient, host: str, engine: RuleEngine | None, *,
               js_limit: int = 8, do_tls: bool = True) -> tuple[HostResult, list[Finding], list[str]]:
    hostname = host
    if host.count(":") == 1:  # host:port (IPv6 literals have several colons)
        hostname = host.rsplit(":", 1)[0]
    hr = HostResult(host=host, ips=resolve(hostname))
    findings: list[Finding] = []
    endpoints: list[str] = []
    if not hr.ips:
        hr.error = "does not resolve"
        return hr, findings, endpoints
    resp = None
    for scheme in ("https", "http"):
        url = f"{scheme}://{host}/"
        if not client.scope.allowed(url):
            continue
        r = client.get(url)
        if r.ok:
            resp, hr.url = r, url
            break
        hr.error = r.error
    if resp is None:
        return hr, findings, endpoints
    hr.live, hr.status, hr.error = True, resp.status, ""
    hr.title = page_title(resp)
    hr.server = resp.header("server")
    hr.redirects, hr.blocked_redirect = resp.redirects, resp.blocked_redirect
    techs = fingerprint(resp)
    hr.tech = [asdict(t) for t in techs]
    hr.playbooks = sorted({pb for t in techs for pb in t.playbooks})
    if do_tls and hr.url.startswith("https://"):
        port = int(host.rsplit(":", 1)[1]) if hostname != host else 443
        hr.tls = tls_info(hostname, port)
        if hr.tls.get("valid") is False:
            from findbugs.models import Confidence, Evidence

            findings.append(Finding(
                title="TLS certificate does not validate", rule_id="CFB-TLS-002", severity=Severity.MEDIUM,
                target=hr.url, vuln_class="tls", confidence=Confidence.CONFIRMED, cwe=[295],
                description="Clients cannot authenticate the server, enabling interception.",
                remediation="Serve a valid certificate for this hostname from a trusted CA; automate renewal.",
                evidence=[Evidence("tls", hr.tls.get("verify_error", "verification failed"), host)]))
    if engine:
        findings.extend(engine.scan(resp.url if resp.url.startswith("http") else hr.url, page=resp))
    # ---- JavaScript analysis (in-scope scripts only)
    base = resp.url or hr.url
    srcs = []
    for s in _SCRIPT_SRC.findall(resp.text[:500_000]):
        u = urllib.parse.urljoin(base, s)
        if client.scope.allowed(u) and u not in srcs:
            srcs.append(u)
    hr.scripts = srcs[:js_limit]
    for js_url in hr.scripts:
        js = client.get(js_url)
        if not js.ok or js.status >= 400:
            continue
        text = js.text
        for m in scan_text(text):
            from findbugs.models import Confidence, Evidence

            findings.append(Finding(
                title=f"{m.name} exposed in JavaScript", rule_id=f"CFB-SECRET-{m.pattern_id}",
                severity=Severity.parse(m.severity), target=js_url, vuln_class="secrets-exposure",
                confidence=Confidence.FIRM if m.pattern_id != "generic-secret" else Confidence.TENTATIVE,
                cwe=[798], description="A credential-like value is shipped to every visitor's browser. "
                "Validate only with a read-only identity call, never use it to access data.",
                remediation="Revoke and rotate the credential, move it server-side, add secret scanning to CI.",
                evidence=[Evidence("body", f"{m.redacted} (line {m.line}, sha256:{m.fingerprint})", js_url)],
                tags=["secret", m.pattern_id]))
        for ep in _ENDPOINT.findall(text):
            u = urllib.parse.urljoin(base, ep)
            if client.scope.allowed(u):
                endpoints.append(u)
        sm = _SOURCEMAP.search(text[-2000:])
        if sm and not sm.group(1).startswith("data:"):
            map_url = urllib.parse.urljoin(js_url, sm.group(1))
            if client.scope.allowed(map_url):
                endpoints.append(map_url)
    return hr, findings, endpoints


# ------------------------------------------------------------------ pipeline
def run(eng: Engagement, *, passive: bool = True, active: bool = True, wayback: bool = True,
        max_hosts: int = 200, workers: int = 6, extra_hosts: list[str] | None = None,
        progress: Progress | None = None, client: SafeClient | None = None) -> Manifest:
    say = progress or (lambda _m: None)
    roots = eng.scope.roots()
    man = Manifest(eng.name, dt.datetime.now(dt.timezone.utc).isoformat(timespec="seconds"),
                   f"Claude-FindBugs {__version__}", roots)
    candidates: set[str] = set(roots) | set(extra_hosts or [])
    archived: list[str] = []

    if passive and eng.allows("passive-recon"):
        polite = RateLimiter(1.0)
        for root in roots:
            polite.acquire()
            say(f"passive · certificate transparency for {root}")
            subs = crtsh_subdomains(root)
            say(f"  ↳ {len(subs)} names from crt.sh")
            candidates.update(subs)
            if wayback:
                polite.acquire()
                say(f"passive · web archive for {root}")
                urls = wayback_urls(root)
                say(f"  ↳ {len(urls)} archived URLs")
                archived.extend(urls)
                for u in urls:
                    h = urllib.parse.urlsplit(u).hostname
                    if h:
                        candidates.add(h.lower())

    # ---- scope gate
    in_scope: list[str] = []
    for h in sorted(candidates):
        d = eng.scope.check(h)
        if d.allowed:
            in_scope.append(h)
        else:
            man.rejected.append({"target": h, "reason": d.reason})
    man.urls = sorted({u for u in archived if eng.scope.allowed(u)})
    for u in archived:
        if not eng.scope.allowed(u):
            man.rejected.append({"target": u, "reason": "out of scope (archived URL)"})
    if len(in_scope) > max_hosts:
        say(f"capping active probing at {max_hosts} of {len(in_scope)} in-scope hosts (use --max-hosts)")
    say(f"scope · {len(in_scope)} host(s) in scope, {len(man.rejected)} item(s) rejected")

    endpoints: list[str] = []
    if active and eng.allows("active-recon"):
        client = client or SafeClient.for_engagement(eng)
        engine = RuleEngine(client, load_rules())
        hosts = in_scope[:max_hosts]
        with cf.ThreadPoolExecutor(max_workers=max(1, workers)) as pool:
            futs = {pool.submit(probe_host, client, h, engine): h for h in hosts}
            for fut in cf.as_completed(futs):
                h = futs[fut]
                try:
                    hr, fnds, eps = fut.result()
                except Exception as exc:  # one bad host must not sink the run
                    hr, fnds, eps = HostResult(host=h, error=f"probe failed: {exc}"), [], []
                man.hosts.append(hr)
                man.findings.extend(fnds)
                endpoints.extend(eps)
                if hr.live:
                    tech = ", ".join(t["name"] for t in hr.tech[:4]) or "—"
                    say(f"active · {hr.status} {hr.url}  [{tech}]  {len(fnds)} finding(s)")
        man.stats["requests"] = client.requests_made
    else:
        man.hosts = [HostResult(host=h, ips=resolve(h)) for h in in_scope[:max_hosts]]

    man.hosts.sort(key=lambda h: (not h.live, h.host))
    man.endpoints = sorted(set(endpoints))
    # de-duplicate findings by fingerprint, keep the highest severity
    best: dict[str, Finding] = {}
    for f in man.findings:
        if f.fingerprint not in best or f.severity.rank > best[f.fingerprint].severity.rank:
            best[f.fingerprint] = f
    man.findings = sorted(best.values(), key=lambda f: (-f.severity.rank, f.target, f.rule_id))

    live_urls = [h.url for h in man.hosts if h.live]
    tech_by_host = {h.host: h.playbooks for h in man.hosts}
    surface = rank_surface(sorted(set(man.urls + man.endpoints + live_urls)), tech_by_host)
    man.surface = [{"pattern": s.pattern, "example": s.example, "count": s.count, "score": round(s.score, 1),
                    "hypotheses": [h.to_dict() for h in s.top]} for s in surface[:200]]
    man.stats.update({
        "hosts_in_scope": len(in_scope), "hosts_live": sum(h.live for h in man.hosts),
        "urls": len(man.urls), "endpoints": len(man.endpoints), "findings": len(man.findings),
        "rejected": len(man.rejected),
    })
    return man


def save(man: Manifest, root: Path) -> Path:
    out = root / "recon"
    out.mkdir(parents=True, exist_ok=True)
    (out / "manifest.json").write_text(json.dumps(man.to_dict(), indent=2, sort_keys=False, ensure_ascii=False))
    (out / "hosts.txt").write_text("\n".join(h.host for h in man.hosts) + "\n")
    (out / "live.txt").write_text("\n".join(h.url for h in man.hosts if h.live) + "\n")
    (out / "urls.txt").write_text("\n".join(man.urls + man.endpoints) + "\n")
    return out / "manifest.json"


def load(root: Path) -> dict:
    p = root / "recon" / "manifest.json"
    if not p.is_file():
        raise FileNotFoundError(f"no recon manifest at {p} — run `cfb recon` first")
    return json.loads(p.read_text())
