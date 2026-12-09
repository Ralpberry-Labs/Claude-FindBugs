"""Chain Forge: compose low-impact findings into high-impact attack chains.

Triagers reward impact, and impact usually comes from chaining: an open
redirect alone is P4, but an open redirect in an OAuth ``redirect_uri`` is
account takeover. This module knows the well-documented escalation paths and
searches the knowledge-base graph for the rest.
"""

from __future__ import annotations

from collections import deque
from dataclasses import dataclass, field

from findbugs import kb
from findbugs.models import Severity


@dataclass(frozen=True)
class Recipe:
    name: str
    steps: tuple[str, ...]            # class ids, in order
    outcome: str
    severity: Severity
    how: str
    reference: str = ""


RECIPES: list[Recipe] = [
    Recipe("OAuth token theft via open redirect", ("open-redirect", "oauth"),
           "Account takeover", Severity.HIGH,
           "Point redirect_uri at an allow-listed path that open-redirects to your host; the authorization "
           "code or token rides along in the URL or Referer.",
           "https://portswigger.net/web-security/oauth"),
    Recipe("SSRF to cloud credentials", ("ssrf", "cloud"),
           "Cloud account compromise", Severity.CRITICAL,
           "Reach the instance-metadata service (IMDSv1) through the SSRF and obtain temporary role "
           "credentials. Stop at proving reachability (instance-id) — do not use credentials.",
           "https://portswigger.net/web-security/ssrf"),
    Recipe("Open redirect bypasses SSRF allow-list", ("open-redirect", "ssrf"),
           "Internal network access", Severity.HIGH,
           "The SSRF filter trusts the application's own domain; an open redirect on that domain bounces "
           "the server-side request to an internal target.",
           "https://portswigger.net/web-security/ssrf#bypassing-ssrf-filters-via-open-redirection"),
    Recipe("XSS to account takeover", ("xss", "ato"),
           "Account takeover", Severity.HIGH,
           "Use the XSS to perform a state change that grants control (change email, add OAuth app, read "
           "a CSRF-protected API key) — demonstrate on your own second account.",
           "https://portswigger.net/web-security/cross-site-scripting/exploiting"),
    Recipe("XSS defeats CSRF protection", ("xss", "csrf"),
           "Arbitrary actions as the victim", Severity.HIGH,
           "Same-origin script can read anti-CSRF tokens, so any state-changing action becomes reachable.",
           "https://portswigger.net/web-security/csrf"),
    Recipe("Credentialed CORS to data theft", ("cors", "info-disclosure"),
           "Cross-origin theft of private data", Severity.HIGH,
           "Host a page on any origin that fetch()es an authenticated endpoint with credentials and reads "
           "the response.", "https://portswigger.net/web-security/cors"),
    Recipe("Cache poisoning delivers stored XSS at scale", ("cache-poisoning", "xss"),
           "Mass XSS on every visitor", Severity.CRITICAL,
           "An unkeyed header reflected unsafely is cached and served to all users. Prove only with a "
           "cache-buster.", "https://portswigger.net/research/practical-web-cache-poisoning"),
    Recipe("Host-header poisoning of password reset", ("host-header", "ato"),
           "Account takeover", Severity.HIGH,
           "The reset email's link is built from the Host header; the victim's token is sent to your host "
           "when they click.", "https://portswigger.net/web-security/host-header/exploiting/password-reset-poisoning"),
    Recipe("Subdomain takeover to cookie/OAuth abuse", ("subdomain-takeover", "oauth"),
           "Session or token theft", Severity.HIGH,
           "A claimed subdomain is trusted by parent-domain cookies, CORS allow-lists or OAuth redirect_uri "
           "patterns.", "https://github.com/EdOverflow/can-i-take-over-xyz"),
    Recipe("Leaked secret to cloud access", ("secrets-exposure", "cloud"),
           "Infrastructure compromise", Severity.CRITICAL,
           "A key in a JS bundle or .env grants cloud API access — verify identity read-only and report.",
           "https://www.ndss-symposium.org/ndss-paper/how-bad-can-it-git-characterizing-secret-leakage-in-public-github-repositories/"),
    Recipe("IDOR to mass data exposure", ("idor", "info-disclosure"),
           "Bulk PII exposure", Severity.HIGH,
           "Sequential or leaked identifiers make every object enumerable — estimate scale from ID ranges, "
           "do not download it.", "https://owasp.org/API-Security/editions/2023/en/0xa1-broken-object-level-authorization/"),
    Recipe("Mass assignment to privilege escalation", ("mass-assignment", "bfla"),
           "Admin access", Severity.CRITICAL,
           "Set role/isAdmin on your own account, then call admin functions.",
           "https://owasp.org/API-Security/editions/2023/en/0xa3-broken-object-property-level-authorization/"),
    Recipe("Path traversal to source and secrets", ("lfi", "secrets-exposure"),
           "Credential disclosure", Severity.HIGH,
           "Read application config files that contain secrets — prove with a harmless file and the path, "
           "never exfiltrate keys.", "https://portswigger.net/web-security/file-path-traversal"),
    Recipe("SSTI to remote code execution", ("ssti", "rce"),
           "Server compromise", Severity.CRITICAL,
           "Escalate template evaluation to an OS command; run only `id`.",
           "https://portswigger.net/research/server-side-template-injection"),
    Recipe("File upload to stored XSS / RCE", ("file-upload", "xss"),
           "Stored XSS on the main origin", Severity.HIGH,
           "An uploaded SVG/HTML served inline from the application origin runs script for every viewer.",
           "https://portswigger.net/web-security/file-upload"),
    Recipe("Request smuggling hijacks other users", ("request-smuggling", "auth-bypass"),
           "Session hijack / access-control bypass", Severity.CRITICAL,
           "Desync lets you prefix the next user's request — prove only against your own follow-up request.",
           "https://portswigger.net/research/http-desync-attacks-request-smuggling-reborn"),
    Recipe("Prompt injection drives an over-privileged agent", ("llm-prompt-injection", "llm-excessive-agency"),
           "Unauthorised actions via the AI agent", Severity.HIGH,
           "Content the agent reads carries instructions that trigger tool calls with the platform's "
           "privileges. Demonstrate one harmless, reversible action on your own account.",
           "https://arxiv.org/abs/2302.12173"),
    Recipe("Race condition multiplies business-logic abuse", ("race-condition", "business-logic"),
           "Financial loss (limit overrun)", Severity.HIGH,
           "Single-packet attack applies a one-time credit many times — prove with 2–20 requests on your "
           "own account.", "https://portswigger.net/research/smashing-the-state-machine"),
    Recipe("JWT forgery to admin", ("jwt", "bfla"),
           "Admin access", Severity.CRITICAL,
           "Forge a token (alg confusion / weak secret) with an elevated role claim.",
           "https://portswigger.net/web-security/jwt"),
    Recipe("Prototype pollution to DOM XSS", ("prototype-pollution", "xss"),
           "XSS", Severity.HIGH,
           "Pollute a property a script gadget later reads into a sink.",
           "https://portswigger.net/web-security/prototype-pollution/client-side"),
]


@dataclass
class Chain:
    name: str
    path: list[str]
    outcome: str
    severity: Severity
    how: str
    reference: str = ""
    have: list[str] = field(default_factory=list)
    missing: list[str] = field(default_factory=list)

    @property
    def complete(self) -> bool:
        return not self.missing

    def to_dict(self) -> dict:
        return {"name": self.name, "path": self.path, "outcome": self.outcome,
                "severity": self.severity.value, "how": self.how, "reference": self.reference,
                "have": self.have, "missing": self.missing, "complete": self.complete}


def forge(classes: list[str], *, include_partial: bool = True) -> list[Chain]:
    """Return chains you can build (complete) or are one step away from (partial)."""
    have = {c for c in classes if kb.get(c)}
    out: list[Chain] = []
    for r in RECIPES:
        present = [s for s in r.steps if s in have]
        missing = [s for s in r.steps if s not in have]
        if not present:
            continue
        if missing and (not include_partial or len(missing) > 1):
            continue
        out.append(Chain(r.name, list(r.steps), r.outcome, r.severity, r.how, r.reference, present, missing))
    # graph-derived two-hop escalations not covered by a recipe
    covered = {tuple(c.path) for c in out}
    for c in sorted(have):
        vc = kb.get(c)
        for nxt in vc.chains_with if vc else ():
            if (c, nxt) in covered or nxt in ("misc",):
                continue
            nv = kb.get(nxt)
            if nv is None:
                continue
            missing = [] if nxt in have else [nxt]
            if missing and not include_partial:
                continue
            # conservative: the midpoint of the target class's typical range, never its ceiling
            sev = Severity.from_score(sum(nv.cvss_range) / 2)
            look = nv.signals[0] if nv.signals else nv.summary
            out.append(Chain(f"{vc.name} → {nv.name}", [c, nxt], f"possible escalation to {nv.name.lower()}", sev,
                             f"Use the {vc.name.lower()} as a stepping stone; look for: {look}. "
                             f"Graph-derived lead — verify impact before claiming it.",
                             nv.refs[0][1] if nv.refs else "", [c] + ([nxt] if nxt in have else []), missing))
            covered.add((c, nxt))
    return sorted(out, key=lambda ch: (not ch.complete, -ch.severity.rank, ch.name))


def path_between(src: str, dst: str, max_hops: int = 4) -> list[str] | None:
    """Shortest escalation path in the knowledge-base graph (BFS)."""
    if not kb.get(src) or not kb.get(dst):
        return None
    q: deque[list[str]] = deque([[src]])
    seen = {src}
    while q:
        path = q.popleft()
        if path[-1] == dst:
            return path
        if len(path) > max_hops:
            continue
        vc = kb.get(path[-1])
        for nxt in vc.chains_with if vc else ():
            if nxt not in seen:
                seen.add(nxt)
                q.append(path + [nxt])
    return None
