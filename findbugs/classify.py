"""Turn URLs into ranked vulnerability hypotheses.

A seasoned hunter looks at ``/api/v2/invoices/1043?format=pdf&next=/home`` and
immediately thinks "IDOR on the invoice id, open redirect on next, maybe SSRF
or LFI in the PDF renderer". This module encodes that intuition:

* **parameter names** from the knowledge base (``next`` → open redirect),
* **parameter values** (a URL-shaped value → SSRF / redirect; numeric → IDOR),
* **path shape** (numeric / UUID segments → object references),
* **path keywords and extensions** (``/graphql``, ``.xml``, ``/upload``),
* **technology hints** from fingerprinting.

Every hypothesis carries the reasons that produced it, so the output teaches
as it ranks — and an LLM reading it can reason from the same evidence.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from urllib.parse import parse_qsl, urlsplit

from findbugs import kb

_UUID = re.compile(r"^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$", re.I)
_NUM = re.compile(r"^\d{1,19}$")
_HEX_ID = re.compile(r"^[0-9a-f]{24}$", re.I)            # MongoDB ObjectId
_JWT = re.compile(r"^eyJ[\w-]+\.eyJ[\w-]+\.[\w-]*$")
_URLISH = re.compile(r"^(https?:)?//|^https?%3a%2f%2f|^[a-z][a-z0-9+.-]*://", re.I)
_PATHISH = re.compile(r"(\.\./|%2e%2e|^/|\\|\.(?:txt|log|conf|ini|xml|json|pdf|php|html?)$)", re.I)
_EMAIL = re.compile(r"^[^@\s]+@[^@\s]+\.[a-z]{2,}$", re.I)

_PRIORITY_WEIGHT = {"P1": 5, "P2": 4, "P3": 3, "P4": 2, "P5": 1}

_EXT_HINTS = {
    ".xml": ("xxe", "XML endpoint"), ".wsdl": ("xxe", "SOAP/WSDL"), ".svg": ("xxe", "SVG (XML) resource"),
    ".map": ("info-disclosure", "source map exposes original source"),
    ".js": ("secrets-exposure", "JavaScript bundle — scan for keys and hidden endpoints"),
    ".json": ("info-disclosure", "JSON document"), ".bak": ("info-disclosure", "backup file"),
    ".old": ("info-disclosure", "backup file"), ".zip": ("info-disclosure", "archive"),
    ".sql": ("info-disclosure", "database dump"), ".env": ("secrets-exposure", "dotenv file"),
    ".php": ("lfi", "PHP endpoint"), ".jsp": ("deserialization", "Java servlet"),
    ".aspx": ("deserialization", "ASP.NET WebForms (ViewState)"),
}


@dataclass
class Hypothesis:
    class_id: str
    name: str
    score: float
    reasons: list[str] = field(default_factory=list)
    params: list[str] = field(default_factory=list)

    @property
    def priority(self) -> str:
        if self.score >= 9:
            return "P1"
        if self.score >= 6:
            return "P2"
        if self.score >= 4:
            return "P3"
        return "P4"

    def to_dict(self) -> dict:
        vc = kb.get(self.class_id)
        return {
            "class": self.class_id, "name": self.name, "score": round(self.score, 1),
            "priority": self.priority, "reasons": self.reasons, "params": self.params,
            "cwe": list(vc.cwe) if vc else [], "confirm": vc.confirm if vc else "",
        }


def _value_kind(v: str) -> str:
    if not v:
        return "empty"
    if _JWT.match(v):
        return "jwt"
    if _URLISH.search(v):
        return "url"
    if _UUID.match(v) or _HEX_ID.match(v):
        return "uuid"
    if _NUM.match(v):
        return "number"
    if _EMAIL.match(v):
        return "email"
    if _PATHISH.search(v):
        return "path"
    if "{" in v or "${" in v or "<%" in v:
        return "template"
    return "text"


def classify(url: str, *, method: str = "GET", tech_playbooks: list[str] | None = None,
             content_type: str = "") -> list[Hypothesis]:
    parts = urlsplit(url if "://" in url else "https://" + url.lstrip("/"))
    path = parts.path or "/"
    lpath = path.lower()
    params = parse_qsl(parts.query, keep_blank_values=True)
    hyps: dict[str, Hypothesis] = {}

    def add(cid: str, pts: float, reason: str, param: str = "") -> None:
        vc = kb.get(cid)
        if vc is None:
            return
        h = hyps.setdefault(cid, Hypothesis(cid, vc.name, 0.0))
        h.score += pts
        if reason not in h.reasons:
            h.reasons.append(reason)
        if param and param not in h.params:
            h.params.append(param)

    classes = kb.all_classes()
    # ---- parameters: names + values
    for name, value in params:
        lname = name.lower()
        for vc in classes:
            if lname in vc.params:
                add(vc.id, 3, f"parameter '{name}' is a classic {vc.name} input", name)
        kind = _value_kind(value)
        if kind == "url":
            add("ssrf", 4, f"'{name}' carries a URL — the server may fetch it", name)
            add("open-redirect", 3, f"'{name}' carries a URL — it may be a redirect target", name)
        elif kind in ("number", "uuid"):
            add("idor", 2, f"'{name}' is an object identifier ({kind})", name)
            add("sqli", 0.5, f"'{name}' is likely used in a query", name)
        elif kind == "path":
            add("lfi", 3, f"'{name}' looks like a file path", name)
        elif kind == "jwt":
            add("jwt", 4, f"'{name}' carries a JWT in the URL (also leaks via Referer/logs)", name)
            add("info-disclosure", 1, "token in URL", name)
        elif kind == "template":
            add("ssti", 3, f"'{name}' contains template syntax", name)
        elif kind == "email":
            add("ato", 1, f"'{name}' carries an email address (account flows)", name)
        if lname.startswith("__proto__") or "[__proto__]" in lname or "constructor[" in lname:
            add("prototype-pollution", 5, f"'{name}' is a prototype key", name)
        if lname in ("callback", "jsonp", "cb"):
            add("xss", 2, f"'{name}' looks like a JSONP callback", name)

    # ---- path shape
    segments = [s for s in path.split("/") if s]
    for i, seg in enumerate(segments):
        if _NUM.match(seg) or _UUID.match(seg) or _HEX_ID.match(seg):
            prev = segments[i - 1] if i else "resource"
            add("idor", 3, f"path segment after '/{prev}/' is an object reference")
    # ---- path keywords
    for vc in classes:
        for frag in vc.paths:
            if frag.startswith("."):
                continue
            if frag.lower() in lpath:
                add(vc.id, 2, f"path contains '{frag}'")
                break
    for ext, (cid, why) in _EXT_HINTS.items():
        if lpath.endswith(ext):
            add(cid, 2.5, why)
    if re.search(r"/(graphql|gql|graphiql)\b", lpath):
        add("graphql", 4, "GraphQL endpoint")
    if re.search(r"/(api|v\d+|rest)(/|$)", lpath):
        add("idor", 1, "API surface — authorisation bugs dominate APIs (OWASP API1/API5)")
        add("bfla", 1, "API surface — check function-level authorisation")
        add("mass-assignment", 0.5, "API surface — check writable properties")
    if method.upper() in ("PUT", "PATCH", "POST"):
        add("mass-assignment", 1.5, f"{method.upper()} request writes data")
        add("csrf", 1, f"{method.upper()} request changes state")
    if "xml" in content_type.lower():
        add("xxe", 4, f"request body is {content_type}")
    if re.search(r"/(chat|assistant|ai|copilot|agent|completions?)(/|$)", lpath):
        add("llm-prompt-injection", 4, "AI / LLM feature")
        add("llm-excessive-agency", 2, "AI agents may hold tools")

    # ---- technology hints
    for pb in tech_playbooks or []:
        cid = {"hunt-graphql": "graphql", "hunt-ssti": "ssti", "hunt-deserialization": "deserialization",
               "hunt-cache": "cache-poisoning", "hunt-nextjs": "ssrf", "hunt-prototype-pollution": "prototype-pollution",
               "hunt-oauth": "oauth", "hunt-cloud": "cloud", "hunt-springboot": "info-disclosure",
               "hunt-aspnet": "deserialization", "hunt-cicd": "supply-chain", "hunt-laravel": "info-disclosure",
               "hunt-nodejs": "prototype-pollution", "hunt-xss": "xss", "hunt-api": "idor", "hunt-cms": "misconfig"}.get(pb)
        if cid:
            add(cid, 1.5, f"stack hint: {pb}")

    # weight by baseline impact so a likely RCE outranks a likely header issue
    for h in hyps.values():
        vc = kb.get(h.class_id)
        if vc:
            h.score += _PRIORITY_WEIGHT.get(vc.vrt, 1) * 0.6
    return sorted(hyps.values(), key=lambda h: (-h.score, h.class_id))


def url_pattern(url: str) -> str:
    """Collapse a URL to its pattern: ids → {id}, param values dropped, params sorted."""
    p = urlsplit(url if "://" in url else "https://" + url.lstrip("/"))
    segs = []
    for seg in p.path.split("/"):
        if _NUM.match(seg):
            segs.append("{id}")
        elif _UUID.match(seg) or _HEX_ID.match(seg):
            segs.append("{uuid}")
        else:
            segs.append(seg)
    names = sorted({k for k, _ in parse_qsl(p.query, keep_blank_values=True)})
    q = ("?" + "&".join(f"{n}=" for n in names)) if names else ""
    return f"{p.scheme}://{p.netloc}{'/'.join(segs) or '/'}{q}"


@dataclass
class SurfaceItem:
    pattern: str
    example: str
    count: int
    top: list[Hypothesis]

    @property
    def score(self) -> float:
        return sum(h.score for h in self.top[:3])


def rank_surface(urls: list[str], tech: dict[str, list[str]] | None = None, top_n: int = 3) -> list[SurfaceItem]:
    """Group URLs by pattern and rank patterns by their strongest hypotheses."""
    groups: dict[str, list[str]] = {}
    for u in urls:
        groups.setdefault(url_pattern(u), []).append(u)
    items = []
    for pattern, members in groups.items():
        example = max(members, key=len)
        host = urlsplit(example).hostname or ""
        hyps = classify(example, tech_playbooks=(tech or {}).get(host, []))
        if hyps:
            items.append(SurfaceItem(pattern, example, len(members), hyps[:top_n]))
    return sorted(items, key=lambda i: -i.score)
