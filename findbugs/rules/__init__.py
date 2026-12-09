"""Declarative detection rules.

Rules are TOML, so anyone can add a check without writing Python::

    [[rule]]
    id          = "CFB-HDR-001"
    title       = "Missing HTTP Strict-Transport-Security"
    class       = "tls"                       # knowledge-base class id
    severity    = "low"
    confidence  = "firm"
    applies     = ["https", "html"]           # optional preconditions
    match.all   = [ { header_absent = "strict-transport-security" } ]
    description = "..."
    remediation = "..."

A rule may define a ``probe`` — a single, non-destructive request (a path, an
``Origin`` header, an introspection query) — instead of inspecting the page
that was already fetched.

Matchers (combine with ``match.all`` / ``match.any`` / ``match.none``):

    header_absent = "name"                    header_present = "name"
    header_regex  = { name = "server", pattern = "\\d" }
    header_not_regex = { name = "csp", pattern = "frame-ancestors" }
    body_regex    = "pattern"                 body_not_regex = "pattern"
    status        = 200                       status_in = [200, 206]
    content_type  = "regex"                   cookie_missing = "secure|httponly|samesite"
    header_echo   = { name = "access-control-allow-origin", sent = "origin" }

Preconditions (``applies``): https, http, html, root, ok (status < 400), json.
"""

from __future__ import annotations

import re
import tomllib
from dataclasses import dataclass, field
from importlib import resources
from pathlib import Path
from urllib.parse import urljoin, urlsplit

from findbugs import kb
from findbugs.models import Confidence, Evidence, Finding, Severity
from findbugs.net import Response

__all__ = ["Rule", "RuleError", "load_rules", "evaluate", "RuleEngine"]


class RuleError(ValueError):
    pass


_MATCHERS = {"header_absent", "header_present", "header_regex", "header_not_regex", "body_regex",
             "body_not_regex", "status", "status_in", "content_type", "cookie_missing", "header_echo"}
_APPLIES = {"https", "http", "html", "root", "ok", "json", "any"}


@dataclass
class Rule:
    id: str
    title: str
    vuln_class: str
    severity: Severity
    confidence: Confidence
    description: str
    remediation: str
    match_all: list[dict] = field(default_factory=list)
    match_any: list[dict] = field(default_factory=list)
    match_none: list[dict] = field(default_factory=list)
    applies: list[str] = field(default_factory=list)
    probe: dict | None = None
    references: list[str] = field(default_factory=list)
    tags: list[str] = field(default_factory=list)

    @classmethod
    def from_dict(cls, d: dict) -> "Rule":
        for req in ("id", "title", "class", "severity"):
            if req not in d:
                raise RuleError(f"rule {d.get('id', '?')}: missing '{req}'")
        if kb.get(d["class"]) is None:
            raise RuleError(f"rule {d['id']}: unknown knowledge-base class {d['class']!r}")
        m = d.get("match", {})
        for group in ("all", "any", "none"):
            for cond in m.get(group, []):
                bad = set(cond) - _MATCHERS
                if bad:
                    raise RuleError(f"rule {d['id']}: unknown matcher(s) {sorted(bad)}")
        bad_app = set(d.get("applies", [])) - _APPLIES
        if bad_app:
            raise RuleError(f"rule {d['id']}: unknown applies {sorted(bad_app)}")
        if not (m.get("all") or m.get("any")):
            raise RuleError(f"rule {d['id']}: needs match.all or match.any")
        return cls(
            id=d["id"], title=d["title"], vuln_class=d["class"],
            severity=Severity.parse(d["severity"]),
            confidence=Confidence(d.get("confidence", "firm")),
            description=d.get("description", ""), remediation=d.get("remediation", ""),
            match_all=list(m.get("all", [])), match_any=list(m.get("any", [])),
            match_none=list(m.get("none", [])), applies=list(d.get("applies", [])),
            probe=d.get("probe"), references=list(d.get("references", [])), tags=list(d.get("tags", [])),
        )


def load_rules(paths: list[str | Path] | None = None, *, builtin: bool = True) -> list[Rule]:
    texts: list[tuple[str, str]] = []
    if builtin:
        texts.append(("builtin", resources.files("findbugs.rules").joinpath("builtin.toml").read_text("utf-8")))
    for p in paths or []:
        pp = Path(p)
        files = sorted(pp.glob("*.toml")) if pp.is_dir() else [pp]
        for f in files:
            texts.append((str(f), f.read_text("utf-8")))
    rules: list[Rule] = []
    seen: set[str] = set()
    for src, text in texts:
        try:
            data = tomllib.loads(text)
        except tomllib.TOMLDecodeError as exc:
            raise RuleError(f"{src}: {exc}") from exc
        for d in data.get("rule", []):
            r = Rule.from_dict(d)
            if r.id in seen:
                raise RuleError(f"{src}: duplicate rule id {r.id}")
            seen.add(r.id)
            rules.append(r)
    return rules


# ------------------------------------------------------------------ evaluation
def _is_html(resp: Response) -> bool:
    return "html" in resp.header("content-type").lower()


def _applies(rule: Rule, url: str, resp: Response) -> bool:
    parts = urlsplit(url)
    for a in rule.applies:
        if a == "https" and parts.scheme != "https":
            return False
        if a == "http" and parts.scheme != "http":
            return False
        if a == "html" and not _is_html(resp):
            return False
        if a == "json" and "json" not in resp.header("content-type").lower():
            return False
        if a == "root" and (parts.path or "/") != "/":
            return False
        if a == "ok" and not (0 < resp.status < 400):
            return False
    return True


def _cond(cond: dict, resp: Response, sent: dict[str, str]) -> tuple[bool, str]:
    """Return (matched, evidence_text) for one condition dict (all keys AND-ed)."""
    notes = []
    for key, val in cond.items():
        if key == "header_absent":
            if resp.header(val):
                return False, ""
            notes.append(f"no '{val}' header")
        elif key == "header_present":
            v = resp.header(val)
            if not v:
                return False, ""
            notes.append(f"{val}: {v[:120]}")
        elif key in ("header_regex", "header_not_regex"):
            v = resp.header(val["name"])
            hit = bool(v) and re.search(val["pattern"], v, re.I) is not None
            if key == "header_regex":
                if not hit:
                    return False, ""
                notes.append(f"{val['name']}: {v[:120]}")
            else:
                if hit:
                    return False, ""
                notes.append(f"{val['name']} lacks /{val['pattern']}/" if v else f"no '{val['name']}' header")
        elif key in ("body_regex", "body_not_regex"):
            m = re.search(val, resp.text[:500_000], re.I | re.M) if resp.body else None
            if key == "body_regex":
                if not m:
                    return False, ""
                snippet = m.group(0).strip().replace("\n", " ")
                notes.append(f"body matched: {snippet[:100]}")
            elif m:
                return False, ""
        elif key == "status":
            if resp.status != int(val):
                return False, ""
            notes.append(f"status {resp.status}")
        elif key == "status_in":
            if resp.status not in [int(x) for x in val]:
                return False, ""
            notes.append(f"status {resp.status}")
        elif key == "content_type":
            ct = resp.header("content-type")
            if not re.search(val, ct, re.I):
                return False, ""
            notes.append(f"content-type: {ct[:60]}")
        elif key == "cookie_missing":
            bad = []
            for raw in resp.header_all("set-cookie"):
                attrs = [a.strip().lower() for a in raw.split(";")[1:]]
                names = {a.split("=", 1)[0] for a in attrs}
                if val.lower() not in names:
                    bad.append(raw.split("=", 1)[0].strip())
            if not bad:
                return False, ""
            notes.append(f"cookie(s) without {val}: {', '.join(sorted(set(bad))[:6])}")
        elif key == "header_echo":
            v = resp.header(val["name"])
            want = sent.get(val["sent"].lower(), "")
            if not v or not want or v.strip() != want:
                return False, ""
            notes.append(f"{val['name']} echoes the sent {val['sent']}: {v}")
    return True, "; ".join(notes)


def evaluate(rule: Rule, url: str, resp: Response, sent: dict[str, str] | None = None) -> Finding | None:
    """Evaluate one rule against one response. Pure — no network."""
    if not resp.ok or not _applies(rule, url, resp):
        return None
    sent = {k.lower(): v for k, v in (sent or {}).items()}
    evidence: list[Evidence] = []
    for c in rule.match_all:
        ok, note = _cond(c, resp, sent)
        if not ok:
            return None
        evidence.append(Evidence("response", note, url))
    if rule.match_any:
        hits = [n for ok, n in (_cond(c, resp, sent) for c in rule.match_any) if ok]
        if not hits:
            return None
        evidence.append(Evidence("response", hits[0], url))
    for c in rule.match_none:
        ok, _ = _cond(c, resp, sent)
        if ok:
            return None
    vc = kb.get(rule.vuln_class)
    return Finding(
        title=rule.title, rule_id=rule.id, severity=rule.severity, target=url,
        vuln_class=rule.vuln_class, confidence=rule.confidence,
        cwe=list(vc.cwe) if vc else [], description=rule.description,
        remediation=rule.remediation or (vc.remediation if vc else ""),
        references=rule.references or [u for _, u in (vc.refs if vc else ())][:3],
        evidence=evidence, tags=rule.tags,
    )


class RuleEngine:
    """Runs rules against live targets through a SafeClient."""

    def __init__(self, client, rules: list[Rule] | None = None) -> None:
        self.client = client
        self.rules = rules if rules is not None else load_rules()

    def scan(self, base_url: str, page: Response | None = None) -> list[Finding]:
        findings: dict[str, Finding] = {}
        page = page or self.client.get(base_url)
        page_rules = [r for r in self.rules if not r.probe]
        probe_rules = [r for r in self.rules if r.probe]
        for r in page_rules:
            f = evaluate(r, base_url, page)
            if f:
                findings[f.fingerprint] = f
        root = f"{urlsplit(base_url).scheme}://{urlsplit(base_url).netloc}/"
        for r in probe_rules:
            p = r.probe or {}
            target = urljoin(root, p.get("path", "/").lstrip("/")) if p.get("path") else base_url
            headers = dict(p.get("headers", {}))
            body = p.get("body")
            try:
                resp = self.client.get(target, headers=headers, method=p.get("method", "GET"),
                                       data=body.encode() if isinstance(body, str) else None,
                                       follow=p.get("follow", False))
            except PermissionError:
                continue  # out of scope — SafeClient refused, which is correct
            f = evaluate(r, target, resp, sent=headers)
            if f:
                findings[f.fingerprint] = f
        return sorted(findings.values(), key=lambda f: (-f.severity.rank, f.rule_id))
