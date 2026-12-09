"""The Proof Gate: triage a finding before a human triager does.

Most rejected bug-bounty reports fail for the same handful of reasons:
out of scope, not reproducible, no demonstrated impact, on the program's
non-qualifying list, a duplicate, or an inflated severity. The gate checks all
of them — plus two things that protect the *researcher*: a proof of concept
that stayed safe, and a report that does not leak secrets or personal data.

A finding is Markdown with TOML front matter::

    +++
    title  = "IDOR on /api/invoices/{id} exposes other customers' invoices"
    class  = "idor"
    target = "https://api.example.com/api/invoices/1043"
    cvss   = "CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:N/A:N"
    severity = "medium"
    +++

    ## Summary
    ## Steps to reproduce
    ## Impact
    ## Evidence
    ## Remediation

Verdicts: SUBMIT · STRENGTHEN (fixable gaps) · NEEDS-CHAIN (valid but usually
non-qualifying alone) · KILL (out of scope or always excluded).
"""

from __future__ import annotations

import re
import tomllib
from dataclasses import dataclass, field
from pathlib import Path

from findbugs import kb
from findbugs.cvss import CvssError, score
from findbugs.models import Severity
from findbugs.secrets import scan_text

__all__ = ["FindingDoc", "parse_finding", "triage", "TriageResult", "Check", "NON_QUALIFYING"]


@dataclass
class FindingDoc:
    meta: dict
    sections: dict[str, str]
    raw: str
    path: str = ""

    @property
    def title(self) -> str:
        return str(self.meta.get("title", "")).strip()

    @property
    def vuln_class(self) -> str:
        return str(self.meta.get("class", "")).strip().lower()

    @property
    def target(self) -> str:
        return str(self.meta.get("target", "")).strip()

    def section(self, *names: str) -> str:
        for n in names:
            for k, v in self.sections.items():
                if k.startswith(n):
                    return v
        return ""


_SECTION_ALIASES = {
    "summary": "summary", "description": "summary", "overview": "summary", "tl;dr": "summary",
    "steps to reproduce": "steps", "reproduction": "steps", "steps": "steps", "poc": "steps",
    "proof of concept": "steps", "impact": "impact", "business impact": "impact",
    "evidence": "evidence", "supporting material": "evidence", "requests": "evidence",
    "remediation": "remediation", "fix": "remediation", "recommendation": "remediation",
    "recommended fix": "remediation", "mitigation": "remediation", "references": "references",
}


def parse_finding(text: str, path: str = "") -> FindingDoc:
    meta: dict = {}
    body = text.lstrip("﻿")
    m = re.match(r"^\s*\+\+\+\s*\n(.*?)\n\+\+\+\s*\n?", body, re.S)
    if m:
        try:
            meta = tomllib.loads(m.group(1))
        except tomllib.TOMLDecodeError as exc:
            raise ValueError(f"front matter is not valid TOML: {exc}") from exc
        body = body[m.end():]
    sections: dict[str, str] = {}
    current = "preamble"
    buf: list[str] = []
    for line in body.splitlines():
        h = re.match(r"^#{1,3}\s+(.+?)\s*#*\s*$", line)
        if h:
            sections[current] = "\n".join(buf).strip()
            name = h.group(1).strip().lower().rstrip(":")
            current = _SECTION_ALIASES.get(name, name)
            buf = []
        else:
            buf.append(line)
    sections[current] = "\n".join(buf).strip()
    if not meta.get("title"):
        t = re.search(r"^#\s+(.+)$", text, re.M)
        if t:
            meta["title"] = t.group(1).strip()
    return FindingDoc(meta, {k: v for k, v in sections.items() if v}, text, path)


def load_finding(path: str | Path) -> FindingDoc:
    p = Path(path)
    return parse_finding(p.read_text(encoding="utf-8-sig"), str(p))


# Commonly excluded across major programs' policies. (kill=True → excluded
# outright; kill=False → only rewarded with a demonstrated chain/impact.)
NON_QUALIFYING: list[tuple[str, str, bool]] = [
    (r"\bself[- ]?xss\b", "self-XSS (only exploitable against yourself)", True),
    (r"\blogout\b.*\bcsrf\b|\bcsrf\b.*\blogout\b", "CSRF on logout", True),
    (r"\b(spf|dkim|dmarc)\b", "email-authentication DNS records (SPF/DKIM/DMARC)", True),
    (r"tab-?nabbing|target=.?_blank", "reverse tabnabbing", True),
    (r"\bcsv injection\b|formula injection", "CSV / formula injection", True),
    (r"autocomplete", "autocomplete enabled on forms", True),
    (r"\b(dos|ddos|denial of service)\b", "denial of service (forbidden to test on almost every program)", True),
    (r"social engineering|phishing", "social engineering", True),
    (r"content spoofing|text injection", "content spoofing / text injection", False),
    (r"missing (security )?headers?|x-frame-options|x-content-type|strict-transport|hsts|content-security-policy",
     "missing security headers without a working exploit", False),
    (r"clickjacking", "clickjacking without a sensitive one-click action", False),
    (r"version disclosure|banner|server header", "software version / banner disclosure", False),
    (r"cookie.*(flag|httponly|secure|samesite)|(httponly|samesite).*cookie", "missing cookie flags", False),
    (r"rate[- ]?limit", "missing rate limiting without demonstrated impact", False),
    (r"user(name)? enumeration|account enumeration", "user enumeration", False),
    (r"open redirect", "open redirect without a chain (OAuth token theft, SSRF bypass)", False),
    (r"introspection", "GraphQL introspection alone", False),
    (r"\bcors\b(?!.*credential)", "CORS without credentialed access to sensitive data", False),
    (r"(stack trace|verbose error|error message)", "verbose errors without sensitive data", False),
    (r"(outdated|vulnerable) (library|component|version|jquery)", "outdated component without a working exploit", False),
    (r"\bssl\b|\btls\b|cipher", "TLS configuration best practices", False),
]

_IMPACT_WORDS = re.compile(r"\b(read|access(ed)?|modif(y|ied)|delete[ds]?|take ?over|execute[ds]?|exfiltrat\w*|"
                           r"bypass(es|ed)?|escalat\w*|steal|leak(s|ed)?|disclos\w*|impersonat\w*|transfer|"
                           r"charge|refund|account|pii|token|session|admin|credential)\b", re.I)
_HEDGES = re.compile(r"\b(could potentially|might be possible|may be possible|theoretically|in theory|"
                     r"possibly|it is possible that|could lead to)\b", re.I)
_DESTRUCTIVE = re.compile(r"\b(drop\s+table|delete\s+from|truncate\s+table|rm\s+-rf|shutdown|format\s+c:|"
                          r":\(\)\{|fork\s*bomb|mass\s+(email|sms)|brute[- ]?forc\w+\s+\d{3,}|"
                          r"\d{4,}\s+requests)\b", re.I)
_TWO_ACCOUNTS = re.compile(r"(two|2|second|another|both)\s+(test\s+)?accounts?|account\s+[ab]\b|attacker account|"
                           r"victim account|my own|i own|controlled by me|owned by me", re.I)
_EMAIL = re.compile(r"\b[A-Za-z0-9._%+-]+@([A-Za-z0-9.-]+\.[A-Za-z]{2,})\b")
_CARD = re.compile(r"\b(?:\d[ -]?){13,19}\b")
_SAFE_DOMAINS = re.compile(r"(^|\.)(example\.(com|org|net)|example|test|invalid|localhost|wearehackerone\.com|"
                           r"bugcrowdninja\.com|intigriti\.me|yeswehack\.ninja)$", re.I)


def _luhn(num: str) -> bool:
    digits = [int(c) for c in num if c.isdigit()]
    if not 13 <= len(digits) <= 19:
        return False
    s = 0
    for i, d in enumerate(reversed(digits)):
        if i % 2:
            d *= 2
            if d > 9:
                d -= 9
        s += d
    return s % 10 == 0


@dataclass
class Check:
    name: str
    status: str            # pass | warn | fail | info
    detail: str
    points: int = 0

    def to_dict(self) -> dict:
        return self.__dict__.copy()


@dataclass
class TriageResult:
    verdict: str
    score: int
    severity: Severity
    cvss: dict | None
    checks: list[Check] = field(default_factory=list)
    fixes: list[str] = field(default_factory=list)
    vuln_class: str = ""

    def to_dict(self) -> dict:
        return {"verdict": self.verdict, "score": self.score, "severity": self.severity.value,
                "cvss": self.cvss, "class": self.vuln_class,
                "checks": [c.to_dict() for c in self.checks], "fixes": self.fixes}


def triage(doc: FindingDoc, *, scope=None, known_fingerprints: set[str] | None = None) -> TriageResult:
    checks: list[Check] = []
    fixes: list[str] = []
    killed: str = ""
    needs_chain: str = ""
    vc = kb.get(doc.vuln_class) if doc.vuln_class else None

    # 1. basics
    if not doc.title:
        checks.append(Check("title", "fail", "no title"))
        fixes.append("Add a title in the form: <bug class> in <component> allows <attacker> to <impact>.")
    elif len(doc.title) < 25:
        checks.append(Check("title", "warn", "title is very short — name the component and the impact", 2))
        fixes.append("Make the title specific: bug class + component + impact.")
    else:
        checks.append(Check("title", "pass", doc.title, 5))
    if vc:
        checks.append(Check("class", "pass", f"{vc.name} (CWE-{', CWE-'.join(map(str, vc.cwe))})", 5))
    else:
        checks.append(Check("class", "warn", f"class {doc.vuln_class or '(none)'} is not in the knowledge base", 0))
        fixes.append(f"Set class to one of: {', '.join(sorted(c.id for c in kb.all_classes()))}.")

    # 2. scope (hard gate)
    if not doc.target:
        checks.append(Check("scope", "fail", "no target URL/host in front matter"))
        fixes.append("Add target = \"https://…\" so scope can be verified.")
    elif scope is not None:
        d = scope.check(doc.target)
        if d.allowed:
            checks.append(Check("scope", "pass", d.reason, 15))
        else:
            checks.append(Check("scope", "fail", d.reason))
            killed = f"target is out of scope: {d.reason}"
    else:
        checks.append(Check("scope", "warn", "no engagement loaded — scope not verified (run inside an engagement)", 5))

    # 3. reproducibility
    steps = doc.section("steps")
    n_steps = len(re.findall(r"(?m)^\s*(\d+[.)]|[-*])\s+\S", steps))
    if n_steps >= 2:
        checks.append(Check("reproducible", "pass", f"{n_steps} numbered/bulleted steps", 15))
    elif steps:
        checks.append(Check("reproducible", "warn", "steps are present but not broken into numbered actions", 7))
        fixes.append("Write steps as a numbered list a triager can follow verbatim.")
    else:
        checks.append(Check("reproducible", "fail", "no 'Steps to reproduce' section"))
        fixes.append("Add a 'Steps to reproduce' section with exact requests, accounts and expected vs actual results.")
    evidence = doc.section("evidence") + "\n" + steps
    if re.search(r"```|^(GET|POST|PUT|PATCH|DELETE|HTTP/\d)\s", evidence, re.M) or "![" in evidence:
        checks.append(Check("evidence", "pass", "raw request/response, code or screenshot included", 10))
    else:
        checks.append(Check("evidence", "warn", "no raw HTTP request/response, code block or screenshot", 3))
        fixes.append("Include the raw HTTP request and the response excerpt that proves the bug.")

    # 4. impact
    impact = doc.section("impact")
    if not impact:
        checks.append(Check("impact", "fail", "no Impact section"))
        fixes.append("Add an Impact section: what can an attacker do, to whom, at what scale?")
    else:
        concrete = len(_IMPACT_WORDS.findall(impact))
        hedges = len(_HEDGES.findall(impact))
        if len(impact) >= 120 and concrete >= 2 and hedges <= 1:
            checks.append(Check("impact", "pass", f"concrete impact ({concrete} outcome terms)", 20))
        elif hedges >= 2 or concrete < 2:
            checks.append(Check("impact", "warn", f"impact is speculative ({hedges} hedges, {concrete} concrete outcomes)", 8))
            fixes.append("Replace 'could potentially' with what you actually demonstrated.")
        else:
            checks.append(Check("impact", "warn", "impact is short — quantify it", 12))
            fixes.append("Quantify impact: which data, how many users, what an attacker gains.")

    # 5. non-qualifying list
    hay = f"{doc.title} {doc.vuln_class} {doc.section('summary')}".lower()
    for pattern, label, kill in NON_QUALIFYING:
        if re.search(pattern, hay):
            if kill:
                killed = killed or f"commonly excluded: {label}"
                checks.append(Check("qualifies", "fail", f"matches the common exclusion '{label}'"))
            else:
                needs_chain = needs_chain or label
                checks.append(Check("qualifies", "warn", f"usually non-qualifying alone: {label}", 0))
                fixes.append(f"'{label}' is rarely rewarded alone — demonstrate a chain to real impact (see `cfb chain`).")
            break
    else:
        checks.append(Check("qualifies", "pass", "not on the common non-qualifying list", 5))

    # 6. severity / CVSS
    cvss_res = None
    claimed = Severity.parse(doc.meta.get("severity")) if doc.meta.get("severity") else None
    vector = str(doc.meta.get("cvss", "")).strip()
    if vector:
        try:
            r = score(vector)
            cvss_res = r.to_dict()
            if r.score is None:
                checks.append(Check("severity", "info", r.note, 5))
            elif claimed and claimed != r.severity:
                checks.append(Check("severity", "warn", f"claimed {claimed.value} but CVSS {r.score} = {r.severity.value}", 4))
                fixes.append(f"Align severity with the vector ({r.severity.value}) or adjust the vector.")
            else:
                checks.append(Check("severity", "pass", f"CVSS {r.score} ({r.severity.value})", 10))
            if vc and r.score is not None and not (vc.cvss_range[0] - 1.5 <= r.score <= vc.cvss_range[1] + 0.5):
                checks.append(Check("severity-sanity", "warn",
                                    f"{r.score} is unusual for {vc.name} (typical {vc.cvss_range[0]}–{vc.cvss_range[1]}) — justify it", 0))
        except CvssError as exc:
            checks.append(Check("severity", "fail", f"invalid CVSS vector: {exc}"))
            fixes.append("Fix the CVSS vector (try `cfb cvss build`).")
    elif vc and vc.default_vector:
        r = score(vc.default_vector)
        cvss_res = {**r.to_dict(), "note": "suggested from knowledge-base default — adjust to the real bug"}
        checks.append(Check("severity", "warn", f"no vector given; typical {vc.name} is {vc.default_vector} = {r.score}", 4))
        fixes.append(f"Add cvss = \"{vc.default_vector}\" and adjust each metric to what you proved.")
    else:
        checks.append(Check("severity", "warn", "no CVSS vector", 2))

    # 7. duplicates
    from findbugs.models import Finding

    fp = Finding(doc.title, str(doc.meta.get("rule_id", "manual")), Severity.INFO, doc.target, doc.vuln_class or "misc").fingerprint
    if known_fingerprints and fp in known_fingerprints:
        checks.append(Check("duplicate", "warn", "an identical finding is already in your ledger", 0))
    else:
        checks.append(Check("duplicate", "pass", "not in your ledger", 5))

    # 8. safe proof of concept
    destructive = _DESTRUCTIVE.findall(doc.raw)
    if destructive:
        checks.append(Check("safe-poc", "fail", f"proof of concept looks destructive or high-volume: {destructive[0]}"))
        fixes.append("Re-prove with a non-destructive, minimal PoC (read a constant, time delay, your own data).")
    else:
        checks.append(Check("safe-poc", "pass", "no destructive or high-volume actions described", 5))
    if vc and vc.id in ("idor", "bfla", "ato", "mass-assignment", "oauth", "csrf", "jwt"):
        if _TWO_ACCOUNTS.search(doc.raw):
            checks.append(Check("own-accounts", "pass", "uses accounts you control", 5))
        else:
            checks.append(Check("own-accounts", "warn", "say explicitly that both accounts were yours", 0))
            fixes.append("State that attacker and victim were two test accounts you own.")

    # 9. report hygiene — never leak secrets or other people's PII in a report
    leaks = scan_text(doc.raw)
    pii = [m.group(0) for m in _EMAIL.finditer(doc.raw) if not _SAFE_DOMAINS.search(m.group(1))]
    cards = [c for c in _CARD.findall(doc.raw) if _luhn(c)]
    if leaks or cards:
        what = ", ".join(sorted({m.name for m in leaks})) or "payment card numbers"
        checks.append(Check("hygiene", "fail", f"report contains unredacted secrets/PII: {what}"))
        fixes.append("Redact secrets (keep a short prefix) and personal data before submitting.")
    elif pii:
        checks.append(Check("hygiene", "warn", f"{len(pii)} real-looking email address(es) — redact if not yours", 2))
        fixes.append("Replace third-party email addresses with redacted placeholders.")
    else:
        checks.append(Check("hygiene", "pass", "no secrets or PII detected", 5))

    # 10. remediation
    if doc.section("remediation"):
        checks.append(Check("remediation", "pass", "remediation advice included", 5))
    else:
        checks.append(Check("remediation", "warn", "no remediation advice", 0))
        if vc:
            fixes.append(f"Add remediation, e.g.: {vc.remediation}")

    total = min(100, sum(c.points for c in checks))
    blockers = [c for c in checks if c.status == "fail"]
    if killed:
        verdict = "KILL"
    elif needs_chain:
        verdict = "NEEDS-CHAIN"
    elif blockers or total < 70:
        verdict = "STRENGTHEN"
    else:
        verdict = "SUBMIT"
    sev = Severity.parse(cvss_res["severity"]) if cvss_res and cvss_res.get("score") is not None else (claimed or Severity.INFO)
    if verdict == "KILL":
        sev = Severity.NONE
    return TriageResult(verdict, total, sev, cvss_res, checks, list(dict.fromkeys(fixes)), doc.vuln_class)
