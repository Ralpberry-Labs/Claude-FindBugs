"""Turn a program's published scope text into scope rules — conservatively.

Paste the scope section of a HackerOne / Bugcrowd / Intigriti / YesWeHack
program page and get ``+``/``-`` rules back. Anything that is not clearly a
web asset (mobile app IDs, source repositories, "any asset owned by…",
hardware) is listed for manual review and **never** turned into a rule:
importing scope must not be able to widen it.
"""

from __future__ import annotations

import ipaddress
import re
from dataclasses import dataclass, field

from findbugs.scope import ScopeError, _parse_rule

_OUT_HEAD = re.compile(r"(out[- ]of[- ]scope|not in scope|exclusions?|excluded|non[- ]qualifying|ineligible)", re.I)
_IN_HEAD = re.compile(r"(in[- ]scope|scope|targets?|assets?|eligible)\b", re.I)
_TOKEN = re.compile(
    r"(?P<url>https?://[^\s,;)\]>\"'`]+)"
    r"|(?P<cidr>\b\d{1,3}(?:\.\d{1,3}){3}/\d{1,2}\b)"
    r"|(?P<ip>\b\d{1,3}(?:\.\d{1,3}){3}\b)"
    r"|(?P<host>(?:\*\.)?(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,24}(?::\d{2,5})?)",
    re.I,
)
_MOBILE_ID = re.compile(r"^(com|org|net|io|app|co)\.[a-z0-9_]+(\.[a-z0-9_]+)+$", re.I)
_AMBIGUOUS_HINT = re.compile(r"(any (asset|domain|subdomain)|owned by|acquisitions?|play\.google|apps\.apple|"
                             r"github\.com/|gitlab\.com/|executable|hardware|firmware|smart contract|"
                             r"testflight|chrome web store)", re.I)
_FILE_EXT = re.compile(r"\.(js|png|jpg|jpeg|gif|svg|css|pdf|zip|json|xml|html?|txt|md|exe|apk|ipa)$", re.I)


@dataclass
class ImportResult:
    rules: list[str] = field(default_factory=list)
    review: list[str] = field(default_factory=list)

    def text(self) -> str:
        out = ["# Imported by `cfb scope import` — review every line before testing.", ""]
        out += self.rules
        if self.review:
            out += ["", "# NEEDS MANUAL REVIEW (not imported as rules):"]
            out += [f"#   {r}" for r in self.review]
        return "\n".join(out) + "\n"


def import_scope(text: str) -> ImportResult:
    res = ImportResult()
    mode = "+"
    seen: set[str] = set()
    for raw_line in text.splitlines():
        # strip markdown bullets/headings/numbering — but never a '*.' wildcard
        line = re.sub(r"^\s*(?:#+\s*|>\s*|[-*•]\s+|\d+[.)]\s+)", "", raw_line).strip()
        if not line:
            continue
        # Ambiguous asset descriptions are checked FIRST so they can never be
        # mistaken for a heading (which could flip exclusion mode to inclusion).
        if _AMBIGUOUS_HINT.search(line):
            res.review.append(line[:160])
            continue
        # headings switch mode: short, token-free lines that START with a scope word
        if len(line) <= 40 and not _TOKEN.search(line.replace("*", "")):
            if _OUT_HEAD.match(line) or re.match(r"^(out|not)\b", line, re.I):
                mode = "-"
                continue
            if _IN_HEAD.match(line):
                mode = "+"
                continue
            res.review.append(f"{line[:160]}  (unrecognised line)")
            continue
        line_mode = "-" if _OUT_HEAD.search(line) and _TOKEN.search(line) else mode
        for m in _TOKEN.finditer(line):
            tok = m.group(0).rstrip(".:/")
            if m.group("host"):
                h = tok.lower()
                if _MOBILE_ID.match(h) or _FILE_EXT.search(h.split(":")[0]):
                    res.review.append(f"{tok}  (looks like an app id or filename, not a host)")
                    continue
            if m.group("ip"):
                try:
                    ipaddress.ip_address(tok)
                except ValueError:
                    continue
            rule = f"{line_mode} {tok}"
            if rule in seen:
                continue
            try:
                _parse_rule(rule)
            except ScopeError as exc:
                res.review.append(f"{tok}  ({exc})")
                continue
            seen.add(rule)
            res.rules.append(rule)
            # a bare wildcard usually also means the apex — but never assume; flag it
            if line_mode == "+" and tok.startswith("*."):
                apex = tok[2:]
                if f"+ {apex}" not in seen:
                    res.review.append(f"{apex}  (apex not listed explicitly — add '+ {apex}' only if the program says so)")
    # exclusions first, for readability
    res.rules.sort(key=lambda r: (r[0] != "-", r))
    return res
