"""Fail-closed scope engine.

Scope is the single most important safety property of any offensive-security
tool: testing an asset you are not authorised to test is, at best, a wasted
report and, at worst, a crime. This module therefore follows three rules:

1. **Fail closed.** No rules, an unparseable target, or an unparseable rule all
   mean *deny*. A rule file that fails to parse refuses to load at all — it is
   never silently skipped.
2. **Exclusions win.** If any ``-`` rule matches, the target is out of scope,
   no matter how many ``+`` rules also match.
3. **Explain everything.** Every decision carries an audit trail naming the rule
   that decided it, so a human can verify the call in seconds.

Rule syntax (one per line; ``#`` starts a comment)::

    + example.com                 exact host (apex only)
    + *.example.com               any subdomain, any depth (NOT the apex)
    + api.example.com:8443        host restricted to one port
    + https://app.example.com/api/   scheme + host + path prefix
    + 203.0.113.0/24              IPv4 / IPv6 CIDR
    + 2001:db8::/32
    - admin.example.com           exclusion (always wins)
    - *.corp.example.com

Hostnames are normalised (lower-case, trailing dot stripped, IDNA-encoded), and
IPv6 literals are canonicalised, so ``Bücher.example`` and
``xn--bcher-kva.example`` are the same asset.
"""

from __future__ import annotations

import ipaddress
import re
import tomllib
from dataclasses import dataclass, field
from pathlib import Path
from urllib.parse import urlsplit

__all__ = ["ScopeError", "Rule", "Decision", "Scope", "normalize_host", "parse_target"]


class ScopeError(ValueError):
    """Raised when a scope rule or file cannot be parsed. Never swallowed."""


_HOST_LABEL = re.compile(r"^(?!-)[a-z0-9-]{1,63}(?<!-)$")


def normalize_host(host: str) -> str:
    """Canonicalise a hostname or IP literal for comparison.

    Raises ScopeError for anything that is not a valid host.
    """
    h = (host or "").strip()
    if h.startswith("[") and h.endswith("]"):
        h = h[1:-1]
    if not h:
        raise ScopeError("empty host")
    # IP literal?
    try:
        return str(ipaddress.ip_address(h.split("%", 1)[0]))
    except ValueError:
        pass
    h = h.rstrip(".").lower()
    if "\\" in h or "/" in h or "@" in h or " " in h:
        raise ScopeError(f"illegal characters in host: {host!r}")
    try:
        h = h.encode("idna").decode("ascii")
    except UnicodeError as exc:
        raise ScopeError(f"invalid internationalised host {host!r}: {exc}") from exc
    labels = h.split(".")
    for lab in labels:
        if lab == "*":
            continue
        if not _HOST_LABEL.match(lab):
            raise ScopeError(f"invalid host label {lab!r} in {host!r}")
    return h


@dataclass(frozen=True)
class Target:
    """A parsed test target."""

    scheme: str
    host: str
    port: int | None
    path: str
    ip: ipaddress.IPv4Address | ipaddress.IPv6Address | None

    @property
    def display(self) -> str:
        host = f"[{self.host}]" if self.ip and self.ip.version == 6 else self.host
        port = f":{self.port}" if self.port else ""
        scheme = f"{self.scheme}://" if self.scheme else ""
        return f"{scheme}{host}{port}{self.path}"


_DEFAULT_PORTS = {"http": 80, "https": 443, "ws": 80, "wss": 443}


def parse_target(raw: str) -> Target:
    """Parse a URL, ``host``, ``host:port``, or IP literal into a Target."""
    s = (raw or "").strip()
    if not s:
        raise ScopeError("empty target")
    if "://" not in s:
        # bare IPv6 without brackets?
        try:
            ip = ipaddress.ip_address(s)
            return Target("", str(ip), None, "", ip)
        except ValueError:
            pass
        s = "//" + s
    try:
        parts = urlsplit(s)
        port = parts.port
    except ValueError as exc:
        raise ScopeError(f"unparseable target {raw!r}: {exc}") from exc
    if parts.username or parts.password:
        # user@host tricks are a classic scope-confusion vector; refuse.
        raise ScopeError(f"credentials/userinfo in target are not allowed: {raw!r}")
    if not parts.hostname:
        raise ScopeError(f"no host in target {raw!r}")
    host = normalize_host(parts.hostname)
    try:
        ip = ipaddress.ip_address(host)
    except ValueError:
        ip = None
    scheme = (parts.scheme or "").lower()
    if port is None and scheme in _DEFAULT_PORTS:
        port = _DEFAULT_PORTS[scheme]
    return Target(scheme, host, port, parts.path or "", ip)


@dataclass(frozen=True)
class Rule:
    include: bool
    raw: str
    kind: str                       # host | wildcard | cidr | url
    host: str = ""
    port: int | None = None
    scheme: str = ""
    path: str = ""
    network: ipaddress.IPv4Network | ipaddress.IPv6Network | None = None
    line: int = 0
    note: str = ""

    def matches(self, t: Target) -> bool:
        if self.kind == "cidr":
            return t.ip is not None and self.network is not None and t.ip in self.network
        if self.port is not None and t.port is not None and t.port != self.port:
            return False
        if self.port is not None and t.port is None:
            # rule pins a port but target doesn't say — can't prove it, so no match
            return False
        if self.scheme and t.scheme and t.scheme != self.scheme:
            return False
        if self.path:
            tp = t.path or "/"
            if not _path_within(tp, self.path):
                return False
        if self.kind == "wildcard":
            suffix = self.host  # stored without the "*."
            return t.host.endswith("." + suffix) and t.host != suffix
        if self.kind in ("host", "url"):
            if t.ip is not None and self.host:
                try:
                    return ipaddress.ip_address(self.host) == t.ip
                except ValueError:
                    return False
            return t.host == self.host
        return False


def _path_within(path: str, prefix: str) -> bool:
    """Segment-aware path prefix check: /api matches /api and /api/x, not /apiary."""
    from posixpath import normpath

    p = normpath("/" + path.lstrip("/"))
    pre = normpath("/" + prefix.lstrip("/"))
    if pre == "/":
        return True
    return p == pre or p.startswith(pre.rstrip("/") + "/")


@dataclass
class Decision:
    allowed: bool
    target: str
    reason: str
    rule: Rule | None = None
    trail: list[str] = field(default_factory=list)

    def to_dict(self) -> dict:
        return {
            "allowed": self.allowed,
            "target": self.target,
            "reason": self.reason,
            "rule": self.rule.raw if self.rule else None,
            "rule_line": self.rule.line if self.rule else None,
            "trail": self.trail,
        }


def _parse_rule(text: str, line: int = 0) -> Rule:
    note = ""
    if "#" in text:
        text, note = text.split("#", 1)
        note = note.strip()
    s = text.strip()
    if not s:
        raise ScopeError(f"line {line}: empty rule")
    if s[0] not in "+-":
        raise ScopeError(f"line {line}: rule must start with '+' (include) or '-' (exclude): {s!r}")
    include = s[0] == "+"
    body = s[1:].strip()
    if not body:
        raise ScopeError(f"line {line}: rule has no target")
    raw = s
    # CIDR?
    if "/" in body and "://" not in body:
        try:
            net = ipaddress.ip_network(body, strict=False)
            return Rule(include, raw, "cidr", network=net, line=line, note=note)
        except ValueError:
            pass
    if body.startswith("*."):
        host = normalize_host(body[2:])
        if "*" in host:
            raise ScopeError(f"line {line}: only a single leading '*.' wildcard is supported: {body!r}")
        return Rule(include, raw, "wildcard", host=host, line=line, note=note)
    if "*" in body:
        raise ScopeError(f"line {line}: wildcard must be a leading '*.' label: {body!r}")
    t = parse_target(body)
    kind = "url" if ("://" in body or t.path) else "host"
    # Pin a port only if the user wrote one; a scheme's default port must not.
    authority = body.split("://", 1)[-1].split("/", 1)[0]
    authority = authority.rsplit("]", 1)[-1]  # drop any [ipv6] part
    explicit_port = t.port if re.search(r":\d+$", authority) else None
    return Rule(include, raw, kind, host=t.host, port=explicit_port,
                scheme=t.scheme if "://" in body else "", path=t.path, line=line, note=note)


class Scope:
    """A set of include/exclude rules with fail-closed evaluation."""

    def __init__(self, rules: list[Rule] | None = None, name: str = "scope") -> None:
        self.rules: list[Rule] = list(rules or [])
        self.name = name

    # ---- construction -------------------------------------------------
    @classmethod
    def from_text(cls, text: str, name: str = "scope") -> "Scope":
        rules: list[Rule] = []
        for i, line in enumerate(text.splitlines(), 1):
            stripped = line.strip()
            # markdown-friendly: allow list bullets and skip headings/prose
            if stripped.startswith(("* +", "* -", "- +", "- -")):
                stripped = stripped[2:].strip()
            if not stripped or stripped.startswith("#"):
                continue
            if stripped[0] not in "+-":
                # prose line in a scope.md — ignore, but never treat as a rule
                continue
            rules.append(_parse_rule(stripped, i))
        return cls(rules, name)

    @classmethod
    def from_toml(cls, text: str, name: str = "scope") -> "Scope":
        try:
            data = tomllib.loads(text)
        except tomllib.TOMLDecodeError as exc:
            raise ScopeError(f"invalid TOML scope: {exc}") from exc
        rules: list[Rule] = []
        for i, item in enumerate(data.get("in_scope", []), 1):
            rules.append(_parse_rule("+ " + str(item), i))
        for i, item in enumerate(data.get("out_of_scope", []), 1):
            rules.append(_parse_rule("- " + str(item), 1000 + i))
        return cls(rules, data.get("name", name))

    @classmethod
    def load(cls, path: str | Path) -> "Scope":
        p = Path(path)
        if not p.is_file():
            raise ScopeError(f"scope file not found: {p}")
        text = p.read_text(encoding="utf-8-sig")
        if p.suffix == ".toml":
            return cls.from_toml(text, p.stem)
        return cls.from_text(text, p.stem)

    # ---- evaluation ---------------------------------------------------
    @property
    def includes(self) -> list[Rule]:
        return [r for r in self.rules if r.include]

    @property
    def excludes(self) -> list[Rule]:
        return [r for r in self.rules if not r.include]

    def check(self, raw_target: str) -> Decision:
        trail: list[str] = []
        if not self.includes:
            return Decision(False, raw_target, "no include rules — scope is empty, failing closed", trail=trail)
        try:
            t = parse_target(raw_target)
        except ScopeError as exc:
            return Decision(False, raw_target, f"unparseable target, failing closed: {exc}", trail=trail)
        trail.append(f"parsed → scheme={t.scheme or '-'} host={t.host} port={t.port or '-'} path={t.path or '-'}")
        for r in self.excludes:
            if r.matches(t):
                trail.append(f"EXCLUDE matched line {r.line}: {r.raw}")
                return Decision(False, t.display, f"explicitly out of scope ({r.raw})", r, trail)
        trail.append(f"no exclusion matched ({len(self.excludes)} checked)")
        for r in self.includes:
            if r.matches(t):
                trail.append(f"INCLUDE matched line {r.line}: {r.raw}")
                return Decision(True, t.display, f"in scope ({r.raw})", r, trail)
        trail.append(f"no include matched ({len(self.includes)} checked)")
        return Decision(False, t.display, "not covered by any include rule — failing closed", trail=trail)

    def allowed(self, target: str) -> bool:
        return self.check(target).allowed

    def filter(self, targets: list[str]) -> tuple[list[str], list[Decision]]:
        """Split targets into allowed list + rejected decisions."""
        keep, drop = [], []
        for tg in targets:
            d = self.check(tg)
            (keep if d.allowed else drop).append(tg if d.allowed else d)
        return keep, drop

    def roots(self) -> list[str]:
        """Apex domains worth enumerating (from include rules)."""
        out = []
        for r in self.includes:
            if r.kind in ("wildcard", "host", "url") and r.host:
                try:
                    ipaddress.ip_address(r.host)
                    continue
                except ValueError:
                    out.append(r.host)
        return sorted(set(out))

    def lint(self) -> list[str]:
        """Human warnings about likely-mistaken rules."""
        warns = []
        inc_hosts = {r.host for r in self.includes if r.kind == "host"}
        for r in self.includes:
            if r.kind == "wildcard" and r.host not in inc_hosts:
                warns.append(f"line {r.line}: '{r.raw}' covers subdomains only — add '+ {r.host}' if the apex is in scope too")
            if r.kind == "cidr" and r.network is not None and r.network.num_addresses > 65536:
                warns.append(f"line {r.line}: '{r.raw}' spans {r.network.num_addresses:,} addresses — confirm this is really authorised")
        for r in self.excludes:
            if not any(i.matches(_probe_target(r)) for i in self.includes if _probe_target(r)):
                warns.append(f"line {r.line}: exclusion '{r.raw}' does not overlap any include (harmless, but maybe a typo)")
        return warns


def _probe_target(r: Rule) -> Target | None:
    if r.kind == "cidr" and r.network is not None:
        ip = r.network.network_address
        return Target("", str(ip), None, "", ip)
    if r.kind == "wildcard":
        return Target("", "probe." + r.host, None, "", None)
    if r.host:
        try:
            ip = ipaddress.ip_address(r.host)
        except ValueError:
            ip = None
        return Target(r.scheme, r.host, r.port, r.path, ip)
    return None
