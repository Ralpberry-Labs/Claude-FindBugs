"""Engagement authorisation and rules-of-engagement guardrails.

Nothing in Claude-FindBugs touches the network without an ``Engagement``: a
small TOML record that names *who authorised the test*, *what is in scope*,
*when* testing is allowed, and *how hard* you may hit the target. This mirrors
the pre-engagement phase every professional methodology starts with
(NIST SP 800-115 §§ 2–3; PTES "Pre-engagement Interactions").

Example ``engagement.toml``::

    name          = "acme-bbp"
    platform      = "hackerone"            # hackerone|bugcrowd|intigriti|yeswehack|immunefi|private|lab
    program_url   = "https://hackerone.com/acme"
    authorization = "Public bug bounty program policy, accessed 2026-12-09"
    scope_file    = "scope.txt"
    window_start  = "2026-12-01"
    window_end    = "2027-01-31"
    max_rps       = 5                      # hard ceiling, requests/second
    identify      = "X-Bug-Bounty: my-handle"   # header many programs require
    forbidden     = ["social-engineering", "physical"]
"""

from __future__ import annotations

import datetime as _dt
import threading
import time
import tomllib
from dataclasses import dataclass, field
from pathlib import Path

from findbugs.scope import Scope, ScopeError

__all__ = ["Engagement", "AuthzError", "RateLimiter", "ALWAYS_FORBIDDEN", "TECHNIQUES"]


class AuthzError(PermissionError):
    """Raised when an action is not authorised by the engagement."""


# Techniques no engagement can enable. These are out of bounds for a
# bug-hunting copilot regardless of what a config file says.
ALWAYS_FORBIDDEN: dict[str, str] = {
    "dos": "denial of service / resource exhaustion",
    "destructive": "deleting or corrupting data",
    "mass-scan": "internet-wide or untargeted scanning",
    "persistence": "planting backdoors or persistence",
    "data-exfiltration": "taking more data than a minimal proof of concept needs",
    "spam": "bulk messaging or notification abuse",
    "evasion": "evading the defender's detection or logging",
}

# Techniques an engagement may allow or forbid.
TECHNIQUES: dict[str, str] = {
    "passive-recon": "certificate transparency, DNS, public archives",
    "active-recon": "probing live hosts, fingerprinting, crawling",
    "fuzzing": "parameter/content discovery at the engagement rate limit",
    "authenticated": "testing with accounts you own",
    "exploitation": "minimal, non-destructive proof of concept",
    "social-engineering": "phishing or pretexting people",
    "physical": "on-site testing",
}

_DEFAULT_FORBIDDEN = {"social-engineering", "physical"}

PLATFORMS = {"hackerone", "bugcrowd", "intigriti", "yeswehack", "immunefi", "private", "lab", "vdp"}


@dataclass
class Engagement:
    name: str
    platform: str
    authorization: str
    scope: Scope
    program_url: str = ""
    window_start: _dt.date | None = None
    window_end: _dt.date | None = None
    max_rps: float = 5.0
    identify: str = ""
    forbidden: set[str] = field(default_factory=lambda: set(_DEFAULT_FORBIDDEN))
    root: Path = field(default_factory=Path.cwd)

    # ------------------------------------------------------------------
    @classmethod
    def load(cls, path: str | Path) -> "Engagement":
        p = Path(path)
        if p.is_dir():
            p = p / "engagement.toml"
        if not p.is_file():
            raise AuthzError(
                f"no engagement file at {p}. Run `cfb init` to create one — "
                "Claude-FindBugs will not touch the network without a written authorisation record."
            )
        try:
            data = tomllib.loads(p.read_text(encoding="utf-8-sig"))
        except tomllib.TOMLDecodeError as exc:
            raise AuthzError(f"invalid engagement file {p}: {exc}") from exc
        return cls.from_dict(data, p.parent)

    @classmethod
    def from_dict(cls, data: dict, root: Path | None = None) -> "Engagement":
        root = root or Path.cwd()
        missing = [k for k in ("name", "platform", "authorization") if not str(data.get(k, "")).strip()]
        if missing:
            raise AuthzError(f"engagement is missing required field(s): {', '.join(missing)}")
        platform = str(data["platform"]).lower()
        if platform not in PLATFORMS:
            raise AuthzError(f"unknown platform {platform!r}; expected one of {sorted(PLATFORMS)}")
        scope_file = data.get("scope_file", "scope.txt")
        try:
            scope = Scope.load(root / scope_file)
        except ScopeError as exc:
            raise AuthzError(f"scope problem: {exc}") from exc
        rps = float(data.get("max_rps", 5))
        if not 0 < rps <= 50:
            raise AuthzError("max_rps must be between 0 and 50 — this is a bug-hunting tool, not a load tester")
        forbidden = set(data.get("forbidden", _DEFAULT_FORBIDDEN))
        unknown = forbidden - set(TECHNIQUES) - set(ALWAYS_FORBIDDEN)
        if unknown:
            raise AuthzError(f"unknown technique(s) in forbidden: {sorted(unknown)}")
        return cls(
            name=str(data["name"]),
            platform=platform,
            authorization=str(data["authorization"]),
            scope=scope,
            program_url=str(data.get("program_url", "")),
            window_start=_date(data.get("window_start")),
            window_end=_date(data.get("window_end")),
            max_rps=rps,
            identify=str(data.get("identify", "")),
            forbidden=forbidden,
            root=root,
        )

    # ------------------------------------------------------------------
    def require(self, technique: str, *, today: _dt.date | None = None) -> None:
        """Raise AuthzError unless ``technique`` is allowed right now."""
        if technique in ALWAYS_FORBIDDEN:
            raise AuthzError(f"'{technique}' ({ALWAYS_FORBIDDEN[technique]}) is never permitted by Claude-FindBugs")
        if technique not in TECHNIQUES:
            raise AuthzError(f"unknown technique {technique!r}")
        if technique in self.forbidden:
            raise AuthzError(f"'{technique}' is forbidden by engagement '{self.name}'")
        today = today or _dt.date.today()
        if self.window_start and today < self.window_start:
            raise AuthzError(f"testing window for '{self.name}' opens {self.window_start}")
        if self.window_end and today > self.window_end:
            raise AuthzError(f"testing window for '{self.name}' closed {self.window_end}")

    def allows(self, technique: str) -> bool:
        try:
            self.require(technique)
            return True
        except AuthzError:
            return False

    def summary(self) -> list[str]:
        win = f"{self.window_start or '—'} → {self.window_end or '—'}"
        allowed = [t for t in TECHNIQUES if self.allows(t)]
        return [
            f"engagement   {self.name}  ({self.platform})",
            f"authorised   {self.authorization}",
            f"program      {self.program_url or '—'}",
            f"window       {win}",
            f"rate limit   {self.max_rps:g} req/s",
            f"scope        {len(self.scope.includes)} include · {len(self.scope.excludes)} exclude rules",
            f"allowed      {', '.join(allowed) or 'nothing'}",
        ]


def _date(v: object) -> _dt.date | None:
    if v in (None, ""):
        return None
    if isinstance(v, _dt.datetime):
        return v.date()
    if isinstance(v, _dt.date):
        return v
    try:
        return _dt.date.fromisoformat(str(v))
    except ValueError as exc:
        raise AuthzError(f"bad date {v!r} (use YYYY-MM-DD)") from exc


class RateLimiter:
    """Thread-safe token bucket. ``acquire()`` blocks until a token is free."""

    def __init__(self, rate: float, burst: int | None = None) -> None:
        if rate <= 0:
            raise ValueError("rate must be positive")
        self.rate = rate
        self.capacity = float(burst if burst is not None else max(1, int(rate)))
        self.tokens = self.capacity
        self.updated = time.monotonic()
        self._lock = threading.Lock()

    def acquire(self) -> None:
        while True:
            with self._lock:
                now = time.monotonic()
                self.tokens = min(self.capacity, self.tokens + (now - self.updated) * self.rate)
                self.updated = now
                if self.tokens >= 1:
                    self.tokens -= 1
                    return
                wait = (1 - self.tokens) / self.rate
            time.sleep(wait)


ENGAGEMENT_TEMPLATE = """\
# Claude-FindBugs engagement record.
# Nothing touches the network until this file names who authorised the test.

name          = "{name}"
platform      = "{platform}"        # hackerone|bugcrowd|intigriti|yeswehack|immunefi|vdp|private|lab
program_url   = ""
authorization = ""                  # REQUIRED: e.g. "Public BBP policy, read 2026-12-09" or "Signed ROE #42"
scope_file    = "scope.txt"
window_start  = ""                  # YYYY-MM-DD (optional)
window_end    = ""
max_rps       = 5                   # hard ceiling (<= 50)
identify      = ""                  # e.g. "X-Bug-Bounty: your-handle" if the program asks for it
forbidden     = ["social-engineering", "physical"]
"""

SCOPE_TEMPLATE = """\
# Scope rules — one per line. Exclusions (-) always win. Anything unlisted is OUT.
#   + example.com            apex only
#   + *.example.com          subdomains (any depth), not the apex
#   + api.example.com:8443   one port
#   + https://app.example.com/api/   scheme + host + path prefix
#   + 203.0.113.0/24         CIDR
#   - admin.example.com      exclusion
"""
