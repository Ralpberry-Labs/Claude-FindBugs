"""Core data models shared across the engine.

Everything serialises to plain JSON so manifests, ledgers and findings can be
diffed, committed, and handed between tools (or to an LLM) without surprises.
"""

from __future__ import annotations

import dataclasses
import enum
import hashlib
import json
from dataclasses import dataclass, field
from typing import Any


class Severity(str, enum.Enum):
    """Qualitative severity, aligned with the CVSS rating scale."""

    NONE = "none"
    INFO = "info"
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    CRITICAL = "critical"

    @property
    def rank(self) -> int:
        return _SEV_ORDER.index(self)

    @classmethod
    def from_score(cls, score: float) -> "Severity":
        """Map a 0.0–10.0 CVSS score to its qualitative band."""
        if score <= 0.0:
            return cls.NONE
        if score < 4.0:
            return cls.LOW
        if score < 7.0:
            return cls.MEDIUM
        if score < 9.0:
            return cls.HIGH
        return cls.CRITICAL

    @classmethod
    def parse(cls, value: "str | Severity | None") -> "Severity":
        if isinstance(value, Severity):
            return value
        if not value:
            return cls.INFO
        v = str(value).strip().lower()
        aliases = {"crit": "critical", "p1": "critical", "p2": "high", "p3": "medium",
                   "p4": "low", "p5": "info", "informational": "info", "moderate": "medium"}
        v = aliases.get(v, v)
        try:
            return cls(v)
        except ValueError:
            return cls.INFO


_SEV_ORDER = [Severity.NONE, Severity.INFO, Severity.LOW, Severity.MEDIUM,
              Severity.HIGH, Severity.CRITICAL]


class Confidence(str, enum.Enum):
    """How sure a detector is. Passive signals are rarely 'confirmed'."""

    TENTATIVE = "tentative"
    FIRM = "firm"
    CONFIRMED = "confirmed"


@dataclass
class Evidence:
    """A single observation backing a finding. Kept small and redactable."""

    kind: str                      # header | body | status | dns | tls | note
    detail: str
    location: str = ""

    def to_dict(self) -> dict[str, Any]:
        return dataclasses.asdict(self)


@dataclass
class Finding:
    """A potential or confirmed security issue.

    ``fingerprint`` is a stable hash of the identifying fields so the same
    issue found twice (or across runs) de-duplicates cleanly.
    """

    title: str
    rule_id: str
    severity: Severity
    target: str
    vuln_class: str = "misc"
    confidence: Confidence = Confidence.TENTATIVE
    cwe: list[int] = field(default_factory=list)
    description: str = ""
    remediation: str = ""
    references: list[str] = field(default_factory=list)
    evidence: list[Evidence] = field(default_factory=list)
    cvss_vector: str = ""
    tags: list[str] = field(default_factory=list)

    @property
    def fingerprint(self) -> str:
        raw = f"{self.rule_id}|{self.target}|{self.vuln_class}".lower()
        return hashlib.sha256(raw.encode()).hexdigest()[:16]

    def to_dict(self) -> dict[str, Any]:
        d = dataclasses.asdict(self)
        d["severity"] = self.severity.value
        d["confidence"] = self.confidence.value
        d["fingerprint"] = self.fingerprint
        return d

    @classmethod
    def from_dict(cls, d: dict[str, Any]) -> "Finding":
        ev = [Evidence(**e) for e in d.get("evidence", [])]
        return cls(
            title=d["title"],
            rule_id=d.get("rule_id", "manual"),
            severity=Severity.parse(d.get("severity")),
            target=d.get("target", ""),
            vuln_class=d.get("vuln_class", "misc"),
            confidence=Confidence(d.get("confidence", "tentative")),
            cwe=list(d.get("cwe", [])),
            description=d.get("description", ""),
            remediation=d.get("remediation", ""),
            references=list(d.get("references", [])),
            evidence=ev,
            cvss_vector=d.get("cvss_vector", ""),
            tags=list(d.get("tags", [])),
        )


def dump_json(obj: Any, *, indent: int = 2) -> str:
    """JSON-encode dataclasses/enums deterministically (sorted keys)."""

    def default(o: Any) -> Any:
        if dataclasses.is_dataclass(o):
            return o.to_dict() if hasattr(o, "to_dict") else dataclasses.asdict(o)
        if isinstance(o, enum.Enum):
            return o.value
        if isinstance(o, set):
            return sorted(o)
        raise TypeError(f"not serialisable: {type(o).__name__}")

    return json.dumps(obj, default=default, indent=indent, sort_keys=True, ensure_ascii=False)
