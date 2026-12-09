"""CVSS scoring.

* **v3.1** — exact base-score implementation of the FIRST specification
  (https://www.first.org/cvss/v3.1/specification-document §7), including the
  spec's floating-point-safe ``Roundup`` from Appendix A.
* **v4.0** — strict vector parsing/validation for all Base metrics. v4.0 scores
  come from a large macro-vector lookup table; if the optional ``cvss``
  package is installed we use it, otherwise we validate and link the official
  calculator rather than ship an approximation.
"""

from __future__ import annotations

import math
from dataclasses import dataclass

from findbugs.models import Severity

__all__ = ["CvssError", "CvssResult", "score", "score_v31", "parse_v40", "build_v31", "explain_v31"]


class CvssError(ValueError):
    pass


# ---------------------------------------------------------------- v3.1
_V31 = {
    "AV": {"N": 0.85, "A": 0.62, "L": 0.55, "P": 0.2},
    "AC": {"L": 0.77, "H": 0.44},
    "PR": {"N": 0.85, "L": 0.62, "H": 0.27},
    "UI": {"N": 0.85, "R": 0.62},
    "S": {"U": None, "C": None},
    "C": {"H": 0.56, "L": 0.22, "N": 0.0},
    "I": {"H": 0.56, "L": 0.22, "N": 0.0},
    "A": {"H": 0.56, "L": 0.22, "N": 0.0},
}
_PR_CHANGED = {"N": 0.85, "L": 0.68, "H": 0.5}
_V31_ORDER = ["AV", "AC", "PR", "UI", "S", "C", "I", "A"]

_V31_NAMES = {
    "AV": ("Attack Vector", {"N": "Network", "A": "Adjacent", "L": "Local", "P": "Physical"}),
    "AC": ("Attack Complexity", {"L": "Low", "H": "High"}),
    "PR": ("Privileges Required", {"N": "None", "L": "Low", "H": "High"}),
    "UI": ("User Interaction", {"N": "None", "R": "Required"}),
    "S": ("Scope", {"U": "Unchanged", "C": "Changed"}),
    "C": ("Confidentiality", {"H": "High", "L": "Low", "N": "None"}),
    "I": ("Integrity", {"H": "High", "L": "Low", "N": "None"}),
    "A": ("Availability", {"H": "High", "L": "Low", "N": "None"}),
}


def _roundup(x: float) -> float:
    """CVSS v3.1 Appendix A Roundup: smallest 1-decimal number >= x, float-safe."""
    i = round(x * 100000)
    if i % 10000 == 0:
        return i / 100000.0
    return (math.floor(i / 10000) + 1) / 10.0


@dataclass(frozen=True)
class CvssResult:
    version: str
    vector: str
    score: float | None
    severity: Severity
    impact: float | None = None
    exploitability: float | None = None
    note: str = ""

    def to_dict(self) -> dict:
        return {"version": self.version, "vector": self.vector, "score": self.score,
                "severity": self.severity.value, "impact": self.impact,
                "exploitability": self.exploitability, "note": self.note}


def _parse_v31(vector: str) -> dict[str, str]:
    v = vector.strip()
    if not v.startswith("CVSS:3.1/") and not v.startswith("CVSS:3.0/"):
        raise CvssError("v3 vectors must start with 'CVSS:3.1/' (or 'CVSS:3.0/')")
    metrics: dict[str, str] = {}
    for part in v.split("/")[1:]:
        if ":" not in part:
            raise CvssError(f"malformed metric {part!r}")
        k, val = part.split(":", 1)
        if k in metrics:
            raise CvssError(f"duplicate metric {k}")
        metrics[k] = val
    for k in _V31_ORDER:
        if k not in metrics:
            raise CvssError(f"missing base metric {k}")
        if metrics[k] not in _V31[k]:
            raise CvssError(f"invalid value {metrics[k]!r} for {k}; expected one of {sorted(_V31[k])}")
    return metrics


def score_v31(vector: str) -> CvssResult:
    m = _parse_v31(vector)
    changed = m["S"] == "C"
    iss = 1 - (1 - _V31["C"][m["C"]]) * (1 - _V31["I"][m["I"]]) * (1 - _V31["A"][m["A"]])
    if changed:
        impact = 7.52 * (iss - 0.029) - 3.25 * (iss - 0.02) ** 15
    else:
        impact = 6.42 * iss
    pr = (_PR_CHANGED if changed else _V31["PR"])[m["PR"]]
    exploit = 8.22 * _V31["AV"][m["AV"]] * _V31["AC"][m["AC"]] * pr * _V31["UI"][m["UI"]]
    if impact <= 0:
        base = 0.0
    elif changed:
        base = _roundup(min(1.08 * (impact + exploit), 10))
    else:
        base = _roundup(min(impact + exploit, 10))
    canonical = "CVSS:3.1/" + "/".join(f"{k}:{m[k]}" for k in _V31_ORDER)
    return CvssResult("3.1", canonical, base, Severity.from_score(base),
                      round(impact, 2) if impact > 0 else 0.0, round(exploit, 2))


def build_v31(av="N", ac="L", pr="N", ui="N", s="U", c="N", i="N", a="N") -> str:
    vec = f"CVSS:3.1/AV:{av}/AC:{ac}/PR:{pr}/UI:{ui}/S:{s}/C:{c}/I:{i}/A:{a}"
    _parse_v31(vec)
    return vec


def explain_v31(vector: str) -> list[str]:
    m = _parse_v31(vector)
    return [f"{_V31_NAMES[k][0]:<20} {m[k]}  ({_V31_NAMES[k][1][m[k]]})" for k in _V31_ORDER]


# ---------------------------------------------------------------- v4.0
_V40_BASE = {
    "AV": "NALP", "AC": "LH", "AT": "NP", "PR": "NLH", "UI": "NPA",
    "VC": "HLN", "VI": "HLN", "VA": "HLN", "SC": "HLN", "SI": "HLN", "SA": "HLN",
}
_V40_OPTIONAL = {
    "E": "XAPU",
    "CR": "XHML", "IR": "XHML", "AR": "XHML",
    "MAV": "XNALP", "MAC": "XLH", "MAT": "XNP", "MPR": "XNLH", "MUI": "XNPA",
    "MVC": "XHLN", "MVI": "XHLN", "MVA": "XHLN", "MSC": "XHLN", "MSI": "XSHLN", "MSA": "XSHLN",
    "S": "XNP", "AU": "XNY", "R": "XAUI", "V": "XDC", "RE": "XLMH", "U": ["X", "Clear", "Green", "Amber", "Red"],
}


def parse_v40(vector: str) -> dict[str, str]:
    v = vector.strip()
    if not v.startswith("CVSS:4.0/"):
        raise CvssError("v4 vectors must start with 'CVSS:4.0/'")
    metrics: dict[str, str] = {}
    for part in v.split("/")[1:]:
        if ":" not in part:
            raise CvssError(f"malformed metric {part!r}")
        k, val = part.split(":", 1)
        if k in metrics:
            raise CvssError(f"duplicate metric {k}")
        allowed = _V40_BASE.get(k) or _V40_OPTIONAL.get(k)
        if allowed is None:
            raise CvssError(f"unknown v4.0 metric {k}")
        if val not in allowed:
            raise CvssError(f"invalid value {val!r} for {k}")
        metrics[k] = val
    missing = [k for k in _V40_BASE if k not in metrics]
    if missing:
        raise CvssError(f"missing v4.0 base metric(s): {', '.join(missing)}")
    return metrics


def score_v40(vector: str) -> CvssResult:
    parse_v40(vector)
    try:
        from cvss import CVSS4  # type: ignore[import-not-found]

        c = CVSS4(vector)
        s = float(c.base_score)
        return CvssResult("4.0", vector, s, Severity.from_score(s), note="scored with the 'cvss' package")
    except ImportError:
        return CvssResult("4.0", vector, None, Severity.INFO,
                          note="vector is valid; install the optional 'cvss' package (pip install cvss) to score v4.0, "
                               "or use https://www.first.org/cvss/calculator/4.0")


def score(vector: str) -> CvssResult:
    v = vector.strip()
    if v.startswith("CVSS:4.0/"):
        return score_v40(v)
    return score_v31(v)
