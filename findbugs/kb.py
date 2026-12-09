"""The knowledge base: one structured record per vulnerability class.

This is the engine's "brain". Classification, triage, CVSS defaults, attack
chaining, report generation and the Claude skills all read from here, so the
mapping between a bug and its standards (CWE, OWASP Top 10:2025, OWASP API
Security Top 10:2023, OWASP Top 10 for LLM Applications 2025, OWASP WSTG v4.2,
Bugcrowd VRT) lives in exactly one place.

Sources are the primary references a professional would cite: the PortSwigger
Web Security Academy, the OWASP Cheat Sheet Series / WSTG / Top 10 projects,
MITRE CWE, IETF RFCs, and landmark research papers and conference talks.
See docs/research/BIBLIOGRAPHY.md for the annotated bibliography.

``default_vector`` is a CVSS v3.1 base vector for the *typical* impactful
instance of the class. It is a starting point for triage, never a verdict:
real severity always depends on what the specific bug lets an attacker do.
"""

from __future__ import annotations

from dataclasses import dataclass, field

__all__ = ["VulnClass", "get", "all_classes", "search", "PS", "CS"]

PS = "https://portswigger.net/web-security/"
CS = "https://cheatsheetseries.owasp.org/cheatsheets/"
WSTG = "https://owasp.org/www-project-web-security-testing-guide/latest/4-Web_Application_Security_Testing/"


@dataclass(frozen=True)
class VulnClass:
    id: str
    name: str
    summary: str
    cwe: tuple[int, ...]
    owasp: tuple[str, ...] = ()            # OWASP Top 10:2025
    owasp_api: tuple[str, ...] = ()        # OWASP API Security Top 10:2023
    owasp_llm: tuple[str, ...] = ()        # OWASP Top 10 for LLM Applications 2025
    wstg: tuple[str, ...] = ()             # OWASP WSTG v4.2 test IDs
    cvss_range: tuple[float, float] = (0.0, 0.0)
    default_vector: str = ""
    vrt: str = "P4"                        # Bugcrowd VRT baseline priority
    signals: tuple[str, ...] = ()          # what a tester looks for
    params: tuple[str, ...] = ()           # parameter names that suggest this class
    paths: tuple[str, ...] = ()            # path fragments that suggest this class
    confirm: str = ""                      # safe, non-destructive confirmation approach
    remediation: str = ""
    chains_with: tuple[str, ...] = ()      # classes this commonly escalates into
    refs: tuple[tuple[str, str], ...] = ()  # (title, url)
    tags: tuple[str, ...] = field(default_factory=tuple)

    def to_dict(self) -> dict:
        from dataclasses import asdict

        d = asdict(self)
        d["refs"] = [{"title": t, "url": u} for t, u in self.refs]
        return d


_REGISTRY: dict[str, VulnClass] = {}


def _load() -> None:
    if _REGISTRY:
        return
    from findbugs.kbdata import access, auth, client, infra, injection, logic

    for mod in (injection, access, auth, client, infra, logic):
        for vc in mod.CLASSES:
            if vc.id in _REGISTRY:
                raise RuntimeError(f"duplicate vuln class id {vc.id}")
            _REGISTRY[vc.id] = vc
    # every chain partner must exist — catches typos at import time
    for vc in _REGISTRY.values():
        for other in vc.chains_with:
            if other not in _REGISTRY:
                raise RuntimeError(f"{vc.id}.chains_with references unknown class {other!r}")


def get(class_id: str) -> VulnClass | None:
    _load()
    return _REGISTRY.get(class_id)


def all_classes() -> list[VulnClass]:
    _load()
    return list(_REGISTRY.values())


def search(term: str) -> list[VulnClass]:
    """Case-insensitive match on id, name, summary, CWE or OWASP code."""
    _load()
    t = term.lower().strip()
    if t.startswith("cwe-"):
        t = t[4:]
    out = []
    for vc in _REGISTRY.values():
        hay = " ".join([vc.id, vc.name, vc.summary, *vc.owasp, *vc.owasp_api, *vc.owasp_llm,
                        *vc.wstg, *(str(c) for c in vc.cwe), *vc.tags]).lower()
        if t in hay or (t.isdigit() and int(t) in vc.cwe):
            out.append(vc)
    return out
