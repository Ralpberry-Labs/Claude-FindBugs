"""Export findings as SARIF 2.1.0 (OASIS) for GitHub code scanning, IDEs and CI."""

from __future__ import annotations

from findbugs import __version__, kb
from findbugs.models import Finding, Severity

_LEVEL = {Severity.CRITICAL: "error", Severity.HIGH: "error", Severity.MEDIUM: "warning",
          Severity.LOW: "note", Severity.INFO: "note", Severity.NONE: "none"}
_SECURITY_SEVERITY = {Severity.CRITICAL: "9.5", Severity.HIGH: "8.0", Severity.MEDIUM: "5.5",
                      Severity.LOW: "3.0", Severity.INFO: "0.5", Severity.NONE: "0.0"}


def to_sarif(findings: list[Finding]) -> dict:
    rules: dict[str, dict] = {}
    results = []
    for f in findings:
        vc = kb.get(f.vuln_class)
        if f.rule_id not in rules:
            tags = ["security", f.vuln_class] + [f"external/cwe/cwe-{c}" for c in f.cwe]
            if vc:
                tags += [f"owasp/{o}" for o in vc.owasp]
            rules[f.rule_id] = {
                "id": f.rule_id,
                "name": "".join(w.capitalize() for w in f.rule_id.replace("-", " ").split()),
                "shortDescription": {"text": f.title},
                "fullDescription": {"text": f.description or f.title},
                "help": {"text": f.remediation or (vc.remediation if vc else ""),
                         "markdown": f"**Remediation:** {f.remediation or (vc.remediation if vc else '')}"},
                "helpUri": (f.references or [u for _, u in (vc.refs if vc else ())] or [""])[0],
                "properties": {"tags": tags, "security-severity": _SECURITY_SEVERITY[f.severity],
                               "precision": {"confirmed": "very-high", "firm": "high", "tentative": "medium"}[f.confidence.value]},
            }
        results.append({
            "ruleId": f.rule_id,
            "level": _LEVEL[f.severity],
            "message": {"text": f"{f.title} — " + "; ".join(e.detail for e in f.evidence[:3])},
            "locations": [{"physicalLocation": {"artifactLocation": {"uri": f.target}}}],
            "partialFingerprints": {"cfbFingerprint/v1": f.fingerprint},
            "properties": {"severity": f.severity.value, "confidence": f.confidence.value, "class": f.vuln_class},
        })
    return {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [{
            "tool": {"driver": {"name": "Claude-FindBugs", "version": __version__,
                                "informationUri": "https://github.com/Ralpberry-Labs/Claude-FindBugs",
                                "rules": list(rules.values())}},
            "results": results,
        }],
    }
