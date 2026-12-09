"""Report generation: platform-ready Markdown and a self-contained HTML report.

Each bug-bounty platform's form asks for slightly different fields. We render
the same finding into the shape each one expects, and fill gaps (CWE, OWASP
mapping, remediation, references) from the knowledge base so every report is
standards-mapped without extra effort.
"""

from __future__ import annotations

import datetime as dt
import html
import re

from findbugs import __version__, kb
from findbugs.cvss import CvssError, score
from findbugs.models import Finding, Severity
from findbugs.triage import FindingDoc

PLATFORMS = ("hackerone", "bugcrowd", "intigriti", "yeswehack", "immunefi", "pentest")

_VRT_LABEL = {"P1": "P1 — Critical", "P2": "P2 — High", "P3": "P3 — Medium", "P4": "P4 — Low", "P5": "P5 — Informational"}


def _classification(doc: FindingDoc) -> str:
    vc = kb.get(doc.vuln_class)
    if not vc:
        return ""
    lines = [f"- **Weakness:** {vc.name} — " + ", ".join(f"CWE-{c}" for c in vc.cwe)]
    if vc.owasp:
        lines.append(f"- **OWASP Top 10:2025:** {', '.join(vc.owasp)}")
    if vc.owasp_api:
        lines.append(f"- **OWASP API Security Top 10:2023:** {', '.join(vc.owasp_api)}")
    if vc.owasp_llm:
        lines.append(f"- **OWASP Top 10 for LLM Apps 2025:** {', '.join(vc.owasp_llm)}")
    if vc.wstg:
        lines.append(f"- **OWASP WSTG:** {', '.join(vc.wstg)}")
    return "\n".join(lines)


def _cvss_line(doc: FindingDoc) -> str:
    v = str(doc.meta.get("cvss", "")).strip()
    if not v:
        vc = kb.get(doc.vuln_class)
        return f"_not set — typical for this class: `{vc.default_vector}`_" if vc else "_not set_"
    try:
        r = score(v)
        return f"`{r.vector}` → **{r.score if r.score is not None else 'n/a'} ({r.severity.value.title()})**"
    except CvssError as exc:
        return f"`{v}` (invalid: {exc})"


def _refs(doc: FindingDoc) -> str:
    vc = kb.get(doc.vuln_class)
    own = _clean(doc.section("references"))
    items = [f"- [{t}]({u})" for t, u in (vc.refs if vc else ()) if u not in own]
    return "\n".join(filter(None, [own, "\n".join(items)]))


def _remediation(doc: FindingDoc) -> str:
    vc = kb.get(doc.vuln_class)
    return doc.section("remediation") or (vc.remediation if vc else "")


_TEMPLATES = {
    "hackerone": """
# {title}

**Asset:** {target}
**Severity (CVSS):** {cvss}

## Summary
{summary}

## Steps To Reproduce
{steps}

## Impact
{impact}

## Supporting Material / References
{evidence}

### Classification
{cls}

### Suggested remediation
{remediation}

{refs}
""",
    "bugcrowd": """
# {title}

| Field | Value |
|---|---|
| Target | {target} |
| VRT baseline | {vrt} |
| CVSS | {cvss} |

## Description
{summary}

## Steps to Reproduce
{steps}

## Proof of Concept
{evidence_or_hint}

## Impact
{impact}

## Remediation
{remediation}

## Classification
{cls}

## References
{refs}
""",
    "intigriti": """
# {title}

**Asset / endpoint:** {target}
**Type:** {type}
**Severity:** {cvss}

## Description
{summary}

## Steps to reproduce
{steps}

## Impact
{impact}

## Evidence
{evidence}

## Recommended solution
{remediation}

{cls}

{refs}
""",
    "yeswehack": """
# {title}

- **Bug type:** {type}
- **Endpoint:** {target}
- **CVSS:** {cvss}

## Description
{summary}

## Exploitation
{steps}

{evidence}

## Risk
{impact}

## Remediation
{remediation}

{cls}

{refs}
""",
    "immunefi": """
# {title}

## Bug Description
{summary}

**Affected asset:** {target}

## Impact
{impact}

## Risk Breakdown
- Severity (CVSS): {cvss}
- Difficulty to exploit: {difficulty}

## Recommendation
{remediation}

## Proof of Concept
{steps}

{evidence}

## References
{cls}

{refs}
""",
    "pentest": """
# {title}

| | |
|---|---|
| **Affected asset** | {target} |
| **Severity** | {cvss} |
| **Class** | {type} |

## Description
{summary}

## Evidence & reproduction
{steps}

{evidence}

## Business impact
{impact}

## Remediation
{remediation}

## Standards mapping
{cls}

## References
{refs}
""",
}

_COMMENT = re.compile(r"<!--.*?-->\s*", re.S)


def _clean(text: str) -> str:
    """Drop template guidance comments and surrounding blank space."""
    return _COMMENT.sub("", text or "").strip()


def render(doc: FindingDoc, platform: str = "hackerone") -> str:
    p = platform.lower()
    if p == "h1":
        p = "hackerone"
    if p not in _TEMPLATES:
        raise ValueError(f"unknown platform {platform!r}; choose from {', '.join(PLATFORMS)}")
    vc = kb.get(doc.vuln_class)
    evidence = _clean(doc.section("evidence"))
    fields = {
        "title": doc.title or "Untitled finding",
        "target": doc.target or "_target_",
        "cvss": _cvss_line(doc),
        "summary": _clean(doc.section("summary")) or (vc.summary if vc else ""),
        "steps": _clean(doc.section("steps")) or "_add numbered steps_",
        "impact": _clean(doc.section("impact")) or "_describe the demonstrated impact_",
        "evidence": evidence,
        "evidence_or_hint": evidence or "_attach request/response or screenshots_",
        "remediation": _clean(_remediation(doc)),
        "refs": _refs(doc),
        "cls": _classification(doc),
        "type": f"{vc.name} ({', '.join(f'CWE-{c}' for c in vc.cwe)})" if vc else "—",
        "vrt": f"{_VRT_LABEL.get(vc.vrt, vc.vrt)} ({vc.name})" if vc else "_choose VRT category_",
        "difficulty": _difficulty(doc),
    }
    out = _TEMPLATES[p].strip("\n").format(**fields).strip() + "\n"
    out = re.sub(r"\n{3,}", "\n\n", out)
    return out


def _difficulty(doc: FindingDoc) -> str:
    v = str(doc.meta.get("cvss", ""))
    if "AC:H" in v or "UI:R" in v:
        return "Medium–High (requires specific conditions or user interaction)"
    if "PR:H" in v:
        return "High (requires high privileges)"
    if v:
        return "Low"
    return "_assess_"


# --------------------------------------------------------------- HTML report
_SEV_COLOR = {"critical": "#a21caf", "high": "#dc2626", "medium": "#d97706", "low": "#0891b2",
              "info": "#64748b", "none": "#94a3b8"}


def render_html(findings: list[Finding], *, title: str, summary_lines: list[str] | None = None,
                stats: dict | None = None) -> str:
    e = html.escape
    order = sorted(findings, key=lambda f: (-f.severity.rank, f.vuln_class, f.target))
    counts = {s.value: 0 for s in reversed(list(Severity)) if s is not Severity.NONE}
    for f in order:
        if f.severity.value in counts:
            counts[f.severity.value] += 1
    total = max(1, sum(counts.values()))
    bars = "".join(
        f'<div class="bar"><span class="lbl">{e(k.title())}</span><span class="track">'
        f'<span class="fill" style="width:{v / total * 100:.1f}%;background:{_SEV_COLOR[k]}"></span></span>'
        f'<span class="num">{v}</span></div>'
        for k, v in counts.items())
    rows = "".join(
        f'<tr><td><span class="pill" style="background:{_SEV_COLOR[f.severity.value]}">{e(f.severity.value)}</span></td>'
        f'<td><a href="#f-{e(f.fingerprint)}">{e(f.title)}</a></td><td><code>{e(f.target)}</code></td>'
        f'<td>{e(f.vuln_class)}</td><td>{e(f.confidence.value)}</td></tr>'
        for f in order)
    details = []
    for f in order:
        vc = kb.get(f.vuln_class)
        ev = "".join(f"<li><code>{e(x.detail)}</code></li>" for x in f.evidence)
        refs = "".join(f'<li><a href="{e(u)}">{e(u)}</a></li>' for u in (f.references or [u for _, u in (vc.refs if vc else ())]))
        cwe = ", ".join(f"CWE-{c}" for c in f.cwe)
        owasp = ", ".join(vc.owasp + vc.owasp_api) if vc else ""
        details.append(f"""
<section class="card" id="f-{e(f.fingerprint)}">
  <h3><span class="pill" style="background:{_SEV_COLOR[f.severity.value]}">{e(f.severity.value)}</span> {e(f.title)}</h3>
  <p class="meta"><code>{e(f.target)}</code> · {e(f.rule_id)} · {e(cwe)} {('· ' + e(owasp)) if owasp else ''} · confidence: {e(f.confidence.value)}</p>
  <p>{e(f.description)}</p>
  {'<h4>Evidence</h4><ul>' + ev + '</ul>' if ev else ''}
  <h4>Remediation</h4><p>{e(f.remediation)}</p>
  {'<h4>References</h4><ul>' + refs + '</ul>' if refs else ''}
</section>""")
    summary = "".join(f"<li>{e(x)}</li>" for x in (summary_lines or []))
    stat_html = "".join(f"<div class='stat'><b>{e(str(v))}</b><span>{e(k.replace('_', ' '))}</span></div>"
                        for k, v in (stats or {}).items() if isinstance(v, (int, float)))
    generated = dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%d %H:%M UTC")
    return f"""<!DOCTYPE html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>{e(title)} — Claude-FindBugs report</title>
<style>
:root{{--bg:#f8fafc;--fg:#0f172a;--card:#fff;--muted:#64748b;--line:#e2e8f0;--accent:#7c3aed}}
@media (prefers-color-scheme:dark){{:root{{--bg:#0b1020;--fg:#e2e8f0;--card:#111827;--muted:#94a3b8;--line:#1f2937;--accent:#a78bfa}}}}
*{{box-sizing:border-box}}body{{margin:0;font:15px/1.55 ui-sans-serif,system-ui,-apple-system,Segoe UI,sans-serif;background:var(--bg);color:var(--fg)}}
main{{max-width:1080px;margin:0 auto;padding:40px 24px 80px}}
h1{{font-size:30px;margin:0 0 4px}}h2{{margin:40px 0 12px;font-size:20px}}h3{{margin:0 0 6px;font-size:17px}}h4{{margin:16px 0 4px;font-size:13px;text-transform:uppercase;letter-spacing:.06em;color:var(--muted)}}
.sub{{color:var(--muted);margin:0 0 24px}}.card{{background:var(--card);border:1px solid var(--line);border-radius:14px;padding:20px 22px;margin:14px 0}}
.grid{{display:grid;grid-template-columns:repeat(auto-fit,minmax(140px,1fr));gap:12px}}.stat{{background:var(--card);border:1px solid var(--line);border-radius:12px;padding:14px}}
.stat b{{display:block;font-size:24px}}.stat span{{color:var(--muted);font-size:12px;text-transform:uppercase;letter-spacing:.05em}}
.bar{{display:grid;grid-template-columns:90px 1fr 40px;align-items:center;gap:10px;margin:6px 0}}.track{{background:var(--line);border-radius:99px;height:10px;overflow:hidden}}.fill{{display:block;height:100%}}
.num{{text-align:right;font-variant-numeric:tabular-nums}}table{{width:100%;border-collapse:collapse;background:var(--card);border-radius:12px;overflow:hidden}}
th,td{{text-align:left;padding:10px 12px;border-bottom:1px solid var(--line);vertical-align:top;font-size:14px}}th{{color:var(--muted);font-weight:600;font-size:12px;text-transform:uppercase}}
.pill{{display:inline-block;color:#fff;border-radius:99px;padding:1px 9px;font-size:12px;font-weight:600;text-transform:uppercase;letter-spacing:.03em}}
code{{font:12.5px ui-monospace,SFMono-Regular,Menlo,monospace;word-break:break-all}}.meta{{color:var(--muted);font-size:13px}}a{{color:var(--accent)}}
footer{{margin-top:48px;color:var(--muted);font-size:12px}}
</style></head><body><main>
<h1>{e(title)}</h1><p class="sub">Security assessment report · generated {generated} · Claude-FindBugs {__version__}</p>
{'<div class="card"><h4>Engagement</h4><ul>' + summary + '</ul></div>' if summary else ''}
{'<div class="grid">' + stat_html + '</div>' if stat_html else ''}
<h2>Findings by severity</h2><div class="card">{bars}</div>
<h2>Summary of findings ({len(order)})</h2>
<table><thead><tr><th>Severity</th><th>Finding</th><th>Target</th><th>Class</th><th>Confidence</th></tr></thead><tbody>{rows or '<tr><td colspan=5>No findings.</td></tr>'}</tbody></table>
<h2>Details</h2>{''.join(details)}
<footer>Automated findings are leads, not verdicts: confirm each one manually and within scope before reporting.</footer>
</main></body></html>
"""
