"""Finding templates pre-filled from the knowledge base."""

from __future__ import annotations

from findbugs import kb


def finding_template(class_id: str, target: str = "") -> str:
    vc = kb.get(class_id)
    if vc is None:
        raise KeyError(f"unknown class {class_id!r} — see `cfb kb`")
    signals = "\n".join(f"  - {s}" for s in vc.signals)
    refs = "\n".join(f"- [{t}]({u})" for t, u in vc.refs)
    return f"""+++
title    = "{vc.name} in <component> allows <attacker> to <impact>"
class    = "{vc.id}"
target   = "{target or 'https://'}"
cvss     = "{vc.default_vector}"   # adjust every metric to what you PROVED
severity = ""                       # leave empty to derive from CVSS
+++

## Summary
<!-- One paragraph: what is broken, where, and why it matters. -->
{vc.summary}

## Steps to reproduce
<!-- Numbered, copy-pasteable. Name the accounts (both must be yours). -->
1. Log in as account A (attacker, owned by me).
2. Send the request below.
3. Observe …

## Evidence
```http
GET / HTTP/1.1
Host: …
```

## Impact
<!-- What did you actually demonstrate? Who is affected, at what scale? -->

## Remediation
{vc.remediation}

## References
{refs}

<!-- Detection signals for {vc.name}:
{signals}
Safe confirmation: {vc.confirm} -->
"""
