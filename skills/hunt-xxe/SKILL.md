---
name: hunt-xxe
description: Hunt for XML external entity injection (XXE, XML external entity, SOAP, SVG, DOCTYPE, SAML XML parsing). Use when testing a target for this class, triaging a candidate, or deciding severity. Covers detection signals, a safe non-destructive confirmation method, CVSS/VRT, remediation and primary references.
---

# Hunt: XML external entity injection

> An XML parser resolves attacker-defined external entities (file read, SSRF, sometimes RCE).

**OWASP Top 10:2025** A02:2025 · **OWASP API Top 10:2023** API8:2023 · **WSTG** WSTG-INPV-07 · **CWE** [CWE-611](https://cwe.mitre.org/data/definitions/611.html), [CWE-827](https://cwe.mitre.org/data/definitions/827.html)
Typical severity **CVSS 6.5–9.1** · Bugcrowd VRT baseline **P2**.
Reference CVSS vector for an impactful instance: `CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N` (adjust every metric to what you actually prove — `cfb cvss 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N' --explain`).

## Where it lives

Parameters that often carry it: `xml`, `soap`, `data`, `feed`, `svg`.
Paths/features worth checking: `/soap`, `/xml`, `/saml`, `/wsdl`, `/rss`, `/upload`.

Run `cfb classify <url>` on a candidate endpoint — it raises this class with the reasons, and `cfb kb xxe` prints this methodology on demand.

## Detection signals

- endpoints accepting XML: SOAP, SAML, RSS, SVG, DOCX/XLSX/ODT uploads
- switching Content-Type from JSON to application/xml is still parsed
- a <!DOCTYPE> internal entity is expanded in the response
- out-of-band interaction from an external entity (blind XXE)

## Confirm it safely

Prove resolution with an out-of-band HTTP/DNS callback or a harmless file such as /etc/hostname. Never use billion-laughs style expansion (that is a DoS).

**Non-negotiable:** stay in scope (`cfb scope check <url>`), stay within the engagement's rate limit, and never run a destructive or high-volume proof of concept. For any access-control or account bug, use two test accounts **you own** — never a real user's data.

## Raise the impact

On its own this is **P2**. It commonly escalates into `ssrf`, `info-disclosure`. Run `cfb chain xxe` to see the documented chains and their outcomes before you decide severity.

## Remediation (for the report)

Disable DTDs and external entities in every XML parser (per-language settings in the OWASP cheat sheet); prefer JSON; keep XML libraries patched.

## Before you report

1. `cfb new xxe -o findings/<name>.md` — a pre-filled template with the right CVSS default and remediation.
2. Fill in numbered reproduction steps, the raw request/response, and concrete (non-speculative) impact.
3. `cfb triage findings/<name>.md` — do not submit anything that is not **SUBMIT**.
4. `cfb report findings/<name>.md -p <platform>`.

## References

- [PortSwigger Academy — XXE injection](https://portswigger.net/web-security/xxe)
- [OWASP XML External Entity Prevention Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/XML_External_Entity_Prevention_Cheat_Sheet.html)
