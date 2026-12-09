---
name: hunt-xss
description: Hunt for Cross-site scripting (cross-site scripting, XSS, reflected, stored, DOM, CSP, HTML injection). Use when testing a target for this class, triaging a candidate, or deciding severity. Covers detection signals, a safe non-destructive confirmation method, CVSS/VRT, remediation and primary references.
---

# Hunt: Cross-site scripting

> Attacker script runs in a victim's browser in the target's origin (reflected, stored or DOM).

**OWASP Top 10:2025** A05:2025 · **WSTG** WSTG-INPV-01, WSTG-INPV-02, WSTG-CLNT-01 · **CWE** [CWE-79](https://cwe.mitre.org/data/definitions/79.html)
Typical severity **CVSS 4.7–8.8** · Bugcrowd VRT baseline **P3**.
Reference CVSS vector for an impactful instance: `CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N` (adjust every metric to what you actually prove — `cfb cvss 'CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N' --explain`).

## Where it lives

Parameters that often carry it: `q`, `s`, `search`, `query`, `keyword`, `message`, `msg`, `name`, `comment`, `title`, `callback`, `jsonp`, `error`, `lang`, `html`, `content`, `text`.
Paths/features worth checking: `/search`, `/comment`, `/profile`, `/feedback`, `/preview`.

Run `cfb classify <url>` on a candidate endpoint — it raises this class with the reasons, and `cfb kb xss` prints this methodology on demand.

## Detection signals

- input reflected into HTML / attribute / JS / URL context without context-correct encoding
- stored input rendered in another user's view (profile, comment, admin panel)
- DOM sources (location.hash, postMessage, document.referrer) reaching sinks (innerHTML, eval)
- CSP missing, or allowing 'unsafe-inline' / 'unsafe-eval' / wildcard script-src
- JSONP callback parameter reflected unsanitised

## Confirm it safely

Map the reflection context with an inert unique marker first, then a minimal payload such as alert(document.domain). Never capture real users' cookies or data.

**Non-negotiable:** stay in scope (`cfb scope check <url>`), stay within the engagement's rate limit, and never run a destructive or high-volume proof of concept. For any access-control or account bug, use two test accounts **you own** — never a real user's data.

## Raise the impact

On its own this is **P3**. It commonly escalates into `ato`, `csrf`, `cache-poisoning`. Run `cfb chain xss` to see the documented chains and their outcomes before you decide severity.

## Remediation (for the report)

Context-aware output encoding by default (auto-escaping templates), a strict nonce/hash CSP with Trusted Types, and a maintained sanitiser (DOMPurify) for rich HTML.

## Before you report

1. `cfb new xss -o findings/<name>.md` — a pre-filled template with the right CVSS default and remediation.
2. Fill in numbered reproduction steps, the raw request/response, and concrete (non-speculative) impact.
3. `cfb triage findings/<name>.md` — do not submit anything that is not **SUBMIT**.
4. `cfb report findings/<name>.md -p <platform>`.

## References

- [PortSwigger Academy — Cross-site scripting](https://portswigger.net/web-security/cross-site-scripting)
- [OWASP XSS Prevention Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/Cross_Site_Scripting_Prevention_Cheat_Sheet.html)
- [Lekies, Stock & Johns — 25 Million Flows Later: Large-scale Detection of DOM-based XSS (ACM CCS 2013)](https://dl.acm.org/doi/10.1145/2508859.2516703)
- [Weichselbaum et al. — CSP Is Dead, Long Live CSP! (ACM CCS 2016)](https://research.google/pubs/csp-is-dead-long-live-csp-on-the-insecurity-of-whitelists-and-the-future-of-content-security-policy/)
