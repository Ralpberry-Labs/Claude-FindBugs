---
name: hunt-misconfig
description: Hunt for Security misconfiguration (security misconfiguration, missing security headers, default config). Use when testing a target for this class, triaging a candidate, or deciding severity. Covers detection signals, a safe non-destructive confirmation method, CVSS/VRT, remediation and primary references.
---

# Hunt: Security misconfiguration

> Missing hardening: security headers, defaults, verbose services, unnecessary features.

**OWASP Top 10:2025** A02:2025 · **OWASP API Top 10:2023** API8:2023 · **WSTG** WSTG-CONF-07, WSTG-CONF-12 · **CWE** [CWE-16](https://cwe.mitre.org/data/definitions/16.html), [CWE-693](https://cwe.mitre.org/data/definitions/693.html), [CWE-1188](https://cwe.mitre.org/data/definitions/1188.html)
Typical severity **CVSS 0.0–5.3** · Bugcrowd VRT baseline **P5**.
Reference CVSS vector for an impactful instance: `CVSS:3.1/AV:N/AC:H/PR:N/UI:R/S:U/C:L/I:N/A:N` (adjust every metric to what you actually prove — `cfb cvss 'CVSS:3.1/AV:N/AC:H/PR:N/UI:R/S:U/C:L/I:N/A:N' --explain`).

## Where it lives

Parameters that often carry it: — (not parameter-driven; see signals).
Paths/features worth checking: — (any feature matching the signals).

Run `cfb classify <url>` on a candidate endpoint — it raises this class with the reasons, and `cfb kb misconfig` prints this methodology on demand.

## Detection signals

- missing HSTS / CSP / X-Content-Type-Options / Referrer-Policy
- default credentials or sample apps
- directory listing, server-status, management endpoints

## Confirm it safely

Most header-only findings are informational on bug bounty programs — report them only with a demonstrated exploit path.

**Non-negotiable:** stay in scope (`cfb scope check <url>`), stay within the engagement's rate limit, and never run a destructive or high-volume proof of concept. For any access-control or account bug, use two test accounts **you own** — never a real user's data.

## Raise the impact

On its own this is **P5**. It commonly escalates into `xss`, `clickjacking`, `info-disclosure`. Run `cfb chain misconfig` to see the documented chains and their outcomes before you decide severity.

## Remediation (for the report)

Automated, repeatable hardening (baseline configs, header middleware, IaC policy checks).

## Before you report

1. `cfb new misconfig -o findings/<name>.md` — a pre-filled template with the right CVSS default and remediation.
2. Fill in numbered reproduction steps, the raw request/response, and concrete (non-speculative) impact.
3. `cfb triage findings/<name>.md` — do not submit anything that is not **SUBMIT**.
4. `cfb report findings/<name>.md -p <platform>`.

## References

- [OWASP HTTP Headers Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/HTTP_Headers_Cheat_Sheet.html)
- [OWASP Secure Headers Project](https://owasp.org/www-project-secure-headers/)
