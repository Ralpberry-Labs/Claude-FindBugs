---
name: hunt-auth-bypass
description: Hunt for Authentication bypass (authentication bypass, forced browsing, path normalization, unauth access). Use when testing a target for this class, triaging a candidate, or deciding severity. Covers detection signals, a safe non-destructive confirmation method, CVSS/VRT, remediation and primary references.
---

# Hunt: Authentication bypass

> A flaw lets an attacker reach authenticated functionality without valid credentials.

**OWASP Top 10:2025** A07:2025 · **OWASP API Top 10:2023** API2:2023 · **WSTG** WSTG-ATHN-04 · **CWE** [CWE-287](https://cwe.mitre.org/data/definitions/287.html), [CWE-306](https://cwe.mitre.org/data/definitions/306.html), [CWE-288](https://cwe.mitre.org/data/definitions/288.html)
Typical severity **CVSS 7.5–9.8** · Bugcrowd VRT baseline **P1**.
Reference CVSS vector for an impactful instance: `CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:N` (adjust every metric to what you actually prove — `cfb cvss 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:N' --explain`).

## Where it lives

Parameters that often carry it: — (not parameter-driven; see signals).
Paths/features worth checking: `/admin`, `/login`, `/internal`, `/api/private`, `/actuator`, `/manage`.

Run `cfb classify <url>` on a candidate endpoint — it raises this class with the reasons, and `cfb kb auth-bypass` prints this methodology on demand.

## Detection signals

- endpoints that work with the session cookie removed
- path normalisation tricks reach protected routes (/admin;/, /%2e/admin, /ADMIN)
- trusting X-Original-URL / X-Rewrite-URL / X-Forwarded-For for access decisions
- response manipulation: client-side flags decide login success

## Confirm it safely

Show a protected response retrieved with no credentials (or with your own low-privilege account) and diff it against the unauthenticated error.

**Non-negotiable:** stay in scope (`cfb scope check <url>`), stay within the engagement's rate limit, and never run a destructive or high-volume proof of concept. For any access-control or account bug, use two test accounts **you own** — never a real user's data.

## Raise the impact

On its own this is **P1**. It commonly escalates into `bfla`, `idor`, `info-disclosure`. Run `cfb chain auth-bypass` to see the documented chains and their outcomes before you decide severity.

## Remediation (for the report)

Enforce authentication centrally (middleware) before routing; normalise paths before authorisation; never trust client-controlled routing headers.

## Before you report

1. `cfb new auth-bypass -o findings/<name>.md` — a pre-filled template with the right CVSS default and remediation.
2. Fill in numbered reproduction steps, the raw request/response, and concrete (non-speculative) impact.
3. `cfb triage findings/<name>.md` — do not submit anything that is not **SUBMIT**.
4. `cfb report findings/<name>.md -p <platform>`.

## References

- [PortSwigger Academy — Authentication vulnerabilities](https://portswigger.net/web-security/authentication)
- [OWASP Authentication Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/Authentication_Cheat_Sheet.html)
