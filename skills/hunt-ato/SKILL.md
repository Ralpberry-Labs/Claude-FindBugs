---
name: hunt-ato
description: Hunt for Account takeover (account takeover, ATO, password reset, forgot password, email change). Use when testing a target for this class, triaging a candidate, or deciding severity. Covers detection signals, a safe non-destructive confirmation method, CVSS/VRT, remediation and primary references.
---

# Hunt: Account takeover

> A chain or single flaw lets an attacker gain full control of another user's account.

**OWASP Top 10:2025** A07:2025 · **OWASP API Top 10:2023** API2:2023 · **WSTG** WSTG-ATHN-09 · **CWE** [CWE-640](https://cwe.mitre.org/data/definitions/640.html), [CWE-287](https://cwe.mitre.org/data/definitions/287.html), [CWE-620](https://cwe.mitre.org/data/definitions/620.html)
Typical severity **CVSS 8.0–9.8** · Bugcrowd VRT baseline **P1**.
Reference CVSS vector for an impactful instance: `CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:N` (adjust every metric to what you actually prove — `cfb cvss 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:N' --explain`).

## Where it lives

Parameters that often carry it: `email`, `reset_token`, `token`, `new_password`, `password`, `username`.
Paths/features worth checking: `/reset`, `/forgot`, `/password`, `/account/email`, `/recover`.

Run `cfb classify <url>` on a candidate endpoint — it raises this class with the reasons, and `cfb kb ato` prints this methodology on demand.

## Detection signals

- password-reset tokens leaked, guessable, reusable or not bound to the account
- reset link host built from the Host / X-Forwarded-Host header
- email change without re-authentication or confirmation
- pre-account takeover: register a victim's email before they sign up via SSO

## Confirm it safely

Take over a SECOND account that you own; never a real user's.

**Non-negotiable:** stay in scope (`cfb scope check <url>`), stay within the engagement's rate limit, and never run a destructive or high-volume proof of concept. For any access-control or account bug, use two test accounts **you own** — never a real user's data.

## Remediation (for the report)

Single-use, short-lived, high-entropy reset tokens bound to the user; re-authenticate for sensitive changes; notify the old address; build links from config, not headers.

## Before you report

1. `cfb new ato -o findings/<name>.md` — a pre-filled template with the right CVSS default and remediation.
2. Fill in numbered reproduction steps, the raw request/response, and concrete (non-speculative) impact.
3. `cfb triage findings/<name>.md` — do not submit anything that is not **SUBMIT**.
4. `cfb report findings/<name>.md -p <platform>`.

## References

- [OWASP Forgot Password Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/Forgot_Password_Cheat_Sheet.html)
- [Sudhodanan & Paverd — Pre-hijacked accounts (USENIX Security 2022)](https://www.usenix.org/conference/usenixsecurity22/presentation/sudhodanan)
