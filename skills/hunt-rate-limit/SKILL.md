---
name: hunt-rate-limit
description: Hunt for Missing rate limiting on sensitive actions (rate limiting, brute force protection, resource consumption, lockout). Use when testing a target for this class, triaging a candidate, or deciding severity. Covers detection signals, a safe non-destructive confirmation method, CVSS/VRT, remediation and primary references.
---

# Hunt: Missing rate limiting on sensitive actions

> Login, OTP, reset or costly endpoints accept unlimited attempts (OWASP API4:2023).

**OWASP Top 10:2025** A07:2025 · **OWASP API Top 10:2023** API4:2023, API6:2023 · **WSTG** WSTG-ATHN-03 · **CWE** [CWE-307](https://cwe.mitre.org/data/definitions/307.html), [CWE-770](https://cwe.mitre.org/data/definitions/770.html), [CWE-799](https://cwe.mitre.org/data/definitions/799.html)
Typical severity **CVSS 3.7–7.5** · Bugcrowd VRT baseline **P4**.
Reference CVSS vector for an impactful instance: `CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:L/A:N` (adjust every metric to what you actually prove — `cfb cvss 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:L/A:N' --explain`).

## Where it lives

Parameters that often carry it: — (not parameter-driven; see signals).
Paths/features worth checking: `/login`, `/otp`, `/verify`, `/reset`, `/sms`, `/invite`.

Run `cfb classify <url>` on a candidate endpoint — it raises this class with the reasons, and `cfb kb rate-limit` prints this methodology on demand.

## Detection signals

- no lockout or throttling after repeated failed logins / OTP attempts
- rate limits keyed on spoofable headers (X-Forwarded-For)
- SMS / email sending endpoints that can be triggered repeatedly (cost abuse)

## Confirm it safely

Show ~20–30 attempts on YOUR account without throttling. Do NOT brute force or flood; programs treat volume testing as a DoS.

**Non-negotiable:** stay in scope (`cfb scope check <url>`), stay within the engagement's rate limit, and never run a destructive or high-volume proof of concept. For any access-control or account bug, use two test accounts **you own** — never a real user's data.

## Raise the impact

On its own this is **P4**. It commonly escalates into `ato`, `mfa-bypass`. Run `cfb chain rate-limit` to see the documented chains and their outcomes before you decide severity.

## Remediation (for the report)

Per-account and per-IP limits with exponential back-off; CAPTCHA after failures; never trust client IP headers for limits.

## Before you report

1. `cfb new rate-limit -o findings/<name>.md` — a pre-filled template with the right CVSS default and remediation.
2. Fill in numbered reproduction steps, the raw request/response, and concrete (non-speculative) impact.
3. `cfb triage findings/<name>.md` — do not submit anything that is not **SUBMIT**.
4. `cfb report findings/<name>.md -p <platform>`.

## References

- [OWASP API4:2023 Unrestricted Resource Consumption](https://owasp.org/API-Security/editions/2023/en/0xa4-unrestricted-resource-consumption/)
- [OWASP Credential Stuffing Prevention Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/Credential_Stuffing_Prevention_Cheat_Sheet.html)
