---
name: hunt-mfa-bypass
description: Hunt for MFA / 2FA bypass (MFA bypass, 2FA, OTP, two-factor, authenticator). Use when testing a target for this class, triaging a candidate, or deciding severity. Covers detection signals, a safe non-destructive confirmation method, CVSS/VRT, remediation and primary references.
---

# Hunt: MFA / 2FA bypass

> The second factor can be skipped, brute-forced, replayed or decoupled from the login.

**OWASP Top 10:2025** A07:2025 · **WSTG** WSTG-ATHN-11 · **CWE** [CWE-287](https://cwe.mitre.org/data/definitions/287.html), [CWE-307](https://cwe.mitre.org/data/definitions/307.html), [CWE-308](https://cwe.mitre.org/data/definitions/308.html)
Typical severity **CVSS 6.5–9.1** · Bugcrowd VRT baseline **P2**.
Reference CVSS vector for an impactful instance: `CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:N` (adjust every metric to what you actually prove — `cfb cvss 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:N' --explain`).

## Where it lives

Parameters that often carry it: `otp`, `code`, `mfa`, `2fa`, `totp`, `verification_code`.
Paths/features worth checking: `/mfa`, `/2fa`, `/verify`, `/otp`.

Run `cfb classify <url>` on a candidate endpoint — it raises this class with the reasons, and `cfb kb mfa-bypass` prints this methodology on demand.

## Detection signals

- post-MFA pages reachable straight after the password step
- OTP has no attempt limit or does not expire
- OTP not bound to the user/session that requested it
- response manipulation flips {"mfa": false}

## Confirm it safely

Demonstrate the bypass against YOUR own MFA-enabled test account only.

**Non-negotiable:** stay in scope (`cfb scope check <url>`), stay within the engagement's rate limit, and never run a destructive or high-volume proof of concept. For any access-control or account bug, use two test accounts **you own** — never a real user's data.

## Raise the impact

On its own this is **P2**. It commonly escalates into `ato`. Run `cfb chain mfa-bypass` to see the documented chains and their outcomes before you decide severity.

## Remediation (for the report)

Track MFA completion server-side per session; rate-limit and expire OTPs; bind codes to the requesting session; never decide on client-supplied flags.

## Before you report

1. `cfb new mfa-bypass -o findings/<name>.md` — a pre-filled template with the right CVSS default and remediation.
2. Fill in numbered reproduction steps, the raw request/response, and concrete (non-speculative) impact.
3. `cfb triage findings/<name>.md` — do not submit anything that is not **SUBMIT**.
4. `cfb report findings/<name>.md -p <platform>`.

## References

- [OWASP Multifactor Authentication Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/Multifactor_Authentication_Cheat_Sheet.html)
- [PortSwigger Academy — Multi-factor authentication vulnerabilities](https://portswigger.net/web-security/authentication/multi-factor)
