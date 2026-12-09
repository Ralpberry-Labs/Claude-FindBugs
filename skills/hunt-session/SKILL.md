---
name: hunt-session
description: Hunt for Session management weaknesses (session management, fixation, cookie flags, logout, session token). Use when testing a target for this class, triaging a candidate, or deciding severity. Covers detection signals, a safe non-destructive confirmation method, CVSS/VRT, remediation and primary references.
---

# Hunt: Session management weaknesses

> Session tokens are predictable, fixable, long-lived, or survive logout/password change.

**OWASP Top 10:2025** A07:2025 · **WSTG** WSTG-SESS-01, WSTG-SESS-03, WSTG-SESS-06 · **CWE** [CWE-384](https://cwe.mitre.org/data/definitions/384.html), [CWE-613](https://cwe.mitre.org/data/definitions/613.html), [CWE-614](https://cwe.mitre.org/data/definitions/614.html), [CWE-1004](https://cwe.mitre.org/data/definitions/1004.html)
Typical severity **CVSS 4.3–8.1** · Bugcrowd VRT baseline **P3**.
Reference CVSS vector for an impactful instance: `CVSS:3.1/AV:N/AC:H/PR:N/UI:R/S:U/C:H/I:H/A:N` (adjust every metric to what you actually prove — `cfb cvss 'CVSS:3.1/AV:N/AC:H/PR:N/UI:R/S:U/C:H/I:H/A:N' --explain`).

## Where it lives

Parameters that often carry it: `session`, `sessionid`, `sid`, `phpsessid`, `jsessionid`, `token`.
Paths/features worth checking: — (any feature matching the signals).

Run `cfb classify <url>` on a candidate endpoint — it raises this class with the reasons, and `cfb kb session` prints this methodology on demand.

## Detection signals

- session id unchanged after login (fixation)
- session still valid after logout or password reset
- cookies missing Secure / HttpOnly / SameSite
- low-entropy or sequential session identifiers

## Confirm it safely

Show the old session still works after logout/password change, using your own account.

**Non-negotiable:** stay in scope (`cfb scope check <url>`), stay within the engagement's rate limit, and never run a destructive or high-volume proof of concept. For any access-control or account bug, use two test accounts **you own** — never a real user's data.

## Raise the impact

On its own this is **P3**. It commonly escalates into `ato`. Run `cfb chain session` to see the documented chains and their outcomes before you decide severity.

## Remediation (for the report)

Rotate the session id on privilege change; invalidate server-side on logout and credential change; Secure+HttpOnly+SameSite cookies; idle and absolute timeouts.

## Before you report

1. `cfb new session -o findings/<name>.md` — a pre-filled template with the right CVSS default and remediation.
2. Fill in numbered reproduction steps, the raw request/response, and concrete (non-speculative) impact.
3. `cfb triage findings/<name>.md` — do not submit anything that is not **SUBMIT**.
4. `cfb report findings/<name>.md -p <platform>`.

## References

- [OWASP Session Management Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/Session_Management_Cheat_Sheet.html)
