---
name: hunt-ldap
description: Hunt for LDAP injection (LDAP injection, directory query injection, filter metacharacters). Use when testing a target for this class, triaging a candidate, or deciding severity. Covers detection signals, a safe non-destructive confirmation method, CVSS/VRT, remediation and primary references.
---

# Hunt: LDAP injection

> Input is placed into an LDAP filter, letting an attacker alter directory queries.

**OWASP Top 10:2025** A05:2025 · **WSTG** WSTG-INPV-06 · **CWE** [CWE-90](https://cwe.mitre.org/data/definitions/90.html)
Typical severity **CVSS 5.3–9.8** · Bugcrowd VRT baseline **P2**.
Reference CVSS vector for an impactful instance: `CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:L/A:N` (adjust every metric to what you actually prove — `cfb cvss 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:L/A:N' --explain`).

## Where it lives

Parameters that often carry it: `user`, `username`, `uid`, `cn`, `dn`, `filter`, `search`.
Paths/features worth checking: `/ldap`, `/directory`, `/login`.

Run `cfb classify <url>` on a candidate endpoint — it raises this class with the reasons, and `cfb kb ldap` prints this methodology on demand.

## Detection signals

- a '*' wildcard in a username field returns many or any user
- filter metacharacters ( ) & | change results or cause errors
- LDAP/ActiveDirectory error strings

## Confirm it safely

Use a wildcard or always-true filter differential; do not enumerate the directory.

**Non-negotiable:** stay in scope (`cfb scope check <url>`), stay within the engagement's rate limit, and never run a destructive or high-volume proof of concept. For any access-control or account bug, use two test accounts **you own** — never a real user's data.

## Raise the impact

On its own this is **P2**. It commonly escalates into `auth-bypass`, `info-disclosure`. Run `cfb chain ldap` to see the documented chains and their outcomes before you decide severity.

## Remediation (for the report)

Escape filter values per RFC 4515; use parameterised LDAP APIs; least-privilege bind accounts.

## Before you report

1. `cfb new ldap -o findings/<name>.md` — a pre-filled template with the right CVSS default and remediation.
2. Fill in numbered reproduction steps, the raw request/response, and concrete (non-speculative) impact.
3. `cfb triage findings/<name>.md` — do not submit anything that is not **SUBMIT**.
4. `cfb report findings/<name>.md -p <platform>`.

## References

- [OWASP LDAP Injection Prevention Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/LDAP_Injection_Prevention_Cheat_Sheet.html)
