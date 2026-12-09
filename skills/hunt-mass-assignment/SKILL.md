---
name: hunt-mass-assignment
description: Hunt for Mass assignment / broken object property level authorisation (mass assignment, autobinding, broken object property level authorization, BOPLA). Use when testing a target for this class, triaging a candidate, or deciding severity. Covers detection signals, a safe non-destructive confirmation method, CVSS/VRT, remediation and primary references.
---

# Hunt: Mass assignment / broken object property level authorisation

> The API binds client-supplied properties it should not (role, balance, verified, owner_id).

**OWASP Top 10:2025** A01:2025 · **OWASP API Top 10:2023** API3:2023 · **WSTG** WSTG-INPV-20 · **CWE** [CWE-915](https://cwe.mitre.org/data/definitions/915.html), [CWE-213](https://cwe.mitre.org/data/definitions/213.html)
Typical severity **CVSS 5.4–8.8** · Bugcrowd VRT baseline **P2**.
Reference CVSS vector for an impactful instance: `CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:N/I:H/A:N` (adjust every metric to what you actually prove — `cfb cvss 'CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:N/I:H/A:N' --explain`).

## Where it lives

Parameters that often carry it: `role`, `is_admin`, `verified`, `balance`, `credits`, `owner_id`, `plan`, `status`, `tier`.
Paths/features worth checking: `/api/users/me`, `/profile`, `/settings`, `/account`.

Run `cfb classify <url>` on a candidate endpoint — it raises this class with the reasons, and `cfb kb mass-assignment` prints this methodology on demand.

## Detection signals

- responses expose properties the client can echo back in PUT/PATCH
- adding role / isAdmin / credits / email_verified to a request changes state
- excessive data exposure: the API returns fields the UI never shows

## Confirm it safely

On your own account, add one privileged property and show it persisted (then revert it).

**Non-negotiable:** stay in scope (`cfb scope check <url>`), stay within the engagement's rate limit, and never run a destructive or high-volume proof of concept. For any access-control or account bug, use two test accounts **you own** — never a real user's data.

## Raise the impact

On its own this is **P2**. It commonly escalates into `bfla`, `idor`. Run `cfb chain mass-assignment` to see the documented chains and their outcomes before you decide severity.

## Remediation (for the report)

Bind requests to explicit DTOs / allow-listed fields; separate read and write models; never return internal properties.

## Before you report

1. `cfb new mass-assignment -o findings/<name>.md` — a pre-filled template with the right CVSS default and remediation.
2. Fill in numbered reproduction steps, the raw request/response, and concrete (non-speculative) impact.
3. `cfb triage findings/<name>.md` — do not submit anything that is not **SUBMIT**.
4. `cfb report findings/<name>.md -p <platform>`.

## References

- [OWASP API3:2023 Broken Object Property Level Authorization](https://owasp.org/API-Security/editions/2023/en/0xa3-broken-object-property-level-authorization/)
- [OWASP Mass Assignment Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/Mass_Assignment_Cheat_Sheet.html)
