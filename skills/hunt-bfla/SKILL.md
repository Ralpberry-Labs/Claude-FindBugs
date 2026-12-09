---
name: hunt-bfla
description: Hunt for Broken function level authorisation / privilege escalation (broken function level authorization, privilege escalation, admin endpoints, BFLA). Use when testing a target for this class, triaging a candidate, or deciding severity. Covers detection signals, a safe non-destructive confirmation method, CVSS/VRT, remediation and primary references.
---

# Hunt: Broken function level authorisation / privilege escalation

> Low-privilege users can invoke admin or other-role functions.

**OWASP Top 10:2025** A01:2025 · **OWASP API Top 10:2023** API5:2023 · **WSTG** WSTG-ATHZ-02, WSTG-ATHZ-03 · **CWE** [CWE-285](https://cwe.mitre.org/data/definitions/285.html), [CWE-269](https://cwe.mitre.org/data/definitions/269.html)
Typical severity **CVSS 6.5–9.9** · Bugcrowd VRT baseline **P1**.
Reference CVSS vector for an impactful instance: `CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H` (adjust every metric to what you actually prove — `cfb cvss 'CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H' --explain`).

## Where it lives

Parameters that often carry it: `role`, `admin`, `is_admin`, `isadmin`, `permission`, `privilege`, `group`, `scope`.
Paths/features worth checking: `/admin`, `/internal`, `/manage`, `/api/admin`, `/staff`, `/v1/admin`, `/backoffice`.

Run `cfb classify <url>` on a candidate endpoint — it raises this class with the reasons, and `cfb kb bfla` prints this methodology on demand.

## Detection signals

- admin endpoints discoverable in JS bundles, source maps or API specs
- changing the HTTP method (GET to PUT/DELETE) skips the check
- role / isAdmin flags accepted from the client
- the UI hides a button but the API never checks the role

## Confirm it safely

Replay an admin request (captured from your own admin test account or the spec) with a low-privilege session that you own.

**Non-negotiable:** stay in scope (`cfb scope check <url>`), stay within the engagement's rate limit, and never run a destructive or high-volume proof of concept. For any access-control or account bug, use two test accounts **you own** — never a real user's data.

## Raise the impact

On its own this is **P1**. It commonly escalates into `ato`, `rce`. Run `cfb chain bfla` to see the documented chains and their outcomes before you decide severity.

## Remediation (for the report)

Deny by default; centralise role/permission checks on every handler; never rely on hidden UI.

## Before you report

1. `cfb new bfla -o findings/<name>.md` — a pre-filled template with the right CVSS default and remediation.
2. Fill in numbered reproduction steps, the raw request/response, and concrete (non-speculative) impact.
3. `cfb triage findings/<name>.md` — do not submit anything that is not **SUBMIT**.
4. `cfb report findings/<name>.md -p <platform>`.

## References

- [OWASP API5:2023 Broken Function Level Authorization](https://owasp.org/API-Security/editions/2023/en/0xa5-broken-function-level-authorization/)
- [PortSwigger Academy — Access control](https://portswigger.net/web-security/access-control)
