---
name: hunt-exceptional-conditions
description: Hunt for Mishandled exceptional conditions (error handling, fail-open, exceptional conditions, edge cases). Use when testing a target for this class, triaging a candidate, or deciding severity. Covers detection signals, a safe non-destructive confirmation method, CVSS/VRT, remediation and primary references.
---

# Hunt: Mishandled exceptional conditions

> Errors, timeouts and edge cases leave the app failing open or leaking state (OWASP A10:2025).

**OWASP Top 10:2025** A10:2025 · **WSTG** WSTG-ERRH-01, WSTG-ERRH-02 · **CWE** [CWE-703](https://cwe.mitre.org/data/definitions/703.html), [CWE-754](https://cwe.mitre.org/data/definitions/754.html), [CWE-755](https://cwe.mitre.org/data/definitions/755.html), [CWE-636](https://cwe.mitre.org/data/definitions/636.html)
Typical severity **CVSS 3.7–8.1** · Bugcrowd VRT baseline **P4**.
Reference CVSS vector for an impactful instance: `CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:L/I:L/A:N` (adjust every metric to what you actually prove — `cfb cvss 'CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:L/I:L/A:N' --explain`).

## Where it lives

Parameters that often carry it: — (not parameter-driven; see signals).
Paths/features worth checking: — (any feature matching the signals).

Run `cfb classify <url>` on a candidate endpoint — it raises this class with the reasons, and `cfb kb exceptional-conditions` prints this methodology on demand.

## Detection signals

- authorisation checks that fail open when a dependency errors or times out
- malformed input (wrong types, huge numbers, unicode, nulls) produces 500s with internals
- partial transactions left committed after an error

## Confirm it safely

Show a single malformed request producing a fail-open or leaking response; never flood.

**Non-negotiable:** stay in scope (`cfb scope check <url>`), stay within the engagement's rate limit, and never run a destructive or high-volume proof of concept. For any access-control or account bug, use two test accounts **you own** — never a real user's data.

## Raise the impact

On its own this is **P4**. It commonly escalates into `info-disclosure`, `auth-bypass`. Run `cfb chain exceptional-conditions` to see the documented chains and their outcomes before you decide severity.

## Remediation (for the report)

Fail closed; centralised exception handling; transactional rollbacks; consistent generic errors with server-side logging.

## Before you report

1. `cfb new exceptional-conditions -o findings/<name>.md` — a pre-filled template with the right CVSS default and remediation.
2. Fill in numbered reproduction steps, the raw request/response, and concrete (non-speculative) impact.
3. `cfb triage findings/<name>.md` — do not submit anything that is not **SUBMIT**.
4. `cfb report findings/<name>.md -p <platform>`.

## References

- [OWASP A10:2025 Mishandling of Exceptional Conditions](https://owasp.org/Top10/2025/)
- [OWASP Error Handling Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/Error_Handling_Cheat_Sheet.html)
