---
name: hunt-idor
description: Hunt for IDOR / broken object level authorisation (IDOR, broken object level authorization, BOLA, object reference, access control). Use when testing a target for this class, triaging a candidate, or deciding severity. Covers detection signals, a safe non-destructive confirmation method, CVSS/VRT, remediation and primary references.
---

# Hunt: IDOR / broken object level authorisation

> The server returns or changes an object without checking that the caller may access it.

**OWASP Top 10:2025** A01:2025 · **OWASP API Top 10:2023** API1:2023 · **WSTG** WSTG-ATHZ-04 · **CWE** [CWE-639](https://cwe.mitre.org/data/definitions/639.html), [CWE-284](https://cwe.mitre.org/data/definitions/284.html), [CWE-863](https://cwe.mitre.org/data/definitions/863.html)
Typical severity **CVSS 6.5–9.1** · Bugcrowd VRT baseline **P2**.
Reference CVSS vector for an impactful instance: `CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:N` (adjust every metric to what you actually prove — `cfb cvss 'CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:N' --explain`).

## Where it lives

Parameters that often carry it: `id`, `user_id`, `userid`, `uid`, `account`, `account_id`, `order`, `order_id`, `invoice`, `invoice_id`, `doc_id`, `file_id`, `profile`, `member`, `customer`, `org`, `org_id`, `team_id`, `ticket`, `project_id`.
Paths/features worth checking: `/api/`, `/users/`, `/accounts/`, `/orders/`, `/invoices/`, `/documents/`.

Run `cfb classify <url>` on a candidate endpoint — it raises this class with the reasons, and `cfb kb idor` prints this methodology on demand.

## Detection signals

- object identifiers in paths, params, bodies or headers (numeric, UUID, slug, filename)
- swapping the ID for another account's returns 200 with their data
- read is checked but write/delete on the same object is not (or vice versa)
- identifiers leaked elsewhere: UUIDs in public pages, sequential invoice numbers

## Confirm it safely

Use TWO accounts you own (A and B) and show A can read or modify B's object. Never touch real customers' data beyond the single record needed to prove it.

**Non-negotiable:** stay in scope (`cfb scope check <url>`), stay within the engagement's rate limit, and never run a destructive or high-volume proof of concept. For any access-control or account bug, use two test accounts **you own** — never a real user's data.

## Raise the impact

On its own this is **P2**. It commonly escalates into `ato`, `info-disclosure`, `mass-assignment`. Run `cfb chain idor` to see the documented chains and their outcomes before you decide severity.

## Remediation (for the report)

Enforce object-level authorisation server-side on every request (a policy check that this subject may act on this object). Unguessable IDs are defence in depth only.

## Before you report

1. `cfb new idor -o findings/<name>.md` — a pre-filled template with the right CVSS default and remediation.
2. Fill in numbered reproduction steps, the raw request/response, and concrete (non-speculative) impact.
3. `cfb triage findings/<name>.md` — do not submit anything that is not **SUBMIT**.
4. `cfb report findings/<name>.md -p <platform>`.

## References

- [PortSwigger Academy — IDOR](https://portswigger.net/web-security/access-control/idor)
- [OWASP API1:2023 Broken Object Level Authorization](https://owasp.org/API-Security/editions/2023/en/0xa1-broken-object-level-authorization/)
- [OWASP Authorization Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/Authorization_Cheat_Sheet.html)
