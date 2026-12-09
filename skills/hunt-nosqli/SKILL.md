---
name: hunt-nosqli
description: Hunt for NoSQL injection (NoSQL injection, MongoDB, $ne, $where, $regex operator injection). Use when testing a target for this class, triaging a candidate, or deciding severity. Covers detection signals, a safe non-destructive confirmation method, CVSS/VRT, remediation and primary references.
---

# Hunt: NoSQL injection

> Operator or JavaScript injection into document-database queries (e.g. {"$ne": null}).

**OWASP Top 10:2025** A05:2025 · **OWASP API Top 10:2023** API8:2023 · **WSTG** WSTG-INPV-05.6 · **CWE** [CWE-943](https://cwe.mitre.org/data/definitions/943.html)
Typical severity **CVSS 6.5–9.8** · Bugcrowd VRT baseline **P2**.
Reference CVSS vector for an impactful instance: `CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:N` (adjust every metric to what you actually prove — `cfb cvss 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:N' --explain`).

## Where it lives

Parameters that often carry it: `user`, `username`, `password`, `email`, `filter`, `query`, `where`, `find`, `selector`.
Paths/features worth checking: `/login`, `/api/users`, `/search`.

Run `cfb classify <url>` on a candidate endpoint — it raises this class with the reasons, and `cfb kb nosqli` prints this methodology on demand.

## Detection signals

- JSON bodies accept objects where strings are expected (user[$ne]=x)
- login succeeds with {"password": {"$ne": null}}
- $where / $regex operators change result sets
- MongoDB / Mongoose error messages

## Confirm it safely

Compare results for a value vs the same field as an operator object; use $regex prefix differentials instead of dumping data.

**Non-negotiable:** stay in scope (`cfb scope check <url>`), stay within the engagement's rate limit, and never run a destructive or high-volume proof of concept. For any access-control or account bug, use two test accounts **you own** — never a real user's data.

## Raise the impact

On its own this is **P2**. It commonly escalates into `auth-bypass`, `info-disclosure`. Run `cfb chain nosqli` to see the documented chains and their outcomes before you decide severity.

## Remediation (for the report)

Cast inputs to their expected primitive types, reject keys beginning with '$' or containing '.', validate with a schema, never pass user input to $where.

## Before you report

1. `cfb new nosqli -o findings/<name>.md` — a pre-filled template with the right CVSS default and remediation.
2. Fill in numbered reproduction steps, the raw request/response, and concrete (non-speculative) impact.
3. `cfb triage findings/<name>.md` — do not submit anything that is not **SUBMIT**.
4. `cfb report findings/<name>.md -p <platform>`.

## References

- [PortSwigger Academy — NoSQL injection](https://portswigger.net/web-security/nosql-injection)
- [OWASP WSTG — Testing for NoSQL Injection](https://owasp.org/www-project-web-security-testing-guide/latest/4-Web_Application_Security_Testing/07-Input_Validation_Testing/05.6-Testing_for_NoSQL_Injection)
