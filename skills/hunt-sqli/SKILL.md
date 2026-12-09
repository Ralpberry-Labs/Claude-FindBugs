---
name: hunt-sqli
description: Hunt for SQL injection (SQL injection, SQLi, database errors, UNION, boolean/time-based, sqlmap). Use when testing a target for this class, triaging a candidate, or deciding severity. Covers detection signals, a safe non-destructive confirmation method, CVSS/VRT, remediation and primary references.
---

# Hunt: SQL injection

> Untrusted input is concatenated into a SQL query, letting an attacker change its logic.

**OWASP Top 10:2025** A05:2025 · **OWASP API Top 10:2023** API8:2023 · **WSTG** WSTG-INPV-05 · **CWE** [CWE-89](https://cwe.mitre.org/data/definitions/89.html)
Typical severity **CVSS 7.0–10.0** · Bugcrowd VRT baseline **P1**.
Reference CVSS vector for an impactful instance: `CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H` (adjust every metric to what you actually prove — `cfb cvss 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H' --explain`).

## Where it lives

Parameters that often carry it: `id`, `uid`, `sort`, `order`, `orderby`, `sortby`, `filter`, `where`, `search`, `q`, `query`, `category`, `cat`, `item`, `product`, `page_id`, `report`, `column`, `table`, `fields`.
Paths/features worth checking: `/search`, `/report`, `/export`, `/filter`.

Run `cfb classify <url>` on a candidate endpoint — it raises this class with the reasons, and `cfb kb sqli` prints this methodology on demand.

## Detection signals

- database error text after a single or double quote
- boolean differential: AND 1=1 vs AND 1=2 changes the response
- time differential: SLEEP()/pg_sleep()/WAITFOR DELAY adds predictable latency
- ORDER BY / UNION column-count probing changes behaviour
- out-of-band DNS/HTTP interaction triggered from a DB function

## Confirm it safely

Prefer a boolean or time differential repeated 3+ times against a control. Never run stacked or destructive statements (DROP/UPDATE/DELETE); read only the DB version or a constant to prove control of the query.

**Non-negotiable:** stay in scope (`cfb scope check <url>`), stay within the engagement's rate limit, and never run a destructive or high-volume proof of concept. For any access-control or account bug, use two test accounts **you own** — never a real user's data.

## Raise the impact

On its own this is **P1**. It commonly escalates into `info-disclosure`, `auth-bypass`, `rce`. Run `cfb chain sqli` to see the documented chains and their outcomes before you decide severity.

## Remediation (for the report)

Parameterised queries / prepared statements everywhere; allow-list identifiers (ORDER BY columns) because they cannot be parameterised; least-privilege DB accounts.

## Before you report

1. `cfb new sqli -o findings/<name>.md` — a pre-filled template with the right CVSS default and remediation.
2. Fill in numbered reproduction steps, the raw request/response, and concrete (non-speculative) impact.
3. `cfb triage findings/<name>.md` — do not submit anything that is not **SUBMIT**.
4. `cfb report findings/<name>.md -p <platform>`.

## References

- [PortSwigger Academy — SQL injection](https://portswigger.net/web-security/sql-injection)
- [OWASP SQL Injection Prevention Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/SQL_Injection_Prevention_Cheat_Sheet.html)
- [Halfond, Viegas & Orso — A Classification of SQL Injection Attacks and Countermeasures (ISSSE 2006)](https://www.cc.gatech.edu/fac/Alex.Orso/papers/halfond.viegas.orso.ISSSE06.pdf)
