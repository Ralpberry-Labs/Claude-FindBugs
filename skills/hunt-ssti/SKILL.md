---
name: hunt-ssti
description: Hunt for Server-side template injection (server-side template injection, SSTI, Jinja2, Twig, Freemarker, {{7*7}}). Use when testing a target for this class, triaging a candidate, or deciding severity. Covers detection signals, a safe non-destructive confirmation method, CVSS/VRT, remediation and primary references.
---

# Hunt: Server-side template injection

> User input is evaluated by a server-side template engine, frequently leading to code execution.

**OWASP Top 10:2025** A05:2025 · **WSTG** WSTG-INPV-18 · **CWE** [CWE-1336](https://cwe.mitre.org/data/definitions/1336.html), [CWE-94](https://cwe.mitre.org/data/definitions/94.html)
Typical severity **CVSS 8.0–10.0** · Bugcrowd VRT baseline **P1**.
Reference CVSS vector for an impactful instance: `CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H` (adjust every metric to what you actually prove — `cfb cvss 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H' --explain`).

## Where it lives

Parameters that often carry it: `template`, `tpl`, `name`, `message`, `preview`, `subject`, `greeting`, `content`, `layout`.
Paths/features worth checking: `/preview`, `/template`, `/email`, `/render`.

Run `cfb classify <url>` on a candidate endpoint — it raises this class with the reasons, and `cfb kb ssti` prints this methodology on demand.

## Detection signals

- {{7*7}} or ${7*7} renders as 49
- {{7*'7'}} distinguishes Jinja2 (7777777) from Twig (49)
- template engine error messages (Jinja2, Twig, Freemarker, Velocity, ERB, Handlebars)
- user-editable email / PDF / notification templates

## Confirm it safely

Prove evaluation with arithmetic that yields a unique number (1337*1337) and identify the engine. Stop before code execution unless the program explicitly wants an RCE PoC — then run only `id` or `whoami`.

**Non-negotiable:** stay in scope (`cfb scope check <url>`), stay within the engagement's rate limit, and never run a destructive or high-volume proof of concept. For any access-control or account bug, use two test accounts **you own** — never a real user's data.

## Raise the impact

On its own this is **P1**. It commonly escalates into `rce`, `info-disclosure`. Run `cfb chain ssti` to see the documented chains and their outcomes before you decide severity.

## Remediation (for the report)

Never build templates from user input; pass data as context variables; use sandboxed or logic-less engines for user-customisable content.

## Before you report

1. `cfb new ssti -o findings/<name>.md` — a pre-filled template with the right CVSS default and remediation.
2. Fill in numbered reproduction steps, the raw request/response, and concrete (non-speculative) impact.
3. `cfb triage findings/<name>.md` — do not submit anything that is not **SUBMIT**.
4. `cfb report findings/<name>.md -p <platform>`.

## References

- [PortSwigger Academy — Server-side template injection](https://portswigger.net/web-security/server-side-template-injection)
- [James Kettle — Server-Side Template Injection: RCE for the Modern Web App (Black Hat USA 2015)](https://portswigger.net/research/server-side-template-injection)
