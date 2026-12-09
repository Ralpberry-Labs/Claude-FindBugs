---
name: hunt-info-disclosure
description: Hunt for Sensitive information disclosure (information disclosure, verbose errors, .git, source leak, debug). Use when testing a target for this class, triaging a candidate, or deciding severity. Covers detection signals, a safe non-destructive confirmation method, CVSS/VRT, remediation and primary references.
---

# Hunt: Sensitive information disclosure

> The application exposes data, internals or debug output an attacker can use.

**OWASP Top 10:2025** A02:2025, A10:2025 · **OWASP API Top 10:2023** API3:2023 · **WSTG** WSTG-INFO-05, WSTG-ERRH-01 · **CWE** [CWE-200](https://cwe.mitre.org/data/definitions/200.html), [CWE-209](https://cwe.mitre.org/data/definitions/209.html), [CWE-538](https://cwe.mitre.org/data/definitions/538.html), [CWE-215](https://cwe.mitre.org/data/definitions/215.html)
Typical severity **CVSS 3.7–7.5** · Bugcrowd VRT baseline **P4**.
Reference CVSS vector for an impactful instance: `CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N` (adjust every metric to what you actually prove — `cfb cvss 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N' --explain`).

## Where it lives

Parameters that often carry it: — (not parameter-driven; see signals).
Paths/features worth checking: `/.git/`, `/.env`, `/debug`, `/actuator`, `/server-status`, `/phpinfo.php`, `/.DS_Store`, `.map`.

Run `cfb classify <url>` on a candidate endpoint — it raises this class with the reasons, and `cfb kb info-disclosure` prints this methodology on demand.

## Detection signals

- stack traces, framework debug pages, verbose errors
- exposed .git / .env / backup files / source maps
- internal hostnames, IPs or software versions in headers or bodies
- API responses returning more fields than the UI needs

## Confirm it safely

Show the exposure and its concrete risk; do not download full repositories or databases.

**Non-negotiable:** stay in scope (`cfb scope check <url>`), stay within the engagement's rate limit, and never run a destructive or high-volume proof of concept. For any access-control or account bug, use two test accounts **you own** — never a real user's data.

## Raise the impact

On its own this is **P4**. It commonly escalates into `auth-bypass`, `rce`. Run `cfb chain info-disclosure` to see the documented chains and their outcomes before you decide severity.

## Remediation (for the report)

Disable debug modes in production; generic error pages; block VCS/backup paths at the edge; minimise API responses.

## Before you report

1. `cfb new info-disclosure -o findings/<name>.md` — a pre-filled template with the right CVSS default and remediation.
2. Fill in numbered reproduction steps, the raw request/response, and concrete (non-speculative) impact.
3. `cfb triage findings/<name>.md` — do not submit anything that is not **SUBMIT**.
4. `cfb report findings/<name>.md -p <platform>`.

## References

- [PortSwigger Academy — Information disclosure](https://portswigger.net/web-security/information-disclosure)
- [OWASP Error Handling Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/Error_Handling_Cheat_Sheet.html)
