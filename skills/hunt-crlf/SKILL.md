---
name: hunt-crlf
description: Hunt for CRLF / HTTP header injection (CRLF injection, HTTP response splitting, header injection). Use when testing a target for this class, triaging a candidate, or deciding severity. Covers detection signals, a safe non-destructive confirmation method, CVSS/VRT, remediation and primary references.
---

# Hunt: CRLF / HTTP header injection

> CR/LF characters in input split HTTP headers (response splitting, header or cookie injection).

**OWASP Top 10:2025** A05:2025 · **WSTG** WSTG-INPV-15 · **CWE** [CWE-93](https://cwe.mitre.org/data/definitions/93.html), [CWE-113](https://cwe.mitre.org/data/definitions/113.html)
Typical severity **CVSS 4.3–6.1** · Bugcrowd VRT baseline **P4**.
Reference CVSS vector for an impactful instance: `CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N` (adjust every metric to what you actually prove — `cfb cvss 'CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N' --explain`).

## Where it lives

Parameters that often carry it: `url`, `redirect`, `lang`, `next`, `return`, `header`.
Paths/features worth checking: — (any feature matching the signals).

Run `cfb classify <url>` on a candidate endpoint — it raises this class with the reasons, and `cfb kb crlf` prints this methodology on demand.

## Detection signals

- %0d%0a in a parameter creates a new response header
- a redirect Location header built from user input
- Set-Cookie injected through a parameter

## Confirm it safely

Inject a benign custom header (X-CFB-Probe: 1) and observe it in the response.

**Non-negotiable:** stay in scope (`cfb scope check <url>`), stay within the engagement's rate limit, and never run a destructive or high-volume proof of concept. For any access-control or account bug, use two test accounts **you own** — never a real user's data.

## Raise the impact

On its own this is **P4**. It commonly escalates into `xss`, `cache-poisoning`, `session`. Run `cfb chain crlf` to see the documented chains and their outcomes before you decide severity.

## Remediation (for the report)

Reject CR and LF in any value placed into headers; use framework header APIs that validate.

## Before you report

1. `cfb new crlf -o findings/<name>.md` — a pre-filled template with the right CVSS default and remediation.
2. Fill in numbered reproduction steps, the raw request/response, and concrete (non-speculative) impact.
3. `cfb triage findings/<name>.md` — do not submit anything that is not **SUBMIT**.
4. `cfb report findings/<name>.md -p <platform>`.

## References

- [OWASP — CRLF Injection](https://owasp.org/www-community/vulnerabilities/CRLF_Injection)
