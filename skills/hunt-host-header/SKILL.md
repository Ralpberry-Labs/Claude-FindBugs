---
name: hunt-host-header
description: Hunt for Host header injection (Host header injection, X-Forwarded-Host, password reset poisoning). Use when testing a target for this class, triaging a candidate, or deciding severity. Covers detection signals, a safe non-destructive confirmation method, CVSS/VRT, remediation and primary references.
---

# Hunt: Host header injection

> The application trusts the Host / X-Forwarded-Host header to build links or route requests.

**OWASP Top 10:2025** A02:2025 · **WSTG** WSTG-INPV-17 · **CWE** [CWE-644](https://cwe.mitre.org/data/definitions/644.html), [CWE-20](https://cwe.mitre.org/data/definitions/20.html)
Typical severity **CVSS 5.3–8.8** · Bugcrowd VRT baseline **P3**.
Reference CVSS vector for an impactful instance: `CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:U/C:H/I:L/A:N` (adjust every metric to what you actually prove — `cfb cvss 'CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:U/C:H/I:L/A:N' --explain`).

## Where it lives

Parameters that often carry it: — (not parameter-driven; see signals).
Paths/features worth checking: `/reset`, `/forgot`, `/password`.

Run `cfb classify <url>` on a candidate endpoint — it raises this class with the reasons, and `cfb kb host-header` prints this methodology on demand.

## Detection signals

- password-reset emails use the supplied Host in the link
- absolute URLs / redirects reflect X-Forwarded-Host
- routing-based SSRF: a different Host reaches internal virtual hosts

## Confirm it safely

Trigger a reset for YOUR account with a Host you control and show the poisoned link.

**Non-negotiable:** stay in scope (`cfb scope check <url>`), stay within the engagement's rate limit, and never run a destructive or high-volume proof of concept. For any access-control or account bug, use two test accounts **you own** — never a real user's data.

## Raise the impact

On its own this is **P3**. It commonly escalates into `ato`, `cache-poisoning`, `ssrf`. Run `cfb chain host-header` to see the documented chains and their outcomes before you decide severity.

## Remediation (for the report)

Build absolute URLs from configuration; validate Host against an allow-list; ignore X-Forwarded-* unless set by a trusted proxy.

## Before you report

1. `cfb new host-header -o findings/<name>.md` — a pre-filled template with the right CVSS default and remediation.
2. Fill in numbered reproduction steps, the raw request/response, and concrete (non-speculative) impact.
3. `cfb triage findings/<name>.md` — do not submit anything that is not **SUBMIT**.
4. `cfb report findings/<name>.md -p <platform>`.

## References

- [PortSwigger Academy — HTTP Host header attacks](https://portswigger.net/web-security/host-header)
- [James Kettle — Practical HTTP Host header attacks (2013)](https://www.skeletonscribe.net/2013/05/practical-http-host-header-attacks.html)
