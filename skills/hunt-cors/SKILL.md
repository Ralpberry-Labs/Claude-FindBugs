---
name: hunt-cors
description: Hunt for CORS misconfiguration (CORS, cross-origin resource sharing, Access-Control-Allow-Origin). Use when testing a target for this class, triaging a candidate, or deciding severity. Covers detection signals, a safe non-destructive confirmation method, CVSS/VRT, remediation and primary references.
---

# Hunt: CORS misconfiguration

> The server lets untrusted origins read authenticated responses cross-origin.

**OWASP Top 10:2025** A02:2025 · **OWASP API Top 10:2023** API8:2023 · **WSTG** WSTG-CLNT-07 · **CWE** [CWE-942](https://cwe.mitre.org/data/definitions/942.html), [CWE-346](https://cwe.mitre.org/data/definitions/346.html)
Typical severity **CVSS 5.3–8.1** · Bugcrowd VRT baseline **P3**.
Reference CVSS vector for an impactful instance: `CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:U/C:H/I:N/A:N` (adjust every metric to what you actually prove — `cfb cvss 'CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:U/C:H/I:N/A:N' --explain`).

## Where it lives

Parameters that often carry it: — (not parameter-driven; see signals).
Paths/features worth checking: `/api/`, `/me`, `/account`, `/user`.

Run `cfb classify <url>` on a candidate endpoint — it raises this class with the reasons, and `cfb kb cors` prints this methodology on demand.

## Detection signals

- Access-Control-Allow-Origin reflects an arbitrary Origin
- reflected origin combined with Access-Control-Allow-Credentials: true
- the 'null' origin is trusted (sandboxed iframes can send it)
- weak origin regex: suffix/prefix matches like evil-example.com or example.com.evil.net

## Confirm it safely

Show a credentialed cross-origin read of YOUR OWN account data from an origin you control.

**Non-negotiable:** stay in scope (`cfb scope check <url>`), stay within the engagement's rate limit, and never run a destructive or high-volume proof of concept. For any access-control or account bug, use two test accounts **you own** — never a real user's data.

## Raise the impact

On its own this is **P3**. It commonly escalates into `info-disclosure`, `ato`. Run `cfb chain cors` to see the documented chains and their outcomes before you decide severity.

## Remediation (for the report)

Exact-match allow-list of trusted origins; never reflect Origin blindly; never trust 'null'; send Vary: Origin.

## Before you report

1. `cfb new cors -o findings/<name>.md` — a pre-filled template with the right CVSS default and remediation.
2. Fill in numbered reproduction steps, the raw request/response, and concrete (non-speculative) impact.
3. `cfb triage findings/<name>.md` — do not submit anything that is not **SUBMIT**.
4. `cfb report findings/<name>.md -p <platform>`.

## References

- [PortSwigger Academy — CORS](https://portswigger.net/web-security/cors)
- [James Kettle — Exploiting CORS Misconfigurations for Bitcoins and Bounties (AppSec USA 2016)](https://portswigger.net/research/exploiting-cors-misconfigurations-for-bitcoins-and-bounties)
- [MDN — Cross-Origin Resource Sharing](https://developer.mozilla.org/en-US/docs/Web/HTTP/CORS)
