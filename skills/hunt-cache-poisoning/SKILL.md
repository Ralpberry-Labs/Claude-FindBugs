---
name: hunt-cache-poisoning
description: Hunt for Web cache poisoning (web cache poisoning, unkeyed header, X-Forwarded-Host, cache key). Use when testing a target for this class, triaging a candidate, or deciding severity. Covers detection signals, a safe non-destructive confirmation method, CVSS/VRT, remediation and primary references.
---

# Hunt: Web cache poisoning

> Unkeyed inputs change a cached response, which is then served to every visitor.

**OWASP Top 10:2025** A02:2025 · **WSTG** WSTG-INPV-17 · **CWE** [CWE-444](https://cwe.mitre.org/data/definitions/444.html), [CWE-436](https://cwe.mitre.org/data/definitions/436.html), [CWE-349](https://cwe.mitre.org/data/definitions/349.html)
Typical severity **CVSS 6.1–9.3** · Bugcrowd VRT baseline **P2**.
Reference CVSS vector for an impactful instance: `CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:C/C:L/I:H/A:N` (adjust every metric to what you actually prove — `cfb cvss 'CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:C/C:L/I:H/A:N' --explain`).

## Where it lives

Parameters that often carry it: — (not parameter-driven; see signals).
Paths/features worth checking: — (any feature matching the signals).

Run `cfb classify <url>` on a candidate endpoint — it raises this class with the reasons, and `cfb kb cache-poisoning` prints this methodology on demand.

## Detection signals

- unkeyed headers (X-Forwarded-Host, X-Forwarded-Scheme, X-Original-URL) reflected in responses
- cache indicators: Age, X-Cache: hit, CF-Cache-Status, Cache-Control: public
- unkeyed query parameters or parameter cloaking (;param=, utm_ params)
- fat GET requests / normalisation differences between cache and origin

## Confirm it safely

ALWAYS add a unique cache-buster parameter so only your own cache key is poisoned. Never poison a cache entry that real users can receive.

**Non-negotiable:** stay in scope (`cfb scope check <url>`), stay within the engagement's rate limit, and never run a destructive or high-volume proof of concept. For any access-control or account bug, use two test accounts **you own** — never a real user's data.

## Raise the impact

On its own this is **P2**. It commonly escalates into `xss`, `open-redirect`. Run `cfb chain cache-poisoning` to see the documented chains and their outcomes before you decide severity.

## Remediation (for the report)

Include every input that affects the response in the cache key, or strip it at the edge; avoid reflecting forwarding headers; cache only static, public content.

## Before you report

1. `cfb new cache-poisoning -o findings/<name>.md` — a pre-filled template with the right CVSS default and remediation.
2. Fill in numbered reproduction steps, the raw request/response, and concrete (non-speculative) impact.
3. `cfb triage findings/<name>.md` — do not submit anything that is not **SUBMIT**.
4. `cfb report findings/<name>.md -p <platform>`.

## References

- [PortSwigger Academy — Web cache poisoning](https://portswigger.net/web-security/web-cache-poisoning)
- [James Kettle — Practical Web Cache Poisoning (Black Hat USA 2018)](https://portswigger.net/research/practical-web-cache-poisoning)
- [James Kettle — Web Cache Entanglement (Black Hat USA 2020)](https://portswigger.net/research/web-cache-entanglement)
