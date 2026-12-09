---
name: hunt-request-smuggling
description: Hunt for HTTP request smuggling / desync (HTTP request smuggling, desync, CL.TE, TE.CL, HTTP/2 downgrade). Use when testing a target for this class, triaging a candidate, or deciding severity. Covers detection signals, a safe non-destructive confirmation method, CVSS/VRT, remediation and primary references.
---

# Hunt: HTTP request smuggling / desync

> Front-end and back-end servers disagree on where a request ends, letting requests be smuggled.

**OWASP Top 10:2025** A02:2025 · **WSTG** WSTG-INPV-15 · **CWE** [CWE-444](https://cwe.mitre.org/data/definitions/444.html)
Typical severity **CVSS 7.5–9.8** · Bugcrowd VRT baseline **P1**.
Reference CVSS vector for an impactful instance: `CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:C/C:H/I:H/A:N` (adjust every metric to what you actually prove — `cfb cvss 'CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:C/C:H/I:H/A:N' --explain`).

## Where it lives

Parameters that often carry it: — (not parameter-driven; see signals).
Paths/features worth checking: — (any feature matching the signals).

Run `cfb classify <url>` on a candidate endpoint — it raises this class with the reasons, and `cfb kb request-smuggling` prints this methodology on demand.

## Detection signals

- CL.TE / TE.CL / TE.TE parsing discrepancies (timing-based detection)
- HTTP/2 downgrading to HTTP/1.1 at the edge (H2.CL / H2.TE)
- client-side desync: the server ignores Content-Length on some endpoints
- obfuscated Transfer-Encoding headers handled inconsistently

## Confirm it safely

Use timing-based detection only; any confirmation must affect only YOUR OWN follow-up request. Never capture or poison other users' requests.

**Non-negotiable:** stay in scope (`cfb scope check <url>`), stay within the engagement's rate limit, and never run a destructive or high-volume proof of concept. For any access-control or account bug, use two test accounts **you own** — never a real user's data.

## Raise the impact

On its own this is **P1**. It commonly escalates into `cache-poisoning`, `xss`, `auth-bypass`. Run `cfb chain request-smuggling` to see the documented chains and their outcomes before you decide severity.

## Remediation (for the report)

Use HTTP/2 end to end; normalise ambiguous requests at the edge; reject requests with both Content-Length and Transfer-Encoding; keep proxies patched.

## Before you report

1. `cfb new request-smuggling -o findings/<name>.md` — a pre-filled template with the right CVSS default and remediation.
2. Fill in numbered reproduction steps, the raw request/response, and concrete (non-speculative) impact.
3. `cfb triage findings/<name>.md` — do not submit anything that is not **SUBMIT**.
4. `cfb report findings/<name>.md -p <platform>`.

## References

- [PortSwigger Academy — HTTP request smuggling](https://portswigger.net/web-security/request-smuggling)
- [James Kettle — HTTP Desync Attacks: Request Smuggling Reborn (Black Hat USA 2019)](https://portswigger.net/research/http-desync-attacks-request-smuggling-reborn)
- [James Kettle — HTTP/1.1 Must Die: The Desync Endgame (Black Hat USA 2025)](https://portswigger.net/research/http1-must-die)
- [Linhart, Klein, Heled & Orrin — HTTP Request Smuggling (Watchfire whitepaper, 2005)](https://www.cgisecurity.com/lib/HTTP-Request-Smuggling.pdf)
