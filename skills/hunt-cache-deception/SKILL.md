---
name: hunt-cache-deception
description: Hunt for Web cache deception (web cache deception, path confusion, cached private page). Use when testing a target for this class, triaging a candidate, or deciding severity. Covers detection signals, a safe non-destructive confirmation method, CVSS/VRT, remediation and primary references.
---

# Hunt: Web cache deception

> A private, authenticated page is cached under a static-looking URL and served to others.

**OWASP Top 10:2025** A02:2025 · **WSTG** WSTG-ATHN-06 · **CWE** [CWE-525](https://cwe.mitre.org/data/definitions/525.html), [CWE-524](https://cwe.mitre.org/data/definitions/524.html)
Typical severity **CVSS 5.3–8.1** · Bugcrowd VRT baseline **P2**.
Reference CVSS vector for an impactful instance: `CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:U/C:H/I:N/A:N` (adjust every metric to what you actually prove — `cfb cvss 'CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:U/C:H/I:N/A:N' --explain`).

## Where it lives

Parameters that often carry it: — (not parameter-driven; see signals).
Paths/features worth checking: `/account`, `/profile`, `/settings`, `/dashboard`, `/me`.

Run `cfb classify <url>` on a candidate endpoint — it raises this class with the reasons, and `cfb kb cache-deception` prints this methodology on demand.

## Detection signals

- /account/profile/x.css (or ;.css, %0A.css, /..%2f) returns the private page
- that response is cached (Age / X-Cache: hit) without authentication
- path-delimiter or normalisation differences between CDN and origin

## Confirm it safely

Use YOUR OWN account and a unique random path so nothing real is cached; fetch it unauthenticated to prove caching.

**Non-negotiable:** stay in scope (`cfb scope check <url>`), stay within the engagement's rate limit, and never run a destructive or high-volume proof of concept. For any access-control or account bug, use two test accounts **you own** — never a real user's data.

## Raise the impact

On its own this is **P2**. It commonly escalates into `info-disclosure`, `ato`. Run `cfb chain cache-deception` to see the documented chains and their outcomes before you decide severity.

## Remediation (for the report)

Cache by Content-Type and explicit Cache-Control, not by URL extension; send Cache-Control: no-store on private pages; align CDN and origin path parsing.

## Before you report

1. `cfb new cache-deception -o findings/<name>.md` — a pre-filled template with the right CVSS default and remediation.
2. Fill in numbered reproduction steps, the raw request/response, and concrete (non-speculative) impact.
3. `cfb triage findings/<name>.md` — do not submit anything that is not **SUBMIT**.
4. `cfb report findings/<name>.md -p <platform>`.

## References

- [PortSwigger Academy — Web cache deception](https://portswigger.net/web-security/web-cache-deception)
- [Omer Gil — Web Cache Deception Attack (Black Hat USA 2017)](https://www.blackhat.com/docs/us-17/wednesday/us-17-Gil-Web-Cache-Deception-Attack-wp.pdf)
- [Mirheidari et al. — Cached and Confused: Web Cache Deception in the Wild (USENIX Security 2020)](https://arxiv.org/abs/1912.10190)
