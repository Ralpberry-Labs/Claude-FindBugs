---
name: hunt-ssrf
description: Hunt for Server-side request forgery (SSRF, server-side request forgery, webhook, metadata, 169.254.169.254, internal). Use when testing a target for this class, triaging a candidate, or deciding severity. Covers detection signals, a safe non-destructive confirmation method, CVSS/VRT, remediation and primary references.
---

# Hunt: Server-side request forgery

> The server fetches an attacker-supplied URL, reaching internal services or cloud metadata.

**OWASP Top 10:2025** A01:2025 · **OWASP API Top 10:2023** API7:2023 · **WSTG** WSTG-INPV-19 · **CWE** [CWE-918](https://cwe.mitre.org/data/definitions/918.html)
Typical severity **CVSS 6.5–9.9** · Bugcrowd VRT baseline **P2**.
Reference CVSS vector for an impactful instance: `CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:L/A:N` (adjust every metric to what you actually prove — `cfb cvss 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:L/A:N' --explain`).

## Where it lives

Parameters that often carry it: `url`, `uri`, `link`, `src`, `source`, `dest`, `target`, `feed`, `callback`, `webhook`, `image_url`, `img_url`, `proxy`, `fetch`, `load`, `endpoint`, `host`, `domain`, `site`, `remote`.
Paths/features worth checking: `/webhook`, `/import`, `/fetch`, `/proxy`, `/preview`, `/pdf`, `/render`, `/unfurl`.

Run `cfb classify <url>` on a candidate endpoint — it raises this class with the reasons, and `cfb kb ssrf` prints this methodology on demand.

## Detection signals

- URL / host / file parameters fetched server-side (webhooks, importers, previews, PDF renderers)
- out-of-band callback when pointed at a host you control
- different responses or timing for internal targets (127.0.0.1, 10/8, 169.254.169.254)
- filter bypasses via redirects, alternate IP encodings, DNS rebinding, URL-parser confusion

## Confirm it safely

Prove with an out-of-band callback to YOUR server first. If you reach an internal service, read only an innocuous banner or the metadata service's instance-id — never credentials.

**Non-negotiable:** stay in scope (`cfb scope check <url>`), stay within the engagement's rate limit, and never run a destructive or high-volume proof of concept. For any access-control or account bug, use two test accounts **you own** — never a real user's data.

## Raise the impact

On its own this is **P2**. It commonly escalates into `rce`, `info-disclosure`, `cloud`. Run `cfb chain ssrf` to see the documented chains and their outcomes before you decide severity.

## Remediation (for the report)

Allow-list destinations; resolve and pin the IP, rejecting private/link-local ranges; disable redirects; isolate fetchers on a network without internal access; require IMDSv2.

## Before you report

1. `cfb new ssrf -o findings/<name>.md` — a pre-filled template with the right CVSS default and remediation.
2. Fill in numbered reproduction steps, the raw request/response, and concrete (non-speculative) impact.
3. `cfb triage findings/<name>.md` — do not submit anything that is not **SUBMIT**.
4. `cfb report findings/<name>.md -p <platform>`.

## References

- [PortSwigger Academy — SSRF](https://portswigger.net/web-security/ssrf)
- [OWASP SSRF Prevention Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/Server_Side_Request_Forgery_Prevention_Cheat_Sheet.html)
- [Orange Tsai — A New Era of SSRF: Exploiting URL Parsers in Trending Programming Languages (Black Hat USA 2017)](https://www.blackhat.com/docs/us-17/thursday/us-17-Tsai-A-New-Era-Of-SSRF-Exploiting-URL-Parser-In-Trending-Programming-Languages.pdf)
