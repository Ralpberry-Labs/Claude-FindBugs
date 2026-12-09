---
name: hunt-clickjacking
description: Hunt for Clickjacking (UI redressing) (clickjacking, UI redressing, X-Frame-Options, frame-ancestors). Use when testing a target for this class, triaging a candidate, or deciding severity. Covers detection signals, a safe non-destructive confirmation method, CVSS/VRT, remediation and primary references.
---

# Hunt: Clickjacking (UI redressing)

> A sensitive page can be framed by another site to trick users into clicking.

**OWASP Top 10:2025** A02:2025 · **WSTG** WSTG-CLNT-09 · **CWE** [CWE-1021](https://cwe.mitre.org/data/definitions/1021.html)
Typical severity **CVSS 3.1–6.1** · Bugcrowd VRT baseline **P5**.
Reference CVSS vector for an impactful instance: `CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:U/C:N/I:L/A:N` (adjust every metric to what you actually prove — `cfb cvss 'CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:U/C:N/I:L/A:N' --explain`).

## Where it lives

Parameters that often carry it: — (not parameter-driven; see signals).
Paths/features worth checking: `/settings`, `/account`, `/delete`, `/confirm`.

Run `cfb classify <url>` on a candidate endpoint — it raises this class with the reasons, and `cfb kb clickjacking` prints this methodology on demand.

## Detection signals

- no X-Frame-Options and no CSP frame-ancestors on pages with sensitive one-click actions
- frame-busting JavaScript only (bypassable with sandbox attributes)

## Confirm it safely

Frame the page in a local HTML file and show a real, sensitive one-click action. Most programs treat framing without a sensitive action as informational.

**Non-negotiable:** stay in scope (`cfb scope check <url>`), stay within the engagement's rate limit, and never run a destructive or high-volume proof of concept. For any access-control or account bug, use two test accounts **you own** — never a real user's data.

## Raise the impact

On its own this is **P5**. It commonly escalates into `csrf`. Run `cfb chain clickjacking` to see the documented chains and their outcomes before you decide severity.

## Remediation (for the report)

CSP frame-ancestors 'self' (or 'none'), plus X-Frame-Options: DENY for old browsers.

## Before you report

1. `cfb new clickjacking -o findings/<name>.md` — a pre-filled template with the right CVSS default and remediation.
2. Fill in numbered reproduction steps, the raw request/response, and concrete (non-speculative) impact.
3. `cfb triage findings/<name>.md` — do not submit anything that is not **SUBMIT**.
4. `cfb report findings/<name>.md -p <platform>`.

## References

- [PortSwigger Academy — Clickjacking](https://portswigger.net/web-security/clickjacking)
- [OWASP Clickjacking Defense Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/Clickjacking_Defense_Cheat_Sheet.html)
