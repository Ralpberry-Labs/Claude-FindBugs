---
name: hunt-open-redirect
description: Hunt for Open redirect (open redirect, unvalidated redirect, next/returnUrl parameter). Use when testing a target for this class, triaging a candidate, or deciding severity. Covers detection signals, a safe non-destructive confirmation method, CVSS/VRT, remediation and primary references.
---

# Hunt: Open redirect

> The application redirects to an attacker-supplied URL.

**OWASP Top 10:2025** A01:2025 · **WSTG** WSTG-CLNT-04 · **CWE** [CWE-601](https://cwe.mitre.org/data/definitions/601.html)
Typical severity **CVSS 4.3–6.1** · Bugcrowd VRT baseline **P4**.
Reference CVSS vector for an impactful instance: `CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N` (adjust every metric to what you actually prove — `cfb cvss 'CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N' --explain`).

## Where it lives

Parameters that often carry it: `next`, `url`, `redirect`, `redirect_url`, `redirect_uri`, `return`, `returnto`, `return_to`, `returnurl`, `continue`, `goto`, `dest`, `destination`, `target`, `forward`, `out`, `to`, `r`, `u`.
Paths/features worth checking: `/redirect`, `/out`, `/login`, `/logout`, `/sso`, `/go`.

Run `cfb classify <url>` on a candidate endpoint — it raises this class with the reasons, and `cfb kb open-redirect` prints this methodology on demand.

## Detection signals

- redirect / next / returnTo / continue / url parameters land on external hosts
- filter bypasses: //evil.example, https:evil.example, \\evil.example, @, %2f%2f, whitelisted substrings
- JavaScript sinks: location = param, location.href = param

## Confirm it safely

Redirect to a harmless domain you control (or example.com). Standalone impact is low — look for chains (OAuth token theft, SSRF filter bypass).

**Non-negotiable:** stay in scope (`cfb scope check <url>`), stay within the engagement's rate limit, and never run a destructive or high-volume proof of concept. For any access-control or account bug, use two test accounts **you own** — never a real user's data.

## Raise the impact

On its own this is **P4**. It commonly escalates into `oauth`, `ssrf`, `xss`. Run `cfb chain open-redirect` to see the documented chains and their outcomes before you decide severity.

## Remediation (for the report)

Redirect only to relative paths or an exact allow-list; map destinations to IDs; show an interstitial for external links.

## Before you report

1. `cfb new open-redirect -o findings/<name>.md` — a pre-filled template with the right CVSS default and remediation.
2. Fill in numbered reproduction steps, the raw request/response, and concrete (non-speculative) impact.
3. `cfb triage findings/<name>.md` — do not submit anything that is not **SUBMIT**.
4. `cfb report findings/<name>.md -p <platform>`.

## References

- [OWASP Unvalidated Redirects and Forwards Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/Unvalidated_Redirects_and_Forwards_Cheat_Sheet.html)
- [PortSwigger Academy — DOM-based open redirection](https://portswigger.net/web-security/dom-based/open-redirection)
