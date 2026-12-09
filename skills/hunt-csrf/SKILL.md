---
name: hunt-csrf
description: Hunt for Cross-site request forgery (CSRF, cross-site request forgery, SameSite, anti-CSRF token). Use when testing a target for this class, triaging a candidate, or deciding severity. Covers detection signals, a safe non-destructive confirmation method, CVSS/VRT, remediation and primary references.
---

# Hunt: Cross-site request forgery

> A victim's browser is made to send a state-changing request the victim did not intend.

**OWASP Top 10:2025** A01:2025 · **WSTG** WSTG-SESS-05 · **CWE** [CWE-352](https://cwe.mitre.org/data/definitions/352.html)
Typical severity **CVSS 4.3–8.8** · Bugcrowd VRT baseline **P3**.
Reference CVSS vector for an impactful instance: `CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:U/C:N/I:H/A:N` (adjust every metric to what you actually prove — `cfb cvss 'CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:U/C:N/I:H/A:N' --explain`).

## Where it lives

Parameters that often carry it: `csrf`, `csrf_token`, `_token`, `authenticity_token`, `xsrf`.
Paths/features worth checking: `/settings`, `/account`, `/email`, `/password`, `/transfer`, `/delete`.

Run `cfb classify <url>` on a candidate endpoint — it raises this class with the reasons, and `cfb kb csrf` prints this methodology on demand.

## Detection signals

- state-changing requests with no anti-CSRF token, or a token that is not validated
- session cookies with SameSite=None (or legacy browsers without SameSite defaults)
- GET requests that change state
- JSON endpoints that also accept text/plain or form-encoded bodies

## Confirm it safely

Host a minimal auto-submitting form that changes a harmless setting on YOUR account.

**Non-negotiable:** stay in scope (`cfb scope check <url>`), stay within the engagement's rate limit, and never run a destructive or high-volume proof of concept. For any access-control or account bug, use two test accounts **you own** — never a real user's data.

## Raise the impact

On its own this is **P3**. It commonly escalates into `ato`, `xss`. Run `cfb chain csrf` to see the documented chains and their outcomes before you decide severity.

## Remediation (for the report)

Synchroniser or double-submit tokens; SameSite=Lax/Strict cookies; check Origin/Referer on state changes; never change state on GET.

## Before you report

1. `cfb new csrf -o findings/<name>.md` — a pre-filled template with the right CVSS default and remediation.
2. Fill in numbered reproduction steps, the raw request/response, and concrete (non-speculative) impact.
3. `cfb triage findings/<name>.md` — do not submit anything that is not **SUBMIT**.
4. `cfb report findings/<name>.md -p <platform>`.

## References

- [PortSwigger Academy — CSRF](https://portswigger.net/web-security/csrf)
- [OWASP Cross-Site Request Forgery Prevention Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/Cross-Site_Request_Forgery_Prevention_Cheat_Sheet.html)
- [Barth, Jackson & Mitchell — Robust Defenses for Cross-Site Request Forgery (ACM CCS 2008)](https://seclab.stanford.edu/websec/csrf/csrf.pdf)
