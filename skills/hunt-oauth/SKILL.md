---
name: hunt-oauth
description: Hunt for OAuth 2.0 / OpenID Connect flaws (OAuth, OpenID Connect, OIDC, redirect_uri, state, SSO, account takeover). Use when testing a target for this class, triaging a candidate, or deciding severity. Covers detection signals, a safe non-destructive confirmation method, CVSS/VRT, remediation and primary references.
---

# Hunt: OAuth 2.0 / OpenID Connect flaws

> Weak redirect_uri, state, nonce or token handling in OAuth/OIDC flows leads to account takeover.

**OWASP Top 10:2025** A07:2025, A01:2025 · **OWASP API Top 10:2023** API2:2023 · **WSTG** WSTG-ATHZ-05 · **CWE** [CWE-601](https://cwe.mitre.org/data/definitions/601.html), [CWE-352](https://cwe.mitre.org/data/definitions/352.html), [CWE-346](https://cwe.mitre.org/data/definitions/346.html), [CWE-287](https://cwe.mitre.org/data/definitions/287.html)
Typical severity **CVSS 7.1–9.6** · Bugcrowd VRT baseline **P2**.
Reference CVSS vector for an impactful instance: `CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:U/C:H/I:H/A:N` (adjust every metric to what you actually prove — `cfb cvss 'CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:U/C:H/I:H/A:N' --explain`).

## Where it lives

Parameters that often carry it: `redirect_uri`, `client_id`, `response_type`, `state`, `code`, `scope`, `nonce`, `response_mode`.
Paths/features worth checking: `/oauth`, `/authorize`, `/oauth2`, `/callback`, `/.well-known/openid-configuration`, `/sso`.

Run `cfb classify <url>` on a candidate endpoint — it raises this class with the reasons, and `cfb kb oauth` prints this methodology on demand.

## Detection signals

- redirect_uri accepts other paths, subdomains or open-redirect chains
- missing or unchecked state parameter (login CSRF / forced account linking)
- tokens in URL fragments leaked through Referer or postMessage
- id_token aud / iss / nonce / signature not validated
- authorization codes reusable or not bound to the client (PKCE missing)

## Confirm it safely

Demonstrate token or code leakage to a host you control using only YOUR test account.

**Non-negotiable:** stay in scope (`cfb scope check <url>`), stay within the engagement's rate limit, and never run a destructive or high-volume proof of concept. For any access-control or account bug, use two test accounts **you own** — never a real user's data.

## Raise the impact

On its own this is **P2**. It commonly escalates into `ato`, `open-redirect`. Run `cfb chain oauth` to see the documented chains and their outcomes before you decide severity.

## Remediation (for the report)

Exact-match redirect_uri allow-lists; require state and PKCE; validate every id_token claim; follow RFC 9700 (OAuth 2.0 Security BCP).

## Before you report

1. `cfb new oauth -o findings/<name>.md` — a pre-filled template with the right CVSS default and remediation.
2. Fill in numbered reproduction steps, the raw request/response, and concrete (non-speculative) impact.
3. `cfb triage findings/<name>.md` — do not submit anything that is not **SUBMIT**.
4. `cfb report findings/<name>.md -p <platform>`.

## References

- [PortSwigger Academy — OAuth 2.0 authentication vulnerabilities](https://portswigger.net/web-security/oauth)
- [RFC 9700 — Best Current Practice for OAuth 2.0 Security](https://www.rfc-editor.org/rfc/rfc9700)
- [Michael Stepankin — Hidden OAuth Attack Vectors (PortSwigger Research, 2021)](https://portswigger.net/research/hidden-oauth-attack-vectors)
