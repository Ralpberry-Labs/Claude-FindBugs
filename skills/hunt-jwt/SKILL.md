---
name: hunt-jwt
description: Hunt for JWT / token signature flaws (JWT attacks, JSON Web Token, alg none, algorithm confusion, kid injection). Use when testing a target for this class, triaging a candidate, or deciding severity. Covers detection signals, a safe non-destructive confirmation method, CVSS/VRT, remediation and primary references.
---

# Hunt: JWT / token signature flaws

> JSON Web Tokens are accepted without proper signature, algorithm or claim validation.

**OWASP Top 10:2025** A07:2025, A04:2025 · **OWASP API Top 10:2023** API2:2023 · **WSTG** WSTG-SESS-10 · **CWE** [CWE-347](https://cwe.mitre.org/data/definitions/347.html), [CWE-345](https://cwe.mitre.org/data/definitions/345.html), [CWE-287](https://cwe.mitre.org/data/definitions/287.html)
Typical severity **CVSS 7.5–9.8** · Bugcrowd VRT baseline **P1**.
Reference CVSS vector for an impactful instance: `CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:N` (adjust every metric to what you actually prove — `cfb cvss 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:N' --explain`).

## Where it lives

Parameters that often carry it: `token`, `jwt`, `access_token`, `id_token`, `auth`, `authorization`, `bearer`.
Paths/features worth checking: — (any feature matching the signals).

Run `cfb classify <url>` on a candidate endpoint — it raises this class with the reasons, and `cfb kb jwt` prints this methodology on demand.

## Detection signals

- alg:none accepted, or the signature is never verified
- weak HMAC secret that cracks offline
- RS256→HS256 algorithm confusion using the public key as the HMAC secret
- jku / jwk / x5u / kid header injection (kid path traversal or SQL)
- missing exp / nbf / aud / iss validation, or tokens valid after logout

## Confirm it safely

Tamper with a claim on a token for YOUR account (e.g. change your own user id to a second account you own) and show it is accepted.

**Non-negotiable:** stay in scope (`cfb scope check <url>`), stay within the engagement's rate limit, and never run a destructive or high-volume proof of concept. For any access-control or account bug, use two test accounts **you own** — never a real user's data.

## Raise the impact

On its own this is **P1**. It commonly escalates into `ato`, `bfla`. Run `cfb chain jwt` to see the documented chains and their outcomes before you decide severity.

## Remediation (for the report)

Pin the expected algorithm server-side; verify signatures with a vetted library; validate exp/nbf/aud/iss; ignore jku/jwk/x5u unless allow-listed (RFC 8725).

## Before you report

1. `cfb new jwt -o findings/<name>.md` — a pre-filled template with the right CVSS default and remediation.
2. Fill in numbered reproduction steps, the raw request/response, and concrete (non-speculative) impact.
3. `cfb triage findings/<name>.md` — do not submit anything that is not **SUBMIT**.
4. `cfb report findings/<name>.md -p <platform>`.

## References

- [PortSwigger Academy — JWT attacks](https://portswigger.net/web-security/jwt)
- [RFC 8725 — JSON Web Token Best Current Practices](https://www.rfc-editor.org/rfc/rfc8725)
- [OWASP JSON Web Token Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/JSON_Web_Token_for_Java_Cheat_Sheet.html)
