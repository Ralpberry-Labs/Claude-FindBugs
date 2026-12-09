---
name: hunt-tls
description: Hunt for Transport security weaknesses (TLS, SSL, certificate, HTTPS, HSTS, weak cipher, transport security). Use when testing a target for this class, triaging a candidate, or deciding severity. Covers detection signals, a safe non-destructive confirmation method, CVSS/VRT, remediation and primary references.
---

# Hunt: Transport security weaknesses

> Invalid, expired or weak TLS, or missing HTTPS enforcement.

**OWASP Top 10:2025** A04:2025 · **WSTG** WSTG-CRYP-01 · **CWE** [CWE-319](https://cwe.mitre.org/data/definitions/319.html), [CWE-295](https://cwe.mitre.org/data/definitions/295.html), [CWE-326](https://cwe.mitre.org/data/definitions/326.html)
Typical severity **CVSS 3.1–7.4** · Bugcrowd VRT baseline **P4**.
Reference CVSS vector for an impactful instance: `CVSS:3.1/AV:A/AC:H/PR:N/UI:N/S:U/C:H/I:L/A:N` (adjust every metric to what you actually prove — `cfb cvss 'CVSS:3.1/AV:A/AC:H/PR:N/UI:N/S:U/C:H/I:L/A:N' --explain`).

## Where it lives

Parameters that often carry it: — (not parameter-driven; see signals).
Paths/features worth checking: — (any feature matching the signals).

Run `cfb classify <url>` on a candidate endpoint — it raises this class with the reasons, and `cfb kb tls` prints this methodology on demand.

## Detection signals

- certificate invalid, expired, or for the wrong host
- HTTP served without redirect to HTTPS; no HSTS
- legacy protocol versions (TLS 1.0/1.1) or weak ciphers

## Confirm it safely

Record the handshake details; no active attack needed.

**Non-negotiable:** stay in scope (`cfb scope check <url>`), stay within the engagement's rate limit, and never run a destructive or high-volume proof of concept. For any access-control or account bug, use two test accounts **you own** — never a real user's data.

## Raise the impact

On its own this is **P4**. It commonly escalates into `session`. Run `cfb chain tls` to see the documented chains and their outcomes before you decide severity.

## Remediation (for the report)

TLS 1.2+ only with modern ciphers; automated certificate renewal; HSTS with preload.

## Before you report

1. `cfb new tls -o findings/<name>.md` — a pre-filled template with the right CVSS default and remediation.
2. Fill in numbered reproduction steps, the raw request/response, and concrete (non-speculative) impact.
3. `cfb triage findings/<name>.md` — do not submit anything that is not **SUBMIT**.
4. `cfb report findings/<name>.md -p <platform>`.

## References

- [OWASP Transport Layer Security Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/Transport_Layer_Security_Cheat_Sheet.html)
- [Mozilla Server Side TLS Guidelines](https://wiki.mozilla.org/Security/Server_Side_TLS)
