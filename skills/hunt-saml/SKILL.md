---
name: hunt-saml
description: Hunt for SAML signature / assertion flaws (SAML, assertion, XML signature wrapping, SSO, single sign-on). Use when testing a target for this class, triaging a candidate, or deciding severity. Covers detection signals, a safe non-destructive confirmation method, CVSS/VRT, remediation and primary references.
---

# Hunt: SAML signature / assertion flaws

> SAML responses are accepted with missing, wrapped or misplaced signatures.

**OWASP Top 10:2025** A07:2025 · **WSTG** WSTG-ATHN-04 · **CWE** [CWE-347](https://cwe.mitre.org/data/definitions/347.html), [CWE-287](https://cwe.mitre.org/data/definitions/287.html)
Typical severity **CVSS 8.1–9.8** · Bugcrowd VRT baseline **P1**.
Reference CVSS vector for an impactful instance: `CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:N` (adjust every metric to what you actually prove — `cfb cvss 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:N' --explain`).

## Where it lives

Parameters that often carry it: `samlresponse`, `samlrequest`, `relaystate`.
Paths/features worth checking: `/saml`, `/sso`, `/acs`, `/saml2`.

Run `cfb classify <url>` on a candidate endpoint — it raises this class with the reasons, and `cfb kb saml` prints this methodology on demand.

## Detection signals

- signature removed entirely and the assertion still accepted
- XML signature wrapping (XSW) — signed element is not the one consumed
- comment injection in NameID (user@victim.com<!---->.attacker.com)
- audience / recipient / NotOnOrAfter not validated

## Confirm it safely

Modify an assertion for YOUR test identity only and show it is accepted.

**Non-negotiable:** stay in scope (`cfb scope check <url>`), stay within the engagement's rate limit, and never run a destructive or high-volume proof of concept. For any access-control or account bug, use two test accounts **you own** — never a real user's data.

## Raise the impact

On its own this is **P1**. It commonly escalates into `ato`. Run `cfb chain saml` to see the documented chains and their outcomes before you decide severity.

## Remediation (for the report)

Use a maintained SAML library; validate the signature over the exact element consumed; check audience, recipient and validity windows; reject DTDs.

## Before you report

1. `cfb new saml -o findings/<name>.md` — a pre-filled template with the right CVSS default and remediation.
2. Fill in numbered reproduction steps, the raw request/response, and concrete (non-speculative) impact.
3. `cfb triage findings/<name>.md` — do not submit anything that is not **SUBMIT**.
4. `cfb report findings/<name>.md -p <platform>`.

## References

- [Somorovsky et al. — On Breaking SAML: Be Whoever You Want to Be (USENIX Security 2012)](https://www.usenix.org/conference/usenixsecurity12/technical-sessions/presentation/somorovsky)
- [OWASP SAML Security Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/SAML_Security_Cheat_Sheet.html)
