---
name: hunt-secrets-exposure
description: Hunt for Exposed secrets / credentials (exposed secrets, API keys, credentials in JS, .env, hardcoded keys). Use when testing a target for this class, triaging a candidate, or deciding severity. Covers detection signals, a safe non-destructive confirmation method, CVSS/VRT, remediation and primary references.
---

# Hunt: Exposed secrets / credentials

> API keys, tokens or private keys are shipped to clients or exposed in public files.

**OWASP Top 10:2025** A04:2025, A02:2025 · **WSTG** WSTG-INFO-05 · **CWE** [CWE-798](https://cwe.mitre.org/data/definitions/798.html), [CWE-312](https://cwe.mitre.org/data/definitions/312.html), [CWE-522](https://cwe.mitre.org/data/definitions/522.html)
Typical severity **CVSS 5.3–9.8** · Bugcrowd VRT baseline **P2**.
Reference CVSS vector for an impactful instance: `CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:N` (adjust every metric to what you actually prove — `cfb cvss 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:N' --explain`).

## Where it lives

Parameters that often carry it: — (not parameter-driven; see signals).
Paths/features worth checking: `.js`, `.map`, `/config`, `/env`, `/settings.json`.

Run `cfb classify <url>` on a candidate endpoint — it raises this class with the reasons, and `cfb kb secrets-exposure` prints this methodology on demand.

## Detection signals

- provider-prefixed keys (AKIA…, ghp_…, sk_live_…, xox…) in JS bundles or source maps
- high-entropy strings assigned to secret-like variable names
- private key blocks or service-account JSON in public paths

## Confirm it safely

Validate a key only with a read-only identity call (e.g. AWS sts:GetCallerIdentity) — never use it to read data, and report it immediately.

**Non-negotiable:** stay in scope (`cfb scope check <url>`), stay within the engagement's rate limit, and never run a destructive or high-volume proof of concept. For any access-control or account bug, use two test accounts **you own** — never a real user's data.

## Raise the impact

On its own this is **P2**. It commonly escalates into `cloud`, `ato`, `rce`. Run `cfb chain secrets-exposure` to see the documented chains and their outcomes before you decide severity.

## Remediation (for the report)

Revoke and rotate the credential first; move secrets server-side; add secret scanning to CI and pre-commit.

## Before you report

1. `cfb new secrets-exposure -o findings/<name>.md` — a pre-filled template with the right CVSS default and remediation.
2. Fill in numbered reproduction steps, the raw request/response, and concrete (non-speculative) impact.
3. `cfb triage findings/<name>.md` — do not submit anything that is not **SUBMIT**.
4. `cfb report findings/<name>.md -p <platform>`.

## References

- [Meli, McNiece & Reaves — How Bad Can It Git? Characterizing Secret Leakage in Public GitHub Repositories (NDSS 2019)](https://www.ndss-symposium.org/ndss-paper/how-bad-can-it-git-characterizing-secret-leakage-in-public-github-repositories/)
- [OWASP Secrets Management Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/Secrets_Management_Cheat_Sheet.html)
