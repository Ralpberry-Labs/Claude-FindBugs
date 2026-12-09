---
name: hunt-deserialization
description: Hunt for Insecure deserialization (insecure deserialization, Java/PHP/.NET/pickle gadget chains, ysoserial). Use when testing a target for this class, triaging a candidate, or deciding severity. Covers detection signals, a safe non-destructive confirmation method, CVSS/VRT, remediation and primary references.
---

# Hunt: Insecure deserialization

> Untrusted serialized objects are deserialised, triggering gadget chains (often RCE).

**OWASP Top 10:2025** A08:2025 · **WSTG** WSTG-INPV-11 · **CWE** [CWE-502](https://cwe.mitre.org/data/definitions/502.html)
Typical severity **CVSS 8.1–10.0** · Bugcrowd VRT baseline **P1**.
Reference CVSS vector for an impactful instance: `CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H` (adjust every metric to what you actually prove — `cfb cvss 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H' --explain`).

## Where it lives

Parameters that often carry it: `data`, `state`, `object`, `session`, `viewstate`, `__viewstate`, `token`, `payload`, `serialized`.
Paths/features worth checking: — (any feature matching the signals).

Run `cfb classify <url>` on a candidate endpoint — it raises this class with the reasons, and `cfb kb deserialization` prints this methodology on demand.

## Detection signals

- Java serialized data: base64 rO0AB… or hex AC ED 00 05
- PHP serialized objects (O:8:"stdClass":…) in cookies or parameters
- .NET ViewState without MAC; BinaryFormatter or Json.NET TypeNameHandling
- Python pickle or Ruby Marshal blobs
- a DNS-only gadget (e.g. URLDNS) confirms deserialisation without executing code

## Confirm it safely

Use a DNS-only probe gadget to prove attacker data is deserialised without executing code.

**Non-negotiable:** stay in scope (`cfb scope check <url>`), stay within the engagement's rate limit, and never run a destructive or high-volume proof of concept. For any access-control or account bug, use two test accounts **you own** — never a real user's data.

## Raise the impact

On its own this is **P1**. It commonly escalates into `rce`. Run `cfb chain deserialization` to see the documented chains and their outcomes before you decide severity.

## Remediation (for the report)

Never deserialise untrusted data with native formats; use data-only formats (JSON) with schema validation; sign and verify any serialized state; use look-ahead class allow-lists.

## Before you report

1. `cfb new deserialization -o findings/<name>.md` — a pre-filled template with the right CVSS default and remediation.
2. Fill in numbered reproduction steps, the raw request/response, and concrete (non-speculative) impact.
3. `cfb triage findings/<name>.md` — do not submit anything that is not **SUBMIT**.
4. `cfb report findings/<name>.md -p <platform>`.

## References

- [PortSwigger Academy — Insecure deserialization](https://portswigger.net/web-security/deserialization)
- [OWASP Deserialization Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/Deserialization_Cheat_Sheet.html)
- [Frohoff & Lawrence — Marshalling Pickles (AppSecCali 2015)](https://frohoff.github.io/appseccali-marshalling-pickles/)
