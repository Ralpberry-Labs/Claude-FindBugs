---
name: hunt-prototype-pollution
description: Hunt for Prototype pollution (prototype pollution, __proto__, constructor, Node.js gadget). Use when testing a target for this class, triaging a candidate, or deciding severity. Covers detection signals, a safe non-destructive confirmation method, CVSS/VRT, remediation and primary references.
---

# Hunt: Prototype pollution

> Attacker-controlled keys like __proto__ modify JavaScript object prototypes (client XSS or server RCE).

**OWASP Top 10:2025** A05:2025 · **WSTG** WSTG-CLNT-01 · **CWE** [CWE-1321](https://cwe.mitre.org/data/definitions/1321.html)
Typical severity **CVSS 5.3–9.8** · Bugcrowd VRT baseline **P2**.
Reference CVSS vector for an impactful instance: `CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:H/A:H` (adjust every metric to what you actually prove — `cfb cvss 'CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:H/A:H' --explain`).

## Where it lives

Parameters that often carry it: `__proto__`, `constructor`, `prototype`, `merge`, `extend`, `options`, `config`.
Paths/features worth checking: — (any feature matching the signals).

Run `cfb classify <url>` on a candidate endpoint — it raises this class with the reasons, and `cfb kb prototype-pollution` prints this methodology on demand.

## Detection signals

- __proto__ / constructor[prototype] keys accepted in JSON bodies or query strings
- a polluted property appears on unrelated objects (e.g. ?__proto__[cfbprobe]=1)
- client gadgets that read undefined properties into sinks (DOM XSS)
- server gadgets: child_process options, template engine options, status-code reflection

## Confirm it safely

Pollute a unique harmless property and observe it (e.g. a JSON-spaces or status-code change). Never pollute properties that could crash a shared server process.

**Non-negotiable:** stay in scope (`cfb scope check <url>`), stay within the engagement's rate limit, and never run a destructive or high-volume proof of concept. For any access-control or account bug, use two test accounts **you own** — never a real user's data.

## Raise the impact

On its own this is **P2**. It commonly escalates into `xss`, `rce`. Run `cfb chain prototype-pollution` to see the documented chains and their outcomes before you decide severity.

## Remediation (for the report)

Use Object.create(null) / Map for user-keyed data; block __proto__ / constructor / prototype keys in merge utilities; Object.freeze(Object.prototype) where feasible.

## Before you report

1. `cfb new prototype-pollution -o findings/<name>.md` — a pre-filled template with the right CVSS default and remediation.
2. Fill in numbered reproduction steps, the raw request/response, and concrete (non-speculative) impact.
3. `cfb triage findings/<name>.md` — do not submit anything that is not **SUBMIT**.
4. `cfb report findings/<name>.md -p <platform>`.

## References

- [PortSwigger Academy — Prototype pollution](https://portswigger.net/web-security/prototype-pollution)
- [Olivier Arteau — Prototype Pollution Attacks in NodeJS Applications (NorthSec 2018)](https://github.com/HoLyVieR/prototype-pollution-nsec18)
- [Shcherbakov, Balliu & Staicu — Silent Spring: Prototype Pollution Leads to RCE in Node.js (USENIX Security 2023)](https://www.usenix.org/system/files/usenixsecurity23-shcherbakov.pdf)
