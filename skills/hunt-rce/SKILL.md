---
name: hunt-rce
description: Hunt for Remote code / OS command execution (remote code execution, RCE, command injection, OS command, shell). Use when testing a target for this class, triaging a candidate, or deciding severity. Covers detection signals, a safe non-destructive confirmation method, CVSS/VRT, remediation and primary references.
---

# Hunt: Remote code / OS command execution

> Attacker input reaches a shell, interpreter or code-evaluation sink on the server.

**OWASP Top 10:2025** A05:2025 · **WSTG** WSTG-INPV-12 · **CWE** [CWE-78](https://cwe.mitre.org/data/definitions/78.html), [CWE-77](https://cwe.mitre.org/data/definitions/77.html), [CWE-94](https://cwe.mitre.org/data/definitions/94.html)
Typical severity **CVSS 9.0–10.0** · Bugcrowd VRT baseline **P1**.
Reference CVSS vector for an impactful instance: `CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H` (adjust every metric to what you actually prove — `cfb cvss 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H' --explain`).

## Where it lives

Parameters that often carry it: `cmd`, `exec`, `command`, `execute`, `ping`, `host`, `ip`, `daemon`, `process`, `run`, `cli`, `code`, `eval`, `func`, `arg`.
Paths/features worth checking: `/ping`, `/exec`, `/debug`, `/admin/tools`, `/diagnostic`, `/healthcheck`.

Run `cfb classify <url>` on a candidate endpoint — it raises this class with the reasons, and `cfb kb rce` prints this methodology on demand.

## Detection signals

- parameters passed to system utilities (ping, nslookup, convert, ffmpeg, git, wkhtmltopdf)
- shell metacharacters (; | & $() backticks) change timing or output
- out-of-band DNS lookup of a unique subdomain you control
- eval()-style sinks in Node, Python, PHP or Ruby

## Confirm it safely

Confirm with a time delay (sleep 5) or an out-of-band DNS callback to a host you control. Only run harmless identity commands (id, whoami, hostname). Never read secrets, pivot, or persist.

**Non-negotiable:** stay in scope (`cfb scope check <url>`), stay within the engagement's rate limit, and never run a destructive or high-volume proof of concept. For any access-control or account bug, use two test accounts **you own** — never a real user's data.

## Remediation (for the report)

Avoid shelling out; call language APIs with argument arrays (no shell); strict allow-lists; run services with least privilege in a sandbox.

## Before you report

1. `cfb new rce -o findings/<name>.md` — a pre-filled template with the right CVSS default and remediation.
2. Fill in numbered reproduction steps, the raw request/response, and concrete (non-speculative) impact.
3. `cfb triage findings/<name>.md` — do not submit anything that is not **SUBMIT**.
4. `cfb report findings/<name>.md -p <platform>`.

## References

- [PortSwigger Academy — OS command injection](https://portswigger.net/web-security/os-command-injection)
- [OWASP OS Command Injection Defense Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/OS_Command_Injection_Defense_Cheat_Sheet.html)
