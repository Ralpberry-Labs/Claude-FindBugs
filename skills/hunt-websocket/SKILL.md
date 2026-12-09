---
name: hunt-websocket
description: Hunt for Cross-site WebSocket hijacking (WebSocket, cross-site WebSocket hijacking, CSWSH, socket.io). Use when testing a target for this class, triaging a candidate, or deciding severity. Covers detection signals, a safe non-destructive confirmation method, CVSS/VRT, remediation and primary references.
---

# Hunt: Cross-site WebSocket hijacking

> WebSocket handshakes authenticated only by cookies, without Origin checks, can be driven cross-site.

**OWASP Top 10:2025** A01:2025 · **WSTG** WSTG-CLNT-10 · **CWE** [CWE-1385](https://cwe.mitre.org/data/definitions/1385.html), [CWE-346](https://cwe.mitre.org/data/definitions/346.html)
Typical severity **CVSS 5.3–8.1** · Bugcrowd VRT baseline **P3**.
Reference CVSS vector for an impactful instance: `CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:U/C:H/I:L/A:N` (adjust every metric to what you actually prove — `cfb cvss 'CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:U/C:H/I:L/A:N' --explain`).

## Where it lives

Parameters that often carry it: — (not parameter-driven; see signals).
Paths/features worth checking: `/ws`, `/socket`, `/socket.io`, `/realtime`, `/cable`.

Run `cfb classify <url>` on a candidate endpoint — it raises this class with the reasons, and `cfb kb websocket` prints this methodology on demand.

## Detection signals

- Upgrade: websocket handshake accepted from a foreign Origin
- no per-connection token; cookies alone authenticate the socket
- messages carry injectable data (XSS / SQLi through the socket)

## Confirm it safely

From an origin you control, open a socket as YOUR test user and read your own data.

**Non-negotiable:** stay in scope (`cfb scope check <url>`), stay within the engagement's rate limit, and never run a destructive or high-volume proof of concept. For any access-control or account bug, use two test accounts **you own** — never a real user's data.

## Raise the impact

On its own this is **P3**. It commonly escalates into `info-disclosure`, `xss`. Run `cfb chain websocket` to see the documented chains and their outcomes before you decide severity.

## Remediation (for the report)

Validate Origin on the handshake; require a token in the first message; apply the same authorisation and input validation as HTTP endpoints.

## Before you report

1. `cfb new websocket -o findings/<name>.md` — a pre-filled template with the right CVSS default and remediation.
2. Fill in numbered reproduction steps, the raw request/response, and concrete (non-speculative) impact.
3. `cfb triage findings/<name>.md` — do not submit anything that is not **SUBMIT**.
4. `cfb report findings/<name>.md -p <platform>`.

## References

- [PortSwigger Academy — WebSockets security](https://portswigger.net/web-security/websockets)
- [OWASP WSTG — Testing WebSockets](https://owasp.org/www-project-web-security-testing-guide/latest/4-Web_Application_Security_Testing/11-Client-side_Testing/10-Testing_WebSockets)
