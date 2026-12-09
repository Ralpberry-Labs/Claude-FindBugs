---
name: hunt-file-upload
description: Hunt for Unrestricted file upload (file upload, unrestricted upload, web shell, SVG upload, extension bypass). Use when testing a target for this class, triaging a candidate, or deciding severity. Covers detection signals, a safe non-destructive confirmation method, CVSS/VRT, remediation and primary references.
---

# Hunt: Unrestricted file upload

> Uploaded files are stored or served in a way that executes code or attacks other users.

**OWASP Top 10:2025** A06:2025, A05:2025 · **WSTG** WSTG-BUSL-08, WSTG-BUSL-09 · **CWE** [CWE-434](https://cwe.mitre.org/data/definitions/434.html), [CWE-646](https://cwe.mitre.org/data/definitions/646.html)
Typical severity **CVSS 5.4–10.0** · Bugcrowd VRT baseline **P1**.
Reference CVSS vector for an impactful instance: `CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H` (adjust every metric to what you actually prove — `cfb cvss 'CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H' --explain`).

## Where it lives

Parameters that often carry it: `file`, `upload`, `avatar`, `image`, `attachment`, `document`, `photo`.
Paths/features worth checking: `/upload`, `/avatar`, `/import`, `/attachments`, `/media`.

Run `cfb classify <url>` on a candidate endpoint — it raises this class with the reasons, and `cfb kb file-upload` prints this methodology on demand.

## Detection signals

- server-executable extensions accepted (.php, .jsp, .aspx, .phtml)
- SVG / HTML uploads served inline from the main origin (stored XSS)
- extension vs magic-byte vs Content-Type mismatch; double extensions; trailing dots
- filename used in the storage path (path traversal)

## Confirm it safely

Upload a harmless file that proves execution or inline rendering (e.g. a script that only prints a unique string) and delete it afterwards.

**Non-negotiable:** stay in scope (`cfb scope check <url>`), stay within the engagement's rate limit, and never run a destructive or high-volume proof of concept. For any access-control or account bug, use two test accounts **you own** — never a real user's data.

## Raise the impact

On its own this is **P1**. It commonly escalates into `rce`, `xss`, `lfi`. Run `cfb chain file-upload` to see the documented chains and their outcomes before you decide severity.

## Remediation (for the report)

Allow-list extensions and verify content; rename to random IDs; store outside the web root or on a separate sandbox domain; Content-Disposition: attachment.

## Before you report

1. `cfb new file-upload -o findings/<name>.md` — a pre-filled template with the right CVSS default and remediation.
2. Fill in numbered reproduction steps, the raw request/response, and concrete (non-speculative) impact.
3. `cfb triage findings/<name>.md` — do not submit anything that is not **SUBMIT**.
4. `cfb report findings/<name>.md -p <platform>`.

## References

- [PortSwigger Academy — File upload vulnerabilities](https://portswigger.net/web-security/file-upload)
- [OWASP File Upload Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/File_Upload_Cheat_Sheet.html)
