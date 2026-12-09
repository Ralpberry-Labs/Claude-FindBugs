---
name: hunt-lfi
description: Hunt for Path traversal / local file inclusion (path traversal, local file inclusion, LFI, directory traversal, ../). Use when testing a target for this class, triaging a candidate, or deciding severity. Covers detection signals, a safe non-destructive confirmation method, CVSS/VRT, remediation and primary references.
---

# Hunt: Path traversal / local file inclusion

> File paths built from user input let an attacker read (or include) arbitrary files.

**OWASP Top 10:2025** A01:2025 · **WSTG** WSTG-ATHZ-01 · **CWE** [CWE-22](https://cwe.mitre.org/data/definitions/22.html), [CWE-98](https://cwe.mitre.org/data/definitions/98.html)
Typical severity **CVSS 5.3–9.8** · Bugcrowd VRT baseline **P2**.
Reference CVSS vector for an impactful instance: `CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N` (adjust every metric to what you actually prove — `cfb cvss 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N' --explain`).

## Where it lives

Parameters that often carry it: `file`, `filename`, `path`, `page`, `template`, `include`, `doc`, `document`, `folder`, `dir`, `download`, `load`, `read`, `view`, `img`, `image`, `lang`, `locale`.
Paths/features worth checking: `/download`, `/file`, `/static`, `/export`, `/view`.

Run `cfb classify <url>` on a candidate endpoint — it raises this class with the reasons, and `cfb kb lfi` prints this methodology on demand.

## Detection signals

- ../ sequences (and encodings ..%2f, ..%252f, ....//) change which file is served
- absolute paths are accepted (/etc/hostname, C:\Windows\win.ini)
- PHP wrappers (php://filter) in include parameters
- download / export endpoints taking a filename

## Confirm it safely

Read a harmless world-readable file (/etc/hostname, win.ini) to prove traversal; never pull credentials, keys or application secrets.

**Non-negotiable:** stay in scope (`cfb scope check <url>`), stay within the engagement's rate limit, and never run a destructive or high-volume proof of concept. For any access-control or account bug, use two test accounts **you own** — never a real user's data.

## Raise the impact

On its own this is **P2**. It commonly escalates into `rce`, `info-disclosure`. Run `cfb chain lfi` to see the documented chains and their outcomes before you decide severity.

## Remediation (for the report)

Map user choices to server-side IDs rather than paths; canonicalise and verify the path stays inside an allowed base directory; least privilege for the service account.

## Before you report

1. `cfb new lfi -o findings/<name>.md` — a pre-filled template with the right CVSS default and remediation.
2. Fill in numbered reproduction steps, the raw request/response, and concrete (non-speculative) impact.
3. `cfb triage findings/<name>.md` — do not submit anything that is not **SUBMIT**.
4. `cfb report findings/<name>.md -p <platform>`.

## References

- [PortSwigger Academy — Path traversal](https://portswigger.net/web-security/file-path-traversal)
- [OWASP WSTG — Testing Directory Traversal File Include](https://owasp.org/www-project-web-security-testing-guide/latest/4-Web_Application_Security_Testing/05-Authorization_Testing/01-Testing_Directory_Traversal_File_Include)
