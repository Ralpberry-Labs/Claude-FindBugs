---
name: hunt-subdomain-takeover
description: Hunt for Subdomain takeover (subdomain takeover, dangling CNAME, unclaimed cloud resource). Use when testing a target for this class, triaging a candidate, or deciding severity. Covers detection signals, a safe non-destructive confirmation method, CVSS/VRT, remediation and primary references.
---

# Hunt: Subdomain takeover

> A DNS record points at a deprovisioned third-party resource that an attacker can claim.

**OWASP Top 10:2025** A02:2025 · **OWASP API Top 10:2023** API9:2023 · **WSTG** WSTG-CONF-10 · **CWE** [CWE-350](https://cwe.mitre.org/data/definitions/350.html), [CWE-672](https://cwe.mitre.org/data/definitions/672.html)
Typical severity **CVSS 5.4–9.3** · Bugcrowd VRT baseline **P2**.
Reference CVSS vector for an impactful instance: `CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:H/A:N` (adjust every metric to what you actually prove — `cfb cvss 'CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:H/A:N' --explain`).

## Where it lives

Parameters that often carry it: — (not parameter-driven; see signals).
Paths/features worth checking: — (any feature matching the signals).

Run `cfb classify <url>` on a candidate endpoint — it raises this class with the reasons, and `cfb kb subdomain-takeover` prints this methodology on demand.

## Detection signals

- CNAME to a cloud service returning a provider 'no such bucket / app / site' fingerprint
- dangling NS delegations
- NXDOMAIN CNAME targets

## Confirm it safely

Claim the resource and serve a harmless, unlisted proof page (e.g. a random-token HTML comment) — never serve content to real users, and release it after the report.

**Non-negotiable:** stay in scope (`cfb scope check <url>`), stay within the engagement's rate limit, and never run a destructive or high-volume proof of concept. For any access-control or account bug, use two test accounts **you own** — never a real user's data.

## Raise the impact

On its own this is **P2**. It commonly escalates into `xss`, `oauth`, `cors`. Run `cfb chain subdomain-takeover` to see the documented chains and their outcomes before you decide severity.

## Remediation (for the report)

Remove DNS records before deprovisioning resources; continuously monitor for dangling CNAMEs; use provider domain-verification features.

## Before you report

1. `cfb new subdomain-takeover -o findings/<name>.md` — a pre-filled template with the right CVSS default and remediation.
2. Fill in numbered reproduction steps, the raw request/response, and concrete (non-speculative) impact.
3. `cfb triage findings/<name>.md` — do not submit anything that is not **SUBMIT**.
4. `cfb report findings/<name>.md -p <platform>`.

## References

- [OWASP WSTG — Test for Subdomain Takeover](https://owasp.org/www-project-web-security-testing-guide/latest/4-Web_Application_Security_Testing/02-Configuration_and_Deployment_Management_Testing/10-Test_for_Subdomain_Takeover)
- [Liu, Hao, Wang & Wang — All Your DNS Records Point to Us (ACM CCS 2016)](https://dl.acm.org/doi/10.1145/2976749.2978387)
- [can-i-take-over-xyz (community fingerprint list)](https://github.com/EdOverflow/can-i-take-over-xyz)
