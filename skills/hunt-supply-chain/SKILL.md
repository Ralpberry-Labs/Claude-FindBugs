---
name: hunt-supply-chain
description: Hunt for Software supply chain exposure (supply chain, dependency confusion, CI/CD, SBOM, outdated components). Use when testing a target for this class, triaging a candidate, or deciding severity. Covers detection signals, a safe non-destructive confirmation method, CVSS/VRT, remediation and primary references.
---

# Hunt: Software supply chain exposure

> Dependency confusion, hijackable packages or CDNs, and exposed CI/CD let attackers inject code.

**OWASP Top 10:2025** A03:2025, A08:2025 · **OWASP API Top 10:2023** API10:2023 · **CWE** [CWE-1357](https://cwe.mitre.org/data/definitions/1357.html), [CWE-829](https://cwe.mitre.org/data/definitions/829.html), [CWE-494](https://cwe.mitre.org/data/definitions/494.html)
Typical severity **CVSS 6.5–10.0** · Bugcrowd VRT baseline **P1**.
Reference CVSS vector for an impactful instance: `CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:C/C:H/I:H/A:H` (adjust every metric to what you actually prove — `cfb cvss 'CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:C/C:H/I:H/A:H' --explain`).

## Where it lives

Parameters that often carry it: — (not parameter-driven; see signals).
Paths/features worth checking: `/package.json`, `/package-lock.json`, `/yarn.lock`, `/composer.json`, `.map`.

Run `cfb classify <url>` on a candidate endpoint — it raises this class with the reasons, and `cfb kb supply-chain` prints this methodology on demand.

## Detection signals

- internal package names leaked in package.json / lockfiles / source maps but unclaimed publicly
- scripts loaded from expired domains or abandoned CDN / S3 paths
- exposed CI dashboards, runners or build logs with secrets
- outdated components with known CVEs (A03:2025 / formerly A06:2021)

## Confirm it safely

For dependency confusion, publish only a NON-functional placeholder that phones home with the hostname via DNS — and only if the program explicitly allows it.

**Non-negotiable:** stay in scope (`cfb scope check <url>`), stay within the engagement's rate limit, and never run a destructive or high-volume proof of concept. For any access-control or account bug, use two test accounts **you own** — never a real user's data.

## Raise the impact

On its own this is **P1**. It commonly escalates into `rce`, `secrets-exposure`. Run `cfb chain supply-chain` to see the documented chains and their outcomes before you decide severity.

## Remediation (for the report)

Scoped/namespaced packages and registry pinning; lockfiles with integrity hashes; SRI for third-party scripts; SBOMs and continuous CVE monitoring; harden CI.

## Before you report

1. `cfb new supply-chain -o findings/<name>.md` — a pre-filled template with the right CVSS default and remediation.
2. Fill in numbered reproduction steps, the raw request/response, and concrete (non-speculative) impact.
3. `cfb triage findings/<name>.md` — do not submit anything that is not **SUBMIT**.
4. `cfb report findings/<name>.md -p <platform>`.

## References

- [Alex Birsan — Dependency Confusion (2021)](https://medium.com/@alex.birsan/dependency-confusion-4a5d60fec610)
- [OWASP A03:2025 Software Supply Chain Failures](https://owasp.org/Top10/2025/)
- [Ladisa et al. — SoK: Taxonomy of Attacks on Open-Source Software Supply Chains (IEEE S&P 2023)](https://arxiv.org/abs/2204.04008)
