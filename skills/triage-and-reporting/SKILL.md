---
name: triage-and-reporting
description: How to triage a security finding and write a report that gets accepted — before a human triager sees it. Use when you have a candidate bug, when writing or reviewing a vulnerability report, when setting severity, or when a report was marked informative/duplicate/N-A. Covers the Proof Gate, CVSS, the common non-qualifying list, de-duplication, safe proof of concept, and the platform report formats.
---

# Triage and reporting

Most rejected bug-bounty reports fail for a handful of predictable reasons: out of scope, not reproducible, no demonstrated impact, on the non-qualifying list, a duplicate, or inflated severity. The **Proof Gate** checks all of them before you submit, plus two things that protect *you*: a proof of concept that stayed safe, and a report that does not leak secrets or PII.

```
cfb triage findings/<name>.md
```

## A finding file

Markdown with TOML front matter:

```
+++
title    = "IDOR on /api/invoices/{id} exposes other customers' invoices"
class    = "idor"
target   = "https://api.example.com/api/invoices/1043"
cvss     = "CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:N/A:N"
+++

## Summary
## Steps to reproduce
## Impact
## Evidence
## Remediation
```

`cfb new <class> -o findings/<name>.md` gives you a template pre-filled with the right CVSS default and remediation for the class.

## The gate verdicts

- **SUBMIT** — scope, reproducibility, impact, CVSS and hygiene all pass. Report-ready.
- **STRENGTHEN** — fixable gaps. The gate lists each fix: tighten the title (class + component + impact), make steps a numbered list a stranger can follow, replace speculative impact ("could potentially…") with what you actually demonstrated, align the CVSS vector, add the raw request/response.
- **NEEDS-CHAIN** — valid but usually non-qualifying alone (open redirect, missing headers, CORS without credentialed data, verbose errors, self-XSS). Chain it to real impact first — see the `attack-chaining` skill — or set it aside.
- **KILL** — out of scope, or on the always-excluded list (DoS, SPF/DKIM/DMARC, logout CSRF, tabnabbing, best-practice-only). Do not submit.

Never edit a finding just to pass the gate — the gate protects your reputation with the program. If the impact is not real, the verdict is correct.

## Severity: CVSS done right

```
cfb cvss 'CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:N/A:N' --explain
cfb cvss build --av N --ac L --pr L --ui N --s U --c H --i N --a N
```

The scorer implements the FIRST CVSS v3.1 specification exactly, and validates v4.0 vectors. Common honesty checks the gate enforces:

- **Privileges Required** is `N` only if a completely unauthenticated attacker can do it; if you needed to log in, it is `L`.
- **Scope** is `C` (changed) only when the impact crosses a security boundary (SSRF reaching the cloud metadata service, stored XSS running in other users' sessions). Do not set `C` for reach.
- **User Interaction** is `R` for reflected XSS, CSRF and clickjacking — a victim has to do something.
- Match the qualitative severity you claim to the number the vector produces.

The engine maps each class to CWE, OWASP Top 10:2025, OWASP API Top 10:2023 and WSTG automatically, so your report is standards-mapped without extra work.

## De-duplication

If you have logged the issue before, the gate says so (fingerprint = rule + target + class). Across a program, search for your own prior reports and the program's disclosed reports before submitting; a near-duplicate with better impact is worth noting as such.

## Safe proof of concept

The gate fails a report whose PoC looks destructive or high-volume (DROP/DELETE, `rm -rf`, thousands of requests, mass email). Re-prove with the minimal, reversible method from the class's `hunt-*` skill: a constant read, a time delay, an out-of-band callback, two accounts you own.

## Platform formats

```
cfb report findings/<name>.md -p hackerone   # or bugcrowd, intigriti, yeswehack, immunefi, pentest
cfb report --html -o report.html             # whole-engagement summary from the ledger
```

Each renders the same finding into the shape that platform expects (HackerOne sections, Bugcrowd VRT table, Immunefi risk breakdown, a pentest-style write-up), with the standards mapping and references filled in.

**You submit it — the tool drafts, the human decides.**

## References
- [FIRST CVSS v3.1 specification](https://www.first.org/cvss/v3.1/specification-document) · [CVSS v4.0](https://www.first.org/cvss/v4.0/)
- [Bugcrowd Vulnerability Rating Taxonomy](https://bugcrowd.com/vrt)
- [CWE Top 25 (2025)](https://cwe.mitre.org/top25/) · [OWASP Top 10:2025](https://owasp.org/Top10/)
- [PortSwigger — How to write a great vulnerability report](https://portswigger.net/web-security)
