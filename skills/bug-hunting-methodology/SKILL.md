---
name: bug-hunting-methodology
description: The overall method for authorized web bug-hunting and penetration testing — how to run an engagement end to end. Use at the start of any security test, bug-bounty, red-team or pentest task, or when deciding what to do next. Covers the phased workflow (authorize, recon, map, hunt, escalate, prove, report), the mindset, and how the Claude-FindBugs engine and the hunt-* skills fit together. Grounded in OWASP WSTG, NIST SP 800-115 and PTES.
---

# Bug-hunting methodology

A repeatable, standards-based way to test a web target you are **authorized** to test. It follows the shape of the OWASP Web Security Testing Guide (WSTG v4.2), NIST SP 800-115 ("Technical Guide to Information Security Testing and Assessment") and the Penetration Testing Execution Standard (PTES): plan, gather, analyze, exploit minimally, report.

The single rule that overrides every technique below: **you may only test assets you are authorized to test, and you may only do what the authorization permits.** Testing out of scope is, at best, a wasted report and, at worst, a crime. Claude-FindBugs enforces this with a fail-closed scope engine — but the judgment is yours.

## The loop

### 0. Authorize (pre-engagement)
Before any traffic, there must be a written basis: a public bug-bounty policy, a VDP, or a signed rules-of-engagement document. Create the engagement record so the tooling (and you) can check it:

```
cfb init <name> --platform hackerone   # or bugcrowd/intigriti/yeswehack/immunefi/private/vdp
```

Fill in `authorization` (what permits this test) and build `scope.txt`. If the program publishes a scope page, paste it into `cfb scope import -` and review every line. Read the program's **exclusions** and **non-qualifying** list now — they decide what is worth your time. Honour rate limits and any required identifying header (set `identify` in `engagement.toml`). See the `authorization-and-scope` skill.

### 1. Reconnaissance (WSTG-INFO)
Map the real attack surface, not just the one marketing page.

```
cfb recon            # passive CT logs + web archive, scope-filtered active probing, fingerprinting, JS analysis
```

This finds subdomains, live hosts, technologies, exposed files and secrets in JavaScript, and writes `recon/manifest.json`. Passive sources (crt.sh, the Internet Archive) never touch the target; active probing goes only to in-scope hosts, through the rate limiter, and stops at the scope boundary even across redirects.

### 2. Map & prioritise
You cannot test everything, so rank. The surface is scored by likely impact:

```
cfb surface          # URL patterns ranked by their strongest vulnerability hypotheses
cfb next             # the highest-value UNTESTED (endpoint, class) pairs
```

For each candidate, load the specific playbook — the `hunt-<class>` skill auto-loads by topic, or run `cfb kb <class>` for the detection signals and the **safe confirmation** method. Think like an attacker: where does user input cross a trust boundary? What does the app *assume* that you can break (business logic)? Which objects can you reference that are not yours (access control — the #1 category in OWASP Top 10:2025)?

### 3. Hunt
Test one hypothesis at a time with the **least-invasive differential** that proves it. Record what you learn so a later session (yours or an agent's) does not repeat it:

```
cfb ledger mark <pattern> <class> not-vulnerable --note "tried X, server rejects Y"
cfb ledger mark <pattern> <class> finding --note "confirmed, see findings/..."
```

Breadth first (every endpoint gets the quick high-signal checks), then depth on anything that reacts. Access-control and business-logic bugs dominate real payouts and scanners miss them — spend your human attention there.

### 4. Escalate (raise impact)
A triager rewards impact. A lone open redirect is P4; in an OAuth `redirect_uri` it is account takeover. When you confirm something, ask what it unlocks:

```
cfb chain --from-ledger       # documented chains from everything you have found
cfb chain open-redirect oauth # or explore a specific pair
```

### 5. Prove safely
The proof of concept must demonstrate impact **without** causing harm:
- read a constant or your own data, never a real customer's;
- use a time delay or an out-of-band callback instead of dumping a database;
- use two accounts **you own** for access-control bugs;
- never DoS, brute-force at volume, delete/modify data, or persist.

### 6. Report
Write it, gate it, then hand it to the human to submit:

```
cfb new <class> -o findings/<name>.md   # template with the right CVSS + remediation
cfb triage findings/<name>.md           # the Proof Gate — only SUBMIT is report-ready
cfb report findings/<name>.md -p <platform>
```

The `triage-and-reporting` skill covers the gate in detail.

## Mindset

- **Authorization first, always.** When scope or permission is unclear, stop and ask. There is no finding worth an unauthorized test.
- **Differentials, not payloads.** A good test changes exactly one thing and observes the response. That is what distinguishes a real bug from noise.
- **Impact is the currency.** "I can do X to Y at scale Z" beats "this looks wrong."
- **Breadth then depth.** Cheap checks everywhere; deep work where something reacts.
- **Leave no trace of harm.** Minimal, reversible, in-scope. Clean up anything you create.
- **The tool proposes, the human decides.** Automated findings are leads. Confirm each one yourself before you believe it, and submit reports yourself.

## How the pieces fit

| Phase | Command | MCP tool | Skill |
|---|---|---|---|
| Authorize | `cfb init`, `cfb scope` | `engagement_info`, `scope_check` | `authorization-and-scope` |
| Recon | `cfb recon` | `surface` | this skill |
| Map | `cfb surface`, `cfb next`, `cfb classify` | `classify_url`, `next_moves`, `kb_lookup` | `hunt-*` |
| Hunt | `cfb kb`, `cfb ledger` | `kb_lookup`, `ledger_mark` | `hunt-<class>` |
| Escalate | `cfb chain` | `forge_chains` | `attack-chaining` |
| Report | `cfb triage`, `cfb report` | `triage_finding`, `draft_report` | `triage-and-reporting` |

## References
- [OWASP Web Security Testing Guide v4.2](https://owasp.org/www-project-web-security-testing-guide/)
- [NIST SP 800-115 — Technical Guide to Information Security Testing and Assessment](https://csrc.nist.gov/pubs/sp/800/115/final)
- [OWASP Top 10:2025](https://owasp.org/Top10/) · [OWASP API Security Top 10:2023](https://owasp.org/API-Security/)
- [PortSwigger Web Security Academy](https://portswigger.net/web-security) — free labs for every class here
- [Penetration Testing Execution Standard (PTES)](http://www.pentest-standard.org/)
