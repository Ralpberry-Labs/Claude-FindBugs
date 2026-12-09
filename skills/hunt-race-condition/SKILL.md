---
name: hunt-race-condition
description: Hunt for Race condition / TOCTOU (race condition, TOCTOU, limit overrun, single-packet attack, concurrency). Use when testing a target for this class, triaging a candidate, or deciding severity. Covers detection signals, a safe non-destructive confirmation method, CVSS/VRT, remediation and primary references.
---

# Hunt: Race condition / TOCTOU

> Concurrent requests hit a window between check and use (limit overrun, double spend, state confusion).

**OWASP Top 10:2025** A06:2025 · **OWASP API Top 10:2023** API6:2023 · **WSTG** WSTG-BUSL-07 · **CWE** [CWE-362](https://cwe.mitre.org/data/definitions/362.html), [CWE-367](https://cwe.mitre.org/data/definitions/367.html)
Typical severity **CVSS 5.3–8.1** · Bugcrowd VRT baseline **P3**.
Reference CVSS vector for an impactful instance: `CVSS:3.1/AV:N/AC:H/PR:L/UI:N/S:U/C:N/I:H/A:N` (adjust every metric to what you actually prove — `cfb cvss 'CVSS:3.1/AV:N/AC:H/PR:L/UI:N/S:U/C:N/I:H/A:N' --explain`).

## Where it lives

Parameters that often carry it: — (not parameter-driven; see signals).
Paths/features worth checking: `/redeem`, `/coupon`, `/transfer`, `/withdraw`, `/vote`, `/invite`, `/verify`.

Run `cfb classify <url>` on a candidate endpoint — it raises this class with the reasons, and `cfb kb race-condition` prints this methodology on demand.

## Detection signals

- one-time actions (coupon, gift card, invite, vote, withdrawal) applied more than once
- single-packet attack (HTTP/2) or last-byte sync collapses timing windows
- multi-step state machines with brief privileged sub-states

## Confirm it safely

Use the smallest burst that shows the effect (e.g. 2–20 parallel requests on YOUR account) — this is a timing test, not a load test.

**Non-negotiable:** stay in scope (`cfb scope check <url>`), stay within the engagement's rate limit, and never run a destructive or high-volume proof of concept. For any access-control or account bug, use two test accounts **you own** — never a real user's data.

## Raise the impact

On its own this is **P3**. It commonly escalates into `business-logic`. Run `cfb chain race-condition` to see the documented chains and their outcomes before you decide severity.

## Remediation (for the report)

Atomic database operations, row locks or unique constraints; idempotency keys; move the check and the write into one transaction.

## Before you report

1. `cfb new race-condition -o findings/<name>.md` — a pre-filled template with the right CVSS default and remediation.
2. Fill in numbered reproduction steps, the raw request/response, and concrete (non-speculative) impact.
3. `cfb triage findings/<name>.md` — do not submit anything that is not **SUBMIT**.
4. `cfb report findings/<name>.md -p <platform>`.

## References

- [PortSwigger Academy — Race conditions](https://portswigger.net/web-security/race-conditions)
- [James Kettle — Smashing the State Machine: The True Potential of Web Race Conditions (Black Hat USA 2023)](https://portswigger.net/research/smashing-the-state-machine)
