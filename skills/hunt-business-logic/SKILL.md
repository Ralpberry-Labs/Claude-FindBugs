---
name: hunt-business-logic
description: Hunt for Business logic flaw (business logic flaw, workflow abuse, price/quantity tampering, logic). Use when testing a target for this class, triaging a candidate, or deciding severity. Covers detection signals, a safe non-destructive confirmation method, CVSS/VRT, remediation and primary references.
---

# Hunt: Business logic flaw

> The application's intended workflow can be abused in ways its developers did not anticipate.

**OWASP Top 10:2025** A06:2025 · **OWASP API Top 10:2023** API6:2023 · **WSTG** WSTG-BUSL-01, WSTG-BUSL-06 · **CWE** [CWE-840](https://cwe.mitre.org/data/definitions/840.html), [CWE-841](https://cwe.mitre.org/data/definitions/841.html)
Typical severity **CVSS 3.1–9.8** · Bugcrowd VRT baseline **P3**.
Reference CVSS vector for an impactful instance: `CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:N/I:H/A:N` (adjust every metric to what you actually prove — `cfb cvss 'CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:N/I:H/A:N' --explain`).

## Where it lives

Parameters that often carry it: `price`, `amount`, `quantity`, `qty`, `total`, `discount`, `coupon`, `promo`, `step`, `plan`.
Paths/features worth checking: `/checkout`, `/cart`, `/coupon`, `/transfer`, `/subscribe`, `/upgrade`, `/refund`.

Run `cfb classify <url>` on a candidate endpoint — it raises this class with the reasons, and `cfb kb business-logic` prints this methodology on demand.

## Detection signals

- negative or fractional quantities / prices accepted
- steps of a multi-stage flow can be skipped or reordered
- discounts, coupons or referral credit stack or repeat
- client-side values trusted for price, plan, limits or eligibility

## Confirm it safely

Demonstrate the logical outcome on YOUR account with the smallest possible value, then reverse or cancel it. Never cause real financial loss.

**Non-negotiable:** stay in scope (`cfb scope check <url>`), stay within the engagement's rate limit, and never run a destructive or high-volume proof of concept. For any access-control or account bug, use two test accounts **you own** — never a real user's data.

## Raise the impact

On its own this is **P3**. It commonly escalates into `race-condition`. Run `cfb chain business-logic` to see the documented chains and their outcomes before you decide severity.

## Remediation (for the report)

Server-side enforcement of every business invariant (state machines, signed prices, idempotency keys); threat-model flows, not just endpoints.

## Before you report

1. `cfb new business-logic -o findings/<name>.md` — a pre-filled template with the right CVSS default and remediation.
2. Fill in numbered reproduction steps, the raw request/response, and concrete (non-speculative) impact.
3. `cfb triage findings/<name>.md` — do not submit anything that is not **SUBMIT**.
4. `cfb report findings/<name>.md -p <platform>`.

## References

- [PortSwigger Academy — Business logic vulnerabilities](https://portswigger.net/web-security/logic-flaws)
- [OWASP WSTG — Business Logic Testing](https://owasp.org/www-project-web-security-testing-guide/latest/4-Web_Application_Security_Testing/10-Business_Logic_Testing/README)
