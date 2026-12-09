---
name: hunt-graphql
description: Hunt for GraphQL abuse (GraphQL, introspection, batching, resolver authorization, __schema). Use when testing a target for this class, triaging a candidate, or deciding severity. Covers detection signals, a safe non-destructive confirmation method, CVSS/VRT, remediation and primary references.
---

# Hunt: GraphQL abuse

> Introspection, batching, missing per-resolver authorisation, or injection through GraphQL.

**OWASP Top 10:2025** A01:2025, A02:2025 · **OWASP API Top 10:2023** API1:2023, API3:2023, API4:2023 · **WSTG** WSTG-APIT-01 · **CWE** [CWE-200](https://cwe.mitre.org/data/definitions/200.html), [CWE-285](https://cwe.mitre.org/data/definitions/285.html), [CWE-770](https://cwe.mitre.org/data/definitions/770.html)
Typical severity **CVSS 5.3–9.1** · Bugcrowd VRT baseline **P3**.
Reference CVSS vector for an impactful instance: `CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:L/A:N` (adjust every metric to what you actually prove — `cfb cvss 'CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:L/A:N' --explain`).

## Where it lives

Parameters that often carry it: — (not parameter-driven; see signals).
Paths/features worth checking: `/graphql`, `/gql`, `/graphiql`, `/api/graphql`, `/v1/graphql`, `/playground`.

Run `cfb classify <url>` on a candidate endpoint — it raises this class with the reasons, and `cfb kb graphql` prints this methodology on demand.

## Detection signals

- introspection enabled (__schema / __type) or field suggestions leaking the schema
- alias or array batching bypasses rate limits (many login attempts in one request)
- resolvers return objects without per-object authorisation (IDOR via node(id:))
- injection through resolver arguments into SQL / NoSQL / OS sinks

## Confirm it safely

Introspection or a single cross-account object read with YOUR two accounts. Do not send deeply nested or circular queries (that is a DoS).

**Non-negotiable:** stay in scope (`cfb scope check <url>`), stay within the engagement's rate limit, and never run a destructive or high-volume proof of concept. For any access-control or account bug, use two test accounts **you own** — never a real user's data.

## Raise the impact

On its own this is **P3**. It commonly escalates into `idor`, `info-disclosure`, `sqli`. Run `cfb chain graphql` to see the documented chains and their outcomes before you decide severity.

## Remediation (for the report)

Disable introspection and suggestions in production; per-resolver authorisation; query depth / cost limits; persisted queries.

## Before you report

1. `cfb new graphql -o findings/<name>.md` — a pre-filled template with the right CVSS default and remediation.
2. Fill in numbered reproduction steps, the raw request/response, and concrete (non-speculative) impact.
3. `cfb triage findings/<name>.md` — do not submit anything that is not **SUBMIT**.
4. `cfb report findings/<name>.md -p <platform>`.

## References

- [PortSwigger Academy — GraphQL API vulnerabilities](https://portswigger.net/web-security/graphql)
- [OWASP GraphQL Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/GraphQL_Cheat_Sheet.html)
