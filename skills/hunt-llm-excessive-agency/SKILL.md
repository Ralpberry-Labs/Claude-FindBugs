---
name: hunt-llm-excessive-agency
description: Hunt for LLM excessive agency / insecure tool use (LLM agent, excessive agency, tool abuse, insecure output, RAG poisoning). Use when testing a target for this class, triaging a candidate, or deciding severity. Covers detection signals, a safe non-destructive confirmation method, CVSS/VRT, remediation and primary references.
---

# Hunt: LLM excessive agency / insecure tool use

> An AI agent's tools or permissions let injected instructions cause real side effects.

**OWASP Top 10:2025** A01:2025, A06:2025 · **OWASP LLM Top 10:2025** LLM06:2025, LLM05:2025 · **CWE** [CWE-250](https://cwe.mitre.org/data/definitions/250.html), [CWE-862](https://cwe.mitre.org/data/definitions/862.html)
Typical severity **CVSS 6.5–9.8** · Bugcrowd VRT baseline **P1**.
Reference CVSS vector for an impactful instance: `CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:H/I:H/A:N` (adjust every metric to what you actually prove — `cfb cvss 'CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:H/I:H/A:N' --explain`).

## Where it lives

Parameters that often carry it: — (not parameter-driven; see signals).
Paths/features worth checking: `/agent`, `/assistant`, `/actions`, `/tools`, `/mcp`.

Run `cfb classify <url>` on a candidate endpoint — it raises this class with the reasons, and `cfb kb llm-excessive-agency` prints this methodology on demand.

## Detection signals

- agent can send email, make purchases, call internal APIs or run code
- tool calls executed without user confirmation
- tools run with the platform's privileges rather than the end user's
- retrieval (RAG) from sources attackers can write to (LLM08)

## Confirm it safely

Make the agent take one harmless, reversible action on YOUR account via injected content.

**Non-negotiable:** stay in scope (`cfb scope check <url>`), stay within the engagement's rate limit, and never run a destructive or high-volume proof of concept. For any access-control or account bug, use two test accounts **you own** — never a real user's data.

## Raise the impact

On its own this is **P1**. It commonly escalates into `ssrf`, `info-disclosure`, `rce`. Run `cfb chain llm-excessive-agency` to see the documented chains and their outcomes before you decide severity.

## Remediation (for the report)

Least-privilege, user-scoped tool credentials; human approval for side effects; allow-listed actions; log and rate-limit tool use.

## Before you report

1. `cfb new llm-excessive-agency -o findings/<name>.md` — a pre-filled template with the right CVSS default and remediation.
2. Fill in numbered reproduction steps, the raw request/response, and concrete (non-speculative) impact.
3. `cfb triage findings/<name>.md` — do not submit anything that is not **SUBMIT**.
4. `cfb report findings/<name>.md -p <platform>`.

## References

- [OWASP LLM06:2025 Excessive Agency](https://genai.owasp.org/llmrisk/llm062025-excessive-agency/)
- [Debenedetti et al. — AgentDojo: A Dynamic Environment to Evaluate Prompt Injection Attacks and Defenses for LLM Agents (NeurIPS 2024)](https://arxiv.org/abs/2406.13352)
