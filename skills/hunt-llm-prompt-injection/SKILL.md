---
name: hunt-llm-prompt-injection
description: Hunt for LLM prompt injection (prompt injection, LLM, jailbreak, indirect injection, AI chatbot). Use when testing a target for this class, triaging a candidate, or deciding severity. Covers detection signals, a safe non-destructive confirmation method, CVSS/VRT, remediation and primary references.
---

# Hunt: LLM prompt injection

> Untrusted text (direct or via retrieved content) overrides an AI feature's instructions.

**OWASP Top 10:2025** A05:2025 · **OWASP LLM Top 10:2025** LLM01:2025, LLM07:2025 · **CWE** [CWE-1427](https://cwe.mitre.org/data/definitions/1427.html), [CWE-77](https://cwe.mitre.org/data/definitions/77.html)
Typical severity **CVSS 4.3–9.1** · Bugcrowd VRT baseline **P2**.
Reference CVSS vector for an impactful instance: `CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:L/A:N` (adjust every metric to what you actually prove — `cfb cvss 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:L/A:N' --explain`).

## Where it lives

Parameters that often carry it: `prompt`, `message`, `question`, `input`, `query`, `instructions`, `context`.
Paths/features worth checking: `/chat`, `/assistant`, `/ai`, `/copilot`, `/completions`, `/agent`, `/summarize`.

Run `cfb classify <url>` on a candidate endpoint — it raises this class with the reasons, and `cfb kb llm-prompt-injection` prints this methodology on demand.

## Detection signals

- chat, summariser, search or agent features that read user-supplied or third-party content
- indirect injection: instructions hidden in pages, emails, PDFs or tickets the model ingests
- system-prompt leakage on request (LLM07)
- model output rendered as HTML/Markdown (image-URL exfiltration, XSS — LLM05)

## Confirm it safely

Show the model following an injected, harmless instruction (e.g. replying with a unique token) and the concrete impact path. Never exfiltrate other users' data.

**Non-negotiable:** stay in scope (`cfb scope check <url>`), stay within the engagement's rate limit, and never run a destructive or high-volume proof of concept. For any access-control or account bug, use two test accounts **you own** — never a real user's data.

## Raise the impact

On its own this is **P2**. It commonly escalates into `llm-excessive-agency`, `xss`, `info-disclosure`. Run `cfb chain llm-prompt-injection` to see the documented chains and their outcomes before you decide severity.

## Remediation (for the report)

Treat model output as untrusted; separate instructions from data; least-privilege tools with human approval for side effects; output encoding; egress allow-lists.

## Before you report

1. `cfb new llm-prompt-injection -o findings/<name>.md` — a pre-filled template with the right CVSS default and remediation.
2. Fill in numbered reproduction steps, the raw request/response, and concrete (non-speculative) impact.
3. `cfb triage findings/<name>.md` — do not submit anything that is not **SUBMIT**.
4. `cfb report findings/<name>.md -p <platform>`.

## References

- [OWASP Top 10 for LLM Applications 2025](https://genai.owasp.org/llm-top-10/)
- [Greshake et al. — Not What You've Signed Up For: Compromising Real-World LLM-Integrated Applications with Indirect Prompt Injection (AISec 2023)](https://arxiv.org/abs/2302.12173)
- [Perez & Ribeiro — Ignore Previous Prompt: Attack Techniques for Language Models (2022)](https://arxiv.org/abs/2211.09527)
