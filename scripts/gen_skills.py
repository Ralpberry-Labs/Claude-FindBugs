#!/usr/bin/env python3
"""Generate one Claude `hunt-<id>` skill per knowledge-base class.

The skills are derived from findbugs/kb.py so the methodology, the standards
mapping and the references never drift from the engine. Re-run after editing
the knowledge base:  python3 scripts/gen_skills.py
"""

from __future__ import annotations

import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from findbugs import kb  # noqa: E402

SKILLS = ROOT / "skills"

# A short, trigger-rich description is what makes a skill auto-load by topic.
TRIGGERS = {
    "sqli": "SQL injection, SQLi, database errors, UNION, boolean/time-based, sqlmap",
    "nosqli": "NoSQL injection, MongoDB, $ne, $where, $regex operator injection",
    "ssti": "server-side template injection, SSTI, Jinja2, Twig, Freemarker, {{7*7}}",
    "rce": "remote code execution, RCE, command injection, OS command, shell",
    "deserialization": "insecure deserialization, Java/PHP/.NET/pickle gadget chains, ysoserial",
    "xxe": "XXE, XML external entity, SOAP, SVG, DOCTYPE, SAML XML parsing",
    "lfi": "path traversal, local file inclusion, LFI, directory traversal, ../",
    "crlf": "CRLF injection, HTTP response splitting, header injection",
    "ldap": "LDAP injection, directory query injection, filter metacharacters",
    "idor": "IDOR, broken object level authorization, BOLA, object reference, access control",
    "bfla": "broken function level authorization, privilege escalation, admin endpoints, BFLA",
    "mass-assignment": "mass assignment, autobinding, broken object property level authorization, BOPLA",
    "auth-bypass": "authentication bypass, forced browsing, path normalization, unauth access",
    "jwt": "JWT attacks, JSON Web Token, alg none, algorithm confusion, kid injection",
    "oauth": "OAuth, OpenID Connect, OIDC, redirect_uri, state, SSO, account takeover",
    "saml": "SAML, assertion, XML signature wrapping, SSO, single sign-on",
    "session": "session management, fixation, cookie flags, logout, session token",
    "ato": "account takeover, ATO, password reset, forgot password, email change",
    "mfa-bypass": "MFA bypass, 2FA, OTP, two-factor, authenticator",
    "xss": "cross-site scripting, XSS, reflected, stored, DOM, CSP, HTML injection",
    "csrf": "CSRF, cross-site request forgery, SameSite, anti-CSRF token",
    "cors": "CORS, cross-origin resource sharing, Access-Control-Allow-Origin",
    "open-redirect": "open redirect, unvalidated redirect, next/returnUrl parameter",
    "clickjacking": "clickjacking, UI redressing, X-Frame-Options, frame-ancestors",
    "prototype-pollution": "prototype pollution, __proto__, constructor, Node.js gadget",
    "websocket": "WebSocket, cross-site WebSocket hijacking, CSWSH, socket.io",
    "ssrf": "SSRF, server-side request forgery, webhook, metadata, 169.254.169.254, internal",
    "request-smuggling": "HTTP request smuggling, desync, CL.TE, TE.CL, HTTP/2 downgrade",
    "cache-poisoning": "web cache poisoning, unkeyed header, X-Forwarded-Host, cache key",
    "cache-deception": "web cache deception, path confusion, cached private page",
    "host-header": "Host header injection, X-Forwarded-Host, password reset poisoning",
    "subdomain-takeover": "subdomain takeover, dangling CNAME, unclaimed cloud resource",
    "info-disclosure": "information disclosure, verbose errors, .git, source leak, debug",
    "secrets-exposure": "exposed secrets, API keys, credentials in JS, .env, hardcoded keys",
    "misconfig": "security misconfiguration, missing security headers, default config",
    "cloud": "cloud misconfiguration, S3 bucket, GCS, Azure blob, IMDS, Firebase",
    "tls": "TLS, SSL, certificate, HTTPS, HSTS, weak cipher, transport security",
    "business-logic": "business logic flaw, workflow abuse, price/quantity tampering, logic",
    "race-condition": "race condition, TOCTOU, limit overrun, single-packet attack, concurrency",
    "graphql": "GraphQL, introspection, batching, resolver authorization, __schema",
    "file-upload": "file upload, unrestricted upload, web shell, SVG upload, extension bypass",
    "llm-prompt-injection": "prompt injection, LLM, jailbreak, indirect injection, AI chatbot",
    "llm-excessive-agency": "LLM agent, excessive agency, tool abuse, insecure output, RAG poisoning",
    "supply-chain": "supply chain, dependency confusion, CI/CD, SBOM, outdated components",
    "exceptional-conditions": "error handling, fail-open, exceptional conditions, edge cases",
    "rate-limit": "rate limiting, brute force protection, resource consumption, lockout",
}


def esc(s: str) -> str:
    return s.replace('"', "'")


def gen(vc) -> str:
    std = []
    if vc.owasp:
        std.append(f"**OWASP Top 10:2025** {', '.join(vc.owasp)}")
    if vc.owasp_api:
        std.append(f"**OWASP API Top 10:2023** {', '.join(vc.owasp_api)}")
    if vc.owasp_llm:
        std.append(f"**OWASP LLM Top 10:2025** {', '.join(vc.owasp_llm)}")
    if vc.wstg:
        std.append(f"**WSTG** {', '.join(vc.wstg)}")
    std.append("**CWE** " + ", ".join(f"[CWE-{c}](https://cwe.mitre.org/data/definitions/{c}.html)" for c in vc.cwe))
    signals = "\n".join(f"- {s}" for s in vc.signals)
    refs = "\n".join(f"- [{t}]({u})" for t, u in vc.refs)
    chains = ""
    if vc.chains_with:
        chains = ("\n## Raise the impact\n\nOn its own this is **" + vc.vrt + "**. It commonly escalates into "
                  + ", ".join(f"`{c}`" for c in vc.chains_with)
                  + f". Run `cfb chain {vc.id}` to see the documented chains and their outcomes before you decide severity.\n")
    trig = TRIGGERS.get(vc.id, vc.name.lower())
    desc = (f"Hunt for {vc.name} ({trig}). Use when testing a target for this class, triaging a candidate, "
            f"or deciding severity. Covers detection signals, a safe non-destructive confirmation method, "
            f"CVSS/VRT, remediation and primary references.")
    if len(desc) > 1024:
        desc = desc[:1020] + "…"
    return f"""---
name: hunt-{vc.id}
description: {esc(desc)}
---

# Hunt: {vc.name}

> {vc.summary}

{' · '.join(std)}
Typical severity **CVSS {vc.cvss_range[0]}–{vc.cvss_range[1]}** · Bugcrowd VRT baseline **{vc.vrt}**.
Reference CVSS vector for an impactful instance: `{vc.default_vector}` (adjust every metric to what you actually prove — `cfb cvss '{vc.default_vector}' --explain`).

## Where it lives

Parameters that often carry it: {', '.join('`' + p + '`' for p in vc.params) if vc.params else '— (not parameter-driven; see signals)'}.
Paths/features worth checking: {', '.join('`' + p + '`' for p in vc.paths) if vc.paths else '— (any feature matching the signals)'}.

Run `cfb classify <url>` on a candidate endpoint — it raises this class with the reasons, and `cfb kb {vc.id}` prints this methodology on demand.

## Detection signals

{signals}

## Confirm it safely

{vc.confirm}

**Non-negotiable:** stay in scope (`cfb scope check <url>`), stay within the engagement's rate limit, and never run a destructive or high-volume proof of concept. For any access-control or account bug, use two test accounts **you own** — never a real user's data.
{chains}
## Remediation (for the report)

{vc.remediation}

## Before you report

1. `cfb new {vc.id} -o findings/<name>.md` — a pre-filled template with the right CVSS default and remediation.
2. Fill in numbered reproduction steps, the raw request/response, and concrete (non-speculative) impact.
3. `cfb triage findings/<name>.md` — do not submit anything that is not **SUBMIT**.
4. `cfb report findings/<name>.md -p <platform>`.

## References

{refs}
"""


def main() -> int:
    written = 0
    for vc in kb.all_classes():
        d = SKILLS / f"hunt-{vc.id}"
        d.mkdir(parents=True, exist_ok=True)
        (d / "SKILL.md").write_text(gen(vc))
        written += 1
    print(f"generated {written} hunt-* skills in {SKILLS}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
