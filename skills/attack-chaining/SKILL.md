---
name: attack-chaining
description: How to combine low-severity findings into high-impact attack chains to maximize impact and bounty. Use when you have one or more confirmed bugs and want to escalate, when a finding is "informative" alone, or when deciding whether findings connect. Covers the documented escalation recipes (open redirect→OAuth ATO, SSRF→cloud creds, XSS→ATO, cache poisoning→mass XSS, and more) and how to search for new ones.
---

# Attack chaining

Severity is about impact, and the biggest impact usually comes from **chaining**: two mediocre bugs that together mean account takeover or server compromise. Triagers reward the chain, not the parts. This is also how you turn a `NEEDS-CHAIN` triage verdict into a `SUBMIT`.

```
cfb chain --from-ledger            # chains from everything you have confirmed this engagement
cfb chain open-redirect oauth      # explore a specific set of classes
cfb chain --path open-redirect ato # shortest documented escalation path between two classes
```

Each result shows the path, the resulting impact, a concrete "how", and whether you already have every link (**READY**) or are one bug away (**1 AWAY**).

## Canonical chains worth knowing

- **Open redirect → OAuth token theft → account takeover.** An open redirect on an allow-listed `redirect_uri` leaks the authorization code/token to your host. (PortSwigger: OAuth)
- **SSRF → cloud metadata → account compromise.** SSRF reaches `169.254.169.254` (IMDSv1) for temporary role credentials. Prove reachability (instance-id) only; never use the credentials. (Orange Tsai, Black Hat 2017)
- **Open redirect → SSRF filter bypass.** The SSRF filter trusts the app's own domain; an open redirect there bounces the server-side request internally.
- **XSS → account takeover.** Same-origin script reads anti-CSRF tokens / API keys and performs a state change (email/password/OAuth-app) — demonstrate on your own second account.
- **Cache poisoning → mass XSS.** An unkeyed header reflected unsafely is cached and served to every visitor. Always prove with a cache-buster so no real user is affected. (James Kettle, Black Hat 2018)
- **Host-header poisoning → password-reset takeover.** The reset link is built from the Host header; the victim's token lands on your host.
- **Subdomain takeover → cookie/OAuth/CORS abuse.** A claimed subdomain is trusted by parent-domain cookies, CORS allow-lists or `redirect_uri` patterns.
- **Leaked secret → cloud access**, **IDOR → mass PII**, **mass assignment → privilege escalation**, **SSTI/upload/deserialization → RCE**, **request smuggling → user hijack**, **prompt injection → over-privileged agent action.**

## Finding your own chains

1. **Inventory what you have.** Every confirmed bug is a capability: "I can make the server fetch a URL", "I can run script in the origin", "I can read any object by id". Log them (`cfb ledger`), then `cfb chain --from-ledger`.
2. **Think in trust transitions.** A chain crosses a boundary: unauthenticated→authenticated, user→admin, this-origin→that-origin, app→infrastructure. Ask what each capability lets you cross.
3. **Follow the knowledge-base graph.** `cfb chain --path <from> <to>` finds the shortest documented escalation; `cfb kb <class>` lists what each class escalates into.
4. **Re-score the chain, not the parts.** The chain's CVSS reflects the end impact (often `S:C` scope-changed). Put the full narrative in one report: each step, then the combined impact.

## Safety still applies

A chain demonstration is still bound by scope, rate limits, and "no harm": prove each link minimally, on assets and accounts you are authorized to use. Escalating impact never means escalating damage.

## References
- [PortSwigger Research](https://portswigger.net/research) — the source for most of these chains
- [Orange Tsai — A New Era of SSRF (Black Hat USA 2017)](https://www.blackhat.com/us-17/briefings.html)
- [James Kettle — Practical Web Cache Poisoning (Black Hat USA 2018)](https://portswigger.net/research/practical-web-cache-poisoning)
- [Sam Curry — writeups](https://samcurry.net/) — real-world chains end to end
