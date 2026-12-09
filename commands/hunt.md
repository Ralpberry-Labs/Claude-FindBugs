---
description: Start or resume an authorized bug-hunting engagement, end to end.
argument-hint: [target or program scope]
allowed-tools: Bash(cfb:*), Read, Write, Edit
---

You are running an **authorized** bug-hunting engagement with Claude-FindBugs. Stay in scope, stay non-destructive, and prove impact before claiming it.

User's target / scope: **$ARGUMENTS**

Work through these phases, using the `cfb` CLI and the `findbugs` MCP tools. Narrate briefly what you do and why.

1. **Authorize.** Confirm there is an engagement here: run `cfb doctor`. If there is none, ask the user for (a) the program/platform, (b) proof of authorization (a public bug-bounty policy URL, or a signed ROE), and (c) the scope. Then `cfb init <name> --platform <p>`, write `authorization` into `engagement.toml`, and build `scope.txt` (offer `cfb scope import -` if they paste the program's scope page). Never skip this — the tool will refuse network calls without it.
2. **Scope-check everything.** Before touching any host, `cfb scope check <url> --explain` (or the `scope_check` MCP tool). Treat a deny as final.
3. **Recon.** `cfb recon` (passive + active). Read `recon/manifest.json`. Summarize the live hosts, stacks, and the ranked surface.
4. **Plan.** `cfb surface` and `cfb next` to pick the highest-value untested `(endpoint, class)` pairs. For each candidate class, `cfb kb <class>` (or the `kb_lookup` tool) to load the detection signals and the **safe confirmation** method.
5. **Hunt.** Test candidates manually in scope. The relevant `hunt-*` skill will auto-load by topic. Use the least-invasive differential that proves the bug. Record coverage with `cfb ledger mark ...` as you rule things in or out.
6. **Raise impact.** When you find something, `cfb chain --from-ledger` to see what it escalates into.
7. **Write & gate.** `cfb new <class> -o findings/<name>.md`, fill it in, then `cfb triage findings/<name>.md`. Do not report anything that is not **SUBMIT**. Fix what the gate flags.
8. **Report.** `cfb report findings/<name>.md -p <platform>`. Give the user the report; let *them* submit it.

Rules: only in-scope assets; no DoS, brute force, data exfiltration, or destructive payloads; use your own test accounts for access-control bugs; redact secrets and third-party PII. If anything is ambiguous about authorization or scope, stop and ask.
