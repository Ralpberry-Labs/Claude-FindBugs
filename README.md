<div align="center">

# 🪲 Claude-FindBugs

**A scope-safe, research-grounded bug-hunting copilot for Claude Code — and a real CLI engine underneath.**

Turn Claude Code into a senior web-security researcher that *stays in scope*: it recons the target, ranks the attack surface, knows the techniques for 46 vulnerability classes, gates every finding before you report it, and never sends a packet without written authorization.

[![CI](https://github.com/Ralpberry-Labs/Claude-FindBugs/actions/workflows/ci.yml/badge.svg)](https://github.com/Ralpberry-Labs/Claude-FindBugs/actions/workflows/ci.yml)
[![Python 3.11+](https://img.shields.io/badge/python-3.11%2B-blue.svg)](https://www.python.org/)
[![License: MIT](https://img.shields.io/badge/license-MIT-green.svg)](LICENSE)
![Zero dependencies](https://img.shields.io/badge/runtime%20deps-0-brightgreen.svg)
![Tests](https://img.shields.io/badge/tests-76%20passing-brightgreen.svg)
![MCP](https://img.shields.io/badge/MCP-server-8A2BE2.svg)
![OWASP](https://img.shields.io/badge/mapped-OWASP%20Top%2010%3A2025%20%C2%B7%20API%3A2023%20%C2%B7%20WSTG-orange.svg)

`bug-bounty` · `appsec` · `pentest` · `recon` · `cvss` · `owasp` · `sarif` · `claude-code` · `mcp` · `red-team`

</div>

---

## Why it's different

Most "AI hacking" tooling either fires payloads blindly (and wanders out of scope) or is just a prompt. Claude-FindBugs is a **real engine** with safety built into its spine, and a Claude layer on top that reasons with it.

- 🔒 **Authorization-first, fail-closed.** Nothing touches the network without an engagement record that names who authorized the test. Scope is checked on every request *and every redirect hop*; a deny is final. DoS, destructive actions, mass scanning and over-collection are refused by design.
- 🧠 **A knowledge base, not a payload list.** 46 vulnerability classes, each mapped to **CWE**, **OWASP Top 10:2025**, **OWASP API Security Top 10:2023**, **OWASP Top 10 for LLM Apps 2025** and **WSTG v4.2**, with detection signals, a *safe* confirmation method, remediation and primary references — [grounded in the literature](docs/research/BIBLIOGRAPHY.md).
- 🛰️ **Recon that ranks, not just lists.** Passive (CT logs + web archive) and scope-filtered active probing, tech fingerprinting, TLS inspection and JavaScript secret/endpoint analysis → a ranked attack surface that tells you *where to start*.
- ✅ **The Proof Gate.** Triage a finding the way a program's triager will: scope, reproducibility, concrete impact, the common non-qualifying list, CVSS sanity, duplicates, a *safe* PoC, and secret/PII hygiene — before you ever hit submit.
- 🔗 **Chain forge.** Turns an open redirect + an OAuth quirk into "account takeover" — the documented escalations that actually earn bounties.
- 🧪 **A safe practice lab.** `cfb lab serve` spins up a deliberately-vulnerable target on localhost (virtual filesystem, no subprocesses, fake secrets) so you can learn and so the tool can benchmark its own detection (`cfb lab verify`).
- 🔌 **MCP + plugin.** An MCP server exposes the whole brain to Claude; the Claude Code plugin ships **50 skills** and **6 slash commands**.
- 🐍 **Zero runtime dependencies.** Pure Python 3.11+ standard library. One optional extra (`cvss`) adds v4.0 scoring.

> ⚖️ **Use it only where you're authorized** — bug-bounty programs, signed engagements, your own systems, CTFs, or the offline lab. See [SECURITY.md](SECURITY.md).

---

## Install

```bash
pipx install claude-findbugs          # or: pip install claude-findbugs
cfb doctor
```

From source:

```bash
git clone https://github.com/Ralpberry-Labs/Claude-FindBugs.git
cd Claude-FindBugs
pip install -e .
```

### As a Claude Code plugin

```text
/plugin marketplace add Ralpberry-Labs/Claude-FindBugs
/plugin install claude-findbugs@ralpberry-labs
```

You get the `/hunt`, `/recon`, `/triage`, `/report`, `/classify`, `/scope` commands, 50 auto-loading skills, and the `findbugs` MCP server wired in. (The MCP server needs the `cfb` CLI on PATH — `pipx install claude-findbugs`.)

---

## 60-second tour (against the safe local lab)

```bash
# 1. a deliberately-vulnerable target on 127.0.0.1 — everything here is fake
cfb lab serve &

# 2. authorize an engagement (you own the lab)
cfb init demo --platform lab
printf '+ 127.0.0.1:8765\n' > demo/scope.txt
# set authorization = "Local FindBugs Lab, owned by me" in demo/engagement.toml
cd demo

# 3. recon + rank the surface
cfb recon --no-passive --host 127.0.0.1:8765
cfb surface
cfb next                       # highest-value untested (endpoint, class) pairs

# 4. understand a candidate
cfb classify 'http://127.0.0.1:8765/api/v1/users/2'
cfb kb idor                    # signals + SAFE confirmation + remediation + refs

# 5. write → gate → report
cfb new idor -o findings/idor.md     # fill it in
cfb triage findings/idor.md          # SUBMIT / STRENGTHEN / NEEDS-CHAIN / KILL
cfb report findings/idor.md -p hackerone

# 6. raise impact, export for CI
cfb chain --from-ledger
cfb sarif -o findings.sarif          # SARIF 2.1.0 for GitHub code scanning
cfb report --html -o report.html     # a shareable engagement report
```

Benchmark the engine against the lab any time:

```bash
cfb lab verify
#   rule recall       18/18  (100%)
#   classifier top-3   7/7   (100%)
```

---

## What's in the box

| Command | Does |
|---|---|
| `cfb init` / `cfb doctor` | create an engagement; check environment & scope |
| `cfb scope check / lint / import` | fail-closed scope decisions with audit trails; draft rules from a program's scope page |
| `cfb recon` | passive + active recon → `recon/manifest.json` |
| `cfb surface` / `cfb next` | ranked attack surface; highest-value untested moves |
| `cfb classify <url>` | rank vulnerability hypotheses for one URL, with reasons |
| `cfb kb [query]` | the 46-class knowledge base (signals, safe confirmation, remediation, refs) |
| `cfb new <class>` | a pre-filled finding template |
| `cfb triage <finding>` | the Proof Gate |
| `cfb report <finding> -p <platform>` | HackerOne / Bugcrowd / Intigriti / YesWeHack / Immunefi / pentest, or `--html` |
| `cfb chain` | forge attack chains from what you've found |
| `cfb cvss <vector> --explain` | exact CVSS v3.1 scoring (+ v4.0 validation) |
| `cfb ledger` | findings + coverage that persist across sessions |
| `cfb secrets <files>` | scan files for credentials (output redacted) |
| `cfb sarif` | export findings as SARIF 2.1.0 |
| `cfb lab serve / verify` | the safe practice target + detection benchmark |
| `cfb mcp` | run the MCP server on stdio |

See **[docs/USAGE.md](docs/USAGE.md)** for the full workflow and **[docs/ARCHITECTURE.md](docs/ARCHITECTURE.md)** for how the pieces fit.

### Coverage

46 vulnerability classes across injection, access control, identity & sessions,
client-side, server-side request/HTTP-layer, cloud/config, logic/concurrency,
modern APIs (GraphQL, mass assignment), supply chain, and the AI era (prompt
injection, excessive agency). Run `cfb kb` for the list, or browse
[the knowledge base](findbugs/kbdata/).

---

## Safety model

Claude-FindBugs is designed so that *doing the right thing is the path of least resistance*:

1. **No engagement, no traffic.** Every network action requires an `engagement.toml` naming your authorization.
2. **Fail closed.** Empty scope, an unparseable target, or an unparseable rule all mean *deny*. Exclusions always win. Scope is re-checked on every redirect.
3. **Rate-limited.** A hard per-engagement ceiling (≤ 50 req/s); this is a hunting tool, not a load tester.
4. **Never-allowed techniques** (DoS, destructive, mass-scan, exfiltration, persistence, detection evasion) are refused regardless of config.
5. **Safe PoCs only.** The knowledge base's confirmation methods and the Proof Gate push you toward minimal, reversible, in-scope proofs — and the gate blocks reports that leak secrets or third-party PII.

Read [`skills/authorization-and-scope`](skills/authorization-and-scope/SKILL.md) for the discipline in full.

---

## Development

```bash
pip install -e '.[dev,cvss4]'
pytest                      # 76 tests
python scripts/gen_skills.py  # regenerate hunt-* skills from the knowledge base
```

Contributions welcome — add a vulnerability class to `findbugs/kbdata/`, a detection rule to `findbugs/rules/builtin.toml`, or a chain recipe to `findbugs/chain.py`, and the skills, CLI, MCP tools and reports pick it up automatically.

## License

[MIT](LICENSE) © Ralpberry Labs. The methodology content is distilled from public standards and research — see the [bibliography](docs/research/BIBLIOGRAPHY.md).
