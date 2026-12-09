# Architecture

Claude-FindBugs is a small, layered Python package. Every layer is usable on its
own and is pure standard library (one optional extra, `cvss`, for v4.0 scoring).

```
                         ┌──────────────────────────────────────────┐
  Claude Code / MCP ───► │  mcp_server.py  ·  commands/*  ·  skills/* │   (the Claude layer)
                         └───────────────────────┬──────────────────┘
                                                 │
  Terminal ──────────────────────────────────► cli.py  (cfb)
                                                 │
        ┌───────────────┬─────────────┬──────────┼───────────┬───────────────┬────────────┐
        ▼               ▼             ▼          ▼           ▼               ▼            ▼
     recon.py       classify.py    rules/     triage.py    chain.py       report.py    ledger.py
        │               │             │          │           │               │            │
        └──── net.py (SafeClient) ────┘          └── cvss.py, secrets.py, templates.py ────┘
                    │                                         │
                    ▼                                         ▼
         authz.py (Engagement) ──────► scope.py ◄──────────── kb.py  ◄── kbdata/*.py
         (authorization + rate limit)  (fail-closed)   (46-class knowledge base)
```

## The safety spine

Three modules enforce every guarantee, and everything else depends on them:

- **`scope.py`** — the fail-closed scope engine. Parses targets (URL / host / `host:port` / IP), canonicalises hosts (IDN via IDNA, IPv6, trailing dots), and evaluates include/exclude rules with an audit trail. No includes, an unparseable target, or an unparseable rule all return *deny*. Exclusions always win.
- **`authz.py`** — the `Engagement`: the authorization record, testing window, a token-bucket `RateLimiter`, the allowed-technique set, and the always-forbidden techniques (DoS, destructive, mass-scan, exfiltration, persistence, evasion) that no config can enable.
- **`net.py`** — `SafeClient`, the *only* door to the network. It checks scope on the initial URL and on every redirect hop, enforces the engagement's rate limit, sends the program's identifying header, caps body size and time, and never sends credentials it wasn't given.

If you only trust one thing, read these three.

## The brain

- **`kb.py` + `kbdata/*.py`** — 46 `VulnClass` records (injection, access, auth, client, infra, logic/AI). Each carries CWE, OWASP Top 10:2025 / API:2023 / LLM:2025 / WSTG mappings, a typical CVSS range and reference vector, Bugcrowd VRT baseline, detection signals, a **safe confirmation** method, remediation, chain partners and primary references. This is the single source of truth — classification, triage, reporting and the skills all read from it, and `scripts/gen_skills.py` regenerates the `hunt-*` skills from it.
- **`classify.py`** — maps a URL to ranked vulnerability hypotheses from parameter names/values, path shape, method and content type, weighted by baseline impact. `rank_surface()` groups URLs into patterns for the recon manifest.
- **`cvss.py`** — exact CVSS v3.1 base scoring (FIRST spec, float-safe `Roundup`); strict v4.0 vector validation with optional scoring via the `cvss` package.
- **`chain.py`** — documented escalation recipes plus a BFS over the knowledge-base graph for the rest.

## Pipelines

- **`recon.py`** — passive (crt.sh + Internet Archive) → scope gate → active probing (fingerprint, TLS, rule pack, JS secret/endpoint analysis) → ranked surface → `recon/manifest.json`.
- **`rules/`** — declarative TOML detection rules (page checks + single-request probes) evaluated by a pure matcher; `RuleEngine` runs them through `SafeClient`.
- **`triage.py`** — the Proof Gate: ~13 checks (scope, reproducibility, impact, non-qualifying list, CVSS sanity, duplicates, safe PoC, secret/PII hygiene) → SUBMIT / STRENGTHEN / NEEDS-CHAIN / KILL.
- **`report.py`** — one finding → six platform formats, plus a self-contained HTML engagement report.
- **`ledger.py`** — JSON findings + coverage matrix under `.cfb/`, surviving sessions; `next_moves()` = surface minus coverage.
- **`sarif.py`** — findings → SARIF 2.1.0 for CI / GitHub code scanning.
- **`lab.py`** — a safe, offline, deliberately-vulnerable target (virtual filesystem, no subprocesses, fake secrets) and the `verify()` detection benchmark.

## The Claude layer

- **`mcp_server.py`** — a stdio JSON-RPC 2.0 MCP server exposing 14 **offline, target-side-effect-free** tools. It can reason about scope, classify, score, triage, chain and draft — network actions stay in the CLI where a human runs them.
- **`commands/`** — 6 slash commands that drive the CLI workflow.
- **`skills/`** — 46 generated `hunt-*` playbooks + 4 hand-written meta skills (methodology, authorization-and-scope, triage-and-reporting, attack-chaining) that auto-load by topic.

## Design rules

- **Fail closed, everywhere.** Ambiguity resolves to *deny* / *don't send*.
- **One source of truth.** The knowledge base drives skills, CLI, MCP and reports; regenerate, don't duplicate.
- **Deterministic, diffable output.** JSON manifests, ledgers and findings are stable and sorted, so they commit cleanly and an LLM can reason over them.
- **Stdlib only at runtime.** It installs and runs anywhere Python 3.11+ runs.
