# Changelog

All notable changes to this project are documented here.
The format follows [Keep a Changelog](https://keepachangelog.com/); this project
uses [Semantic Versioning](https://semver.org/).

## [1.0.0]
### Added
- Fail-closed **scope engine** with full audit trails (IDN/IPv6 canonicalisation,
  per-redirect-hop checking, path/port/scheme rules, CIDR, linter).
- **Engagement** model with authorization record, testing window, rate limiter,
  and always-forbidden techniques (DoS, destructive, mass-scan, exfiltration).
- **Recon** pipeline (crt.sh + Internet Archive passive; scope-filtered active
  probing; tech fingerprinting; TLS inspection; JavaScript secret & endpoint
  analysis) → `recon/manifest.json`.
- **Knowledge base** of 46 vulnerability classes mapped to CWE, OWASP Top 10:2025,
  OWASP API Security Top 10:2023, OWASP Top 10 for LLM Apps 2025 and WSTG v4.2.
- **Classifier** that ranks vulnerability hypotheses for a URL with reasons.
- Declarative **detection-rule pack** (30 passive/probe rules) in TOML.
- **Proof Gate** triage and multi-platform **report** generation
  (HackerOne, Bugcrowd, Intigriti, YesWeHack, Immunefi, pentest) + HTML report.
- **Chain forge** for escalating findings into high-impact attack chains.
- Exact **CVSS v3.1** scoring and **v4.0** validation.
- **Ledger** (findings + coverage) that persists across sessions.
- **SARIF 2.1.0** export for CI / GitHub code scanning.
- **Secret scanner** with mandatory redaction.
- **FindBugs Lab**: a safe, offline, deliberately-vulnerable practice target and a
  detection benchmark (`cfb lab verify`).
- **MCP server** exposing the whole engine to Claude and any MCP client.
- Claude Code **plugin**: 50 skills (46 `hunt-*` + methodology/scope/triage/chaining)
  and 6 slash commands.
