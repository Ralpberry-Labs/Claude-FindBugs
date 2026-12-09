# Usage guide

The full engagement workflow. Everything runs from one engagement folder.

## 1. Create an engagement

```bash
cfb init acme --platform hackerone
cd acme
```

This writes two files you must complete:

**`engagement.toml`** — the authorization record:

```toml
name          = "acme"
platform      = "hackerone"      # hackerone|bugcrowd|intigriti|yeswehack|immunefi|vdp|private|lab
program_url   = "https://hackerone.com/acme"
authorization = "Public bug bounty policy, read 2026-12-09"   # REQUIRED
scope_file    = "scope.txt"
window_start  = "2026-12-01"     # optional
window_end    = "2027-01-31"
max_rps       = 5                # hard ceiling, <= 50
identify      = "X-Bug-Bounty: your-handle"   # if the program asks for it
forbidden     = ["social-engineering", "physical"]
```

**`scope.txt`** — the rules (include `+`, exclude `-`; exclusions win; anything unlisted is OUT):

```
+ *.acme.com
+ acme.com
+ https://api.acme.com/
- internal.acme.com
```

Have the program's scope page? Paste it and let the tool draft rules (then review each one):

```bash
pbpaste | cfb scope import -        # macOS; or paste then Ctrl-D
```

Confirm everything loads: `cfb doctor`.

## 2. Scope — check obsessively

```bash
cfb scope check https://api.acme.com/v1 https://internal.acme.com --explain
cfb scope lint                      # warns about wildcards that miss the apex, huge CIDRs, etc.
```

## 3. Recon

```bash
cfb recon                           # passive + active
cfb recon --no-active               # passive only (no traffic to the target)
cfb recon --host staging.acme.com   # add an in-scope host the passive phase missed
```

Outputs under `recon/`: `manifest.json` (the full hand-off contract), `hosts.txt`, `live.txt`, `urls.txt`. Findings from the passive rule pack are added to your ledger automatically.

## 4. Plan the hunt

```bash
cfb surface                         # URL patterns ranked by their strongest hypotheses
cfb next                            # the highest-value UNTESTED (endpoint, class) pairs
cfb classify 'https://api.acme.com/v2/orders/1043?next=/home'
cfb kb idor                         # signals + safe confirmation + remediation + refs
```

## 5. Hunt and record coverage

Test one hypothesis at a time, in scope, with the safe method from `cfb kb <class>`. Record what you learn so you (or a later session) don't repeat it:

```bash
cfb ledger mark 'https://api.acme.com/v2/orders/{id}' idor testing
cfb ledger mark 'https://api.acme.com/v2/orders/{id}' idor finding --note "A reads B's order"
cfb ledger mark 'https://api.acme.com/login' sqli not-vulnerable --note "parameterised"
cfb ledger note "GraphQL introspection on; mapping admin mutations next"
cfb ledger                          # status + coverage matrix
```

## 6. Escalate

```bash
cfb chain --from-ledger             # chains from everything you've confirmed
cfb chain --path open-redirect ato  # shortest documented escalation path
```

## 7. Write, gate, report

```bash
cfb new idor -o findings/orders-idor.md     # template with the right CVSS + remediation
# ...fill in steps, evidence, concrete impact...
cfb triage findings/orders-idor.md          # only SUBMIT is report-ready
cfb report findings/orders-idor.md -p hackerone
cfb report --html -o report.html            # whole-engagement summary
cfb sarif -o findings.sarif                 # for CI / code scanning
```

## CVSS helper

```bash
cfb cvss 'CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:N/A:N' --explain
cfb cvss build --av N --ac L --pr L --ui N --s U --c H --i N --a N
```

## Environment

- `CFB_ENGAGEMENT` — path to the engagement folder (instead of the cwd, or `-C`).
- `NO_COLOR` — disable colour.
- Optional `cvss` package (`pip install 'claude-findbugs[cvss4]'`) enables CVSS v4.0 scoring.

## Using it from Claude

With the plugin installed, just describe what you're doing — the right `hunt-*` skill loads by topic — or drive the workflow with `/hunt`, `/recon`, `/triage`, `/report`, `/classify`, `/scope`. The `findbugs` MCP server gives Claude the same brain offline: `scope_check`, `classify_url`, `kb_lookup`, `cvss_score`, `triage_finding`, `draft_report`, `forge_chains`, `surface`, `next_moves`, `ledger_mark`/`ledger_status`, `scan_secrets`, `finding_template`.
