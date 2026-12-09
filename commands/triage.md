---
description: Run the Proof Gate on a finding before you report it.
argument-hint: <path to finding .md>
allowed-tools: Bash(cfb:*), Read, Edit
---

Triage the finding at **$ARGUMENTS** (or, if empty, the most recent file under `findings/`).

1. `cfb triage $ARGUMENTS` — the Proof Gate checks scope, reproducibility, evidence, concrete impact, the common non-qualifying list, CVSS sanity, duplicates, a safe PoC, and secret/PII hygiene.
2. Read the verdict:
   - **SUBMIT** — ready. Offer to `cfb report` it for the right platform.
   - **STRENGTHEN** — walk through each `→` fix. Edit the finding file to address them (tighten the title, add numbered steps, make impact concrete and non-speculative, fix the CVSS vector, redact anything sensitive), then re-run the gate.
   - **NEEDS-CHAIN** — the bug is usually non-qualifying alone. Run `cfb chain <class>` and help the user find an escalation to real impact.
   - **KILL** — out of scope or always excluded. Explain why and stop; do not help submit it.
3. Never inflate severity or impact to pass the gate. The gate protects the user's reputation with the program.
