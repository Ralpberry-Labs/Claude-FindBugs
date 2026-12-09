---
description: Render a triaged finding into a platform-ready report.
argument-hint: <finding.md> [hackerone|bugcrowd|intigriti|yeswehack|immunefi|pentest]
allowed-tools: Bash(cfb:*), Read
---

Produce a report for **$ARGUMENTS**.

1. First `cfb triage <finding>`; if it is not SUBMIT, say so and offer to run `/triage` instead of producing a weak report.
2. `cfb report <finding> -p <platform>` (default hackerone). The CWE / OWASP mapping, remediation and references are filled from the knowledge base.
3. Show the rendered report. Remind the user that **they** submit it — Claude-FindBugs drafts, the human decides. For a whole-engagement summary, `cfb report --html -o report.html`.
