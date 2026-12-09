# Security & responsible use

Claude-FindBugs is a tool for **authorized** security testing: bug-bounty programs,
engagements you have a signed rules-of-engagement for, your own systems, CTFs, and
offline practice against the built-in lab. Using it against systems you are not
authorized to test may be illegal. You are responsible for staying in scope and
within the law.

The tool is built to keep you there: it will not send a single network request
without an engagement record naming your authorization, it fails closed on scope,
it caps request rate, and it refuses denial-of-service, destructive, and
mass-scanning actions by design. These guardrails are a floor, not a substitute
for your judgment.

## Reporting a vulnerability in Claude-FindBugs itself

Please open a private security advisory on the GitHub repository, or a regular
issue for low-risk matters. We aim to acknowledge within a few days.
