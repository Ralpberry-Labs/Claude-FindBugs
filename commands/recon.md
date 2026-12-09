---
description: Run passive + active recon and rank the attack surface.
argument-hint: [optional extra in-scope host]
allowed-tools: Bash(cfb:*), Read
---

Run reconnaissance for the current engagement.

1. `cfb doctor` to confirm an engagement is loaded (if not, tell the user to `/hunt` first to set one up).
2. `cfb recon` $ARGUMENTS — passive CT-log + web-archive enumeration, scope-filtered active probing, fingerprinting, the passive rule pack, and JS secret/endpoint analysis.
3. Read `recon/manifest.json` and report: live hosts with their stacks, any findings already surfaced (by severity), and the top 10 surface patterns from `cfb surface`.
4. End by running `cfb next` and recommending the three highest-value things to test first, each with the safe confirmation method from `cfb kb <class>`.

Everything stays within the engagement's fail-closed scope and rate limit. Do not add hosts the user has not authorized.
