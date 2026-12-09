---
description: Check, lint, or import engagement scope.
argument-hint: check <url...> | lint | import
allowed-tools: Bash(cfb:*), Read, Write
---

Scope work for the current engagement: **$ARGUMENTS**

- `check <url...>` → `cfb scope check <url...> --explain` and report IN/OUT with the deciding rule. A deny is final.
- `lint` → `cfb scope lint` and explain any warnings (e.g. a wildcard that does not cover the apex, a huge CIDR).
- `import` → ask the user to paste the program's scope text, pipe it to `cfb scope import -`, then review every drafted rule and every "needs review" line **with** the user before writing it to `scope.txt`. Importing scope must never silently widen it.
