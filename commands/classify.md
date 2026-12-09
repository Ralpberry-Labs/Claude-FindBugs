---
description: Rank likely vulnerability classes for a single URL or endpoint.
argument-hint: <url>
allowed-tools: Bash(cfb:*)
---

Run `cfb classify "$ARGUMENTS"` and explain the top hypotheses: for each, say *why* it was raised (the parameter names/values, path shape, method) and give the **safe confirmation** method from `cfb kb <class>`. Then recommend the single highest-value test to run first, in scope.
