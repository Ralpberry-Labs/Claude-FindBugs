# Contributing

Thanks for helping make Claude-FindBugs better.

## Ground rules
- This is a tool for **authorized** testing. Don't contribute features whose only
  purpose is to make unauthorized testing, DoS, mass exploitation or detection
  evasion easier. The safety spine (`scope.py`, `authz.py`, `net.py`) is not
  optional — changes that weaken it will be declined.
- Never include a real target's scope, recon output, findings, or any secret/PII
  in an issue, PR, test fixture or commit.

## Dev setup
```bash
pip install -e '.[dev,cvss4]'
pytest
```

## Adding content
Most additions need no new Python:
- **A vulnerability class** → add a `VulnClass` to the right file in `findbugs/kbdata/`,
  with CWE/OWASP/WSTG mappings, detection signals, a **safe** confirmation method,
  remediation, chain partners and real references. Then `python scripts/gen_skills.py`.
- **A detection rule** → add a `[[rule]]` to `findbugs/rules/builtin.toml`. Probes
  must be a single, non-destructive request; anything touching a cache needs a
  cache-buster; use reserved domains (`.example`, RFC 2606) for reflected values.
- **A chain recipe** → add a `Recipe` to `findbugs/chain.py`.

## Tests
Add/adjust tests under `tests/` (they must not require network access — the lab is
in-process). CI runs `pytest`, verifies `skills/` is regenerated, and runs the lab
benchmark on Python 3.11–3.13.

## Style
Standard library only at runtime. Keep output deterministic and diffable.
