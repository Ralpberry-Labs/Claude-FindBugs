"""Engagement ledger: findings + a coverage matrix that survives sessions.

Hunting is long-running. The ledger remembers what you found, what you
tested and ruled out, and what is still untouched, so a new session (yours or
an AI agent's) starts from the state of the hunt rather than from zero.

Stored as JSON under ``.cfb/`` in the engagement folder:

* ``findings.json`` — de-duplicated findings (by fingerprint) with status.
* ``coverage.json`` — {target pattern: {class id: status, note}}.
* ``notes.md``      — free-form hypotheses log (append-only).
"""

from __future__ import annotations

import datetime as dt
import json
from pathlib import Path

from findbugs import kb
from findbugs.models import Finding

STATUSES = ("untested", "testing", "not-vulnerable", "finding", "n/a")
FINDING_STATES = ("new", "validated", "reported", "triaged", "resolved", "duplicate", "informative", "rejected")


class Ledger:
    def __init__(self, root: str | Path) -> None:
        self.dir = Path(root) / ".cfb"
        self.dir.mkdir(parents=True, exist_ok=True)
        self._f = self.dir / "findings.json"
        self._c = self.dir / "coverage.json"
        self.findings: dict[str, dict] = self._read(self._f, {})
        self.coverage: dict[str, dict[str, dict]] = self._read(self._c, {})

    @staticmethod
    def _read(p: Path, default):
        if p.is_file():
            try:
                return json.loads(p.read_text())
            except json.JSONDecodeError:
                backup = p.with_suffix(".corrupt.json")
                p.rename(backup)
        return default

    def save(self) -> None:
        tmp = self._f.with_suffix(".tmp")
        tmp.write_text(json.dumps(self.findings, indent=2, sort_keys=True, ensure_ascii=False))
        tmp.replace(self._f)
        tmp = self._c.with_suffix(".tmp")
        tmp.write_text(json.dumps(self.coverage, indent=2, sort_keys=True, ensure_ascii=False))
        tmp.replace(self._c)

    # ---------------------------------------------------------- findings
    def add(self, f: Finding, state: str = "new") -> bool:
        """Add a finding; returns False if it was already known."""
        fp = f.fingerprint
        now = dt.datetime.now(dt.timezone.utc).isoformat(timespec="seconds")
        if fp in self.findings:
            self.findings[fp]["last_seen"] = now
            self.findings[fp]["seen"] = self.findings[fp].get("seen", 1) + 1
            return False
        d = f.to_dict()
        d.update({"state": state, "first_seen": now, "last_seen": now, "seen": 1})
        self.findings[fp] = d
        self.mark(f.target, f.vuln_class, "finding", f.title)
        return True

    def set_state(self, fp_prefix: str, state: str) -> dict:
        if state not in FINDING_STATES:
            raise ValueError(f"state must be one of {FINDING_STATES}")
        hits = [k for k in self.findings if k.startswith(fp_prefix)]
        if len(hits) != 1:
            raise KeyError(f"{len(hits)} findings match '{fp_prefix}'")
        self.findings[hits[0]]["state"] = state
        return self.findings[hits[0]]

    def fingerprints(self) -> set[str]:
        return set(self.findings)

    def all(self) -> list[Finding]:
        return [Finding.from_dict(d) for d in self.findings.values()]

    # ---------------------------------------------------------- coverage
    def mark(self, target: str, class_id: str, status: str, note: str = "") -> None:
        if status not in STATUSES:
            raise ValueError(f"status must be one of {STATUSES}")
        if kb.get(class_id) is None and class_id != "misc":
            raise ValueError(f"unknown class {class_id}")
        cell = self.coverage.setdefault(target, {})
        cell[class_id] = {"status": status, "note": note,
                          "at": dt.datetime.now(dt.timezone.utc).isoformat(timespec="seconds")}

    def note(self, text: str) -> None:
        with (self.dir / "notes.md").open("a", encoding="utf-8") as fh:
            ts = dt.datetime.now().strftime("%Y-%m-%d %H:%M")
            fh.write(f"- **{ts}** {text}\n")

    def stats(self) -> dict:
        by_state: dict[str, int] = {}
        by_sev: dict[str, int] = {}
        for d in self.findings.values():
            by_state[d["state"]] = by_state.get(d["state"], 0) + 1
            by_sev[d["severity"]] = by_sev.get(d["severity"], 0) + 1
        cells = [c for t in self.coverage.values() for c in t.values()]
        tested = sum(1 for c in cells if c["status"] in ("not-vulnerable", "finding", "n/a"))
        return {"findings": len(self.findings), "by_state": by_state, "by_severity": by_sev,
                "targets": len(self.coverage), "cells": len(cells), "tested": tested}

    def next_moves(self, surface: list[dict], limit: int = 10) -> list[dict]:
        """Highest-scoring (pattern, class) pairs from the recon surface not yet tested."""
        moves = []
        for item in surface:
            for h in item.get("hypotheses", []):
                cell = self.coverage.get(item["pattern"], {}).get(h["class"])
                if cell and cell["status"] != "untested":
                    continue
                moves.append({"pattern": item["pattern"], "example": item["example"], "class": h["class"],
                              "name": h["name"], "score": h["score"], "priority": h["priority"],
                              "why": h["reasons"][:2]})
        moves.sort(key=lambda m: -m["score"])
        return moves[:limit]
