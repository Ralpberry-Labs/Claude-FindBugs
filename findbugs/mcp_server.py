"""Model Context Protocol server (stdio, JSON-RPC 2.0).

Exposes the engine to Claude Code, Claude Desktop, and any MCP client as
tools. Every tool is **offline and side-effect-free on targets**: the MCP
surface can reason about scope, classify, score, triage, chain and draft —
but it never sends traffic to a target. Network actions stay in the CLI where
a human runs them inside an engagement.

Run:  ``cfb mcp``  (engagement folder = $CFB_ENGAGEMENT or the cwd)
"""

from __future__ import annotations

import json
import os
import sys
import traceback
from pathlib import Path
from typing import Any, Callable

from findbugs import __version__, kb

PROTOCOL_VERSIONS = ("2025-06-18", "2025-03-26", "2024-11-05")


def _eng_dir(args: dict) -> Path:
    return Path(args.get("engagement_dir") or os.environ.get("CFB_ENGAGEMENT") or os.getcwd())


def _scope(args: dict):
    from findbugs.authz import Engagement

    return Engagement.load(_eng_dir(args)).scope


# ------------------------------------------------------------------ tools
def t_engagement_info(a: dict) -> Any:
    from findbugs.authz import Engagement

    eng = Engagement.load(_eng_dir(a))
    return {"summary": eng.summary(), "roots": eng.scope.roots(), "lint": eng.scope.lint()}


def t_scope_check(a: dict) -> Any:
    s = _scope(a)
    return [s.check(t).to_dict() for t in a["targets"]]


def t_classify_url(a: dict) -> Any:
    from findbugs.classify import classify

    return [h.to_dict() for h in classify(a["url"], method=a.get("method", "GET"),
                                          content_type=a.get("content_type", ""))[: int(a.get("limit", 6))]]


def t_kb_lookup(a: dict) -> Any:
    q = a.get("query", "").strip()
    if not q:
        return [{"id": c.id, "name": c.name, "vrt": c.vrt, "cwe": list(c.cwe)} for c in kb.all_classes()]
    exact = kb.get(q)
    return [exact.to_dict()] if exact else [c.to_dict() for c in kb.search(q)][:5]


def t_cvss_score(a: dict) -> Any:
    from findbugs.cvss import explain_v31, score

    r = score(a["vector"])
    out = r.to_dict()
    if r.version == "3.1":
        out["explain"] = explain_v31(r.vector)
    return out


def t_triage_finding(a: dict) -> Any:
    from findbugs.ledger import Ledger
    from findbugs.triage import parse_finding, triage

    doc = parse_finding(a["markdown"])
    scope, fps = None, None
    try:
        scope = _scope(a)
        fps = Ledger(_eng_dir(a)).fingerprints()
    except Exception:
        pass
    return triage(doc, scope=scope, known_fingerprints=fps).to_dict()


def t_draft_report(a: dict) -> Any:
    from findbugs.report import render
    from findbugs.triage import parse_finding

    return render(parse_finding(a["markdown"]), a.get("platform", "hackerone"))


def t_forge_chains(a: dict) -> Any:
    from findbugs.chain import forge

    return [c.to_dict() for c in forge(a["classes"], include_partial=a.get("include_partial", True))]


def t_surface(a: dict) -> Any:
    from findbugs.recon import load

    man = load(_eng_dir(a))
    return {"stats": man.get("stats"), "surface": man.get("surface", [])[: int(a.get("limit", 25))]}


def t_next_moves(a: dict) -> Any:
    from findbugs.ledger import Ledger
    from findbugs.recon import load

    man = load(_eng_dir(a))
    return Ledger(_eng_dir(a)).next_moves(man.get("surface", []), int(a.get("limit", 10)))


def t_ledger_mark(a: dict) -> Any:
    from findbugs.ledger import Ledger

    led = Ledger(_eng_dir(a))
    led.mark(a["target"], a["class"], a["status"], a.get("note", ""))
    led.save()
    return {"ok": True, "stats": led.stats()}


def t_ledger_status(a: dict) -> Any:
    from findbugs.ledger import Ledger

    led = Ledger(_eng_dir(a))
    return {"stats": led.stats(), "findings": [
        {"fingerprint": k, "title": v["title"], "severity": v["severity"], "state": v["state"], "target": v["target"]}
        for k, v in sorted(led.findings.items(), key=lambda kv: kv[1]["severity"])]}


def t_scan_secrets(a: dict) -> Any:
    from findbugs.secrets import scan_text

    return [m.to_dict() for m in scan_text(a["text"])]


def t_finding_template(a: dict) -> Any:
    from findbugs.templates import finding_template

    return finding_template(a["class"], target=a.get("target", ""))


TOOLS: dict[str, tuple[Callable[[dict], Any], str, dict]] = {
    "engagement_info": (t_engagement_info, "Summarise the current engagement: authorisation, window, rate limit, scope roots, lint warnings.",
                        {"engagement_dir": {"type": "string"}}),
    "scope_check": (t_scope_check, "Check targets against the engagement's fail-closed scope. Returns allow/deny with the deciding rule and audit trail. ALWAYS call before testing anything.",
                    {"targets": {"type": "array", "items": {"type": "string"}}, "engagement_dir": {"type": "string"}}),
    "classify_url": (t_classify_url, "Rank likely vulnerability classes for a URL with the reasons (parameter names/values, path shape, method, content type).",
                     {"url": {"type": "string"}, "method": {"type": "string"}, "content_type": {"type": "string"}, "limit": {"type": "integer"}}),
    "kb_lookup": (t_kb_lookup, "Look up a vulnerability class (id, CWE, OWASP 2025 / API 2023 / LLM 2025 code or keyword): detection signals, safe confirmation, remediation, references. Empty query lists all classes.",
                  {"query": {"type": "string"}}),
    "cvss_score": (t_cvss_score, "Score a CVSS v3.1 vector exactly (validate v4.0 vectors) and explain each metric.",
                   {"vector": {"type": "string"}}),
    "triage_finding": (t_triage_finding, "Run the Proof Gate on a finding (Markdown with TOML front matter): scope, reproducibility, impact, non-qualifying list, CVSS, duplicates, safe PoC, secret/PII hygiene. Returns SUBMIT / STRENGTHEN / NEEDS-CHAIN / KILL with fixes.",
                       {"markdown": {"type": "string"}, "engagement_dir": {"type": "string"}}),
    "draft_report": (t_draft_report, "Render a finding into a platform-ready report (hackerone, bugcrowd, intigriti, yeswehack, immunefi, pentest) with standards mapping filled in.",
                     {"markdown": {"type": "string"}, "platform": {"type": "string"}}),
    "forge_chains": (t_forge_chains, "Given vulnerability classes you have found, list attack chains you can complete (or are one step from) and the resulting impact.",
                     {"classes": {"type": "array", "items": {"type": "string"}}, "include_partial": {"type": "boolean"}}),
    "surface": (t_surface, "Read the recon manifest's ranked attack surface (URL patterns with top hypotheses).",
                {"engagement_dir": {"type": "string"}, "limit": {"type": "integer"}}),
    "next_moves": (t_next_moves, "Highest-value untested (pattern, class) pairs: recon surface minus the coverage ledger.",
                   {"engagement_dir": {"type": "string"}, "limit": {"type": "integer"}}),
    "ledger_mark": (t_ledger_mark, "Record coverage for a target pattern and class: untested | testing | not-vulnerable | finding | n/a.",
                    {"target": {"type": "string"}, "class": {"type": "string"}, "status": {"type": "string"},
                     "note": {"type": "string"}, "engagement_dir": {"type": "string"}}),
    "ledger_status": (t_ledger_status, "Show ledger statistics and findings with their states.",
                      {"engagement_dir": {"type": "string"}}),
    "scan_secrets": (t_scan_secrets, "Scan text (JS, config, a draft report) for credentials. Output is always redacted.",
                     {"text": {"type": "string"}}),
    "finding_template": (t_finding_template, "Create a pre-filled finding Markdown template for a class (front matter, sections, CVSS default, remediation).",
                         {"class": {"type": "string"}, "target": {"type": "string"}}),
}
_REQUIRED = {"scope_check": ["targets"], "classify_url": ["url"], "cvss_score": ["vector"],
             "triage_finding": ["markdown"], "draft_report": ["markdown"], "forge_chains": ["classes"],
             "ledger_mark": ["target", "class", "status"], "scan_secrets": ["text"], "finding_template": ["class"]}


def _tool_list() -> list[dict]:
    return [{"name": name, "description": desc,
             "inputSchema": {"type": "object", "properties": props, "required": _REQUIRED.get(name, [])},
             "annotations": {"readOnlyHint": name not in ("ledger_mark",), "openWorldHint": False}}
            for name, (_, desc, props) in TOOLS.items()]


def handle(msg: dict) -> dict | None:
    mid = msg.get("id")
    method = msg.get("method", "")
    params = msg.get("params") or {}

    def ok(result: Any) -> dict:
        return {"jsonrpc": "2.0", "id": mid, "result": result}

    def fail(code: int, message: str) -> dict:
        return {"jsonrpc": "2.0", "id": mid, "error": {"code": code, "message": message}}

    if mid is None:  # notification (e.g. notifications/initialized)
        return None
    if method == "initialize":
        requested = params.get("protocolVersion", PROTOCOL_VERSIONS[0])
        return ok({"protocolVersion": requested if requested in PROTOCOL_VERSIONS else PROTOCOL_VERSIONS[0],
                   "capabilities": {"tools": {"listChanged": False}},
                   "serverInfo": {"name": "claude-findbugs", "version": __version__},
                   "instructions": "Offline bug-hunting brain: always scope_check before testing; use classify_url and "
                                   "kb_lookup to plan, triage_finding before reporting, forge_chains to raise impact."})
    if method == "ping":
        return ok({})
    if method == "tools/list":
        return ok({"tools": _tool_list()})
    if method == "tools/call":
        name = params.get("name", "")
        args = params.get("arguments") or {}
        if name not in TOOLS:
            return fail(-32602, f"unknown tool {name}")
        missing = [r for r in _REQUIRED.get(name, []) if r not in args]
        if missing:
            return ok({"content": [{"type": "text", "text": f"missing argument(s): {', '.join(missing)}"}], "isError": True})
        try:
            result = TOOLS[name][0](args)
            text = result if isinstance(result, str) else json.dumps(result, indent=2, ensure_ascii=False, default=str)
            return ok({"content": [{"type": "text", "text": text}], "isError": False})
        except Exception as exc:  # report tool errors in-band, per MCP
            return ok({"content": [{"type": "text", "text": f"{type(exc).__name__}: {exc}"}], "isError": True})
    return fail(-32601, f"method not found: {method}")


def serve(stdin=None, stdout=None) -> None:
    stdin = stdin or sys.stdin
    stdout = stdout or sys.stdout
    for line in stdin:
        line = line.strip()
        if not line:
            continue
        try:
            msg = json.loads(line)
        except json.JSONDecodeError:
            resp = {"jsonrpc": "2.0", "id": None, "error": {"code": -32700, "message": "parse error"}}
        else:
            try:
                resp = handle(msg)
            except Exception:  # never crash the transport
                resp = {"jsonrpc": "2.0", "id": msg.get("id"),
                        "error": {"code": -32603, "message": traceback.format_exc(limit=1)}}
        if resp is not None:
            stdout.write(json.dumps(resp, ensure_ascii=False) + "\n")
            stdout.flush()
