"""cfb — the Claude-FindBugs command line.

    cfb init acme --platform hackerone     create an engagement folder
    cfb scope check https://api.acme.com   fail-closed scope decision + audit trail
    cfb recon                              passive + active recon → recon/manifest.json
    cfb surface                            ranked attack surface
    cfb next                               highest-value untested moves
    cfb classify <url>                     vulnerability hypotheses for one URL
    cfb kb [query]                         the knowledge base (46 classes)
    cfb new idor -o findings/idor.md       finding template from the knowledge base
    cfb triage findings/idor.md            the Proof Gate
    cfb report findings/idor.md -p bugcrowd
    cfb report --html -o report.html       engagement report
    cfb chain idor info-disclosure         attack-chain forge
    cfb cvss 'CVSS:3.1/AV:N/…' --explain
    cfb lab serve | cfb lab verify         practice target + detection benchmark
    cfb mcp                                MCP server for Claude / any MCP client
"""

from __future__ import annotations

import argparse
import json
import os
import sys
from pathlib import Path

from findbugs import __version__, kb, ui
from findbugs.models import Severity, dump_json

style, sev = ui.style, ui.sev


def _out_json(obj) -> None:
    print(dump_json(obj))


def _eng_dir(args) -> Path:
    return Path(getattr(args, "dir", None) or os.environ.get("CFB_ENGAGEMENT") or os.getcwd())


def _engagement(args):
    from findbugs.authz import Engagement

    return Engagement.load(_eng_dir(args))


# ================================================================== commands
def cmd_init(args) -> int:
    from findbugs.authz import ENGAGEMENT_TEMPLATE, SCOPE_TEMPLATE

    d = Path(args.path)
    d.mkdir(parents=True, exist_ok=True)
    eng, scope = d / "engagement.toml", d / "scope.txt"
    if eng.exists() and not args.force:
        print(ui.err(f"{eng} already exists (use --force to overwrite)"))
        return 1
    eng.write_text(ENGAGEMENT_TEMPLATE.format(name=args.name or d.resolve().name, platform=args.platform))
    if not scope.exists() or args.force:
        scope.write_text(SCOPE_TEMPLATE)
    for sub in ("findings", "recon", ".cfb"):
        (d / sub).mkdir(exist_ok=True)
    (d / ".gitignore").write_text("recon/\n.cfb/\n*.sarif\nreport.html\n")
    print(ui.ok(f"engagement created in {d}/"))
    print(ui.info("next: fill in 'authorization' in engagement.toml and add rules to scope.txt"))
    print(ui.info("      (paste the program's scope into `cfb scope import -` to draft rules)"))
    return 0


def cmd_doctor(args) -> int:
    import platform
    import ssl

    print(ui.rule("doctor"))
    print(f"  Claude-FindBugs  {__version__}")
    print(f"  Python           {platform.python_version()} ({sys.executable})")
    print(f"  OpenSSL          {ssl.OPENSSL_VERSION}")
    print(f"  knowledge base   {len(kb.all_classes())} vulnerability classes")
    from findbugs.rules import load_rules

    print(f"  rule pack        {len(load_rules())} rules")
    try:
        import cvss  # noqa: F401

        print("  cvss (v4.0)      " + style("installed", "bgreen"))
    except ImportError:
        print("  cvss (v4.0)      " + style("optional — pip install cvss", "grey"))
    try:
        eng = _engagement(args)
        print(ui.ok(f"engagement '{eng.name}' loaded from {_eng_dir(args)}"))
        for w in eng.scope.lint():
            print(ui.warn(w))
    except Exception as exc:
        print(ui.info(f"no engagement here ({exc.__class__.__name__}) — `cfb init` to create one"))
    return 0


def cmd_scope(args) -> int:
    if args.scope_cmd == "import":
        from findbugs.scopeimport import import_scope

        text = sys.stdin.read() if args.file in ("-", None) else Path(args.file).read_text(encoding="utf-8-sig")
        res = import_scope(text)
        if args.output:
            Path(args.output).write_text(res.text())
            print(ui.ok(f"wrote {len(res.rules)} rule(s) to {args.output}; {len(res.review)} item(s) need review"))
        else:
            print(res.text(), end="")
        return 0
    eng = _engagement(args)
    if args.scope_cmd == "lint":
        warns = eng.scope.lint()
        print(ui.box(eng.summary(), "engagement"))
        for w in warns:
            print(ui.warn(w))
        if not warns:
            print(ui.ok("scope looks consistent"))
        return 0
    # check
    decisions = [eng.scope.check(t) for t in args.targets]
    if args.json:
        _out_json([d.to_dict() for d in decisions])
    else:
        for d in decisions:
            mark = style("IN  ", "bold", "bgreen") if d.allowed else style("OUT ", "bold", "bred")
            print(f"{mark} {d.target}  {style(d.reason, 'grey')}")
            if args.explain:
                for t in d.trail:
                    print(style(f"       {t}", "grey"))
    return 0 if all(d.allowed for d in decisions) else 2


def cmd_recon(args) -> int:
    from findbugs import recon
    from findbugs.ledger import Ledger

    eng = _engagement(args)
    print(ui.box(eng.summary(), "engagement"))
    man = recon.run(eng, passive=not args.no_passive, active=not args.no_active, wayback=not args.no_wayback,
                    max_hosts=args.max_hosts, workers=args.workers, extra_hosts=args.host,
                    progress=lambda m: ui.eprint(ui.info(m)))
    path = recon.save(man, eng.root)
    led = Ledger(eng.root)
    new = sum(led.add(f) for f in man.findings)
    led.save()
    if args.json:
        _out_json(man.to_dict())
        return 0
    s = man.stats
    print(ui.rule("recon complete"))
    print(f"  hosts in scope {s.get('hosts_in_scope', 0)} · live {s.get('hosts_live', 0)} · urls {s.get('urls', 0)} · "
          f"endpoints {s.get('endpoints', 0)} · findings {s.get('findings', 0)} ({new} new) · rejected {s.get('rejected', 0)}")
    _print_findings(man.findings[:20])
    print(ui.ok(f"manifest → {path}"))
    print(ui.info("next: `cfb surface` to see where to hunt, `cfb next` for untested moves"))
    return 0


def _print_findings(findings) -> None:
    if not findings:
        return
    print()
    for f in findings:
        print(f"  {sev(f.severity)} {f.title}")
        print(style(f"           {f.target}  [{f.rule_id} · {f.confidence.value}]", "grey"))


def cmd_surface(args) -> int:
    from findbugs.recon import load

    man = load(_eng_dir(args))
    items = man.get("surface", [])[: args.limit]
    if args.json:
        _out_json(items)
        return 0
    print(ui.rule(f"attack surface — top {len(items)} patterns"))
    for i, it in enumerate(items, 1):
        print(f"{style(f'{i:>3}.', 'grey')} {style(it['pattern'], 'bold')}  {style('×' + str(it['count']), 'grey')}")
        for h in it["hypotheses"]:
            print(f"       {style(h['priority'], 'bcyan')} {h['class']:<20} {style(h['reasons'][0] if h['reasons'] else '', 'grey')}")
    return 0


def cmd_next(args) -> int:
    from findbugs.ledger import Ledger
    from findbugs.recon import load

    moves = Ledger(_eng_dir(args)).next_moves(load(_eng_dir(args)).get("surface", []), args.limit)
    if args.json:
        _out_json(moves)
        return 0
    print(ui.rule("next moves (untested, highest value first)"))
    for m in moves:
        vc = kb.get(m["class"])
        print(f"  {style(m['priority'], 'bold', 'bcyan')} {style(m['name'], 'bold')}  on  {m['example']}")
        print(style(f"      why: {'; '.join(m['why'])}", "grey"))
        if vc:
            print(style(f"      confirm safely: {vc.confirm}", "grey"))
    if not moves:
        print(ui.ok("nothing untested in the surface — run more recon or mark coverage"))
    return 0


def cmd_classify(args) -> int:
    from findbugs.classify import classify

    hyps = classify(args.url, method=args.method, content_type=args.content_type)[: args.limit]
    if args.json:
        _out_json([h.to_dict() for h in hyps])
        return 0
    print(ui.rule(args.url[:80]))
    for h in hyps:
        vc = kb.get(h.class_id)
        print(f"  {style(h.priority, 'bold', 'bcyan')} {style(f'{h.score:5.1f}', 'grey')} {style(h.name, 'bold')}"
              f"  {style('CWE-' + str(vc.cwe[0]) if vc else '', 'grey')}")
        for r in h.reasons[:3]:
            print(style(f"          · {r}", "grey"))
    return 0


def cmd_kb(args) -> int:
    q = (args.query or "").strip()
    vc = kb.get(q) if q else None
    if vc:
        if args.json:
            _out_json(vc.to_dict())
            return 0
        lines = [style(vc.summary, "italic"), "",
                 f"CWE        {', '.join(f'CWE-{c}' for c in vc.cwe)}",
                 f"OWASP      {', '.join(vc.owasp + vc.owasp_api + vc.owasp_llm) or '—'}",
                 f"WSTG       {', '.join(vc.wstg) or '—'}",
                 f"VRT        {vc.vrt}    CVSS typical {vc.cvss_range[0]}–{vc.cvss_range[1]}",
                 f"vector     {vc.default_vector}", "", style("Detection signals", "bold")]
        lines += [f"  • {s}" for s in vc.signals]
        lines += ["", style("Safe confirmation", "bold"), f"  {vc.confirm}", "", style("Remediation", "bold"),
                  f"  {vc.remediation}"]
        if vc.chains_with:
            lines += ["", style("Escalates into", "bold"), "  " + ", ".join(vc.chains_with)]
        lines += ["", style("References", "bold")]
        for t, u in vc.refs:
            lines += [f"  • {t}", style(f"    {u}", "grey")]
        print(ui.box(lines, f"{vc.id} · {vc.name}"))
        return 0
    classes = kb.search(q) if q else kb.all_classes()
    if args.json:
        _out_json([c.to_dict() for c in classes])
        return 0
    print(ui.rule(f"knowledge base — {len(classes)} class(es)"))
    for c in sorted(classes, key=lambda c: (c.vrt, c.id)):
        owasp = ",".join(c.owasp[:1] + c.owasp_api[:1] + c.owasp_llm[:1])
        print(f"  {style(c.vrt, 'bcyan')} {c.id:<24} {c.name:<52} {style('CWE-' + str(c.cwe[0]), 'grey')} {style(owasp, 'grey')}")
    print(style("\n  `cfb kb <id>` for detection signals, safe confirmation, remediation and references", "grey"))
    return 0


def cmd_new(args) -> int:
    from findbugs.templates import finding_template

    text = finding_template(args.vclass, target=args.target or "")
    if args.output:
        p = Path(args.output)
        if p.exists() and not args.force:
            print(ui.err(f"{p} exists (use --force)"))
            return 1
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(text)
        print(ui.ok(f"wrote {p} — fill it in, then `cfb triage {p}`"))
    else:
        print(text)
    return 0


def cmd_triage(args) -> int:
    from findbugs.ledger import Ledger
    from findbugs.triage import load_finding, triage

    doc = load_finding(args.file)
    scope, fps = None, None
    try:
        eng = _engagement(args)
        scope, fps = eng.scope, Ledger(eng.root).fingerprints()
    except Exception:
        pass
    res = triage(doc, scope=scope, known_fingerprints=fps)
    if args.json:
        _out_json(res.to_dict())
        return 0
    colors = {"SUBMIT": ("bold", "bgreen"), "STRENGTHEN": ("bold", "byellow"),
              "NEEDS-CHAIN": ("bold", "bcyan"), "KILL": ("bold", "bred")}
    icon = {"pass": style("✔", "bgreen"), "warn": style("!", "byellow"), "fail": style("✖", "bred"), "info": style("i", "bcyan")}
    print(ui.rule("proof gate"))
    for c in res.checks:
        print(f"  {icon[c.status]} {c.name:<16} {c.detail}")
    cv = res.cvss or {}
    score_txt = f" · CVSS {cv.get('score')}" if cv.get("score") is not None else ""
    print()
    print(f"  verdict  {style(f' {res.verdict} ', *colors[res.verdict])}   score {res.score}/100 · severity {sev(res.severity)}{score_txt}")
    if res.fixes:
        print(style("\n  to strengthen this report:", "bold"))
        for f in res.fixes:
            print(f"   → {f}")
    return {"SUBMIT": 0, "STRENGTHEN": 3, "NEEDS-CHAIN": 4, "KILL": 5}[res.verdict]


def cmd_report(args) -> int:
    from findbugs.report import render, render_html

    if args.html or not args.file:
        from findbugs.ledger import Ledger

        d = _eng_dir(args)
        led = Ledger(d)
        findings = [f for f in led.all() if f.severity.rank >= Severity.parse(args.min_severity).rank]
        summary, stats = [], dict(led.stats())
        try:
            eng = _engagement(args)
            summary = eng.summary()
            title = args.title or f"{eng.name} — security assessment"
        except Exception:
            title = args.title or "Security assessment"
        try:
            from findbugs.recon import load

            stats.update({k: v for k, v in load(d).get("stats", {}).items()})
        except FileNotFoundError:
            pass
        stats = {k: v for k, v in stats.items() if isinstance(v, (int, float))}
        html_text = render_html(findings, title=title, summary_lines=summary, stats=stats)
        out = Path(args.output or "report.html")
        out.write_text(html_text)
        print(ui.ok(f"HTML report with {len(findings)} finding(s) → {out}"))
        return 0
    from findbugs.triage import load_finding

    text = render(load_finding(args.file), args.platform)
    if args.output:
        Path(args.output).write_text(text)
        print(ui.ok(f"{args.platform} report → {args.output}"))
    else:
        print(text)
    return 0


def cmd_chain(args) -> int:
    from findbugs.chain import forge, path_between

    classes = list(args.classes)
    if args.from_ledger:
        from findbugs.ledger import Ledger

        classes += [f.vuln_class for f in Ledger(_eng_dir(args)).all()]
    if args.path:
        src, dst = args.path
        p = path_between(src, dst)
        print(" → ".join(p) if p else ui.warn(f"no documented path from {src} to {dst}"))
        return 0
    unknown = [c for c in classes if not kb.get(c)]
    for u in unknown:
        print(ui.warn(f"unknown class '{u}' (see `cfb kb`)"))
    chains = forge(classes, include_partial=not args.complete_only)
    if args.json:
        _out_json([c.to_dict() for c in chains])
        return 0
    print(ui.rule(f"chain forge — from {', '.join(sorted(set(classes))) or 'nothing'}"))
    for c in chains:
        state = style("READY ", "bold", "bgreen") if c.complete else style("1 AWAY", "bold", "byellow")
        print(f"  {state} {sev(c.severity)} {style(c.name, 'bold')}  →  {c.outcome}")
        print(style(f"         path: {' → '.join(c.path)}" + (f"   (find: {', '.join(c.missing)})" if c.missing else ""), "grey"))
        print(style(f"         how:  {c.how}", "grey"))
    if not chains:
        print(ui.info("no documented chains from these classes"))
    return 0


def cmd_cvss(args) -> int:
    from findbugs.cvss import CvssError, build_v31, explain_v31, score

    try:
        if args.vector == "build":
            vec = build_v31(args.av, args.ac, args.pr, args.ui, args.s, args.c, args.i, args.a)
        else:
            vec = args.vector
        r = score(vec)
    except CvssError as exc:
        print(ui.err(str(exc)))
        return 1
    if args.json:
        _out_json(r.to_dict())
        return 0
    print(f"  {style(r.vector, 'bold')}")
    print(f"  score {style(str(r.score), 'bold')}  {sev(r.severity)}" + (f"  {style(r.note, 'grey')}" if r.note else ""))
    if args.explain and r.version == "3.1":
        for line in explain_v31(r.vector):
            print(style(f"    {line}", "grey"))
    return 0


def cmd_ledger(args) -> int:
    from findbugs.ledger import Ledger

    led = Ledger(_eng_dir(args))
    if args.ledger_cmd == "mark":
        led.mark(args.target, args.vclass, args.status, args.note or "")
        led.save()
        print(ui.ok(f"{args.target} · {args.vclass} → {args.status}"))
        return 0
    if args.ledger_cmd == "state":
        d = led.set_state(args.fingerprint, args.state)
        led.save()
        print(ui.ok(f"{d['title']} → {args.state}"))
        return 0
    if args.ledger_cmd == "note":
        led.note(" ".join(args.text))
        print(ui.ok("noted"))
        return 0
    st = led.stats()
    if args.json:
        _out_json({"stats": st, "findings": list(led.findings.values())})
        return 0
    print(ui.box([f"findings   {st['findings']}  " + "  ".join(f"{k}:{v}" for k, v in sorted(st['by_severity'].items())),
                  f"states     " + ("  ".join(f"{k}:{v}" for k, v in st['by_state'].items()) or "—"),
                  f"coverage   {st['tested']}/{st['cells']} cells tested across {st['targets']} target(s)"], "ledger"))
    for fp, d in sorted(led.findings.items(), key=lambda kv: -Severity.parse(kv[1]["severity"]).rank):
        print(f"  {style(fp[:8], 'grey')} {sev(Severity.parse(d['severity']))} {d['title']}  {style('[' + d['state'] + ']', 'grey')}")
    return 0


def cmd_rules(args) -> int:
    from findbugs.rules import load_rules

    rules = load_rules(args.extra or [])
    if args.json:
        _out_json([{"id": r.id, "title": r.title, "class": r.vuln_class, "severity": r.severity.value,
                    "probe": r.probe} for r in rules])
        return 0
    print(ui.rule(f"{len(rules)} rules"))
    for r in rules:
        kind = style("probe", "bmagenta") if r.probe else style("page ", "grey")
        print(f"  {r.id:<16} {sev(r.severity)} {kind} {r.title}")
    return 0


def cmd_secrets(args) -> int:
    from findbugs.secrets import scan_text

    total = 0
    for f in args.files:
        p = Path(f)
        if not p.is_file():
            print(ui.warn(f"skip {f} (not a file)"))
            continue
        for m in scan_text(p.read_text(encoding="utf-8", errors="replace")):
            total += 1
            print(f"  {sev(Severity.parse(m.severity))} {m.name:<34} {m.redacted:<28} {style(f'{p}:{m.line}', 'grey')}")
    print(ui.ok(f"{total} potential secret(s) — values redacted") if total else ui.ok("no secrets found"))
    return 1 if total else 0


def cmd_sarif(args) -> int:
    from findbugs.ledger import Ledger
    from findbugs.sarif import to_sarif

    doc = to_sarif(Ledger(_eng_dir(args)).all())
    out = Path(args.output)
    out.write_text(json.dumps(doc, indent=2))
    print(ui.ok(f"SARIF 2.1.0 with {len(doc['runs'][0]['results'])} result(s) → {out}"))
    return 0


def cmd_lab(args) -> int:
    from findbugs import lab

    if args.lab_cmd == "verify":
        r = lab.verify(progress=lambda m: ui.eprint(ui.info(m)))
        if args.json:
            _out_json(r)
            return 0
        ru, cl = r["rules"], r["classifier"]
        print(ui.rule("lab benchmark"))
        print(f"  rule recall          {ru['detected']}/{ru['expected']}  ({ru['recall']:.0%})")
        print(f"  classifier top-3     {cl['top3_hits']}/{cl['expected']}  ({cl['accuracy']:.0%})")
        print(f"  hidden endpoints     {len(r['endpoints_discovered'])} discovered from JavaScript")
        print(f"  requests sent        {r['requests']}")
        if ru["missed"]:
            print(ui.warn("missed: " + ", ".join(ru["missed"])))
        return 0 if ru["recall"] >= 0.9 and cl["accuracy"] >= 0.85 else 1
    # serve
    import time

    srv = lab.Lab(port=args.port).start()
    print(ui.ok(f"FindBugs Lab running at {style(srv.url, 'bold')} (127.0.0.1 only — Ctrl-C to stop)"))
    print(ui.info("everything here is fake and safe; try /search?q=, /product?id=, /api/v1/users/2, /download?file="))
    try:
        while True:
            time.sleep(3600)
    except KeyboardInterrupt:
        srv.stop()
        print()
    return 0


def cmd_mcp(args) -> int:
    from findbugs.mcp_server import serve

    serve()
    return 0


# ================================================================== parser
def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(prog="cfb", description="Claude-FindBugs — scope-safe, research-grounded bug hunting.",
                                formatter_class=argparse.RawDescriptionHelpFormatter, epilog=__doc__)
    p.add_argument("--version", action="version", version=f"Claude-FindBugs {__version__}")
    p.add_argument("--no-color", action="store_true", help="disable colour")
    p.add_argument("-C", "--dir", help="engagement folder (default: $CFB_ENGAGEMENT or cwd)")
    sub = p.add_subparsers(dest="cmd", metavar="<command>")

    def add(name, fn, help_):
        sp = sub.add_parser(name, help=help_, description=help_)
        sp.set_defaults(fn=fn)
        return sp

    sp = add("init", cmd_init, "create an engagement folder (engagement.toml + scope.txt)")
    sp.add_argument("path", nargs="?", default=".")
    sp.add_argument("--name")
    sp.add_argument("--platform", default="hackerone")
    sp.add_argument("--force", action="store_true")

    add("doctor", cmd_doctor, "check the environment and the current engagement")

    sp = add("scope", cmd_scope, "check, lint or import scope")
    ss = sp.add_subparsers(dest="scope_cmd", required=True)
    c = ss.add_parser("check", help="decide whether targets are in scope")
    c.add_argument("targets", nargs="+")
    c.add_argument("--explain", action="store_true", help="print the decision trail")
    c.add_argument("--json", action="store_true")
    ss.add_parser("lint", help="warn about likely-mistaken rules")
    c = ss.add_parser("import", help="draft rules from a program's scope text (file or - for stdin)")
    c.add_argument("file", nargs="?", default="-")
    c.add_argument("-o", "--output")

    sp = add("recon", cmd_recon, "passive + active recon → recon/manifest.json")
    sp.add_argument("--no-passive", action="store_true", help="skip crt.sh / web archive")
    sp.add_argument("--no-active", action="store_true", help="do not touch the target")
    sp.add_argument("--no-wayback", action="store_true", help="skip the web archive")
    sp.add_argument("--max-hosts", type=int, default=200)
    sp.add_argument("--workers", type=int, default=6)
    sp.add_argument("--host", action="append", default=[], help="extra in-scope host[:port] to probe")
    sp.add_argument("--json", action="store_true")

    sp = add("surface", cmd_surface, "ranked attack surface from the recon manifest")
    sp.add_argument("--limit", type=int, default=25)
    sp.add_argument("--json", action="store_true")

    sp = add("next", cmd_next, "highest-value untested moves (surface minus ledger coverage)")
    sp.add_argument("--limit", type=int, default=10)
    sp.add_argument("--json", action="store_true")

    sp = add("classify", cmd_classify, "rank vulnerability hypotheses for a URL")
    sp.add_argument("url")
    sp.add_argument("-X", "--method", default="GET")
    sp.add_argument("--content-type", default="")
    sp.add_argument("--limit", type=int, default=6)
    sp.add_argument("--json", action="store_true")

    sp = add("kb", cmd_kb, "browse the knowledge base (class id, CWE, OWASP code or keyword)")
    sp.add_argument("query", nargs="?")
    sp.add_argument("--json", action="store_true")

    sp = add("new", cmd_new, "create a finding template for a class")
    sp.add_argument("vclass", metavar="class")
    sp.add_argument("--target")
    sp.add_argument("-o", "--output")
    sp.add_argument("--force", action="store_true")

    sp = add("triage", cmd_triage, "run the Proof Gate on a finding file")
    sp.add_argument("file")
    sp.add_argument("--json", action="store_true")

    sp = add("report", cmd_report, "render a finding for a platform, or an HTML engagement report")
    sp.add_argument("file", nargs="?")
    sp.add_argument("-p", "--platform", default="hackerone",
                    help="hackerone | bugcrowd | intigriti | yeswehack | immunefi | pentest")
    sp.add_argument("--html", action="store_true", help="HTML report of every ledger finding")
    sp.add_argument("--min-severity", default="info")
    sp.add_argument("--title")
    sp.add_argument("-o", "--output")

    sp = add("chain", cmd_chain, "forge attack chains from the classes you have found")
    sp.add_argument("classes", nargs="*")
    sp.add_argument("--from-ledger", action="store_true")
    sp.add_argument("--complete-only", action="store_true")
    sp.add_argument("--path", nargs=2, metavar=("FROM", "TO"), help="shortest escalation path between two classes")
    sp.add_argument("--json", action="store_true")

    sp = add("cvss", cmd_cvss, "score a CVSS vector, or `cfb cvss build --av N …`")
    sp.add_argument("vector")
    sp.add_argument("--explain", action="store_true")
    sp.add_argument("--json", action="store_true")
    for m, default in (("av", "N"), ("ac", "L"), ("pr", "N"), ("ui", "N"), ("s", "U"), ("c", "N"), ("i", "N"), ("a", "N")):
        sp.add_argument(f"--{m}", default=default)

    sp = add("ledger", cmd_ledger, "findings + coverage that persist across sessions")
    ls = sp.add_subparsers(dest="ledger_cmd")
    c = ls.add_parser("mark", help="record coverage")
    c.add_argument("target")
    c.add_argument("vclass", metavar="class")
    c.add_argument("status", choices=["untested", "testing", "not-vulnerable", "finding", "n/a"])
    c.add_argument("--note")
    c = ls.add_parser("state", help="set a finding's state")
    c.add_argument("fingerprint")
    c.add_argument("state")
    c = ls.add_parser("note", help="append to the hypotheses log")
    c.add_argument("text", nargs="+")
    sp.add_argument("--json", action="store_true")

    sp = add("rules", cmd_rules, "list detection rules (built-in + --extra dirs)")
    sp.add_argument("--extra", action="append")
    sp.add_argument("--json", action="store_true")

    sp = add("secrets", cmd_secrets, "scan local files for credentials (output redacted)")
    sp.add_argument("files", nargs="+")

    sp = add("sarif", cmd_sarif, "export ledger findings as SARIF 2.1.0")
    sp.add_argument("-o", "--output", default="findings.sarif")

    sp = add("lab", cmd_lab, "deliberately vulnerable local lab: serve, or verify detection")
    sp.add_argument("lab_cmd", choices=["serve", "verify"])
    sp.add_argument("--port", type=int, default=8765)
    sp.add_argument("--json", action="store_true")

    add("mcp", cmd_mcp, "run the MCP server on stdio")
    return p


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    if args.no_color:
        ui.set_color(False)
    if not getattr(args, "fn", None):
        parser.print_help()
        return 0
    try:
        return int(args.fn(args) or 0)
    except KeyboardInterrupt:
        return 130
    except (PermissionError, FileNotFoundError, ValueError, KeyError) as exc:
        print(ui.err(str(exc).strip("'")), file=sys.stderr)
        return 1


if __name__ == "__main__":  # pragma: no cover
    raise SystemExit(main())
