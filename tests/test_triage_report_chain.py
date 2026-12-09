from findbugs.triage import parse_finding, triage
from findbugs.report import render, PLATFORMS
from findbugs.chain import forge, path_between
from findbugs.scope import Scope
from findbugs.templates import finding_template

GOOD = '''+++
title = "IDOR on /api/invoices/{id} exposes other customers' invoices"
class = "idor"
target = "https://api.example.com/api/invoices/1043"
cvss = "CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:N/A:N"
+++
## Summary
The invoice endpoint returns any invoice by id without checking ownership.
## Steps to reproduce
1. Log in as account A (owned by me).
2. Request GET /api/invoices/1043, an invoice belonging to account B (also owned by me).
3. Observe B's invoice is returned with 200 OK.
## Impact
Any authenticated user can read every other customer's invoices, including names, addresses and amounts, by iterating the sequential id. This exposes PII at scale.
## Evidence
```
GET /api/invoices/1043 HTTP/1.1
Host: api.example.com
```
## Remediation
Check invoice ownership server-side on every request.
'''

def test_good_finding_submits():
    scope = Scope.from_text("+ *.example.com")
    r = triage(parse_finding(GOOD), scope=scope)
    assert r.verdict == "SUBMIT", [c.detail for c in r.checks if c.status == "fail"]
    assert r.severity.value == "medium"  # C:H only, PR:L => 6.5

def test_out_of_scope_is_killed():
    scope = Scope.from_text("+ other.test")
    assert triage(parse_finding(GOOD), scope=scope).verdict == "KILL"

def test_non_qualifying_needs_chain():
    doc = parse_finding('+++\ntitle="Open redirect on /go"\nclass="open-redirect"\ntarget="https://x.example.com/go"\n+++\n## Summary\nredirect param goes anywhere\n## Steps to reproduce\n1. visit /go?next=//evil\n## Impact\nredirects offsite\n')
    assert triage(doc, scope=Scope.from_text("+ *.example.com")).verdict in ("NEEDS-CHAIN", "STRENGTHEN")

def test_secret_leak_fails_hygiene():
    doc = parse_finding('+++\ntitle="x in /a long enough title here"\nclass="info-disclosure"\ntarget="https://x.example.com/a"\n+++\n## Steps to reproduce\n1. do\n## Impact\nleaks AKIAZ3NQ7XRW4T2YV6BD real key\nGET /a\n')
    r = triage(doc, scope=Scope.from_text("+ *.example.com"))
    assert any(c.name == "hygiene" and c.status == "fail" for c in r.checks)

def test_all_platforms_render():
    doc = parse_finding(GOOD)
    for p in PLATFORMS:
        out = render(doc, p)
        assert "IDOR" in out and "<!--" not in out and out.strip()

def test_template_round_trips():
    doc = parse_finding(finding_template("ssrf", "https://x.example.com/webhook"))
    assert doc.vuln_class == "ssrf" and doc.target.endswith("/webhook")

def test_chain_forge_and_path():
    chains = forge(["open-redirect", "oauth"])
    assert any(c.complete and "oauth" in c.path for c in chains)
    assert path_between("open-redirect", "ato")  # some documented path exists
