import pytest
from findbugs.scope import Scope, ScopeError, normalize_host, parse_target

S = """
+ *.example.com
+ example.com
+ api.shop.test:8443
+ https://app.example.org/api/
+ 203.0.113.0/24
+ 2001:db8::/32
- admin.example.com
- *.corp.example.com
"""

@pytest.fixture
def scope():
    return Scope.from_text(S)

@pytest.mark.parametrize("target,allowed", [
    ("example.com", True), ("www.example.com", True), ("a.b.example.com", True),
    ("admin.example.com", False), ("x.corp.example.com", False),
    ("evilexample.com", False), ("example.com.evil.net", False),
    ("api.shop.test:8443", True), ("api.shop.test:443", False), ("api.shop.test", False),
    ("https://app.example.org/api/v1", True), ("https://app.example.org/apiary", False),
    ("http://app.example.org/api/x", False),  # scheme pinned to https
    ("203.0.113.9", True), ("203.0.114.9", False), ("[2001:db8::1]", True),
    ("EXAMPLE.COM.", True), ("bücher.example.com", True),
])
def test_decisions(scope, target, allowed):
    assert scope.check(target).allowed is allowed

def test_empty_scope_fails_closed():
    assert Scope.from_text("# nothing\n").check("example.com").allowed is False

def test_userinfo_refused(scope):
    assert scope.check("https://user:pass@example.com").allowed is False

def test_unparseable_fails_closed(scope):
    assert scope.check("").allowed is False
    assert scope.check("http://").allowed is False

def test_bad_rule_refuses_to_load():
    from findbugs.scope import _parse_rule
    with pytest.raises(ScopeError):
        Scope.from_text("+ *.*.example.com")   # double wildcard
    with pytest.raises(ScopeError):
        _parse_rule("example.com")              # no +/- prefix

def test_exclusion_wins_over_include():
    s = Scope.from_text("+ *.example.com\n- secret.example.com")
    assert s.check("secret.example.com").allowed is False
    assert s.check("other.example.com").allowed is True

def test_decision_trail(scope):
    d = scope.check("www.example.com")
    assert d.rule is not None and any("INCLUDE" in t for t in d.trail)

def test_roots(scope):
    assert "example.com" in scope.roots() and "app.example.org" in scope.roots()

def test_normalize_idn_equivalence():
    assert normalize_host("bücher.example") == normalize_host("xn--bcher-kva.example")

def test_toml_scope():
    s = Scope.from_toml('in_scope = ["*.example.com"]\nout_of_scope = ["admin.example.com"]\n')
    assert s.check("a.example.com").allowed and not s.check("admin.example.com").allowed

def test_ipv6_canonicalisation():
    assert parse_target("[2001:db8:0:0:0:0:0:1]").host == "2001:db8::1"
