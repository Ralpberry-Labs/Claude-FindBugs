import json
from findbugs.lab import Lab, verify, EXPECTED_RULES
from findbugs.rules import load_rules, RuleEngine
from findbugs.net import SafeClient
from findbugs.scope import Scope

def test_rule_pack_loads():
    rules = load_rules()
    assert len(rules) >= 25
    assert len({r.id for r in rules}) == len(rules)

def test_lab_detection_and_classifier():
    r = verify()
    assert r["rules"]["recall"] >= 0.9, r["rules"]["missed"]
    assert r["classifier"]["accuracy"] >= 0.85, r["classifier"]
    assert r["requests"] > 0

def test_rules_against_lab_find_expected():
    with Lab() as lab:
        host = f"127.0.0.1:{lab.port}"
        client = SafeClient(Scope.from_text(f"+ {host}"), rps=50)
        got = {f.rule_id for f in RuleEngine(client).scan(lab.url)}
        # the critical confirmed ones must be present
        for must in ("CFB-EXP-001", "CFB-EXP-002", "CFB-CORS-001", "CFB-HOST-001"):
            assert must in got, (must, sorted(got))

def test_safeclient_blocks_out_of_scope():
    import pytest
    client = SafeClient(Scope.from_text("+ 127.0.0.1"), rps=50)
    with pytest.raises(PermissionError):
        client.get("http://169.254.169.254/latest/meta-data/")
