from findbugs import kb

def test_loads_all_classes():
    cs = kb.all_classes()
    assert len(cs) >= 40
    assert len({c.id for c in cs}) == len(cs)  # unique ids

def test_every_class_is_complete():
    for c in kb.all_classes():
        assert c.name and c.summary and c.cwe, c.id
        assert c.confirm and c.remediation and c.refs, c.id
        assert 0 <= c.cvss_range[0] <= c.cvss_range[1] <= 10, c.id
        assert c.vrt in ("P1", "P2", "P3", "P4", "P5"), c.id

def test_default_vectors_score_within_range():
    from findbugs.cvss import score
    for c in kb.all_classes():
        if not c.default_vector:
            continue
        s = score(c.default_vector).score
        assert c.cvss_range[0] - 1.6 <= s <= c.cvss_range[1] + 0.6, (c.id, s, c.cvss_range)

def test_chain_partners_exist():
    ids = {c.id for c in kb.all_classes()}
    for c in kb.all_classes():
        for other in c.chains_with:
            assert other in ids, (c.id, other)

def test_search():
    assert kb.search("cwe-918")[0].id == "ssrf"
    assert any(c.id == "idor" for c in kb.search("API1:2023"))
    assert kb.get("sqli").name == "SQL injection"
