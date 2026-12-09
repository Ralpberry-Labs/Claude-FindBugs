from findbugs.classify import classify, rank_surface, url_pattern

def top(url, **kw):
    return [h.class_id for h in classify(url, **kw)]

def test_idor_from_path_id():
    assert "idor" in top("https://x.com/api/v2/invoices/1043")[:3]

def test_ssrf_from_url_value():
    assert top("https://x.com/fetch?url=http://169.254.169.254/")[0] in ("ssrf", "open-redirect")

def test_ssti_from_template_marker():
    assert top("https://x.com/preview?template={{7*7}}")[0] == "ssti"

def test_lfi_from_traversal_value():
    assert "lfi" in top("https://x.com/download?file=../../etc/passwd")[:2]

def test_graphql_from_path():
    assert "graphql" in top("https://x.com/graphql")[:2]

def test_reasons_present():
    h = classify("https://x.com/u?next=https://e.test/")[0]
    assert h.reasons and h.priority in ("P1", "P2", "P3", "P4")

def test_url_pattern_collapses_ids():
    p = url_pattern("https://x.com/users/12/orders/9f8a8c1e-1234-4abc-9def-0123456789ab?b=2&a=1")
    assert p == "https://x.com/users/{id}/orders/{uuid}?a=&b="

def test_rank_surface_groups():
    urls = ["https://x.com/users/1", "https://x.com/users/2", "https://x.com/users/3"]
    items = rank_surface(urls)
    assert len(items) == 1 and items[0].count == 3
