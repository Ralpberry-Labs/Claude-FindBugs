import io, json
from findbugs import mcp_server
from findbugs.secrets import scan_text, redact
from findbugs.scopeimport import import_scope
from findbugs.sarif import to_sarif
from findbugs.models import Finding, Severity

def call(method, params=None, mid=1):
    return mcp_server.handle({"jsonrpc": "2.0", "id": mid, "method": method, "params": params or {}})

def test_initialize_and_list():
    assert call("initialize", {"protocolVersion": "2025-06-18"})["result"]["serverInfo"]["name"] == "claude-findbugs"
    tools = call("tools/list")["result"]["tools"]
    assert len(tools) >= 12 and all("inputSchema" in t for t in tools)

def test_tool_call_scope_and_classify():
    r = call("tools/call", {"name": "classify_url", "arguments": {"url": "https://x.com/fetch?url=http://a/"}})
    assert r["result"]["isError"] is False and "ssrf" in r["result"]["content"][0]["text"]

def test_tool_missing_arg_is_inband_error():
    r = call("tools/call", {"name": "cvss_score", "arguments": {}})
    assert r["result"]["isError"] is True

def test_unknown_method():
    assert call("frobnicate")["error"]["code"] == -32601

def test_notification_returns_none():
    assert mcp_server.handle({"jsonrpc": "2.0", "method": "notifications/initialized"}) is None

def test_serve_loop():
    inp = io.StringIO('\n'.join([
        json.dumps({"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {}}),
        json.dumps({"jsonrpc": "2.0", "id": 2, "method": "tools/call",
                    "params": {"name": "kb_lookup", "arguments": {"query": "ssrf"}}}),
    ]) + '\n')
    out = io.StringIO()
    mcp_server.serve(inp, out)
    lines = [json.loads(l) for l in out.getvalue().splitlines()]
    assert lines[0]["result"]["protocolVersion"]
    assert "918" in lines[1]["result"]["content"][0]["text"]

def test_secret_scan_redacts():
    ms = scan_text('aws_key = "AKIAZ3NQ7XRW4T2YV6BD"')
    assert ms and ms[0].pattern_id == "aws-access-key"
    assert "Z3NQ7XRW" not in ms[0].redacted and ms[0].redacted.endswith("chars]")
    assert redact("AKIAZ3NQ7XRW4T2YV6BD").endswith("chars]")

def test_secret_scan_filters_aws_example_key():
    # AWS's documented example keys contain 'EXAMPLE' and must NOT fire
    assert scan_text('key = "AKIAIOSFODNN7EXAMPLE"') == []

def test_secret_scan_skips_placeholders():
    assert scan_text('key = "your-api-key-here-xxxxxxxx"') == []

def test_scope_import_conservative():
    res = import_scope("In scope\n*.acme.io\ncom.acme.app\nOut of scope\nblog.acme.io\nAny asset owned by Acme\n")
    assert "+ *.acme.io" in res.rules and "- blog.acme.io" in res.rules
    assert any("com.acme.app" in r for r in res.review)

def test_sarif_shape():
    f = Finding("x", "CFB-TEST", Severity.HIGH, "https://x.com/", "idor", cwe=[639])
    doc = to_sarif([f])
    assert doc["version"] == "2.1.0"
    assert doc["runs"][0]["results"][0]["ruleId"] == "CFB-TEST"
    assert "external/cwe/cwe-639" in doc["runs"][0]["tool"]["driver"]["rules"][0]["properties"]["tags"]
