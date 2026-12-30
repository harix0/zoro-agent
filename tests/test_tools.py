import pytest

from zoro.engagement import Engagement
from zoro.tools import (
    RunContext,
    ToolError,
    preview_command,
    run_tool,
    validate_tool_call,
)


def ctx(tmp_path, scope):
    return RunContext(scope=scope, engagement=Engagement("t", tmp_path))


def test_validate_tool_call():
    validate_tool_call("nmap_quick", {"target": "127.0.0.1"})
    validate_tool_call("tls_info", {"host": "127.0.0.1"})
    for name, args in [
        ("nonexistent", {}),
        ("nmap_quick", {}),
        ("nmap_quick", {"target": "127.0.0.1", "extra": "x"}),
        ("nmap_quick", {"target": 123}),
        ("tls_info", {"host": "127.0.0.1", "port": "443"}),
        ("tls_info", {"host": "127.0.0.1", "port": True}),
    ]:
        with pytest.raises(ToolError):
            validate_tool_call(name, args)


def test_scope_refused_before_subprocess(tmp_path, monkeypatch):
    def boom(*a, **k):
        raise AssertionError("subprocess must not run for out-of-scope target")

    monkeypatch.setattr("zoro.tools.subprocess.run", boom)
    res = run_tool("nmap_quick", {"target": "8.8.8.8"}, ctx(tmp_path, ["127.0.0.1"]))
    assert res["ok"] is False
    assert "Refused" in res["output"]


def test_http_refused_out_of_scope(tmp_path, monkeypatch):
    def boom(*a, **k):
        raise AssertionError("requests must not be sent for out-of-scope URL")

    monkeypatch.setattr("zoro.tools.requests.get", boom)
    res = run_tool(
        "http_headers",
        {"url": "http://8.8.8.8/"},
        ctx(tmp_path, ["lab.local"]),
    )
    assert res["ok"] is False
    assert "Refused" in res["output"]


def test_dns_lookup_localhost(tmp_path):
    res = run_tool("dns_lookup", {"host": "localhost"}, ctx(tmp_path, ["localhost"]))
    assert res["ok"] is True
    assert "127.0.0.1" in res["output"]
    assert res["findings"]


def test_preview_command():
    assert preview_command("nmap_quick", {"target": "127.0.0.1"}) == (
        "nmap -sT --top-ports 100 127.0.0.1"
    )
    assert preview_command("http_headers", {"url": "http://lab.local/"}) == (
        "GET http://lab.local/"
    )
    assert preview_command("tls_info", {"host": "lab.local"}) == (
        "TLS handshake lab.local:443"
    )
