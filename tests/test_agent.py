from zoro import agent
from zoro.engagement import Engagement


def make_state(tmp_path, **overrides):
    state = {
        "target": "lab.local",
        "scope": ["lab.local"],
        "engagement": "test-eng",
        "engagements_dir": str(tmp_path),
        "out": str(tmp_path / "out-report.md"),
        "cloud": False,
        "auto": True,
        "max_steps": 5,
        "steps": 0,
        "history": [],
        "findings": [],
    }
    state.update(overrides)
    return state


def test_loop_runs_tool_and_writes_report(tmp_path, monkeypatch):
    replies = iter([
        'thinking...\n{"tool": "dns_lookup", "args": {"host": "lab.local"}, "reason": "resolve"}',
        '{"done": true, "summary": "recon complete"}',
        "# Final Report\n\nNo confirmed findings.",
    ])
    monkeypatch.setattr(agent.llm, "ask", lambda *a, **k: next(replies))

    def fake_run_tool(name, args, ctx):
        return {
            "ok": True,
            "command": f"resolve {args['host']}",
            "output": "10.0.0.5",
            "findings": [{"kind": "dns", "host": "lab.local", "address": "10.0.0.5"}],
        }

    monkeypatch.setattr(agent, "run_tool", fake_run_tool)
    result = agent.run(make_state(tmp_path))
    assert result["steps"] == 1
    assert result["history"][0]["tool"] == "dns_lookup"
    assert result["findings"][0]["address"] == "10.0.0.5"
    assert "Final Report" in result["report"]
    eng = Engagement("test-eng", tmp_path)
    assert (eng.dir / "report.md").read_text() == result["report"]
    assert (tmp_path / "out-report.md").exists()
    assert (eng.dir / "notes" / "01-dns_lookup.txt").exists()
    assert (eng.dir / "notes" / "run.log").exists()


def test_declined_action_stops_without_report(tmp_path, monkeypatch):
    monkeypatch.setattr(
        agent.llm,
        "ask",
        lambda *a, **k: '{"tool": "nmap_quick", "args": {"target": "lab.local"}}',
    )
    monkeypatch.setattr("builtins.input", lambda *a: "n")

    def boom(*a, **k):
        raise AssertionError("tool must not run when approval is declined")

    monkeypatch.setattr(agent, "run_tool", boom)
    result = agent.run(make_state(tmp_path, auto=False))
    assert "report" not in result
    assert result["approved"] is False
    assert result["stop_reason"] == "action not approved by operator"


def test_max_steps_forces_report(tmp_path, monkeypatch):
    calls = []

    def fake_ask(prompt, system=None, cloud=False, max_tokens=2000):
        calls.append(prompt)
        if "Write the final Markdown" in prompt:
            return "# Report"
        return '{"tool": "dns_lookup", "args": {"host": "lab.local"}}'

    monkeypatch.setattr(agent.llm, "ask", fake_ask)
    monkeypatch.setattr(agent, "run_tool", lambda name, args, ctx: {
        "ok": True, "command": "resolve lab.local", "output": "10.0.0.5", "findings": [],
    })
    result = agent.run(make_state(tmp_path, max_steps=1))
    assert result["steps"] == 1
    assert result["report"] == "# Report"
    assert len(calls) == 2  # one plan call + one report call


def test_invalid_llm_reply_finishes_with_report(tmp_path, monkeypatch):
    def fake_ask(prompt, system=None, cloud=False, max_tokens=2000):
        if "Write the final Markdown" in prompt:
            return "# Fallback Report"
        return "not json at all"

    monkeypatch.setattr(agent.llm, "ask", fake_ask)
    result = agent.run(make_state(tmp_path))
    assert result["steps"] == 0
    assert "report" in result
    assert "invalid model action" in result["stop_reason"]
    assert result["report"] == "# Fallback Report"


def test_llm_error_produces_fallback_report(tmp_path, monkeypatch):
    def boom(*a, **k):
        raise agent.llm.LLMError("model offline")

    monkeypatch.setattr(agent.llm, "ask", boom)
    result = agent.run(make_state(tmp_path))
    assert "report" in result
    assert "model offline" in result["report"]
    assert "Security Assessment Report" in result["report"]


def test_extract_json_handles_noise():
    assert agent._extract_json('pre {"a": 1} mid {"b": 2}') == {"b": 2}
    assert agent._extract_json("nope") is None
