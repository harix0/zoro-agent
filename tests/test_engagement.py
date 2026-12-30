from zoro.engagement import Engagement


def test_create_workspace(tmp_path):
    eng = Engagement("Lab Test!", tmp_path).create(scope_targets=["127.0.0.1"])
    assert eng.name == "lab-test"
    for sub in ("notes", "evidence", "findings"):
        assert (eng.dir / sub).is_dir()
    assert "Engagement: lab-test" in (eng.dir / "scope.md").read_text()
    assert "127.0.0.1" in (eng.dir / "scope.md").read_text()
    assert (eng.dir / "tasks.md").exists()
    assert (eng.dir / "attack-graph.md").exists()


def test_state_and_log_roundtrip(tmp_path):
    eng = Engagement("lab", tmp_path).create()
    eng.save_state({"steps": 2, "history": [{"tool": "x"}]})
    assert eng.load_state()["steps"] == 2
    eng.log_action({"tool": "nmap_quick", "ok": True})
    log = (eng.dir / "notes" / "run.log").read_text()
    assert "nmap_quick" in log


def test_save_note_and_report(tmp_path):
    eng = Engagement("lab", tmp_path).create()
    note = eng.save_note("01-test", "raw output")
    assert note.read_text() == "raw output"
    out = tmp_path / "out.md"
    eng.write_report("# hello", out_path=out)
    assert out.read_text() == "# hello"
    assert (eng.dir / "report.md").read_text() == "# hello"
