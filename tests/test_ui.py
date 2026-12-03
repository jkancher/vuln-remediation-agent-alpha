"""Headless UI test: drives ui.py with Streamlit's AppTest and a stand-in for the agent (offline, free)."""
from pathlib import Path

import pytest
from streamlit.testing.v1 import AppTest

import agent

UI = str(Path(__file__).resolve().parents[1] / "ui.py")


@pytest.fixture
def fake_agent(monkeypatch):
    calls = {}

    async def fake_run_triage(scan_path, repo_path, auto_approve=False, **kw):
        calls.update(scan=scan_path, repo=repo_path, auto_approve=auto_approve, **kw)
        app = Path(repo_path) / "app.py"
        app.write_text(app.read_text().replace("yaml.load(raw)", "yaml.safe_load(raw)"))
        kw["on_event"]({"type": "tool", "name": "Edit", "summary": "app.py", "input": {}})
        return "# Triage report\n\nCVE-2020-14343 is reachable."

    monkeypatch.setattr(agent, "run_triage", fake_run_triage)
    return calls


def _button(at, text):
    return next(b for b in at.button if text in b.label)


def test_sandbox_then_review_then_apply(tmp_path, fake_agent):
    repo = tmp_path / "myrepo"
    repo.mkdir()
    (repo / "app.py").write_text("data = yaml.load(raw)\n")

    at = AppTest.from_file(UI, default_timeout=30).run()
    assert not at.exception
    next(t for t in at.text_input if t.label.startswith("Path to")).set_value(str(repo))
    at = _button(at, "Run triage").click().run()
    assert not at.exception, at.exception

    # The agent ran in a sandbox copy with auto-approve; the real repo is untouched.
    assert fake_agent["auto_approve"] is True
    assert Path(fake_agent["repo"]) != repo
    assert (repo / "app.py").read_text() == "data = yaml.load(raw)\n"

    result = at.session_state["result"]
    assert "reachable" in result["report"]
    assert [c.path for c in result["changes"]] == ["myrepo/app.py"]
    assert "+data = yaml.safe_load(raw)" in result["changes"][0].diff

    # Human approves -> only now does the real file change.
    at = _button(at, "Approve & Apply Patch").click().run()
    assert not at.exception, at.exception
    assert (repo / "app.py").read_text() == "data = yaml.safe_load(raw)\n"
    assert at.session_state["result"]["applied"] == ["myrepo/app.py"]


def test_unticked_file_is_not_applied(tmp_path, fake_agent):
    repo = tmp_path / "r"
    repo.mkdir()
    (repo / "app.py").write_text("data = yaml.load(raw)\n")
    at = AppTest.from_file(UI, default_timeout=30).run()
    next(t for t in at.text_input if t.label.startswith("Path to")).set_value(str(repo))
    at = _button(at, "Run triage").click().run()
    next(c for c in at.checkbox if c.label.startswith("Apply ")).uncheck()
    at = at.run()
    # With nothing ticked the approve button is disabled.
    assert _button(at, "Approve & Apply Patch").disabled
    assert (repo / "app.py").read_text() == "data = yaml.load(raw)\n"


def test_run_disabled_until_inputs_ready():
    at = AppTest.from_file(UI, default_timeout=30).run()
    assert not at.exception
    assert not _button(at, "Run triage").disabled          # sample scan + sample_app by default
    next(c for c in at.checkbox if "sample Trivy scan" in c.label).uncheck()
    at = at.run()
    assert _button(at, "Run triage").disabled              # no scan uploaded
