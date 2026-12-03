"""The public demo must render, describe the tool, and offer nothing that runs the agent."""
from pathlib import Path

from streamlit.testing.v1 import AppTest

ROOT = Path(__file__).resolve().parents[1]


def test_demo_renders_read_only():
    at = AppTest.from_file(str(ROOT / "streamlit_app.py"), default_timeout=30).run()
    assert not at.exception
    text = " ".join(m.value for m in at.markdown)
    assert "false positives" in text and "CVE-2020-14343" in text
    assert not at.button and not at.text_input


def test_demo_never_imports_the_agent():
    source = (ROOT / "streamlit_app.py").read_text() + (ROOT / "showcase.py").read_text()
    for banned in ("import agent", "claude_agent_sdk", "subprocess", "file_uploader"):
        assert banned not in source
