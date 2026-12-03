"""Dashboard text and the recorded example run, shared by ui.py and streamlit_app.py."""
from pathlib import Path

import streamlit as st

EXAMPLE_DIR = Path(__file__).resolve().parent / "examples" / "sample_run"

ABOUT = """
Security scanners flag every vulnerable package version, even when your code never uses the risky
part. This agent reviews a scan the way a security engineer would:

1. **Assesses and triages** each finding using real-world exploitation data (CISA KEV and FIRST EPSS).
2. **Reviews likely false positives** by reading the code to see whether the vulnerable function can
   actually be reached, and cites file and line evidence for each verdict.
3. **Changes code only when needed:** a minimal fix and version bump for confirmed, reachable issues.
4. **Verifies the fix** by running the project's tests.

**A person stays in control:** nothing in your code changes without approval.

*Verdicts are an AI judgment based on reading the code. Confirm them before relying on them.*
"""


def render_about() -> None:
    with st.expander("ℹ️ What this tool does", expanded=True):
        st.markdown(ABOUT)


def render_example_run() -> None:
    st.markdown((EXAMPLE_DIR / "report.md").read_text(encoding="utf-8"))
    st.markdown("**The patch the agent proposed and a human approved:**")
    st.code((EXAMPLE_DIR / "patch.diff").read_text(encoding="utf-8"), language="diff")
