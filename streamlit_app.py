"""Read-only public demo: safe to host (e.g. Streamlit Community Cloud).

It shows what the tool does and a recorded real run. It never calls Claude, accepts no uploads,
runs no code and needs no API key. The live agent is ``ui.py``; run that one locally only.
"""
import streamlit as st

import showcase

st.set_page_config(page_title="Vuln Triage & Remediation Agent (demo)", page_icon="🛡️", layout="wide")
st.title("🛡️ Vulnerability Triage & Remediation Agent")
st.info("This is a read-only demo showing a recorded run. To scan your own code, download the "
        "project from GitHub and run `streamlit run ui.py --server.address localhost` on your computer.")
showcase.render_about()
st.header("Example result")
showcase.render_example_run()
