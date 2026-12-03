"""Streamlit front-end for the Vulnerability Triage & Remediation Agent.

    streamlit run ui.py --server.address localhost

Upload (or pick) a scan report, point at a codebase (local path or .zip), and watch the
agent work. It runs against a throwaway *sandbox copy* of your code, so nothing in your real
codebase changes until you review the proposed diff and click "Approve & Apply Patch".
"""
from __future__ import annotations

import asyncio
import json
import os
import tempfile
from pathlib import Path

import streamlit as st

import agent
import showcase
import workspace

st.set_page_config(page_title="Vuln Triage & Remediation Agent", page_icon="🛡️", layout="wide")

MAX_TEXT_PREVIEW = 400


# --------------------------------------------------------------------------- #
# Helpers
# --------------------------------------------------------------------------- #
def _resolve_local_path(text: str) -> Path:
    p = Path(text.strip() or "sample_app").expanduser()
    if p.is_absolute():
        return p
    for base in (agent.REPO_ROOT, Path.cwd()):
        if (base / p).is_dir():
            return (base / p).resolve()
    return (agent.REPO_ROOT / p).resolve()


def _event_line(event: dict) -> str | None:
    kind = event["type"]
    if kind == "tool":
        return f"🔧 **{event['name']}** `{event['summary'][:120]}`"
    if kind == "approval":
        icon = "✅" if event["decision"] in {"approved", "auto-approved"} else "🚫"
        extra = f" — {event['reason']}" if event.get("reason") else ""
        return f"{icon} {event['decision']}: **{event['tool']}** `{event['summary'][:120]}`{extra}"
    if kind == "text":
        text = event["text"].strip()
        return text if len(text) <= MAX_TEXT_PREVIEW else text[:MAX_TEXT_PREVIEW] + " …"
    if kind == "result":
        cost = f"${event['cost_usd']:.2f}" if event.get("cost_usd") is not None else "n/a"
        return f"⏱️ {event['turns']} turns · {event['duration_s']:.0f}s · cost {cost}"
    return None


def _drop_previous_result() -> None:
    old = st.session_state.pop("result", None)
    if old:
        old["workspace"].cleanup()


def run_pipeline(scan_file: Path, source_repo: Path, origin: str, model: str,
                 max_turns: int, triage_only: bool) -> None:
    """Sandbox the repo, run the agent with auto-approve inside it, store the outcome."""
    _drop_previous_result()
    is_demo = source_repo.resolve() == agent.SAMPLE_APP.resolve()
    companions = [agent.SAMPLE_TESTS, agent.REPO_ROOT / "pytest.ini"] if is_demo else []
    ws = workspace.prepare_workspace(source_repo, companions)

    log_lines: list[str] = []
    status = st.status("Agent is working in an isolated copy of your code…", expanded=True)

    def on_event(event: dict) -> None:
        line = _event_line(event)
        if line:
            log_lines.append(line)
            status.markdown(line)

    try:
        report = asyncio.run(agent.run_triage(
            str(scan_file), str(ws.repo), auto_approve=True,
            model=model, max_turns=max_turns, dry_run=triage_only,
            workdir=str(ws.workdir), extra_allowed_dirs=[str(p) for p in ws.extra_allowed],
            on_event=on_event,
        ))
    except Exception as exc:  # surfaced to the user, sandbox is discarded
        ws.cleanup()
        status.update(label="Run failed", state="error", expanded=True)
        st.error(f"{type(exc).__name__}: {exc}")
        return

    status.update(label="Agent finished — review the report and patch below", state="complete", expanded=False)
    st.session_state["result"] = {
        "report": report,
        "workspace": ws,
        "changes": workspace.collect_changes(ws),
        "log": log_lines,
        "origin": origin,
        "source_repo": source_repo,
        "triage_only": triage_only,
        "applied": None,
    }


def render_patch_review(result: dict) -> None:
    changes = result["changes"]
    if result["triage_only"]:
        st.info("Triage-only run: the agent was not allowed to change anything.")
        return
    if not changes:
        st.info("The agent proposed no file changes.")
        return

    if result["applied"] is None:
        st.warning(f"**Nothing has been written to your codebase yet.** The agent made {len(changes)} "
                   "change(s) in a sandbox copy. Review each diff, untick any you don't want, "
                   "then approve.")
    chosen: set[str] = set()
    for change in changes:
        label = f"{'🟢' if change.status == 'added' else '🔴' if change.status == 'deleted' else '🟡'} " \
                f"`{change.path}` — {change.status}"
        keep = st.checkbox(f"Apply {change.path}", value=True, key=f"apply::{change.path}",
                           disabled=result["applied"] is not None)
        if keep:
            chosen.add(change.path)
        with st.expander(label, expanded=True):
            st.code(change.diff or "(no textual diff)", language="diff")

    col_apply, col_patch, col_zip = st.columns([1, 1, 1])
    with col_apply:
        if st.button("✅ Approve & Apply Patch", type="primary",
                     disabled=result["applied"] is not None or not chosen):
            result["applied"] = workspace.apply_changes(changes, chosen)
            st.rerun()
    with col_patch:
        st.download_button("⬇️ Download .patch", workspace.combined_patch(changes),
                           file_name="remediation.patch", mime="text/x-diff")
    if result["applied"] is not None:
        where = "the uploaded codebase" if result["origin"] == "zip" else f"`{result['source_repo']}`"
        st.success(f"Applied {len(result['applied'])} file(s) to {where}.")
        if result["origin"] == "zip":
            with col_zip:
                st.download_button("⬇️ Download patched .zip",
                                   workspace.zip_directory(result["source_repo"]),
                                   file_name=f"{result['source_repo'].name}-patched.zip")
        st.caption("The agent also verified the fix by running the tests in the sandbox. "
                   "Re-run your own test suite on the patched code.")


# --------------------------------------------------------------------------- #
# Page
# --------------------------------------------------------------------------- #
st.title("🛡️ Vulnerability Triage & Remediation Agent")
st.caption("Upload a scan, point at the code, and get a reachability-based triage plus a reviewed patch. "
           "Your files change only after you approve the diff.")
showcase.render_about()
with st.expander("👀 See an example result (no login or API cost)"):
    showcase.render_example_run()

with st.sidebar:
    st.header("Settings")
    model = st.text_input("Model", value=agent.DEFAULT_MODEL)
    max_turns = st.slider("Max agent turns", 10, 80, 40)
    triage_only = st.checkbox("Triage only (no patching)", value=False,
                              help="The agent reports findings but every change is denied.")
    st.divider()
    st.caption("**Auth:** uses your Claude Code login or `ANTHROPIC_API_KEY`.\n\n"
               "**Heads-up:** to verify a fix the agent runs your tests and may `pip install` "
               "a pinned fixed version into this app's Python environment. Only analyse code you trust.")

left, right = st.columns(2, gap="large")

with left:
    st.subheader("1 · Scan report")
    use_sample_scan = st.checkbox("Use built-in sample Trivy scan", value=True)
    scan_upload = st.file_uploader("Drag & drop a scan report (.json or .sarif)", type=["json", "sarif"],
                                   disabled=use_sample_scan)
    if use_sample_scan:
        st.caption(f"Using `{agent.DEFAULT_SCAN.relative_to(agent.REPO_ROOT)}`: PyYAML (reachable) + "
                   "urllib3 (unused) + py (dev-only).")

with right:
    st.subheader("2 · Target codebase")
    source_mode = st.radio("Source", ["Local path", "Upload .zip"], horizontal=True, label_visibility="collapsed")
    if source_mode == "Local path":
        repo_text = st.text_input("Path to the repository", value="sample_app",
                                  help="Relative paths are resolved against this project, then the current directory.")
        zip_upload = None
    else:
        zip_upload = st.file_uploader("Drag & drop your codebase (.zip)", type=["zip"])
        repo_text = ""

ready = (use_sample_scan or scan_upload is not None) and (source_mode == "Local path" or zip_upload is not None)
run_clicked = st.button("▶ Run triage", type="primary", disabled=not ready)
if not ready:
    st.caption("Add a scan report and a codebase to enable the run button.")

if run_clicked:
    key = os.environ.get("ANTHROPIC_API_KEY", "")
    if key and (key.endswith("...") or len(key) < 40):
        st.error("`ANTHROPIC_API_KEY` looks like a placeholder. Export your real key or unset it "
                 "to use your Claude login.")
        st.stop()

    # Scan file -> temp path
    if use_sample_scan:
        scan_path = agent.DEFAULT_SCAN
    else:
        raw = scan_upload.getvalue()
        try:
            json.loads(raw)
        except ValueError:
            st.error(f"`{scan_upload.name}` is not valid JSON (SARIF files are JSON too).")
            st.stop()
        scan_path = Path(tempfile.mkdtemp(prefix="vulnscan-")) / Path(scan_upload.name).name
        scan_path.write_bytes(raw)

    # Codebase -> directory
    try:
        if source_mode == "Local path":
            source_repo, origin = _resolve_local_path(repo_text), "path"
            if not source_repo.is_dir():
                st.error(f"Directory not found: `{source_repo}`")
                st.stop()
        else:
            upload_dir = Path(tempfile.mkdtemp(prefix="vulnrepo-"))
            source_repo, origin = workspace.extract_zip(zip_upload.getvalue(), upload_dir), "zip"
    except workspace.WorkspaceError as exc:
        st.error(f"Could not read the codebase: {exc}")
        st.stop()

    # Clear stale checkbox state from a previous run's diff review.
    for k in [k for k in st.session_state if str(k).startswith("apply::")]:
        del st.session_state[k]
    run_pipeline(scan_path, source_repo, origin, model, max_turns, triage_only)

result = st.session_state.get("result")
if result:
    st.divider()
    tab_report, tab_patch, tab_log = st.tabs(
        ["📋 Triage report", f"🩹 Patch review ({len(result['changes'])})", "🧾 Activity log"])
    with tab_report:
        st.markdown(result["report"] or "_The agent returned no report._")
        st.download_button("⬇️ Download report (.md)", result["report"], file_name="triage-report.md")
    with tab_patch:
        render_patch_review(result)
    with tab_log:
        for line in result["log"]:
            st.markdown(line)
