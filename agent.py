"""Vulnerability Triage & Remediation Agent.

Reads a Trivy JSON report, enriches every CVE with CISA KEV + FIRST EPSS data,
checks whether the vulnerable code is actually reachable from the application,
patches only the confirmed issues, and proves the fix with pytest.

Every state-changing action (Edit, Write, Bash) is gated behind an interactive
human approval prompt implemented with the Agent SDK's ``can_use_tool`` hook.

Usage:
    python agent.py                                   # triage the bundled sample_app
    python agent.py --scan path/to/trivy.json --app-dir path/to/app
    python agent.py --dry-run                         # triage only, auto-deny all changes
"""
from __future__ import annotations

import argparse
import asyncio
import json
import os
import sys
import warnings
from pathlib import Path
from typing import Any

from claude_agent_sdk import (
    AssistantMessage,
    ClaudeAgentOptions,
    ClaudeSDKClient,
    PermissionResultAllow,
    PermissionResultDeny,
    ResultMessage,
    TextBlock,
    ToolPermissionContext,
    ToolUseBlock,
)

from tools import ENRICH_TOOL_NAME, MCP_SERVER_NAME, vuln_intel_server

# Read-only tools are auto-approved on purpose; the SDK warns that this "shadows"
# can_use_tool for them. That is the intended design, so silence the advisory.
warnings.filterwarnings("ignore", message=r"can_use_tool will not be invoked")

REPO_ROOT = Path(__file__).resolve().parent
DEFAULT_MODEL = "claude-opus-5-5"

# Read-only tools run without asking; anything that mutates state needs a human.
READ_ONLY_TOOLS = ["Read", "Grep", "Glob", ENRICH_TOOL_NAME]
GATED_TOOLS = {"Edit", "Write", "Bash"}

# ANSI colours (disabled when stdout is not a TTY).
_TTY = sys.stdout.isatty()
def _c(code: str, text: str) -> str:
    return f"\033[{code}m{text}\033[0m" if _TTY else text
BOLD, DIM, RED, GREEN, YELLOW, CYAN = "1", "2", "31", "32", "33", "36"


SYSTEM_PROMPT = """\
You are a senior application-security engineer running vulnerability triage and remediation.
Scanners over-report; your job is to separate real, exploitable risk from noise, fix only what
matters, and prove the fix did not break anything.

Follow this workflow strictly:

1. INGEST - Read the Trivy JSON report. List every finding (CVE, package, installed version,
   fixed version, severity).

2. ENRICH - Call the `enrich_cve_risk` tool once per CVE to get CISA KEV status and the EPSS
   exploit probability. Treat lookup errors as "unknown", never as "safe".

3. REACHABILITY - For each finding, decide from the source code whether the vulnerable
   package and the specific vulnerable function/behaviour are actually used at runtime.
   Use Grep/Glob/Read on the application directory: look for imports, the vulnerable API
   (from the CVE description), and whether untrusted input can reach it. Check whether the
   package is a runtime or a dev/test-only dependency. Cite file:line evidence.
   Classify each finding as exactly one of:
     - CONFIRMED_REACHABLE  - vulnerable code path is used with attacker-influenced input
     - NOT_REACHABLE        - package present but the vulnerable code path is never used
     - DEV_ONLY             - only used in tests / tooling, never shipped at runtime

4. REMEDIATE - Only for CONFIRMED_REACHABLE findings:
     a. Make the smallest correct code fix (e.g. replace an unsafe API with its safe
        equivalent) AND bump the pinned version in the requirements file to a fixed
        release that supports the running Python version.
     b. Do not touch NOT_REACHABLE or DEV_ONLY findings - record them as accepted risk /
        backlog with your justification.
     c. Install the upgraded dependency into the active virtualenv with
        `{python} -m pip install "<pkg>==<version>"` so tests run against it.
     d. If a test is marked xfail because of the vulnerability you fixed, remove that marker
        so it becomes a real regression test.

5. VERIFY - Run `{python} -m pytest -q` from the repository root. If anything fails, diagnose
   and fix it (each change still needs approval). Never weaken or delete a test to get green.

6. REPORT - Finish with a Markdown report containing:
     - a table: CVE | Package | Severity | KEV | EPSS | Reachability | Action
     - the evidence behind each reachability verdict
     - the diff summary of what you changed and the final pytest result.

Rules: every Edit, Write and Bash call is reviewed by a human who may deny it. If a call is
denied, read the reason, adapt, and do not retry the identical action. Only modify files
inside the application directory and the tests directory. Never run network-facing or
destructive shell commands other than the pip install and pytest commands above.
"""


# --------------------------------------------------------------------------- #
# Human-in-the-loop approval gate
# --------------------------------------------------------------------------- #
def _describe(tool_name: str, tool_input: dict[str, Any]) -> str:
    """Render a gated tool call so a human can make an informed decision."""
    if tool_name == "Bash":
        desc = tool_input.get("description", "")
        return f"  $ {tool_input.get('command', '')}" + (f"\n  {_c(DIM, desc)}" if desc else "")
    if tool_name == "Edit":
        old = "\n".join(_c(RED, f"  - {line}") for line in tool_input.get("old_string", "").splitlines())
        new = "\n".join(_c(GREEN, f"  + {line}") for line in tool_input.get("new_string", "").splitlines())
        return f"  file: {tool_input.get('file_path')}\n{old}\n{new}"
    if tool_name == "Write":
        content = tool_input.get("content", "")
        preview = "\n".join(f"  | {line}" for line in content.splitlines()[:25])
        more = "\n  | ..." if content.count("\n") > 25 else ""
        return f"  file: {tool_input.get('file_path')}\n{preview}{more}"
    return json.dumps(tool_input, indent=2)


def _outside_allowed_dirs(tool_name: str, tool_input: dict[str, Any], allowed: list[Path]) -> bool:
    if tool_name not in {"Edit", "Write"}:
        return False
    target = Path(tool_input.get("file_path", "")).resolve()
    return not any(target.is_relative_to(d) for d in allowed)


def make_permission_gate(allowed_dirs: list[Path], dry_run: bool):
    async def can_use_tool(
        tool_name: str, tool_input: dict[str, Any], context: ToolPermissionContext
    ) -> PermissionResultAllow | PermissionResultDeny:
        if tool_name not in GATED_TOOLS:
            # Anything not explicitly allow-listed or gated is refused outright.
            return PermissionResultDeny(message=f"{tool_name} is not permitted for this agent.")

        if _outside_allowed_dirs(tool_name, tool_input, allowed_dirs):
            print(_c(RED, f"\n[policy] auto-denied {tool_name} outside allowed directories: "
                          f"{tool_input.get('file_path')}"))
            return PermissionResultDeny(
                message="Policy: you may only modify files in the application or tests directory."
            )

        print("\n" + _c(YELLOW, "=" * 72))
        print(_c(BOLD + ";" + YELLOW, f"APPROVAL REQUIRED - {tool_name}"))
        print(_describe(tool_name, tool_input))
        print(_c(YELLOW, "=" * 72))

        if dry_run:
            print(_c(DIM, "[dry-run] auto-denied"))
            return PermissionResultDeny(
                message="Dry-run mode: no changes may be made. Describe the change you would make instead."
            )

        answer = (await asyncio.to_thread(input, "Approve? [y]es / [n]o / [r]eason: ")).strip().lower()
        if answer in {"y", "yes"}:
            return PermissionResultAllow()
        reason = "The reviewer denied this action."
        if answer in {"r", "reason"}:
            reason = (await asyncio.to_thread(input, "Reason for denial (sent to the agent): ")).strip() or reason
        return PermissionResultDeny(message=reason)

    return can_use_tool


# --------------------------------------------------------------------------- #
# Main loop
# --------------------------------------------------------------------------- #
def _print_message(message: Any) -> None:
    if isinstance(message, AssistantMessage):
        for block in message.content:
            if isinstance(block, TextBlock) and block.text.strip():
                print(block.text)
            elif isinstance(block, ToolUseBlock):
                arg = block.input.get("cve_id") or block.input.get("file_path") \
                    or block.input.get("pattern") or block.input.get("command") or ""
                print(_c(CYAN, f"-> {block.name.replace(f'mcp__{MCP_SERVER_NAME}__', '')} {arg}"))
    elif isinstance(message, ResultMessage):
        cost = f"${message.total_cost_usd:.4f}" if message.total_cost_usd is not None else "n/a"
        status = _c(RED, "error") if message.is_error else _c(GREEN, "done")
        print(_c(DIM, f"\n[{status}] turns={message.num_turns} "
                      f"duration={message.duration_ms / 1000:.1f}s cost={cost}"))


async def run(scan: Path, app_dir: Path, tests_dir: Path, model: str, max_turns: int, dry_run: bool) -> int:
    python = sys.executable
    options = ClaudeAgentOptions(
        model=model,
        system_prompt=SYSTEM_PROMPT.format(python=python),
        cwd=str(REPO_ROOT),
        tools=["Read", "Grep", "Glob", "Edit", "Write", "Bash"],
        allowed_tools=READ_ONLY_TOOLS,
        mcp_servers={MCP_SERVER_NAME: vuln_intel_server},
        can_use_tool=make_permission_gate([app_dir, tests_dir], dry_run),
        max_turns=max_turns,
    )

    def rel(p: Path) -> str:
        return str(p.relative_to(REPO_ROOT)) if p.is_relative_to(REPO_ROOT) else str(p)

    prompt = (
        f"Triage the Trivy report at `{rel(scan)}` for the application in "
        f"`{rel(app_dir)}/` (tests live in `{rel(tests_dir)}/`). "
        "Enrich every CVE, verify reachability with code evidence, patch only confirmed "
        "reachable issues, run pytest, and produce the final report."
    )

    print(_c(BOLD, f"Vulnerability Triage & Remediation Agent  (model: {model})"))
    print(_c(DIM, f"scan={scan}  app={app_dir}  dry_run={dry_run}\n"))

    exit_code = 0
    async with ClaudeSDKClient(options=options) as client:
        await client.query(prompt)
        async for message in client.receive_response():
            _print_message(message)
            if isinstance(message, ResultMessage) and message.is_error:
                exit_code = 1
    return exit_code


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--scan", type=Path, default=REPO_ROOT / "sample_app" / "trivy-scan.json")
    parser.add_argument("--app-dir", type=Path, default=REPO_ROOT / "sample_app")
    parser.add_argument("--tests-dir", type=Path, default=REPO_ROOT / "tests")
    parser.add_argument("--model", default=DEFAULT_MODEL)
    parser.add_argument("--max-turns", type=int, default=40)
    parser.add_argument("--dry-run", action="store_true", help="triage only; auto-deny every change")
    args = parser.parse_args()

    scan, app_dir, tests_dir = (p.resolve() for p in (args.scan, args.app_dir, args.tests_dir))
    if not scan.is_file():
        parser.error(f"scan report not found: {scan}")
    key = os.environ.get("ANTHROPIC_API_KEY", "")
    if key and (key.endswith("...") or len(key) < 40):
        parser.error("ANTHROPIC_API_KEY looks like a placeholder - export your real key "
                     "from https://console.anthropic.com/settings/keys")
    try:
        sys.exit(asyncio.run(run(scan, app_dir, tests_dir, args.model, args.max_turns, args.dry_run)))
    except KeyboardInterrupt:
        print("\naborted by user")
        sys.exit(130)


if __name__ == "__main__":
    main()
