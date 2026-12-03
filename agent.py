"""Vulnerability Triage & Remediation Agent.

Reads a vulnerability scan (Trivy JSON, SARIF, ...), enriches every CVE with CISA KEV
and FIRST EPSS data, checks whether the vulnerable code is actually reachable from the
target repository, patches only the confirmed issues, and proves the fix with the
project's tests.

Every state-changing action (Edit, Write, Bash) needs approval: interactively from you
at the terminal, or automatically under a strict policy with --auto-approve.

Usage:
    python agent.py                                     # demo: sample_app + its Trivy scan
    python agent.py --scan path/to/scan.json --repo path/to/repo
    python agent.py --dry-run                           # triage only, every change denied
    python agent.py --auto-approve                      # non-interactive (CI / UI), see --help

The same logic is available as an async function for other programs:
    report = await run_triage("scan.json", "path/to/repo", auto_approve=False)
"""
from __future__ import annotations

import argparse
import asyncio
import logging
import os
import re
import shlex
import sys
import warnings
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Awaitable, Callable, Iterable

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

log = logging.getLogger("vuln_agent")

REPO_ROOT = Path(__file__).resolve().parent
SAMPLE_APP = REPO_ROOT / "sample_app"
SAMPLE_TESTS = REPO_ROOT / "tests"
DEFAULT_SCAN = SAMPLE_APP / "trivy-scan.json"
DEFAULT_MODEL = "claude-opus-5-5"

# Read-only tools run without asking; anything that mutates state is gated.
READ_ONLY_TOOLS = ["Read", "Grep", "Glob", ENRICH_TOOL_NAME]
GATED_TOOLS = {"Edit", "Write", "Bash"}

Event = dict[str, Any]
EventHandler = Callable[[Event], None]
ApprovalHandler = Callable[[str, dict[str, Any]], Awaitable[tuple[bool, str]]]


class TriageError(RuntimeError):
    """The agent run failed (auth error, turn limit, API error, ...)."""


SYSTEM_PROMPT = """\
You are a senior application-security engineer running vulnerability triage and remediation.
Scanners over-report; your job is to separate real, exploitable risk from noise, fix only what
matters, and prove the fix did not break anything.

Follow this workflow strictly:

1. INGEST - Read the scan report (Trivy JSON, SARIF or similar). List every finding (CVE or
   rule id, package, installed version, fixed version, severity).

2. ENRICH - Call the `enrich_cve_risk` tool once per CVE to get CISA KEV status and the EPSS
   exploit probability. Treat lookup errors as "unknown", never as "safe". Findings without
   a CVE id (e.g. SARIF code-scanning rules) skip this step.

3. REACHABILITY - For each finding, decide from the source code whether the vulnerable
   package and the specific vulnerable function/behaviour are actually used at runtime.
   Use Grep/Glob/Read on the target repository: look for imports, the vulnerable API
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

5. VERIFY - Run `{python} -m pytest -q` from the working directory. If the project has no
   test suite, say so in the report instead. If anything fails, diagnose and fix it (each
   change still needs approval). Never weaken or delete a test to get green.

6. REPORT - Finish with a Markdown report containing:
     - a table: CVE | Package | Severity | KEV | EPSS | Reachability | Action
     - the evidence behind each reachability verdict
     - the diff summary of what you changed and the final test result.

Rules: every Edit, Write and Bash call is reviewed (by a human or by a strict policy) and may
be denied. If a call is denied, read the reason, adapt, and do not retry the identical action.
Only modify files inside the target repository (and its tests directory). Use only simple
commands: no pipes, redirects, `;` or command substitution. Never run network-facing or
destructive shell commands other than the pip install and test commands above.
"""


# --------------------------------------------------------------------------- #
# Terminal presentation
# --------------------------------------------------------------------------- #
_TTY = sys.stdout.isatty()


def _c(code: str, text: str) -> str:
    return f"\033[{code}m{text}\033[0m" if _TTY else text


BOLD, DIM, RED, GREEN, YELLOW, CYAN = "1", "2", "31", "32", "33", "36"


def describe_tool_call(tool_name: str, tool_input: dict[str, Any], color: bool = True) -> str:
    """Render a gated tool call as readable text (diff-style for edits)."""
    def paint(code: str, text: str) -> str:
        return _c(code, text) if color else text

    if tool_name == "Bash":
        desc = tool_input.get("description", "")
        return f"  $ {tool_input.get('command', '')}" + (f"\n  {paint(DIM, desc)}" if desc else "")
    if tool_name == "Edit":
        old = "\n".join(paint(RED, f"  - {line}") for line in tool_input.get("old_string", "").splitlines())
        new = "\n".join(paint(GREEN, f"  + {line}") for line in tool_input.get("new_string", "").splitlines())
        return f"  file: {tool_input.get('file_path')}\n{old}\n{new}"
    if tool_name == "Write":
        content = tool_input.get("content", "")
        preview = "\n".join(f"  | {line}" for line in content.splitlines()[:25])
        more = "\n  | ..." if content.count("\n") > 25 else ""
        return f"  file: {tool_input.get('file_path')}\n{preview}{more}"
    return str(tool_input)


async def terminal_approval(tool_name: str, tool_input: dict[str, Any]) -> tuple[bool, str]:
    """Default human-in-the-loop prompt: y / n / r(eason). Returns (approved, reason)."""
    print("\n" + _c(YELLOW, "=" * 72))
    print(_c(BOLD + ";" + YELLOW, f"APPROVAL REQUIRED - {tool_name}"))
    print(describe_tool_call(tool_name, tool_input))
    print(_c(YELLOW, "=" * 72))
    answer = (await asyncio.to_thread(input, "Approve? [y]es / [n]o / [r]eason: ")).strip().lower()
    if answer in {"y", "yes"}:
        return True, ""
    reason = "The reviewer denied this action."
    if answer in {"r", "reason"}:
        reason = (await asyncio.to_thread(input, "Reason for denial (sent to the agent): ")).strip() or reason
    return False, reason


def print_event(event: Event) -> None:
    """Default CLI event printer."""
    kind = event["type"]
    if kind == "text":
        print(event["text"])
    elif kind == "tool":
        print(_c(CYAN, f"-> {event['name']} {event['summary']}"))
    elif kind == "approval" and event["decision"] != "approved":
        colour = RED if "denied" in event["decision"] else GREEN
        print(_c(colour, f"[{event['decision']}] {event['tool']}: {event['summary']}"
                         + (f" ({event['reason']})" if event.get("reason") else "")))
    elif kind == "result":
        cost = f"${event['cost_usd']:.4f}" if event.get("cost_usd") is not None else "n/a"
        status = _c(RED, "error") if event["is_error"] else _c(GREEN, "done")
        print(_c(DIM, f"\n[{status}] turns={event['turns']} duration={event['duration_s']:.1f}s cost={cost}"))


# --------------------------------------------------------------------------- #
# Target resolution and policy
# --------------------------------------------------------------------------- #
@dataclass(frozen=True)
class Target:
    repo: Path                       # code under remediation
    workdir: Path                    # cwd for the agent; tests run from here
    allowed_dirs: tuple[Path, ...]   # the only places Edit/Write may touch


def resolve_target(repo: str | Path, workdir: str | Path | None = None,
                   extra_allowed: Iterable[str | Path] = ()) -> Target:
    repo_p = Path(repo).expanduser().resolve()
    if not repo_p.is_dir():
        raise FileNotFoundError(f"repository directory not found: {repo_p}")
    extra = [Path(p).expanduser().resolve() for p in extra_allowed]
    if workdir is None:
        if repo_p == SAMPLE_APP.resolve():
            # The bundled demo keeps its tests next to the agent, outside sample_app/.
            workdir_p, extra = REPO_ROOT, extra + [SAMPLE_TESTS.resolve()]
        else:
            workdir_p = repo_p
    else:
        workdir_p = Path(workdir).expanduser().resolve()
    return Target(repo=repo_p, workdir=workdir_p, allowed_dirs=(repo_p, *extra))


def _outside_allowed_dirs(tool_name: str, tool_input: dict[str, Any], target: Target) -> bool:
    if tool_name not in {"Edit", "Write"}:
        return False
    raw = tool_input.get("file_path")
    if not raw:
        return True
    path = Path(raw)
    path = (path if path.is_absolute() else target.workdir / path).resolve()
    return not any(path.is_relative_to(d) for d in target.allowed_dirs)


# Strict allowlist used when no human is reviewing (--auto-approve).
_SHELL_META = re.compile(r"[;|`<>\n\r]|\$\(|(?<!&)&(?!&)")
_PY_NAME = re.compile(r"^python(3(\.\d+)?)?$")
_REQ_SPEC = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]*(\[[A-Za-z0-9,_-]+\])?(==|>=|~=)[A-Za-z0-9.*+!_-]+$")
_PIP_FLAGS = {"-q", "--quiet", "-U", "--upgrade", "--no-input", "--disable-pip-version-check"}


def bash_is_safe(command: str) -> tuple[bool, str]:
    """Allow only: cd, python --version, python -m pytest, python -m pip install pkg==x|show|list.

    Commands may be chained with && but never piped, redirected or substituted.
    """
    if _SHELL_META.search(command):
        return False, "pipes, redirects, ';', '&', backticks and $(...) are not allowed"
    for segment in command.split("&&"):
        try:
            tokens = shlex.split(segment)
        except ValueError:
            return False, "could not parse the command"
        if not tokens:
            return False, "empty command segment"
        head, args = tokens[0], tokens[1:]
        if head == "cd" and len(args) == 1:
            continue
        if not _PY_NAME.match(Path(head).name):
            return False, f"'{head}' is not an allowed command"
        if args == ["--version"] or args[:2] == ["-m", "pytest"]:
            continue
        if args[:2] == ["-m", "pip"] and len(args) >= 3:
            sub, rest = args[2], args[3:]
            if sub in {"show", "list", "freeze", "check"}:
                continue
            if sub == "install":
                specs = [a for a in rest if a not in _PIP_FLAGS]
                if specs and all(_REQ_SPEC.match(a) for a in specs):
                    continue
                return False, "pip install is limited to pinned requirement specs like pkg==1.2.3"
        return False, "only --version, -m pytest, and -m pip install/show/list are allowed"
    return True, ""


def _summarise(tool_name: str, tool_input: dict[str, Any]) -> str:
    return str(tool_input.get("cve_id") or tool_input.get("file_path") or tool_input.get("pattern")
               or tool_input.get("command") or "")


def make_permission_gate(target: Target, *, auto_approve: bool, dry_run: bool,
                         ask: ApprovalHandler, emit: EventHandler):
    """Build the can_use_tool callback that guards Edit / Write / Bash."""

    def decided(tool_name: str, tool_input: dict[str, Any], decision: str, reason: str = "") -> None:
        emit({"type": "approval", "tool": tool_name, "input": tool_input,
              "summary": _summarise(tool_name, tool_input), "decision": decision, "reason": reason})

    async def can_use_tool(
        tool_name: str, tool_input: dict[str, Any], context: ToolPermissionContext
    ) -> PermissionResultAllow | PermissionResultDeny:
        if tool_name not in GATED_TOOLS:
            return PermissionResultDeny(message=f"{tool_name} is not permitted for this agent.")

        if _outside_allowed_dirs(tool_name, tool_input, target):
            msg = "Policy: you may only modify files inside the target repository (or its tests directory)."
            decided(tool_name, tool_input, "policy-denied", msg)
            return PermissionResultDeny(message=msg)

        if dry_run:
            msg = "Dry-run mode: no changes may be made. Describe the change you would make instead."
            decided(tool_name, tool_input, "auto-denied (dry-run)")
            return PermissionResultDeny(message=msg)

        if auto_approve:
            if tool_name == "Bash":
                ok, why = bash_is_safe(tool_input.get("command", ""))
                if not ok:
                    msg = f"Auto-approve policy blocked this command: {why}. Use a simpler allowed command."
                    decided(tool_name, tool_input, "policy-denied", why)
                    return PermissionResultDeny(message=msg)
            decided(tool_name, tool_input, "auto-approved")
            return PermissionResultAllow()

        approved, reason = await ask(tool_name, tool_input)
        if approved:
            decided(tool_name, tool_input, "approved")
            return PermissionResultAllow()
        decided(tool_name, tool_input, "denied", reason)
        return PermissionResultDeny(message=reason)

    return can_use_tool


# --------------------------------------------------------------------------- #
# Reusable entry point
# --------------------------------------------------------------------------- #
async def run_triage(
    scan_path: str,
    repo_path: str,
    auto_approve: bool = False,
    *,
    model: str = DEFAULT_MODEL,
    max_turns: int = 40,
    dry_run: bool = False,
    workdir: str | None = None,
    extra_allowed_dirs: Iterable[str] = (),
    on_event: EventHandler | None = None,
    approval_handler: ApprovalHandler | None = None,
) -> str:
    """Triage `scan_path` against the code in `repo_path` and return the final Markdown report.

    auto_approve:   no human prompts; Edit/Write are confined to the repo and Bash to a strict
                    allowlist (see ``bash_is_safe``). Meant for the web UI (on a sandbox copy)
                    and CI.
    dry_run:        triage only; every change is denied.
    on_event:       receives dicts describing progress, for live UIs / logging. Event types:
                    ``text``, ``tool``, ``approval``, ``result``.
    approval_handler: async ``(tool_name, tool_input) -> (approved, reason)`` used when
                    ``auto_approve`` is False; defaults to a terminal y/n prompt.

    Raises FileNotFoundError for bad paths and TriageError if the run fails.
    """
    scan = Path(scan_path).expanduser().resolve()
    if not scan.is_file():
        raise FileNotFoundError(f"scan report not found: {scan}")
    target = resolve_target(repo_path, workdir, extra_allowed_dirs)

    def emit(event: Event) -> None:
        if event["type"] == "tool":
            log.info("tool %s %s", event["name"], event["summary"])
        elif event["type"] == "approval":
            log.info("%s %s %s", event["decision"], event["tool"], event["summary"])
        if on_event:
            on_event(event)

    options = ClaudeAgentOptions(
        model=model,
        system_prompt=SYSTEM_PROMPT.format(python=sys.executable),
        cwd=str(target.workdir),
        # Let the agent read a scan that lives outside the working directory (e.g. an upload).
        add_dirs=[] if scan.is_relative_to(target.workdir) else [str(scan.parent)],
        tools=["Read", "Grep", "Glob", "Edit", "Write", "Bash"],
        allowed_tools=READ_ONLY_TOOLS,
        mcp_servers={MCP_SERVER_NAME: vuln_intel_server},
        can_use_tool=make_permission_gate(
            target, auto_approve=auto_approve, dry_run=dry_run,
            ask=approval_handler or terminal_approval, emit=emit,
        ),
        max_turns=max_turns,
    )

    def shown(p: Path) -> str:
        return str(p.relative_to(target.workdir)) if p.is_relative_to(target.workdir) else str(p)

    prompt = (
        f"Triage the vulnerability scan at `{shown(scan)}` for the code repository at "
        f"`{shown(target.repo)}`. Your working directory is `{target.workdir}`. "
        "Enrich every CVE, verify reachability with code evidence, patch only confirmed "
        "reachable issues, run the tests, and produce the final report."
    )

    last_text, final_text = "", ""
    async with ClaudeSDKClient(options=options) as client:
        await client.query(prompt)
        async for message in client.receive_response():
            if isinstance(message, AssistantMessage):
                texts = [b.text for b in message.content if isinstance(b, TextBlock) and b.text.strip()]
                for block in message.content:
                    if isinstance(block, ToolUseBlock):
                        emit({"type": "tool", "name": block.name.replace(f"mcp__{MCP_SERVER_NAME}__", ""),
                              "summary": _summarise(block.name, block.input), "input": block.input})
                for text in texts:
                    emit({"type": "text", "text": text})
                if texts:
                    last_text = "\n\n".join(texts)
            elif isinstance(message, ResultMessage):
                emit({"type": "result", "is_error": message.is_error, "turns": message.num_turns,
                      "duration_s": message.duration_ms / 1000, "cost_usd": message.total_cost_usd})
                if message.is_error:
                    raise TriageError(message.result or f"agent run failed ({message.subtype})")
                final_text = message.result or ""
    return (final_text or last_text).strip()


# --------------------------------------------------------------------------- #
# CLI
# --------------------------------------------------------------------------- #
def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter
    )
    parser.add_argument("--scan", type=Path, default=None, metavar="FILE",
                        help="vulnerability scan report: Trivy JSON, SARIF, ... "
                             "(default: sample_app/trivy-scan.json)")
    parser.add_argument("--repo", type=Path, default=None, metavar="DIR",
                        help="codebase to analyse and patch (default: sample_app)")
    parser.add_argument("--auto-approve", action="store_true", default=False,
                        help="skip the interactive prompts. Edit/Write stay confined to --repo and Bash "
                             "to a strict allowlist (pytest, pip install pkg==x, --version), but tests "
                             "execute the repo's code, so use it only on code you trust or in a sandbox")
    parser.add_argument("--dry-run", action="store_true",
                        help="triage only; every change is denied")
    parser.add_argument("--model", default=DEFAULT_MODEL, help="Claude model id (default: %(default)s)")
    parser.add_argument("--max-turns", type=int, default=40, help="agent turn limit (default: %(default)s)")
    return parser


def main(argv: list[str] | None = None) -> None:
    parser = build_parser()
    args = parser.parse_args(argv)

    scan = (args.scan or DEFAULT_SCAN).expanduser().resolve()
    repo = (args.repo or SAMPLE_APP).expanduser().resolve()
    if not scan.is_file():
        parser.error(f"scan report not found: {scan}")
    if not repo.is_dir():
        parser.error(f"repository directory not found: {repo}")
    key = os.environ.get("ANTHROPIC_API_KEY", "")
    if key and (key.endswith("...") or len(key) < 40):
        parser.error("ANTHROPIC_API_KEY looks like a placeholder - export your real key "
                     "from https://console.anthropic.com/settings/keys, or unset it to use your Claude login")

    mode = "dry-run" if args.dry_run else "auto-approve" if args.auto_approve else "interactive approval"
    print(_c(BOLD, f"Vulnerability Triage & Remediation Agent  (model: {args.model})"))
    print(_c(DIM, f"scan={scan}\nrepo={repo}\nmode={mode}\n"))
    if args.auto_approve and not args.dry_run:
        print(_c(YELLOW, "auto-approve is ON: changes are applied to --repo without asking.\n"))

    try:
        asyncio.run(run_triage(
            str(scan), str(repo), args.auto_approve,
            model=args.model, max_turns=args.max_turns, dry_run=args.dry_run, on_event=print_event,
        ))
    except TriageError as exc:
        print(_c(RED, f"\nAgent run failed: {exc}"), file=sys.stderr)
        sys.exit(1)
    except KeyboardInterrupt:
        print("\naborted by user")
        sys.exit(130)


if __name__ == "__main__":
    main()
