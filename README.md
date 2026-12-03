# Vulnerability Triage & Remediation Agent

An AI security assistant that reviews a vulnerability scan, works out which findings actually matter in your code, and fixes only those, with your approval. Built with Python and the [Claude Agent SDK](https://code.claude.com/docs/en/agent-sdk).

## What this tool does

Security scanners flag every vulnerable package version, even when your code never uses the risky part. This agent reviews a scan (**Trivy JSON, SARIF, ...**) the way a security engineer would:

1. **Assesses and triages** each finding using real-world exploitation data (**CISA KEV** and **FIRST EPSS**).
2. **Reviews likely false positives** by reading the code to see whether the vulnerable function can actually be reached, and cites file and line evidence for each verdict.
3. **Changes code only when needed:** a minimal fix and version bump for confirmed, reachable issues.
4. **Verifies the fix** by running the tests, turning the exploit check into a permanent regression test.

*Verdicts are an AI judgment based on reading the code, so confirm them before relying on them.*

## See it without installing anything

- [Example triage report from a real run](examples/sample_run/report.md)
- [The patch that run produced](examples/sample_run/patch.diff)

## See the Streamlit dashboard

You need **Python 3.10 or newer** and Git. Check with `python3 --version`. The Python built into macOS is often 3.9, so install a newer one from [python.org](https://www.python.org/downloads/) and use its command (for example `python3.12`) to create the environment.

Download the project:

```bash
git clone https://github.com/jkancher/vuln-remediation-agent-alpha.git
cd vuln-remediation-agent-alpha
```

Install and run:

```bash
python3 -m venv .venv && source .venv/bin/activate
pip install -r requirements.txt
streamlit run streamlit_app.py    # read-only demo: no login, no API key, no cost
streamlit run ui.py --server.address localhost    # live agent: needs a Claude login or API key
```

## How you use it

Every state-changing action (`Edit`, `Write`, `Bash`) needs **human approval** before it takes effect. Use it your way:

| Mode | Command | Human-in-the-loop |
|---|---|---|
| **CLI** | `python agent.py --scan path/to/scan.json --repo path/to/repo` | y / n / reason prompt for every edit and command |
| **Web UI** | `streamlit run ui.py --server.address localhost` | agent works in a sandbox copy; you review diffs, then click **Approve & Apply Patch** |
| **CI / scripts** | `python agent.py --auto-approve ...` or `await run_triage(...)` | strict policy instead of a person (see below) |

> **Why it matters:** scanners flag every vulnerable *version*, but most of those findings can't actually be exploited in your app. In the bundled demo, Trivy reports 3 findings (1 critical, 1 high, 1 medium) and the agent shows that only **one** of them can be exploited.

---

## Architecture

```mermaid
flowchart LR
    subgraph Front-ends
        CLI["CLI · agent.py<br/>--scan --repo"]
        UI["Web UI · ui.py (Streamlit)<br/>upload scan + repo / .zip"]
    end

    subgraph Inputs
        SCAN[scan report<br/>Trivy JSON / SARIF]
        SRC[target repository]
    end

    subgraph Core["run_triage() · ClaudeSDKClient"]
        LLM[Claude<br/>triage reasoning]
        GATE{{can_use_tool<br/>approval gate}}
    end

    subgraph Tools
        RO[Read · Grep · Glob<br/><i>auto-allowed, read-only</i>]
        MCP[enrich_cve_risk<br/><i>in-process SDK MCP tool</i>]
        RW[Edit · Write · Bash<br/><i>gated</i>]
    end

    subgraph Intel["Threat intel APIs"]
        KEV[(CISA KEV catalog)]
        EPSS[(FIRST EPSS API)]
    end

    HUMAN([👤 Reviewer])

    CLI --> Core
    UI -->|sandbox copy| Core
    SCAN --> LLM
    LLM --> RO --> SRC
    LLM --> MCP
    MCP --> KEV
    MCP --> EPSS
    LLM --> GATE
    GATE <-->|CLI: y / n / reason| HUMAN
    GATE -->|approved| RW
    RW -->|patch + pip install + tests| SRC
    LLM --> REPORT[[Markdown triage report]]
    UI -.->|diff review + Approve & Apply| HUMAN
```

### Triage decision flow

```mermaid
flowchart TD
    F[Scan finding] --> E[enrich_cve_risk<br/>KEV + EPSS → risk tier]
    E --> R{Vulnerable API used<br/>with untrusted input?}
    R -->|No import / no call path| NR[NOT_REACHABLE<br/>→ backlog, justify]
    R -->|Only in tests / tooling| DO[DEV_ONLY<br/>→ accept risk, justify]
    R -->|Yes, cite file:line| CR[CONFIRMED_REACHABLE]
    CR --> P[Minimal code fix + version bump<br/>🔒 approval]
    P --> T[run tests<br/>🔒 approval]
    T -->|fail| P
    T -->|pass| D[Report]
    NR --> D
    DO --> D
```

---

## Quickstart

**Requirements:** Python ≥ 3.10 and a Claude login or API key. The Agent SDK bundles the Claude Code CLI.

```bash
python3 -m venv .venv && source .venv/bin/activate
pip install -r requirements.txt
pytest                                   # offline baseline: all pass, 1 xfail (the open vuln)
```

**Authentication** (either works; the SDK picks it up automatically):

```bash
export ANTHROPIC_API_KEY=sk-ant-...      # API key from console.anthropic.com
# or sign in once with the CLI the SDK bundles:
.venv/lib/python3*/site-packages/claude_agent_sdk/_bundled/claude auth login
```

### Mode 1 · CLI

```bash
python agent.py                                                    # demo: sample_app + its Trivy scan
python agent.py --scan path/to/scan.json --repo path/to/repo       # your own project
python agent.py --dry-run                                          # triage only; every change is denied
python agent.py --scan scan.sarif --repo . --auto-approve          # non-interactive (CI), see below
```

| Flag | Default | Meaning |
|---|---|---|
| `--scan FILE` | `sample_app/trivy-scan.json` | scan report (Trivy JSON, SARIF, ...) |
| `--repo DIR` | `sample_app` | codebase to analyse and patch |
| `--auto-approve` | off | no prompts; changes are applied under the strict policy below |
| `--dry-run` | off | triage only |
| `--model`, `--max-turns` | `claude-opus-5-5`, `40` | model and turn limit |

Generate a real scan for your own project with `trivy fs --format json --output scan.json path/to/project`.

What an approval looks like:

```
========================================================================
APPROVAL REQUIRED - Edit
  file: /…/sample_app/app.py
  -     data = yaml.load(raw)  # noqa: S506 - intentionally unsafe for the demo
  +     data = yaml.safe_load(raw)
========================================================================
Approve? [y]es / [n]o / [r]eason: y
```

Choosing `r` sends your reason back to the agent (e.g. *"pin to 6.0.2, not 5.4"*), and the agent adapts instead of retrying.

### Mode 2 · Web UI (upload)

```bash
streamlit run ui.py --server.address localhost
```

> Always keep `--server.address localhost`. Without it, Streamlit also accepts connections from other devices on your network, and anyone who connects could use your Claude login and run code on your computer.

1. **Scan report:** drag & drop a `.json` / `.sarif` file, or tick *Use built-in sample Trivy scan*.
2. **Codebase:** type a local path (default `sample_app`) or drag & drop a `.zip`.
3. **Run triage:** watch the live tool calls, then read the prioritised report.
4. **Patch review:** the agent worked in a **throwaway sandbox copy**, so nothing in your codebase has changed yet. Review each file's diff, untick any you don't want, and click **Approve & Apply Patch**. You can also download the `.patch` (or, for zip uploads, the patched `.zip`).

### Use it from Python

```python
import asyncio
from agent import run_triage

report = asyncio.run(run_triage("scan.json", "path/to/repo", auto_approve=False))
print(report)   # final Markdown report; pass on_event=... to stream progress
```

### `--auto-approve` safety model

There's no human to ask, so a policy decides instead:

- `Edit` / `Write` are confined to the target repository (plus the demo's `tests/`); anything else is denied.
- `Bash` is limited to an allowlist: `python --version`, `python -m pytest ...`, `python -m pip install pkg==x.y.z` / `show` / `list`, and `cd`, chained only with `&&`. No pipes, redirects, `;`, backticks, `$(...)`, URLs or `-r` installs.
- Running the project's tests still **executes the repo's own code**, so use `--auto-approve` only on code you trust or inside a container/CI sandbox. The Web UI mitigates this by working on a copy and gating the final write on your click.

---

## The sample target

`sample_app/` is a tiny config service seeded with three scanner findings:

| CVE | Package | Severity | Real story | Expected verdict |
|---|---|---|---|---|
| CVE-2020-14343 | PyYAML 5.3.1 | Critical (9.8) | `app.py` calls `yaml.load(raw)` on caller-supplied YAML. On 5.3.1 that uses `FullLoader`, which resolves `!!python/*` tags and allows arbitrary code execution | **CONFIRMED_REACHABLE → patch** |
| CVE-2023-43804 | urllib3 1.26.4 | High (8.1) | Cookie leak on cross-origin redirects, but urllib3 is pinned and never imported | **NOT_REACHABLE → backlog** |
| CVE-2022-42969 | py 1.10.0 (via pytest 6.2.4) | Medium | ReDoS in `py.path.svnwc`, in a test-only dependency that is never shipped | **DEV_ONLY → accept** |

`tests/test_app.py` includes a security regression test (`test_load_config_refuses_python_tags`) marked `xfail` until the vulnerability is fixed. Once it's patched, the agent removes the marker, so the test becomes a permanent guard.

A real, human-approved run is saved on the `demo-remediated` branch (`git show origin/demo-remediated`). To reset the demo after your own run: `git checkout -- sample_app tests && pip install PyYAML==5.3.1`.

---

## Design decisions

| Decision | Rationale |
|---|---|
| **Read-only tools auto-allowed, mutating tools gated** | Fast, cheap investigation with no prompts; every change is reviewed. Unknown tools are denied by default. |
| **Path policy in the gate** | `Edit`/`Write` outside the target repo are denied before a human even sees them, as defence in depth against prompt injection in scanned code. |
| **One reusable `run_triage()`** | The CLI, the web UI and CI all call the same function. Front-ends differ only in how they approve (`approval_handler`) and display progress (`on_event`). |
| **UI works on a sandbox copy** | The agent can run tests and iterate freely, yet your real code changes only after you review the diff and approve. Zip uploads are extracted with zip-slip, symlink and size protections. |
| **Strict allowlist for `--auto-approve`** | Unattended mode can't be talked into downloading and running a script: only pinned installs and test commands pass. |
| **In-process SDK MCP server** | `enrich_cve_risk` runs inside the agent process with no extra service to deploy, and is unit-testable with a mocked transport. |
| **Lookup failures ≠ safe** | Network errors come back as `"unknown"` with an error list, and the prompt tells the model never to downgrade risk because a lookup failed. |
| **Reachability needs evidence** | Each verdict must cite `file:line`, which makes the report auditable. |
| **Tests can't be weakened** | The system prompt forbids deleting or loosening tests to get to green. The xfail→pass flip proves the exploit is closed. |

---

## Project layout

```
.
├── agent.py              # run_triage(), approval gate, argparse CLI
├── ui.py                 # Streamlit upload UI with diff review (run locally)
├── streamlit_app.py      # read-only demo dashboard (safe to host)
├── showcase.py           # shared description + recorded example run
├── examples/sample_run/  # report and patch from a real run
├── workspace.py          # sandbox copy, safe zip extraction, diff + apply (no Streamlit/Claude deps)
├── tools.py              # enrich_cve_risk MCP tool (CISA KEV + FIRST EPSS)
├── sample_app/
│   ├── app.py            # vulnerable YAML config loader
│   ├── requirements.txt  # PyYAML 5.3.1, urllib3 1.26.4, pytest 6.2.4 (dev)
│   └── trivy-scan.json   # scanner output with 3 findings
├── tests/
│   ├── test_app.py       # behaviour tests + xfail security regression test
│   ├── test_tools.py     # enrichment tool, mocked HTTP
│   ├── test_workspace.py # zip safety, sandbox/diff/apply, auto-approve policy
│   └── test_ui.py        # headless UI flow with a stubbed agent
├── pytest.ini
└── requirements.txt
```

## Running the tests

```bash
pytest -v
```

Everything is offline (mocked HTTP, stubbed agent), so CI needs no network access, login or API key.

## Hosting the demo dashboard

Host **only `streamlit_app.py`** (for example on [Streamlit Community Cloud](https://share.streamlit.io), choosing it as the main file). Never host `ui.py` publicly: visitors could spend your Claude credits and run code on the server.

## Possible extensions

- Open a pull request with the patch and the triage report as the PR body.
- Ingest Grype or Dependabot alerts alongside Trivy and SARIF.
- Add OSV.dev lookups to find the vulnerable symbol, for more precise reachability.
- Run the UI's sandbox inside a container for untrusted codebases.
