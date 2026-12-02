# Vulnerability Triage & Remediation Agent

An autonomous AppSec agent, built on the [Claude Agent SDK](https://code.claude.com/docs/en/agent-sdk), that takes a raw **Trivy** scan and does what a security engineer would do with it:

1. **Enrich** each CVE with real-world exploitation data (**CISA KEV** + **FIRST EPSS**).
2. **Verify reachability** by reading the code. Is the vulnerable function actually called with untrusted input, or is the package dead weight / dev-only?
3. **Patch only confirmed issues**: a minimal code fix plus a dependency bump.
4. **Prove the fix** by running `pytest`, and turn the exploit check into a permanent regression test.

Every state-changing action (`Edit`, `Write`, `Bash`) must be **approved by a human** at the terminal before it runs.

> **Why it matters:** scanners flag every vulnerable *version*, but most of those findings can't actually be exploited in your app. In this repo's sample, Trivy reports 3 findings (1 critical, 1 high, 1 medium) and the agent shows that only **one** of them can be exploited.

---

## Architecture

```mermaid
flowchart LR
    subgraph Inputs
        SCAN[trivy-scan.json]
        SRC[sample_app/ source + requirements]
    end

    subgraph Agent["agent.py · ClaudeSDKClient"]
        LLM[Claude<br/>triage reasoning]
        GATE{{can_use_tool<br/>human approval gate}}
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

    SCAN --> LLM
    LLM --> RO --> SRC
    LLM --> MCP
    MCP --> KEV
    MCP --> EPSS
    LLM --> GATE
    GATE <-->|y / n / reason| HUMAN
    GATE -->|approved| RW
    RW -->|patch + pip install + pytest| SRC
    LLM --> REPORT[[Markdown triage report]]
```

### Triage decision flow

```mermaid
flowchart TD
    F[Trivy finding] --> E[enrich_cve_risk<br/>KEV + EPSS → risk tier]
    E --> R{Vulnerable API used<br/>with untrusted input?}
    R -->|No import / no call path| NR[NOT_REACHABLE<br/>→ backlog, justify]
    R -->|Only in tests / tooling| DO[DEV_ONLY<br/>→ accept risk, justify]
    R -->|Yes, cite file:line| CR[CONFIRMED_REACHABLE]
    CR --> P[Minimal code fix + version bump<br/>🔒 human approval]
    P --> T[pytest<br/>🔒 human approval]
    T -->|fail| P
    T -->|pass| D[Report]
    NR --> D
    DO --> D
```

---

## The sample target

`sample_app/` is a tiny config service seeded with three scanner findings:

| CVE | Package | Severity | Real story | Expected verdict |
|---|---|---|---|---|
| CVE-2020-14343 | PyYAML 5.3.1 | Critical (9.8) | `app.py` calls `yaml.load(raw)` on caller-supplied YAML. On 5.3.1 that uses `FullLoader`, which resolves `!!python/*` tags and allows arbitrary code execution | **CONFIRMED_REACHABLE → patch** |
| CVE-2023-43804 | urllib3 1.26.4 | High (8.1) | Cookie leak on cross-origin redirects, but urllib3 is pinned and never imported | **NOT_REACHABLE → backlog** |
| CVE-2022-42969 | py 1.10.0 (via pytest 6.2.4) | Medium | ReDoS in `py.path.svnwc`, in a test-only dependency that is never shipped | **DEV_ONLY → accept** |

`tests/test_app.py` includes a security regression test (`test_load_config_refuses_python_tags`) marked `xfail` until the vulnerability is fixed. Once it's patched, the agent removes the marker, so the test becomes a permanent guard.

---

## Quickstart

**Requirements:** Python ≥ 3.10, plus an Anthropic API key (or `claude` CLI login). The Agent SDK bundles the Claude Code CLI.

```bash
python3 -m venv .venv && source .venv/bin/activate
pip install -r requirements.txt
pytest                          # baseline: all tests pass, 1 xfail (the open vuln)
export ANTHROPIC_API_KEY=sk-ant-...
python agent.py                 # interactive triage + remediation
```

Options:

```bash
python agent.py --dry-run                                    # triage only, every change auto-denied
python agent.py --scan other/trivy.json --app-dir other/app  # point at your own project
python agent.py --model claude-sonnet-5-5 --max-turns 30
```

Generate a real scan for your own project with:

```bash
trivy fs --format json --output trivy-scan.json path/to/project
```

### What an approval looks like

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

---

## Design decisions

| Decision | Rationale |
|---|---|
| **Read-only tools auto-allowed, mutating tools gated** | Fast, cheap investigation with no prompts; a human signs off on every change. Unknown tools are denied by default. |
| **Path policy in the gate** | `Edit`/`Write` outside the app and tests directories are auto-denied before a human even sees them, as defence in depth against prompt injection in scanned code. |
| **In-process SDK MCP server** | `enrich_cve_risk` runs inside the agent process with no extra service to deploy, and is unit-testable with a mocked transport. |
| **KEV catalog cached per process** | The ~1 MB feed is fetched once per process and reused for 6 hours. EPSS is queried per CVE. |
| **Lookup failures ≠ safe** | Network errors come back as `"unknown"` with an error list, and the prompt tells the model never to downgrade risk because a lookup failed. |
| **Reachability needs evidence** | Each verdict must cite `file:line`, which makes the report auditable. |
| **Tests can't be weakened** | The system prompt forbids deleting or loosening tests to get to green. The xfail→pass flip proves the exploit is closed. |

---

## Project layout

```
.
├── agent.py              # ClaudeSDKClient orchestration + human-in-the-loop gate
├── tools.py              # enrich_cve_risk MCP tool (CISA KEV + FIRST EPSS)
├── sample_app/
│   ├── app.py            # vulnerable YAML config loader
│   ├── requirements.txt  # PyYAML 5.3.1, urllib3 1.26.4, pytest 6.2.4 (dev)
│   └── trivy-scan.json   # scanner output with 3 findings
├── tests/
│   ├── test_app.py       # behaviour tests + xfail security regression test
│   └── test_tools.py     # offline tests for the enrichment tool (mocked HTTP)
├── pytest.ini
└── requirements.txt
```

## Running the tests

```bash
pytest -v
```

The tool tests are fully offline (`httpx.MockTransport`), so CI needs no network access or API key.

## Possible extensions

- Open a pull request with the patch and the triage report as the PR body.
- Ingest SARIF, Grype, or Dependabot alerts alongside Trivy.
- Add OSV.dev lookups to find the vulnerable symbol, for more precise reachability.
- Run headless in CI with `--dry-run` to post a triage comment on every scan.
