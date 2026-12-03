> Condensed from a real, human-approved run of this agent on the bundled `sample_app` (18 turns, about 4 minutes).
> EPSS scores change daily, so a new run may show slightly different numbers.

| CVE | Package | Scanner severity | Known exploited (CISA KEV) | EPSS | Verdict | Action |
|---|---|---|---|---|---|---|
| CVE-2020-14343 | PyYAML 5.3.1 | Critical | No | 6.24% | **CONFIRMED_REACHABLE** | Fixed |
| CVE-2023-43804 | urllib3 1.26.4 | High | No | 1.36% | **NOT_REACHABLE** | Backlog |
| CVE-2022-42969 | py 1.10.0 | Medium | No | 2.10% | **DEV_ONLY** | Accepted risk |

**Why PyYAML was fixed.** `app.py` called `yaml.load(raw)` on caller-supplied YAML. On PyYAML 5.3.1 that path can construct arbitrary Python objects.

**Why urllib3 was not changed.** It is pinned in `requirements.txt` but never imported, and the app makes no HTTP requests.

**Why py was not changed.** It arrives only through the test dependency `pytest==6.2.4`, and nothing uses the vulnerable Subversion feature.

**What changed.** `yaml.load` became `yaml.safe_load`, PyYAML was bumped to 6.0.2, and the expected-failure marker was removed from the security test.

**Verification.** `pytest`: 11 passed.
