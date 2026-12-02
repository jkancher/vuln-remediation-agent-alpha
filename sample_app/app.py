"""Tiny config service used as the target for the remediation agent.

It accepts YAML documents from callers (e.g. an HTTP body or an uploaded file)
and turns them into plain Python dicts. The loader below is deliberately
unsafe so the agent has a real, reachable vulnerability to find and fix.
"""
from __future__ import annotations

from typing import Any

import yaml

DEFAULTS: dict[str, Any] = {"debug": False, "workers": 2, "region": "us-east-1"}


def load_config(raw: str) -> dict[str, Any]:
    """Parse an untrusted YAML document into a config dict.

    VULNERABLE: ``yaml.load`` without an explicit safe loader falls back to
    ``FullLoader`` on PyYAML 5.3.1, which resolves ``!!python/*`` tags and is
    exploitable for arbitrary code execution (CVE-2020-14343).
    """
    data = yaml.load(raw)  # noqa: S506 - intentionally unsafe for the demo
    if data is None:
        return {}
    if not isinstance(data, dict):
        raise ValueError("config root must be a mapping")
    return data


def merged_config(raw: str) -> dict[str, Any]:
    """Return DEFAULTS overlaid with the caller-supplied config."""
    return {**DEFAULTS, **load_config(raw)}


def get_setting(raw: str, key: str, default: Any = None) -> Any:
    """Look up a single setting, falling back to DEFAULTS and then ``default``."""
    return merged_config(raw).get(key, default)


if __name__ == "__main__":  # pragma: no cover
    import sys

    print(merged_config(sys.stdin.read()))
