"""Custom MCP tools exposed to the remediation agent.

``enrich_cve_risk`` turns a bare CVE ID into exploitation-likelihood signals:

* **CISA KEV** – is the CVE known to be exploited in the wild?
* **FIRST EPSS** – probability (0-1) of exploitation in the next 30 days.

The tool runs in-process via the Agent SDK's SDK-MCP server, so no extra
process or network listener is needed.
"""
from __future__ import annotations

import json
import re
import time
from typing import Any

import httpx
from claude_agent_sdk import create_sdk_mcp_server, tool

KEV_URL = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
EPSS_URL = "https://api.first.org/data/v1/epss"
CVE_RE = re.compile(r"^CVE-\d{4}-\d{4,}$")
HTTP_TIMEOUT = httpx.Timeout(15.0)
KEV_TTL_SECONDS = 6 * 60 * 60

# The KEV catalog is ~1 MB; fetch it once per process (refreshing after the TTL).
_kev_cache: dict[str, Any] = {"fetched_at": 0.0, "by_cve": {}}


async def _load_kev(client: httpx.AsyncClient) -> dict[str, dict[str, Any]]:
    if _kev_cache["by_cve"] and time.time() - _kev_cache["fetched_at"] < KEV_TTL_SECONDS:
        return _kev_cache["by_cve"]
    resp = await client.get(KEV_URL)
    resp.raise_for_status()
    by_cve = {v["cveID"]: v for v in resp.json().get("vulnerabilities", [])}
    _kev_cache.update(fetched_at=time.time(), by_cve=by_cve)
    return by_cve


async def _load_epss(client: httpx.AsyncClient, cve_id: str) -> dict[str, Any] | None:
    resp = await client.get(EPSS_URL, params={"cve": cve_id})
    resp.raise_for_status()
    rows = resp.json().get("data", [])
    return rows[0] if rows else None


def _risk_tier(in_kev: bool, epss: float | None) -> str:
    """Collapse KEV + EPSS into a simple priority bucket used for triage ordering."""
    if in_kev:
        return "CRITICAL - actively exploited (CISA KEV)"
    if epss is None:
        return "UNKNOWN - no EPSS score published"
    if epss >= 0.10:
        return "HIGH - EPSS >= 10%"
    if epss >= 0.01:
        return "MEDIUM - EPSS 1-10%"
    return "LOW - EPSS < 1%"


async def enrich(cve_id: str, client: httpx.AsyncClient | None = None) -> dict[str, Any]:
    """Return KEV + EPSS enrichment for one CVE. Network errors are reported, not raised."""
    cve_id = cve_id.strip().upper()
    if not CVE_RE.match(cve_id):
        raise ValueError(f"not a valid CVE identifier: {cve_id!r}")

    owns_client = client is None
    client = client or httpx.AsyncClient(timeout=HTTP_TIMEOUT, follow_redirects=True)
    result: dict[str, Any] = {"cve_id": cve_id, "errors": []}
    try:
        try:
            kev = (await _load_kev(client)).get(cve_id)
            result["in_cisa_kev"] = kev is not None
            if kev:
                result["kev"] = {
                    k: kev.get(k)
                    for k in ("vendorProject", "product", "dateAdded", "dueDate",
                              "requiredAction", "knownRansomwareCampaignUse")
                }
        except (httpx.HTTPError, ValueError) as exc:
            result["in_cisa_kev"] = None
            result["errors"].append(f"CISA KEV lookup failed: {exc}")

        try:
            row = await _load_epss(client, cve_id)
            result["epss_score"] = float(row["epss"]) if row else None
            result["epss_percentile"] = float(row["percentile"]) if row else None
            result["epss_date"] = row.get("date") if row else None
        except (httpx.HTTPError, ValueError, KeyError) as exc:
            result["epss_score"] = None
            result["errors"].append(f"FIRST EPSS lookup failed: {exc}")
    finally:
        if owns_client:
            await client.aclose()

    result["risk_tier"] = _risk_tier(bool(result.get("in_cisa_kev")), result.get("epss_score"))
    return result


@tool(
    "enrich_cve_risk",
    "Look up real-world exploitation signals for a CVE: whether it is in the CISA Known "
    "Exploited Vulnerabilities catalog and its FIRST EPSS exploit-probability score. "
    "Returns JSON with in_cisa_kev, epss_score, epss_percentile and a risk_tier. "
    "Use it to prioritise findings; it says nothing about reachability in this codebase.",
    {"cve_id": str},
)
async def enrich_cve_risk(args: dict[str, Any]) -> dict[str, Any]:
    try:
        data = await enrich(args["cve_id"])
    except ValueError as exc:
        return {"content": [{"type": "text", "text": str(exc)}], "is_error": True}
    return {"content": [{"type": "text", "text": json.dumps(data, indent=2)}]}


MCP_SERVER_NAME = "vuln_intel"
ENRICH_TOOL_NAME = f"mcp__{MCP_SERVER_NAME}__enrich_cve_risk"

vuln_intel_server = create_sdk_mcp_server(
    name=MCP_SERVER_NAME, version="1.0.0", tools=[enrich_cve_risk]
)
