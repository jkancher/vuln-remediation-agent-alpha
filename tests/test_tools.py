"""Offline tests for the CVE enrichment tool (HTTP is mocked)."""
import asyncio
import json

import httpx
import pytest

import tools

KEV_BODY = {"vulnerabilities": [{"cveID": "CVE-2021-44228", "vendorProject": "Apache",
                                 "product": "Log4j2", "dateAdded": "2021-12-10"}]}


def _handler(request: httpx.Request) -> httpx.Response:
    if "cisa.gov" in request.url.host:
        return httpx.Response(200, json=KEV_BODY)
    cve = request.url.params["cve"]
    epss = {"CVE-2021-44228": "0.97", "CVE-2020-14343": "0.02"}.get(cve)
    data = [{"cve": cve, "epss": epss, "percentile": "0.90", "date": "2026-12-01"}] if epss else []
    return httpx.Response(200, json={"data": data})


def _run(cve: str) -> dict:
    tools._kev_cache.update(fetched_at=0.0, by_cve={})
    async def go():
        async with httpx.AsyncClient(transport=httpx.MockTransport(_handler)) as client:
            return await tools.enrich(cve, client=client)
    return asyncio.run(go())


def test_kev_listed_cve_is_critical():
    out = _run("CVE-2021-44228")
    assert out["in_cisa_kev"] is True
    assert out["risk_tier"].startswith("CRITICAL")


def test_epss_only_cve_is_scored():
    out = _run("cve-2020-14343")
    assert out["cve_id"] == "CVE-2020-14343"
    assert out["in_cisa_kev"] is False
    assert out["epss_score"] == pytest.approx(0.02)
    assert out["risk_tier"].startswith("MEDIUM")


def test_unknown_cve_has_no_score():
    assert _run("CVE-1999-0001")["risk_tier"].startswith("UNKNOWN")


def test_invalid_id_is_rejected_by_tool():
    result = asyncio.run(tools.enrich_cve_risk.handler({"cve_id": "not-a-cve"}))
    assert result["is_error"] is True


def test_network_failure_is_reported_not_raised():
    def boom(request):
        raise httpx.ConnectError("offline")
    tools._kev_cache.update(fetched_at=0.0, by_cve={})
    async def go():
        async with httpx.AsyncClient(transport=httpx.MockTransport(boom)) as client:
            return await tools.enrich("CVE-2020-14343", client=client)
    out = asyncio.run(go())
    assert len(out["errors"]) == 2
    assert json.dumps(out)  # stays serialisable for the agent
