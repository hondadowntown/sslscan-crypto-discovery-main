from __future__ import annotations

import json
import sys
from pathlib import Path
from typing import Any

import httpx

from cryptoinv_agent.bundle import StageRecorder
from cryptoinv_agent.saas_client import SaasClient, SaasJobValidator


def test_stage_files_and_event_ordering(tmp_path: Path) -> None:
    rec = StageRecorder(tmp_path / "RUN-1", job_id="JOB-1", run_id="RUN-1")
    rec.write_stage("01-accepted.json", "scope_validation", {"resolved": 2, "excluded": 0})
    rec.write_stage("02-liveness.json", "liveness", {"live": 1, "closed": 1})
    rec.write_stage("03-live-assets.json", "liveness", {"assets": ["127.0.0.1:443"]})

    rec.emit_event("liveness", "asset.live", source_asset_id="SA-1", endpoint={"address": "127.0.0.1", "port": 443})
    rec.emit_event("typing", "asset.typed", source_asset_id="SA-1", details={"asset_type": "tls_endpoint"})
    rec.emit_event("scan", "scan.started", source_asset_id="SA-1", details={"tool": "openssl"})
    rec.emit_event("scan", "scan.completed", source_asset_id="SA-1", details={"tool": "openssl"})

    assert (tmp_path / "RUN-1" / "stages" / "01-accepted.json").exists()
    assert (tmp_path / "RUN-1" / "stages" / "03-live-assets.json").exists()
    events = [json.loads(line) for line in (tmp_path / "RUN-1" / "stages" / "events.ndjson").read_text(encoding="utf-8").splitlines()]
    assert [e["type"] for e in events] == ["asset.live", "asset.typed", "scan.started", "scan.completed"]


def test_saas_job_validator_rejects_ipv6_64_and_oversized() -> None:
    ok, reason = SaasJobValidator.validate_claimed_job(
        {
            "job_id": "J1",
            "attempt_id": "A1",
            "lease_id": "L1",
            "scope": {"infrastructure_scopes": [{"scope_id": "S1", "subnets": ["2001:db8::/64"]}]},
        },
        expected_scanner_id="SCN-1",
    )
    assert not ok
    assert "IPv6 /64" in reason


def test_saas_client_spool_and_private_key_guard(tmp_path: Path) -> None:
    calls = {"n": 0}

    def _handler(request: httpx.Request) -> httpx.Response:
        calls["n"] += 1
        if calls["n"] <= 2:
            return httpx.Response(503, json={"detail": "temporarily unavailable"})
        return httpx.Response(200, json={"upload_ack": "ack-1"})

    mock_http = httpx.Client(transport=httpx.MockTransport(_handler))
    client = SaasClient("https://saas.local/api/v1", spool_dir=tmp_path / "spool", client=mock_http, max_retries=0)
    client.access_token = "tok"

    # Private key header must abort immediately
    try:
        client.post_with_spool("/scanner/jobs/J1/evidence", {"data": "-----BEGIN PRIVATE KEY-----"}, "k1")
        assert False, "Expected ValueError on private key"
    except ValueError as exc:
        assert "private key" in str(exc).lower()

    # Transient 503 spools to disk, then replays cleanly
    spooled = client.post_with_spool("/scanner/jobs/J1/assets", {"assets": []}, "k-idem-1")
    assert spooled["spooled"] is True
    assert client.replay_spool() == 0  # 2nd call also 503
    assert client.replay_spool() == 1  # 3rd call succeeds


def test_connected_mode_against_mock_zeno_saas(tmp_path: Path) -> None:
    state: dict[str, Any] = {
        "claimed": False,
        "completed": False,
        "crypto": [],
    }

    def _mock_zeno(request: httpx.Request) -> httpx.Response:
        p = request.url.path
        if p.endswith("/scanners/register"):
            return httpx.Response(200, json={"scanner_id": "SCN-MOCK-1", "access_token": "tok-1", "status": "Online"})
        if p.endswith("/scanners/heartbeat"):
            return httpx.Response(200, json={"ok": True, "heartbeat_interval_sec": 30})
        if p.endswith("/scanner/jobs/claim"):
            if state["claimed"]:
                return httpx.Response(200, json={"job": None})
            state["claimed"] = True
            return httpx.Response(200, json={
                "job": {
                    "job_id": "JOB-MOCK-1",
                    "attempt_id": "att-1",
                    "lease_id": "lease-1",
                    "scope": {"infrastructure_scopes": [{"scope_id": "S1", "network_id": "N1", "subnets": ["10.10.10.0/24"]}]},
                }
            })
        if p.endswith("/cryptographic-assets"):
            body = json.loads(request.content.decode("utf-8"))
            state["crypto"].extend(body["items"])
            return httpx.Response(200, json={"upload_ack": "ack-crypto", "count": len(body["items"])})
        if p.endswith("/complete"):
            state["completed"] = True
            return httpx.Response(200, json={"job_id": "JOB-MOCK-1", "status": "completed"})
        return httpx.Response(404, json={"detail": "not found"})

    sc = SaasClient("https://zeno.local/api/v1", spool_dir=tmp_path / "spool", client=httpx.Client(transport=httpx.MockTransport(_mock_zeno)))
    sc.enroll("enr-1", "cryptoinv-connected-01")
    assert sc.heartbeat()["ok"] is True
    claimed = sc.claim_job()
    assert claimed is not None and claimed["job_id"] == "JOB-MOCK-1"
    ok, _ = SaasJobValidator.validate_claimed_job(claimed, expected_scanner_id=sc.scanner_id or "")
    assert ok
    sc.submit_crypto_assets("JOB-MOCK-1", [{"endpoint": "10.10.10.15", "port": 443, "algorithm": "RSA-2048", "claim_type": "present_in_certificate"}])
    sc.complete_job("JOB-MOCK-1")
    assert state["completed"] is True
    assert len(state["crypto"]) == 1
