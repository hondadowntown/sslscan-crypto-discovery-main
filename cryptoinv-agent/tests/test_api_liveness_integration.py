from __future__ import annotations

import hashlib
import socket

from fastapi.testclient import TestClient

from cryptoinv_agent.api import create_app
from cryptoinv_agent.config import AgentConfig
from cryptoinv_agent.liveness import check_tcp_liveness


def _free_closed_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return int(s.getsockname()[1])


def test_liveness_closed_port() -> None:
    port = _free_closed_port()
    res = check_tcp_liveness("SA-CLOSED", "127.0.0.1", port, timeout_sec=3.0)
    assert res.status in ("closed", "filtered")


def test_api_auth_job_lifecycle_and_dry_run(tmp_path) -> None:
    token = "super-secret-token"
    digest = hashlib.sha256(token.encode("utf-8")).hexdigest()
    cfg = AgentConfig.model_validate({
        "server": {"host": "127.0.0.1", "auth_tokens_hashed": [digest]},
        "scope": {"allowed_cidrs": ["127.0.0.1/32"], "allowed_domains": ["localhost"]},
        "state_db_path": str(tmp_path / "jobs.sqlite3"),
        "output": {"runs_dir": str(tmp_path / "runs"), "quarantine_dir": str(tmp_path / "q")},
    })
    client = TestClient(create_app(cfg))

    assert client.get("/api/v1/healthz").status_code == 200
    assert client.get("/api/v1/tools").status_code == 401

    headers = {"Authorization": f"Bearer {token}"}
    assert client.get("/api/v1/tools", headers=headers).status_code == 200

    dry = client.post(
        "/api/v1/jobs",
        headers=headers,
        json={
            "client_id": "c1",
            "engagement_id": "E1",
            "authorisation_ref": "SOW-1",
            "targets": [{"source_asset_id": "SA-1", "address": "127.0.0.1", "ports": [443]}],
            "dry_run": True,
        },
    )
    assert dry.status_code == 202
    assert dry.json()["dry_run"] is True

    created = client.post(
        "/api/v1/jobs",
        headers=headers,
        json={
            "client_id": "c1",
            "engagement_id": "E1",
            "authorisation_ref": "SOW-1",
            "profile": "discover",
            "targets": [{"source_asset_id": "SA-1", "address": "127.0.0.1", "ports": [_free_closed_port()]}],
        },
    )
    assert created.status_code == 202
    job_id = created.json()["job_id"]
    assert client.get(f"/api/v1/jobs/{job_id}", headers=headers).status_code == 200
    assert client.delete(f"/api/v1/jobs/{job_id}", headers=headers).json()["status"] == "cancelled"
