"""API-only Mock Scanner for Zeno Quantum Clarity SaaS (Section 33).

Demonstrates enrollment, heartbeat, atomic job claiming, overlapping private IPs
across distinct networks, CycloneDX 1.7 CBOM submission, and completion without
performing any real network probing.
"""

from __future__ import annotations

import argparse
import hashlib
import uuid
from datetime import datetime, timezone

import httpx


def run_mock_cycle(api_base: str, enrollment_token: str) -> None:
    base = api_base.rstrip("/")
    with httpx.Client(timeout=15.0) as client:
        reg = client.post(
            f"{base}/scanners/register",
            json={
                "enrollment_token": enrollment_token,
                "name": "mock-ksa-scanner-01",
                "version": "2.0.0-mock",
                "capabilities": {
                    "engines": ["infrastructure", "network_crypto", "post_quantum"],
                    "profiles": ["safe_network_discovery", "standard_cryptographic_discovery"],
                },
            },
        )
        reg.raise_for_status()
        access_token = reg.json()["access_token"]
        headers = {"Authorization": f"Bearer {access_token}"}

        client.post(
            f"{base}/scanners/heartbeat",
            headers=headers,
            json={"status": "Online", "active_jobs": 0, "free_slots": 2},
        ).raise_for_status()

        claim = client.post(f"{base}/scanner/jobs/claim", headers=headers).json()
        job = claim.get("job")
        if not job:
            print("No queued jobs available.")
            return

        job_id = job["job_id"]
        scopes = job["scope"].get("infrastructure_scopes", [])
        net_id = scopes[0]["network_id"] if scopes else "NET-MOCK-01"
        scope_id = scopes[0]["scope_id"] if scopes else "SCOPE-MOCK-01"

        idem_assets = hashlib.sha256(f"{job_id}-assets".encode()).hexdigest()
        client.post(
            f"{base}/scanner/jobs/{job_id}/assets",
            headers={**headers, "Idempotency-Key": idem_assets},
            json={
                "assets": [
                    {
                        "scope_id": scope_id,
                        "network_id": net_id,
                        "target_identifier": "10.10.10.15",
                        "ip_address": "10.10.10.15",
                        "hostname": "erp-web-01.internal",
                        "asset_type": "web_server",
                        "reachability": "discovered",
                    }
                ]
            },
        ).raise_for_status()

        idem_crypto = hashlib.sha256(f"{job_id}-crypto".encode()).hexdigest()
        client.post(
            f"{base}/scanner/jobs/{job_id}/cryptographic-assets",
            headers={**headers, "Idempotency-Key": idem_crypto},
            json={
                "items": [
                    {
                        "endpoint": "10.10.10.15",
                        "port": 443,
                        "protocol": "tls1.3",
                        "purpose": "key_establishment",
                        "algorithm": "ECDHE-RSA-AES256-GCM-SHA384",
                        "key_length": 2048,
                        "claim_type": "negotiated",
                        "evidence_ref": "mock-evidence/handshake.txt",
                    },
                    {
                        "endpoint": "10.10.10.15",
                        "port": 443,
                        "protocol": "tls1.3",
                        "purpose": "key_establishment",
                        "algorithm": "X25519MLKEM768",
                        "key_length": 768,
                        "claim_type": "advertised",
                        "evidence_ref": "mock-evidence/pqc.json",
                    },
                ]
            },
        ).raise_for_status()

        cbom_doc = {
            "bomFormat": "CycloneDX",
            "specVersion": "1.7",
            "serialNumber": f"urn:uuid:{uuid.uuid4()}",
            "version": 1,
            "metadata": {"timestamp": datetime.now(timezone.utc).isoformat()},
            "components": [],
            "services": [],
        }
        client.post(
            f"{base}/scanner/jobs/{job_id}/cbom",
            headers=headers,
            json={"spec_version": "1.7", "document": cbom_doc},
        ).raise_for_status()

        client.post(f"{base}/scanner/jobs/{job_id}/complete", headers=headers).raise_for_status()
        print(f"[DEMO MOCK] Completed job {job_id}")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="Zeno Quantum Clarity API-Only Mock Scanner")
    parser.add_argument("--api-base", default="http://127.0.0.1:8000/api/v1")
    parser.add_argument("--enrollment-token", required=True)
    args = parser.parse_args()
    run_mock_cycle(args.api_base, args.enrollment_token)
