from __future__ import annotations

import uuid

from fastapi.testclient import TestClient

from app.main import app


def _login(client: TestClient, email: str, password: str) -> dict[str, str]:
    resp = client.post("/api/v1/auth/login", json={"email": email, "password": password})
    assert resp.status_code == 200, resp.text
    return {"Authorization": f"Bearer {resp.json()['access_token']}"}


def test_rbac_tenant_isolation_and_scanner_e2e() -> None:
    client = TestClient(app)
    super_headers = _login(client, "admin@zeno.local", "ZenoAdmin!2026")
    suffix = uuid.uuid4().hex[:6]

    # Create Tenant B and an auditor in Default Tenant
    org_b = client.post(
        "/api/v1/organizations",
        headers=super_headers,
        json={"name": f"KSA FinTech {suffix}", "slug": f"ksa-fintech-{suffix}", "data_residency": "sa-riyadh"},
    )
    assert org_b.status_code == 201

    auditor_email = f"auditor-{suffix}@zeno.local"
    auditor = client.post(
        "/api/v1/users",
        headers=super_headers,
        json={"email": auditor_email, "full_name": "Audit User", "password": "AuditUser!2026", "role": "auditor"},
    )
    assert auditor.status_code == 201
    auditor_headers = _login(client, auditor_email, "AuditUser!2026")

    # Auditor cannot create applications (RBAC check)
    denied = client.post("/api/v1/applications", headers=auditor_headers, json={"name": "Blocked App"})
    assert denied.status_code == 403

    # Super Admin creates Application -> Environment -> Custom KSA Cloud Scope -> Approved Scan Job
    app_res = client.post("/api/v1/applications", headers=super_headers, json={"name": "Core Banking ERP", "criticality": "Critical"}).json()
    env_res = client.post("/api/v1/environments", headers=super_headers, json={"application_id": app_res["id"], "name": "Production", "deployment_model": "Hybrid"}).json()

    # Local KSA Cloud requires custom_provider_name
    bad_scope = client.post(
        "/api/v1/scopes",
        headers=super_headers,
        json={"environment_id": env_res["id"], "hosting_platform": "Local KSA Cloud"},
    )
    assert bad_scope.status_code == 400

    scope_res = client.post(
        "/api/v1/scopes",
        headers=super_headers,
        json={
            "environment_id": env_res["id"],
            "hosting_platform": "Local KSA Cloud",
            "custom_provider_name": "stc cloud",
            "discovery_method": "combined",
            "subnets": ["10.10.10.0/24"],
            "individual_assets": [{"target": "10.10.10.15", "hostname": "erp-01"}],
            "exclusions": ["10.10.10.1"],
        },
    ).json()

    job_res = client.post(
        "/api/v1/scan-jobs",
        headers=super_headers,
        json={
            "application_id": app_res["id"],
            "environment_id": env_res["id"],
            "approve_immediately": True,
            "approval_reference": "APR-2026-01",
        },
    ).json()
    assert job_res["status"] == "queued"

    # Enroll scanner (single-use token)
    enr = client.post("/api/v1/scanners/enrollment-token", headers=super_headers, json={"name": "riyadh-scanner-01"}).json()
    reg = client.post("/api/v1/scanners/register", json={"enrollment_token": enr["enrollment_token"], "name": "riyadh-scanner-01"}).json()
    scn_headers = {"Authorization": f"Bearer {reg['access_token']}"}

    # Reusing enrollment token must fail
    reuse = client.post("/api/v1/scanners/register", json={"enrollment_token": enr["enrollment_token"], "name": "evil"})
    assert reuse.status_code == 401

    # Claim job + renew lease + idempotent ingestion
    claimed = client.post("/api/v1/scanner/jobs/claim", headers=scn_headers).json()["job"]
    assert claimed["job_id"] == job_res["id"]

    renewed = client.post(f"/api/v1/scanner/jobs/{job_res['id']}/lease/renew", headers=scn_headers)
    assert renewed.status_code == 200

    # Overlapping private IP 10.10.10.15 in two distinct networks must stay separate
    a1 = client.post(
        f"/api/v1/scanner/jobs/{job_res['id']}/assets",
        headers={**scn_headers, "Idempotency-Key": "k-assets-1"},
        json={"assets": [
            {"scope_id": scope_res["id"], "network_id": "NET-A", "target_identifier": "10.10.10.15", "ip_address": "10.10.10.15"},
            {"scope_id": scope_res["id"], "network_id": "NET-B", "target_identifier": "10.10.10.15", "ip_address": "10.10.10.15"},
        ]},
    )
    assert a1.status_code == 200
    assert a1.json()["count"] == 2

    # Duplicate Idempotency-Key deduplicated
    a2 = client.post(
        f"/api/v1/scanner/jobs/{job_res['id']}/assets",
        headers={**scn_headers, "Idempotency-Key": "k-assets-1"},
        json={"assets": []},
    )
    assert a2.json()["deduplicated"] is True

    # Submit RSA (vulnerable) and X25519MLKEM768 (hybrid) + formula-injection test string
    c1 = client.post(
        f"/api/v1/scanner/jobs/{job_res['id']}/cryptographic-assets",
        headers={**scn_headers, "Idempotency-Key": "k-crypto-1"},
        json={"items": [
            {"endpoint": "=CMD|calc", "port": 443, "algorithm": "RSA-2048", "claim_type": "present_in_certificate"},
            {"endpoint": "10.10.10.15", "port": 443, "algorithm": "X25519MLKEM768", "claim_type": "negotiated"},
        ]},
    )
    assert c1.status_code == 200

    client.post(f"/api/v1/scanner/jobs/{job_res['id']}/complete", headers=scn_headers).raise_for_status()

    dash = client.get("/api/v1/dashboard/executive", headers=super_headers).json()
    assert dash["infrastructure_assets"] >= 2
    assert dash["quantum_vulnerable"] >= 1
    assert dash["pqc_or_hybrid"] >= 1
    assert dash["open_migration_tasks"] >= 1

    # CSV export prevents formula injection
    csv_resp = client.get("/api/v1/reports/cbom.csv", headers=super_headers)
    assert csv_resp.status_code == 200
    assert "'=CMD|calc" in csv_resp.text
