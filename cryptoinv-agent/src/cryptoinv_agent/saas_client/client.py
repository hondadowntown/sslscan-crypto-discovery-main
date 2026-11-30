from __future__ import annotations

import hashlib
import json
import random
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

import httpx

from cryptoinv_agent.collectors.runner import check_private_key_leak


class SaasJobValidator:
    """Validates claimed SaaS jobs before any target packet is sent."""

    @staticmethod
    def validate_claimed_job(
        job: dict[str, Any],
        *,
        expected_scanner_id: str,
        authorized_scope_ids: list[str] | None = None,
        max_addresses_per_scope: int = 4096,
    ) -> tuple[bool, str]:
        if not job or not job.get("job_id"):
            return False, "invalid_job: missing job_id"
        if not job.get("lease_id") or not job.get("attempt_id"):
            return False, "invalid_job: missing lease_id or attempt_id"
        if exp := job.get("lease_expires_at"):
            try:
                exp_dt = datetime.fromisoformat(str(exp).replace("Z", "+00:00"))
                if exp_dt <= datetime.now(timezone.utc):
                    return False, "invalid_job: lease expired"
            except ValueError:
                return False, "invalid_job: malformed lease_expires_at"

        scope = job.get("scope") or {}
        if not scope.get("infrastructure_scopes"):
            return False, "invalid_job: no infrastructure_scopes"

        if authorized_scope_ids:
            for sc in scope["infrastructure_scopes"]:
                if sc.get("scope_id") not in authorized_scope_ids:
                    return False, f"invalid_job: unauthorized scope_id {sc.get('scope_id')}"

        import ipaddress

        for sc in scope["infrastructure_scopes"]:
            for cidr in sc.get("subnets", []):
                net = ipaddress.ip_network(cidr, strict=False)
                if net.version == 6 and net.prefixlen <= 64:
                    return False, "scope_too_large: IPv6 /64 enumeration prohibited"
                if net.num_addresses > max_addresses_per_scope:
                    return False, f"scope_too_large: {cidr} exceeds {max_addresses_per_scope} addresses"

        return True, "valid"


class SaasClient:
    """Outbound-only HTTPS client for Zeno Quantum Clarity SaaS (/api/v1)."""

    def __init__(
        self,
        api_base: str,
        *,
        spool_dir: str | Path = "./spool",
        client: httpx.Client | None = None,
        max_retries: int = 3,
    ) -> None:
        self._base = api_base.rstrip("/")
        self._spool_dir = Path(spool_dir)
        self._spool_dir.mkdir(parents=True, exist_ok=True)
        self._client = client or httpx.Client(timeout=30.0)
        self._max_retries = max_retries
        self.access_token: str | None = None
        self.scanner_id: str | None = None

    def _headers(self, idempotency_key: str | None = None) -> dict[str, str]:
        h = {"Content-Type": "application/json"}
        if self.access_token:
            h["Authorization"] = f"Bearer {self.access_token}"
        if idempotency_key:
            h["Idempotency-Key"] = idempotency_key
        return h

    def _guard_no_secrets(self, payload: dict[str, Any]) -> None:
        raw = json.dumps(payload)
        if check_private_key_leak(raw):
            raise ValueError("Outbound payload rejected: private key header detected")

    def enroll(self, enrollment_token: str, name: str, version: str = "2.0.0", capabilities: dict[str, Any] | None = None) -> dict[str, Any]:
        resp = self._client.post(
            f"{self._base}/scanners/register",
            json={
                "enrollment_token": enrollment_token,
                "name": name,
                "version": version,
                "capabilities": capabilities or {},
            },
        )
        resp.raise_for_status()
        data: dict[str, Any] = resp.json()
        self.scanner_id = data["scanner_id"]
        self.access_token = data["access_token"]
        return data

    def heartbeat(self, status: str = "Online", active_jobs: int = 0, free_slots: int = 1) -> dict[str, Any]:
        resp = self._client.post(
            f"{self._base}/scanners/heartbeat",
            headers=self._headers(),
            json={"status": status, "active_jobs": active_jobs, "free_slots": free_slots},
        )
        resp.raise_for_status()
        result: dict[str, Any] = resp.json()
        return result

    def claim_job(self) -> dict[str, Any] | None:
        resp = self._client.post(f"{self._base}/scanner/jobs/claim", headers=self._headers())
        resp.raise_for_status()
        job: dict[str, Any] | None = resp.json().get("job")
        return job

    def renew_lease(self, job_id: str) -> dict[str, Any]:
        resp = self._client.post(f"{self._base}/scanner/jobs/{job_id}/lease/renew", headers=self._headers())
        resp.raise_for_status()
        data: dict[str, Any] = resp.json()
        return data

    def post_with_spool(self, path: str, payload: dict[str, Any], idempotency_key: str) -> dict[str, Any]:
        self._guard_no_secrets(payload)
        url = f"{self._base}{path}"
        last_err = ""
        for attempt in range(self._max_retries + 1):
            try:
                resp = self._client.post(url, headers=self._headers(idempotency_key), json=payload)
                if 200 <= resp.status_code < 300:
                    data: dict[str, Any] = resp.json()
                    return data
                last_err = f"HTTP {resp.status_code}"
                if resp.status_code not in (429, 500, 502, 503, 504):
                    resp.raise_for_status()
            except httpx.HTTPError as exc:
                last_err = str(exc)
            if attempt < self._max_retries:
                time.sleep(min(1.0, 0.05 * (2 ** attempt) + random.uniform(0, 0.05)))

        spool_file = self._spool_dir / f"{idempotency_key}.json"
        spool_file.write_text(json.dumps({"path": path, "idempotency_key": idempotency_key, "payload": payload}), encoding="utf-8")
        return {"spooled": True, "file": str(spool_file), "error": last_err}

    def replay_spool(self) -> int:
        replayed = 0
        for sp in sorted(self._spool_dir.glob("*.json")):
            entry = json.loads(sp.read_text(encoding="utf-8"))
            resp = self._client.post(
                f"{self._base}{entry['path']}",
                headers=self._headers(entry["idempotency_key"]),
                json=entry["payload"],
            )
            if 200 <= resp.status_code < 300:
                sp.unlink()
                replayed += 1
        return replayed

    def submit_assets(self, job_id: str, assets: list[dict[str, Any]]) -> dict[str, Any]:
        key = hashlib.sha256(f"{job_id}:assets:{json.dumps(assets, sort_keys=True)}".encode()).hexdigest()
        return self.post_with_spool(f"/scanner/jobs/{job_id}/assets", {"assets": assets}, key)

    def submit_crypto_assets(self, job_id: str, items: list[dict[str, Any]]) -> dict[str, Any]:
        key = hashlib.sha256(f"{job_id}:crypto:{json.dumps(items, sort_keys=True)}".encode()).hexdigest()
        return self.post_with_spool(f"/scanner/jobs/{job_id}/cryptographic-assets", {"items": items}, key)

    def submit_cbom(self, job_id: str, document: dict[str, Any]) -> dict[str, Any]:
        key = hashlib.sha256(f"{job_id}:cbom:{document.get('serialNumber', '')}".encode()).hexdigest()
        return self.post_with_spool(f"/scanner/jobs/{job_id}/cbom", {"spec_version": "1.7", "document": document}, key)

    def complete_job(self, job_id: str) -> dict[str, Any]:
        key = hashlib.sha256(f"{job_id}:complete".encode()).hexdigest()
        return self.post_with_spool(f"/scanner/jobs/{job_id}/complete", {}, key)
