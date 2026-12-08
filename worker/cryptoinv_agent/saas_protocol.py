"""Shared-Contract Outbound HTTPS Scanner <-> SaaS Protocol Client & Durable Queue (Prompt 20).

Supports all 10 outbound HTTPS operations aligned with `contracts/scanner-saas-contract.v2.json`:
  1. register            (POST /api/worker/register)
  2. heartbeat           (POST /api/worker/heartbeat)
  3. poll_jobs           (GET  /api/worker/jobs)
  4. renew_lease         (POST /api/worker/jobs/{scan_id}/lease)
  5. report_progress     (POST /api/worker/progress)
  6. asset_decisions     (GET  /api/worker/asset-decisions)
  7. submit_results      (POST /api/worker/results)   — non-optimistic: requires `ingestion_accepted=True` receipt!
  8. submit_failure      (POST /api/worker/fail)
  9. poll_control        (GET  /api/worker/control)
 10. ack_control         (POST /api/worker/control/ack)

Guardrails:
- Scanner initiates outbound HTTPS only (zero inbound customer-network connections required).
- Durable local queue + idempotent retries (`Idempotency-Key` SHA-256).
- Reports completion ONLY after SaaS durably accepts results (`ingestion_accepted=True` + `receipt_id`).
- Private-key leak guard before every outbound transmission.
"""

from __future__ import annotations

import hashlib
import json
import os
import time
import urllib.error
import urllib.request
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable
from urllib.parse import urlparse

from .engine import assert_no_private_key_leak, sanitize_json

CONTRACT_VERSION = "2.0.0"

REQUIRED_REQUEST_FIELDS: dict[str, tuple[str, ...]] = {
    "register": ("worker_id", "hostname", "scanner_version"),
    "heartbeat": ("worker_id",),
    "renew_lease": ("worker_id", "lease_id"),
    "report_progress": ("scan_id", "worker_id"),
    "submit_results": ("scan_id", "worker_id", "result"),
    "submit_failure": ("scan_id", "worker_id", "error"),
    "ack_control": ("scan_id", "worker_id", "ack_state"),
}

ALLOWED_ACK_STATES: frozenset[str] = frozenset({"paused", "resumed", "cancelled"})


def validate_contract_payload(operation: str, payload: dict[str, Any]) -> list[str]:
    """Validate outbound request payload against shared v2.0.0 contract rules."""
    errors: list[str] = []
    for fld in REQUIRED_REQUEST_FIELDS.get(operation, ()):
        if payload.get(fld) in (None, ""):
            errors.append(f"Missing required field '{fld}' for operation '{operation}'.")
    if operation == "ack_control" and payload.get("ack_state") not in ALLOWED_ACK_STATES:
        errors.append(f"ack_state must be one of {sorted(ALLOWED_ACK_STATES)}")
    return errors


def compute_idempotency_key(operation: str, scan_id: str, payload: dict[str, Any]) -> str:
    raw = json.dumps({"op": operation, "scan_id": scan_id, "payload": payload}, sort_keys=True, default=str).encode("utf-8")
    return hashlib.sha256(raw).hexdigest()


def ensure_outbound_https(url: str, *, allow_local_http: bool = True) -> str:
    """Enforce outbound HTTPS for all non-local SaaS endpoints."""
    parsed = urlparse(url.strip())
    if parsed.scheme == "https":
        return url.strip().rstrip("/")
    if allow_local_http and parsed.scheme == "http" and parsed.hostname in ("localhost", "127.0.0.1", "::1"):
        return url.strip().rstrip("/")
    raise ValueError(f"Insecure SaaS URL rejected (outbound HTTPS required): {url!r}")


class DurableOutboundQueue:
    """Atomic file-backed durable retry queue with SHA-256 idempotency keys."""

    def __init__(self, queue_dir: Path | str) -> None:
        self.queue_dir = Path(queue_dir)
        self.queue_dir.mkdir(parents=True, exist_ok=True)

    def enqueue(self, *, operation: str, endpoint: str, scan_id: str, payload: dict[str, Any], idempotency_key: str) -> Path:
        clean = sanitize_json(payload)
        assert_no_private_key_leak(clean)
        item = {
            "contract_version": CONTRACT_VERSION,
            "operation": operation,
            "endpoint": endpoint,
            "scan_id": scan_id,
            "idempotency_key": idempotency_key,
            "attempts": 0,
            "enqueued_at_utc": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
            "payload": clean,
        }
        target = self.queue_dir / f"{idempotency_key[:24]}-{operation}.json"
        tmp = target.with_suffix(".tmp")
        tmp.write_text(json.dumps(item, indent=2, default=str), encoding="utf-8")
        os.replace(tmp, target)
        return target

    def pending_items(self) -> list[Path]:
        return sorted(self.queue_dir.glob("*.json"))

    def dequeue(self, path: Path) -> None:
        try:
            path.unlink(missing_ok=True)
        except OSError:
            pass


class SaasOutboundClient:
    """Authenticated outbound HTTPS client implementing the shared v2.0.0 Scanner <-> SaaS protocol."""

    def __init__(
        self,
        *,
        base_url: str,
        worker_id: str,
        token: str,
        queue_dir: Path | str | None = None,
        allow_local_http: bool = True,
        transport: Callable[[str, str, dict[str, str], bytes | None], tuple[int, dict[str, Any]]] | None = None,
    ) -> None:
        self.base_url = ensure_outbound_https(base_url, allow_local_http=allow_local_http)
        self.worker_id = worker_id
        self.token = token
        self.queue = DurableOutboundQueue(queue_dir) if queue_dir else None
        self._transport = transport

    def _headers(self, idempotency_key: str | None = None) -> dict[str, str]:
        h = {
            "Authorization": f"Bearer {self.token}",
            "Content-Type": "application/json",
            "Accept": "application/json",
            "X-Schema-Version": CONTRACT_VERSION,
            "X-Scanner-ID": self.worker_id,
        }
        if idempotency_key:
            h["Idempotency-Key"] = idempotency_key
        return h

    def _request(self, method: str, path: str, payload: dict[str, Any] | None = None, *, idempotency_key: str | None = None) -> tuple[int, dict[str, Any]]:
        url = f"{self.base_url}{path}"
        body: bytes | None = None
        if payload is not None:
            clean = sanitize_json(payload)
            assert_no_private_key_leak(clean)
            body = json.dumps(clean, default=str).encode("utf-8")
        headers = self._headers(idempotency_key)
        if self._transport is not None:
            return self._transport(method, url, headers, body)
        req = urllib.request.Request(url, data=body, headers=headers, method=method)
        try:
            with urllib.request.urlopen(req, timeout=30.0) as resp:
                raw = resp.read().decode("utf-8", errors="replace")
                return int(resp.status), (json.loads(raw) if raw.strip() else {})
        except urllib.error.HTTPError as err:
            raw = err.read().decode("utf-8", errors="replace")
            try:
                parsed = json.loads(raw)
            except Exception:
                parsed = {"error": raw[:400]}
            return int(err.code), parsed

    def register(self, *, hostname: str, scanner_version: str, capabilities: dict[str, Any] | None = None, location: str = "", provider: str = "", network_zone: str = "default") -> dict[str, Any]:
        payload = {
            "schema_version": CONTRACT_VERSION,
            "worker_id": self.worker_id,
            "hostname": hostname,
            "scanner_version": scanner_version,
            "location": location,
            "provider": provider,
            "network_zone": network_zone,
            "capabilities": capabilities or {},
        }
        errs = validate_contract_payload("register", payload)
        if errs:
            raise ValueError("; ".join(errs))
        status, data = self._request("POST", "/api/worker/register", payload)
        return {"http_status": status, "data": data}

    def heartbeat(self, *, status_text: str = "online", active_jobs: int = 0, metadata: dict[str, Any] | None = None) -> dict[str, Any]:
        payload = {
            "schema_version": CONTRACT_VERSION,
            "worker_id": self.worker_id,
            "status": status_text,
            "active_jobs_count": active_jobs,
            "metadata": metadata or {},
        }
        status, data = self._request("POST", "/api/worker/heartbeat", payload)
        return {"http_status": status, "data": data}

    def poll_jobs(self) -> dict[str, Any]:
        status, data = self._request("GET", f"/api/worker/jobs?worker_id={self.worker_id}")
        return {"http_status": status, "data": data}

    def renew_lease(self, scan_id: str, lease_id: str, extend_seconds: int = 300) -> dict[str, Any]:
        payload = {"worker_id": self.worker_id, "lease_id": lease_id, "extend_seconds": extend_seconds}
        status, data = self._request("POST", f"/api/worker/jobs/{scan_id}/lease", payload)
        return {"http_status": status, "data": data}

    def report_progress(self, scan_id: str, *, stage: str, execution_pct: int, detail: str = "") -> dict[str, Any]:
        payload = {
            "schema_version": CONTRACT_VERSION,
            "scan_id": scan_id,
            "worker_id": self.worker_id,
            "stage": stage,
            "execution_pct": execution_pct,
            "detail": detail,
        }
        status, data = self._request("POST", "/api/worker/progress", payload)
        return {"http_status": status, "data": data}

    def fetch_asset_decisions(self, scan_id: str) -> dict[str, Any]:
        status, data = self._request("GET", f"/api/worker/asset-decisions?scan_id={scan_id}&worker_id={self.worker_id}")
        return {"http_status": status, "data": data}

    def submit_results(self, scan_id: str, result_bundle: dict[str, Any], *, lease_id: str = "", final_status: str = "Completed") -> dict[str, Any]:
        """Submit results with Idempotency-Key; returns completion_confirmed=True ONLY if SaaS accepts & persists."""
        payload = {
            "schema_version": CONTRACT_VERSION,
            "scan_id": scan_id,
            "worker_id": self.worker_id,
            "lease_id": lease_id,
            "status": final_status,
            "result": result_bundle,
        }
        errs = validate_contract_payload("submit_results", payload)
        if errs:
            raise ValueError("; ".join(errs))

        ikey = compute_idempotency_key("submit_results", scan_id, payload)
        try:
            status, data = self._request("POST", "/api/worker/results", payload, idempotency_key=ikey)
        except Exception as exc:
            status, data = 0, {"error": str(exc)}

        accepted = status in (200, 201) and bool(data.get("ingestion_accepted")) and bool(data.get("receipt_id"))
        if not accepted and self.queue is not None:
            qpath = self.queue.enqueue(operation="submit_results", endpoint="/api/worker/results", scan_id=scan_id, payload=payload, idempotency_key=ikey)
            return {
                "completion_confirmed": False,
                "local_state": "pending_delivery_retry",
                "http_status": status,
                "queued_path": str(qpath),
                "idempotency_key": ikey,
                "data": data,
            }

        return {
            "completion_confirmed": accepted,
            "local_state": "completed" if accepted else "delivery_rejected",
            "http_status": status,
            "receipt_id": data.get("receipt_id"),
            "idempotency_key": ikey,
            "data": data,
        }

    def submit_failure(self, scan_id: str, error_message: str) -> dict[str, Any]:
        payload = {"schema_version": CONTRACT_VERSION, "scan_id": scan_id, "worker_id": self.worker_id, "error": error_message}
        status, data = self._request("POST", "/api/worker/fail", payload)
        return {"http_status": status, "data": data}

    def poll_control(self, scan_id: str) -> dict[str, Any]:
        status, data = self._request("GET", f"/api/worker/control?scan_id={scan_id}&worker_id={self.worker_id}")
        return {"http_status": status, "data": data}

    def ack_control(self, scan_id: str, ack_state: str) -> dict[str, Any]:
        payload = {"schema_version": CONTRACT_VERSION, "scan_id": scan_id, "worker_id": self.worker_id, "ack_state": ack_state}
        errs = validate_contract_payload("ack_control", payload)
        if errs:
            raise ValueError("; ".join(errs))
        status, data = self._request("POST", "/api/worker/control/ack", payload)
        return {"http_status": status, "data": data}

    def exchange_enrollment_for_machine_token(self, enrollment_token: str, *, token_store_path: Path | str | None = None) -> dict[str, Any]:
        """Exchange a one-time enrollment credential for a short-lived machine token (Scanner Item 10)."""
        prev_token = self.token
        self.token = enrollment_token
        try:
            status, data = self._request(
                "POST",
                "/api/worker/token/exchange",
                {"schema_version": CONTRACT_VERSION, "worker_id": self.worker_id, "grant_type": "one_time_enrollment"},
            )
        finally:
            if status not in (200, 201) or not data.get("machine_token"):
                self.token = prev_token

        if status in (200, 201) and data.get("machine_token"):
            self.token = str(data["machine_token"])
            if token_store_path:
                p = Path(token_store_path)
                p.parent.mkdir(parents=True, exist_ok=True)
                tmp = p.with_suffix(".tmp")
                tmp.write_text(
                    json.dumps(
                        {
                            "worker_id": self.worker_id,
                            "token_prefix": self.token[:12],
                            "expires_at_utc": data.get("expires_at_utc"),
                            "issued_at_utc": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
                        },
                        indent=2,
                    ),
                    encoding="utf-8",
                )
                try:
                    os.chmod(tmp, 0o600)
                except OSError:
                    pass
                os.replace(tmp, p)
            return {"ok": True, "http_status": status, "expires_at_utc": data.get("expires_at_utc"), "token_prefix": self.token[:12]}
        return {"ok": False, "http_status": status, "data": data}

    def submit_incremental_chunk(
        self,
        scan_id: str,
        *,
        chunk_index: int,
        total_chunks: int,
        domain: str,
        records: list[dict[str, Any]],
        collected_at_utc: str,
        execution_lease_id: str = "",
        execution_status: str = "completed",
    ) -> dict[str, Any]:
        """Submit durable incremental result chunks with separate execution_status & delivery_status (Scanner Items 11-13).

        Preserves `collected_at_utc` so SaaS accepts evidence legitimately collected during the
        authorized execution window even if delivery is retried after execution lease expiry.
        """
        payload = {
            "schema_version": CONTRACT_VERSION,
            "scan_id": scan_id,
            "worker_id": self.worker_id,
            "lease_id": execution_lease_id,
            "chunk_index": chunk_index,
            "total_chunks": total_chunks,
            "domain": domain,
            "collected_at_utc": collected_at_utc,
            "execution_status": execution_status,
            "records": records,
        }
        ikey = compute_idempotency_key(f"chunk_{domain}_{chunk_index}", scan_id, payload)
        try:
            status, data = self._request("POST", "/api/worker/results/chunk", payload, idempotency_key=ikey)
        except Exception as exc:
            status, data = 0, {"error": str(exc)}

        accepted = status in (200, 201) and bool(data.get("chunk_accepted"))
        if not accepted and self.queue is not None:
            qpath = self.queue.enqueue(
                operation=f"chunk_{domain}_{chunk_index}",
                endpoint="/api/worker/results/chunk",
                scan_id=scan_id,
                payload=payload,
                idempotency_key=ikey,
            )
            return {
                "execution_status": execution_status,
                "delivery_status": "queued_for_retry",
                "chunk_accepted": False,
                "queued_path": str(qpath),
                "idempotency_key": ikey,
            }
        return {
            "execution_status": execution_status,
            "delivery_status": "delivered" if accepted else "rejected",
            "chunk_accepted": accepted,
            "idempotency_key": ikey,
            "data": data,
        }

    def flush_durable_queue(self) -> dict[str, int]:
        """Replay queued payloads idempotently; remove ONLY upon durable SaaS acceptance."""
        if self.queue is None:
            return {"replayed": 0, "accepted": 0, "remaining": 0}
        replayed = 0
        accepted = 0
        for fpath in self.queue.pending_items():
            replayed += 1
            item = json.loads(fpath.read_text(encoding="utf-8"))
            try:
                status, data = self._request("POST", item["endpoint"], item["payload"], idempotency_key=item["idempotency_key"])
            except Exception:
                continue
            if status in (200, 201) and bool(data.get("ingestion_accepted")) and bool(data.get("receipt_id")):
                self.queue.dequeue(fpath)
                accepted += 1
        return {"replayed": replayed, "accepted": accepted, "remaining": len(self.queue.pending_items())}
