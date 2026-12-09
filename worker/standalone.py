"""Standalone Cryptographic Discovery Collector (CLI + Local Web API).

Runs on a Linux VM or Docker container inside target infrastructure:
- Accepts a list of assets via CLI (--targets / --input) or Local Web API (serve)
- Checks liveness for each asset (TCP connect / bounded subnet discovery)
- Identifies asset type and resolved hostname
- Scans exposed cryptographic endpoints (TLS/SSL/certs/ciphers/groups/sigs)
- Delivers CycloneDX 1.7 CBOM + sanitized raw evidence to a file bundle or API sink
- Persists job state in SQLite (WAL mode)

Strictly a collector: no dashboards, no risk scoring, no architecture modelling.
"""

from __future__ import annotations

import argparse
import csv
import hashlib
import json
import os
import socket
import sqlite3
import sys
import threading
import time
import urllib.error
import urllib.request
import uuid
from datetime import datetime, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any
from urllib.parse import urlparse

from scanner_spec import (
    SCHEMA_VERSION,
    build_cbom_17,
    build_observations,
    detect_tools,
    idempotency_key,
    plan_checks_for_port,
    sanitize_payload,
    sha256_bytes,
    spool_request,
    validate_target_string,
)
from worker import (
    SCAN_DIR,
    SPOOL_DIR,
    detect_asset_type,
    discover_open_ports,
    log_worker,
    resolve_actual_name,
    run_auto_port_scan,
    run_docker_scan,
    run_subnet_scan,
)

DEFAULT_OUTPUT_DIR = Path(os.environ.get("STANDALONE_OUTPUT_DIR", str(SCAN_DIR / "standalone")))
DEFAULT_DB_PATH = Path(os.environ.get("STANDALONE_DB_PATH", str(SCAN_DIR / "standalone_jobs.db")))
DEFAULT_SINK = os.environ.get("OUTPUT_SINK", "file").strip().lower()
DEFAULT_SINK_URL = os.environ.get("OUTPUT_API_URL", "").strip()
DEFAULT_SINK_TOKEN = os.environ.get("OUTPUT_API_TOKEN", "").strip()
DEFAULT_API_TOKEN = os.environ.get("STANDALONE_API_TOKEN", "").strip()
COLLECTOR_ID = os.environ.get("WORKER_ID", f"standalone-{socket.gethostname()}")


def utc_now() -> str:
    return datetime.now(timezone.utc).isoformat()


# ---------------------------------------------------------------------------
# SQLite (WAL) Job State Store
# ---------------------------------------------------------------------------

class JobStore:
    def __init__(self, db_path: Path = DEFAULT_DB_PATH) -> None:
        self.db_path = db_path
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        self._lock = threading.Lock()
        self._init_db()

    def _connect(self) -> sqlite3.Connection:
        conn = sqlite3.connect(str(self.db_path), timeout=30, check_same_thread=False)
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA journal_mode=WAL;")
        conn.execute("PRAGMA synchronous=NORMAL;")
        return conn

    def _init_db(self) -> None:
        with self._lock, self._connect() as conn:
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS standalone_jobs (
                    job_id TEXT PRIMARY KEY,
                    status TEXT NOT NULL,
                    created_at TEXT NOT NULL,
                    started_at TEXT,
                    completed_at TEXT,
                    sink TEXT NOT NULL,
                    sink_url TEXT,
                    output_dir TEXT,
                    total_assets INTEGER NOT NULL DEFAULT 0,
                    live_assets INTEGER NOT NULL DEFAULT 0,
                    scanned_assets INTEGER NOT NULL DEFAULT 0,
                    failed_assets INTEGER NOT NULL DEFAULT 0,
                    delivery_status TEXT,
                    delivery_error TEXT,
                    assets_json TEXT NOT NULL,
                    summary_json TEXT,
                    cbom_path TEXT,
                    evidence_path TEXT
                )
                """
            )
            conn.commit()

    def create_job(
        self,
        job_id: str,
        assets: list[dict[str, Any]],
        sink: str,
        sink_url: str,
        output_dir: str,
    ) -> dict[str, Any]:
        now = utc_now()
        with self._lock, self._connect() as conn:
            conn.execute(
                """
                INSERT INTO standalone_jobs (
                    job_id, status, created_at, sink, sink_url, output_dir,
                    total_assets, assets_json
                ) VALUES (?, 'queued', ?, ?, ?, ?, ?, ?)
                """,
                (job_id, now, sink, sink_url, output_dir, len(assets), json.dumps(assets)),
            )
            conn.commit()
        return self.get_job(job_id) or {}

    def update_job(self, job_id: str, **fields: Any) -> None:
        if not fields:
            return
        cols = ", ".join(f"{k} = ?" for k in fields)
        vals = list(fields.values()) + [job_id]
        with self._lock, self._connect() as conn:
            conn.execute(f"UPDATE standalone_jobs SET {cols} WHERE job_id = ?", vals)
            conn.commit()

    def get_job(self, job_id: str) -> dict[str, Any] | None:
        with self._lock, self._connect() as conn:
            row = conn.execute("SELECT * FROM standalone_jobs WHERE job_id = ?", (job_id,)).fetchone()
            return self._row_to_dict(row) if row else None

    def list_jobs(self, limit: int = 50) -> list[dict[str, Any]]:
        with self._lock, self._connect() as conn:
            rows = conn.execute(
                "SELECT * FROM standalone_jobs ORDER BY created_at DESC LIMIT ?",
                (limit,),
            ).fetchall()
            return [self._row_to_dict(r) for r in rows]

    @staticmethod
    def _row_to_dict(row: sqlite3.Row) -> dict[str, Any]:
        d = dict(row)
        d["assets"] = json.loads(d.pop("assets_json") or "[]")
        d["summary"] = json.loads(d.pop("summary_json") or "{}") if d.get("summary_json") else None
        return d


# ---------------------------------------------------------------------------
# Asset Input Parsing & Normalization
# ---------------------------------------------------------------------------

def normalize_asset_entry(entry: Any) -> dict[str, Any]:
    """Normalize a string ('host', 'host:port', 'cidr') or dict into a validated asset dict."""
    if isinstance(entry, str):
        raw = entry.strip()
        if not raw:
            raise ValueError("Empty asset entry")
        if "/" in raw and "://" not in raw:
            host = validate_target_string(raw)
            return {"target": host, "port": 0, "asset_type_hint": "auto-detect"}
        if ":" in raw and raw.count(":") == 1:
            host_part, port_part = raw.rsplit(":", 1)
            host = validate_target_string(host_part)
            port = int(port_part)
            if port < 0 or port > 65535:
                raise ValueError(f"Invalid port: {port}")
            return {"target": host, "port": port, "asset_type_hint": "auto-detect"}
        host = validate_target_string(raw)
        return {"target": host, "port": 0, "asset_type_hint": "auto-detect"}

    if isinstance(entry, dict):
        raw_target = str(
            entry.get("target")
            or entry.get("host")
            or entry.get("hostname")
            or entry.get("ip")
            or entry.get("ip_address")
            or ""
        ).strip()
        if not raw_target:
            raise ValueError("Asset object missing 'target' / 'host' / 'ip'")
        port = int(entry.get("port") or 0)
        if ":" in raw_target and "/" not in raw_target and raw_target.count(":") == 1 and port == 0:
            raw_target, p_str = raw_target.rsplit(":", 1)
            port = int(p_str)
        host = validate_target_string(raw_target)
        if port < 0 or port > 65535:
            raise ValueError(f"Invalid port: {port}")
        return {
            "target": host,
            "port": port,
            "asset_name": str(entry.get("asset_name") or entry.get("name") or "").strip(),
            "asset_type_hint": str(entry.get("asset_type") or entry.get("asset_type_hint") or "auto-detect").strip(),
        }

    raise ValueError(f"Unsupported asset entry type: {type(entry).__name__}")


def load_assets_from_file(path: Path) -> list[dict[str, Any]]:
    if not path.exists():
        raise FileNotFoundError(f"Input file not found: {path}")
    suffix = path.suffix.lower()
    text = path.read_text(encoding="utf-8").strip()
    if not text:
        return []

    if suffix == ".json":
        data = json.loads(text)
        raw_list = data.get("assets", []) if isinstance(data, dict) else data
        if not isinstance(raw_list, list):
            raise ValueError("JSON input must be a list of assets or {'assets': [...]}")
        return [normalize_asset_entry(item) for item in raw_list]

    if suffix == ".csv":
        out: list[dict[str, Any]] = []
        with path.open("r", encoding="utf-8", newline="") as f:
            reader = csv.DictReader(f)
            for row in reader:
                if any(str(v or "").strip() for v in row.values()):
                    out.append(normalize_asset_entry(row))
        return out

    # Plain text: one target per line (ignoring blank lines and # comments)
    out = []
    for line in text.splitlines():
        clean = line.strip()
        if not clean or clean.startswith("#"):
            continue
        out.append(normalize_asset_entry(clean))
    return out


# ---------------------------------------------------------------------------
# Pure Collector Execution Pipeline (CBOM + Raw Evidence Only)
# ---------------------------------------------------------------------------

def _merge_cboms(job_id: str, per_asset_cboms: list[dict[str, Any]], tools: dict[str, Any]) -> dict[str, Any]:
    """Consolidate per-endpoint CycloneDX 1.7 CBOMs into a single job-level CBOM."""
    merged_components: list[dict[str, Any]] = []
    seen_refs: set[str] = set()
    for doc in per_asset_cboms:
        for comp in doc.get("components") or []:
            ref = comp.get("bom-ref") or str(uuid.uuid4())
            if ref in seen_refs:
                continue
            seen_refs.add(ref)
            merged_components.append(comp)

    return {
        "bomFormat": "CycloneDX",
        "specVersion": "1.7",
        "serialNumber": f"urn:uuid:{uuid.uuid4()}",
        "version": 1,
        "metadata": {
            "timestamp": utc_now(),
            "tools": {
                "components": [
                    {
                        "type": "application",
                        "name": "cryptoinv-agent-standalone",
                        "version": SCHEMA_VERSION,
                    },
                    {
                        "type": "application",
                        "name": "sslscan",
                        "version": (tools.get("sslscan") or {}).get("version") or "unknown",
                    },
                ]
            },
            "properties": [
                {"name": "collector.job_id", "value": job_id},
                {"name": "collector.mode", "value": "standalone"},
            ],
        },
        "components": merged_components,
    }


def _atomic_write_json(path: Path, data: Any) -> str:
    path.parent.mkdir(parents=True, exist_ok=True)
    raw = json.dumps(data, indent=2, default=str).encode("utf-8")
    tmp = path.with_suffix(path.suffix + ".tmp")
    tmp.write_bytes(raw)
    os.replace(tmp, path)
    return sha256_bytes(raw)


def _atomic_write_text(path: Path, text: str) -> str:
    path.parent.mkdir(parents=True, exist_ok=True)
    raw = text.encode("utf-8", errors="replace")
    tmp = path.with_suffix(path.suffix + ".tmp")
    tmp.write_bytes(raw)
    os.replace(tmp, path)
    return sha256_bytes(raw)


def _deliver_to_api(
    job_id: str,
    sink_url: str,
    sink_token: str,
    payload: dict[str, Any],
    timeout: int = 30,
) -> tuple[str, str | None]:
    if not sink_url:
        return "skipped", "No OUTPUT_API_URL / --sink-url configured"
    sanitized, _ = sanitize_payload(payload)
    idem = idempotency_key(job_id, sink_url, sanitized)
    data = json.dumps(sanitized, default=str).encode("utf-8")
    headers = {
        "Content-Type": "application/json",
        "Accept": "application/json",
        "User-Agent": "cryptoinv-agent-standalone/2.0",
        "X-Schema-Version": SCHEMA_VERSION,
        "Idempotency-Key": idem,
    }
    if sink_token:
        headers["Authorization"] = f"Bearer {sink_token}"

    req = urllib.request.Request(sink_url, data=data, headers=headers, method="POST")
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            _ = resp.read()
            return f"delivered ({resp.status})", None
    except urllib.error.HTTPError as err:
        body = err.read().decode("utf-8", errors="replace")[:500]
        spool_request(SPOOL_DIR, job_id, sink_url, sanitized, idem)
        return "spooled", f"HTTP {err.code}: {body}"
    except Exception as exc:
        spool_request(SPOOL_DIR, job_id, sink_url, sanitized, idem)
        return "spooled", str(exc)


def execute_standalone_job(
    store: JobStore,
    job_id: str,
    assets: list[dict[str, Any]],
    *,
    sink: str = DEFAULT_SINK,
    sink_url: str = DEFAULT_SINK_URL,
    sink_token: str = DEFAULT_SINK_TOKEN,
    output_dir: Path = DEFAULT_OUTPUT_DIR,
    timeout: int = 10,
    tools: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Run liveness, asset typing, cryptographic scanning, CBOM + raw evidence generation, and delivery."""
    tools = tools or detect_tools()
    started_at = utc_now()
    store.update_job(job_id, status="running", started_at=started_at)

    bundle_dir = output_dir / job_id
    raw_dir = bundle_dir / "raw"
    raw_dir.mkdir(parents=True, exist_ok=True)

    log_worker(COLLECTOR_ID, "STANDALONE_START", f"Job {job_id} started ({len(assets)} asset(s), sink={sink})")

    asset_records: list[dict[str, Any]] = []
    per_endpoint_cboms: list[dict[str, Any]] = []
    all_observations: list[dict[str, Any]] = []
    checksums: dict[str, str] = {}

    live_count = 0
    scanned_count = 0
    failed_count = 0

    for idx, item in enumerate(assets, start=1):
        target = item["target"]
        port = int(item.get("port") or 0)
        is_subnet = "/" in target and "://" not in target
        sub_id = f"{job_id}-{idx:03d}"

        req_payload = {
            "host": target,
            "port": port,
            "timeout": timeout,
            "certificate": True,
            "groups": True,
            "signatures": True,
            "asset_metadata": {
                "asset_name": item.get("asset_name") or target,
                "asset_type": item.get("asset_type_hint") or "auto-detect",
            },
        }

        try:
            if is_subnet:
                log_worker(COLLECTOR_ID, "SUBNET_DISCOVERY", f"[{idx}/{len(assets)}] Scanning subnet {target}")
                parsed, raw_xml, exit_code, duration = run_subnet_scan(sub_id, req_payload, worker_id=COLLECTOR_ID)
                discovered = parsed.get("discovered_hosts") or []
                live_count += len(discovered)
                scanned_count += sum(1 for h in discovered if h.get("tls_scanned"))

                raw_file = raw_dir / f"{sub_id}.xml"
                if raw_xml:
                    checksums[f"raw/{raw_file.name}"] = _atomic_write_text(raw_file, raw_xml)

                for h_idx, h in enumerate(discovered, start=1):
                    ep_parsed = {
                        "target": {"host": h.get("host"), "port": h.get("port", 0)},
                        "actual_asset_name": h.get("actual_asset_name") or h.get("host"),
                        "protocols": h.get("protocols") or [],
                        "ciphers": h.get("ciphers") or [],
                        "groups": h.get("groups") or [],
                        "signature_algorithms": h.get("signature_algorithms") or [],
                        "certificates": h.get("certificates") or [],
                    }
                    per_endpoint_cboms.append(build_cbom_17(f"{sub_id}-{h_idx}", ep_parsed))
                    all_observations.extend(build_observations(f"{sub_id}-{h_idx}", ep_parsed, tools))

                asset_records.append({
                    "input_target": target,
                    "mode": "subnet",
                    "live": len(discovered) > 0,
                    "discovered_hosts_count": len(discovered),
                    "discovered_hosts": discovered,
                    "duration_seconds": round(duration, 2),
                    "exit_code": exit_code,
                    "raw_evidence_file": f"raw/{raw_file.name}" if raw_xml else None,
                })
                continue

            # Single host / endpoint: explicit liveness + typing + crypto scan
            log_worker(COLLECTOR_ID, "ASSET_PROBE", f"[{idx}/{len(assets)}] Probing {target}:{port or 'auto'}")
            open_ports = [port] if port > 0 else discover_open_ports(target, timeout=min(float(timeout), 2.0))
            if port > 0:
                # Verify explicit port liveness via TCP connect
                is_live = False
                try:
                    with socket.create_connection((target, port), timeout=min(float(timeout), 3.0)):
                        is_live = True
                except OSError:
                    is_live = False
                open_ports = [port] if is_live else []

            if not open_ports:
                log_worker(COLLECTOR_ID, "ASSET_OFFLINE", f"{target} is unreachable / no open ports detected")
                asset_records.append({
                    "input_target": target,
                    "port": port,
                    "live": False,
                    "resolved_name": target,
                    "asset_type": "Unreachable",
                    "open_ports": [],
                    "planned_checks": [],
                    "status": "unreachable",
                })
                continue

            live_count += 1
            if port > 0:
                parsed, raw_xml, exit_code, duration = run_docker_scan(sub_id, req_payload)
            else:
                parsed, raw_xml, exit_code, duration = run_auto_port_scan(sub_id, req_payload, worker_id=COLLECTOR_ID)

            scanned_port = int((parsed.get("target") or {}).get("port") or open_ports[0])
            certs = parsed.get("certificates") or []
            resolved_name = resolve_actual_name(target, certs)
            asset_type = detect_asset_type(
                open_ports=open_ports,
                tls_ports=[scanned_port],
                certs=certs,
                hostname=resolved_name,
            )
            parsed["actual_asset_name"] = resolved_name
            parsed["detected_asset_type"] = asset_type

            raw_file = raw_dir / f"{sub_id}.xml"
            if raw_xml:
                checksums[f"raw/{raw_file.name}"] = _atomic_write_text(raw_file, raw_xml)

            cbom_part = build_cbom_17(sub_id, parsed)
            obs_part = build_observations(sub_id, parsed, tools)
            per_endpoint_cboms.append(cbom_part)
            all_observations.extend(obs_part)
            scanned_count += 1

            asset_records.append({
                "input_target": target,
                "port": scanned_port,
                "live": True,
                "resolved_name": resolved_name,
                "asset_type": asset_type,
                "open_ports": open_ports,
                "planned_checks": plan_checks_for_port(scanned_port, tools),
                "protocols": parsed.get("protocols") or [],
                "ciphers": parsed.get("ciphers") or [],
                "groups": parsed.get("groups") or [],
                "signature_algorithms": parsed.get("signature_algorithms") or [],
                "certificates": certs,
                "duration_seconds": round(duration, 2),
                "exit_code": exit_code,
                "raw_evidence_file": f"raw/{raw_file.name}" if raw_xml else None,
                "status": "scanned",
            })

        except Exception as exc:
            failed_count += 1
            log_worker(COLLECTOR_ID, "ASSET_ERROR", f"Error scanning {target}: {exc}", level="ERROR")
            asset_records.append({
                "input_target": target,
                "port": port,
                "live": False,
                "status": "failed",
                "error": str(exc),
            })

    cbom_doc, _ = sanitize_payload(_merge_cboms(job_id, per_endpoint_cboms, tools))
    evidence_doc, _ = sanitize_payload({
        "schema_version": SCHEMA_VERSION,
        "collector_id": COLLECTOR_ID,
        "job_id": job_id,
        "started_at": started_at,
        "completed_at": utc_now(),
        "tools": tools,
        "coverage": {
            "total_input_assets": len(assets),
            "live_assets": live_count,
            "scanned_assets": scanned_count,
            "failed_assets": failed_count,
        },
        "assets": asset_records,
        "observations": all_observations,
    })

    cbom_path = bundle_dir / "cbom.json"
    evidence_path = bundle_dir / "evidence.json"
    manifest_path = bundle_dir / "manifest.json"
    checksums_path = bundle_dir / "checksums.sha256"

    checksums["cbom.json"] = _atomic_write_json(cbom_path, cbom_doc)
    checksums["evidence.json"] = _atomic_write_json(evidence_path, evidence_doc)

    manifest = {
        "schema_version": SCHEMA_VERSION,
        "job_id": job_id,
        "collector_id": COLLECTOR_ID,
        "mode": "standalone",
        "created_at": utc_now(),
        "sink": sink,
        "files": sorted(checksums.keys()),
        "coverage": evidence_doc["coverage"],
    }
    checksums["manifest.json"] = _atomic_write_json(manifest_path, manifest)

    checksum_lines = [f"{digest}  {fname}" for fname, digest in sorted(checksums.items())]
    _atomic_write_text(checksums_path, "\n".join(checksum_lines) + "\n")

    delivery_status = "written_to_file"
    delivery_error: str | None = None
    if sink in ("api", "both"):
        api_payload = {
            "manifest": manifest,
            "cbom": cbom_doc,
            "evidence": evidence_doc,
        }
        delivery_status, delivery_error = _deliver_to_api(job_id, sink_url, sink_token, api_payload)

    final_status = "completed" if (scanned_count > 0 or failed_count == 0) else "failed"
    summary = {
        "coverage": evidence_doc["coverage"],
        "cbom_components": len(cbom_doc.get("components") or []),
        "observations_count": len(all_observations),
        "bundle_dir": str(bundle_dir),
        "delivery_status": delivery_status,
        "delivery_error": delivery_error,
    }

    store.update_job(
        job_id,
        status=final_status,
        completed_at=utc_now(),
        live_assets=live_count,
        scanned_assets=scanned_count,
        failed_assets=failed_count,
        delivery_status=delivery_status,
        delivery_error=delivery_error,
        summary_json=json.dumps(summary),
        cbom_path=str(cbom_path),
        evidence_path=str(evidence_path),
    )

    log_worker(
        COLLECTOR_ID,
        "STANDALONE_DONE",
        f"Job {job_id} {final_status} (live={live_count}, scanned={scanned_count}, cbom_components={summary['cbom_components']}, delivery={delivery_status})",
    )
    return store.get_job(job_id) or {}


# ---------------------------------------------------------------------------
# Local Web API (Standalone Mode Only)
# ---------------------------------------------------------------------------

def make_api_handler(
    store: JobStore,
    tools: dict[str, Any],
    default_sink: str,
    default_sink_url: str,
    default_sink_token: str,
    default_output_dir: Path,
    api_token: str,
):
    class StandaloneAPIHandler(BaseHTTPRequestHandler):
        def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
            log_worker(COLLECTOR_ID, "HTTP_API", f"{self.address_string()} - {format % args}")

        def _send_json(self, code: int, payload: Any) -> None:
            raw = json.dumps(payload, indent=2, default=str).encode("utf-8")
            self.send_response(code)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(raw)))
            self.end_headers()
            self.wfile.write(raw)

        def _check_auth(self) -> bool:
            if not api_token:
                return True
            auth = self.headers.get("Authorization", "")
            if auth == f"Bearer {api_token}":
                return True
            self._send_json(401, {"error": "Unauthorized. Provide Authorization: Bearer <STANDALONE_API_TOKEN>."})
            return False

        def do_GET(self) -> None:  # noqa: N802
            parsed = urlparse(self.path)
            path = parsed.path.rstrip("/") or "/"

            if path == "/health":
                self._send_json(200, {
                    "status": "ok",
                    "mode": "standalone",
                    "schema_version": SCHEMA_VERSION,
                    "collector_id": COLLECTOR_ID,
                    "tools": tools,
                })
                return

            if not self._check_auth():
                return

            if path == "/api/v1/scans":
                self._send_json(200, {"jobs": store.list_jobs()})
                return

            parts = [p for p in path.split("/") if p]
            if len(parts) in (4, 5) and parts[:3] == ["api", "v1", "scans"]:
                job_id = parts[3]
                job = store.get_job(job_id)
                if not job:
                    self._send_json(404, {"error": f"Job not found: {job_id}"})
                    return
                if len(parts) == 4:
                    self._send_json(200, job)
                    return
                sub = parts[4]
                if sub == "cbom":
                    p = Path(job.get("cbom_path") or "")
                    if not p.exists():
                        self._send_json(404, {"error": "CBOM not yet available for this job."})
                        return
                    self._send_json(200, json.loads(p.read_text(encoding="utf-8")))
                    return
                if sub == "evidence":
                    p = Path(job.get("evidence_path") or "")
                    if not p.exists():
                        self._send_json(404, {"error": "Evidence not yet available for this job."})
                        return
                    self._send_json(200, json.loads(p.read_text(encoding="utf-8")))
                    return

            self._send_json(404, {"error": "Not found"})

        def do_POST(self) -> None:  # noqa: N802
            if not self._check_auth():
                return
            parsed = urlparse(self.path)
            path = parsed.path.rstrip("/") or "/"
            if path != "/api/v1/scans":
                self._send_json(404, {"error": "Not found"})
                return

            try:
                length = int(self.headers.get("Content-Length", "0"))
                if length <= 0 or length > 5 * 1024 * 1024:
                    self._send_json(400, {"error": "Request body must be between 1 byte and 5 MB."})
                    return
                body = json.loads(self.rfile.read(length).decode("utf-8"))
                raw_assets = body.get("assets")
                if not isinstance(raw_assets, list) or not raw_assets:
                    self._send_json(400, {"error": "Provide a non-empty 'assets' list."})
                    return
                assets = [normalize_asset_entry(a) for a in raw_assets]
                sink = str(body.get("sink") or default_sink).strip().lower()
                if sink not in ("file", "api", "both"):
                    self._send_json(400, {"error": "sink must be 'file', 'api', or 'both'."})
                    return
                sink_url = str(body.get("sink_url") or default_sink_url).strip()
                sink_token = str(body.get("sink_token") or default_sink_token).strip()
                out_dir = Path(str(body.get("output_dir") or default_output_dir))
                timeout = max(2, min(int(body.get("timeout") or 10), 60))
            except Exception as exc:
                self._send_json(400, {"error": str(exc)})
                return

            job_id = uuid.uuid4().hex[:12]
            job = store.create_job(job_id, assets, sink, sink_url, str(out_dir))

            t = threading.Thread(
                target=execute_standalone_job,
                args=(store, job_id, assets),
                kwargs={
                    "sink": sink,
                    "sink_url": sink_url,
                    "sink_token": sink_token,
                    "output_dir": out_dir,
                    "timeout": timeout,
                    "tools": tools,
                },
                daemon=True,
            )
            t.start()

            self._send_json(202, {
                "job_id": job_id,
                "status": job.get("status", "queued"),
                "total_assets": len(assets),
                "sink": sink,
                "links": {
                    "status": f"/api/v1/scans/{job_id}",
                    "cbom": f"/api/v1/scans/{job_id}/cbom",
                    "evidence": f"/api/v1/scans/{job_id}/evidence",
                },
            })

    return StandaloneAPIHandler


# ---------------------------------------------------------------------------
# CLI Entrypoint
# ---------------------------------------------------------------------------

def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="cryptoinv-agent",
        description="Standalone Cryptographic Discovery Collector (CLI + Local Web API)",
    )
    sub = parser.add_subparsers(dest="command", required=True)

    # doctor
    sub.add_parser("doctor", help="Check installed scanning tools and standalone configuration")

    # scan
    p_scan = sub.add_parser("scan", help="Scan a list of assets from CLI or file and deliver CBOM + evidence")
    p_scan.add_argument("--targets", help="Comma-separated targets (host, host:port, or IPv4 CIDR)")
    p_scan.add_argument("--input", dest="input_file", help="Path to asset list file (.txt, .csv, or .json)")
    p_scan.add_argument("--sink", choices=["file", "api", "both"], default=DEFAULT_SINK, help="Delivery sink")
    p_scan.add_argument("--sink-url", default=DEFAULT_SINK_URL, help="Target API endpoint when sink is api/both")
    p_scan.add_argument("--sink-token", default=DEFAULT_SINK_TOKEN, help="Bearer token for API sink")
    p_scan.add_argument("--output-dir", default=str(DEFAULT_OUTPUT_DIR), help="Directory for CBOM + raw evidence bundle")
    p_scan.add_argument("--timeout", type=int, default=10, help="Per-target timeout in seconds")

    # status
    p_status = sub.add_parser("status", help="Inspect a standalone scan job from SQLite state")
    p_status.add_argument("job_id", nargs="?", help="Job ID (omit to list recent jobs)")

    # serve
    p_serve = sub.add_parser("serve", help="Run the local standalone Web API")
    p_serve.add_argument("--host", default="127.0.0.1", help="Bind host (default: 127.0.0.1)")
    p_serve.add_argument("--port", type=int, default=8090, help="Bind port (default: 8090)")
    p_serve.add_argument("--sink", choices=["file", "api", "both"], default=DEFAULT_SINK, help="Default delivery sink")
    p_serve.add_argument("--sink-url", default=DEFAULT_SINK_URL, help="Default API sink URL")
    p_serve.add_argument("--sink-token", default=DEFAULT_SINK_TOKEN, help="Default API sink Bearer token")
    p_serve.add_argument("--output-dir", default=str(DEFAULT_OUTPUT_DIR), help="Default output bundle directory")
    p_serve.add_argument("--api-token", default=DEFAULT_API_TOKEN, help="Optional Bearer token to protect local API")

    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    tools = detect_tools()
    store = JobStore(DEFAULT_DB_PATH)

    if args.command == "doctor":
        print(json.dumps({
            "schema_version": SCHEMA_VERSION,
            "mode": "standalone",
            "collector_id": COLLECTOR_ID,
            "db_path": str(DEFAULT_DB_PATH),
            "default_output_dir": str(DEFAULT_OUTPUT_DIR),
            "default_sink": DEFAULT_SINK,
            "tools": tools,
        }, indent=2))
        return 0

    if args.command == "status":
        if args.job_id:
            job = store.get_job(args.job_id)
            if not job:
                print(json.dumps({"error": f"Job not found: {args.job_id}"}), file=sys.stderr)
                return 1
            print(json.dumps(job, indent=2))
        else:
            print(json.dumps({"jobs": store.list_jobs()}, indent=2))
        return 0

    if args.command == "scan":
        assets: list[dict[str, Any]] = []
        if args.input_file:
            assets.extend(load_assets_from_file(Path(args.input_file)))
        if args.targets:
            for part in args.targets.split(","):
                if part.strip():
                    assets.append(normalize_asset_entry(part))
        if not assets:
            print("ERROR: Provide --targets or --input with at least one asset.", file=sys.stderr)
            return 1

        job_id = uuid.uuid4().hex[:12]
        out_dir = Path(args.output_dir)
        store.create_job(job_id, assets, args.sink, args.sink_url, str(out_dir))
        result = execute_standalone_job(
            store,
            job_id,
            assets,
            sink=args.sink,
            sink_url=args.sink_url,
            sink_token=args.sink_token,
            output_dir=out_dir,
            timeout=args.timeout,
            tools=tools,
        )
        print(json.dumps(result, indent=2))
        return 0 if result.get("status") == "completed" else 1

    if args.command == "serve":
        handler_cls = make_api_handler(
            store=store,
            tools=tools,
            default_sink=args.sink,
            default_sink_url=args.sink_url,
            default_sink_token=args.sink_token,
            default_output_dir=Path(args.output_dir),
            api_token=args.api_token,
        )
        server = ThreadingHTTPServer((args.host, args.port), handler_cls)
        log_worker(
            COLLECTOR_ID,
            "STANDALONE_API_UP",
            f"Standalone Collector Web API listening on http://{args.host}:{args.port} (sink={args.sink})",
        )
        try:
            server.serve_forever()
        except KeyboardInterrupt:
            server.shutdown()
        return 0

    return 1


if __name__ == "__main__":
    raise SystemExit(main())
