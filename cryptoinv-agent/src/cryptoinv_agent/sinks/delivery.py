from __future__ import annotations

import json
import os
import random
import shutil
import time
from pathlib import Path
from typing import Protocol

import httpx
from pydantic import BaseModel

from cryptoinv_agent.bundle.writer import RunManifest
from cryptoinv_agent.config.models import ApiSinkConfig, FileSinkConfig, SinkConfig


class DeliveryResult(BaseModel):
    sink_type: str
    status: str
    detail: str = ""


class Sink(Protocol):
    def deliver(self, run_dir: Path, manifest: RunManifest) -> DeliveryResult: ...


class FileSink:
    def __init__(self, cfg: FileSinkConfig) -> None:
        self._cfg = cfg

    def deliver(self, run_dir: Path, manifest: RunManifest) -> DeliveryResult:
        dest_root = Path(self._cfg.path)
        dest_root.mkdir(parents=True, exist_ok=True)
        if self._cfg.zip_bundle:
            archive_base = dest_root / manifest.run_id
            zip_path = shutil.make_archive(str(archive_base), "zip", root_dir=run_dir)
            return DeliveryResult(sink_type="file", status="delivered", detail=zip_path)
        dest = dest_root / manifest.run_id
        if dest.exists():
            shutil.rmtree(dest)
        shutil.copytree(run_dir, dest)
        return DeliveryResult(sink_type="file", status="delivered", detail=str(dest))


class ApiSink:
    def __init__(self, cfg: ApiSinkConfig) -> None:
        self._cfg = cfg

    def _resolve_token(self) -> str | None:
        if self._cfg.token_env:
            return os.environ.get(self._cfg.token_env)
        if self._cfg.token_file and Path(self._cfg.token_file).exists():
            return Path(self._cfg.token_file).read_text(encoding="utf-8").strip()
        return None

    def deliver(self, run_dir: Path, manifest: RunManifest) -> DeliveryResult:
        combined_path = run_dir / "cbom" / "run.cdx.json"
        combined_cbom = json.loads(combined_path.read_text(encoding="utf-8")) if combined_path.exists() else None
        payload = {
            "manifest": manifest.model_dump(),
            "cbom": combined_cbom if self._cfg.envelope == "manifest_and_cbom" else None,
        }
        headers = {
            "Idempotency-Key": manifest.bundle_sha256,
            "Content-Type": "application/json",
        }
        token = self._resolve_token()
        if token:
            headers["Authorization"] = f"Bearer {token}"

        cert = (self._cfg.client_cert, self._cfg.client_key) if self._cfg.client_cert and self._cfg.client_key else None
        verify: bool | str = self._cfg.ca_bundle if self._cfg.ca_bundle else True

        last_err = ""
        for attempt in range(self._cfg.max_retries + 1):
            try:
                with httpx.Client(timeout=self._cfg.timeout_sec, cert=cert, verify=verify) as client:
                    resp = client.request(self._cfg.method, self._cfg.url, json=payload, headers=headers)
                    if 200 <= resp.status_code < 300:
                        return DeliveryResult(sink_type="api", status="delivered", detail=f"HTTP {resp.status_code}")
                    last_err = f"HTTP {resp.status_code}: {resp.text[:300]}"
            except httpx.HTTPError as exc:
                last_err = str(exc)

            if attempt < self._cfg.max_retries:
                backoff = min(30.0, (2 ** attempt) + random.uniform(0, 0.5))
                time.sleep(backoff)

        dlq_dir = Path(self._cfg.dead_letter_dir)
        dlq_dir.mkdir(parents=True, exist_ok=True)
        (dlq_dir / f"{manifest.run_id}.dlq.json").write_text(
            json.dumps({"error": last_err, "payload": payload}, indent=2),
            encoding="utf-8",
        )
        return DeliveryResult(sink_type="api", status="failed_dlq", detail=last_err)


def deliver_bundle(sinks: list[SinkConfig], run_dir: Path, manifest: RunManifest) -> list[DeliveryResult]:
    results: list[DeliveryResult] = []
    for sink_cfg in sinks:
        if isinstance(sink_cfg, FileSinkConfig):
            results.append(FileSink(sink_cfg).deliver(run_dir, manifest))
        elif isinstance(sink_cfg, ApiSinkConfig):
            results.append(ApiSink(sink_cfg).deliver(run_dir, manifest))
    manifest.sinks = [r.model_dump() for r in results]
    (run_dir / "manifest.json").write_text(manifest.model_dump_json(indent=2), encoding="utf-8")
    return results
