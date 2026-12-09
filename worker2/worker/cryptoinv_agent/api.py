"""FastAPI web API (/api/v1) for cryptoinv-agent with hashed bearer auth, rate limiting & size limits."""

from __future__ import annotations

import json
import os
import threading
import time
import uuid
from collections import defaultdict, deque
from pathlib import Path
from typing import Any, Awaitable, Callable

from fastapi import BackgroundTasks, Depends, FastAPI, Header, HTTPException, Request, Response
from fastapi.responses import JSONResponse, PlainTextResponse
from pydantic import BaseModel, ConfigDict, Field

from . import SCHEMA_VERSION, __version__
from .config import AgentConfig, hash_bearer_token, verify_bearer_token
from .engine import execute_scan_job, parse_asset_string, request_job_cancel
from .models import AssetInput, JobRecord, OutputSink, ScanProfile, ScanRequest, ToolCapability
from .runner import detect_external_tools
from .storage import SQLiteJobStore


class OutputOverride(BaseModel):
    model_config = ConfigDict(extra="ignore")

    sink: OutputSink | None = None
    sink_url: str | None = None
    sink_token: str | None = None
    output_dir: str | None = None


class JobSubmitBody(BaseModel):
    model_config = ConfigDict(extra="ignore")

    scope: dict[str, Any] = Field(default_factory=dict)
    targets: list[str | dict[str, Any]] = Field(default_factory=list)
    assets: list[AssetInput] = Field(default_factory=list)
    profile: ScanProfile = ScanProfile.FULL
    dry_run: bool = False
    authorisation_ref: str = ""
    client_id: str = ""
    engagement_id: str = ""
    exclusions: list[str] = Field(default_factory=list)
    timeout: int = Field(default=15, ge=2, le=120)
    output: OutputOverride | None = None


def _normalize_job_targets(body: JobSubmitBody) -> list[AssetInput]:
    out: list[AssetInput] = list(body.assets)
    for entry in body.targets:
        if isinstance(entry, str):
            out.append(parse_asset_string(entry))
        elif isinstance(entry, dict):
            raw_t = str(entry.get("host") or entry.get("address") or entry.get("cidr") or entry.get("target") or "").strip()
            ports = entry.get("ports")
            if isinstance(ports, list) and ports:
                for p in ports:
                    out.append(AssetInput(target=raw_t, port=int(p), asset_name=str(entry.get("name") or "")))
            else:
                out.append(
                    AssetInput(
                        target=raw_t,
                        port=int(entry.get("port") or 0),
                        asset_name=str(entry.get("name") or entry.get("asset_name") or ""),
                        artifact_path=str(entry.get("artifact_path") or ""),
                    )
                )
    return out


def create_app(
    *,
    config: AgentConfig | None = None,
    db_path: Path | None = None,
    output_dir: Path | None = None,
    api_token: str | None = None,
    tools: dict[str, ToolCapability] | None = None,
) -> FastAPI:
    cfg = config or AgentConfig()
    resolved_db = db_path or Path(os.environ.get("CRYPTOINV_DB_PATH", cfg.db_path))
    resolved_out = output_dir or Path(os.environ.get("CRYPTOINV_OUTPUT_DIR", cfg.output_dir))

    token_hashes: list[str] = list(cfg.api.bearer_token_hashes)
    raw_env_token = api_token if api_token is not None else os.environ.get("CRYPTOINV_API_TOKEN", "").strip()
    if raw_env_token:
        token_hashes.append(hash_bearer_token(raw_env_token))

    detected_tools = tools if tools is not None else detect_external_tools()
    store = SQLiteJobStore(resolved_db)

    max_req_bytes = cfg.api.max_request_bytes
    rate_limit = cfg.api.rate_limit_per_minute
    rate_lock = threading.Lock()
    rate_buckets: dict[str, deque[float]] = defaultdict(deque)

    app = FastAPI(
        title="cryptoinv-agent Collector API",
        version=__version__,
        description="Standalone Cryptographic Discovery Collector API (CycloneDX 1.7 CBOM + raw evidence).",
    )

    @app.middleware("http")
    async def guard_size_and_rate(
        request: Request,
        call_next: Callable[[Request], Awaitable[Response]],
    ) -> Response:
        # Request body size limit
        content_len = request.headers.get("content-length")
        if content_len and content_len.isdigit() and int(content_len) > max_req_bytes:
            return JSONResponse(
                status_code=413,
                content={"error": "payload_too_large", "max_bytes": max_req_bytes},
            )
        # Per-client sliding-window rate limit (skip healthz)
        if request.url.path not in ("/healthz", "/health", "/api/v1/healthz"):
            client_ip = request.client.host if request.client else "unknown"
            now = time.monotonic()
            with rate_lock:
                q = rate_buckets[client_ip]
                while q and (now - q[0]) > 60.0:
                    q.popleft()
                if len(q) >= rate_limit:
                    return JSONResponse(
                        status_code=429,
                        content={"error": "rate_limit_exceeded", "limit_per_minute": rate_limit},
                    )
                q.append(now)
        return await call_next(request)

    def require_auth(authorization: str | None = Header(default=None)) -> None:
        if not token_hashes:
            return
        if not authorization or not authorization.startswith("Bearer "):
            raise HTTPException(status_code=401, detail="Missing Bearer token.")
        presented = authorization[len("Bearer "):].strip()
        if not verify_bearer_token(presented, token_hashes):
            raise HTTPException(status_code=401, detail="Invalid Bearer token.")

    def _health_payload() -> dict[str, Any]:
        return {
            "status": "ok",
            "version": __version__,
            "schema_version": SCHEMA_VERSION,
            "tools": {k: v.model_dump() for k, v in detected_tools.items()},
        }

    def _version_payload() -> dict[str, Any]:
        return {"agent": "cryptoinv-agent", "version": __version__, "schema_version": SCHEMA_VERSION}

    def _tools_payload() -> dict[str, Any]:
        return {"tools": {k: v.model_dump() for k, v in detected_tools.items()}}

    @app.get("/health")
    @app.get("/healthz")
    @app.get("/api/v1/healthz")
    def healthz() -> dict[str, Any]:
        return _health_payload()

    @app.get("/version")
    @app.get("/api/v1/version")
    def version_info() -> dict[str, Any]:
        return _version_payload()

    @app.get("/tools", dependencies=[Depends(require_auth)])
    @app.get("/api/v1/tools", dependencies=[Depends(require_auth)])
    def tools_info() -> dict[str, Any]:
        return _tools_payload()

    @app.get("/metrics", response_class=PlainTextResponse)
    def metrics() -> str:
        jobs = store.list_recent(limit=200)
        by_status: dict[str, int] = {}
        for j in jobs:
            by_status[j.status.value] = by_status.get(j.status.value, 0) + 1
        lines = [
            "# HELP cryptoinv_jobs_total Total jobs tracked in SQLite job store",
            "# TYPE cryptoinv_jobs_total gauge",
            f"cryptoinv_jobs_total {len(jobs)}",
            "# HELP cryptoinv_tools_available External scanning tools detected as available",
            "# TYPE cryptoinv_tools_available gauge",
            f"cryptoinv_tools_available {sum(1 for t in detected_tools.values() if t.available)}",
        ]
        for st, cnt in sorted(by_status.items()):
            lines.append(f'cryptoinv_jobs_by_status{{status="{st}"}} {cnt}')
        return "\n".join(lines) + "\n"

    def _enqueue_job(req: ScanRequest, background_tasks: BackgroundTasks) -> dict[str, Any]:
        job_id = uuid.uuid4().hex[:12]
        out_dir = req.output_dir or str(resolved_out)
        job = store.create(job_id, req.assets, req.sink, req.sink_url, out_dir)
        background_tasks.add_task(
            execute_scan_job,
            store,
            job_id,
            req,
            default_output_dir=resolved_out,
            tools=detected_tools,
            config=cfg,
        )
        return {
            "job_id": job.job_id,
            "status": job.status.value,
            "total_assets": job.total_assets,
            "profile": req.profile.value,
            "dry_run": req.dry_run,
            "sink": job.sink.value,
            "links": {
                "status": f"/api/v1/jobs/{job.job_id}",
                "results": f"/api/v1/jobs/{job.job_id}/results",
                "cbom": f"/api/v1/jobs/{job.job_id}/cbom",
                "evidence": f"/api/v1/jobs/{job.job_id}/evidence",
            },
        }

    @app.post("/api/v1/jobs", status_code=202, dependencies=[Depends(require_auth)])
    def submit_job(body: JobSubmitBody, background_tasks: BackgroundTasks) -> dict[str, Any]:
        try:
            assets = _normalize_job_targets(body)
        except Exception as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc
        if not assets:
            raise HTTPException(status_code=400, detail="Provide at least one target in 'targets' or 'assets'.")
        out_ov = body.output
        req = ScanRequest(
            assets=assets,
            profile=body.profile,
            dry_run=body.dry_run,
            authorisation_ref=body.authorisation_ref or str(body.scope.get("authorisation_ref") or ""),
            client_id=body.client_id or str(body.scope.get("client_id") or ""),
            engagement_id=body.engagement_id or str(body.scope.get("engagement_id") or ""),
            exclusions=body.exclusions,
            sink=out_ov.sink if (out_ov and out_ov.sink) else cfg.default_sink,
            sink_url=out_ov.sink_url if (out_ov and out_ov.sink_url is not None) else cfg.sink_url,
            sink_token=out_ov.sink_token if (out_ov and out_ov.sink_token is not None) else cfg.sink_token,
            output_dir=out_ov.output_dir if (out_ov and out_ov.output_dir is not None) else str(resolved_out),
            timeout=body.timeout,
        )
        return _enqueue_job(req, background_tasks)

    @app.post("/api/v1/scans", status_code=202, dependencies=[Depends(require_auth)])
    def submit_scan_compat(req: ScanRequest, background_tasks: BackgroundTasks) -> dict[str, Any]:
        return _enqueue_job(req, background_tasks)

    @app.get("/api/v1/jobs", response_model=list[JobRecord], dependencies=[Depends(require_auth)])
    @app.get("/api/v1/scans", response_model=list[JobRecord], dependencies=[Depends(require_auth)])
    def list_jobs(limit: int = 50) -> list[JobRecord]:
        return store.list_recent(limit=max(1, min(limit, 200)))

    @app.get("/api/v1/jobs/{job_id}", response_model=JobRecord, dependencies=[Depends(require_auth)])
    @app.get("/api/v1/scans/{job_id}", response_model=JobRecord, dependencies=[Depends(require_auth)])
    def get_job(job_id: str) -> JobRecord:
        job = store.get(job_id)
        if not job:
            raise HTTPException(status_code=404, detail=f"Job not found: {job_id}")
        return job

    @app.delete("/api/v1/jobs/{job_id}", dependencies=[Depends(require_auth)])
    def cancel_job_endpoint(job_id: str) -> dict[str, Any]:
        ok = request_job_cancel(job_id, store)
        if not ok:
            raise HTTPException(status_code=404, detail=f"Job not found: {job_id}")
        rec = store.get(job_id)
        return {"job_id": job_id, "status": rec.status.value if rec else "cancelled"}

    @app.get("/api/v1/jobs/{job_id}/results", dependencies=[Depends(require_auth)])
    def get_job_results(job_id: str) -> Any:
        job = store.get(job_id)
        if not job:
            raise HTTPException(status_code=404, detail=f"Job not found: {job_id}")
        manifest_path = Path(job.output_dir) / job.job_id / "manifest.json"
        if not manifest_path.exists():
            raise HTTPException(status_code=404, detail="Result manifest not available yet.")
        return json.loads(manifest_path.read_text(encoding="utf-8"))

    @app.get("/api/v1/jobs/{job_id}/cbom", dependencies=[Depends(require_auth)])
    @app.get("/api/v1/scans/{job_id}/cbom", dependencies=[Depends(require_auth)])
    def get_job_cbom(job_id: str) -> Any:
        job = store.get(job_id)
        if not job or not job.cbom_path:
            raise HTTPException(status_code=404, detail="CBOM not available for this job.")
        p = Path(job.cbom_path)
        if not p.exists():
            raise HTTPException(status_code=404, detail="CBOM file missing on disk.")
        return json.loads(p.read_text(encoding="utf-8"))

    @app.get("/api/v1/jobs/{job_id}/evidence", dependencies=[Depends(require_auth)])
    @app.get("/api/v1/scans/{job_id}/evidence", dependencies=[Depends(require_auth)])
    def get_job_evidence(job_id: str) -> Any:
        job = store.get(job_id)
        if not job or not job.evidence_path:
            raise HTTPException(status_code=404, detail="Evidence not available for this job.")
        p = Path(job.evidence_path)
        if not p.exists():
            raise HTTPException(status_code=404, detail="Evidence file missing on disk.")
        return json.loads(p.read_text(encoding="utf-8"))

    return app
