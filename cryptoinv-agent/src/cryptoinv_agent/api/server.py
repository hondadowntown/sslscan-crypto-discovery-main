from __future__ import annotations

import hashlib
import hmac
import json
import threading
import time
import uuid
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from fastapi import Depends, FastAPI, Header, HTTPException, Request, status
from fastapi.responses import JSONResponse
from pydantic import BaseModel, Field

from cryptoinv_agent import __version__
from cryptoinv_agent.collectors import detect_tools
from cryptoinv_agent.config import AgentConfig
from cryptoinv_agent.engine import ProfileName, build_dry_run_plan, execute_scan
from cryptoinv_agent.scope import ExclusionSpec, LocationMeta, ScanTargetFile, TargetSpec
from .store import JobStore


class JobCreateRequest(BaseModel):
    client_id: str = Field(min_length=1)
    engagement_id: str = Field(min_length=1)
    authorisation_ref: str = Field(min_length=1)
    location: LocationMeta = Field(default_factory=LocationMeta)
    targets: list[TargetSpec] = Field(min_length=1)
    exclusions: list[ExclusionSpec] = Field(default_factory=list)
    profile: ProfileName = "full"
    dry_run: bool = False


def create_app(cfg: AgentConfig) -> FastAPI:
    app = FastAPI(title="cryptoinv-agent", version=__version__)
    store = JobStore(cfg.state_db_path)
    cancel_events: dict[str, threading.Event] = {}
    rate_buckets: dict[str, list[float]] = {}
    rate_lock = threading.Lock()

    def _verify_auth(authorization: str | None = Header(default=None)) -> str:
        if not cfg.server.auth_tokens_hashed:
            return "anonymous-loopback"
        if not authorization or not authorization.startswith("Bearer "):
            raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Missing Bearer token")
        raw_token = authorization.removeprefix("Bearer ").strip()
        digest = hashlib.sha256(raw_token.encode("utf-8")).hexdigest()
        if not any(hmac.compare_digest(digest, expected) for expected in cfg.server.auth_tokens_hashed):
            raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Invalid Bearer token")
        return digest[:12]

    @app.middleware("http")
    async def _enforce_limits(request: Request, call_next: Any) -> Any:
        content_len = request.headers.get("content-length")
        if content_len and int(content_len) > cfg.server.max_request_bytes:
            return JSONResponse(status_code=413, content={"detail": "Request payload too large"})

        client_ip = request.client.host if request.client else "unknown"
        now = time.monotonic()
        with rate_lock:
            hits = [t for t in rate_buckets.get(client_ip, []) if now - t < 60.0]
            if len(hits) >= cfg.server.rate_limit_per_minute:
                return JSONResponse(status_code=429, content={"detail": "Rate limit exceeded"})
            hits.append(now)
            rate_buckets[client_ip] = hits

        return await call_next(request)

    @app.get("/api/v1/healthz")
    def healthz() -> dict[str, str]:
        return {"status": "ok"}

    @app.get("/api/v1/version")
    def version() -> dict[str, str]:
        return {"name": "cryptoinv-agent", "version": __version__}

    @app.get("/api/v1/tools", dependencies=[Depends(_verify_auth)])
    def tools() -> dict[str, Any]:
        return {k: v.model_dump() for k, v in detect_tools(cfg.tools).items()}

    @app.post("/api/v1/jobs", status_code=status.HTTP_202_ACCEPTED, dependencies=[Depends(_verify_auth)])
    def create_job(req: JobCreateRequest) -> dict[str, Any]:
        if req.profile not in cfg.enabled_profiles:
            raise HTTPException(status_code=400, detail=f"Profile {req.profile!r} is disabled")
        target_file = ScanTargetFile(
            client_id=req.client_id,
            engagement_id=req.engagement_id,
            location=req.location,
            authorisation_ref=req.authorisation_ref,
            targets=req.targets,
            exclusions=req.exclusions,
        )
        if req.dry_run:
            plan = build_dry_run_plan(cfg, target_file, req.profile)
            return {"dry_run": True, "plan": plan.model_dump()}

        job_id = "job-" + uuid.uuid4().hex[:12]
        store.create(job_id, req.profile, req.model_dump())
        cancel_ev = threading.Event()
        cancel_events[job_id] = cancel_ev

        def _worker() -> None:
            store.update(job_id, status="running", started_at=datetime.now(timezone.utc).isoformat())
            try:
                outcome = execute_scan(cfg, target_file, req.profile, cancel_event=cancel_ev)
                store.update(
                    job_id,
                    status=outcome.status,
                    completed_at=datetime.now(timezone.utc).isoformat(),
                    run_dir=str(outcome.run_dir),
                )
            except Exception as exc:
                store.update(
                    job_id,
                    status="failed",
                    completed_at=datetime.now(timezone.utc).isoformat(),
                    error=str(exc),
                )

        threading.Thread(target=_worker, daemon=True).start()
        return {"job_id": job_id, "status": "queued"}

    @app.get("/api/v1/jobs/{job_id}", dependencies=[Depends(_verify_auth)])
    def get_job(job_id: str) -> dict[str, Any]:
        rec = store.get(job_id)
        if not rec:
            raise HTTPException(status_code=404, detail="Job not found")
        return rec.model_dump(exclude={"request_json"})

    @app.get("/api/v1/jobs/{job_id}/results", dependencies=[Depends(_verify_auth)])
    def get_job_results(job_id: str) -> dict[str, Any]:
        rec = store.get(job_id)
        if not rec:
            raise HTTPException(status_code=404, detail="Job not found")
        if not rec.run_dir:
            raise HTTPException(status_code=409, detail=f"Job is {rec.status}; results not yet written")
        manifest_path = Path(rec.run_dir) / "manifest.json"
        if not manifest_path.exists():
            raise HTTPException(status_code=404, detail="Run manifest missing")
        data: dict[str, Any] = json.loads(manifest_path.read_text(encoding="utf-8"))
        return data

    @app.delete("/api/v1/jobs/{job_id}", dependencies=[Depends(_verify_auth)])
    def cancel_job(job_id: str) -> dict[str, str]:
        rec = store.get(job_id)
        if not rec:
            raise HTTPException(status_code=404, detail="Job not found")
        if ev := cancel_events.get(job_id):
            ev.set()
        store.update(job_id, status="cancelled", completed_at=datetime.now(timezone.utc).isoformat())
        return {"job_id": job_id, "status": "cancelled"}

    return app
