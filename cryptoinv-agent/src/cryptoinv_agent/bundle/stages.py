from __future__ import annotations

import json
import uuid
from datetime import datetime, timezone
from pathlib import Path
from typing import Any


class StageRecorder:
    """Writes atomic stage JSON files (01..09) and append-only events.ndjson."""

    def __init__(self, run_dir: Path, job_id: str, run_id: str) -> None:
        self.stages_dir = run_dir / "stages"
        self.stages_dir.mkdir(parents=True, exist_ok=True)
        self.events_file = self.stages_dir / "events.ndjson"
        self.job_id = job_id
        self.run_id = run_id

    def write_stage(self, filename: str, stage: str, payload: dict[str, Any]) -> Path:
        target = self.stages_dir / filename
        tmp = self.stages_dir / f".{filename}.tmp"
        envelope = {
            "schema_version": 1,
            "job_id": self.job_id,
            "run_id": self.run_id,
            "stage": stage,
            "generated_at": datetime.now(timezone.utc).isoformat(),
            **payload,
        }
        tmp.write_text(json.dumps(envelope, indent=2), encoding="utf-8")
        tmp.replace(target)
        return target

    def emit_event(
        self,
        stage: str,
        event_type: str,
        *,
        source_asset_id: str | None = None,
        endpoint: dict[str, Any] | None = None,
        status: str = "ok",
        details: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        evt = {
            "event_id": str(uuid.uuid4()),
            "job_id": self.job_id,
            "run_id": self.run_id,
            "stage": stage,
            "type": event_type,
            "timestamp": datetime.now(timezone.utc).isoformat(),
            "source_asset_id": source_asset_id,
            "endpoint": endpoint,
            "status": status,
            "details": details or {},
        }
        with self.events_file.open("a", encoding="utf-8") as f:
            f.write(json.dumps(evt) + "\n")
        return evt
