from __future__ import annotations

import json
import sqlite3
from datetime import datetime, timezone
from pathlib import Path
from typing import Literal

from pydantic import BaseModel

JobStatus = Literal["queued", "running", "succeeded", "partial", "failed", "cancelled"]


class JobRecord(BaseModel):
    job_id: str
    status: JobStatus
    profile: str
    created_at: str
    started_at: str | None = None
    completed_at: str | None = None
    run_dir: str | None = None
    error: str | None = None
    request_json: str


class JobStore:
    def __init__(self, db_path: str | Path) -> None:
        self._db_path = Path(db_path)
        self._db_path.parent.mkdir(parents=True, exist_ok=True)
        self._init_db()

    def _connect(self) -> sqlite3.Connection:
        conn = sqlite3.connect(str(self._db_path), timeout=15.0)
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA journal_mode=WAL;")
        return conn

    def _init_db(self) -> None:
        with self._connect() as conn:
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS jobs (
                    job_id TEXT PRIMARY KEY,
                    status TEXT NOT NULL,
                    profile TEXT NOT NULL,
                    created_at TEXT NOT NULL,
                    started_at TEXT NULL,
                    completed_at TEXT NULL,
                    run_dir TEXT NULL,
                    error TEXT NULL,
                    request_json TEXT NOT NULL
                )
                """
            )

    def create(self, job_id: str, profile: str, request_payload: dict[str, object]) -> JobRecord:
        now = datetime.now(timezone.utc).isoformat()
        rec = JobRecord(
            job_id=job_id,
            status="queued",
            profile=profile,
            created_at=now,
            request_json=json.dumps(request_payload),
        )
        with self._connect() as conn:
            conn.execute(
                "INSERT INTO jobs (job_id, status, profile, created_at, request_json) VALUES (?, ?, ?, ?, ?)",
                (rec.job_id, rec.status, rec.profile, rec.created_at, rec.request_json),
            )
        return rec

    def update(
        self,
        job_id: str,
        *,
        status: JobStatus,
        started_at: str | None = None,
        completed_at: str | None = None,
        run_dir: str | None = None,
        error: str | None = None,
    ) -> None:
        with self._connect() as conn:
            conn.execute(
                """
                UPDATE jobs
                SET status = ?,
                    started_at = COALESCE(?, started_at),
                    completed_at = COALESCE(?, completed_at),
                    run_dir = COALESCE(?, run_dir),
                    error = COALESCE(?, error)
                WHERE job_id = ?
                """,
                (status, started_at, completed_at, run_dir, error, job_id),
            )

    def get(self, job_id: str) -> JobRecord | None:
        with self._connect() as conn:
            row = conn.execute("SELECT * FROM jobs WHERE job_id = ?", (job_id,)).fetchone()
            if not row:
                return None
            return JobRecord(**dict(row))
