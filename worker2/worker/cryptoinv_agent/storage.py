"""SQLite (WAL) job state persistence for cryptoinv-agent."""

from __future__ import annotations

import json
import sqlite3
import threading
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from .models import AssetInput, JobRecord, JobStatus, OutputSink


def utc_now() -> str:
    return datetime.now(timezone.utc).isoformat()


class SQLiteJobStore:
    def __init__(self, db_path: Path) -> None:
        self.db_path = db_path
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        self._lock = threading.Lock()
        self._init_db()

    def _connect(self) -> sqlite3.Connection:
        conn = sqlite3.connect(str(self.db_path), timeout=30.0, check_same_thread=False)
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA journal_mode=WAL;")
        conn.execute("PRAGMA synchronous=NORMAL;")
        return conn

    def _init_db(self) -> None:
        with self._lock, self._connect() as conn:
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS jobs (
                    job_id TEXT PRIMARY KEY,
                    status TEXT NOT NULL,
                    created_at TEXT NOT NULL,
                    started_at TEXT,
                    completed_at TEXT,
                    sink TEXT NOT NULL,
                    sink_url TEXT NOT NULL DEFAULT '',
                    output_dir TEXT NOT NULL DEFAULT '',
                    total_assets INTEGER NOT NULL DEFAULT 0,
                    live_assets INTEGER NOT NULL DEFAULT 0,
                    scanned_assets INTEGER NOT NULL DEFAULT 0,
                    failed_assets INTEGER NOT NULL DEFAULT 0,
                    delivery_status TEXT,
                    delivery_error TEXT,
                    cbom_path TEXT,
                    evidence_path TEXT,
                    assets_json TEXT NOT NULL,
                    summary_json TEXT
                )
                """
            )
            conn.commit()

    def create(
        self,
        job_id: str,
        assets: list[AssetInput],
        sink: OutputSink,
        sink_url: str,
        output_dir: str,
    ) -> JobRecord:
        now = utc_now()
        assets_json = json.dumps([a.model_dump() for a in assets])
        with self._lock, self._connect() as conn:
            conn.execute(
                """
                INSERT INTO jobs (
                    job_id, status, created_at, sink, sink_url, output_dir,
                    total_assets, assets_json
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (job_id, JobStatus.QUEUED.value, now, sink.value, sink_url, output_dir, len(assets), assets_json),
            )
            conn.commit()
        rec = self.get(job_id)
        assert rec is not None
        return rec

    def update(self, job_id: str, **fields: Any) -> None:
        if not fields:
            return
        cols = ", ".join(f"{k} = ?" for k in fields)
        vals = list(fields.values()) + [job_id]
        with self._lock, self._connect() as conn:
            conn.execute(f"UPDATE jobs SET {cols} WHERE job_id = ?", vals)
            conn.commit()

    def get(self, job_id: str) -> JobRecord | None:
        with self._lock, self._connect() as conn:
            row = conn.execute("SELECT * FROM jobs WHERE job_id = ?", (job_id,)).fetchone()
            return self._row_to_model(row) if row else None

    def list_recent(self, limit: int = 50) -> list[JobRecord]:
        with self._lock, self._connect() as conn:
            rows = conn.execute("SELECT * FROM jobs ORDER BY created_at DESC LIMIT ?", (limit,)).fetchall()
            return [self._row_to_model(r) for r in rows]

    @staticmethod
    def _row_to_model(row: sqlite3.Row) -> JobRecord:
        d = dict(row)
        raw_assets = json.loads(d.pop("assets_json") or "[]")
        raw_summary = d.pop("summary_json")
        return JobRecord(
            **d,
            assets=[AssetInput.model_validate(a) for a in raw_assets],
            summary=json.loads(raw_summary) if raw_summary else None,
        )
