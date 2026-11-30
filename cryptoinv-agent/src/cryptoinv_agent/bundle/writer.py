from __future__ import annotations

import hashlib
import json
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Literal

from pydantic import BaseModel, Field

from cryptoinv_agent.collectors.runner import redact_text
from cryptoinv_agent.parsers.models import Observation

RunStatus = Literal["succeeded", "partial", "failed", "cancelled"]
CheckOutcome = Literal["completed", "skipped", "failed", "unsupported", "out_of_scope", "not_live", "cancelled"]


class CoverageEntry(BaseModel):
    source_asset_id: str
    target: str
    check: str
    outcome: CheckOutcome
    detail: str = ""


class TargetRunStatus(BaseModel):
    source_asset_id: str
    target: str
    status: Literal["succeeded", "partial", "failed", "not_live", "out_of_scope", "excluded", "cancelled"]
    cbom_file: str | None = None


class RunManifest(BaseModel):
    run_id: str
    schema_version: int = 1
    client_id: str
    engagement_id: str
    authorisation_ref: str
    profile: str
    status: RunStatus
    started_at: str
    completed_at: str
    tool_versions: dict[str, str | None] = Field(default_factory=dict)
    targets: list[TargetRunStatus] = Field(default_factory=list)
    file_hashes: dict[str, str] = Field(default_factory=dict)
    bundle_sha256: str = ""
    sinks: list[dict[str, Any]] = Field(default_factory=list)


def _sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


def _next_run_dir(runs_root: Path) -> tuple[str, Path]:
    runs_root.mkdir(parents=True, exist_ok=True)
    date_part = datetime.now(timezone.utc).strftime("%Y%m%d")
    prefix = f"RUN-{date_part}-"
    existing = sorted(p.name for p in runs_root.iterdir() if p.is_dir() and p.name.startswith(prefix))
    seq = 1
    if existing:
        try:
            seq = int(existing[-1].split("-")[-1]) + 1
        except ValueError:
            seq = len(existing) + 1
    run_id = f"{prefix}{seq:04d}"
    run_dir = runs_root / run_id
    run_dir.mkdir(parents=True, exist_ok=True)
    return run_id, run_dir


def write_run_bundle(
    runs_root: Path,
    *,
    client_id: str,
    engagement_id: str,
    authorisation_ref: str,
    profile: str,
    status: RunStatus,
    started_at: str,
    tool_versions: dict[str, str | None],
    target_statuses: list[TargetRunStatus],
    target_cboms: dict[str, dict[str, Any]],
    combined_cbom: dict[str, Any] | None,
    observations: list[Observation],
    coverage: list[CoverageEntry],
    evidence_files: dict[str, str],
    log_lines: list[str],
    redaction_patterns: list[str],
) -> tuple[Path, RunManifest]:
    run_id, run_dir = _next_run_dir(runs_root)
    (run_dir / "cbom").mkdir(exist_ok=True)
    (run_dir / "evidence").mkdir(exist_ok=True)
    (run_dir / "context").mkdir(exist_ok=True)
    (run_dir / "logs").mkdir(exist_ok=True)

    for label, bom in target_cboms.items():
        safe_label = "".join(c if c.isalnum() or c in "-_." else "_" for c in label)
        (run_dir / "cbom" / f"{safe_label}.cdx.json").write_text(json.dumps(bom, indent=2), encoding="utf-8")

    if combined_cbom is not None:
        (run_dir / "cbom" / "run.cdx.json").write_text(json.dumps(combined_cbom, indent=2), encoding="utf-8")

    for rel_name, content in evidence_files.items():
        safe_name = Path(rel_name).name
        (run_dir / "evidence" / safe_name).write_text(redact_text(content, redaction_patterns), encoding="utf-8")

    (run_dir / "context" / "observations.json").write_text(
        json.dumps([o.model_dump() for o in observations], indent=2),
        encoding="utf-8",
    )
    (run_dir / "context" / "coverage.json").write_text(
        json.dumps([c.model_dump() for c in coverage], indent=2),
        encoding="utf-8",
    )
    (run_dir / "logs" / "redacted-run.log").write_text(
        redact_text("\n".join(log_lines) + "\n", redaction_patterns),
        encoding="utf-8",
    )

    file_hashes: dict[str, str] = {}
    checksum_lines: list[str] = []
    for p in sorted(run_dir.rglob("*")):
        if p.is_file():
            rel = p.relative_to(run_dir).as_posix()
            digest = _sha256_file(p)
            file_hashes[rel] = digest
            checksum_lines.append(f"{digest}  {rel}")

    (run_dir / "checksums.sha256").write_text("\n".join(checksum_lines) + "\n", encoding="utf-8")
    bundle_sha256 = hashlib.sha256("\n".join(checksum_lines).encode("utf-8")).hexdigest()

    manifest = RunManifest(
        run_id=run_id,
        client_id=client_id,
        engagement_id=engagement_id,
        authorisation_ref=authorisation_ref,
        profile=profile,
        status=status,
        started_at=started_at,
        completed_at=datetime.now(timezone.utc).isoformat(),
        tool_versions=tool_versions,
        targets=target_statuses,
        file_hashes=file_hashes,
        bundle_sha256=bundle_sha256,
    )
    (run_dir / "manifest.json").write_text(manifest.model_dump_json(indent=2), encoding="utf-8")
    return run_dir, manifest
