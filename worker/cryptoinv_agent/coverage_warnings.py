"""11-State 5-Slice Coverage Accounting, Structured Warning Register & Isolated Check Execution (Prompt 18).

Enforces:
- Exact 11 check states: planned, attempted, completed, failed, timed_out, unsupported,
  access_denied, excluded, not_assessed, not_applicable, not_verified.
- Rollups by 5 dimensions: scope, subnet, asset, service, and module.
- 11-field WarningRecord: warning_id, job_id, asset_id, endpoint, stage, collector,
  category, description, timestamp, retry_state, assessment_impact.
- Independent checks continue safely when another collector fails.
- Empty output is NEVER treated as a successful assessment.
"""

from __future__ import annotations

try:
    from enum import StrEnum
except ImportError:
    from enum import Enum

    class StrEnum(str, Enum):  # type: ignore[no-redef]
        pass

import hashlib
from datetime import datetime, timezone
from typing import Any, Callable

from pydantic import BaseModel, ConfigDict, Field


class CheckExecutionState(StrEnum):
    PLANNED = "planned"
    ATTEMPTED = "attempted"
    COMPLETED = "completed"
    FAILED = "failed"
    TIMED_OUT = "timed_out"
    UNSUPPORTED = "unsupported"
    ACCESS_DENIED = "access_denied"
    EXCLUDED = "excluded"
    NOT_ASSESSED = "not_assessed"
    NOT_APPLICABLE = "not_applicable"
    NOT_VERIFIED = "not_verified"


class CheckCoverageRecord(BaseModel):
    model_config = ConfigDict(extra="ignore")

    scope: str = "default"
    subnet: str = "unassigned"
    asset_id: str
    service: str = "host"
    module: str
    state: CheckExecutionState
    detail: str = ""


class ScannerWarningRecord(BaseModel):
    model_config = ConfigDict(extra="ignore")

    warning_id: str
    job_id: str
    asset_id: str
    endpoint: str
    stage: str
    collector: str
    category: str
    description: str
    timestamp: str
    retry_state: str = "not_retried"  # not_retried | retried_failed | retried_succeeded | non_retryable
    assessment_impact: str = "partial_visibility"


class CoverageAndWarningsTracker:
    """Tracks 11-state check coverage across 5 dimensions and structured 11-field warnings."""

    def __init__(self, job_id: str) -> None:
        self.job_id = job_id
        self.records: list[CheckCoverageRecord] = []
        self.warnings: list[ScannerWarningRecord] = []

    def record_check(
        self,
        *,
        scope: str,
        subnet: str,
        asset_id: str,
        service: str,
        module: str,
        state: CheckExecutionState,
        detail: str = "",
    ) -> CheckCoverageRecord:
        rec = CheckCoverageRecord(
            scope=scope,
            subnet=subnet,
            asset_id=asset_id,
            service=service,
            module=module,
            state=state,
            detail=detail,
        )
        self.records.append(rec)
        return rec

    def add_warning(
        self,
        *,
        asset_id: str,
        endpoint: str,
        stage: str,
        collector: str,
        category: str,
        description: str,
        retry_state: str = "not_retried",
        assessment_impact: str = "partial_visibility",
    ) -> ScannerWarningRecord:
        ts = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
        wid = "WRN-" + hashlib.sha256(
            f"{self.job_id}|{asset_id}|{endpoint}|{stage}|{collector}|{category}|{len(self.warnings)}".encode("utf-8")
        ).hexdigest()[:12]
        w = ScannerWarningRecord(
            warning_id=wid,
            job_id=self.job_id,
            asset_id=asset_id,
            endpoint=endpoint,
            stage=stage,
            collector=collector,
            category=category,
            description=description,
            timestamp=ts,
            retry_state=retry_state,
            assessment_impact=assessment_impact,
        )
        self.warnings.append(w)
        return w

    def run_isolated_check(
        self,
        fn: Callable[[], Any],
        *,
        scope: str,
        subnet: str,
        asset_id: str,
        service: str,
        module: str,
        stage: str = "collect",
    ) -> dict[str, Any]:
        """Run an independent check safely; exceptions or empty output never crash sibling checks or claim success."""
        self.record_check(scope=scope, subnet=subnet, asset_id=asset_id, service=service, module=module, state=CheckExecutionState.ATTEMPTED)
        try:
            output = fn()
        except PermissionError as exc:
            self.record_check(scope=scope, subnet=subnet, asset_id=asset_id, service=service, module=module, state=CheckExecutionState.ACCESS_DENIED, detail=str(exc))
            self.add_warning(asset_id=asset_id, endpoint=service, stage=stage, collector=module, category="access_denied", description=str(exc), retry_state="non_retryable", assessment_impact="check_not_executed")
            return {"ok": False, "state": CheckExecutionState.ACCESS_DENIED.value, "output": None, "error": str(exc)}
        except TimeoutError as exc:
            self.record_check(scope=scope, subnet=subnet, asset_id=asset_id, service=service, module=module, state=CheckExecutionState.TIMED_OUT, detail=str(exc))
            self.add_warning(asset_id=asset_id, endpoint=service, stage=stage, collector=module, category="timeout", description=str(exc), retry_state="retried_failed", assessment_impact="incomplete_telemetry")
            return {"ok": False, "state": CheckExecutionState.TIMED_OUT.value, "output": None, "error": str(exc)}
        except Exception as exc:
            self.record_check(scope=scope, subnet=subnet, asset_id=asset_id, service=service, module=module, state=CheckExecutionState.FAILED, detail=str(exc))
            self.add_warning(asset_id=asset_id, endpoint=service, stage=stage, collector=module, category="collector_error", description=str(exc), retry_state="not_retried", assessment_impact="collector_failed_siblings_continued")
            return {"ok": False, "state": CheckExecutionState.FAILED.value, "output": None, "error": str(exc)}

        # Critical Rule: Empty output is NEVER a successful assessment!
        is_empty = output is None or (isinstance(output, (str, bytes, list, dict, set)) and len(output) == 0)
        if is_empty:
            self.record_check(
                scope=scope, subnet=subnet, asset_id=asset_id, service=service, module=module,
                state=CheckExecutionState.NOT_VERIFIED, detail="Collector returned empty output; not treated as successful assessment.",
            )
            self.add_warning(
                asset_id=asset_id, endpoint=service, stage=stage, collector=module, category="empty_output",
                description="Collector returned empty output; empty output is not a successful assessment.",
                retry_state="not_retried", assessment_impact="unverified_endpoint",
            )
            return {"ok": False, "state": CheckExecutionState.NOT_VERIFIED.value, "output": output, "error": "empty_output"}

        self.record_check(scope=scope, subnet=subnet, asset_id=asset_id, service=service, module=module, state=CheckExecutionState.COMPLETED)
        return {"ok": True, "state": CheckExecutionState.COMPLETED.value, "output": output, "error": None}

    def summarize(self) -> dict[str, Any]:
        """Return 11-state counts rolled up across scope, subnet, asset, service, and module."""
        all_states = [s.value for s in CheckExecutionState]

        def _rollup(attr: str) -> dict[str, dict[str, int]]:
            buckets: dict[str, dict[str, int]] = {}
            for rec in self.records:
                key = str(getattr(rec, attr))
                if key not in buckets:
                    buckets[key] = {s: 0 for s in all_states}
                buckets[key][rec.state.value] += 1
            return buckets

        return {
            "job_id": self.job_id,
            "by_scope": _rollup("scope"),
            "by_subnet": _rollup("subnet"),
            "by_asset": _rollup("asset_id"),
            "by_service": _rollup("service"),
            "by_module": _rollup("module"),
            "warnings": [w.model_dump() for w in self.warnings],
            "warning_count": len(self.warnings),
        }
