"""Regenerate the remediated canonical bundle for sample scan b1b80b4200b6."""

from __future__ import annotations

import json
from pathlib import Path

from cryptoinv_agent.cbom_validator import validate_cbom_17
from cryptoinv_agent.findings import build_canonical_bundle
from cryptoinv_agent.report import render_text_report

ROOT = Path(__file__).resolve().parent.parent
FIXTURE = ROOT / "tests" / "fixtures" / "regression" / "scan-b1b80b4200b6-raw.json"
OUT_DIR = ROOT / "samples" / "RUN-b1b80b4200b6"


def main() -> int:
    raw = json.loads(FIXTURE.read_text(encoding="utf-8"))
    result = raw["result"]
    meta = (raw.get("request") or {}).get("asset_metadata") or {}

    bundle = build_canonical_bundle(
        job_id=raw["id"],
        target_scope=raw["host"],
        hosts_data=result["discovered_hosts"],
        tools=[
            {"name": "sslscan", "version": "2.1.5"},
            {"name": "openssl", "version": "3.5.9"},
        ],
        scan_timestamp=raw["completed_at"],
        scanner_id=raw.get("worker_id") or "docker-sslscan-worker",
        network_id="lan-192-168-2",
        authorisation_ref="AUTH-RENTCAR-2026",
        scan_profile="standard",
        created_at=raw.get("created_at"),
        queued_at=raw.get("created_at"),
        started_at=raw.get("started_at"),
        finished_at=raw.get("completed_at"),
        reported_duration=float(raw.get("duration_seconds") or 0),
        status=raw.get("status") or "Completed with Warnings",
        application_name=meta.get("application_name") or "RentCar",
        environment=meta.get("environment") or "Development",
        hosting_type=meta.get("hosting_type") or "On-premises",
    )

    errs = validate_cbom_17(bundle["cbom"])
    if errs:
        raise RuntimeError(f"CBOM validation failed: {errs}")

    OUT_DIR.mkdir(parents=True, exist_ok=True)
    (OUT_DIR / "cbom-b1b80b4200b6-1.7.json").write_text(json.dumps(bundle["cbom"], indent=2) + "\n", encoding="utf-8")
    (OUT_DIR / "coverage.json").write_text(json.dumps(bundle["coverage"], indent=2) + "\n", encoding="utf-8")
    (OUT_DIR / "findings.json").write_text(json.dumps(bundle["findings"], indent=2) + "\n", encoding="utf-8")
    (OUT_DIR / "manifest.json").write_text(json.dumps(bundle["manifest"], indent=2) + "\n", encoding="utf-8")
    (OUT_DIR / "diagnostics.json").write_text(json.dumps(bundle["diagnostics"], indent=2) + "\n", encoding="utf-8")
    (OUT_DIR / "observations.json").write_text(json.dumps(bundle["observations"], indent=2) + "\n", encoding="utf-8")
    (OUT_DIR / "ScanReport.txt").write_text(render_text_report(bundle), encoding="utf-8")
    print(json.dumps(bundle["manifest"]["counts"], indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
