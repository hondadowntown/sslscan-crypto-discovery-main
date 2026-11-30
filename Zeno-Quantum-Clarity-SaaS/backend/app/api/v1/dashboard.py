from __future__ import annotations

import csv
import io

from fastapi import APIRouter, Depends
from fastapi.responses import StreamingResponse
from sqlalchemy.orm import Session

from app.api.deps import AuthContext, require_permission
from app.core.security import sanitize_csv_cell
from app.db.models import (
    Application,
    AuditLog,
    CBOMDocument,
    CryptographicAsset,
    InfrastructureAsset,
    MigrationTask,
    ScanJob,
    Scanner,
)
from app.db.session import get_db

router = APIRouter(tags=["dashboard-and-reports"])


@router.get("/dashboard/executive")
def executive_dashboard(
    ctx: AuthContext = Depends(require_permission("findings:read")),
    db: Session = Depends(get_db),
) -> dict[str, object]:
    org_id = ctx.organization_id
    apps_count = db.query(Application).filter(Application.organization_id == org_id).count()
    assets_count = db.query(InfrastructureAsset).filter(InfrastructureAsset.organization_id == org_id).count()
    scanners_online = db.query(Scanner).filter(Scanner.organization_id == org_id, Scanner.status == "Online").count()
    jobs_total = db.query(ScanJob).filter(ScanJob.organization_id == org_id).count()

    crypto_rows = db.query(CryptographicAsset).filter(CryptographicAsset.organization_id == org_id).all()
    vuln_count = sum(1 for c in crypto_rows if c.quantum_classification == "Quantum vulnerable")
    pqc_count = sum(1 for c in crypto_rows if c.pqc_supported)
    open_tasks = db.query(MigrationTask).filter(MigrationTask.organization_id == org_id, MigrationTask.status == "open").count()

    return {
        "applications": apps_count,
        "infrastructure_assets": assets_count,
        "scanners_online": scanners_online,
        "scan_jobs": jobs_total,
        "crypto_implementations": len(crypto_rows),
        "quantum_vulnerable": vuln_count,
        "pqc_or_hybrid": pqc_count,
        "open_migration_tasks": open_tasks,
    }


@router.get("/cryptographic-assets")
def list_crypto_assets(
    ctx: AuthContext = Depends(require_permission("findings:read")),
    db: Session = Depends(get_db),
) -> list[dict[str, object]]:
    rows = db.query(CryptographicAsset).filter(CryptographicAsset.organization_id == ctx.organization_id).all()
    return [
        {
            "id": r.id,
            "endpoint": r.endpoint,
            "port": r.port,
            "protocol": r.protocol,
            "algorithm": r.algorithm,
            "key_length": r.key_length,
            "claim_type": r.claim_type,
            "quantum_classification": r.quantum_classification,
            "pqc_supported": r.pqc_supported,
        }
        for r in rows
    ]


@router.get("/migration-roadmap")
def list_migration_tasks(
    ctx: AuthContext = Depends(require_permission("findings:read")),
    db: Session = Depends(get_db),
) -> list[dict[str, object]]:
    rows = db.query(MigrationTask).filter(MigrationTask.organization_id == ctx.organization_id).all()
    return [
        {
            "id": t.id,
            "current_algorithm": t.current_algorithm,
            "target_mechanism": t.target_mechanism,
            "priority": t.priority,
            "phase": t.phase,
            "status": t.status,
        }
        for t in rows
    ]


@router.get("/cboms")
def list_cboms(
    ctx: AuthContext = Depends(require_permission("findings:read")),
    db: Session = Depends(get_db),
) -> list[dict[str, object]]:
    rows = db.query(CBOMDocument).filter(CBOMDocument.organization_id == ctx.organization_id).all()
    return [{"id": c.id, "job_id": c.job_id, "spec_version": c.spec_version, "valid": c.valid, "quarantined": c.quarantined} for c in rows]


@router.get("/audit-logs")
def list_audit_logs(
    ctx: AuthContext = Depends(require_permission("audit:read")),
    db: Session = Depends(get_db),
) -> list[dict[str, object]]:
    rows = db.query(AuditLog).filter(AuditLog.organization_id == ctx.organization_id).order_by(AuditLog.created_at.desc()).limit(100).all()
    return [{"id": a.id, "actor_id": a.actor_id, "action": a.action, "subject": a.subject, "created_at": a.created_at.isoformat()} for a in rows]


@router.get("/reports/cbom.csv")
def export_cbom_csv(
    ctx: AuthContext = Depends(require_permission("reports:export")),
    db: Session = Depends(get_db),
) -> StreamingResponse:
    rows = db.query(CryptographicAsset).filter(CryptographicAsset.organization_id == ctx.organization_id).all()
    buf = io.StringIO()
    writer = csv.writer(buf)
    writer.writerow(["ID", "Endpoint", "Port", "Protocol", "Algorithm", "Claim Type", "Quantum Classification", "PQC"])
    for r in rows:
        writer.writerow([
            sanitize_csv_cell(r.id),
            sanitize_csv_cell(r.endpoint),
            r.port,
            sanitize_csv_cell(r.protocol),
            sanitize_csv_cell(r.algorithm),
            sanitize_csv_cell(r.claim_type),
            sanitize_csv_cell(r.quantum_classification),
            r.pqc_supported,
        ])
    buf.seek(0)
    return StreamingResponse(iter([buf.getvalue()]), media_type="text/csv", headers={"Content-Disposition": "attachment; filename=zeno-cbom.csv"})
