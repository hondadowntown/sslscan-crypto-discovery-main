from __future__ import annotations

import secrets
import uuid
from datetime import datetime, timedelta, timezone
from typing import Any

from fastapi import APIRouter, Depends, Header, HTTPException
from pydantic import BaseModel, Field
from sqlalchemy.orm import Session

from app.api.deps import AuthContext, get_current_scanner, require_permission
from app.core.security import hash_machine_token
from app.db.models import (
    AuditLog,
    CBOMDocument,
    CryptographicAsset,
    InfrastructureAsset,
    IngestionReceipt,
    MigrationTask,
    ScanJob,
    Scanner,
)
from app.db.session import get_db
from app.services.quantum_rules import classify_quantum_algorithm

router = APIRouter(tags=["scanner-integration"])


class ScannerEnrollmentCreate(BaseModel):
    name: str
    hosting_platform: str = "On-premises"
    location: str | None = None
    max_concurrent_jobs: int = 4


class ScannerRegisterRequest(BaseModel):
    enrollment_token: str
    name: str
    version: str = "2.0.0"
    capabilities: dict[str, Any] = Field(default_factory=dict)


class ScannerTokenRequest(BaseModel):
    scanner_id: str
    secret: str


class HeartbeatRequest(BaseModel):
    status: str = "Online"
    active_jobs: int = 0
    free_slots: int = 1
    tool_versions: dict[str, str] = Field(default_factory=dict)


class BatchAssetsRequest(BaseModel):
    assets: list[dict[str, Any]] = Field(max_length=200)


class BatchCryptoRequest(BaseModel):
    items: list[dict[str, Any]] = Field(max_length=200)


class CbomUploadRequest(BaseModel):
    spec_version: str = "1.7"
    document: dict[str, Any]


@router.post("/scanners/enrollment-token", status_code=201)
def issue_enrollment_token(
    req: ScannerEnrollmentCreate,
    ctx: AuthContext = Depends(require_permission("scanners:manage")),
    db: Session = Depends(get_db),
) -> dict[str, object]:
    raw_token = "enr-" + secrets.token_urlsafe(24)
    scanner = Scanner(
        organization_id=ctx.organization_id,
        name=req.name,
        hosting_platform=req.hosting_platform,
        location=req.location,
        max_concurrent_jobs=req.max_concurrent_jobs,
        enrollment_token_hash=hash_machine_token(raw_token),
        status="Pending Registration",
    )
    db.add(scanner)
    db.commit()
    return {"scanner_id": scanner.id, "enrollment_token": raw_token, "status": scanner.status}


@router.post("/scanners/register")
def register_scanner(req: ScannerRegisterRequest, db: Session = Depends(get_db)) -> dict[str, object]:
    digest = hash_machine_token(req.enrollment_token)
    scanner = db.query(Scanner).filter(Scanner.enrollment_token_hash == digest).first()
    if not scanner:
        raise HTTPException(status_code=401, detail="Invalid or already-used enrollment token")

    machine_secret = "scn-" + secrets.token_urlsafe(32)
    scanner.enrollment_token_hash = None  # single-use
    scanner.access_token_hash = hash_machine_token(machine_secret)
    scanner.version = req.version
    scanner.capabilities_json = req.capabilities
    scanner.status = "Online"
    scanner.last_heartbeat = datetime.now(timezone.utc)
    db.commit()
    return {"scanner_id": scanner.id, "access_token": machine_secret, "status": scanner.status}


@router.post("/scanners/heartbeat")
def scanner_heartbeat(
    req: HeartbeatRequest,
    scanner: Scanner = Depends(get_current_scanner),
    db: Session = Depends(get_db),
) -> dict[str, object]:
    scanner.status = req.status
    scanner.last_heartbeat = datetime.now(timezone.utc)
    db.commit()
    return {"ok": True, "heartbeat_interval_sec": 30}


@router.get("/scanners/me/config")
def scanner_config(scanner: Scanner = Depends(get_current_scanner)) -> dict[str, object]:
    return {
        "scanner_id": scanner.id,
        "organization_id": scanner.organization_id,
        "authorized_scope_ids": scanner.authorized_scope_ids_json,
        "max_concurrent_jobs": scanner.max_concurrent_jobs,
    }


@router.post("/scanner/jobs/claim")
def claim_job(
    scanner: Scanner = Depends(get_current_scanner),
    db: Session = Depends(get_db),
) -> dict[str, object]:
    job = (
        db.query(ScanJob)
        .filter(
            ScanJob.organization_id == scanner.organization_id,
            ScanJob.status == "queued",
            ScanJob.authorization_approved.is_(True),
        )
        .order_by(ScanJob.created_at.asc())
        .first()
    )
    if not job:
        return {"job": None}

    attempt_id = f"att-{uuid.uuid4().hex[:10]}"
    lease_id = f"lease-{uuid.uuid4().hex[:10]}"
    expires = datetime.now(timezone.utc) + timedelta(minutes=15)
    job.scanner_id = scanner.id
    job.status = "assigned"
    job.attempt_id = attempt_id
    job.lease_id = lease_id
    job.lease_expires_at = expires
    db.commit()
    return {
        "job": {
            "job_id": job.id,
            "attempt_id": attempt_id,
            "lease_id": lease_id,
            "lease_expires_at": expires.isoformat(),
            "profile_type": job.profile_type,
            "scope": job.scope_snapshot_json,
        }
    }


@router.post("/scanner/jobs/{job_id}/lease/renew")
def renew_lease(
    job_id: str,
    scanner: Scanner = Depends(get_current_scanner),
    db: Session = Depends(get_db),
) -> dict[str, object]:
    job = db.query(ScanJob).filter(ScanJob.id == job_id, ScanJob.organization_id == scanner.organization_id).first()
    if not job or job.scanner_id != scanner.id:
        raise HTTPException(status_code=404, detail="Job not assigned to this scanner")
    job.lease_expires_at = datetime.now(timezone.utc) + timedelta(minutes=15)
    db.commit()
    return {"job_id": job.id, "lease_id": job.lease_id, "lease_expires_at": job.lease_expires_at.isoformat()}


@router.post("/scanner/jobs/{job_id}/assets")
def ingest_assets(
    job_id: str,
    req: BatchAssetsRequest,
    idempotency_key: str = Header(..., alias="Idempotency-Key"),
    scanner: Scanner = Depends(get_current_scanner),
    db: Session = Depends(get_db),
) -> dict[str, object]:
    job = db.query(ScanJob).filter(ScanJob.id == job_id, ScanJob.organization_id == scanner.organization_id).first()
    if not job or job.scanner_id != scanner.id:
        raise HTTPException(status_code=403, detail="Unauthorized job submission")

    existing = db.query(IngestionReceipt).filter(IngestionReceipt.job_id == job_id, IngestionReceipt.idempotency_key == idempotency_key).first()
    if existing:
        return {"upload_ack": existing.id, "deduplicated": True}

    for item in req.assets:
        net_id = str(item.get("network_id") or "default-net")
        target_id = str(item.get("target_identifier") or item.get("ip_address") or item.get("hostname"))
        asset = (
            db.query(InfrastructureAsset)
            .filter(
                InfrastructureAsset.organization_id == scanner.organization_id,
                InfrastructureAsset.network_id == net_id,
                InfrastructureAsset.target_identifier == target_id,
            )
            .first()
        )
        if not asset:
            asset = InfrastructureAsset(
                organization_id=scanner.organization_id,
                scope_id=str(item.get("scope_id") or ""),
                network_id=net_id,
                target_identifier=target_id,
            )
            db.add(asset)
        asset.ip_address = item.get("ip_address")
        asset.hostname = item.get("hostname")
        asset.asset_type = str(item.get("asset_type") or "auto-detect")
        asset.reachability = str(item.get("reachability") or "discovered")
        asset.last_observed_at = datetime.now(timezone.utc)

    receipt = IngestionReceipt(job_id=job_id, idempotency_key=idempotency_key, dataset="assets")
    db.add(receipt)
    db.commit()
    return {"upload_ack": receipt.id, "count": len(req.assets)}


@router.post("/scanner/jobs/{job_id}/cryptographic-assets")
def ingest_crypto_assets(
    job_id: str,
    req: BatchCryptoRequest,
    idempotency_key: str = Header(..., alias="Idempotency-Key"),
    scanner: Scanner = Depends(get_current_scanner),
    db: Session = Depends(get_db),
) -> dict[str, object]:
    job = db.query(ScanJob).filter(ScanJob.id == job_id, ScanJob.organization_id == scanner.organization_id).first()
    if not job or job.scanner_id != scanner.id:
        raise HTTPException(status_code=403, detail="Unauthorized job submission")

    existing = db.query(IngestionReceipt).filter(IngestionReceipt.job_id == job_id, IngestionReceipt.idempotency_key == idempotency_key).first()
    if existing:
        return {"upload_ack": existing.id, "deduplicated": True}

    for item in req.items:
        alg = str(item.get("algorithm") or "Unknown")
        q_class, pqc_ok, target_mech = classify_quantum_algorithm(alg)
        ca = CryptographicAsset(
            organization_id=scanner.organization_id,
            job_id=job.id,
            endpoint=str(item.get("endpoint") or "unknown"),
            port=int(item.get("port") or 443),
            protocol=str(item.get("protocol") or "tls"),
            purpose=str(item.get("purpose") or "in_transit"),
            algorithm=alg,
            key_length=item.get("key_length"),
            claim_type=str(item.get("claim_type") or "advertised"),
            quantum_classification=q_class,
            pqc_supported=pqc_ok,
            evidence_ref=item.get("evidence_ref"),
        )
        db.add(ca)
        if q_class == "Quantum vulnerable" and target_mech:
            db.add(MigrationTask(
                organization_id=scanner.organization_id,
                application_id=job.application_id,
                current_algorithm=alg,
                target_mechanism=target_mech,
                priority="P1",
            ))

    receipt = IngestionReceipt(job_id=job_id, idempotency_key=idempotency_key, dataset="cryptographic-assets")
    db.add(receipt)
    db.commit()
    return {"upload_ack": receipt.id, "count": len(req.items)}


@router.post("/scanner/jobs/{job_id}/cbom")
def ingest_cbom(
    job_id: str,
    req: CbomUploadRequest,
    scanner: Scanner = Depends(get_current_scanner),
    db: Session = Depends(get_db),
) -> dict[str, object]:
    job = db.query(ScanJob).filter(ScanJob.id == job_id, ScanJob.organization_id == scanner.organization_id).first()
    if not job or job.scanner_id != scanner.id:
        raise HTTPException(status_code=403, detail="Unauthorized job submission")

    is_valid = req.document.get("bomFormat") == "CycloneDX" and req.document.get("specVersion") == "1.7"
    doc = CBOMDocument(
        organization_id=scanner.organization_id,
        job_id=job.id,
        spec_version=req.spec_version,
        valid=is_valid,
        quarantined=not is_valid,
        document_json=req.document,
    )
    db.add(doc)
    db.commit()
    return {"cbom_id": doc.id, "valid": doc.valid, "quarantined": doc.quarantined}


@router.post("/scanner/jobs/{job_id}/complete")
def complete_job(
    job_id: str,
    scanner: Scanner = Depends(get_current_scanner),
    db: Session = Depends(get_db),
) -> dict[str, object]:
    job = db.query(ScanJob).filter(ScanJob.id == job_id, ScanJob.organization_id == scanner.organization_id).first()
    if not job or job.scanner_id != scanner.id:
        raise HTTPException(status_code=403, detail="Unauthorized job completion")
    job.status = "completed"
    job.stage = "completed"
    job.completed_at = datetime.now(timezone.utc)
    db.add(AuditLog(organization_id=scanner.organization_id, actor_id=scanner.id, action="scan_job.complete", subject=job.id))
    db.commit()
    return {"job_id": job.id, "status": job.status}
