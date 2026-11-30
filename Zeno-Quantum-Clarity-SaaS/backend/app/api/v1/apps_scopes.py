from __future__ import annotations

import ipaddress
import uuid
from datetime import datetime, timezone

from fastapi import APIRouter, Depends, HTTPException
from pydantic import BaseModel, Field, field_validator
from sqlalchemy.orm import Session

from app.api.deps import AuthContext, require_permission
from app.db.models import (
    Application,
    ApplicationEnvironment,
    AuditLog,
    InfrastructureScope,
    ScanJob,
)
from app.db.session import get_db

router = APIRouter(tags=["applications-and-scopes"])


class ApplicationCreate(BaseModel):
    name: str = Field(min_length=1, max_length=200)
    identifier: str | None = None
    description: str | None = None
    business_owner: str | None = None
    technical_owner: str | None = None
    department: str | None = None
    url: str | None = None
    criticality: str = "Unknown"
    data_classification: str = "Unknown"
    confidentiality_period: str = "Unknown"


class EnvironmentCreate(BaseModel):
    application_id: str
    name: str = Field(min_length=1, max_length=100)
    deployment_model: str = Field(pattern="^(On-premises|Cloud|Hybrid)$")


class ScopeCreate(BaseModel):
    environment_id: str
    hosting_platform: str
    custom_provider_name: str | None = None
    location: str | None = None
    account_or_tenancy_id: str | None = None
    network_id: str | None = None
    discovery_method: str = Field(default="individual", pattern="^(individual|subnet|combined)$")
    subnets: list[str] = Field(default_factory=list)
    individual_assets: list[dict[str, object]] = Field(default_factory=list)
    exclusions: list[str] = Field(default_factory=list)
    assigned_scanner_id: str | None = None

    @field_validator("subnets")
    @classmethod
    def _validate_subnets(cls, value: list[str]) -> list[str]:
        for cidr in value:
            net = ipaddress.ip_network(cidr, strict=False)
            if net.version == 4 and net.num_addresses > 65536:
                raise ValueError(f"IPv4 subnet {cidr} exceeds 65,536-address bound")
            if net.version == 6 and net.prefixlen < 112:
                raise ValueError(f"IPv6 subnet {cidr} too large; use bounded ranges (/112 or smaller)")
        return value


class ScanJobCreate(BaseModel):
    application_id: str
    environment_id: str
    scanner_id: str | None = None
    profile_type: str = "standard_cryptographic_discovery"
    approve_immediately: bool = False
    approval_reference: str | None = None


@router.get("/applications")
def list_applications(
    ctx: AuthContext = Depends(require_permission("apps:read")),
    db: Session = Depends(get_db),
) -> list[dict[str, object]]:
    rows = db.query(Application).filter(Application.organization_id == ctx.organization_id, Application.archived.is_(False)).all()
    return [
        {
            "id": a.id,
            "name": a.name,
            "criticality": a.criticality,
            "data_classification": a.data_classification,
            "confidentiality_period": a.confidentiality_period,
            "business_owner": a.business_owner,
        }
        for a in rows
    ]


@router.post("/applications", status_code=201)
def create_application(
    req: ApplicationCreate,
    ctx: AuthContext = Depends(require_permission("apps:write")),
    db: Session = Depends(get_db),
) -> dict[str, object]:
    app_obj = Application(organization_id=ctx.organization_id, **req.model_dump())
    db.add(app_obj)
    db.add(AuditLog(organization_id=ctx.organization_id, actor_id=ctx.user_id, action="application.create", subject=req.name))
    db.commit()
    return {"id": app_obj.id, "name": app_obj.name, "organization_id": ctx.organization_id}


@router.post("/environments", status_code=201)
def create_environment(
    req: EnvironmentCreate,
    ctx: AuthContext = Depends(require_permission("apps:write")),
    db: Session = Depends(get_db),
) -> dict[str, object]:
    app_obj = db.query(Application).filter(Application.id == req.application_id, Application.organization_id == ctx.organization_id).first()
    if not app_obj:
        raise HTTPException(status_code=404, detail="Application not found in tenant")
    env = ApplicationEnvironment(organization_id=ctx.organization_id, application_id=app_obj.id, name=req.name, deployment_model=req.deployment_model)
    db.add(env)
    db.commit()
    return {"id": env.id, "name": env.name, "deployment_model": env.deployment_model}


@router.post("/scopes", status_code=201)
def create_scope(
    req: ScopeCreate,
    ctx: AuthContext = Depends(require_permission("scopes:write")),
    db: Session = Depends(get_db),
) -> dict[str, object]:
    env = db.query(ApplicationEnvironment).filter(ApplicationEnvironment.id == req.environment_id, ApplicationEnvironment.organization_id == ctx.organization_id).first()
    if not env:
        raise HTTPException(status_code=404, detail="Environment not found in tenant")
    if req.hosting_platform in ("Local KSA Cloud", "Private Cloud", "Other Cloud Provider") and not req.custom_provider_name:
        raise HTTPException(status_code=400, detail="custom_provider_name is required for this hosting platform")
    net_id = req.network_id or f"NET-{uuid.uuid4().hex[:8].upper()}"
    scope = InfrastructureScope(
        organization_id=ctx.organization_id,
        environment_id=env.id,
        hosting_platform=req.hosting_platform,
        custom_provider_name=req.custom_provider_name,
        location=req.location,
        account_or_tenancy_id=req.account_or_tenancy_id,
        network_id=net_id,
        discovery_method=req.discovery_method,
        subnets_json=req.subnets,
        individual_assets_json=req.individual_assets,
        exclusions_json=req.exclusions,
        assigned_scanner_id=req.assigned_scanner_id,
    )
    db.add(scope)
    db.commit()
    return {"id": scope.id, "network_id": scope.network_id, "scope_version": scope.scope_version}


@router.post("/scan-jobs", status_code=201)
def create_scan_job(
    req: ScanJobCreate,
    ctx: AuthContext = Depends(require_permission("scans:create")),
    db: Session = Depends(get_db),
) -> dict[str, object]:
    env = db.query(ApplicationEnvironment).filter(
        ApplicationEnvironment.id == req.environment_id,
        ApplicationEnvironment.application_id == req.application_id,
        ApplicationEnvironment.organization_id == ctx.organization_id,
    ).first()
    if not env:
        raise HTTPException(status_code=404, detail="Application/Environment not found in tenant")

    scopes = db.query(InfrastructureScope).filter(
        InfrastructureScope.environment_id == env.id,
        InfrastructureScope.organization_id == ctx.organization_id,
    ).all()
    if not scopes:
        raise HTTPException(status_code=400, detail="At least one infrastructure scope is required before creating a job")

    snapshot = {
        "schema_version": "1.0",
        "organization_id": ctx.organization_id,
        "application_id": req.application_id,
        "environment_id": env.id,
        "deployment_model": env.deployment_model,
        "infrastructure_scopes": [
            {
                "scope_id": s.id,
                "hosting_platform": s.hosting_platform,
                "custom_provider_name": s.custom_provider_name,
                "location": s.location,
                "network_id": s.network_id,
                "discovery_method": s.discovery_method,
                "subnets": s.subnets_json,
                "individual_assets": s.individual_assets_json,
                "exclusions": s.exclusions_json,
                "scope_version": s.scope_version,
            }
            for s in scopes
        ],
    }

    job_status = "draft"
    approved = False
    approved_at = None
    approved_by = None
    if req.approve_immediately:
        from app.rbac.permissions import has_permission

        if not has_permission(ctx.role, "scans:approve"):
            raise HTTPException(status_code=403, detail="Role cannot approve scans")
        if not req.approval_reference:
            raise HTTPException(status_code=400, detail="approval_reference required to approve scan")
        job_status = "queued"
        approved = True
        approved_at = datetime.now(timezone.utc)
        approved_by = ctx.user_id

    job = ScanJob(
        organization_id=ctx.organization_id,
        application_id=req.application_id,
        environment_id=env.id,
        scanner_id=req.scanner_id,
        status=job_status,
        profile_type=req.profile_type,
        authorization_approved=approved,
        approval_reference=req.approval_reference,
        authorized_by=approved_by,
        authorized_at=approved_at,
        scope_snapshot_json=snapshot,
    )
    db.add(job)
    db.flush()
    db.add(AuditLog(organization_id=ctx.organization_id, actor_id=ctx.user_id, action="scan_job.create", subject=job.id))
    db.commit()
    return {"id": job.id, "status": job.status, "authorization_approved": job.authorization_approved}
