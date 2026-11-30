from __future__ import annotations

import uuid
from datetime import datetime, timezone

from sqlalchemy import Boolean, DateTime, ForeignKey, Integer, JSON, String, Text, UniqueConstraint
from sqlalchemy.orm import Mapped, mapped_column

from .session import Base


def _uuid() -> str:
    return str(uuid.uuid4())


def _utcnow() -> datetime:
    return datetime.now(timezone.utc)


class Organization(Base):
    __tablename__ = "organizations"

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=_uuid)
    name: Mapped[str] = mapped_column(String(200), nullable=False)
    slug: Mapped[str] = mapped_column(String(120), unique=True, nullable=False)
    data_residency: Mapped[str] = mapped_column(String(64), default="sa-riyadh")
    plan_code: Mapped[str] = mapped_column(String(64), default="enterprise")
    is_active: Mapped[bool] = mapped_column(Boolean, default=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=_utcnow)


class User(Base):
    __tablename__ = "users"

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=_uuid)
    email: Mapped[str] = mapped_column(String(255), unique=True, nullable=False)
    full_name: Mapped[str] = mapped_column(String(200), nullable=False)
    password_hash: Mapped[str] = mapped_column(String(255), nullable=False)
    mfa_enabled: Mapped[bool] = mapped_column(Boolean, default=False)
    failed_attempts: Mapped[int] = mapped_column(Integer, default=0)
    locked_until: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    is_active: Mapped[bool] = mapped_column(Boolean, default=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=_utcnow)


class OrganizationUser(Base):
    __tablename__ = "organization_users"
    __table_args__ = (UniqueConstraint("organization_id", "user_id", name="uq_org_user"),)

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=_uuid)
    organization_id: Mapped[str] = mapped_column(ForeignKey("organizations.id"), index=True)
    user_id: Mapped[str] = mapped_column(ForeignKey("users.id"), index=True)
    role: Mapped[str] = mapped_column(String(64), nullable=False)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=_utcnow)


class Subscription(Base):
    __tablename__ = "subscriptions"

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=_uuid)
    organization_id: Mapped[str] = mapped_column(ForeignKey("organizations.id"), unique=True)
    plan_name: Mapped[str] = mapped_column(String(64), default="Enterprise")
    max_applications: Mapped[int] = mapped_column(Integer, default=100)
    max_scanners: Mapped[int] = mapped_column(Integer, default=20)
    max_assets: Mapped[int] = mapped_column(Integer, default=5000)
    max_monthly_jobs: Mapped[int] = mapped_column(Integer, default=1000)
    retention_days: Mapped[int] = mapped_column(Integer, default=365)


class Application(Base):
    __tablename__ = "applications"

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=_uuid)
    organization_id: Mapped[str] = mapped_column(ForeignKey("organizations.id"), index=True)
    name: Mapped[str] = mapped_column(String(200), nullable=False)
    identifier: Mapped[str | None] = mapped_column(String(120), nullable=True)
    description: Mapped[str | None] = mapped_column(Text, nullable=True)
    business_owner: Mapped[str | None] = mapped_column(String(200), nullable=True)
    technical_owner: Mapped[str | None] = mapped_column(String(200), nullable=True)
    department: Mapped[str | None] = mapped_column(String(200), nullable=True)
    url: Mapped[str | None] = mapped_column(String(500), nullable=True)
    criticality: Mapped[str] = mapped_column(String(32), default="Unknown")
    data_classification: Mapped[str] = mapped_column(String(64), default="Unknown")
    confidentiality_period: Mapped[str] = mapped_column(String(64), default="Unknown")
    archived: Mapped[bool] = mapped_column(Boolean, default=False)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=_utcnow)


class ApplicationEnvironment(Base):
    __tablename__ = "application_environments"

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=_uuid)
    organization_id: Mapped[str] = mapped_column(ForeignKey("organizations.id"), index=True)
    application_id: Mapped[str] = mapped_column(ForeignKey("applications.id"), index=True)
    name: Mapped[str] = mapped_column(String(100), nullable=False)
    deployment_model: Mapped[str] = mapped_column(String(32), nullable=False)  # On-premises | Cloud | Hybrid
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=_utcnow)


class InfrastructureScope(Base):
    __tablename__ = "infrastructure_scopes"

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=_uuid)
    organization_id: Mapped[str] = mapped_column(ForeignKey("organizations.id"), index=True)
    environment_id: Mapped[str] = mapped_column(ForeignKey("application_environments.id"), index=True)
    hosting_platform: Mapped[str] = mapped_column(String(100), nullable=False)
    custom_provider_name: Mapped[str | None] = mapped_column(String(120), nullable=True)
    location: Mapped[str | None] = mapped_column(String(200), nullable=True)
    account_or_tenancy_id: Mapped[str | None] = mapped_column(String(200), nullable=True)
    network_id: Mapped[str] = mapped_column(String(120), nullable=False)
    discovery_method: Mapped[str] = mapped_column(String(32), default="individual")  # individual | subnet | combined
    subnets_json: Mapped[list[str]] = mapped_column(JSON, default=list)
    individual_assets_json: Mapped[list[dict[str, object]]] = mapped_column(JSON, default=list)
    exclusions_json: Mapped[list[str]] = mapped_column(JSON, default=list)
    assigned_scanner_id: Mapped[str | None] = mapped_column(String(36), nullable=True)
    scope_version: Mapped[int] = mapped_column(Integer, default=1)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=_utcnow)


class Scanner(Base):
    __tablename__ = "scanners"

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=_uuid)
    organization_id: Mapped[str] = mapped_column(ForeignKey("organizations.id"), index=True)
    name: Mapped[str] = mapped_column(String(200), nullable=False)
    hosting_platform: Mapped[str] = mapped_column(String(100), default="On-premises")
    location: Mapped[str | None] = mapped_column(String(200), nullable=True)
    status: Mapped[str] = mapped_column(String(64), default="Pending Registration")
    enrollment_token_hash: Mapped[str | None] = mapped_column(String(128), nullable=True)
    access_token_hash: Mapped[str | None] = mapped_column(String(128), nullable=True)
    capabilities_json: Mapped[dict[str, object]] = mapped_column(JSON, default=dict)
    authorized_scope_ids_json: Mapped[list[str]] = mapped_column(JSON, default=list)
    version: Mapped[str | None] = mapped_column(String(64), nullable=True)
    max_concurrent_jobs: Mapped[int] = mapped_column(Integer, default=4)
    last_heartbeat: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=_utcnow)


class ScanJob(Base):
    __tablename__ = "scan_jobs"

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=_uuid)
    organization_id: Mapped[str] = mapped_column(ForeignKey("organizations.id"), index=True)
    application_id: Mapped[str] = mapped_column(ForeignKey("applications.id"), index=True)
    environment_id: Mapped[str] = mapped_column(ForeignKey("application_environments.id"), index=True)
    scanner_id: Mapped[str | None] = mapped_column(ForeignKey("scanners.id"), nullable=True, index=True)
    status: Mapped[str] = mapped_column(String(64), default="draft", index=True)
    stage: Mapped[str] = mapped_column(String(64), default="scope_validation")
    profile_type: Mapped[str] = mapped_column(String(64), default="standard_cryptographic_discovery")
    authorization_approved: Mapped[bool] = mapped_column(Boolean, default=False)
    approval_reference: Mapped[str | None] = mapped_column(String(120), nullable=True)
    authorized_by: Mapped[str | None] = mapped_column(String(36), nullable=True)
    authorized_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    scope_snapshot_json: Mapped[dict[str, object]] = mapped_column(JSON, default=dict)
    attempt_id: Mapped[str | None] = mapped_column(String(64), nullable=True)
    lease_id: Mapped[str | None] = mapped_column(String(64), nullable=True)
    lease_expires_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    progress_json: Mapped[dict[str, object]] = mapped_column(JSON, default=dict)
    coverage_json: Mapped[dict[str, object]] = mapped_column(JSON, default=dict)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=_utcnow)
    completed_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)


class InfrastructureAsset(Base):
    __tablename__ = "infrastructure_assets"
    __table_args__ = (
        UniqueConstraint("organization_id", "network_id", "target_identifier", name="uq_tenant_net_target"),
    )

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=_uuid)
    organization_id: Mapped[str] = mapped_column(ForeignKey("organizations.id"), index=True)
    scope_id: Mapped[str] = mapped_column(String(36), index=True)
    network_id: Mapped[str] = mapped_column(String(120), index=True)
    target_identifier: Mapped[str] = mapped_column(String(255), nullable=False)
    ip_address: Mapped[str | None] = mapped_column(String(64), nullable=True)
    hostname: Mapped[str | None] = mapped_column(String(255), nullable=True)
    asset_type: Mapped[str] = mapped_column(String(64), default="auto-detect")
    reachability: Mapped[str] = mapped_column(String(32), default="not_verified")
    validation_status: Mapped[str] = mapped_column(String(32), default="pending")
    discovery_source: Mapped[str] = mapped_column(String(64), default="scanner")
    last_observed_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=_utcnow)


class CryptographicAsset(Base):
    __tablename__ = "cryptographic_assets"

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=_uuid)
    organization_id: Mapped[str] = mapped_column(ForeignKey("organizations.id"), index=True)
    job_id: Mapped[str] = mapped_column(ForeignKey("scan_jobs.id"), index=True)
    infrastructure_asset_id: Mapped[str | None] = mapped_column(ForeignKey("infrastructure_assets.id"), nullable=True)
    endpoint: Mapped[str] = mapped_column(String(255), nullable=False)
    port: Mapped[int] = mapped_column(Integer, default=443)
    protocol: Mapped[str] = mapped_column(String(64), default="tls")
    purpose: Mapped[str] = mapped_column(String(64), default="in_transit")
    algorithm: Mapped[str] = mapped_column(String(128), nullable=False)
    key_length: Mapped[int | None] = mapped_column(Integer, nullable=True)
    claim_type: Mapped[str] = mapped_column(String(64), default="advertised")
    quantum_classification: Mapped[str] = mapped_column(String(64), default="Not verified")
    pqc_supported: Mapped[bool] = mapped_column(Boolean, default=False)
    evidence_ref: Mapped[str | None] = mapped_column(String(255), nullable=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=_utcnow)


class CBOMDocument(Base):
    __tablename__ = "cbom_documents"

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=_uuid)
    organization_id: Mapped[str] = mapped_column(ForeignKey("organizations.id"), index=True)
    job_id: Mapped[str] = mapped_column(ForeignKey("scan_jobs.id"), index=True)
    spec_version: Mapped[str] = mapped_column(String(16), default="1.7")
    valid: Mapped[bool] = mapped_column(Boolean, default=True)
    quarantined: Mapped[bool] = mapped_column(Boolean, default=False)
    document_json: Mapped[dict[str, object]] = mapped_column(JSON, default=dict)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=_utcnow)


class IngestionReceipt(Base):
    __tablename__ = "ingestion_receipts"
    __table_args__ = (UniqueConstraint("job_id", "idempotency_key", name="uq_job_idempotency"),)

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=_uuid)
    job_id: Mapped[str] = mapped_column(ForeignKey("scan_jobs.id"), index=True)
    idempotency_key: Mapped[str] = mapped_column(String(128), nullable=False)
    dataset: Mapped[str] = mapped_column(String(64), nullable=False)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=_utcnow)


class MigrationTask(Base):
    __tablename__ = "migration_tasks"

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=_uuid)
    organization_id: Mapped[str] = mapped_column(ForeignKey("organizations.id"), index=True)
    application_id: Mapped[str | None] = mapped_column(ForeignKey("applications.id"), nullable=True)
    current_algorithm: Mapped[str] = mapped_column(String(128), nullable=False)
    target_mechanism: Mapped[str] = mapped_column(String(128), nullable=False)
    priority: Mapped[str] = mapped_column(String(16), default="P1")
    phase: Mapped[str] = mapped_column(String(64), default="prioritization")
    status: Mapped[str] = mapped_column(String(32), default="open")
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=_utcnow)


class AuditLog(Base):
    __tablename__ = "audit_logs"

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=_uuid)
    organization_id: Mapped[str | None] = mapped_column(String(36), nullable=True, index=True)
    actor_id: Mapped[str] = mapped_column(String(128), nullable=False)
    action: Mapped[str] = mapped_column(String(128), nullable=False)
    subject: Mapped[str] = mapped_column(String(255), nullable=False)
    details_json: Mapped[dict[str, object]] = mapped_column(JSON, default=dict)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=_utcnow)
