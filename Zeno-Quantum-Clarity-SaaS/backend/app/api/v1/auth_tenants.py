from __future__ import annotations

from datetime import datetime, timedelta, timezone

from fastapi import APIRouter, Depends, HTTPException, status
from pydantic import BaseModel, Field
from sqlalchemy.orm import Session

from app.api.deps import AuthContext, get_current_user, require_permission
from app.core.config import settings
from app.core.security import create_access_token, hash_password, verify_password
from app.db.models import AuditLog, Organization, OrganizationUser, Subscription, User
from app.db.session import get_db

router = APIRouter(tags=["auth-and-tenants"])


class LoginRequest(BaseModel):
    email: str
    password: str
    organization_slug: str | None = None


class OrganizationCreate(BaseModel):
    name: str = Field(min_length=2, max_length=200)
    slug: str = Field(min_length=2, max_length=120)
    data_residency: str = "sa-riyadh"
    plan_code: str = "enterprise"


class UserCreate(BaseModel):
    email: str
    full_name: str
    password: str = Field(min_length=8)
    role: str = "security_analyst"


@router.post("/auth/login")
def login(req: LoginRequest, db: Session = Depends(get_db)) -> dict[str, object]:
    user = db.query(User).filter(User.email == req.email.strip().lower()).first()
    if not user or not user.is_active:
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Invalid credentials")

    now = datetime.now(timezone.utc)
    if user.locked_until and user.locked_until.replace(tzinfo=timezone.utc) > now:
        raise HTTPException(status_code=status.HTTP_423_LOCKED, detail="Account locked due to failed attempts")

    if not verify_password(req.password, user.password_hash):
        user.failed_attempts += 1
        if user.failed_attempts >= settings.max_failed_logins:
            user.locked_until = now + timedelta(minutes=15)
        db.commit()
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Invalid credentials")

    user.failed_attempts = 0
    user.locked_until = None

    membership_q = db.query(OrganizationUser).filter(OrganizationUser.user_id == user.id)
    if req.organization_slug:
        org = db.query(Organization).filter(Organization.slug == req.organization_slug).first()
        if not org:
            raise HTTPException(status_code=404, detail="Organization not found")
        membership = membership_q.filter(OrganizationUser.organization_id == org.id).first()
    else:
        membership = membership_q.first()

    if not membership:
        raise HTTPException(status_code=403, detail="User has no organization membership")

    token = create_access_token({
        "kind": "human",
        "sub": user.id,
        "org_id": membership.organization_id,
        "role": membership.role,
        "email": user.email,
    })
    db.add(AuditLog(organization_id=membership.organization_id, actor_id=user.id, action="auth.login", subject=user.email))
    db.commit()
    return {
        "access_token": token,
        "token_type": "bearer",
        "user": {"id": user.id, "email": user.email, "full_name": user.full_name, "role": membership.role, "organization_id": membership.organization_id},
    }


@router.get("/auth/me")
def me(ctx: AuthContext = Depends(get_current_user)) -> dict[str, str]:
    return ctx.model_dump()


@router.get("/organizations", dependencies=[Depends(require_permission("tenants:manage"))])
def list_organizations(db: Session = Depends(get_db)) -> list[dict[str, object]]:
    orgs = db.query(Organization).all()
    return [{"id": o.id, "name": o.name, "slug": o.slug, "data_residency": o.data_residency, "plan_code": o.plan_code} for o in orgs]


@router.post("/organizations", status_code=201)
def create_organization(
    req: OrganizationCreate,
    ctx: AuthContext = Depends(require_permission("tenants:manage")),
    db: Session = Depends(get_db),
) -> dict[str, object]:
    org = Organization(name=req.name, slug=req.slug, data_residency=req.data_residency, plan_code=req.plan_code)
    db.add(org)
    db.flush()
    db.add(Subscription(organization_id=org.id, plan_name=req.plan_code.title()))
    db.add(AuditLog(organization_id=org.id, actor_id=ctx.user_id, action="organization.create", subject=org.id))
    db.commit()
    return {"id": org.id, "name": org.name, "slug": org.slug}


@router.post("/users", status_code=201)
def create_tenant_user(
    req: UserCreate,
    ctx: AuthContext = Depends(require_permission("users:manage")),
    db: Session = Depends(get_db),
) -> dict[str, object]:
    user = User(email=req.email.strip().lower(), full_name=req.full_name, password_hash=hash_password(req.password))
    db.add(user)
    db.flush()
    db.add(OrganizationUser(organization_id=ctx.organization_id, user_id=user.id, role=req.role))
    db.add(AuditLog(organization_id=ctx.organization_id, actor_id=ctx.user_id, action="user.create", subject=user.email))
    db.commit()
    return {"id": user.id, "email": user.email, "role": req.role, "organization_id": ctx.organization_id}
