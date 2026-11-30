from __future__ import annotations

from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware

from app.api.v1 import apps_scopes, auth_tenants, dashboard, scanner_api
from app.core.config import settings
from app.core.security import hash_password
from app.db.models import Organization, OrganizationUser, Subscription, User
from app.db.session import Base, SessionLocal, engine


def seed_initial_tenant() -> None:
    Base.metadata.create_all(bind=engine)
    with SessionLocal() as db:
        if db.query(Organization).count() == 0:
            org = Organization(name="Zeno Default Enterprise", slug="zeno-default")
            db.add(org)
            db.flush()
            db.add(Subscription(organization_id=org.id, plan_name="Enterprise"))
            admin = User(email="admin@zeno.local", full_name="Platform Super Admin", password_hash=hash_password("ZenoAdmin!2026"))
            db.add(admin)
            db.flush()
            db.add(OrganizationUser(organization_id=org.id, user_id=admin.id, role="platform_super_admin"))
            db.commit()


def create_app() -> FastAPI:
    app = FastAPI(title=settings.app_name, version="2.0.0")
    origins = [o.strip() for o in settings.cors_origins.split(",") if o.strip()]
    app.add_middleware(
        CORSMiddleware,
        allow_origins=origins,
        allow_credentials=True,
        allow_methods=["*"],
        allow_headers=["*"],
    )

    @app.get("/api/v1/healthz")
    def healthz() -> dict[str, str]:
        return {"status": "ok", "service": "zeno-quantum-clarity-saas"}

    app.include_router(auth_tenants.router, prefix=settings.api_prefix)
    app.include_router(apps_scopes.router, prefix=settings.api_prefix)
    app.include_router(scanner_api.router, prefix=settings.api_prefix)
    app.include_router(dashboard.router, prefix=settings.api_prefix)
    return app


seed_initial_tenant()
app = create_app()
