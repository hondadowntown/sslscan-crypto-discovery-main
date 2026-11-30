from __future__ import annotations

from collections.abc import Callable

from fastapi import Depends, Header, HTTPException, status
from pydantic import BaseModel
from sqlalchemy.orm import Session

from app.core.security import decode_access_token, hash_machine_token
from app.db.models import Scanner
from app.db.session import get_db
from app.rbac.permissions import has_permission


class AuthContext(BaseModel):
    user_id: str
    organization_id: str
    role: str
    email: str


def get_current_user(authorization: str | None = Header(default=None)) -> AuthContext:
    if not authorization or not authorization.startswith("Bearer "):
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Missing Bearer token")
    token = authorization.removeprefix("Bearer ").strip()
    payload = decode_access_token(token)
    if not payload or payload.get("kind") != "human":
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Invalid or expired session token")
    return AuthContext(
        user_id=str(payload["sub"]),
        organization_id=str(payload["org_id"]),
        role=str(payload["role"]),
        email=str(payload["email"]),
    )


def require_permission(permission: str) -> Callable[[AuthContext], AuthContext]:
    def _checker(ctx: AuthContext = Depends(get_current_user)) -> AuthContext:
        if not has_permission(ctx.role, permission):
            raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail=f"Missing permission: {permission}")
        return ctx

    return _checker


def get_current_scanner(
    authorization: str | None = Header(default=None),
    db: Session = Depends(get_db),
) -> Scanner:
    if not authorization or not authorization.startswith("Bearer "):
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Missing scanner Bearer token")
    raw = authorization.removeprefix("Bearer ").strip()
    digest = hash_machine_token(raw)
    scanner = db.query(Scanner).filter(Scanner.access_token_hash == digest).first()
    if not scanner or scanner.status in ("Deactivated", "Revoked"):
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Scanner token invalid or revoked")
    return scanner
