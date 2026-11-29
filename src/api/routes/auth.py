from datetime import datetime
from typing import Optional

from fastapi import APIRouter, Depends, HTTPException, Request
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from src.api.database import UserAccount, get_db
from src.api.models import (
    AuthLoginRequest,
    AuthRegisterRequest,
    AuthResponse,
    AuthUserResponse,
    RoleUpdateRequest,
)
from src.api.security import (
    CurrentUser,
    check_login_allowed,
    normalize_role,
    get_current_user,
    record_login_failure,
    require_role,
    reset_login_failures,
)
from src.api.services.auth_service import (
    ADMIN_INVITE_CODE,
    hash_password,
    issue_auth_token,
    validate_email_address,
    validate_password_strength,
    verify_password,
)

router = APIRouter()


def _serialize_user(user: UserAccount) -> AuthUserResponse:
    return AuthUserResponse(
        id=user.id,
        name=user.name,
        email=user.email,
        role=normalize_role(user.role),
        created_at=user.created_at,
        last_login_at=user.last_login_at,
    )


@router.post("/auth/register", response_model=AuthResponse, status_code=201)
async def register_user(
    payload: AuthRegisterRequest,
    db: AsyncSession = Depends(get_db),
):
    try:
        email = validate_email_address(payload.email)
        validate_password_strength(payload.password, require_complexity=True)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc

    name = payload.name.strip()
    if len(name) < 2:
        raise HTTPException(status_code=400, detail="Full name must be at least 2 characters")

    if payload.confirm_password is not None and payload.confirm_password != payload.password:
        raise HTTPException(status_code=400, detail="Passwords do not match")

    existing = (
        await db.execute(select(UserAccount).where(UserAccount.email == email))
    ).scalar_one_or_none()
    if existing is not None:
        raise HTTPException(
            status_code=409,
            detail="An account with this email already exists. Please sign in with your password.",
        )

    # Everyone who signs up is a "user". An admin account needs the server's invite code.
    if payload.portal == "admin":
        if ADMIN_INVITE_CODE is None:
            raise HTTPException(
                status_code=403,
                detail="Administrator sign-up is disabled on this server.",
            )
        if (payload.invite_code or "").strip() != ADMIN_INVITE_CODE:
            raise HTTPException(status_code=403, detail="Invalid administrator invite code.")
        assigned_role = "admin"
    else:
        assigned_role = "user"

    now = datetime.utcnow()
    user = UserAccount(
        name=name,
        email=email,
        password_hash=hash_password(payload.password),
        role=assigned_role,
        created_at=now,
        last_login_at=now,
    )
    db.add(user)
    await db.commit()
    await db.refresh(user)

    token = issue_auth_token(user.id, user.email, normalize_role(user.role), payload.portal)
    return AuthResponse(user=_serialize_user(user), token=token, portal=payload.portal)


@router.post("/auth/login", response_model=AuthResponse)
async def login_user(
    payload: AuthLoginRequest,
    request: Request,
    db: AsyncSession = Depends(get_db),
):
    try:
        email = validate_email_address(payload.email)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc

    check_login_allowed(request, email)

    user = (
        await db.execute(select(UserAccount).where(UserAccount.email == email))
    ).scalar_one_or_none()

    # Same message for unknown email and wrong password (no account enumeration).
    if user is None or not verify_password(payload.password, user.password_hash):
        record_login_failure(request, email)
        raise HTTPException(status_code=401, detail="Invalid email or password.")
    reset_login_failures(request, email)

    user.last_login_at = datetime.utcnow()
    await db.commit()
    await db.refresh(user)

    token = issue_auth_token(user.id, user.email, normalize_role(user.role), payload.portal)
    return AuthResponse(user=_serialize_user(user), token=token, portal=payload.portal)


@router.get("/auth/me", response_model=AuthUserResponse)
async def current_user(
    me: CurrentUser = Depends(get_current_user),
    db: AsyncSession = Depends(get_db),
):
    user = (
        await db.execute(select(UserAccount).where(UserAccount.id == me.id))
    ).scalar_one_or_none()
    if user is None:
        raise HTTPException(status_code=401, detail="Account no longer exists")
    return _serialize_user(user)


@router.get("/auth/users", response_model=list[AuthUserResponse])
async def list_users(
    _: CurrentUser = Depends(require_role("admin")),
    db: AsyncSession = Depends(get_db),
):
    rows = (await db.execute(select(UserAccount).order_by(UserAccount.id))).scalars().all()
    return [_serialize_user(u) for u in rows]


@router.patch("/auth/users/{user_id}/role", response_model=AuthUserResponse)
async def change_user_role(
    user_id: int,
    payload: RoleUpdateRequest,
    admin: CurrentUser = Depends(require_role("admin")),
    db: AsyncSession = Depends(get_db),
):
    if user_id == admin.id:
        raise HTTPException(status_code=400, detail="You cannot change your own role.")
    user = (
        await db.execute(select(UserAccount).where(UserAccount.id == user_id))
    ).scalar_one_or_none()
    if user is None:
        raise HTTPException(status_code=404, detail=f"User {user_id} not found")
    user.role = payload.role
    await db.commit()
    await db.refresh(user)
    return _serialize_user(user)
