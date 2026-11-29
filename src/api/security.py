"""Authentication & authorization dependencies for the KOPO API.

Roles:
    user  — Overview and the Alert queue (read alerts, acknowledge, add notes)
    admin — everything (detection, incidents, approvals, drift, models, users)

Every API route except /api/health and the /api/auth/register|login endpoints
requires a valid bearer token. Admin-only routes use ``require_role("admin")``.
Accounts created with the older tier1/tier2/lead roles are mapped by ``normalize_role``.

Set KOPO_AUTH_REQUIRED=false only for local experiments; it is on by default.
"""
from __future__ import annotations

import os
import time
from collections import defaultdict, deque
from dataclasses import dataclass
from typing import Optional

from fastapi import Depends, Header, HTTPException, Request
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from src.api.database import UserAccount, get_db
from src.api.services.auth_service import verify_auth_token

ROLE_RANK = {"user": 1, "admin": 2}
_LEGACY_ROLES = {"tier1": "user", "tier2": "user", "lead": "admin"}


def normalize_role(role: str | None) -> str:
    role = (role or "user").strip().lower()
    return _LEGACY_ROLES.get(role, role if role in ROLE_RANK else "user")


def auth_required() -> bool:
    return os.environ.get("KOPO_AUTH_REQUIRED", "true").strip().lower() not in ("0", "false", "no")


@dataclass(frozen=True)
class CurrentUser:
    id: int
    name: str
    email: str
    role: str

    @property
    def rank(self) -> int:
        return ROLE_RANK.get(self.role, 0)


_ANONYMOUS_DEV_USER = CurrentUser(id=0, name="Local Dev (auth disabled)", email="dev@localhost", role="admin")


async def get_current_user(
    authorization: Optional[str] = Header(default=None),
    db: AsyncSession = Depends(get_db),
) -> CurrentUser:
    if not auth_required():
        return _ANONYMOUS_DEV_USER

    if not authorization or not authorization.lower().startswith("bearer "):
        raise HTTPException(
            status_code=401,
            detail="Authentication required",
            headers={"WWW-Authenticate": "Bearer"},
        )
    token = authorization.split(" ", 1)[1].strip()
    try:
        payload = verify_auth_token(token)
        user_id = int(payload["sub"])
    except Exception as exc:
        raise HTTPException(
            status_code=401, detail=str(exc) or "Invalid token", headers={"WWW-Authenticate": "Bearer"}
        ) from exc

    # Always re-read the account so deleted users / role changes take effect immediately.
    user = (await db.execute(select(UserAccount).where(UserAccount.id == user_id))).scalar_one_or_none()
    if user is None:
        raise HTTPException(status_code=401, detail="Account no longer exists")
    return CurrentUser(id=user.id, name=user.name, email=user.email, role=normalize_role(user.role))


def require_role(min_role: str):
    """Dependency factory: caller must hold ``min_role`` or higher."""
    needed = ROLE_RANK[min_role]

    async def _checker(user: CurrentUser = Depends(get_current_user)) -> CurrentUser:
        if user.rank < needed:
            raise HTTPException(
                status_code=403,
                detail=f"Forbidden: this action requires '{min_role}' clearance or higher (you are '{user.role}').",
            )
        return user

    return _checker


# ── Login brute-force protection ──────────────────────────────────────────────
_MAX_FAILURES = int(os.environ.get("KOPO_LOGIN_MAX_FAILURES", "5"))
_WINDOW_SECONDS = int(os.environ.get("KOPO_LOGIN_WINDOW_SECONDS", "900"))
_failures: dict[str, deque] = defaultdict(deque)


def _key(request: Request, email: str) -> str:
    host = request.client.host if request.client else "unknown"
    return f"{host}|{email.strip().lower()}"


def check_login_allowed(request: Request, email: str) -> None:
    q = _failures[_key(request, email)]
    now = time.monotonic()
    while q and now - q[0] > _WINDOW_SECONDS:
        q.popleft()
    if len(q) >= _MAX_FAILURES:
        retry = int(_WINDOW_SECONDS - (now - q[0])) + 1
        raise HTTPException(
            status_code=429,
            detail="Too many failed sign-in attempts. Try again later.",
            headers={"Retry-After": str(retry)},
        )


def record_login_failure(request: Request, email: str) -> None:
    _failures[_key(request, email)].append(time.monotonic())


def reset_login_failures(request: Request, email: str) -> None:
    _failures.pop(_key(request, email), None)


def reset_all_login_failures() -> None:
    _failures.clear()
