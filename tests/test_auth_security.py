"""Authentication & authorization tests for the KOPO API (roles: user, admin).

These tests do not need trained models: they only exercise auth, role checks
and request validation against a fresh temporary SQLite database.
"""
import asyncio
import os
from datetime import datetime

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import update
from sqlalchemy.ext.asyncio import async_sessionmaker, create_async_engine

os.environ.setdefault("KOPO_AUTH_SECRET", "test-secret-" + "x" * 40)

from src.api import database as db_mod  # noqa: E402
from src.api.database import AgentApprovalRecord, Base, UserAccount, get_db  # noqa: E402
from src.api.main import app  # noqa: E402
from src.api.routes import auth as auth_routes  # noqa: E402
from src.api.security import reset_all_login_failures  # noqa: E402
from src.api.services import auth_service  # noqa: E402

PASSWORD = "Str0ngPass9"


@pytest.fixture
def ctx(tmp_path, monkeypatch):
    monkeypatch.setenv("KOPO_AUTH_REQUIRED", "true")
    monkeypatch.setattr(auth_service, "ADMIN_INVITE_CODE", None)
    monkeypatch.setattr(auth_routes, "ADMIN_INVITE_CODE", None)
    reset_all_login_failures()

    engine = create_async_engine(
        f"sqlite+aiosqlite:///{(tmp_path / 'auth.db').as_posix()}",
        connect_args={"check_same_thread": False},
    )
    maker = async_sessionmaker(engine, expire_on_commit=False)

    async def _create():
        async with engine.begin() as conn:
            await conn.run_sync(Base.metadata.create_all)

    asyncio.run(_create())
    monkeypatch.setattr(db_mod, "engine", engine)
    monkeypatch.setattr(db_mod, "AsyncSessionLocal", maker)

    async def override_get_db():
        async with maker() as session:
            yield session

    app.dependency_overrides[get_db] = override_get_db
    client = TestClient(app)  # no lifespan: models are not needed here
    yield client, maker
    app.dependency_overrides.clear()
    asyncio.run(engine.dispose())


def _register(client, email, name="Test Operator", **extra):
    r = client.post("/api/auth/register", json={
        "name": name, "email": email, "password": PASSWORD, "confirm_password": PASSWORD, **extra,
    })
    assert r.status_code == 201, r.text
    return r.json()


def _set_role(maker, email, role):
    async def _go():
        async with maker() as s:
            await s.execute(update(UserAccount).where(UserAccount.email == email).values(role=role))
            await s.commit()
    asyncio.run(_go())


def _login(client, email, password=PASSWORD):
    r = client.post("/api/auth/login", json={"email": email, "password": password})
    assert r.status_code == 200, r.text
    return {"Authorization": f"Bearer {r.json()['token']}"}


def _account(client, maker, email, role):
    _register(client, email)
    if role != "user":
        _set_role(maker, email, role)
    return _login(client, email)


def _add_pending_approval(maker, approval_id="appr_test_1"):
    async def _go():
        async with maker() as s:
            s.add(AgentApprovalRecord(
                id=approval_id, agent="Firewall Remediation Sentinel", action="BLOCK_IP",
                target="185.220.101.5", severity="Critical", rationale="test",
                evidence_alert_ids="[]", status="pending_human_approval",
                proposed_by="agent", created_at=datetime.utcnow(),
            ))
            await s.commit()
    asyncio.run(_go())


# ── Authentication ────────────────────────────────────────────────────────────

def test_health_is_public(ctx):
    client, _ = ctx
    assert client.get("/api/health").status_code == 200


@pytest.mark.parametrize("method,path", [
    ("get", "/api/stats"), ("get", "/api/alerts"), ("get", "/api/incidents"),
    ("get", "/api/approvals"), ("get", "/api/drift-clusters"), ("post", "/api/detect"),
    ("patch", "/api/alerts/1/acknowledge"), ("post", "/api/approvals/x/decide"),
])
def test_protected_endpoints_reject_anonymous(ctx, method, path):
    client, _ = ctx
    assert getattr(client, method)(path).status_code == 401


def test_forged_and_tampered_tokens_rejected(ctx):
    client, maker = ctx
    token = _account(client, maker, "a@kopo.io", "user")["Authorization"].split(" ")[1]
    b64, sig = token.rsplit(".", 1)
    for bad in ["garbage", f"{b64}.{'0' * len(sig)}", f"{b64[:-2]}AA.{sig}", "x" * 5000]:
        assert client.get("/api/stats", headers={"Authorization": f"Bearer {bad}"}).status_code == 401


def test_expired_token_rejected(ctx, monkeypatch):
    client, _ = ctx
    _register(client, "exp@kopo.io")
    real_now = auth_service.datetime

    class _Past(real_now):
        @classmethod
        def utcnow(cls):
            return real_now(2000, 1, 1)

    monkeypatch.setattr(auth_service, "datetime", _Past)
    old = auth_service.issue_auth_token(1, "exp@kopo.io", "user", "user")
    monkeypatch.setattr(auth_service, "datetime", real_now)
    r = client.get("/api/auth/me", headers={"Authorization": f"Bearer {old}"})
    assert r.status_code == 401 and "expired" in r.json()["detail"].lower()


def test_me_returns_current_user(ctx):
    client, maker = ctx
    r = client.get("/api/auth/me", headers=_account(client, maker, "me@kopo.io", "user"))
    assert r.status_code == 200 and r.json()["email"] == "me@kopo.io" and r.json()["role"] == "user"


def test_login_does_not_leak_which_emails_exist(ctx):
    client, _ = ctx
    _register(client, "real@kopo.io")
    a = client.post("/api/auth/login", json={"email": "real@kopo.io", "password": "WrongPass1"})
    b = client.post("/api/auth/login", json={"email": "ghost@kopo.io", "password": "WrongPass1"})
    assert a.status_code == b.status_code == 401
    assert a.json()["detail"] == b.json()["detail"]


def test_login_lockout_after_repeated_failures(ctx):
    client, _ = ctx
    _register(client, "brute@kopo.io")
    for _ in range(5):
        client.post("/api/auth/login", json={"email": "brute@kopo.io", "password": "WrongPass1"})
    r = client.post("/api/auth/login", json={"email": "brute@kopo.io", "password": PASSWORD})
    assert r.status_code == 429


# ── Registration ─────────────────────────────────────────────────────────────

@pytest.mark.parametrize("body,status", [
    ({"name": "A", "email": "x@kopo.io", "password": PASSWORD}, 422),
    ({"name": "Okay Name", "email": "not-an-email", "password": PASSWORD}, 400),
    ({"name": "Okay Name", "email": "x@kopo.io", "password": "short1"}, 422),
    ({"name": "Okay Name", "email": "x@kopo.io", "password": "lettersonly"}, 400),
    ({"name": "Okay Name", "email": "x@kopo.io", "password": PASSWORD, "confirm_password": "Other1234"}, 400),
])
def test_register_validation(ctx, body, status):
    client, _ = ctx
    assert client.post("/api/auth/register", json=body).status_code == status


def test_duplicate_email_rejected(ctx):
    client, _ = ctx
    _register(client, "dup@kopo.io")
    r = client.post("/api/auth/register", json={"name": "Dup", "email": "DUP@kopo.io", "password": PASSWORD})
    assert r.status_code == 409


def test_sign_up_always_creates_a_user(ctx):
    client, _ = ctx
    assert _register(client, "u1@kopo.io", role="admin")["user"]["role"] == "user"
    r = client.post("/api/auth/register", json={
        "name": "Mallory", "email": "m@kopo.io", "password": PASSWORD, "portal": "admin", "invite_code": "KOPO-ADMIN-2026"})
    assert r.status_code == 403  # admin sign-up is closed without a configured invite code


def test_admin_invite_code_when_configured(ctx, monkeypatch):
    client, _ = ctx
    monkeypatch.setattr(auth_routes, "ADMIN_INVITE_CODE", "invite-123")
    bad = client.post("/api/auth/register", json={
        "name": "Boss", "email": "b@kopo.io", "password": PASSWORD, "portal": "admin", "invite_code": "nope"})
    assert bad.status_code == 403
    ok = client.post("/api/auth/register", json={
        "name": "Boss", "email": "b@kopo.io", "password": PASSWORD, "portal": "admin", "invite_code": "invite-123"})
    assert ok.status_code == 201 and ok.json()["user"]["role"] == "admin"


def test_no_default_admin_with_public_password(ctx, monkeypatch):
    client, _ = ctx
    for k in ("KOPO_ADMIN_EMAIL", "KOPO_ADMIN_PASSWORD", "KOPO_SEED_DEMO_USERS"):
        monkeypatch.delenv(k, raising=False)
    asyncio.run(db_mod._seed_users())
    for email, pw in [("admin@kopo.defense", "Admin@1234"), ("admin@kopo.demo", "Demo@1234")]:
        assert client.post("/api/auth/login", json={"email": email, "password": pw}).status_code == 401


def test_first_admin_from_environment(ctx, monkeypatch):
    client, _ = ctx
    monkeypatch.setenv("KOPO_ADMIN_EMAIL", "owner@kopo.io")
    monkeypatch.setenv("KOPO_ADMIN_PASSWORD", "OwnerPass99")
    asyncio.run(db_mod._seed_users())
    me = client.get("/api/auth/me", headers=_login(client, "owner@kopo.io", "OwnerPass99")).json()
    assert me["role"] == "admin"


# ── Authorization: user vs admin ─────────────────────────────────────────────

@pytest.mark.parametrize("path", ["/api/stats", "/api/stats/timeline", "/api/alerts"])
def test_user_sees_overview_and_alerts(ctx, path):
    client, maker = ctx
    assert client.get(path, headers=_account(client, maker, "reader@kopo.io", "user")).status_code == 200


@pytest.mark.parametrize("method,path", [
    ("get", "/api/incidents"), ("get", "/api/approvals"), ("get", "/api/drift-clusters"),
    ("get", "/api/model-report"), ("post", "/api/detect"), ("post", "/api/approvals/sync"),
    ("post", "/api/incidents/aggregate"), ("get", "/api/auth/users"),
])
def test_user_blocked_from_admin_areas(ctx, method, path):
    client, maker = ctx
    r = getattr(client, method)(path, headers=_account(client, maker, "plain@kopo.io", "user"))
    assert r.status_code == 403, (path, r.status_code)


def test_user_can_acknowledge_and_note_alerts_area(ctx):
    client, maker = ctx
    headers = _account(client, maker, "triage@kopo.io", "user")
    # alert does not exist -> 404, which proves the role check passed
    assert client.patch("/api/alerts/999999/acknowledge", headers=headers).status_code == 404
    assert client.post("/api/alerts/999999/notes", headers=headers, json={"note": "x"}).status_code == 404


def test_user_cannot_decide_agent_actions(ctx):
    client, maker = ctx
    _add_pending_approval(maker)
    r = client.post("/api/approvals/appr_test_1/decide", headers=_account(client, maker, "u@kopo.io", "user"),
                    json={"decision": "approved", "comment": "ok"})
    assert r.status_code == 403


def test_admin_decides_once_and_identity_comes_from_token(ctx):
    client, maker = ctx
    _add_pending_approval(maker)
    headers = _account(client, maker, "boss@kopo.io", "admin")
    r = client.post("/api/approvals/appr_test_1/decide", headers=headers,
                    json={"decision": "approved", "comment": "verified", "analyst": "Someone Else"})
    assert r.status_code == 200, r.text
    assert "boss@kopo.io" in r.json()["decided_by"] and "Someone Else" not in r.json()["decided_by"]
    again = client.post("/api/approvals/appr_test_1/decide", headers=headers,
                        json={"decision": "denied", "comment": "changed my mind"})
    assert again.status_code == 409


def test_deny_requires_comment(ctx):
    client, maker = ctx
    _add_pending_approval(maker)
    r = client.post("/api/approvals/appr_test_1/decide", headers=_account(client, maker, "boss2@kopo.io", "admin"),
                    json={"decision": "denied"})
    assert r.status_code == 422


@pytest.mark.parametrize("legacy,expected", [("tier1", "user"), ("tier2", "user"), ("lead", "admin")])
def test_legacy_roles_are_mapped(ctx, legacy, expected):
    client, maker = ctx
    me = client.get("/api/auth/me", headers=_account(client, maker, f"{legacy}@kopo.io", legacy)).json()
    assert me["role"] == expected


def test_upload_type_and_size_validation(ctx):
    client, maker = ctx
    headers = _account(client, maker, "up@kopo.io", "admin")
    r = client.post("/api/flows/upload", headers=headers, files={"file": ("evil.exe", b"MZ", "application/octet-stream")})
    assert r.status_code == 415
    big = b"a" * (5 * 1024 * 1024 + 10)
    assert client.post("/api/flows/upload", headers=headers, files={"file": ("big.csv", big, "text/csv")}).status_code == 413


def test_only_admin_manages_roles(ctx):
    client, maker = ctx
    plain = _account(client, maker, "plain2@kopo.io", "user")
    admin = _account(client, maker, "root@kopo.io", "admin")
    users = client.get("/api/auth/users", headers=admin).json()
    plain_id = next(u["id"] for u in users if u["email"] == "plain2@kopo.io")
    r = client.patch(f"/api/auth/users/{plain_id}/role", headers=admin, json={"role": "admin"})
    assert r.status_code == 200 and r.json()["role"] == "admin"
    assert client.get("/api/incidents", headers=plain).status_code == 200  # promotion applies at once
    root_id = next(u["id"] for u in users if u["email"] == "root@kopo.io")
    assert client.patch(f"/api/auth/users/{root_id}/role", headers=admin, json={"role": "user"}).status_code == 400
    assert client.patch(f"/api/auth/users/{plain_id}/role", headers=admin, json={"role": "tier2"}).status_code == 422
