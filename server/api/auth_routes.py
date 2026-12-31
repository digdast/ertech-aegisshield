"""Authentication and multi-tenant organization routes."""

from __future__ import annotations

import re
from typing import Any

from fastapi import APIRouter, Depends, HTTPException, Request, Response, status
from pydantic import BaseModel, Field

from server import config
from server.auth import (
    SESSION_COOKIE_NAME,
    brute_force_guard,
    client_ip,
    create_session,
    delete_session,
    enforce_org_quota,
    enforce_rate_limit,
    extract_session_token,
    get_current_user,
    hash_password,
    require_role,
    verify_password,
)
from server.database import db_conn, new_id, seed_org_defaults, utcnow, write_audit

router = APIRouter(prefix="/api/auth", tags=["auth"])


class LoginRequest(BaseModel):
    email: str = Field(min_length=3, max_length=160)
    password: str = Field(min_length=1, max_length=200)


class SignupRequest(BaseModel):
    org_name: str = Field(min_length=2, max_length=100)
    name: str = Field(min_length=2, max_length=100)
    email: str = Field(min_length=5, max_length=160)
    password: str = Field(min_length=8, max_length=200)
    plan: str = Field(default="free", pattern="^(free|pro|enterprise|self_hosted)$")


class ChangePasswordRequest(BaseModel):
    current_password: str = Field(min_length=1, max_length=200)
class ChangePasswordRequest(BaseModel):
    current_password: str = Field(min_length=1, max_length=200)
    new_password: str = Field(min_length=10, max_length=200)


class CreateUserRequest(BaseModel):
    email: str = Field(min_length=5, max_length=160)
    name: str = Field(min_length=2, max_length=100)
    role: str = Field(pattern="^(admin|analyst|viewer)$")
    password: str = Field(min_length=8, max_length=200)


def _slugify(name: str) -> str:
    base = re.sub(r"[^a-z0-9]+", "-", name.lower()).strip("-") or "org"
    return f"{base[:32]}-{new_id()[:6]}"


def _set_session_cookie(response: Response, token: str) -> None:
    response.set_cookie(
        key=SESSION_COOKIE_NAME,
        value=token,
        httponly=True,
        samesite="lax",
        secure=config.COOKIE_SECURE,
        max_age=config.SESSION_TTL_HOURS * 3600,
        path="/",
    )


@router.post("/login", dependencies=[Depends(enforce_rate_limit("login", 25, 60))])
async def login(body: LoginRequest, request: Request, response: Response) -> dict[str, Any]:
    ip = client_ip(request)
    locked_for = brute_force_guard.is_locked(ip)
    if locked_for > 0:
        raise HTTPException(
            status_code=status.HTTP_429_TOO_MANY_REQUESTS,
            detail=f"IP temporarily locked after repeated failed logins. Retry in {locked_for}s.",
        )

    email = body.email.strip().lower()
    with db_conn() as conn:
        user = conn.execute(
            """
            SELECT u.*, o.name AS org_name, o.slug AS org_slug, o.plan AS org_plan
            FROM users u
            JOIN organizations o ON o.id = u.org_id
            WHERE u.email = ?
            """,
            (email,),
        ).fetchone()
    if not user or not verify_password(body.password, user["password_hash"]):
        fail_count, tripped = brute_force_guard.record_failure(ip)
        if tripped:
            try:
                from server.database import write_system_log
                from server.notifications.email_alerts import send_security_alert_async

                with db_conn() as conn:
                    org_row = conn.execute("SELECT id FROM organizations ORDER BY created_at ASC LIMIT 1").fetchone()
                    if org_row:
                        oid = org_row["id"]
                        if ip not in ("127.0.0.1", "::1", "testclient", "unknown"):
                            conn.execute(
                                "INSERT OR IGNORE INTO blocked_ips (id, org_id, ip_address, reason, source, created_at) VALUES (?, ?, ?, ?, 'brute_force_guard', ?)",
                                (new_id("blk"), oid, ip, f"Locked out after {fail_count} failed logins ({email})", utcnow()),
                            )
                        conn.execute(
                            "INSERT INTO ids_events (id, org_id, source, signature_id, severity, category, src_ip, message, raw_json, action_taken, acknowledged, created_at) VALUES (?, ?, 'auth_guard', 'AUTH-BRUTEFORCE', 'high', 'brute_force', ?, ?, '{}', 'block_ip', 0, ?)",
                            (new_id("ids"), oid, ip, f"Login brute-force lockout triggered for {ip} (target: {email})", utcnow()),
                        )
                        write_system_log(oid, "security", "critical", "AuthGuard", f"Blocked IP {ip} after {fail_count} failed logins ({email})", hostname=ip, conn=conn)
                        send_security_alert_async(
                            oid,
                            severity="critical",
                            category="brute_force",
                            title=f"Login Brute-Force Attack Blocked ({ip})",
                            details={"Attacker IP": ip, "Target Email": email, "Failed Attempts": fail_count, "Action": f"Locked out {config.BRUTE_FORCE_LOCKOUT_SEC}s & auto-banned IP"},
                            src_ip=ip,
                        )
            except Exception:
                pass
            raise HTTPException(
                status_code=status.HTTP_429_TOO_MANY_REQUESTS,
                detail=f"Too many failed login attempts. IP locked out for {config.BRUTE_FORCE_LOCKOUT_SEC}s.",
            )
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Invalid email or password")

    brute_force_guard.clear(ip)
    ua = request.headers.get("User-Agent", "")
    token, expires_at = create_session(user["id"], user["org_id"], ip=ip, user_agent=ua)
    with db_conn() as conn:
        write_audit(conn, user["org_id"], email, "login", user["id"], {}, ip)
    _set_session_cookie(response, token)
    return {
        "token": token,
        "expires_at": expires_at,
        "user": {
            "id": user["id"],
            "email": user["email"],
            "name": user["name"],
            "role": user["role"],
            "org_id": user["org_id"],
            "org_name": user["org_name"],
            "org_slug": user["org_slug"],
            "org_plan": user["org_plan"],
        },
    }


@router.post("/signup", status_code=201, dependencies=[Depends(enforce_rate_limit("signup", 15, 60))])
async def signup(body: SignupRequest, request: Request, response: Response) -> dict[str, Any]:
    email = body.email.strip().lower()
    if "@" not in email or "." not in email.split("@")[-1]:
        raise HTTPException(status_code=400, detail="Valid email address required")
    org_id = new_id("org")
    user_id = new_id("usr")
    now = utcnow()
    slug = _slugify(body.org_name)
    with db_conn() as conn:
        existing = conn.execute("SELECT id FROM users WHERE email = ?", (email,)).fetchone()
        if existing:
            raise HTTPException(status_code=409, detail="An account with that email already exists")
        conn.execute(
            "INSERT INTO organizations (id, name, slug, plan, created_at) VALUES (?, ?, ?, ?, ?)",
            (org_id, body.org_name.strip(), slug, body.plan, now),
        )
        seed_org_defaults(conn, org_id, include_ertech_vlans=False)
        conn.execute(
            """
            INSERT INTO users (id, org_id, email, name, role, password_hash, created_at)
            VALUES (?, ?, ?, ?, 'admin', ?, ?)
            """,
            (user_id, org_id, email, body.name.strip(), hash_password(body.password), now),
        )
        write_audit(conn, org_id, email, "org_signup", org_id, {"org_name": body.org_name.strip(), "plan": body.plan}, client_ip(request))

    token, expires_at = create_session(user_id, org_id, ip=client_ip(request), user_agent=request.headers.get("User-Agent", ""))
    _set_session_cookie(response, token)
    return {
        "token": token,
        "expires_at": expires_at,
        "user": {
            "id": user_id,
            "email": email,
            "name": body.name.strip(),
            "role": "admin",
            "org_id": org_id,
            "org_name": body.org_name.strip(),
            "org_slug": slug,
            "org_plan": body.plan,
        },
    }


@router.post("/logout")
async def logout(request: Request, response: Response) -> dict[str, bool]:
    token = extract_session_token(request)
    delete_session(token)
    response.delete_cookie(SESSION_COOKIE_NAME, path="/")
    return {"ok": True}


@router.get("/me")
async def me(user: dict[str, Any] = Depends(get_current_user)) -> dict[str, Any]:
    return {"user": user}


@router.post("/password")
async def change_password(
    body: ChangePasswordRequest,
    request: Request,
    user: dict[str, Any] = Depends(get_current_user),
) -> dict[str, bool]:
    with db_conn() as conn:
        row = conn.execute("SELECT password_hash FROM users WHERE id = ?", (user["user_id"],)).fetchone()
        if not row or not verify_password(body.current_password, row["password_hash"]):
            raise HTTPException(status_code=400, detail="Current password is incorrect")
        conn.execute(
            "UPDATE users SET password_hash = ? WHERE id = ?",
            (hash_password(body.new_password), user["user_id"]),
        )
        write_audit(conn, user["org_id"], user["email"], "password_changed", user["user_id"], {}, client_ip(request))
    return {"ok": True}


@router.get("/users")
async def list_org_users(user: dict[str, Any] = Depends(require_role("superadmin", "admin"))) -> dict[str, Any]:
    with db_conn() as conn:
        rows = conn.execute(
            "SELECT id, email, name, role, created_at, last_login FROM users WHERE org_id = ? ORDER BY created_at ASC",
            (user["org_id"],),
        ).fetchall()
    return {"users": [dict(r) for r in rows]}


@router.post("/users", status_code=201)
async def create_org_user(
    body: CreateUserRequest,
    request: Request,
    user: dict[str, Any] = Depends(require_role("superadmin", "admin")),
) -> dict[str, Any]:
    email = body.email.strip().lower()
    uid = new_id("usr")
    with db_conn() as conn:
        enforce_org_quota(conn, user["org_id"], "users")
        if conn.execute("SELECT id FROM users WHERE email = ?", (email,)).fetchone():
            raise HTTPException(status_code=409, detail="Email already registered")
        conn.execute(
            """
            INSERT INTO users (id, org_id, email, name, role, password_hash, created_at)
            VALUES (?, ?, ?, ?, ?, ?, ?)
            """,
            (uid, user["org_id"], email, body.name.strip(), body.role, hash_password(body.password), utcnow()),
        )
        write_audit(conn, user["org_id"], user["email"], "user_created", uid, {"email": email, "role": body.role}, client_ip(request))
    return {"id": uid, "email": email, "name": body.name.strip(), "role": body.role}
