"""Authentication, RBAC, token hashing, and rate limiting for ERTech AegisShield."""

from __future__ import annotations

import hashlib
import hmac
import secrets
import threading
import time
from collections import defaultdict, deque
from datetime import datetime, timedelta, timezone
from typing import Any

from fastapi import Depends, HTTPException, Request, WebSocket, status

from server import config
from server.database import db_conn, new_id, utcnow

SESSION_COOKIE_NAME = "aegis_session"
PBKDF2_ITERATIONS = 260_000


def hash_password(password: str) -> str:
    salt = secrets.token_bytes(16)
    dk = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt, PBKDF2_ITERATIONS)
    return f"pbkdf2_sha256${PBKDF2_ITERATIONS}${salt.hex()}${dk.hex()}"


def verify_password(password: str, stored_hash: str) -> bool:
    try:
        algo, iters_str, salt_hex, dk_hex = stored_hash.split("$", 3)
        if algo != "pbkdf2_sha256":
            return False
        iters = int(iters_str)
        salt = bytes.fromhex(salt_hex)
        expected = bytes.fromhex(dk_hex)
    except (ValueError, TypeError):
        return False
    actual = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt, iters)
    return hmac.compare_digest(actual, expected)


def hash_token(raw_token: str) -> str:
    return hashlib.sha256(raw_token.encode("utf-8")).hexdigest()


def generate_token(nbytes: int = 32) -> str:
    return secrets.token_urlsafe(nbytes)


def verify_secret(raw_secret: str, expected_hash: str) -> bool:
    return hmac.compare_digest(hash_token(raw_secret), expected_hash)


def create_session(user_id: str, org_id: str, ip: str = "", user_agent: str = "") -> tuple[str, str]:
    raw_token = generate_token(32)
    expires_at = (datetime.now(timezone.utc) + timedelta(hours=config.SESSION_TTL_HOURS)).isoformat()
    with db_conn() as conn:
        conn.execute(
            """
            INSERT INTO sessions (token_hash, user_id, org_id, expires_at, ip, user_agent, created_at)
            VALUES (?, ?, ?, ?, ?, ?, ?)
            """,
            (hash_token(raw_token), user_id, org_id, expires_at, ip[:64], user_agent[:256], utcnow()),
        )
        conn.execute("UPDATE users SET last_login = ? WHERE id = ?", (utcnow(), user_id))
    return raw_token, expires_at


def delete_session(raw_token: str) -> None:
    if not raw_token:
        return
    with db_conn() as conn:
        conn.execute("DELETE FROM sessions WHERE token_hash = ?", (hash_token(raw_token),))


def _lookup_session(raw_token: str) -> dict[str, Any] | None:
    if not raw_token:
        return None
    token_hash = hash_token(raw_token)
    with db_conn() as conn:
        row = conn.execute(
            """
            SELECT s.org_id, s.expires_at, u.id AS user_id, u.email, u.name, u.role,
                   o.name AS org_name, o.slug AS org_slug, o.plan AS org_plan
            FROM sessions s
            JOIN users u ON u.id = s.user_id
            JOIN organizations o ON o.id = s.org_id
            WHERE s.token_hash = ?
            """,
            (token_hash,),
        ).fetchone()
    if not row:
        return None
    try:
        exp = datetime.fromisoformat(row["expires_at"])
        if exp.tzinfo is None:
            exp = exp.replace(tzinfo=timezone.utc)
        if exp < datetime.now(timezone.utc):
            delete_session(raw_token)
            return None
    except ValueError:
        return None
    return dict(row)


def extract_session_token(request: Request) -> str:
    cookie_tok = request.cookies.get(SESSION_COOKIE_NAME, "")
    if cookie_tok:
        return cookie_tok
    auth_hdr = request.headers.get("Authorization", "")
    if auth_hdr.lower().startswith("bearer "):
        return auth_hdr[7:].strip()
    return request.headers.get("X-Session-Token", "").strip()


def _lookup_api_key(raw_key: str) -> dict[str, Any] | None:
    if not raw_key or not raw_key.startswith("aegisk_"):
        return None
    key_hash = hash_token(raw_key)
    with db_conn() as conn:
        row = conn.execute(
            """
            SELECT k.id AS key_id, k.org_id, k.name AS key_name, k.scopes_json, k.revoked,
                   o.name AS org_name, o.slug AS org_slug, o.plan AS org_plan
            FROM api_keys k
            JOIN organizations o ON o.id = k.org_id
            WHERE k.key_hash = ?
            """,
            (key_hash,),
        ).fetchone()
        if not row or row["revoked"]:
            return None
        conn.execute("UPDATE api_keys SET last_used_at = ? WHERE id = ?", (utcnow(), row["key_id"]))
    import json

    try:
        scopes = json.loads(row["scopes_json"])
    except Exception:
        scopes = ["read"]
    role = "admin" if "write" in scopes or "admin" in scopes else "viewer"
    return {
        "user_id": f"apikey:{row['key_id']}",
        "email": f"apikey:{row['key_name']}",
        "name": row["key_name"],
        "role": role,
        "org_id": row["org_id"],
        "org_name": row["org_name"],
        "org_slug": row["org_slug"],
        "org_plan": row["org_plan"],
        "api_key_scopes": scopes,
    }


def extract_api_key(request: Request) -> str:
    auth_hdr = request.headers.get("Authorization", "")
    if auth_hdr.lower().startswith("apikey "):
        return auth_hdr[7:].strip()
    return request.headers.get("X-API-Key", "").strip()


async def get_current_user(request: Request) -> dict[str, Any]:
    api_key = extract_api_key(request)
    if api_key:
        ak_user = _lookup_api_key(api_key)
        if ak_user:
            return ak_user
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid or revoked API key",
        )
    token = extract_session_token(request)
    session = _lookup_session(token)
    if not session:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Authentication required",
        )
    return session


async def get_current_relay(request: Request) -> dict[str, Any]:
    relay_id = request.headers.get("X-Relay-Id", "").strip()
    relay_secret = request.headers.get("X-Relay-Secret", "").strip()
    if not relay_id or not relay_secret:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Missing relay credentials",
        )
    with db_conn() as conn:
        row = conn.execute("SELECT * FROM relay_sensors WHERE id = ?", (relay_id,)).fetchone()
    if not row or not verify_secret(relay_secret, row["relay_secret_hash"]):
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid relay credentials",
        )
    return dict(row)


def enforce_org_quota(conn, org_id: str, resource: str) -> None:
    """Enforce SaaS plan quotas (endpoints, relays, vlans, users, api_keys)."""
    from server.database import get_org_plan_limits

    plan_key, limits = get_org_plan_limits(conn, org_id)
    table_map = {
        "endpoints": ("endpoints", "max_endpoints"),
        "relays": ("relay_sensors", "max_relays"),
        "vlans": ("vlans", "max_vlans"),
        "users": ("users", "max_users"),
        "api_keys": ("api_keys", "max_api_keys"),
    }
    if resource not in table_map:
        return
    table, limit_key = table_map[resource]
    if resource == "api_keys":
        count = conn.execute(f"SELECT COUNT(*) AS c FROM {table} WHERE org_id = ? AND revoked = 0", (org_id,)).fetchone()["c"]
    else:
        count = conn.execute(f"SELECT COUNT(*) AS c FROM {table} WHERE org_id = ?", (org_id,)).fetchone()["c"]
    cap = int(limits[limit_key])
    if count >= cap:
        raise HTTPException(
            status_code=status.HTTP_402_PAYMENT_REQUIRED,
            detail=f"{limits['name']} plan limit reached for {resource} ({count}/{cap}). Upgrade your plan in Org & Settings.",
        )


def require_role(*allowed_roles: str):
    async def _checker(user: dict[str, Any] = Depends(get_current_user)) -> dict[str, Any]:
        if user["role"] not in allowed_roles:
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail="Insufficient permissions for this action",
            )
        return user

    return _checker


async def authenticate_websocket(websocket: WebSocket) -> dict[str, Any] | None:
    token = websocket.cookies.get(SESSION_COOKIE_NAME, "")
    if not token:
        token = websocket.query_params.get("token", "").strip()
    if not token:
        auth_hdr = websocket.headers.get("authorization", "")
        if auth_hdr.lower().startswith("bearer "):
            token = auth_hdr[7:].strip()
    return _lookup_session(token)


async def get_current_agent(request: Request) -> dict[str, Any]:
    agent_id = request.headers.get("X-Agent-Id", "").strip()
    agent_secret = request.headers.get("X-Agent-Secret", "").strip()
    if not agent_id or not agent_secret:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Missing agent credentials",
        )
    with db_conn() as conn:
        row = conn.execute(
            "SELECT * FROM endpoints WHERE id = ?",
            (agent_id,),
        ).fetchone()
    if not row or not verify_secret(agent_secret, row["device_secret_hash"]):
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid agent credentials",
        )
    return dict(row)


def client_ip(request: Request) -> str:
    cf_ip = request.headers.get("CF-Connecting-IP", "").strip()
    if cf_ip:
        return cf_ip[:64]
    fwd = request.headers.get("X-Forwarded-For", "")
    if fwd:
        return fwd.split(",")[0].strip()[:64]
    if request.client:
        return str(request.client.host)[:64]
    return "unknown"


class BruteForceGuard:
    """Tracks failed login attempts per IP and enforces temporary lockouts."""

    def __init__(self) -> None:
        self._fails: dict[str, deque[float]] = defaultdict(deque)
        self._locked_until: dict[str, float] = {}
        self._lock = threading.Lock()

    def is_locked(self, ip: str) -> int:
        if not ip or ip in ("127.0.0.1", "::1", "testclient"):
            return 0
        now = time.monotonic()
        with self._lock:
            until = self._locked_until.get(ip, 0.0)
            if until > now:
                return int(until - now)
            if ip in self._locked_until:
                del self._locked_until[ip]
            return 0

    def record_failure(self, ip: str, window_sec: float = 600.0) -> tuple[int, bool]:
        if not ip:
            return 0, False
        now = time.monotonic()
        cutoff = now - window_sec
        with self._lock:
            dq = self._fails[ip]
            while dq and dq[0] < cutoff:
                dq.popleft()
            dq.append(now)
            count = len(dq)
            if count >= config.BRUTE_FORCE_MAX_FAILS and ip not in ("127.0.0.1", "::1", "testclient"):
                self._locked_until[ip] = now + config.BRUTE_FORCE_LOCKOUT_SEC
                dq.clear()
                return count, True
            return count, False

    def clear(self, ip: str) -> None:
        with self._lock:
            self._fails.pop(ip, None)
            self._locked_until.pop(ip, None)

    def reset(self) -> None:
        with self._lock:
            self._fails.clear()
            self._locked_until.clear()


brute_force_guard = BruteForceGuard()


class SlidingWindowRateLimiter:
    """Thread-safe per-key sliding-window rate limiter."""

    def __init__(self) -> None:
        self._hits: dict[str, deque[float]] = defaultdict(deque)
        self._lock = threading.Lock()

    def check(self, key: str, limit: int, window_sec: float = 60.0) -> bool:
        now = time.monotonic()
        cutoff = now - window_sec
        with self._lock:
            dq = self._hits[key]
            while dq and dq[0] < cutoff:
                dq.popleft()
            if len(dq) >= limit:
                return False
            dq.append(now)
            return True

    def reset(self) -> None:
        with self._lock:
            self._hits.clear()


rate_limiter = SlidingWindowRateLimiter()


def enforce_rate_limit(bucket: str, limit: int, window_sec: float = 60.0):
    async def _dep(request: Request) -> None:
        ip = client_ip(request)
        if not rate_limiter.check(f"{bucket}:{ip}", limit, window_sec):
            raise HTTPException(
                status_code=status.HTTP_429_TOO_MANY_REQUESTS,
                detail="Rate limit exceeded. Please wait before retrying.",
            )

    return _dep


def create_enrollment_token(
    org_id: str,
    label: str,
    created_by: str,
    max_uses: int = 10,
    ttl_hours: int = 24,
    policy_id: str | None = None,
) -> dict[str, Any]:
    raw_token = f"aegis_{generate_token(24)}"
    tok_id = new_id("tok")
    expires_at = (datetime.now(timezone.utc) + timedelta(hours=max(1, min(ttl_hours, 720)))).isoformat()
    with db_conn() as conn:
        if not policy_id:
            p = conn.execute(
                "SELECT id FROM policies WHERE org_id = ? ORDER BY created_at ASC LIMIT 1",
                (org_id,),
            ).fetchone()
            policy_id = p["id"] if p else None
        conn.execute(
            """
            INSERT INTO enrollment_tokens (
                id, org_id, token_hash, label, max_uses, uses, expires_at,
                policy_id, created_by, revoked, created_at
            ) VALUES (?, ?, ?, ?, ?, 0, ?, ?, ?, 0, ?)
            """,
            (
                tok_id,
                org_id,
                hash_token(raw_token),
                label[:100],
                max(1, min(max_uses, 1000)),
                expires_at,
                policy_id,
                created_by,
                utcnow(),
            ),
        )
    return {
        "id": tok_id,
        "token": raw_token,
        "label": label,
        "max_uses": max_uses,
        "expires_at": expires_at,
        "policy_id": policy_id,
    }
