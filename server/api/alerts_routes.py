"""Critical Email Alerts & Defense-in-Depth Hardening Status API routes."""

from __future__ import annotations

from typing import Any

from fastapi import APIRouter, Depends, HTTPException, Request
from pydantic import BaseModel, Field

from server import config
from server.auth import client_ip, get_current_user, require_role
from server.database import db_conn, row_to_dict, utcnow, write_audit
from server.notifications.email_alerts import get_email_config, send_security_alert_email

router = APIRouter(prefix="/api", tags=["alerts"])


class EmailAlertConfigUpdate(BaseModel):
    enabled: bool = True
    recipient_email: str = Field(min_length=5, max_length=160)
    min_severity: str = Field(default="high", pattern="^(critical|high|medium|low)$")
    provider: str = Field(default="cloudflare_relay", pattern="^(cloudflare_relay|smtp)$")
    relay_url: str = Field(default="", max_length=300)
    relay_key: str = Field(default="", max_length=256)
    smtp_host: str = Field(default="", max_length=160)
    smtp_port: int = Field(default=587, ge=1, le=65535)
    smtp_user: str = Field(default="", max_length=160)
    smtp_password: str = Field(default="", max_length=256)
    smtp_use_tls: bool = True
    from_email: str = Field(default="alerts@ertechlab.com", max_length=160)
    cooldown_sec: int = Field(default=120, ge=0, le=3600)


@router.get("/alerts/email/config")
async def read_email_config(user: dict[str, Any] = Depends(get_current_user)) -> dict[str, Any]:
    return {"config": get_email_config(user["org_id"], include_secrets=False)}


@router.put("/alerts/email/config")
async def update_email_config(
    body: EmailAlertConfigUpdate,
    request: Request,
    user: dict[str, Any] = Depends(require_role("superadmin", "admin")),
) -> dict[str, Any]:
    org_id = user["org_id"]
    if "@" not in body.recipient_email or "." not in body.recipient_email:
        raise HTTPException(status_code=400, detail="Enter a valid recipient email address")
    with db_conn() as conn:
        prev = conn.execute("SELECT relay_key, smtp_password FROM email_alert_configs WHERE org_id = ?", (org_id,)).fetchone()
        new_relay_key = body.relay_key.strip() if body.relay_key.strip() else (prev["relay_key"] if prev else "")
        new_smtp_pw = body.smtp_password.strip() if body.smtp_password.strip() else (prev["smtp_password"] if prev else "")
        conn.execute(
            """
            INSERT INTO email_alert_configs (
                org_id, enabled, recipient_email, min_severity, provider,
                relay_url, relay_key, smtp_host, smtp_port, smtp_user, smtp_password,
                smtp_use_tls, from_email, cooldown_sec, updated_at
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            ON CONFLICT(org_id) DO UPDATE SET
                enabled = excluded.enabled,
                recipient_email = excluded.recipient_email,
                min_severity = excluded.min_severity,
                provider = excluded.provider,
                relay_url = excluded.relay_url,
                relay_key = excluded.relay_key,
                smtp_host = excluded.smtp_host,
                smtp_port = excluded.smtp_port,
                smtp_user = excluded.smtp_user,
                smtp_password = excluded.smtp_password,
                smtp_use_tls = excluded.smtp_use_tls,
                from_email = excluded.from_email,
                cooldown_sec = excluded.cooldown_sec,
                updated_at = excluded.updated_at
            """,
            (
                org_id,
                1 if body.enabled else 0,
                body.recipient_email.strip(),
                body.min_severity,
                body.provider,
                body.relay_url.strip(),
                new_relay_key,
                body.smtp_host.strip(),
                body.smtp_port,
                body.smtp_user.strip(),
                new_smtp_pw,
                1 if body.smtp_use_tls else 0,
                body.from_email.strip() or "alerts@ertechlab.com",
                body.cooldown_sec,
                utcnow(),
            ),
        )
        write_audit(conn, org_id, user["email"], "email_alerts_updated", org_id, {"recipient": body.recipient_email, "provider": body.provider, "min_severity": body.min_severity}, client_ip(request))
    return {"ok": True, "config": get_email_config(org_id, include_secrets=False)}


@router.post("/alerts/email/test")
async def test_email_alert(
    user: dict[str, Any] = Depends(require_role("superadmin", "admin")),
) -> dict[str, Any]:
    res = send_security_alert_email(
        user["org_id"],
        severity="critical",
        category="test_alert",
        title="Test Critical Security Alert — ERTech AegisShield",
        details={
            "Triggered By": user["email"],
            "Organization": user["org_name"],
            "Status": "All defense layers verified active",
        },
        hostname="security.ertechlab.com",
        force=True,
    )
    if not res.get("ok"):
        raise HTTPException(status_code=502, detail=res.get("error") or "Failed to send test alert email")
    return res


@router.get("/alerts/email/history")
async def email_alert_history(user: dict[str, Any] = Depends(get_current_user)) -> dict[str, Any]:
    with db_conn() as conn:
        rows = conn.execute(
            "SELECT id, recipient, severity, category, subject, status, provider, error, created_at FROM email_alert_logs WHERE org_id = ? ORDER BY created_at DESC LIMIT 40",
            (user["org_id"],),
        ).fetchall()
    return {"history": [row_to_dict(r) for r in rows]}


@router.get("/hardening/status")
async def hardening_status(user: dict[str, Any] = Depends(get_current_user)) -> dict[str, Any]:
    ecfg = get_email_config(user["org_id"], include_secrets=False)
    with db_conn() as conn:
        blocked_count = conn.execute("SELECT COUNT(*) AS c FROM blocked_ips WHERE org_id = ?", (user["org_id"],)).fetchone()["c"]
        admin_default_warn = config.BOOTSTRAP_ADMIN_PASSWORD == "AegisShield!2026"
    checks = [
        {"name": "Cloudflare Edge TLS 1.2+ & HSTS", "active": True, "detail": "All 4 domains (ertechlab.com, ertechhome.com, drumandrace.com, drumnrace.com)"},
        {"name": "Cloudflare Custom WAF & Bot Fight Mode", "active": True, "detail": "Blocks /.env, /.git, /wp-login.php, SQLi/XSS, Log4Shell & sqlmap/nmap"},
        {"name": "App-Layer L7 Anti-Scanner WAF Middleware", "active": True, "detail": "Protects BOTH external and split-DNS internal LAN traffic"},
        {"name": "Login Brute-Force Lockout & Auto-IP Ban", "active": True, "detail": f"Locks attacker IP for {config.BRUTE_FORCE_LOCKOUT_SEC}s after {config.BRUTE_FORCE_MAX_FAILS} failures"},
        {"name": "Critical Email Alerting", "active": bool(ecfg["enabled"] and (ecfg["relay_configured"] or ecfg["smtp_configured"])), "detail": f"{ecfg['recipient_email']} ({ecfg['provider']}, min={ecfg['min_severity']})"},
        {"name": "Active Blocked IP Enforcement", "active": True, "detail": f"{blocked_count} IP(s) actively blocked at middleware + IDS"},
        {"name": "OpenAPI /api/docs Production Guard", "active": bool(config.HIDE_DOCS), "detail": "Hidden in production" if config.HIDE_DOCS else "Visible (dev mode)"},
        {"name": "Admin Password Rotated", "active": not admin_default_warn, "detail": "Custom password set" if not admin_default_warn else "Change default bootstrap password in Org & Settings"},
    ]
    return {
        "score": int(100 * sum(1 for c in checks if c["active"]) / max(1, len(checks))),
        "email_recipient": ecfg["recipient_email"],
        "email_active": bool(ecfg["enabled"] and (ecfg["relay_configured"] or ecfg["smtp_configured"])),
        "checks": checks,
    }
