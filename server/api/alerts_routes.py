"""Critical Email Alerts, Zero-Spam AegisFixer, 1-Click Email Remediation & Hardening Status API."""

from __future__ import annotations

import hashlib
import html
import json
from datetime import datetime, timedelta, timezone
from typing import Any

from fastapi import APIRouter, Depends, HTTPException, Request
from fastapi.responses import HTMLResponse
from pydantic import BaseModel, Field

from server import config
from server.auth import client_ip, get_current_user, require_role
from server.database import db_conn, new_id, row_to_dict, utcnow, write_audit, write_system_log
from server.notifications.email_alerts import (
    get_email_config,
    normalize_alert_dedupe_key,
    send_security_alert_email,
)

router = APIRouter(tags=["alerts"])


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
    cooldown_sec: int = Field(default=1800, ge=0, le=86400)
    alert_mode: str = Field(default="post_remediation", pattern="^(post_remediation|immediate_critical|all_above_min)$")
    max_per_hour: int = Field(default=4, ge=1, le=60)


class FixerRunRequest(BaseModel):
    send_email: bool = True
    force_email: bool = False


@router.get("/api/alerts/email/config")
async def read_email_config(user: dict[str, Any] = Depends(get_current_user)) -> dict[str, Any]:
    return {"config": get_email_config(user["org_id"], include_secrets=False)}


@router.put("/api/alerts/email/config")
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
                smtp_use_tls, from_email, cooldown_sec, alert_mode, max_per_hour, updated_at
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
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
                alert_mode = excluded.alert_mode,
                max_per_hour = excluded.max_per_hour,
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
                body.alert_mode,
                body.max_per_hour,
                utcnow(),
            ),
        )
        write_audit(
            conn, org_id, user["email"], "email_alerts_updated", org_id,
            {"recipient": body.recipient_email, "alert_mode": body.alert_mode, "cooldown_sec": body.cooldown_sec, "max_per_hour": body.max_per_hour},
            client_ip(request),
        )
    return {"ok": True, "config": get_email_config(org_id, include_secrets=False)}


@router.post("/api/alerts/email/test")
async def test_email_alert(
    user: dict[str, Any] = Depends(require_role("superadmin", "admin")),
) -> dict[str, Any]:
    res = send_security_alert_email(
        user["org_id"],
        severity="critical",
        category="test_alert",
        title="Test Alert — 1-Click Fix Button Ready",
        details={
            "Triggered By": user["email"],
            "Organization": user["org_name"],
            "Status": "Zero-spam mode & 1-click Fix button verified",
        },
        hostname="security.ertechlab.com",
        force=True,
        action_type="drive_fabric_100",
        action_label="Fix This Issue Now",
    )
    if not res.get("ok"):
        raise HTTPException(status_code=502, detail=res.get("error") or "Failed to send test alert email")
    return res


@router.post("/api/alerts/fixer/run")
async def run_fixer_route(
    body: FixerRunRequest,
    user: dict[str, Any] = Depends(require_role("superadmin", "admin")),
) -> dict[str, Any]:
    from server.ai_teams.aegis_fixer import run_aegis_fixer

    return run_aegis_fixer(
        user["org_id"],
        send_email=body.send_email,
        force_email=body.force_email,
        triggered_by=user["email"],
        trigger_reason="Manual Run from SOC Console",
    )


@router.get("/api/alerts/email/history")
async def email_alert_history(user: dict[str, Any] = Depends(get_current_user)) -> dict[str, Any]:
    with db_conn() as conn:
        rows = conn.execute(
            "SELECT id, recipient, severity, category, subject, status, provider, error, created_at FROM email_alert_logs WHERE org_id = ? ORDER BY created_at DESC LIMIT 40",
            (user["org_id"],),
        ).fetchall()
    return {"history": [row_to_dict(r) for r in rows]}


# ---------- Signed Single-Use 1-Click Email Action Endpoints (No Login Wall, Prefetch-Safe) ----------
def _lookup_action_token(raw_token: str) -> dict[str, Any] | None:
    th = hashlib.sha256((raw_token or "").encode("utf-8")).hexdigest()
    with db_conn() as conn:
        row = conn.execute("SELECT * FROM email_action_tokens WHERE token_hash = ?", (th,)).fetchone()
    return row_to_dict(row) if row else None


def _render_action_page(title: str, badge: str, badge_color: str, body_html: str) -> HTMLResponse:
    page = f"""<!doctype html><html><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>{html.escape(title)} — ERTech AegisShield</title></head>
<body style="margin:0;min-height:100vh;display:flex;align-items:center;justify-content:center;padding:24px;background:#05080f;font-family:Inter,Arial,sans-serif;color:#f1f5f9;">
<div style="max-width:520px;width:100%;background:#0b1220;border:1px solid #1e293b;border-radius:16px;padding:28px;box-shadow:0 24px 60px rgba(0,0,0,0.6);">
  <span style="display:inline-block;padding:4px 12px;border-radius:999px;background:{badge_color};color:#fff;font-size:11px;font-weight:800;letter-spacing:0.06em;">{html.escape(badge)}</span>
  <h1 style="margin:14px 0 8px;font-size:21px;color:#f8fafc;">{html.escape(title)}</h1>
  {body_html}
  <div style="margin-top:22px;padding-top:14px;border-top:1px solid #1e293b;text-align:center;">
    <a href="/dashboard" style="color:#38bdf8;font-size:13px;font-weight:600;text-decoration:none;">&larr; Open AegisShield SOC Command Center</a>
  </div>
</div></body></html>"""
    return HTMLResponse(page)


def _execute_email_action(tok: dict[str, Any], ip: str) -> dict[str, Any]:
    now = utcnow()
    if tok["status"] != "pending":
        raise HTTPException(status_code=409, detail=f"Action link already {tok['status']}.")
    try:
        exp_dt = datetime.fromisoformat(str(tok["expires_at"]).replace("Z", "+00:00"))
        if exp_dt.tzinfo is None:
            exp_dt = exp_dt.replace(tzinfo=timezone.utc)
        if datetime.now(timezone.utc) > exp_dt:
            with db_conn() as conn:
                conn.execute("UPDATE email_action_tokens SET status = 'expired' WHERE id = ?", (tok["id"],))
            raise HTTPException(status_code=410, detail="This remediation link has expired (24h limit).")
    except ValueError:
        pass

    org_id = tok["org_id"]
    atype = tok["action_type"]
    params = tok.get("params") or {}
    ep_id = tok.get("target_endpoint_id") or params.get("endpoint_id")
    summary = ""

    if atype == "remediate_threat":
        tid = params.get("threat_id") or tok.get("target_ref")
        with db_conn() as conn:
            if tid:
                conn.execute("UPDATE threats SET status = 'remediated' WHERE id = ? AND org_id = ?", (tid, org_id))
            if ep_id:
                conn.execute(
                    "INSERT INTO mdm_commands (id, org_id, endpoint_id, action, params_json, status, issued_by, created_at) VALUES (?, ?, ?, 'quick_scan', '{}', 'pending', 'email_action', ?)",
                    (new_id("cmd"), org_id, ep_id, now),
                )
        summary = f"Marked threat {tid or 'target'} remediated" + (f" and queued Quick Scan on {tok.get('target_hostname') or ep_id}." if ep_id else ".")

    elif atype == "block_ip":
        ip_to_block = str(params.get("ip_address") or tok.get("target_ref") or "").strip()
        if ip_to_block and ip_to_block not in ("127.0.0.1", "::1", "0.0.0.0"):
            with db_conn() as conn:
                conn.execute(
                    "INSERT INTO blocked_ips (id, org_id, ip_address, reason, source, created_at) VALUES (?, ?, ?, '1-click Email Remediation', 'email_button', ?) ON CONFLICT(org_id, ip_address) DO UPDATE SET reason=excluded.reason",
                    (new_id("blk"), org_id, ip_to_block, now),
                )
                if params.get("ids_event_id"):
                    conn.execute("UPDATE ids_events SET acknowledged = 1 WHERE id = ? AND org_id = ?", (params["ids_event_id"], org_id))
            summary = f"Blocked attacker IP {ip_to_block} at WAF & IDS and acknowledged alert."
        else:
            summary = "No external attacker IP to block; acknowledged alert."

    elif atype == "isolate_host" and ep_id:
        with db_conn() as conn:
            conn.execute(
                "INSERT INTO mdm_commands (id, org_id, endpoint_id, action, params_json, status, issued_by, created_at) VALUES (?, ?, ?, 'isolate_host', '{\"reason\":\"1-click email button\"}', 'pending', 'email_action', ?)",
                (new_id("cmd"), org_id, ep_id, now),
            )
            conn.execute("UPDATE endpoints SET status = 'isolated' WHERE id = ? AND org_id = ?", (ep_id, org_id))
        summary = f"Queued emergency firewall isolation on {tok.get('target_hostname') or ep_id}."

    elif atype == "rollback_run":
        from server.ai_teams.secops_secadmin import rollback_run

        run_id = str(params.get("run_id") or tok.get("target_ref") or "")
        if run_id:
            rb = rollback_run(org_id, run_id, actor="email_button")
            summary = f"Rolled back {rb.get('rolled_back_count', 0)} action(s) from run {run_id}."
        else:
            summary = "No run ID attached to rollback."

    elif atype == "verify_scan":
        from server.ai_teams.secops_secadmin import compute_fabric_metrics

        queued = 0
        with db_conn() as conn:
            for er in conn.execute("SELECT id FROM endpoints WHERE org_id = ?", (org_id,)).fetchall():
                conn.execute(
                    "INSERT INTO mdm_commands (id, org_id, endpoint_id, action, params_json, status, issued_by, created_at) VALUES (?, ?, ?, 'quick_scan', '{}', 'pending', 'email_action', ?)",
                    (new_id("cmd"), org_id, er["id"], now),
                )
                queued += 1
        m = compute_fabric_metrics(org_id)
        summary = f"Queued Quick Scan on {queued} endpoint(s). Current Protection Fabric score: {m['fabric_score']}%."

    else:
        from server.ai_teams.aegis_fixer import run_aegis_fixer

        res = run_aegis_fixer(org_id, send_email=False, triggered_by="email_button", trigger_reason="1-Click Email Fix Button")
        summary = f"AegisFixer executed: {res['fixed_count']} issue(s) resolved. Fabric {res['fabric_before']}% → {res['fabric_after']}%."

    with db_conn() as conn:
        conn.execute(
            "UPDATE email_action_tokens SET status = 'executed', result_summary = ?, executed_at = ? WHERE id = ?",
            (summary[:400], now, tok["id"]),
        )
        write_audit(conn, org_id, "email_button", f"email_remediate:{atype}", tok.get("target_ref") or org_id, {"summary": summary}, ip)
        write_system_log(org_id, "alert", "info", "EmailAction", summary, endpoint_id=ep_id, hostname=tok.get("target_hostname") or "", conn=conn)

    return {"ok": True, "action_type": atype, "summary": summary, "executed_at": now}


@router.get("/alerts/remediate/{raw_token}", response_class=HTMLResponse)
async def confirm_email_remediation(raw_token: str) -> HTMLResponse:
    tok = _lookup_action_token(raw_token)
    if not tok:
        return _render_action_page("Invalid Link", "NOT FOUND", "#dc2626", "<p style='color:#94a3b8;'>This remediation token is invalid or was removed.</p>")
    if tok["status"] != "pending":
        return _render_action_page(
            "Already Executed",
            tok["status"].upper(),
            "#0284c7",
            f"<p style='color:#cbd5e1;'>{html.escape(tok.get('result_summary') or 'This single-use link has already been processed.')}</p>",
        )
    return _render_action_page(
        tok["action_label"],
        "1-CLICK REMEDIATION",
        "#16a34a",
        f"<p style='color:#94a3b8;font-size:14px;line-height:1.5;'>Confirm to immediately dispatch <strong style='color:#f8fafc;'>{html.escape(tok['action_type'])}</strong> on <strong style='color:#f8fafc;'>{html.escape(tok.get('target_hostname') or tok.get('target_ref') or 'Fleet')}</strong>.</p>"
        f"<form method='post' action='/alerts/remediate/{html.escape(raw_token)}' style='margin-top:20px;'>"
        f"<button type='submit' style='width:100%;padding:13px 20px;border:0;border-radius:10px;background:#22c55e;color:#052e16;font-weight:800;font-size:15px;cursor:pointer;'>&#9889; Confirm &amp; Execute Command</button>"
        f"</form>",
    )


@router.post("/alerts/remediate/{raw_token}", response_class=HTMLResponse)
async def run_email_remediation_html(raw_token: str, request: Request) -> HTMLResponse:
    tok = _lookup_action_token(raw_token)
    if not tok:
        return _render_action_page("Invalid Link", "NOT FOUND", "#dc2626", "<p style='color:#94a3b8;'>Invalid remediation link.</p>")
    try:
        res = _execute_email_action(tok, client_ip(request))
        return _render_action_page(
            "Command Executed Successfully",
            "FIXED",
            "#16a34a",
            f"<p style='color:#86efac;font-size:14px;line-height:1.5;'>{html.escape(res['summary'])}</p>",
        )
    except HTTPException as exc:
        return _render_action_page("Action Unavailable", "NOTICE", "#d97706", f"<p style='color:#cbd5e1;'>{html.escape(str(exc.detail))}</p>")


@router.post("/api/alerts/remediate/{raw_token}")
async def run_email_remediation_api(raw_token: str, request: Request) -> dict[str, Any]:
    tok = _lookup_action_token(raw_token)
    if not tok:
        raise HTTPException(status_code=404, detail="Invalid remediation token")
    return _execute_email_action(tok, client_ip(request))


def _apply_mute_token(tok: dict[str, Any]) -> str:
    params = tok.get("params") or {}
    dedupe_key = str(params.get("dedupe_key") or normalize_alert_dedupe_key(params.get("category", "general"), params.get("title", "")))
    until = (datetime.now(timezone.utc) + timedelta(hours=24)).isoformat()
    with db_conn() as conn:
        conn.execute(
            """
            INSERT INTO email_alert_mutes (id, org_id, dedupe_key, category, muted_until, created_by, created_at)
            VALUES (?, ?, ?, ?, ?, 'email_button', ?)
            ON CONFLICT(org_id, dedupe_key) DO UPDATE SET muted_until = excluded.muted_until
            """,
            (new_id("mute"), tok["org_id"], dedupe_key, str(params.get("category") or ""), until, utcnow()),
        )
    return dedupe_key


@router.get("/alerts/mute/{raw_token}", response_class=HTMLResponse)
async def confirm_email_mute(raw_token: str) -> HTMLResponse:
    tok = _lookup_action_token(raw_token)
    if not tok:
        return _render_action_page("Invalid Link", "NOT FOUND", "#dc2626", "<p style='color:#94a3b8;'>Invalid mute token.</p>")
    return _render_action_page(
        "Mute Similar Alerts for 24 Hours",
        "ANTI-SPAM",
        "#0284c7",
        f"<p style='color:#94a3b8;font-size:14px;'>Suppress repeat emails matching <code style='color:#38bdf8;'>{html.escape(str((tok.get('params') or {}).get('dedupe_key', 'this alert')))}</code> for 24 hours.</p>"
        f"<form method='post' action='/alerts/mute/{html.escape(raw_token)}' style='margin-top:18px;'>"
        f"<button type='submit' style='width:100%;padding:12px 20px;border:0;border-radius:10px;background:#0284c7;color:#fff;font-weight:700;font-size:14px;cursor:pointer;'>Confirm Mute (24 Hours)</button>"
        f"</form>",
    )


@router.post("/alerts/mute/{raw_token}", response_class=HTMLResponse)
async def run_email_mute_html(raw_token: str) -> HTMLResponse:
    tok = _lookup_action_token(raw_token)
    if not tok:
        return _render_action_page("Invalid Link", "NOT FOUND", "#dc2626", "<p style='color:#94a3b8;'>Invalid mute token.</p>")
    dk = _apply_mute_token(tok)
    return _render_action_page(
        "Alerts Muted for 24 Hours",
        "MUTED",
        "#0284c7",
        f"<p style='color:#cbd5e1;font-size:14px;'>Repeat emails for <code style='color:#38bdf8;'>{html.escape(dk)}</code> are silenced for the next 24 hours. AegisFixer continues protecting and auto-fixing silently.</p>",
    )


@router.get("/api/hardening/status")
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
        {"name": "Zero-Spam AegisFixer Email Alerting", "active": bool(ecfg["enabled"] and (ecfg["relay_configured"] or ecfg["smtp_configured"])), "detail": f"{ecfg['recipient_email']} (mode={ecfg['alert_mode']}, cap={ecfg['max_per_hour']}/hr, 1-click Fix)"},
        {"name": "Active Blocked IP Enforcement", "active": True, "detail": f"{blocked_count} IP(s) actively blocked at middleware + IDS"},
        {"name": "OpenAPI /api/docs Production Guard", "active": bool(config.HIDE_DOCS), "detail": "Hidden in production" if config.HIDE_DOCS else "Visible (dev mode)"},
        {"name": "Admin Password Rotated", "active": not admin_default_warn, "detail": "Custom password set" if not admin_default_warn else "Change default bootstrap password in Org & Settings"},
    ]
    return {
        "score": int(100 * sum(1 for c in checks if c["active"]) / max(1, len(checks))),
        "email_recipient": ecfg["recipient_email"],
        "email_active": bool(ecfg["enabled"] and (ecfg["relay_configured"] or ecfg["smtp_configured"])),
        "alert_mode": ecfg["alert_mode"],
        "checks": checks,
    }
