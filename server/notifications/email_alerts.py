"""Zero-Spam Security Email Alerting Engine with 1-Click Fix & Mute Action Buttons.

Supports:
- alert_mode = 'post_remediation' (DEFAULT): AegisFixer fixes issues FIRST, then emails ONE clean resolution summary.
- alert_mode = 'immediate_critical': Emails critical alerts only (deduped + capped).
- alert_mode = 'all_above_min': Legacy mode for alerts >= min_severity (still deduped + capped).
Anti-spam layers:
1. Normalized dedupe key (strips jitter/IPs/ports/numbers so '38.4s' and '39.3s' coalesce).
2. Persistent SQLite cooldown across restarts (default 1800s / 30 min).
3. Hourly rate cap per org (default max_per_hour=4).
4. 1-click 24h mute link persisted in email_alert_mutes.
5. Localhost Windows dev-mode suppression (prevents double-emails alongside live prod).
"""

from __future__ import annotations

import hashlib
import html
import os
import re
import secrets
import smtplib
import sqlite3
import threading
import time
from datetime import datetime, timedelta, timezone
from email.mime.multipart import MIMEMultipart
from email.mime.text import MIMEText
from typing import Any

import httpx

from server import config
from server.database import db_conn, new_id, utcnow, write_system_log

SEV_RANK = {"low": 1, "medium": 2, "high": 3, "critical": 4}
_cooldown_lock = threading.Lock()
_cooldown_map: dict[tuple[str, str], float] = {}


def normalize_alert_dedupe_key(category: str, title: str) -> str:
    """Collapse numbers, floats, IPs, and extra whitespace so jittered alerts share one key."""
    cat = (category or "general").strip().lower()[:40]
    t = (title or "").strip().lower()
    t = re.sub(r"\b(?:\d{1,3}\.){3}\d{1,3}(?::\d+)?\b", "<ip>", t)
    t = re.sub(r"\d+\.\d+", "#", t)
    t = re.sub(r"\d+", "#", t)
    t = re.sub(r"\s+", " ", t).strip()[:90]
    return f"{cat}:{t}"


def _hash_action_token(raw_token: str) -> str:
    return hashlib.sha256((raw_token or "").encode("utf-8")).hexdigest()


def create_email_action_token(
    org_id: str,
    *,
    action_type: str,
    action_label: str,
    target_endpoint_id: str | None = None,
    target_hostname: str = "",
    target_ref: str = "",
    params: dict[str, Any] | None = None,
    ttl_hours: int = 24,
) -> str:
    """Create a cryptographically random, single-use 24h email remediation/mute token."""
    raw = secrets.token_urlsafe(28)
    tok_hash = _hash_action_token(raw)
    now_dt = datetime.now(timezone.utc)
    exp = (now_dt + timedelta(hours=max(1, ttl_hours))).isoformat()
    try:
        with db_conn() as conn:
            conn.execute(
                """
                INSERT INTO email_action_tokens (
                    id, org_id, token_hash, action_type, action_label,
                    target_endpoint_id, target_hostname, target_ref, params_json,
                    status, expires_at, created_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, 'pending', ?, ?)
                """,
                (
                    new_id("etk"),
                    org_id,
                    tok_hash,
                    action_type[:48],
                    action_label[:160],
                    target_endpoint_id,
                    target_hostname[:128],
                    target_ref[:240],
                    __import__("json").dumps(params or {}),
                    exp,
                    now_dt.isoformat(),
                ),
            )
    except sqlite3.Error:
        pass
    return raw


def _is_muted(org_id: str, dedupe_key: str) -> bool:
    now = utcnow()
    try:
        with db_conn() as conn:
            row = conn.execute(
                "SELECT 1 FROM email_alert_mutes WHERE org_id = ? AND dedupe_key = ? AND muted_until > ? LIMIT 1",
                (org_id, dedupe_key, now),
            ).fetchone()
            return bool(row)
    except sqlite3.Error:
        return False


def _sent_recently_or_capped(org_id: str, subject: str, category: str, title: str, cooldown_sec: int, max_per_hour: int) -> str | None:
    """Check persistent DB cooldown + hourly send cap so restarts never trigger spam bursts."""
    now_dt = datetime.now(timezone.utc)
    dedupe_key = normalize_alert_dedupe_key(category, title)
    try:
        with db_conn() as conn:
            if max_per_hour > 0:
                hour_ago = (now_dt - timedelta(seconds=3600)).isoformat()
                cnt = conn.execute(
                    "SELECT COUNT(*) AS c FROM email_alert_logs WHERE org_id = ? AND status = 'sent' AND created_at >= ?",
                    (org_id, hour_ago),
                ).fetchone()["c"]
                if cnt >= max_per_hour:
                    return "hourly_cap"
            if cooldown_sec > 0:
                since = (now_dt - timedelta(seconds=cooldown_sec)).isoformat()
                rows = conn.execute(
                    "SELECT category, subject FROM email_alert_logs WHERE org_id = ? AND status = 'sent' AND created_at >= ? ORDER BY created_at DESC LIMIT 80",
                    (org_id, since),
                ).fetchall()
                for r in rows:
                    prev_title = re.sub(r"^\[aegisshield[^\]]+\]\s*", "", str(r["subject"] or ""), flags=re.I)
                    if normalize_alert_dedupe_key(r["category"] or "", prev_title) == dedupe_key:
                        return "cooldown_persistent"
    except sqlite3.Error:
        return None
    return None


def get_email_config(org_id: str, include_secrets: bool = False) -> dict[str, Any]:
    with db_conn() as conn:
        row = conn.execute("SELECT * FROM email_alert_configs WHERE org_id = ?", (org_id,)).fetchone()
    if row:
        d = dict(row)
    else:
        d = {
            "org_id": org_id,
            "enabled": 1,
            "recipient_email": config.ALERT_EMAIL_DEFAULT,
            "min_severity": "high",
            "provider": "cloudflare_relay",
            "relay_url": config.EMAIL_RELAY_URL,
            "relay_key": "",
            "smtp_host": config.SMTP_HOST,
            "smtp_port": config.SMTP_PORT,
            "smtp_user": config.SMTP_USER,
            "smtp_password": "",
            "smtp_use_tls": 1,
            "from_email": config.SMTP_FROM,
            "cooldown_sec": 1800,
            "alert_mode": "post_remediation",
            "max_per_hour": 4,
            "updated_at": utcnow(),
        }
    eff_relay_url = (d.get("relay_url") or config.EMAIL_RELAY_URL or "").strip()
    eff_relay_key = (d.get("relay_key") or config.EMAIL_RELAY_KEY or "").strip()
    eff_smtp_host = (d.get("smtp_host") or config.SMTP_HOST or "").strip()
    eff_smtp_user = (d.get("smtp_user") or config.SMTP_USER or "").strip()
    eff_smtp_pass = (d.get("smtp_password") or config.SMTP_PASSWORD or "").strip()
    alert_mode = str(d.get("alert_mode") or "post_remediation")
    max_per_hour = int(d.get("max_per_hour") if d.get("max_per_hour") is not None else 4)

    if include_secrets:
        d["_eff_relay_url"] = eff_relay_url
        d["_eff_relay_key"] = eff_relay_key
        d["_eff_smtp_host"] = eff_smtp_host
        d["_eff_smtp_port"] = int(d.get("smtp_port") or config.SMTP_PORT or 587)
        d["_eff_smtp_user"] = eff_smtp_user
        d["_eff_smtp_password"] = eff_smtp_pass
        d["alert_mode"] = alert_mode
        d["max_per_hour"] = max_per_hour
        return d

    return {
        "org_id": org_id,
        "enabled": bool(d.get("enabled", 1)),
        "recipient_email": d.get("recipient_email") or config.ALERT_EMAIL_DEFAULT,
        "min_severity": d.get("min_severity") or "high",
        "provider": d.get("provider") or "cloudflare_relay",
        "relay_url": eff_relay_url,
        "relay_configured": bool(eff_relay_url and eff_relay_key),
        "smtp_host": eff_smtp_host,
        "smtp_port": int(d.get("smtp_port") or config.SMTP_PORT or 587),
        "smtp_user": eff_smtp_user,
        "smtp_use_tls": bool(d.get("smtp_use_tls", 1)),
        "smtp_configured": bool(eff_smtp_host and eff_smtp_user and eff_smtp_pass),
        "from_email": d.get("from_email") or config.SMTP_FROM,
        "cooldown_sec": int(d.get("cooldown_sec") if d.get("cooldown_sec") is not None else 1800),
        "alert_mode": alert_mode,
        "max_per_hour": max_per_hour,
        "updated_at": d.get("updated_at"),
    }


def _render_alert_bodies(
    severity: str,
    category: str,
    title: str,
    details: dict[str, Any],
    hostname: str,
    src_ip: str,
    *,
    subject_prefix: str = "",
    action_url: str = "",
    action_label: str = "Fix This Issue",
    mute_url: str = "",
) -> tuple[str, str, str]:
    sev_up = severity.upper()
    ts = utcnow()
    tag = subject_prefix or (f"AegisShield FIXED" if category.startswith("fixer:") else f"AegisShield {sev_up}")
    subject = f"[{tag}] {title[:110]}"
    base_url = (config.PUBLIC_URL or "https://security.ertechlab.com").rstrip("/")
    dashboard_url = f"{base_url}/dashboard"
    detail_lines = [f"- {k}: {v}" for k, v in (details or {}).items() if v is not None and v != ""]
    text = (
        f"ERTech AegisShield Security Notification\n"
        f"========================================\n"
        f"Severity : {sev_up}\n"
        f"Category : {category}\n"
        f"Host     : {hostname or 'N/A'}\n"
        f"Source IP: {src_ip or 'N/A'}\n"
        f"Time UTC : {ts}\n"
        f"Summary  : {title}\n\n"
        + ("\n".join(detail_lines) + "\n\n" if detail_lines else "")
        + (f"{action_label}: {action_url}\n" if action_url else "")
        + f"Open SOC Command Center: {dashboard_url}\n"
        + (f"Mute similar alerts for 24h: {mute_url}\n" if mute_url else "")
    )

    is_fixed = category.startswith("fixer:") or "FIXED" in tag
    color = "#16a34a" if is_fixed else ("#ef4444" if sev_up == "CRITICAL" else ("#f97316" if sev_up == "HIGH" else ("#f59e0b" if sev_up == "MEDIUM" else "#38bdf8")))
    badge_txt = "RESOLVED" if is_fixed else sev_up
    rows_html = "".join(
        f"<tr><td style='padding:7px 10px;color:#94a3b8;font-size:12px;border-bottom:1px solid #1e293b;width:150px;'>{html.escape(str(k))}</td>"
        f"<td style='padding:7px 10px;color:#e2e8f0;font-size:12px;font-family:monospace;border-bottom:1px solid #1e293b;'>{html.escape(str(v)[:300])}</td></tr>"
        for k, v in [("Host", hostname or "Fleet / All"), ("Source IP", src_ip or "N/A"), ("Category", category), ("Time (UTC)", ts), *list((details or {}).items())[:12]]
    )
    primary_btn_html = (
        f"<a href='{html.escape(action_url)}' style='display:inline-block;padding:11px 22px;margin:0 6px 8px;border-radius:8px;background:{'#0284c7' if is_fixed else '#22c55e'};color:{'#ffffff' if is_fixed else '#052e16'};font-weight:800;font-size:13px;text-decoration:none;'>&#9889; {html.escape(action_label)}</a>"
        if action_url
        else ""
    )
    mute_html = (
        f" &middot; <a href='{html.escape(mute_url)}' style='color:#94a3b8;text-decoration:underline;'>Mute similar alerts for 24h</a>"
        if mute_url
        else ""
    )
    html_body = f"""<!doctype html><html><body style="margin:0;padding:24px;background:#05080f;font-family:Inter,Arial,sans-serif;color:#f1f5f9;">
<div style="max-width:620px;margin:0 auto;background:#0b1220;border:1px solid #1e293b;border-radius:14px;overflow:hidden;">
  <div style="padding:18px 22px;background:linear-gradient(90deg,{color}33,#0b1220);border-bottom:1px solid #1e293b;">
    <span style="display:inline-block;padding:3px 10px;border-radius:999px;background:{color};color:#fff;font-size:11px;font-weight:700;letter-spacing:0.05em;">{badge_txt}</span>
    <span style="margin-left:8px;color:#94a3b8;font-size:12px;font-weight:600;">ERTech AegisShield v{html.escape(config.APP_VERSION)}</span>
    <h2 style="margin:10px 0 0;font-size:18px;color:#f8fafc;">{html.escape(title)}</h2>
  </div>
  <div style="padding:18px 22px;">
    <table style="width:100%;border-collapse:collapse;">{rows_html}</table>
    <div style="margin-top:22px;text-align:center;">
      {primary_btn_html}
      <a href="{html.escape(dashboard_url)}" style="display:inline-block;padding:11px 20px;margin:0 6px 8px;border-radius:8px;background:#1e293b;border:1px solid #334155;color:#f1f5f9;font-weight:700;font-size:13px;text-decoration:none;">Open Live SOC Dashboard</a>
    </div>
  </div>
  <div style="padding:12px 22px;border-top:1px solid #1e293b;font-size:11px;color:#64748b;text-align:center;">
    Zero-spam notification from ERTech AegisShield &middot; security.ertechlab.com{mute_html}
  </div>
</div></body></html>"""
    return subject, text, html_body


def _log_email_attempt(org_id: str, recipient: str, severity: str, category: str, subject: str, status: str, provider: str, error: str = "") -> None:
    try:
        with db_conn() as conn:
            conn.execute(
                """
                INSERT INTO email_alert_logs (id, org_id, recipient, severity, category, subject, status, provider, error, created_at)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (new_id("eml"), org_id, recipient[:160], severity, category[:40], subject[:200], status, provider[:40], error[:300], utcnow()),
            )
    except sqlite3.Error:
        pass


def send_security_alert_email(
    org_id: str,
    *,
    severity: str,
    category: str,
    title: str,
    details: dict[str, Any] | None = None,
    hostname: str = "",
    src_ip: str = "",
    force: bool = False,
    subject_prefix: str = "",
    action_type: str = "",
    action_label: str = "Fix This Issue",
    action_endpoint_id: str | None = None,
    action_target_ref: str = "",
    action_params: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Send a zero-spam security notification email with signed 1-click Fix & Mute buttons."""
    # Guard against duplicate emails from local Windows dev server running alongside prod
    if (
        not force
        and "PYTEST_CURRENT_TEST" not in os.environ
        and os.name == "nt"
        and (not config.PUBLIC_URL or "127.0.0.1" in config.PUBLIC_URL or "localhost" in config.PUBLIC_URL)
    ):
        return {"ok": False, "skipped": True, "reason": "local_dev_suppressed"}

    cfg = get_email_config(org_id, include_secrets=True)
    if not force and not cfg.get("enabled", True):
        return {"ok": False, "skipped": True, "reason": "disabled"}

    sev = severity.lower() if severity.lower() in SEV_RANK else "high"
    alert_mode = str(cfg.get("alert_mode") or "post_remediation")
    is_fixer_report = category.startswith("fixer:")
    if not force and not is_fixer_report:
        if alert_mode == "post_remediation":
            return {"ok": False, "skipped": True, "reason": "post_remediation_mode"}
        if alert_mode == "immediate_critical" and sev != "critical":
            return {"ok": False, "skipped": True, "reason": "not_critical"}
        min_sev = str(cfg.get("min_severity") or "high").lower()
        if SEV_RANK.get(sev, 3) < SEV_RANK.get(min_sev, 3):
            return {"ok": False, "skipped": True, "reason": "below_threshold"}

    dedupe_key = normalize_alert_dedupe_key(category, title)
    if not force and _is_muted(org_id, dedupe_key):
        return {"ok": False, "skipped": True, "reason": "muted"}

    cooldown = int(cfg.get("cooldown_sec") if cfg.get("cooldown_sec") is not None else 1800)
    max_per_hour = int(cfg.get("max_per_hour") if cfg.get("max_per_hour") is not None else 4)
    if not force:
        if cooldown > 0:
            ckey = (org_id, dedupe_key)
            now_m = time.monotonic()
            with _cooldown_lock:
                last = _cooldown_map.get(ckey, 0.0)
                if now_m - last < cooldown:
                    return {"ok": False, "skipped": True, "reason": "cooldown"}
        block_reason = _sent_recently_or_capped(org_id, title, category, title, cooldown, max_per_hour)
        if block_reason:
            return {"ok": False, "skipped": True, "reason": block_reason}

    # Always attach a signed 1-click Fix / Verify / Rollback button + 24h Mute button
    eff_action_type = action_type or ("drive_fabric_100" if not is_fixer_report else "verify_scan")
    eff_action_label = action_label or ("Fix This Issue Now" if not is_fixer_report else "Re-Verify & Run Quick Scan")
    action_params_full = dict(action_params or {})
    action_params_full.setdefault("dedupe_key", dedupe_key)
    action_params_full.setdefault("category", category)
    action_params_full.setdefault("title", title[:160])

    raw_token = create_email_action_token(
        org_id,
        action_type=eff_action_type,
        action_label=eff_action_label,
        target_endpoint_id=action_endpoint_id,
        target_hostname=hostname,
        target_ref=action_target_ref or src_ip,
        params=action_params_full,
    )
    base_url = (config.PUBLIC_URL or "https://security.ertechlab.com").rstrip("/")
    action_url = f"{base_url}/alerts/remediate/{raw_token}"
    mute_url = f"{base_url}/alerts/mute/{raw_token}"

    recipient = str(cfg.get("recipient_email") or config.ALERT_EMAIL_DEFAULT).strip()
    provider = str(cfg.get("provider") or "cloudflare_relay")
    subject, text_body, html_body = _render_alert_bodies(
        sev,
        category,
        title,
        details or {},
        hostname,
        src_ip,
        subject_prefix=subject_prefix,
        action_url=action_url,
        action_label=eff_action_label,
        mute_url=mute_url,
    )

    try:
        if provider == "cloudflare_relay" or (not cfg["_eff_smtp_host"] and cfg["_eff_relay_url"]):
            relay_url = cfg["_eff_relay_url"]
            relay_key = cfg["_eff_relay_key"]
            if not relay_url or not relay_key:
                _log_email_attempt(org_id, recipient, sev, category, subject, "failed", "cloudflare_relay", "Relay URL or key not configured")
                return {"ok": False, "provider": "cloudflare_relay", "error": "Cloudflare Email Relay not configured"}
            with httpx.Client(timeout=15.0) as client:
                resp = client.post(
                    relay_url,
                    json={"to": recipient, "subject": subject, "text": text_body, "html": html_body, "severity": sev},
                    headers={"X-Aegis-Mail-Key": relay_key, "Content-Type": "application/json"},
                )
            if resp.status_code >= 400:
                err_txt = resp.text[:220]
                _log_email_attempt(org_id, recipient, sev, category, subject, "failed", "cloudflare_relay", f"HTTP {resp.status_code}: {err_txt}")
                return {"ok": False, "provider": "cloudflare_relay", "error": f"HTTP {resp.status_code}: {err_txt}"}
            with _cooldown_lock:
                _cooldown_map[(org_id, dedupe_key)] = time.monotonic()
            _log_email_attempt(org_id, recipient, sev, category, subject, "sent", "cloudflare_relay")
            write_system_log(org_id, "alert", "info", "EmailAlerts", f"Email sent to {recipient}: {subject}", hostname=hostname)
            return {
                "ok": True,
                "provider": "cloudflare_relay",
                "recipient": recipient,
                "subject": subject,
                "action_token": raw_token,
                "action_url": action_url,
                "mute_url": mute_url,
            }

        # Direct SMTP (STARTTLS or SSL)
        host = cfg["_eff_smtp_host"]
        port = cfg["_eff_smtp_port"]
        user = cfg["_eff_smtp_user"]
        pw = cfg["_eff_smtp_password"]
        from_email = str(cfg.get("from_email") or config.SMTP_FROM)
        if not host:
            _log_email_attempt(org_id, recipient, sev, category, subject, "failed", "smtp", "SMTP host not configured")
            return {"ok": False, "provider": "smtp", "error": "SMTP host not configured"}

        msg = MIMEMultipart("alternative")
        msg["Subject"] = subject
        msg["From"] = f"ERTech AegisShield Alerts <{from_email}>"
        msg["To"] = recipient
        msg.attach(MIMEText(text_body, "plain", "utf-8"))
        msg.attach(MIMEText(html_body, "html", "utf-8"))

        if port == 465:
            with smtplib.SMTP_SSL(host, port, timeout=15) as server:
                if user and pw:
                    server.login(user, pw)
                server.sendmail(from_email, [recipient], msg.as_string())
        else:
            with smtplib.SMTP(host, port, timeout=15) as server:
                if cfg.get("smtp_use_tls", 1):
                    server.starttls()
                if user and pw:
                    server.login(user, pw)
                server.sendmail(from_email, [recipient], msg.as_string())

        with _cooldown_lock:
            _cooldown_map[(org_id, dedupe_key)] = time.monotonic()
        _log_email_attempt(org_id, recipient, sev, category, subject, "sent", "smtp")
        write_system_log(org_id, "alert", "info", "EmailAlerts", f"Email sent via SMTP to {recipient}: {subject}", hostname=hostname)
        return {
            "ok": True,
            "provider": "smtp",
            "recipient": recipient,
            "subject": subject,
            "action_token": raw_token,
            "action_url": action_url,
            "mute_url": mute_url,
        }
    except Exception as exc:
        err = str(exc)[:240]
        _log_email_attempt(org_id, recipient, sev, category, subject, "failed", provider, err)
        return {"ok": False, "provider": provider, "error": err}


def send_security_alert_async(
    org_id: str,
    *,
    severity: str,
    category: str,
    title: str,
    details: dict[str, Any] | None = None,
    hostname: str = "",
    src_ip: str = "",
    action_type: str = "",
    action_label: str = "Fix This Issue",
    action_endpoint_id: str | None = None,
    action_target_ref: str = "",
    action_params: dict[str, Any] | None = None,
) -> None:
    """Fire-and-forget daemon thread so security alert emails never slow down API responses."""
    threading.Thread(
        target=send_security_alert_email,
        args=(org_id,),
        kwargs={
            "severity": severity,
            "category": category,
            "title": title,
            "details": details,
            "hostname": hostname,
            "src_ip": src_ip,
            "action_type": action_type,
            "action_label": action_label,
            "action_endpoint_id": action_endpoint_id,
            "action_target_ref": action_target_ref,
            "action_params": action_params,
        },
        daemon=True,
    ).start()
