"""Critical Security Email Alerting Engine (Cloudflare Email Relay + Direct SMTP STARTTLS/SSL)."""

from __future__ import annotations

import html
import smtplib
import threading
import time
from email.mime.multipart import MIMEMultipart
from email.mime.text import MIMEText
from typing import Any

import httpx

from server import config
from server.database import db_conn, new_id, row_to_dict, utcnow, write_system_log

SEV_RANK = {"low": 1, "medium": 2, "high": 3, "critical": 4}
_cooldown_lock = threading.Lock()
_cooldown_map: dict[tuple[str, str, str], float] = {}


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
            "cooldown_sec": 120,
            "updated_at": utcnow(),
        }
    eff_relay_url = (d.get("relay_url") or config.EMAIL_RELAY_URL or "").strip()
    eff_relay_key = (d.get("relay_key") or config.EMAIL_RELAY_KEY or "").strip()
    eff_smtp_host = (d.get("smtp_host") or config.SMTP_HOST or "").strip()
    eff_smtp_user = (d.get("smtp_user") or config.SMTP_USER or "").strip()
    eff_smtp_pass = (d.get("smtp_password") or config.SMTP_PASSWORD or "").strip()

    if include_secrets:
        d["_eff_relay_url"] = eff_relay_url
        d["_eff_relay_key"] = eff_relay_key
        d["_eff_smtp_host"] = eff_smtp_host
        d["_eff_smtp_port"] = int(d.get("smtp_port") or config.SMTP_PORT or 587)
        d["_eff_smtp_user"] = eff_smtp_user
        d["_eff_smtp_password"] = eff_smtp_pass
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
        "cooldown_sec": int(d.get("cooldown_sec") or 120),
        "updated_at": d.get("updated_at"),
    }


def _render_alert_bodies(
    severity: str,
    category: str,
    title: str,
    details: dict[str, Any],
    hostname: str,
    src_ip: str,
) -> tuple[str, str, str]:
    sev_up = severity.upper()
    ts = utcnow()
    subject = f"[AegisShield {sev_up}] {title[:110]}"
    dashboard_url = f"{config.PUBLIC_URL or 'https://security.ertechlab.com'}/dashboard"
    detail_lines = [f"- {k}: {v}" for k, v in (details or {}).items() if v is not None and v != ""]
    text = (
        f"ERTech AegisShield Security Alert\n"
        f"=================================\n"
        f"Severity : {sev_up}\n"
        f"Category : {category}\n"
        f"Host     : {hostname or 'N/A'}\n"
        f"Source IP: {src_ip or 'N/A'}\n"
        f"Time UTC : {ts}\n"
        f"Title    : {title}\n\n"
        + ("\n".join(detail_lines) + "\n\n" if detail_lines else "")
        + f"Open SOC Command Center: {dashboard_url}\n"
    )

    color = "#ef4444" if sev_up == "CRITICAL" else ("#f97316" if sev_up == "HIGH" else ("#f59e0b" if sev_up == "MEDIUM" else "#38bdf8"))
    rows_html = "".join(
        f"<tr><td style='padding:6px 10px;color:#94a3b8;font-size:12px;border-bottom:1px solid #1e293b;'>{html.escape(str(k))}</td>"
        f"<td style='padding:6px 10px;color:#e2e8f0;font-size:12px;font-family:monospace;border-bottom:1px solid #1e293b;'>{html.escape(str(v)[:240])}</td></tr>"
        for k, v in [("Host", hostname or "N/A"), ("Source IP", src_ip or "N/A"), ("Category", category), ("Time (UTC)", ts), *list((details or {}).items())[:8]]
    )
    html_body = f"""<!doctype html><html><body style="margin:0;padding:24px;background:#05080f;font-family:Inter,Arial,sans-serif;color:#f1f5f9;">
<div style="max-width:600px;margin:0 auto;background:#0b1220;border:1px solid #1e293b;border-radius:14px;overflow:hidden;">
  <div style="padding:18px 22px;background:linear-gradient(90deg,{color}33,#0b1220);border-bottom:1px solid #1e293b;">
    <span style="display:inline-block;padding:3px 10px;border-radius:999px;background:{color};color:#fff;font-size:11px;font-weight:700;letter-spacing:0.05em;">{sev_up}</span>
    <span style="margin-left:8px;color:#94a3b8;font-size:12px;font-weight:600;">ERTech AegisShield v{html.escape(config.APP_VERSION)}</span>
    <h2 style="margin:10px 0 0;font-size:18px;color:#f8fafc;">{html.escape(title)}</h2>
  </div>
  <div style="padding:18px 22px;">
    <table style="width:100%;border-collapse:collapse;">{rows_html}</table>
    <div style="margin-top:20px;text-align:center;">
      <a href="{html.escape(dashboard_url)}" style="display:inline-block;padding:10px 22px;border-radius:8px;background:#22c55e;color:#052e16;font-weight:700;font-size:13px;text-decoration:none;">Open Live SOC Dashboard</a>
    </div>
  </div>
  <div style="padding:12px 22px;border-top:1px solid #1e293b;font-size:11px;color:#64748b;text-align:center;">
    Automated alert from ERTech AegisShield · security.ertechlab.com
  </div>
</div></body></html>"""
    return subject, text, html_body


def _log_email_attempt(org_id: str, recipient: str, severity: str, category: str, subject: str, status: str, provider: str, error: str = "") -> None:
    with db_conn() as conn:
        conn.execute(
            """
            INSERT INTO email_alert_logs (id, org_id, recipient, severity, category, subject, status, provider, error, created_at)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (new_id("eml"), org_id, recipient[:160], severity, category[:40], subject[:200], status, provider[:40], error[:300], utcnow()),
        )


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
) -> dict[str, Any]:
    """Send a critical/high security alert email via Cloudflare Worker Relay or SMTP."""
    cfg = get_email_config(org_id, include_secrets=True)
    if not force and not cfg.get("enabled", True):
        return {"ok": False, "skipped": True, "reason": "disabled"}

    sev = severity.lower() if severity.lower() in SEV_RANK else "high"
    min_sev = str(cfg.get("min_severity") or "high").lower()
    if not force and SEV_RANK.get(sev, 3) < SEV_RANK.get(min_sev, 3):
        return {"ok": False, "skipped": True, "reason": "below_threshold"}

    cooldown = int(cfg.get("cooldown_sec") or 120)
    if not force and cooldown > 0:
        ckey = (org_id, category, title[:80])
        now_m = time.monotonic()
        with _cooldown_lock:
            last = _cooldown_map.get(ckey, 0.0)
            if now_m - last < cooldown:
                return {"ok": False, "skipped": True, "reason": "cooldown"}
            _cooldown_map[ckey] = now_m

    recipient = str(cfg.get("recipient_email") or config.ALERT_EMAIL_DEFAULT).strip()
    provider = str(cfg.get("provider") or "cloudflare_relay")
    subject, text_body, html_body = _render_alert_bodies(sev, category, title, details or {}, hostname, src_ip)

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
            _log_email_attempt(org_id, recipient, sev, category, subject, "sent", "cloudflare_relay")
            write_system_log(org_id, "alert", "info", "EmailAlerts", f"Alert email sent to {recipient}: {subject}", hostname=hostname)
            return {"ok": True, "provider": "cloudflare_relay", "recipient": recipient, "subject": subject}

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

        _log_email_attempt(org_id, recipient, sev, category, subject, "sent", "smtp")
        write_system_log(org_id, "alert", "info", "EmailAlerts", f"Alert email sent via SMTP to {recipient}: {subject}", hostname=hostname)
        return {"ok": True, "provider": "smtp", "recipient": recipient, "subject": subject}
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
        },
        daemon=True,
    ).start()
