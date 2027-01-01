"""Main FastAPI application entry point for ERTech AegisShield."""

from __future__ import annotations

import asyncio
import json
import time
from contextlib import asynccontextmanager
from pathlib import Path
from typing import Any

from fastapi import FastAPI, Request, WebSocket, WebSocketDisconnect
from fastapi.responses import FileResponse, HTMLResponse, PlainTextResponse, Response
from fastapi.staticfiles import StaticFiles
from fastapi.templating import Jinja2Templates

from server import config
from server.ai_teams.scheduler import ai_scheduler_loop
from server.api import agent_routes, ai_routes, alerts_routes, assistant_routes, auth_routes, installer_routes, intune_routes, logs_routes, ransomware_routes, relay_routes, remediation_routes, saas_routes, secagents_routes, secdast_routes, soc_routes, webshield_routes
from server.auth import authenticate_websocket, client_ip
from server.database import db_conn, init_db, write_system_log
from server.scanners.ids_engine import ids_engine
from server.ws_manager import ws_manager

_blocked_ip_cache: dict[str, Any] = {"ts": 0.0, "ips": set()}
_WAF_PROBE_SUBSTRINGS = (
    "/.env", "/.git/", "/wp-login.php", "/wp-admin", "/xmlrpc.php",
    "/phpmyadmin", "/etc/passwd", "../", "%2e%2e/", "${jndi:", "%24%7bjndi:",
    "/boaform", "/hnap1", "/vendor/phpunit", "/actuator", "/cgi-bin/",
)
_WAF_UA_SUBSTRINGS = ("sqlmap", "nikto", "masscan", "zgrab", "nuclei", "gobuster", "dirbuster", "wfuzz", "acunetix", "wpscan")
_SAFE_LOOPBACK = frozenset({"127.0.0.1", "::1", "testclient", "unknown", ""})


def _get_blocked_ips_cached() -> set[str]:
    now = time.monotonic()
    if now - _blocked_ip_cache["ts"] > 5.0:
        try:
            with db_conn() as conn:
                rows = conn.execute("SELECT ip_address FROM blocked_ips").fetchall()
            _blocked_ip_cache["ips"] = {str(r["ip_address"]).strip() for r in rows}
            _blocked_ip_cache["ts"] = now
        except Exception:
            pass
    return _blocked_ip_cache["ips"]


async def _suricata_eve_tailer() -> None:
    """Optional background tailer for real Suricata eve.json alerts."""
    eve_path = config.SURICATA_EVE_PATH
    if not eve_path or not Path(eve_path).exists():
        return
    with db_conn() as conn:
        org = conn.execute("SELECT id FROM organizations ORDER BY created_at ASC LIMIT 1").fetchone()
    if not org:
        return
    org_id = org["id"]
    p = Path(eve_path)
    pos = p.stat().st_size
    while True:
        await asyncio.sleep(2.0)
        try:
            if not p.exists():
                continue
            size = p.stat().st_size
            if size < pos:
                pos = 0
            if size > pos:
                with p.open("r", encoding="utf-8", errors="ignore") as fh:
                    fh.seek(pos)
                    lines = fh.readlines()
                    pos = fh.tell()
                records = []
                for line in lines:
                    try:
                        records.append(json.loads(line))
                    except json.JSONDecodeError:
                        continue
                if records:
                    ids_engine.ingest_suricata_eve(org_id, records)
        except Exception:
            await asyncio.sleep(5.0)


@asynccontextmanager
async def lifespan(app: FastAPI):
    init_db()
    ws_manager.set_loop(asyncio.get_running_loop())
    tailer_task = None
    scheduler_task = None
    if config.SURICATA_EVE_PATH:
        tailer_task = asyncio.create_task(_suricata_eve_tailer())
    if config.AI_SCHEDULER_ENABLED:
        scheduler_task = asyncio.create_task(ai_scheduler_loop())
    try:
        yield
    finally:
        if tailer_task:
            tailer_task.cancel()
        if scheduler_task:
            scheduler_task.cancel()


app = FastAPI(
    title=config.APP_NAME,
    version=config.APP_VERSION,
    lifespan=lifespan,
    docs_url=None if config.HIDE_DOCS else "/api/docs",
    redoc_url=None,
    openapi_url=None if config.HIDE_DOCS else "/openapi.json",
)

templates = Jinja2Templates(directory=str(config.TEMPLATES_DIR))
app.mount("/static", StaticFiles(directory=str(config.STATIC_DIR)), name="static")

app.include_router(auth_routes.router)
app.include_router(agent_routes.router)
app.include_router(ai_routes.router)
app.include_router(assistant_routes.router)
app.include_router(ransomware_routes.router)
app.include_router(relay_routes.router)
app.include_router(saas_routes.router)
app.include_router(soc_routes.router)
app.include_router(webshield_routes.router)
app.include_router(installer_routes.router)
app.include_router(remediation_routes.router)
app.include_router(intune_routes.router)
app.include_router(logs_routes.router)
app.include_router(alerts_routes.router)
app.include_router(secagents_routes.router)
app.include_router(secdast_routes.router)


@app.middleware("http")
async def security_headers_middleware(request: Request, call_next):
    path_low = (request.url.path or "").lower()
    raw_uri_low = f"{path_low}?{(request.url.query or '').lower()}"
    ua_low = (request.headers.get("User-Agent") or "").lower()
    src_ip = client_ip(request)

    # Active Blocked-IP enforcement (skip loopback/testclient so local ops never self-lock)
    if src_ip not in _SAFE_LOOPBACK and path_low != "/healthz":
        if src_ip in _get_blocked_ips_cached():
            return Response(content='{"detail":"Access denied: IP blocked by AegisShield WAF"}', status_code=403, media_type="application/json")

    # App-Layer L7 Anti-Scanner & Exploit Probe WAF (protects BOTH external and split-DNS LAN traffic!)
    is_waf_exempt = path_low.startswith(("/api/scan/", "/api/remediations/", "/static/"))
    if not is_waf_exempt:
        hit_probe = next((p for p in _WAF_PROBE_SUBSTRINGS if p in raw_uri_low), None)
        hit_ua = next((u for u in _WAF_UA_SUBSTRINGS if u in ua_low), None)
        if hit_probe or hit_ua:
            try:
                with db_conn() as conn:
                    org = conn.execute("SELECT id FROM organizations ORDER BY created_at ASC LIMIT 1").fetchone()
                    if org:
                        reason = f"WAF blocked {'probe ' + hit_probe if hit_probe else 'scanner UA ' + hit_ua} on {path_low[:80]}"
                        write_system_log(org["id"], "waf", "warn", "L7-WAF", reason, hostname=src_ip, conn=conn)
            except Exception:
                pass
            return Response(content='{"detail":"Blocked by AegisShield L7 WAF"}', status_code=403, media_type="application/json")

    response: Response = await call_next(request)
    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["X-Frame-Options"] = "SAMEORIGIN"
    response.headers["Referrer-Policy"] = "strict-origin-when-cross-origin"
    response.headers["Permissions-Policy"] = "camera=(), microphone=(), geolocation=()"
    response.headers["Strict-Transport-Security"] = "max-age=31536000; includeSubDomains"
    response.headers["Cross-Origin-Opener-Policy"] = "same-origin"
    response.headers["Cross-Origin-Resource-Policy"] = "same-origin"
    response.headers["X-Permitted-Cross-Domain-Policies"] = "none"
    # Allow mandatory Google AdSense domains on public site while staying strict
    response.headers["Content-Security-Policy"] = (
        "default-src 'self'; "
        "script-src 'self' 'unsafe-inline' https://pagead2.googlesyndication.com https://googleads.g.doubleclick.net https://tpc.googlesyndication.com https://*.adtrafficquality.google https://fundingchoicesmessages.google.com; "
        "style-src 'self' 'unsafe-inline' https://fonts.googleapis.com; "
        "font-src 'self' https://fonts.gstatic.com data:; "
        "img-src 'self' data: https: blob:; "
        "frame-src 'self' https://googleads.g.doubleclick.net https://tpc.googlesyndication.com https://*.adtrafficquality.google https://fundingchoicesmessages.google.com; "
        "connect-src 'self' ws: wss: https://pagead2.googlesyndication.com https://*.adtrafficquality.google https://fundingchoicesmessages.google.com;"
    )
    return response


@app.get("/healthz")
async def healthz() -> dict[str, Any]:
    return {
        "status": "ok",
        "app": config.APP_NAME,
        "version": config.APP_VERSION,
        "release_date": config.APP_RELEASE_DATE,
    }


@app.get("/ads.txt", response_class=PlainTextResponse)
async def ads_txt() -> PlainTextResponse:
    return PlainTextResponse(config.ADSENSE_ADS_TXT)


@app.get("/favicon.ico")
async def favicon() -> FileResponse:
    return FileResponse(str(config.STATIC_DIR / "favicon.ico"), media_type="image/x-icon")


@app.get("/", response_class=HTMLResponse)
async def landing_page(request: Request) -> HTMLResponse:
    return templates.TemplateResponse(
        request=request,
        name="landing.html",
        context={
            "app_name": config.APP_NAME,
            "version": config.APP_VERSION,
            "release_date": config.APP_RELEASE_DATE,
            "mode": config.AEGIS_MODE,
            "plans": config.PLAN_TIERS,
            "adsense_client": config.ADSENSE_CLIENT,
            "github_repo_url": config.GITHUB_REPO_URL,
            "github_releases_url": config.GITHUB_RELEASES_URL,
        },
    )


@app.get("/dashboard", response_class=HTMLResponse)
async def dashboard_page(request: Request) -> HTMLResponse:
    return templates.TemplateResponse(
        request=request,
        name="dashboard.html",
        context={
            "app_name": config.APP_NAME,
            "version": config.APP_VERSION,
            "release_date": config.APP_RELEASE_DATE,
            "github_repo_url": config.GITHUB_REPO_URL,
            "github_releases_url": config.GITHUB_RELEASES_URL,
        },
    )


@app.get("/wiki", response_class=HTMLResponse)
async def wiki_page(request: Request) -> HTMLResponse:
    return templates.TemplateResponse(
        request=request,
        name="wiki.html",
        context={
            "app_name": config.APP_NAME,
            "version": config.APP_VERSION,
            "release_date": config.APP_RELEASE_DATE,
            "adsense_client": config.ADSENSE_CLIENT,
            "github_repo_url": config.GITHUB_REPO_URL,
            "github_releases_url": config.GITHUB_RELEASES_URL,
        },
    )


@app.websocket("/ws")
async def websocket_endpoint(websocket: WebSocket) -> None:
    session = await authenticate_websocket(websocket)
    if not session:
        await websocket.close(code=4401)
        return
    org_id = session["org_id"]
    await ws_manager.connect(org_id, websocket)
    try:
        await websocket.send_text(json.dumps({"type": "connected", "data": {"org_id": org_id, "user": session["email"]}}))
        while True:
            msg = await websocket.receive_text()
            if msg == "ping":
                await websocket.send_text(json.dumps({"type": "pong"}))
    except WebSocketDisconnect:
        pass
    finally:
        ws_manager.disconnect(org_id, websocket)


if __name__ == "__main__":
    import uvicorn

    uvicorn.run("server.main:app", host=config.HOST, port=config.PORT, reload=False)
