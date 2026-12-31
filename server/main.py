"""Main FastAPI application entry point for ERTech AegisShield."""

from __future__ import annotations

import asyncio
import json
from contextlib import asynccontextmanager
from pathlib import Path
from typing import Any

from fastapi import FastAPI, Request, WebSocket, WebSocketDisconnect
from fastapi.responses import FileResponse, HTMLResponse, PlainTextResponse, Response
from fastapi.staticfiles import StaticFiles
from fastapi.templating import Jinja2Templates

from server import config
from server.ai_teams.scheduler import ai_scheduler_loop
from server.api import agent_routes, ai_routes, assistant_routes, auth_routes, installer_routes, intune_routes, logs_routes, ransomware_routes, relay_routes, remediation_routes, saas_routes, soc_routes, webshield_routes
from server.auth import authenticate_websocket
from server.database import db_conn, init_db
from server.scanners.ids_engine import ids_engine
from server.ws_manager import ws_manager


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
    docs_url="/api/docs",
    redoc_url=None,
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


@app.middleware("http")
async def security_headers_middleware(request: Request, call_next):
    response: Response = await call_next(request)
    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["X-Frame-Options"] = "SAMEORIGIN"
    response.headers["Referrer-Policy"] = "strict-origin-when-cross-origin"
    response.headers["Permissions-Policy"] = "camera=(), microphone=(), geolocation=()"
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
