"""Auth, multi-tenancy isolation, RBAC, security hardening, AdSense & branding tests."""

from __future__ import annotations

import pytest
from fastapi.testclient import TestClient

from server import config
from server.auth import rate_limiter
from server.database import init_db, set_db_path
from server.main import app


@pytest.fixture()
def client(tmp_path):
    db_file = tmp_path / "test_aegis.db"
    set_db_path(db_file)
    rate_limiter.reset()
    init_db()
    with TestClient(app) as c:
        yield c


def _login_admin(client: TestClient) -> dict:
    r = client.post(
        "/api/auth/login",
        json={"email": config.BOOTSTRAP_ADMIN_EMAIL, "password": config.BOOTSTRAP_ADMIN_PASSWORD},
    )
    assert r.status_code == 200, r.text
    return r.json()


def test_public_branding_and_adsense(client: TestClient):
    assert client.get("/healthz").status_code == 200

    ads = client.get("/ads.txt")
    assert ads.status_code == 200
    assert ads.text.strip() == "google.com, pub-1596056523034714, DIRECT, f08c47fec0942fa0"

    landing = client.get("/")
    assert landing.status_code == 200
    assert "ca-pub-1596056523034714" in landing.text
    assert "aegisshield-logo.svg" in landing.text
    assert "ertechlab-logo.svg" in landing.text
    assert "favicon.ico" in landing.text
    assert "manifest.webmanifest" in landing.text
    assert "adsbygoogle" in landing.text

    csp = landing.headers.get("Content-Security-Policy", "")
    assert "pagead2.googlesyndication.com" in csp

    dash = client.get("/dashboard")
    assert dash.status_code == 200
    assert "aegisshield-logo.svg" in dash.text
    assert "ertechlab-logo.svg" in dash.text
    assert "favicon.ico" in dash.text

    for asset in (
        "favicon.ico",
        "apple-touch-icon.png",
        "icon-192.png",
        "icon-512.png",
        "aegisshield-icon.png",
        "aegisshield-icon.svg",
        "aegisshield-logo.svg",
        "aegisshield-logo-light.svg",
        "js/theme.js",
        "manifest.webmanifest",
        "ertechlab-logo.svg",
        "logo-icon.svg",
    ):
        res = client.get(f"/static/{asset}")
        assert res.status_code == 200, f"Missing asset: {asset}"
        assert len(res.content) > 100

    for page in ("/", "/dashboard", "/wiki"):
        html = client.get(page).text
        assert "theme.js" in html, f"Missing theme.js on {page}"
        assert "data-theme-toggle" in html, f"Missing theme toggle on {page}"

    css_text = client.get("/static/css/aegis.css").text
    assert '[data-theme="light"]' in css_text


def test_unauthenticated_endpoints_rejected(client: TestClient):
    assert client.get("/api/overview").status_code == 401
    assert client.get("/api/endpoints").status_code == 401
    assert client.get("/api/vlans").status_code == 401
    assert client.get("/api/audit-logs").status_code == 401


def test_multitenant_isolation_and_rbac(client: TestClient):
    # Admin (Org A: ERTechLab) creates enrollment token & enrolls endpoint
    _login_admin(client)
    tok_res = client.post("/api/enrollment-tokens", json={"label": "orgA-tok", "max_uses": 1, "ttl_hours": 1})
    assert tok_res.status_code == 201
    raw_tok = tok_res.json()["token"]

    enr = client.post(
        "/api/agent/enroll",
        json={"enrollment_token": raw_tok, "hostname": "WIN-ORGA-01", "os_type": "windows", "ip_address": "192.168.0.50"},
    )
    assert enr.status_code == 201
    ep_a_id = enr.json()["agent_id"]

    # Token max_uses=1 prevents reuse
    reuse = client.post(
        "/api/agent/enroll",
        json={"enrollment_token": raw_tok, "hostname": "WIN-DUP", "os_type": "windows"},
    )
    assert reuse.status_code == 403

    # Sign up Org B (different tenant)
    client.post("/api/auth/logout")
    su = client.post(
        "/api/auth/signup",
        json={"org_name": "Org Beta", "name": "Beta Admin", "email": "beta@orgb.local", "password": "StrongPassword!99"},
    )
    assert su.status_code == 201

    # Org B MUST NOT see or command Org A's endpoint
    eps_b = client.get("/api/endpoints").json()["endpoints"]
    assert all(e["id"] != ep_a_id for e in eps_b)
    assert client.get(f"/api/endpoints/{ep_a_id}").status_code == 404
    assert client.post(f"/api/endpoints/{ep_a_id}/command", json={"action": "quick_scan"}).status_code == 404

    # Invalid MDM command rejected
    assert client.post(f"/api/endpoints/{ep_a_id}/command", json={"action": "arbitrary_shell; rm -rf /"}).status_code == 400


def test_revoked_token_and_sqli_safety(client: TestClient):
    _login_admin(client)
    tok = client.post("/api/enrollment-tokens", json={"label": "revoke-me", "max_uses": 5, "ttl_hours": 2}).json()
    assert client.post(f"/api/enrollment-tokens/{tok['id']}/revoke").status_code == 200

    res = client.post(
        "/api/agent/enroll",
        json={"enrollment_token": tok["token"], "hostname": "BAD", "os_type": "linux"},
    )
    assert res.status_code == 403

    # SQL injection payload in search/filter safely returns empty list
    sqli = client.get("/api/ids/events", params={"severity": "high' OR '1'='1"})
    assert sqli.status_code == 200
    assert sqli.json()["events"] == []

    # Invalid VLAN/public CIDR refused
    bad_vlan = client.post("/api/vlans", json={"vlan_tag": 99, "name": "Public", "cidr": "8.8.8.0/24", "zone": "dmz"})
    assert bad_vlan.status_code == 400


def test_siem_export_cef_and_json(client: TestClient):
    _login_admin(client)
    client.post(
        "/api/ids/events/ingest",
        json={"source": "suricata", "signature_id": "SUR-123", "severity": "critical", "message": "Test Alert|Pipe"},
    )
    cef = client.get("/api/siem/export?fmt=cef")
    assert cef.status_code == 200
    assert "CEF:0|ERTechLab|AegisShield|" in cef.text

    js = client.get("/api/siem/export?fmt=json")
    assert js.status_code == 200
    assert len(js.json()["ids_events"]) >= 1
