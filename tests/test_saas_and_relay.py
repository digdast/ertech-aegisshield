"""Dual-mode SaaS plans/quotas, API keys, SSRF-safe HMAC webhooks, Relay Sensor E2E, and selfhost bundle tests."""

from __future__ import annotations

import hashlib
import hmac
import io
import json
import zipfile

import pytest
from fastapi.testclient import TestClient

from server import config
from server.api.saas_routes import sign_webhook_payload, validate_webhook_url
from server.auth import rate_limiter
from server.database import init_db, set_db_path
from server.main import app


@pytest.fixture()
def client(tmp_path):
    db_file = tmp_path / "test_saas_relay.db"
    set_db_path(db_file)
    rate_limiter.reset()
    init_db()
    with TestClient(app) as c:
        yield c


def test_plans_signup_and_hard_quota_enforcement(client: TestClient):
    plans = client.get("/api/plans").json()
    assert plans["version"] == config.APP_VERSION
    assert set(plans["plans"].keys()) == {"free", "pro", "enterprise", "self_hosted"}

    # Free org signup (max_vlans = 3, max_relays = 1, max_endpoints = 5)
    su = client.post(
        "/api/auth/signup",
        json={"org_name": "Free Tenant", "name": "Free Admin", "email": "free@tenant.io", "password": "Password!123", "plan": "free"},
    )
    assert su.status_code == 201
    assert su.json()["user"]["org_plan"] == "free"

    usage = client.get("/api/org/usage").json()
    assert usage["plan"] == "free"
    assert usage["limits"]["max_vlans"] == 3

    # Create 3 VLANs (allowed), 4th blocked with HTTP 402
    for i in range(1, 4):
        r = client.post("/api/vlans", json={"vlan_tag": i * 10, "name": f"V{i}", "cidr": f"10.0.{i}.0/24", "zone": "trusted"})
        assert r.status_code == 201, r.text
    r4 = client.post("/api/vlans", json={"vlan_tag": 40, "name": "V4", "cidr": "10.0.4.0/24", "zone": "trusted"})
    assert r4.status_code == 402

    # Upgrade to Pro -> 4th VLAN now succeeds
    up = client.post("/api/org/plan", json={"plan": "pro"})
    assert up.status_code == 200 and up.json()["plan"] == "pro"
    r4_ok = client.post("/api/vlans", json={"vlan_tag": 40, "name": "V4", "cidr": "10.0.4.0/24", "zone": "trusted"})
    assert r4_ok.status_code == 201


def test_scoped_api_key_auth_and_revocation(client: TestClient):
    client.post(
        "/api/auth/signup",
        json={"org_name": "API Org", "name": "API Admin", "email": "api@org.io", "password": "Password!123", "plan": "pro"},
    )
    k = client.post("/api/org/api-keys", json={"name": "CI Key", "scopes": ["read"]})
    assert k.status_code == 201
    raw_key = k.json()["api_key"]
    assert raw_key.startswith("aegisk_")
    key_id = k.json()["id"]

    # Logout session, authenticate with read-only API key
    client.post("/api/auth/logout")
    hdrs = {"Authorization": f"ApiKey {raw_key}"}
    assert client.get("/api/overview", headers=hdrs).status_code == 200
    # Read-only key cannot perform admin writes
    assert client.post("/api/org/plan", json={"plan": "enterprise"}, headers=hdrs).status_code == 403

    # Log back in & revoke key
    client.post("/api/auth/login", json={"email": "api@org.io", "password": "Password!123"})
    assert client.post(f"/api/org/api-keys/{key_id}/revoke").status_code == 200
    client.post("/api/auth/logout")
    assert client.get("/api/overview", headers=hdrs).status_code == 401


def test_webhook_ssrf_protection_and_hmac_signing(client: TestClient):
    # SSRF guard blocks metadata, loopback, private IPs, and plaintext HTTP
    for bad in [
        "http://169.254.169.254/latest/meta-data/",
        "https://169.254.169.254/latest/meta-data/",
        "https://127.0.0.1/hook",
        "https://192.168.1.10/hook",
        "http://example.com/hook",
    ]:
        with pytest.raises(ValueError):
            validate_webhook_url(bad)

    client.post(
        "/api/auth/signup",
        json={"org_name": "Hook Org", "name": "Hook Admin", "email": "hook@org.io", "password": "Password!123", "plan": "pro"},
    )
    bad_res = client.post("/api/org/webhooks", json={"name": "Bad", "url": "https://169.254.169.254/meta"})
    assert bad_res.status_code == 400

    good_res = client.post("/api/org/webhooks", json={"name": "Good", "url": "https://93.184.216.34/aegis-hook"})
    assert good_res.status_code == 201
    secret = good_res.json()["secret"]
    sig = sign_webhook_payload(secret, b'{"test":true}')
    assert sig.startswith("sha256=") and len(sig) == 71


def test_relay_sensor_e2e_hmac_and_tenant_isolation(client: TestClient):
    # Org Beta signs up and enrolls a Private LAN Relay Sensor
    client.post(
        "/api/auth/signup",
        json={"org_name": "Beta SaaS", "name": "Beta", "email": "beta@saas.io", "password": "Password!123", "plan": "pro"},
    )
    tok = client.post("/api/enrollment-tokens", json={"label": "relay-tok", "max_uses": 2, "ttl_hours": 1}).json()["token"]
    enr = client.post(
        "/api/relay/enroll",
        json={
            "enrollment_token": tok,
            "site_name": "Branch-NYC",
            "hostname": "relay-nyc-01",
            "os_type": "linux",
            "reachable_cidrs": ["10.20.0.0/24"],
        },
    )
    assert enr.status_code == 201
    rid = enr.json()["relay_id"]
    rsec = enr.json()["relay_secret"]
    hmac_key = enr.json()["hmac_key"]
    rh = {"X-Relay-Id": rid, "X-Relay-Secret": rsec}

    # Heartbeat
    assert client.post("/api/relay/heartbeat", json={"reachable_cidrs": ["10.20.0.0/24"]}, headers=rh).status_code == 200

    # Queue remote VLAN scan targeting this relay
    q = client.post("/api/vlans/scan", json={"custom_cidr": "10.20.0.0/24", "scan_profile": "fast", "relay_id": rid})
    assert q.status_code == 202
    assert q.json()["status"] == "queued_for_relay"
    job_id = q.json()["job_id"]

    # Relay polls job
    jobs = client.get("/api/relay/jobs/poll", headers=rh).json()["jobs"]
    assert len(jobs) == 1 and jobs[0]["id"] == job_id

    # Tampered HMAC signature MUST be rejected (401)
    result_body = json.dumps({
        "ok": True,
        "hosts": [
            {
                "vlan_id": "v_nyc",
                "ip_address": "10.20.0.55",
                "mac_address": "bc:24:11:aa:bb:cc",
                "vendor": "Proxmox/QEMU",
                "hostname": "nyc-pve-01",
                "open_ports": [22, 8006],
                "risk_findings": [],
                "risk_score": 0,
            }
        ],
    }).encode("utf-8")
    bad_post = client.post(
        f"/api/relay/jobs/{job_id}/result",
        content=result_body,
        headers={**rh, "Content-Type": "application/json", "X-Aegis-HMAC": "deadbeef"},
    )
    assert bad_post.status_code == 401

    # Valid HMAC-SHA256 signature succeeds
    good_sig = hmac.new(hmac_key.encode("utf-8"), result_body, hashlib.sha256).hexdigest()
    good_post = client.post(
        f"/api/relay/jobs/{job_id}/result",
        content=result_body,
        headers={**rh, "Content-Type": "application/json", "X-Aegis-HMAC": good_sig},
    )
    assert good_post.status_code == 200 and good_post.json()["hosts_ingested"] == 1

    # Org Beta sees host 10.20.0.55
    beta_hosts = client.get("/api/network/hosts").json()["hosts"]
    assert any(h["ip_address"] == "10.20.0.55" for h in beta_hosts)

    # Org A (ERTechLab admin) MUST NOT see Beta's relay or host!
    client.post("/api/auth/logout")
    client.post("/api/auth/login", json={"email": config.BOOTSTRAP_ADMIN_EMAIL, "password": config.BOOTSTRAP_ADMIN_PASSWORD})
    assert all(r["id"] != rid for r in client.get("/api/relays").json()["relays"])
    assert all(h["ip_address"] != "10.20.0.55" for h in client.get("/api/network/hosts").json()["hosts"])


def test_selfhost_bundle_and_relay_installers(client: TestClient):
    manifest = client.get("/api/installers/manifest").json()
    assert manifest["version"] == config.APP_VERSION

    sh_resp = client.get("/api/installers/selfhost.zip")
    assert sh_resp.status_code == 200
    assert hashlib.sha256(sh_resp.content).hexdigest() == manifest["selfhost_sha256"]
    with zipfile.ZipFile(io.BytesIO(sh_resp.content)) as zf:
        names = set(zf.namelist())
        assert {"Dockerfile", "docker-compose.yml", "requirements.txt", ".env.example", "SHA256SUMS.txt"}.issubset(names)

    r_win = client.get("/api/installers/relay-windows.ps1?token=tok123&site=NYC").text
    assert manifest["bundle_sha256"] in r_win
    assert "pythonw.exe" in r_win and "launch_relay_hidden.vbs" in r_win

    r_lnx = client.get("/api/installers/relay-linux.sh?token=tok123&site=NYC").text
    assert manifest["bundle_sha256"] in r_lnx
    assert "ertech-aegisrelay.service" in r_lnx
