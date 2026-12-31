"""End-to-end tests for v3.6.0 Remediation Agent, OS Script Repo, Intune MDM & Live Unified Logs."""

from __future__ import annotations

import hashlib

from fastapi.testclient import TestClient

from agent import intune_ops
from server import config
from server.auth import rate_limiter
from server.database import init_db, set_db_path
from server.main import app


def _login_admin(client: TestClient) -> None:
    r = client.post(
        "/api/auth/login",
        json={"email": config.BOOTSTRAP_ADMIN_EMAIL, "password": config.BOOTSTRAP_ADMIN_PASSWORD},
    )
    assert r.status_code == 200


def test_remediation_agent_scripts_autofix_and_tamper_guard(tmp_path):
    set_db_path(tmp_path / "rem.db")
    rate_limiter.reset()
    init_db()

    # SHA-256 tamper rejection in agent runner
    bad = intune_ops.run_remediation_script("Write-Output 'hi'", "powershell", "0" * 64, title="tampered")
    assert bad["ok"] is False and "mismatch" in bad["error"].lower()

    with TestClient(app) as client:
        _login_admin(client)

        # Pre-seeded scripts cover Windows, Linux, macOS, and FreeBSD
        scripts = client.get("/api/remediations/scripts").json()["scripts"]
        oses = {s["target_os"] for s in scripts}
        assert {"windows", "linux", "macos", "freebsd"}.issubset(oses)
        assert len(scripts) >= 15

        # Custom script CRUD + AI/fallback generation
        gen = client.post(
            "/api/remediations/scripts/generate",
            json={
                "title": "Audit Firewall Baseline",
                "target_os": "linux",
                "issue_description": "Verify firewall status and report posture.",
                "category": "firewall",
                "risk_level": "low",
                "use_ai": False,
            },
        )
        assert gen.status_code == 201
        scr = gen.json()["script"]
        assert scr["script_sha256"] == hashlib.sha256(scr["script_body"].encode("utf-8")).hexdigest()

        upd = client.put(f"/api/remediations/scripts/{scr['id']}", json={"title": "Audit Firewall Baseline v2"})
        assert upd.status_code == 200 and upd.json()["script"]["title"] == "Audit Firewall Baseline v2"

        # Enroll endpoint with disabled firewall -> Remediation Agent generates recommendation -> fix -> verified fixed!
        tok = client.post("/api/enrollment-tokens", json={"label": "rem-e2e", "max_uses": 1, "ttl_hours": 1}).json()["token"]
        enr = client.post(
            "/api/agent/enroll",
            json={"enrollment_token": tok, "hostname": "WIN-REM-TEST", "os_type": "windows", "ip_address": "192.168.10.50"},
        ).json()
        ep_id = enr["agent_id"]
        hdrs = {"X-Agent-Id": ep_id, "X-Agent-Secret": enr["device_secret"]}
        client.post(
            "/api/agent/heartbeat",
            headers=hdrs,
            json={
                "posture_score": 55,
                "defender_status": {"supported": True, "realtime": True, "sig_age_days": 5, "cfa_enabled": 0, "asr_rules_count": 0},
                "firewall_status": {"supported": True, "profiles": [{"Name": "Public", "Enabled": False}]},
            },
        )

        run = client.post("/api/remediations/agent/run", json={"auto_remediate_safe": False, "use_ai": False})
        assert run.status_code == 200 and run.json()["created"] >= 3

        recs = client.get("/api/recommendations").json()["recommendations"]
        fw_rec = next((r for r in recs if "Firewall" in r["title"] and r["endpoint_id"] == ep_id), None)
        assert fw_rec is not None

        fix = client.post(f"/api/recommendations/{fw_rec['id']}/fix")
        assert fix.status_code == 200
        cmd_id = fix.json()["command_id"]

        polled = client.get("/api/agent/commands/poll", headers=hdrs).json()["commands"]
        assert any(c["id"] == cmd_id for c in polled)

        done = client.post(
            f"/api/agent/commands/{cmd_id}/result",
            headers=hdrs,
            json={"status": "completed", "result": {"ok": True, "summary": "All profiles ENABLED"}},
        )
        assert done.status_code == 200

        recs_after = client.get("/api/recommendations").json()["recommendations"]
        fw_after = next(r for r in recs_after if r["id"] == fw_rec["id"])
        assert fw_after["status"] == "fixed" and fw_after["verified_at"] is not None

        assert client.delete(f"/api/remediations/scripts/{scr['id']}").status_code == 200


def test_intune_catalog_injection_guard_deploy_and_inventory(tmp_path):
    set_db_path(tmp_path / "intune.db")
    rate_limiter.reset()
    init_db()

    # Injection guard rejects malicious package IDs & non-HTTPS URLs
    for mgr, bad_ref in [("winget", "7zip.7zip; calc.exe"), ("apt", "ufw && rm -rf /"), ("msi_url", "http://insecure.local/a.msi")]:
        try:
            intune_ops.validate_package_ref(mgr, bad_ref)
            raise AssertionError(f"Expected ValueError for {mgr}:{bad_ref}")
        except ValueError:
            pass

    with TestClient(app) as client:
        _login_admin(client)

        pkgs = client.get("/api/intune/packages").json()["packages"]
        assert len(pkgs) >= 16
        zip_pkg = next(p for p in pkgs if p["package_ref"] == "7zip.7zip")

        # Reject invalid custom package
        bad_pkg = client.post(
            "/api/intune/packages",
            json={"name": "Bad", "target_os": "windows", "manager": "winget", "package_ref": "a;whoami"},
        )
        assert bad_pkg.status_code == 400

        # Enroll endpoint
        tok = client.post("/api/enrollment-tokens", json={"label": "intune", "max_uses": 1, "ttl_hours": 1}).json()["token"]
        enr = client.post(
            "/api/agent/enroll",
            json={"enrollment_token": tok, "hostname": "WIN-INTUNE", "os_type": "windows", "ip_address": "192.168.10.60"},
        ).json()
        ep_id = enr["agent_id"]
        hdrs = {"X-Agent-Id": ep_id, "X-Agent-Secret": enr["device_secret"]}

        # Deploy 7-Zip silently -> complete -> verify deployment record
        dep = client.post("/api/intune/deploy", json={"package_id": zip_pkg["id"], "action": "install", "endpoint_ids": [ep_id]})
        assert dep.status_code == 201
        cmd_id = dep.json()["deployments"][0]["command_id"]
        client.get("/api/agent/commands/poll", headers=hdrs)
        client.post(
            f"/api/agent/commands/{cmd_id}/result",
            headers=hdrs,
            json={"status": "completed", "result": {"ok": True, "summary": "7-Zip installed"}},
        )
        deps = client.get("/api/intune/deployments").json()["deployments"]
        assert deps[0]["status"] == "installed" and deps[0]["output_summary"] == "7-Zip installed"

        # Inventory + Compliance persistence into endpoint telemetry
        inv_cmd = client.post(f"/api/intune/endpoints/{ep_id}/inventory").json()["command_id"]
        comp_cmd = client.post(f"/api/intune/endpoints/{ep_id}/compliance").json()["command_id"]
        client.get("/api/agent/commands/poll", headers=hdrs)
        client.post(
            f"/api/agent/commands/{inv_cmd}/result",
            headers=hdrs,
            json={"status": "completed", "result": {"ok": True, "count": 2, "apps": [{"name": "7-Zip", "version": "24.08", "publisher": "Igor"}]}},
        )
        client.post(
            f"/api/agent/commands/{comp_cmd}/result",
            headers=hdrs,
            json={"status": "completed", "result": {"ok": True, "compliant": True, "compliance_score": 92, "checks": []}},
        )
        ov = client.get("/api/intune/overview").json()
        assert ov["compliance_summary"]["compliant"] == 1
        assert ov["endpoints"][0]["apps_count"] == 1

        # Subsequent heartbeat MUST preserve Intune compliance & installed_apps!
        hb = client.post("/api/agent/heartbeat", headers=hdrs, json={"posture_score": 95, "telemetry": {"cpu_percent": 11.2}})
        assert hb.status_code == 200
        ov2 = client.get("/api/intune/overview").json()
        assert ov2["compliance_summary"]["compliant"] == 1
        assert ov2["endpoints"][0]["apps_count"] == 1


def test_unified_logs_export_and_dashboard_views(tmp_path):
    set_db_path(tmp_path / "logs.db")
    rate_limiter.reset()
    init_db()

    with TestClient(app) as client:
        _login_admin(client)
        r = client.get("/api/logs")
        assert r.status_code == 200
        assert "logs" in r.json() and "categories" in r.json()

        txt = client.get("/api/logs/export?fmt=txt")
        assert txt.status_code == 200 and "text/plain" in txt.headers["content-type"]

        jsn = client.get("/api/logs/export?fmt=json")
        assert jsn.status_code == 200 and "application/json" in jsn.headers["content-type"]

        dash = client.get("/dashboard").text
        for needle in ("view-software", "view-remediations", "view-logs", "script-modal", "apps-modal", "overview-recs"):
            assert needle in dash, f"Missing {needle} in dashboard.html"
