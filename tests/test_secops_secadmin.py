"""End-to-end tests for v3.8.0 SECOPS & SECADMIN AI Agents, 100% Fabric, 1-Click Rollback & /learn Brain."""

from __future__ import annotations

from fastapi.testclient import TestClient

from server import config
from server.auth import brute_force_guard, rate_limiter
from server.database import db_conn, init_db, new_id, set_db_path, utcnow
from server.main import app


def test_secops_secadmin_drive_100_rollback_and_learn(tmp_path):
    set_db_path(tmp_path / "secagents.db")
    rate_limiter.reset()
    brute_force_guard.reset()
    init_db()

    with TestClient(app) as client:
        assert client.post(
            "/api/auth/login",
            json={"email": config.BOOTSTRAP_ADMIN_EMAIL, "password": config.BOOTSTRAP_ADMIN_PASSWORD},
        ).status_code == 200

        # 1. Pre-seeded 20 lessons across 10 security domains + /learn custom topic
        know = client.get("/api/secagents/knowledge").json()["lessons"]
        domains = {k["domain"] for k in know}
        assert len(know) >= 20
        assert {"secops", "secadmin", "devsecops", "antivirus", "malware", "ransomware", "network_ids", "web_waf", "endpoint_mdm", "forensics_rollback"}.issubset(domains)

        learned = client.post(
            "/api/secagents/learn",
            json={"topic": "Kerberoasting Golden Ticket Defense", "domain": "secops", "agent_role": "BOTH", "use_ai": False},
        )
        assert learned.status_code == 201 and learned.json()["lesson"]["topic"] == "Kerberoasting Golden Ticket Defense"

        # 2. Seed a dirty degraded environment
        tok = client.post("/api/enrollment-tokens", json={"label": "sa", "max_uses": 1, "ttl_hours": 1}).json()["token"]
        ep_id = client.post(
            "/api/agent/enroll",
            json={"enrollment_token": tok, "hostname": "DIRTY-HOST", "os_type": "windows", "ip_address": "192.168.10.99"},
        ).json()["agent_id"]
        now = utcnow()
        with db_conn() as conn:
            oid = conn.execute("SELECT id FROM organizations LIMIT 1").fetchone()["id"]
            conn.execute("UPDATE endpoints SET posture_score = 72, risk_score = 28, status = 'at_risk' WHERE id = ?", (ep_id,))
            conn.execute("UPDATE ids_rules SET enabled = 0 WHERE org_id = ? AND sid = 9001001", (oid,))
            conn.execute("UPDATE playbooks SET enabled = 0 WHERE id IN (SELECT id FROM playbooks WHERE org_id = ? LIMIT 1)", (oid,))
            conn.execute("UPDATE policies SET auto_quarantine = 0 WHERE org_id = ?", (oid,))
            conn.execute("UPDATE email_alert_configs SET enabled = 0 WHERE org_id = ?", (oid,))
            thr_id = new_id("thr")
            conn.execute(
                "INSERT INTO threats (id, org_id, endpoint_id, engine, severity, category, title, status, detected_at) VALUES (?, ?, ?, 'yara', 'critical', 'malware', 'Test Malware', 'detected', ?)",
                (thr_id, oid, ep_id, now),
            )
            ids_id = new_id("ids")
            conn.execute(
                "INSERT INTO ids_events (id, org_id, source, signature_id, severity, category, src_ip, message, raw_json, action_taken, acknowledged, created_at) VALUES (?, ?, 'builtin_ids', 'SIG-SCAN', 'high', 'port_scan', '93.184.216.34', 'External port scan', '{}', 'alert', 0, ?)",
                (ids_id, oid, now),
            )
            vuln_id = new_id("vul")
            conn.execute(
                "INSERT INTO vulnerabilities (id, org_id, cve_id, source, severity, title, patch_status, matched_assets_json, discovered_at) VALUES (?, ?, 'CVE-2026-99999', 'cisa_kev', 'critical', 'Test KEV Vuln', 'open', '[]', ?)",
                (vuln_id, oid, now),
            )

        ov_before = client.get("/api/secagents/overview").json()["metrics"]
        assert ov_before["fabric_score"] < 100
        assert ov_before["open_vulnerabilities"] == 1
        assert ov_before["active_threats"] == 1

        # 3. Drive Protection Fabric to 100% with SECOPS + SECADMIN
        drive = client.post("/api/secagents/drive-100")
        assert drive.status_code == 200
        body = drive.json()
        assert body["fabric_score"] == 100, f"Expected 100%, got {body}"
        assert body["open_vulnerabilities"] == 0

        ov_after = client.get("/api/secagents/overview").json()
        assert ov_after["metrics"]["fabric_score"] == 100
        assert ov_after["metrics"]["active_threats"] == 0
        assert ov_after["metrics"]["unack_ids"] == 0
        assert ov_after["metrics"]["open_vulnerabilities"] == 0

        # Verify external attacker IP got auto-blocked by SECOPS
        blocked = client.get("/api/blocked-ips").json()["blocked_ips"]
        assert any(b["ip_address"] == "93.184.216.34" for b in blocked)

        # 4. Verify lossless 1-click Rollback of single action (CVE reopen) AND entire SECADMIN run
        actions = ov_after["actions"]
        cve_act = next(a for a in actions if a["action_type"] == "mitigate_vulnerabilities")
        rb1 = client.post(f"/api/secagents/actions/{cve_act['id']}/rollback")
        assert rb1.status_code == 200
        assert client.get("/api/secagents/overview").json()["metrics"]["open_vulnerabilities"] == 1

        adm_run_id = body["secadmin"]["run_id"]
        rb_run = client.post(f"/api/secagents/runs/{adm_run_id}/rollback")
        assert rb_run.status_code == 200
        # Endpoint posture restored to exact 72!
        ep_back = client.get(f"/api/endpoints/{ep_id}").json()["endpoint"]
        assert ep_back["posture_score"] == 72

        # Rollback entire SECOPS run -> restores threat detected & unack IDS
        ops_run_id = body["secops"]["run_id"]
        rb_ops = client.post(f"/api/secagents/runs/{ops_run_id}/rollback")
        assert rb_ops.status_code == 200
        m_back = client.get("/api/secagents/overview").json()["metrics"]
        assert m_back["active_threats"] == 1 and m_back["unack_ids"] == 1

        # Dashboard HTML renders new SECOPS & SECADMIN view
        dash = client.get("/dashboard").text
        for needle in ("view-secagents", "sa-actions-tbody", "sa-knowledge-grid", "sa-learn-form"):
            assert needle in dash, f"Missing {needle}"
