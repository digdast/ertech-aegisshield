"""Tests for AI Team 1 (Hardening/QA/Patching w/ rollback), AI Team 2 (CVE/IOC Scraper), releases, and all-OS installers."""

from __future__ import annotations

import json
import os

import pytest
from fastapi.testclient import TestClient

from server import config
from server.ai_teams.hardening_qa_team import apply_patch_proposal, run_security_audit
from server.ai_teams.threat_intel_team import correlate_and_store_intel, is_safe_blockable_ip
from server.auth import rate_limiter
from server.database import db_conn, init_db, new_id, set_db_path, utcnow
from server.main import app


@pytest.fixture()
def client(tmp_path):
    os.environ["AEGIS_AI_SCHEDULER_ENABLED"] = "false"
    config.AI_SCHEDULER_ENABLED = False
    db_file = tmp_path / "test_ai_v3.db"
    set_db_path(db_file)
    rate_limiter.reset()
    init_db()
    with TestClient(app) as c:
        yield c


def _login_admin(client: TestClient) -> None:
    r = client.post(
        "/api/auth/login",
        json={"email": config.BOOTSTRAP_ADMIN_EMAIL, "password": config.BOOTSTRAP_ADMIN_PASSWORD},
    )
    assert r.status_code == 200, r.text


def test_team1_audit_and_patch_rollback(client: TestClient):
    _login_admin(client)
    st = client.get("/api/ai/status")
    assert st.status_code == 200
    assert len(st.json()["teams"]["hardening_qa"]["agents"]) == 3
    assert st.json()["latest_release"]["version"] == config.APP_VERSION

    # Run Sentinel-Auditor AST + hardening scan
    res = client.post("/api/ai/team1/run", json={"run_qa": False})
    assert res.status_code == 200
    audit = res.json()["audit"]
    assert audit["files_scanned"] >= 10
    assert audit["ast_issues"] == 0, f"Unexpected AST issues: {audit}"

    # Test IOC block patch safety: protected IP rejected, public C2 IP applied
    with db_conn() as conn:
        org_id = conn.execute("SELECT id FROM organizations LIMIT 1").fetchone()["id"]
        bad_pid = new_id("pat")
        conn.execute(
            "INSERT INTO patch_proposals (id, org_id, created_by_agent, category, severity, title, target_file, rationale, patch_payload_json, status, created_at) VALUES (?, ?, 'test', 'ioc_block', 'high', 'Bad Block 1.1.1.1', 'blocked_ips', 'test', ?, 'pending', ?)",
            (bad_pid, org_id, json.dumps({"ip_address": "1.1.1.1"}), utcnow()),
        )
        good_pid = new_id("pat")
        conn.execute(
            "INSERT INTO patch_proposals (id, org_id, created_by_agent, category, severity, title, target_file, rationale, patch_payload_json, status, created_at) VALUES (?, ?, 'test', 'ioc_block', 'critical', 'Block C2 45.134.26.77', 'blocked_ips', 'test', ?, 'pending', ?)",
            (good_pid, org_id, json.dumps({"ip_address": "45.134.26.77"}), utcnow()),
        )
    bad_apply = apply_patch_proposal(org_id, bad_pid, "tester", run_qa_gate=False)
    assert bad_apply["ok"] is False and bad_apply["status"] == "rolled_back"

    good_apply = apply_patch_proposal(org_id, good_pid, "tester", run_qa_gate=False)
    assert good_apply["ok"] is True and good_apply["status"] == "applied"

    # Test atomic rollback on invalid code_fix (syntax error!)
    with db_conn() as conn:
        bad_code_pid = new_id("pat")
        conn.execute(
            "INSERT INTO patch_proposals (id, org_id, created_by_agent, category, severity, title, target_file, rationale, patch_payload_json, status, created_at) VALUES (?, ?, 'test', 'code_fix', 'high', 'Syntax Break Test', 'server/__init__.py', 'test', ?, 'pending', ?)",
            (bad_code_pid, org_id, json.dumps({"target_text": '__version__ = "1.0.0"', "replacement_text": 'def broken(::: syntax error'}), utcnow()),
        )
    rb = apply_patch_proposal(org_id, bad_code_pid, "tester", run_qa_gate=False)
    assert rb["ok"] is False and rb["status"] == "rolled_back"
    # File MUST be untouched after rollback
    assert '__version__ = "1.0.0"' in (config.BASE_DIR / "server" / "__init__.py").read_text(encoding="utf-8")


def test_team2_intel_correlator_and_ip_guardrails(client: TestClient):
    # Guardrails MUST refuse private, loopback, metadata, and DNS-root IPs
    assert is_safe_blockable_ip("192.168.0.1") is False
    assert is_safe_blockable_ip("127.0.0.1") is False
    assert is_safe_blockable_ip("169.254.169.254") is False
    assert is_safe_blockable_ip("1.1.1.1") is False
    assert is_safe_blockable_ip("8.8.8.8") is False
    assert is_safe_blockable_ip("45.134.26.99") is True

    _login_admin(client)
    tok = client.post("/api/enrollment-tokens", json={"label": "t2", "max_uses": 1, "ttl_hours": 1}).json()["token"]
    client.post(
        "/api/agent/enroll",
        json={"enrollment_token": tok, "hostname": "WIN-MATCH", "os_type": "windows", "os_version": "Windows 11", "agent_version": "1.0.0"},
    )
    with db_conn() as conn:
        org_id = conn.execute("SELECT id FROM organizations LIMIT 1").fetchone()["id"]

    res = correlate_and_store_intel(
        org_id,
        kev_items=[
            {
                "cveID": "CVE-2026-99999",
                "vendorProject": "Microsoft",
                "product": "Windows",
                "vulnerabilityName": "Synthetic Windows Test KEV",
                "shortDescription": "Test description",
                "requiredAction": "Apply patch",
                "knownRansomwareCampaignUse": "Known",
                "dateAdded": "2026-12-30",
            }
        ],
        osv_items=[{"package": "cryptography", "id": "GHSA-test-0001", "modified": "2026-12-30"}],
        c2_ips=[{"ip_address": "1.1.1.1", "malware": "FalsePos"}, {"ip_address": "91.214.124.88", "malware": "Emotet"}],
        auto_patch=True,
    )
    assert res["vulns_stored"] == 2
    assert res["assets_matched"] >= 1
    assert res["c2_ips_blocked"] == 1  # ONLY 91.214.124.88, NEVER 1.1.1.1!
    assert res["proposals_created"] >= 1

    vulns = client.get("/api/ai/vulnerabilities?kev_only=true").json()["vulnerabilities"]
    assert any(v["cve_id"] == "CVE-2026-99999" and "endpoint:WIN-MATCH" in v["matched_assets"] for v in vulns)


def test_release_rollout_and_agent_update_check(client: TestClient):
    _login_admin(client)
    tok = client.post("/api/enrollment-tokens", json={"label": "rel", "max_uses": 1, "ttl_hours": 1}).json()["token"]
    enr = client.post(
        "/api/agent/enroll",
        json={"enrollment_token": tok, "hostname": "OLD-AGENT", "os_type": "windows", "agent_version": "1.0.0"},
    ).json()
    hdrs = {"X-Agent-Id": enr["agent_id"], "X-Agent-Secret": enr["device_secret"]}

    rel = client.post("/api/ai/releases", json={"version": "3.0.1", "channel": "stable", "changelog": "Security patch rollout"})
    assert rel.status_code == 201
    rel_id = rel.json()["id"]

    # Agent sees update available
    chk = client.get("/api/agent/update-check", headers=hdrs).json()
    assert chk["update_available"] is True and chk["latest_version"] == "3.0.1"

    # Rollout queues self_update MDM command to OLD-AGENT
    roll = client.post(f"/api/ai/releases/{rel_id}/rollout").json()
    assert roll["commands_queued"] == 1
    cmds = client.get("/api/agent/commands/poll", headers=hdrs).json()["commands"]
    assert len(cmds) == 1 and cmds[0]["action"] == "self_update"


def test_all_os_universal_installers(client: TestClient):
    manifest = client.get("/api/installers/manifest").json()
    assert manifest["version"] == config.APP_VERSION
    sha = manifest["bundle_sha256"]

    endpoints = [
        "/api/installers/install.sh?token=abc",
        "/api/installers/windows.ps1?token=abc",
        "/api/installers/macos.sh?token=abc",
        "/api/installers/linux.sh?token=abc",
        "/api/installers/freebsd.sh?token=abc",
        "/api/installers/docker-agent.sh?token=abc",
        "/api/installers/k8s-daemonset.yaml?token=abc",
        "/api/installers/android.sh?token=abc",
        "/api/installers/apple.mobileconfig?token=abc",
        "/api/installers/relay-windows.ps1?token=abc&site=HQ",
        "/api/installers/relay-linux.sh?token=abc&site=HQ",
    ]
    for ep in endpoints:
        r = client.get(ep)
        assert r.status_code == 200, f"Failed {ep}: {r.status_code}"
        if "install.sh" not in ep and "mobileconfig" not in ep:
            assert sha in r.text, f"Missing SHA-256 verification in {ep}"


def test_activity_tracker_logs_and_tenant_isolation(client: TestClient):
    _login_admin(client)
    # Trigger loopback VLAN scan, Team 1 audit, and EICAR inline content scan
    assert client.post("/api/vlans/scan", json={"custom_cidr": "127.0.0.1/32", "scan_profile": "fast"}).status_code == 202
    assert client.post("/api/ai/team1/run", json={"run_qa": False}).status_code == 200
    assert client.post("/api/scan/content", json={"filename": "eicar.com", "content": "X5O!P%@AP[4\\PZX54(P^)7CC)7}$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*"}).status_code == 200

    res = client.get("/api/activities").json()
    acts = res["activities"]
    kinds = {a["kind"] for a in acts}
    assert {"vlan_scan", "ai_audit", "file_scan"}.issubset(kinds)
    for a in acts:
        assert a["status"] == "completed" and a["percent"] == 100
        assert len(a["logs"]) >= 1

    # Org B MUST NOT see Org A's activity logs
    client.post("/api/auth/logout")
    client.post("/api/auth/signup", json={"org_name": "Iso Org", "name": "Iso", "email": "iso@act.io", "password": "Password!123"})
    acts_b = client.get("/api/activities").json()["activities"]
    assert acts_b == []
