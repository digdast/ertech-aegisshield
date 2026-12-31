"""End-to-end agent lifecycle, installer integrity, and Windows zero-popup AST audit tests."""

from __future__ import annotations

import ast
import hashlib
import io
import zipfile
from pathlib import Path

from fastapi.testclient import TestClient

from server import config
from server.auth import rate_limiter
from server.database import init_db, set_db_path
from server.main import app


def test_agent_full_lifecycle_and_installer_integrity(tmp_path):
    set_db_path(tmp_path / "agent_e2e.db")
    rate_limiter.reset()
    init_db()

    with TestClient(app) as client:
        # Admin login & create enrollment token
        assert client.post(
            "/api/auth/login",
            json={"email": config.BOOTSTRAP_ADMIN_EMAIL, "password": config.BOOTSTRAP_ADMIN_PASSWORD},
        ).status_code == 200
        tok = client.post("/api/enrollment-tokens", json={"label": "e2e", "max_uses": 2, "ttl_hours": 1}).json()["token"]

        # Verify installer manifest & bundle SHA-256 match
        manifest = client.get("/api/installers/manifest").json()
        bundle_resp = client.get("/api/installers/bundle.zip")
        assert bundle_resp.status_code == 200
        actual_sha = hashlib.sha256(bundle_resp.content).hexdigest()
        assert actual_sha == manifest["bundle_sha256"]
        assert bundle_resp.headers["X-Content-SHA256"] == actual_sha

        with zipfile.ZipFile(io.BytesIO(bundle_resp.content)) as zf:
            names = set(zf.namelist())
            assert "agent/aegis_agent.py" in names
            assert "signatures/default_rules.json" in names
            assert "SHA256SUMS.txt" in names

        # Verify Windows installer embeds exact SHA-256 & hidden VBS launcher
        win_ps1 = client.get(f"/api/installers/windows.ps1?token={tok}").text
        assert actual_sha in win_ps1
        assert "pythonw.exe" in win_ps1
        assert "launch_agent_hidden.vbs" in win_ps1
        assert "wscript.exe" in win_ps1

        # Verify Linux & macOS installers embed SHA-256
        assert actual_sha in client.get(f"/api/installers/linux.sh?token={tok}").text
        assert actual_sha in client.get(f"/api/installers/macos.sh?token={tok}").text

        # Enroll endpoint
        enr = client.post(
            "/api/agent/enroll",
            json={"enrollment_token": tok, "hostname": "E2E-HOST", "os_type": "windows", "ip_address": "192.168.0.42"},
        )
        assert enr.status_code == 201
        agent_id = enr.json()["agent_id"]
        secret = enr.json()["device_secret"]
        hdrs = {"X-Agent-Id": agent_id, "X-Agent-Secret": secret}

        # Sync signatures
        sigs = client.get("/api/agent/signatures", headers=hdrs)
        assert sigs.status_code == 200 and sigs.json()["rule_count"] >= 20

        # Heartbeat
        hb = client.post(
            "/api/agent/heartbeat",
            headers=hdrs,
            json={"posture_score": 92, "defender_status": {"supported": True, "realtime": True}, "firewall_status": {"supported": True, "profiles": [{"Name": "Private", "Enabled": True}]}},
        )
        assert hb.status_code == 200 and hb.json()["status"] == "online"

        # Queue MDM command & poll & complete
        cmd = client.post(f"/api/endpoints/{agent_id}/command", json={"action": "update_signatures"}).json()
        polled = client.get("/api/agent/commands/poll", headers=hdrs).json()["commands"]
        assert len(polled) == 1 and polled[0]["id"] == cmd["id"]
        done = client.post(
            f"/api/agent/commands/{cmd['id']}/result",
            headers=hdrs,
            json={"status": "completed", "result": {"ok": True}},
        )
        assert done.status_code == 200

        # Report canary threat -> triggers auto-isolate playbook!
        thr = client.post(
            "/api/agent/threat",
            headers=hdrs,
            json={
                "engine": "canary",
                "severity": "critical",
                "category": "ransomware",
                "title": "Canary modified!",
                "file_path": "canary.docx.txt",
            },
        )
        assert thr.status_code == 201
        assert "isolate_endpoint" in thr.json()["playbook_actions"]

        # Verify isolate_host command was auto-queued for the agent
        polled2 = client.get("/api/agent/commands/poll", headers=hdrs).json()["commands"]
        assert any(c["action"] == "isolate_host" for c in polled2)


def test_mdm_remove_and_remote_self_uninstall(tmp_path):
    from agent.aegis_agent import AegisAgent

    set_db_path(tmp_path / "mdm_rm.db")
    rate_limiter.reset()
    init_db()

    with TestClient(app) as client:
        assert client.post(
            "/api/auth/login",
            json={"email": config.BOOTSTRAP_ADMIN_EMAIL, "password": config.BOOTSTRAP_ADMIN_PASSWORD},
        ).status_code == 200
        tok = client.post("/api/enrollment-tokens", json={"label": "rm-test", "max_uses": 5, "ttl_hours": 1}).json()["token"]

        # 1. Immediate fleet removal (mode=remove)
        ep1 = client.post(
            "/api/agent/enroll",
            json={"enrollment_token": tok, "hostname": "REMOVE-ME", "os_type": "linux", "ip_address": "192.168.10.21"},
        ).json()
        # Attach a historical threat to confirm it gets detached cleanly
        client.post(
            "/api/agent/threat",
            headers={"X-Agent-Id": ep1["agent_id"], "X-Agent-Secret": ep1["device_secret"]},
            json={"engine": "yara", "severity": "medium", "category": "test", "title": "Historical record"},
        )
        rm = client.delete(f"/api/endpoints/{ep1['agent_id']}?mode=remove")
        assert rm.status_code == 200
        assert rm.json()["mode"] == "remove"
        assert client.get(f"/api/endpoints/{ep1['agent_id']}").status_code == 404
        audits = client.get("/api/audit-logs").json()["logs"]
        assert any(a["action"] == "mdm:remove_endpoint" and a["target"] == ep1["agent_id"] for a in audits)

        # 2. Remote self-uninstall (mode=uninstall) -> agent dry_run -> server auto-removes
        ep2 = client.post(
            "/api/agent/enroll",
            json={"enrollment_token": tok, "hostname": "UNINSTALL-ME", "os_type": "windows", "ip_address": "192.168.10.22"},
        ).json()
        hdrs2 = {"X-Agent-Id": ep2["agent_id"], "X-Agent-Secret": ep2["device_secret"]}
        un = client.delete(f"/api/endpoints/{ep2['agent_id']}?mode=uninstall")
        assert un.status_code == 200
        assert un.json()["status"] == "uninstalling"
        assert client.get(f"/api/endpoints/{ep2['agent_id']}").json()["endpoint"]["status"] == "uninstalling"

        polled = client.get("/api/agent/commands/poll", headers=hdrs2).json()["commands"]
        assert len(polled) == 1 and polled[0]["action"] == "self_uninstall"

        agent = AegisAgent(data_dir=tmp_path / "agent_dry")
        exec_res = agent.execute_command({"action": "self_uninstall", "params": {"dry_run": True}})
        assert exec_res["ok"] is True and exec_res["dry_run"] is True

        done = client.post(
            f"/api/agent/commands/{polled[0]['id']}/result",
            headers=hdrs2,
            json={"status": "completed", "result": exec_res},
        )
        assert done.status_code == 200
        assert done.json()["endpoint_removed"] is True
        assert client.get(f"/api/endpoints/{ep2['agent_id']}").status_code == 404


def test_uninstallers_manifest_release_builder_and_website_hub(tmp_path):
    from scripts.build_release import build_release

    set_db_path(tmp_path / "hub.db")
    rate_limiter.reset()
    init_db()

    with TestClient(app) as client:
        manifest = client.get("/api/installers/manifest").json()
        assert manifest["version"] == config.APP_VERSION
        assert manifest["github_repo_url"] == config.GITHUB_REPO_URL
        assert manifest["github_releases_url"] == config.GITHUB_RELEASES_URL
        for k in ("uninstall_windows_script", "uninstall_linux_script", "uninstall_macos_script"):
            assert k in manifest

        assert client.get("/api/installers/uninstall-windows.ps1").status_code == 200
        assert "Unregister-ScheduledTask" in client.get("/api/installers/uninstall-windows.ps1").text
        assert "systemctl disable --now" in client.get("/api/installers/uninstall-linux.sh").text
        assert "launchctl unload" in client.get("/api/installers/uninstall-macos.sh").text

        landing = client.get("/").text
        assert "All-OS Installers &amp; Direct Download Hub" in landing
        assert "Build From Source" in landing
        assert config.GITHUB_REPO_URL in landing

        wiki = client.get("/wiki").text
        assert "15. Building From Source" in wiki
        assert config.GITHUB_REPO_URL in wiki

        health = client.get("/healthz").json()
        assert health["version"] == config.APP_VERSION
        assert health["release_date"] == config.APP_RELEASE_DATE

        dash = client.get("/dashboard").text
        assert "add-host-modal" in dash
        assert "Add Host / Workstation" in dash
        assert "help-dropdown" in dash
        assert "about-modal" in dash
        assert f"v{config.APP_VERSION}" in dash
        assert config.APP_RELEASE_DATE in dash
        assert config.GITHUB_RELEASES_URL in dash

    summary = build_release("https://security.ertechlab.com", out_dir=tmp_path / "rel")
    rel_dir = Path(summary["out_dir"])
    sums_lines = (rel_dir / "SHA256SUMS.txt").read_text(encoding="utf-8").strip().splitlines()
    assert len(sums_lines) >= 15
    for line in sums_lines:
        expected_sha, filename = line.split("  ", 1)
        actual_sha = hashlib.sha256((rel_dir / filename).read_bytes()).hexdigest()
        assert actual_sha == expected_sha, f"Checksum mismatch for {filename}"
    assert (rel_dir / "RELEASE_NOTES.md").exists()


def test_native_os_packages_deb_and_routes(tmp_path):
    set_db_path(tmp_path / "pkg.db")
    rate_limiter.reset()
    init_db()

    with TestClient(app) as client:
        manifest = client.get("/api/installers/manifest").json()
        npkgs = manifest["native_packages"]
        for key in ("windows_setup_exe", "windows_agent_exe", "windows_msi", "linux_deb", "linux_rpm", "macos_pkg"):
            assert key in npkgs

        # Real Debian .deb archive check
        deb_resp = client.get("/api/installers/aegisshield-agent.deb")
        assert deb_resp.status_code == 200
        assert deb_resp.content.startswith(b"!<arch>\n")
        assert b"debian-binary" in deb_resp.content
        assert b"control.tar.gz" in deb_resp.content
        assert b"data.tar.gz" in deb_resp.content
        assert deb_resp.headers["X-Content-SHA256"] == hashlib.sha256(deb_resp.content).hexdigest()

        # Windows / RPM / macOS routes serve local file OR redirect to exact GitHub Release asset
        for route, expected_ext in [
            ("/api/installers/windows-setup.exe", ".exe"),
            ("/api/installers/windows-agent.exe", ".exe"),
            ("/api/installers/windows.msi", ".msi"),
            ("/api/installers/linux.rpm", ".rpm"),
            ("/api/installers/macos.pkg", ".pkg"),
        ]:
            r = client.get(route, follow_redirects=False)
            assert r.status_code in (200, 302), f"{route} returned {r.status_code}"
            if r.status_code == 302:
                assert f"/releases/download/v{config.APP_VERSION}/" in r.headers["location"]
                assert r.headers["location"].endswith(expected_ext)

        # Website & dashboard expose native package links
        landing = client.get("/").text
        for needle in ("windows-setup.exe", "windows.msi", "aegisshield-agent.deb", "linux.rpm", "macos.pkg"):
            assert needle in landing
        dash = client.get("/dashboard").text
        assert "windows-setup.exe" in dash and "windows.msi" in dash


def test_no_raw_subprocess_calls_outside_proc_utils():
    """AST audit enforcing Windows zero-popup rule (CREATE_NO_WINDOW via proc_utils)."""
    root = Path(__file__).resolve().parent.parent
    forbidden = {"run", "Popen", "check_output", "call", "check_call"}
    violations: list[str] = []

    for sub in ("server", "agent"):
        for py in (root / sub).rglob("*.py"):
            if py.name == "proc_utils.py":
                continue
            tree = ast.parse(py.read_text(encoding="utf-8"), filename=str(py))
            for node in ast.walk(tree):
                if isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute):
                    if isinstance(node.func.value, ast.Name) and node.func.value.id == "subprocess" and node.func.attr in forbidden:
                        violations.append(f"{py}:{node.lineno} calls subprocess.{node.func.attr}")
    assert violations == [], f"Found raw subprocess calls bypassing proc_utils: {violations}"


def test_endpoint_offline_staleness_and_clear_pending(tmp_path):
    from datetime import datetime, timedelta, timezone
    from server.database import db_conn

    set_db_path(tmp_path / "mdm_stale.db")
    rate_limiter.reset()
    init_db()

    with TestClient(app) as client:
        assert client.post(
            "/api/auth/login",
            json={"email": config.BOOTSTRAP_ADMIN_EMAIL, "password": config.BOOTSTRAP_ADMIN_PASSWORD},
        ).status_code == 200
        tok = client.post("/api/enrollment-tokens", json={"label": "stale", "max_uses": 1, "ttl_hours": 1}).json()["token"]
        enr = client.post(
            "/api/agent/enroll",
            json={"enrollment_token": tok, "hostname": "STALE-PC", "os_type": "windows", "ip_address": "192.168.0.77"},
        ).json()
        ep_id = enr["agent_id"]

        # Fresh endpoint is online
        ep_fresh = client.get(f"/api/endpoints/{ep_id}").json()["endpoint"]
        assert ep_fresh["is_online"] is True
        assert ep_fresh["status"] == "online"
        assert client.get("/api/overview").json()["kpis"]["online_endpoints"] == 1

        # Backdate last_seen by 5 minutes (> ENDPOINT_OFFLINE_SEC)
        old_ts = (datetime.now(timezone.utc) - timedelta(seconds=config.ENDPOINT_OFFLINE_SEC + 180)).isoformat()
        with db_conn() as conn:
            conn.execute("UPDATE endpoints SET last_seen = ?, status = 'at_risk' WHERE id = ?", (old_ts, ep_id))

        ep_stale = client.get(f"/api/endpoints/{ep_id}").json()["endpoint"]
        assert ep_stale["is_online"] is False
        assert ep_stale["status"] == "offline"
        assert ep_stale["db_status"] == "at_risk"
        assert ep_stale["last_seen_ago_sec"] >= config.ENDPOINT_OFFLINE_SEC + 170
        assert client.get("/api/overview").json()["kpis"]["online_endpoints"] == 0

        # Issuing MDM command to offline endpoint flags endpoint_online == False
        cmd1 = client.post(f"/api/endpoints/{ep_id}/command", json={"action": "quick_scan"}).json()
        cmd2 = client.post(f"/api/endpoints/{ep_id}/command", json={"action": "full_scan"}).json()
        assert cmd1["endpoint_online"] is False
        assert cmd2["endpoint_online"] is False
        assert len(client.get(f"/api/endpoints/{ep_id}").json()["commands"]) == 2

        # Clearing pending queue removes both stuck commands
        clr = client.delete(f"/api/endpoints/{ep_id}/commands/pending").json()
        assert clr == {"ok": True, "cleared": 2}
        assert len(client.get(f"/api/endpoints/{ep_id}").json()["commands"]) == 0


def test_agent_real_mdm_commands_and_progress(tmp_path, monkeypatch):
    from agent.aegis_agent import AegisAgent
    from agent import windows_security

    set_db_path(tmp_path / "mdm_real.db")
    rate_limiter.reset()
    init_db()

    # Create real folder with benign + custom test-signature file (avoids OS Defender deleting EICAR during pytest)
    import hashlib

    scan_dir = tmp_path / "scan_target"
    scan_dir.mkdir()
    (scan_dir / "clean.txt").write_text("hello world benign file", encoding="utf-8")
    sample_bytes = b"AEGIS_UNIT_TEST_SIGNATURE_PAYLOAD_001"
    (scan_dir / "sample.bin").write_bytes(sample_bytes)
    sample_sha = hashlib.sha256(sample_bytes).hexdigest()

    # Avoid invoking actual OS Defender full scan during unit test
    monkeypatch.setattr(windows_security, "trigger_defender_scan", lambda full=False: {"ok": True, "scan_type": "FullScan" if full else "QuickScan", "output": "STARTED"})

    with TestClient(app) as client:
        assert client.post(
            "/api/auth/login",
            json={"email": config.BOOTSTRAP_ADMIN_EMAIL, "password": config.BOOTSTRAP_ADMIN_PASSWORD},
        ).status_code == 200
        tok = client.post("/api/enrollment-tokens", json={"label": "real-mdm", "max_uses": 1, "ttl_hours": 1}).json()["token"]
        enr = client.post(
            "/api/agent/enroll",
            json={"enrollment_token": tok, "hostname": "REAL-AGENT-PC", "os_type": "windows", "ip_address": "192.168.0.88"},
        ).json()
        ep_id = enr["agent_id"]
        hdrs = {"X-Agent-Id": ep_id, "X-Agent-Secret": enr["device_secret"]}

        # Test progress API updates live activity tracker
        cmd = client.post(f"/api/endpoints/{ep_id}/command", json={"action": "quick_scan", "params": {"path": str(scan_dir)}}).json()
        polled = client.get("/api/agent/commands/poll", headers=hdrs).json()["commands"]
        assert len(polled) == 1
        prog = client.post(
            f"/api/agent/commands/{cmd['id']}/progress",
            headers=hdrs,
            json={"percent": 55, "step": "Scanning test files...", "log": "Scanned 1/2"},
        )
        assert prog.status_code == 200
        acts = client.get("/api/activities").json()["activities"]
        matching = [a for a in acts if a["id"] == cmd["id"]]
        assert matching and matching[0]["percent"] == 55

        # Run real AegisAgent.execute_command for quick_scan, full_scan, persistence_sweep, collect_diagnostics
        agent = AegisAgent(data_dir=tmp_path / "agent_data")
        agent.cfg = {"server_url": "", "agent_id": "", "device_secret": ""}
        agent._hash_sigs[sample_sha] = {
            "sha256": sample_sha,
            "severity": "high",
            "category": "test_malware",
            "title": "AegisUnitTest.Signature",
        }
        q_res = agent.execute_command({"id": cmd["id"], "action": "quick_scan", "params": {"path": str(scan_dir)}})
        assert q_res["ok"] is True
        assert q_res["files_scanned"] == 2
        assert q_res["local_hits"] == 1
        assert "Quick Scan: 2 files" in q_res["summary"]

        f_res = agent.execute_command({"action": "full_scan", "params": {"path": str(scan_dir)}})
        assert f_res["ok"] is True
        assert f_res["files_scanned"] == 2
        assert f_res["local_hits"] == 1
        assert "Full Scan: 2 files" in f_res["summary"]

        d_res = agent.execute_command({"action": "collect_diagnostics", "params": {}})
        assert d_res["ok"] is True
        assert "Diagnostics: Posture" in d_res["summary"]

        p_res = agent.execute_command({"action": "persistence_sweep", "params": {}})
        assert p_res["ok"] is True
        assert "Persistence sweep:" in p_res["summary"]

        # Submit result and verify summary reaches activity tracker
        done = client.post(
            f"/api/agent/commands/{cmd['id']}/result",
            headers=hdrs,
            json={"status": "completed", "result": q_res},
        )
        assert done.status_code == 200
        acts2 = client.get("/api/activities").json()["activities"]
        m2 = [a for a in acts2 if a["id"] == cmd["id"]]
        assert m2 and m2[0]["status"] == "completed" and "Quick Scan: 2 files" in m2[0]["current_step"]
