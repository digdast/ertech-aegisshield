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
