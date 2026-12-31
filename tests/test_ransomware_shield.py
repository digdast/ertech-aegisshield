"""Unit & integration tests for AegisRansomShield 7-layer anti-ransomware protection."""

from __future__ import annotations

import os
import secrets

import pytest
from fastapi.testclient import TestClient

from agent.ransomware_shield import (
    DistributedCanaryGrid,
    PreEncryptionSabotageGuard,
    SafeZoneSnapshotVault,
    VelocityEntropyGuard,
)
from server import config
from server.auth import rate_limiter
from server.database import db_conn, init_db, set_db_path
from server.main import app
from server.scanners.ids_engine import IDSEngine


@pytest.fixture()
def client(tmp_path):
    os.environ["AEGIS_AI_SCHEDULER_ENABLED"] = "false"
    config.AI_SCHEDULER_ENABLED = False
    set_db_path(tmp_path / "test_rw.db")
    rate_limiter.reset()
    init_db()
    with TestClient(app) as c:
        yield c


def test_layer1_distributed_canary_grid(tmp_path):
    grid = DistributedCanaryGrid([tmp_path / "docs", tmp_path / "desktop"], hide_files=False)
    assert len(grid.manifest) == 4  # 2 decoys x 2 dirs
    assert grid.verify() == []

    # Encrypt forward canary
    c1 = tmp_path / "docs" / "!000_aegis_canary_ledger.docx.txt"
    c1.write_bytes(secrets.token_bytes(2048))
    # Rename reverse canary to .lockbit
    c2 = tmp_path / "desktop" / "zzzz_aegis_canary_vault.xlsx.txt"
    c2.rename(tmp_path / "desktop" / "zzzz_aegis_canary_vault.xlsx.txt.lockbit")

    alerts = grid.verify()
    assert len(alerts) == 2
    assert all(a["severity"] == "critical" and a["confidence"] == 98 for a in alerts)


def test_layer2_velocity_entropy_and_zero_false_positive(tmp_path):
    guard = VelocityEntropyGuard(entropy_threshold=7.45, burst_threshold=5)
    clean_dir = tmp_path / "clean"
    clean_dir.mkdir()
    for i in range(10):
        (clean_dir / f"notes_{i}.txt").write_text("Normal engineering documentation text.\n" * 50, encoding="utf-8")
    assert guard.inspect_directory(clean_dir) == []

    attack_dir = tmp_path / "attack"
    attack_dir.mkdir()
    (attack_dir / "README_TO_DECRYPT.txt").write_text("SIMULATION NOTE", encoding="utf-8")
    for i in range(6):
        (attack_dir / f"doc_{i}.lockbit").write_bytes(secrets.token_bytes(4096))
        (attack_dir / f"bin_{i}.dat").write_bytes(secrets.token_bytes(4096))
    alerts = guard.inspect_directory(attack_dir)
    assert len(alerts) >= 3


def test_layer3_sabotage_matcher_and_os_allowlist():
    guard = PreEncryptionSabotageGuard()
    assert guard.match_cmdline("vssadmin.exe delete shadows /all /quiet")["rule_id"] == "RW-VSS-DEL"
    assert guard.match_cmdline("wbadmin delete catalog -quiet")["rule_id"] == "RW-WBADMIN-DEL"
    assert guard.match_cmdline("bcdedit /set {default} recoveryenabled no")["rule_id"] == "RW-BCDEDIT-REC"
    assert guard.match_cmdline("Set-MpPreference -DisableRealtimeMonitoring $true")["rule_id"] == "RW-DEFENDER-OFF"
    assert guard.match_cmdline("notepad.exe C:\\docs\\notes.txt") is None

    # Allowlist MUST refuse to kill protected OS processes or current PID
    assert guard.is_protected_process("lsass.exe", 700) is True
    assert guard.is_protected_process("explorer.exe", 1200) is True
    assert guard.is_protected_process("systemd", 1) is True
    assert guard.is_protected_process("python.exe", os.getpid()) is True
    res = guard.contain_process(os.getpid())
    assert res["ok"] is False and res["blocked_by_allowlist"] is True


def test_layer5_safe_zone_snapshot_aes_gcm_recovery(tmp_path):
    docs = tmp_path / "docs"
    docs.mkdir()
    secret_bytes = b"CRITICAL FINANCIAL RECORD 2026-ERTECH"
    (docs / "ledger.csv").write_bytes(secret_bytes)

    vault = SafeZoneSnapshotVault(tmp_path / "vault")
    snap = vault.create_snapshot(docs)
    assert snap["files_count"] == 1

    # Confirm snapshot blob on disk is encrypted (plaintext absent)
    blobs = list((tmp_path / "vault" / snap["snapshot_id"]).glob("*.aegiss"))
    assert len(blobs) == 1 and secret_bytes not in blobs[0].read_bytes()

    # Simulate ransomware overwriting file & verify exact recovery
    (docs / "ledger.csv").write_bytes(secrets.token_bytes(256))
    rec = vault.restore_snapshot(snap["snapshot_id"])
    assert rec["restored_files"] == 1
    assert (docs / "ledger.csv").read_bytes() == secret_bytes


def test_layer6_lateral_smb_propagation_and_api_drill(client: TestClient):
    client.post("/api/auth/login", json={"email": config.BOOTSTRAP_ADMIN_EMAIL, "password": config.BOOTSTRAP_ADMIN_PASSWORD})

    with db_conn() as conn:
        org_id = conn.execute("SELECT id FROM organizations LIMIT 1").fetchone()["id"]
    ids = IDSEngine()
    alerts = []
    for host_oct in (10, 11, 12):
        alerts.extend(ids.ingest_connection(org_id, "192.168.10.99", f"192.168.20.{host_oct}", 445))
    assert any(a["signature_id"] == "9001008" and a["severity"] == "critical" for a in alerts)

    st = client.get("/api/ransomware/status").json()
    assert len(st["layers"]) == 7 and st["lateral_rule_active"] is True

    drill = client.post("/api/ransomware/simulate")
    assert drill.status_code == 200
    assert drill.json()["all_layers_passed"] is True
    assert drill.json()["results"]["layer5_safe_snapshot_recovery"]["recovered_files"] == 3
    assert any(a["kind"] == "ai_qa" and a["percent"] == 100 for a in client.get("/api/activities").json()["activities"])
