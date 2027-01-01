"""Tests for v3.9.1 Authorized Bitcoin & Crypto Miner Allowlist (zero ransomware/malware regression)."""

from __future__ import annotations

import os
from unittest.mock import patch

from fastapi.testclient import TestClient

from agent import behavioral_monitor
from agent.aegis_agent import AegisAgent
from agent.ransomware_shield import PreEncryptionSabotageGuard, VelocityEntropyGuard
from server import config
from server.auth import brute_force_guard, rate_limiter
from server.database import db_conn, init_db, set_db_path
from server.main import app
from server.scanners.signature_engine import SignatureEngine
from server.scanners.web_shield import is_protected_domain


class _FakeProc:
    def __init__(self, pid: int, ppid: int, name: str, cmdline: list[str], exe: str):
        self.info = {
            "pid": pid,
            "ppid": ppid,
            "name": name,
            "cmdline": cmdline,
            "exe": exe,
            "cpu_percent": 95.0,
        }


def test_authorized_miners_never_flagged_in_behavioral_or_entropy(tmp_path):
    fake_procs = [
        _FakeProc(
            1001,
            100,
            "srbminer-multi.exe",
            ["srbminer-multi.exe", "--pool", "stratum+tcp://randomx.unmineable.com:3333", "--wallet", "BTC:bc1qtest"],
            r"C:\Users\efrai\AppData\Roaming\unmineable-miner-mfi\unminer-files\srbminer-multi.exe",
        ),
        _FakeProc(
            1002,
            100,
            "xmrig.exe",
            ["xmrig.exe", "-o", "stratum+ssl://pool.example:443"],
            r"C:\Miners\xmrig\xmrig.exe",
        ),
        _FakeProc(
            1003,
            100,
            "cgminer.exe",
            ["cgminer.exe", "-o", "stratum+tcp://solo.ckpool.org:3333"],
            r"C:\Bitcoin\cgminer\cgminer.exe",
        ),
        _FakeProc(
            1004,
            100,
            "t-rex.exe",
            ["t-rex.exe", "-o", "stratum+tcp://btc.f2pool.com:3333"],
            r"C:\Tools\t-rex\t-rex.exe",
        ),
        _FakeProc(
            1005,
            100,
            "lolminer.exe",
            ["lolminer.exe", "--pool", "stratum+tcp://nicehash.com:3333"],
            r"C:\Tools\lolminer\lolminer.exe",
        ),
        _FakeProc(
            1006,
            100,
            "bitcoind.exe",
            ["bitcoind.exe", "-daemon"],
            r"C:\Program Files\Bitcoin\daemon\bitcoind.exe",
        ),
        # Real ransomware sabotage MUST still fire!
        _FakeProc(
            2001,
            100,
            "evil.exe",
            ["vssadmin.exe", "delete", "shadows", "/all", "/quiet"],
            r"C:\Temp\evil.exe",
        ),
    ]

    with patch.object(behavioral_monitor.psutil, "process_iter", return_value=fake_procs):
        hits = behavioral_monitor.scan_running_processes()

    assert len(hits) == 1, f"Expected only real ransomware hit, got {hits}"
    assert hits[0]["details"]["rule_id"] == "RANSOM-VSS"
    assert hits[0]["process_name"] == "evil.exe"

    # Pre-encryption sabotage guard still catches vssadmin, ignores normal miner cmdline
    assert PreEncryptionSabotageGuard.match_cmdline("srbminer-multi.exe --pool stratum+tcp://randomx.unmineable.com:3333") is None
    assert PreEncryptionSabotageGuard.match_cmdline("vssadmin delete shadows /all /quiet") is not None

    # VelocityEntropyGuard ignores high-entropy blockchain/miner files & miner folders
    miner_dir = tmp_path / "unmineable-miner-mfi"
    miner_dir.mkdir()
    for i in range(6):
        (miner_dir / f"kernel_{i}.dat").write_bytes(os.urandom(8192))
        (miner_dir / f"block_{i}.blk").write_bytes(os.urandom(8192))
        (miner_dir / f"epoch_{i}.dag").write_bytes(os.urandom(8192))
        (miner_dir / f"misc_{i}.xyz").write_bytes(os.urandom(8192))

    vg = VelocityEntropyGuard()
    assert vg.inspect_directory(miner_dir) == []

    # Real ransom note & .lockbit extension burst STILL trigger!
    victim_dir = tmp_path / "docs"
    victim_dir.mkdir()
    (victim_dir / "README_TO_DECRYPT.txt").write_text("pay bitcoin", encoding="utf-8")
    (victim_dir / "report.docx.lockbit").write_bytes(os.urandom(4096))
    victim_hits = vg.inspect_directory(victim_dir)
    assert len(victim_hits) >= 2

    # Trusted mining domains are protected from web_shield blocklist scraping
    for dom in ("unmineable.com", "nicehash.com", "f2pool.com", "ckpool.org", "ocean.xyz", "bitcoin.org", "randomx.unmineable.com"):
        assert is_protected_domain(dom), f"Mining domain must be protected: {dom}"


def test_signature_engine_and_agent_scan_allowlist_miners_keep_malware(tmp_path):
    se = SignatureEngine()
    miner_cfg = b'{"pool":"stratum+tcp://rx.unmineable.com:3333","algo":"rx/0","donate":1}\n' + os.urandom(4096)
    miner_path = r"C:\Users\efrai\AppData\Roaming\unmineable-miner-mfi\srbminer-multi.exe"
    assert se.scan_bytes(miner_cfg, filename=miner_path, check_clamav=False) == []

    # Custom excluded path also skipped completely
    assert se.scan_bytes(miner_cfg, filename=r"D:\CustomCrypto\worker.conf", check_clamav=False, excluded_paths=[r"D:\CustomCrypto"]) == []

    # Real EICAR & ransomware note inside/near miner folder STILL trigger!
    eicar = b"X5O!P%@AP[4\\PZX54(P^)7CC)7}$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*"
    eicar_hits = se.scan_bytes(eicar, filename=miner_path, check_clamav=False)
    assert any(h["rule_id"] in ("SIG-HASH-EICAR", "SIG-EICAR-STR") for h in eicar_hits)

    # Local agent scan_paths_detailed ignores miner stratum config but catches EICAR
    agent = AegisAgent(data_dir=tmp_path / "agent_data")
    mdir = tmp_path / "unmineable-miner-mfi"
    mdir.mkdir()
    (mdir / "config.json").write_text('{"pool":"stratum+tcp://rx.unmineable.com:3333"}', encoding="utf-8")
    assert agent.scan_paths_detailed([mdir])["findings"] == []

    (mdir / "sabotage.ps1").write_text("vssadmin delete shadows /all /quiet", encoding="utf-8")
    hits = agent.scan_paths_detailed([mdir])["findings"]
    assert len(hits) == 1 and "Shadow Copy Deletion" in hits[0]["title"]


def test_server_threat_endpoint_ignores_authorized_miner_keeps_ransomware(tmp_path):
    set_db_path(tmp_path / "miner_api.db")
    rate_limiter.reset()
    brute_force_guard.reset()
    init_db()

    with TestClient(app) as client:
        assert client.post(
            "/api/auth/login",
            json={"email": config.BOOTSTRAP_ADMIN_EMAIL, "password": config.BOOTSTRAP_ADMIN_PASSWORD},
        ).status_code == 200
        tok = client.post("/api/enrollment-tokens", json={"label": "miner-test", "max_uses": 1, "ttl_hours": 1}).json()["token"]
        enr = client.post(
            "/api/agent/enroll",
            json={"enrollment_token": tok, "hostname": "MINER-RIG", "os_type": "windows", "ip_address": "192.168.0.25"},
        ).json()
        hdrs = {"X-Agent-Id": enr["agent_id"], "X-Agent-Secret": enr["device_secret"]}

        # Authorized miner alert from an older agent is cleanly ignored server-side
        r1 = client.post(
            "/api/agent/threat",
            json={
                "engine": "behavioral",
                "severity": "high",
                "category": "suspicious_process",
                "title": "Crypto-Miner Stratum Execution (srbminer-multi.exe)",
                "process_name": "srbminer-multi.exe",
                "file_path": r"c:\users\efrai\appdata\roaming\unmineable-miner-mfi\unminer-files\srbminer-multi.exe",
                "details": {"rule_id": "MINER-STRATUM", "cmdline": "srbminer-multi.exe stratum+tcp://rx.unmineable.com:3333"},
            },
            headers=hdrs,
        )
        assert r1.status_code == 201 and r1.json().get("ignored") is True

        # Endpoint stays online with risk_score 0 and 0 active threats
        ep = client.get("/api/endpoints").json()["endpoints"][0]
        assert ep["status"] == "online" and ep["risk_score"] == 0
        assert client.get("/api/overview").json()["kpis"]["active_threats"] == 0

        # Real ransomware alert STILL triggers & escalates endpoint!
        r2 = client.post(
            "/api/agent/threat",
            json={
                "engine": "canary",
                "severity": "critical",
                "category": "ransomware",
                "title": "Canary Tripwire Encrypted: !000_aegis_canary_ledger.docx.txt",
                "process_name": "evil_ransom.exe",
                "file_path": r"C:\Users\efrai\Documents\!000_aegis_canary_ledger.docx.txt",
                "details": {},
            },
            headers=hdrs,
        )
        assert r2.status_code == 201 and r2.json().get("ignored") is not True
        assert client.get("/api/overview").json()["kpis"]["active_threats"] == 1
        assert client.get("/healthz").json()["version"] == config.APP_VERSION
