"""Signature engine, quarantine vault, IDS detectors, playbooks, and VLAN scanner tests."""

from __future__ import annotations

import asyncio
import os
import secrets

import pytest

from agent.quarantine import QuarantineVault
from server import config
from server.database import db_conn, init_db, set_db_path
from server.scanners.ids_engine import IDSEngine
from server.scanners.signature_engine import SignatureEngine
from server.scanners.vlan_scanner import scan_vlans_async, validate_scan_cidr


def test_signature_engine_detections():
    eng = SignatureEngine(config.SIGNATURES_PATH)

    # EICAR exact string + hash
    eicar = b"X5O!P%@AP[4\\PZX54(P^)7CC)7}$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*"
    hits = eng.scan_bytes(eicar, "eicar.com")
    assert any(h["rule_id"] == "SIG-HASH-EICAR" for h in hits)
    assert any(h["rule_id"] == "SIG-EICAR-STR" for h in hits)

    # PHP webshell
    ws = b"<?php eval(base64_decode($_POST['x'])); ?>"
    assert any(h["category"] == "webshell" for h in eng.scan_bytes(ws, "shell.php"))

    # Ransomware vssadmin
    rw = b"vssadmin.exe delete shadows /all /quiet"
    assert any(h["category"] == "ransomware" for h in eng.scan_bytes(rw, "drop.bat"))

    # Obfuscated hidden PowerShell
    ps = b"powershell.exe -w hidden -enc JABjAD0ATgBlAHcALQBPAGIAagBlAGMAdAAgAFMAeQBzAHQAZQBt"
    assert any(h["category"] == "lolbin" for h in eng.scan_bytes(ps, "run.ps1"))

    # Crypto-miner stratum
    mn = b'{"url": "stratum+tcp://pool.example.com:4444"}'
    assert any(h["category"] == "cryptominer" for h in eng.scan_bytes(mn, "cfg.json"))

    # High entropy packed executable heuristic
    noisy = secrets.token_bytes(8192)
    assert any(h["rule_id"] == "HEUR-HIGH-ENTROPY" for h in eng.scan_bytes(noisy, "packed.exe"))

    # Clean file stays clean
    clean = b"Hello world from ERTechLab documentation.\n"
    assert eng.scan_bytes(clean, "readme.txt") == []


def test_quarantine_encrypt_restore_shred(tmp_path):
    vault = QuarantineVault(tmp_path / "vault")
    sample = tmp_path / "sample_bad.txt"
    payload = b"sensitive-malware-test-bytes-12345"
    sample.write_bytes(payload)

    meta = vault.quarantine_file(sample, "EICAR test")
    assert not sample.exists()
    blob = (tmp_path / "vault" / f"{meta['vault_id']}.aegisq").read_bytes()
    assert payload not in blob  # encrypted with AES-256-GCM

    restored_path = tmp_path / "restored.txt"
    vault.restore_file(meta["vault_id"], dest_override=restored_path)
    assert restored_path.read_bytes() == payload

    # Quarantine again and permanently shred
    meta2 = vault.quarantine_file(restored_path, "Shred test")
    vault.shred_file(meta2["vault_id"])
    assert not (tmp_path / "vault" / f"{meta2['vault_id']}.aegisq").exists()
    with pytest.raises(FileNotFoundError):
        vault.restore_file(meta2["vault_id"])


def test_ids_detectors_and_suricata_and_playbooks(tmp_path):
    set_db_path(tmp_path / "ids.db")
    init_db()
    with db_conn() as conn:
        org_id = conn.execute("SELECT id FROM organizations LIMIT 1").fetchone()["id"]

    ids = IDSEngine()

    # Port scan detection (12 distinct ports)
    ps_alerts = []
    for port in range(1000, 1015):
        ps_alerts.extend(ids.ingest_connection(org_id, "192.168.10.20", "192.168.20.5", port))
    assert any(a["category"] == "recon" for a in ps_alerts)

    # Brute force auto-blocks IP via default playbook
    bf = None
    for _ in range(9):
        ev = ids.ingest_auth_failure(org_id, "198.51.100.42", "root")
        if ev is not None:
            bf = ev
    assert bf is not None and bf["category"] == "brute_force"
    with db_conn() as conn:
        blk = conn.execute("SELECT * FROM blocked_ips WHERE org_id = ? AND ip_address = '198.51.100.42'", (org_id,)).fetchone()
        assert blk is not None

    # ARP spoofing / MAC flip
    assert ids.ingest_arp_entries(org_id, [{"ip": "192.168.0.1", "mac": "aa:bb:cc:dd:ee:01"}]) == []
    spoof = ids.ingest_arp_entries(org_id, [{"ip": "192.168.0.1", "mac": "aa:bb:cc:dd:ee:99"}])
    assert len(spoof) == 1 and spoof[0]["severity"] == "critical"

    # Cross-VLAN lateral movement (Guest -> Management)
    lat = ids.ingest_connection(org_id, "192.168.50.88", "192.168.0.9", 22)
    assert any(a["category"] == "lateral_movement" for a in lat)

    # DNS tunneling
    dns_ev = ids.ingest_dns_query(org_id, "192.168.10.5", "a9f8c7b6d5e4f3a2b1c0d9e8f7a6b5c4d3e2f1a0b9c8d7.evil.example")
    assert dns_ev is not None and dns_ev["category"] == "exfiltration"

    # Suricata EVE-JSON ingest
    sur = ids.ingest_suricata_eve(
        org_id,
        [
            {
                "event_type": "alert",
                "src_ip": "192.168.30.15",
                "dest_ip": "192.168.20.10",
                "src_port": 41234,
                "dest_port": 445,
                "proto": "TCP",
                "alert": {"signature_id": 2100498, "severity": 1, "category": "Exploit", "signature": "ET EXPLOIT SMB Probe"},
            }
        ],
    )
    assert len(sur) == 1 and sur[0]["source"] == "suricata"


def test_vlan_scanner_guardrails_and_loopback_scan(tmp_path):
    # Public CIDR rejected
    with pytest.raises(ValueError):
        validate_scan_cidr("1.1.1.0/24")
    # Too large CIDR rejected
    with pytest.raises(ValueError):
        validate_scan_cidr("10.0.0.0/8")

    # Valid loopback /32 scan runs cleanly
    set_db_path(tmp_path / "scan.db")
    init_db()
    with db_conn() as conn:
        org_id = conn.execute("SELECT id FROM organizations LIMIT 1").fetchone()["id"]
        from server.database import new_id, utcnow

        scan_id = new_id("scan")
        conn.execute(
            "INSERT INTO vlan_scans (id, org_id, initiated_by, target_vlans_json, scan_profile, status, started_at) VALUES (?, ?, 'test', '[\"127.0.0.1/32\"]', 'fast', 'queued', ?)",
            (scan_id, org_id, utcnow()),
        )

    summary = asyncio.run(
        scan_vlans_async(
            org_id,
            scan_id,
            [{"id": "loop", "vlan_tag": 0, "name": "Loopback", "cidr": "127.0.0.1/32", "gateway": "127.0.0.1", "zone": "trusted"}],
            scan_profile="fast",
        )
    )
    assert summary["status"] == "completed"


def test_aegis_aead_fallback_and_tamper_detection(monkeypatch):
    from agent import crypto_compat

    monkeypatch.setattr(crypto_compat, "_NATIVE_AESGCM", None)
    key = crypto_compat.AegisAEAD.generate_key(256)
    aead = crypto_compat.AegisAEAD(key)
    assert aead.backend == "sha256-ctr-hmac"

    nonce = b"123456789012"
    plaintext = b"ERTech AegisShield quarantine secret payload"
    aad = b"deadbeef-sha256"
    ct = aead.encrypt(nonce, plaintext, aad)
    assert ct != plaintext
    assert aead.decrypt(nonce, ct, aad) == plaintext

    # Tampered ciphertext must be rejected
    tampered = bytearray(ct)
    tampered[0] ^= 0xFF
    with pytest.raises(ValueError):
        aead.decrypt(nonce, bytes(tampered), aad)

    # Wrong AAD must be rejected
    with pytest.raises(ValueError):
        aead.decrypt(nonce, ct, b"wrong-aad")
