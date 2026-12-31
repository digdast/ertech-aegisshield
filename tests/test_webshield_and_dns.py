"""Tests for AegisWebShield malicious website blocking, safe unblocking, scrape immunity, and DNS connectors."""

from __future__ import annotations

import os

import pytest
from fastapi.testclient import TestClient

from server import config
from server.auth import rate_limiter
from server.database import db_conn, init_db, set_db_path
from server.main import app
from server.scanners.dns_connectors import push_domain_to_connector
from server.scanners.web_shield import (
    is_protected_domain,
    normalize_domain,
    parse_feed_domains,
    upsert_scraped_domains,
)


@pytest.fixture()
def client(tmp_path):
    os.environ["AEGIS_AI_SCHEDULER_ENABLED"] = "false"
    config.AI_SCHEDULER_ENABLED = False
    set_db_path(tmp_path / "test_ws.db")
    rate_limiter.reset()
    init_db()
    with TestClient(app) as c:
        yield c


def test_domain_normalization_and_feed_parsers():
    assert normalize_domain("https://Evil-Phish.Example.com/login?id=1") == "evil-phish.example.com"
    assert normalize_domain("0.0.0.0 bad-malware.net") == "bad-malware.net"
    assert normalize_domain("||ransom-drop.org^") == "ransom-drop.org"
    assert normalize_domain("127.0.0.1") == ""
    assert normalize_domain("# comment line") == ""

    assert is_protected_domain("ertechlab.com") is True
    assert is_protected_domain("security.ertechlab.com") is True
    assert is_protected_domain("google.com") is True
    assert is_protected_domain("definitely-evil-phish.xyz") is False

    raw_feed = """
# sample mixed feed
0.0.0.0 ertechlab.com
0.0.0.0 google.com
0.0.0.0 evil-dropper.example
||phish-bank.example^
https://miner-pool.example/run.js
@@||allow-me.example^
"""
    parsed = parse_feed_domains(raw_feed, fmt="hosts")
    assert set(parsed) == {"evil-dropper.example", "phish-bank.example", "miner-pool.example"}


def test_block_unblock_scrape_immunity_and_public_feeds(client: TestClient):
    client.post("/api/auth/login", json={"email": config.BOOTSTRAP_ADMIN_EMAIL, "password": config.BOOTSTRAP_ADMIN_PASSWORD})

    # Protected domain refused
    bad = client.post("/api/webshield/domains/block", json={"domain": "security.ertechlab.com"})
    assert bad.status_code == 400

    # Block two malicious domains
    assert client.post("/api/webshield/domains/block", json={"domain": "bad-one.example", "sync_dns": False}).status_code == 201
    assert client.post("/api/webshield/domains/block", json={"domain": "false-pos.example", "sync_dns": False}).status_code == 201

    # User unblocks false-pos.example (marks safe!)
    ub = client.post("/api/webshield/domains/unblock", json={"domain": "false-pos.example", "reason": "Known vendor tool", "sync_dns": False})
    assert ub.status_code == 200 and ub.json()["status"] == "allowed"

    # Simulated future scrape tries to re-block false-pos.example -> MUST stay 'allowed'!
    with db_conn() as conn:
        org_id = conn.execute("SELECT id FROM organizations LIMIT 1").fetchone()["id"]
    added, skipped = upsert_scraped_domains(org_id, ["bad-two.example", "false-pos.example"], "malware", "TestFeed")
    assert added == 1 and skipped == 1

    chk = client.post("/api/webshield/check", json={"domain": "false-pos.example"}).json()
    assert chk["status"] == "allowed"

    # Subscribable public feeds include blocked domains and EXCLUDE safe unblocked overrides
    bl = client.get("/feeds/ertechlab/blocklist.txt").text
    assert "bad-one.example" in bl and "bad-two.example" in bl
    assert "false-pos.example" not in bl

    assert "0.0.0.0 bad-one.example" in client.get("/feeds/ertechlab/hosts.txt").text
    assert "||bad-one.example^" in client.get("/feeds/ertechlab/adblock.txt").text
    assert "bad-one.example IN CNAME ." in client.get("/feeds/ertechlab/rpz.zone").text


def test_dns_connector_secret_redaction_and_tenant_isolation(client: TestClient):
    client.post("/api/auth/login", json={"email": config.BOOTSTRAP_ADMIN_EMAIL, "password": config.BOOTSTRAP_ADMIN_PASSWORD})
    created = client.post(
        "/api/webshield/dns",
        json={"name": "Test Pi-hole", "provider": "pihole_v6", "url": "http://192.168.0.2", "auth_secret": "supersecret"},
    )
    assert created.status_code == 201
    listing = client.get("/api/webshield/dns").json()["connectors"]
    for c in listing:
        assert "auth_secret" not in c  # NEVER leak credentials!

    # Second org cannot see Org A's DNS connectors or blocked domains
    client.post("/api/auth/logout")
    client.post("/api/auth/signup", json={"org_name": "Org Two", "name": "Two", "email": "two@ws.io", "password": "Password!123"})
    assert client.get("/api/webshield/dns").json()["connectors"] == []
    assert client.get("/api/webshield/domains").json()["domains"] == []


def test_wiki_and_tooltips_and_cmd_palette(client: TestClient):
    wiki = client.get("/wiki")
    assert wiki.status_code == 200
    for term in (
        "ertechlab-logo.svg",
        "ca-pub-1596056523034714",
        "wiki-search",
        "AegisRansomShield",
        "AegisWebShield",
        "Pi-hole",
        "Private Network Relay",
        "Autonomous AI Teams",
        "Cross-VLAN",
    ):
        assert term in wiki.text, f"Missing '{term}' in /wiki"

    dash = client.get("/dashboard")
    assert dash.status_code == 200
    assert "aegis-tooltip" in dash.text
    assert "cmd-palette" in dash.text
    assert "/wiki" in dash.text
    assert dash.text.count("data-tip=") >= 30
