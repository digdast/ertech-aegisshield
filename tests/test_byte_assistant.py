"""Tests for Byte — Quirky Context-Aware AI Security Guardian."""

from __future__ import annotations

import pytest
from fastapi.testclient import TestClient

from server import config
from server.auth import rate_limiter
from server.database import init_db, set_db_path
from server.main import app


@pytest.fixture()
def client(tmp_path, monkeypatch):
    monkeypatch.setattr(config, "ASSISTANT_OLLAMA_ENABLED", False)
    set_db_path(tmp_path / "byte_test.db")
    rate_limiter.reset()
    init_db()
    with TestClient(app) as c:
        yield c


def _login(client: TestClient) -> None:
    r = client.post(
        "/api/auth/login",
        json={"email": config.BOOTSTRAP_ADMIN_EMAIL, "password": config.BOOTSTRAP_ADMIN_PASSWORD},
    )
    assert r.status_code == 200


def test_public_byte_assets_and_zero_leak(client: TestClient):
    assert client.get("/api/assistant/suggestions").status_code == 401
    assert client.post("/api/assistant/chat", json={"message": "hi"}).status_code == 401

    pub_s = client.get("/api/assistant/public-suggestions")
    assert pub_s.status_code == 200
    d = pub_s.json()
    assert d["name"] == "Byte"
    assert len(d["suggestions"]) >= 3
    assert "stats" not in d

    pub_c = client.post("/api/assistant/public-chat", json={"message": "Explain the 7-layer anti-ransomware shield"})
    assert pub_c.status_code == 200
    cd = pub_c.json()
    assert "AegisRansomShield" in cd["reply"]
    assert cd["source"] == "builtin_expert"
    assert len(cd["suggested_actions"]) >= 1

    # Verify avatar, script & template wiring
    for asset in ("byte-avatar.png", "js/byte_assistant.js"):
        r = client.get(f"/static/{asset}")
        assert r.status_code == 200 and len(r.content) > 500
    for page in ("/", "/wiki", "/dashboard"):
        html = client.get(page).text
        assert "byte_assistant.js" in html


def test_authenticated_byte_suggestions_and_expert_decisions(client: TestClient):
    _login(client)

    sug = client.get("/api/assistant/suggestions?view=overview")
    assert sug.status_code == 200
    sd = sug.json()
    assert sd["name"] == "Byte"
    assert sd["badge_count"] >= 1
    assert isinstance(sd["greeting"], str) and len(sd["greeting"]) > 10
    assert sd["stats"]["total_endpoints"] == 0
    assert any(item["target"] == "add_host" for item in sd["suggestions"])

    prompts_and_expectations = [
        ("What should I secure first?", "live tactical game plan"),
        ("Should I use Remove or Remote Uninstall on an endpoint?", "self_uninstall"),
        ("How does safe unblocking work with Pi-hole?", "permanently immune"),
        ("When should I block an IP vs isolate an endpoint?", "Isolate Host"),
        ("How should I isolate my IoT and Guest VLANs?", "13 VLANs"),
        ("How do I build from source?", "build_release.py"),
    ]
    for msg, needle in prompts_and_expectations:
        r = client.post("/api/assistant/chat", json={"message": msg, "view": "overview"})
        assert r.status_code == 200
        body = r.json()
        assert needle.lower() in body["reply"].lower(), f"Missing '{needle}' for prompt '{msg}'"
        assert len(body["suggested_actions"]) >= 1
