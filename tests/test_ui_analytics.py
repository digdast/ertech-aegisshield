"""Tests for v3.9.0 Executive SOC UI Redesign & Interactive Real-Data Analytics API."""

from __future__ import annotations

import re

from fastapi.testclient import TestClient

from server import config
from server.auth import brute_force_guard, rate_limiter
from server.database import db_conn, init_db, new_id, set_db_path, utcnow
from server.main import app


def test_analytics_charts_and_redesigned_dashboard(tmp_path):
    set_db_path(tmp_path / "ui_analytics.db")
    rate_limiter.reset()
    brute_force_guard.reset()
    init_db()

    with TestClient(app) as client:
        # Public pages keep AdSense & clean load
        landing = client.get("/")
        assert landing.status_code == 200
        assert "ca-pub-1596056523034714" in landing.text

        wiki = client.get("/wiki")
        assert wiki.status_code == 200
        assert "ca-pub-1596056523034714" in wiki.text

        # Static chart engine served cleanly
        js = client.get("/static/js/charts.js")
        assert js.status_code == 200
        assert "window.AegisCharts" in js.text
        assert "renderAreaTimeline" in js.text
        assert "renderRadar7" in js.text
        assert "renderSeverityDonut" in js.text
        assert "renderVlanExposure" in js.text

        # Dashboard HTML assertions: single brand emblem (no duplicate shields!), 6 chart mounts, SVG nav icons
        dash = client.get("/dashboard")
        assert dash.status_code == 200
        html = dash.text
        assert "/static/js/charts.js" in html

        brand_match = re.search(r'<aside class="sidebar">.*?<a class="brand"[^>]*>(.*?)</a>', html, re.DOTALL)
        assert brand_match, "Sidebar brand lockup missing"
        brand_imgs = re.findall(r"<img\b", brand_match.group(1))
        assert len(brand_imgs) == 1, f"Expected exactly 1 emblem <img> in sidebar brand, got {len(brand_imgs)}"

        nav_svgs = re.findall(r'class="nav-ico"', html)
        assert len(nav_svgs) >= 16, f"Expected crisp monochrome SVG nav icons, got {len(nav_svgs)}"

        for cid in (
            "chart-timeline",
            "chart-radar",
            "chart-severity-donut",
            "chart-module-bars",
            "chart-fleet-telemetry",
            "chart-vlan-exposure",
        ):
            assert f'id="{cid}"' in html, f"Missing chart mount container: {cid}"

        # Unauthenticated analytics endpoint must reject
        assert client.get("/api/analytics/charts").status_code == 401

        # Sign in & verify real-data analytics payload
        assert client.post(
            "/api/auth/login",
            json={"email": config.BOOTSTRAP_ADMIN_EMAIL, "password": config.BOOTSTRAP_ADMIN_PASSWORD},
        ).status_code == 200

        tok = client.post("/api/enrollment-tokens", json={"label": "ui", "max_uses": 1, "ttl_hours": 1}).json()["token"]
        ep_id = client.post(
            "/api/agent/enroll",
            json={"enrollment_token": tok, "hostname": "WIN-SOC-01", "os_type": "windows", "ip_address": "192.168.10.20"},
        ).json()["agent_id"]

        now = utcnow()
        with db_conn() as conn:
            oid = conn.execute("SELECT id FROM organizations LIMIT 1").fetchone()["id"]
            conn.execute(
                "INSERT INTO threats (id, org_id, endpoint_id, engine, severity, category, title, status, detected_at) VALUES (?, ?, ?, 'yara', 'high', 'malware', 'Sample Alert', 'detected', ?)",
                (new_id("thr"), oid, ep_id, now),
            )
            conn.execute(
                "INSERT INTO ids_events (id, org_id, source, signature_id, severity, category, src_ip, message, raw_json, action_taken, acknowledged, created_at) VALUES (?, ?, 'builtin_ids', 'SIG-1', 'medium', 'scan', '198.51.100.5', 'Probe', '{}', 'alert', 0, ?)",
                (new_id("ids"), oid, now),
            )
            conn.execute(
                "INSERT INTO vlans (id, org_id, vlan_tag, name, cidr, gateway, zone, expected_isolation_json, enabled) VALUES (?, ?, 99, 'Lab', '192.168.99.0/24', '192.168.99.1', 'lab', '[]', 1)",
                ("vlan_test_99", oid),
            )
            conn.execute(
                "INSERT INTO network_hosts (id, org_id, vlan_id, ip_address, open_ports_json, risk_findings_json, risk_score, is_rogue, first_seen, last_seen) VALUES (?, ?, 'vlan_test_99', '192.168.99.15', '[22,443]', '[\"open_ssh\"]', 25, 0, ?, ?)",
                (new_id("nh"), oid, now, now),
            )

        res = client.get("/api/analytics/charts")
        assert res.status_code == 200
        data = res.json()

        tl = data["timeline_24h"]
        assert len(tl["labels"]) == 12
        assert sum(tl["threats"]) >= 1
        assert sum(tl["ids_waf"]) >= 1
        assert set(tl["kpi_sparklines"].keys()) == {"endpoints", "threats", "ids", "quarantine", "blocked_ips", "hosts"}

        assert len(data["radar_pillars"]) == 7
        assert all(0 <= p["score"] <= 100 for p in data["radar_pillars"])

        donut = data["severity_donut"]
        assert donut["high"] >= 1
        assert donut["medium"] >= 1
        assert donut["total"] >= 2

        assert len(data["module_scores"]) == 6
        assert data["fleet_breakdown"]["total"] == 1
        assert data["fleet_breakdown"]["os_counts"]["windows"] == 1

        vlan_99 = [v for v in data["vlan_exposure"] if v["vlan_tag"] == 99]
        assert vlan_99 and vlan_99[0]["hosts"] == 1 and vlan_99[0]["open_ports"] == 2 and vlan_99[0]["risks"] == 1

        # Verify healthz reports current version
        assert client.get("/healthz").json()["version"] == config.APP_VERSION
