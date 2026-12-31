"""SQLite (WAL mode) database schema, connection helpers, and seeding."""

from __future__ import annotations

import json
import sqlite3
import threading
import uuid
from contextlib import contextmanager
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Generator

from server import config

_db_lock = threading.RLock()
_current_db_path: Path = config.DB_PATH


def utcnow() -> str:
    return datetime.now(timezone.utc).isoformat()


def new_id(prefix: str = "") -> str:
    raw = uuid.uuid4().hex
    return f"{prefix}_{raw[:16]}" if prefix else raw[:24]


def set_db_path(path: str | Path) -> None:
    global _current_db_path
    _current_db_path = Path(path)
    _current_db_path.parent.mkdir(parents=True, exist_ok=True)


def get_db_path() -> Path:
    return _current_db_path


def _connect() -> sqlite3.Connection:
    _current_db_path.parent.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(str(_current_db_path), timeout=15.0, check_same_thread=False)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA journal_mode=WAL;")
    conn.execute("PRAGMA foreign_keys=ON;")
    conn.execute("PRAGMA busy_timeout=5000;")
    return conn


@contextmanager
def db_conn() -> Generator[sqlite3.Connection, None, None]:
    with _db_lock:
        conn = _connect()
        try:
            yield conn
            conn.commit()
        except Exception:
            conn.rollback()
            raise
        finally:
            conn.close()


SCHEMA_SQL = """
CREATE TABLE IF NOT EXISTS organizations (
    id TEXT PRIMARY KEY,
    name TEXT NOT NULL,
    slug TEXT NOT NULL UNIQUE,
    plan TEXT NOT NULL DEFAULT 'enterprise',
    created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS users (
    id TEXT PRIMARY KEY,
    org_id TEXT NOT NULL,
    email TEXT NOT NULL UNIQUE,
    name TEXT NOT NULL,
    role TEXT NOT NULL CHECK(role IN ('superadmin','admin','analyst','viewer')),
    password_hash TEXT NOT NULL,
    created_at TEXT NOT NULL,
    last_login TEXT,
    FOREIGN KEY(org_id) REFERENCES organizations(id) ON DELETE CASCADE
);

CREATE TABLE IF NOT EXISTS sessions (
    token_hash TEXT PRIMARY KEY,
    user_id TEXT NOT NULL,
    org_id TEXT NOT NULL,
    expires_at TEXT NOT NULL,
    ip TEXT,
    user_agent TEXT,
    created_at TEXT NOT NULL,
    FOREIGN KEY(user_id) REFERENCES users(id) ON DELETE CASCADE,
    FOREIGN KEY(org_id) REFERENCES organizations(id) ON DELETE CASCADE
);

CREATE TABLE IF NOT EXISTS policies (
    id TEXT PRIMARY KEY,
    org_id TEXT NOT NULL,
    name TEXT NOT NULL,
    realtime_protection INTEGER NOT NULL DEFAULT 1,
    ransomware_canary INTEGER NOT NULL DEFAULT 1,
    windows_asr INTEGER NOT NULL DEFAULT 1,
    firewall_enforced INTEGER NOT NULL DEFAULT 1,
    ids_enabled INTEGER NOT NULL DEFAULT 1,
    auto_quarantine INTEGER NOT NULL DEFAULT 1,
    auto_isolate_on_critical INTEGER NOT NULL DEFAULT 0,
    scan_schedule TEXT NOT NULL DEFAULT 'daily',
    blocked_domains_json TEXT NOT NULL DEFAULT '[]',
    excluded_paths_json TEXT NOT NULL DEFAULT '[]',
    created_at TEXT NOT NULL,
    FOREIGN KEY(org_id) REFERENCES organizations(id) ON DELETE CASCADE
);

CREATE TABLE IF NOT EXISTS enrollment_tokens (
    id TEXT PRIMARY KEY,
    org_id TEXT NOT NULL,
    token_hash TEXT NOT NULL UNIQUE,
    label TEXT NOT NULL,
    max_uses INTEGER NOT NULL DEFAULT 10,
    uses INTEGER NOT NULL DEFAULT 0,
    expires_at TEXT NOT NULL,
    policy_id TEXT,
    created_by TEXT,
    revoked INTEGER NOT NULL DEFAULT 0,
    created_at TEXT NOT NULL,
    FOREIGN KEY(org_id) REFERENCES organizations(id) ON DELETE CASCADE
);

CREATE TABLE IF NOT EXISTS endpoints (
    id TEXT PRIMARY KEY,
    org_id TEXT NOT NULL,
    hostname TEXT NOT NULL,
    os_type TEXT NOT NULL,
    os_version TEXT,
    arch TEXT,
    ip_address TEXT,
    mac_address TEXT,
    vlan_id TEXT,
    agent_version TEXT,
    device_secret_hash TEXT NOT NULL,
    policy_id TEXT,
    status TEXT NOT NULL DEFAULT 'online' CHECK(status IN ('online','offline','isolated','at_risk','uninstalling')),
    risk_score INTEGER NOT NULL DEFAULT 0,
    posture_score INTEGER NOT NULL DEFAULT 100,
    defender_status_json TEXT NOT NULL DEFAULT '{}',
    firewall_status_json TEXT NOT NULL DEFAULT '{}',
    telemetry_json TEXT NOT NULL DEFAULT '{}',
    last_seen TEXT NOT NULL,
    enrolled_at TEXT NOT NULL,
    FOREIGN KEY(org_id) REFERENCES organizations(id) ON DELETE CASCADE
);

CREATE TABLE IF NOT EXISTS threats (
    id TEXT PRIMARY KEY,
    org_id TEXT NOT NULL,
    endpoint_id TEXT,
    engine TEXT NOT NULL,
    severity TEXT NOT NULL CHECK(severity IN ('critical','high','medium','low')),
    category TEXT NOT NULL,
    title TEXT NOT NULL,
    file_path TEXT,
    file_hash TEXT,
    process_name TEXT,
    pid INTEGER,
    status TEXT NOT NULL DEFAULT 'detected' CHECK(status IN ('detected','quarantined','remediated','false_positive')),
    details_json TEXT NOT NULL DEFAULT '{}',
    detected_at TEXT NOT NULL,
    FOREIGN KEY(org_id) REFERENCES organizations(id) ON DELETE CASCADE
);

CREATE TABLE IF NOT EXISTS quarantine_items (
    id TEXT PRIMARY KEY,
    org_id TEXT NOT NULL,
    endpoint_id TEXT,
    threat_id TEXT,
    original_path TEXT NOT NULL,
    vault_id TEXT NOT NULL,
    sha256 TEXT,
    size_bytes INTEGER NOT NULL DEFAULT 0,
    status TEXT NOT NULL DEFAULT 'quarantined' CHECK(status IN ('quarantined','restored','deleted')),
    quarantined_at TEXT NOT NULL,
    FOREIGN KEY(org_id) REFERENCES organizations(id) ON DELETE CASCADE
);

CREATE TABLE IF NOT EXISTS mdm_commands (
    id TEXT PRIMARY KEY,
    org_id TEXT NOT NULL,
    endpoint_id TEXT NOT NULL,
    action TEXT NOT NULL,
    params_json TEXT NOT NULL DEFAULT '{}',
    status TEXT NOT NULL DEFAULT 'pending' CHECK(status IN ('pending','dispatched','completed','failed')),
    result_json TEXT NOT NULL DEFAULT '{}',
    issued_by TEXT,
    created_at TEXT NOT NULL,
    completed_at TEXT,
    FOREIGN KEY(org_id) REFERENCES organizations(id) ON DELETE CASCADE,
    FOREIGN KEY(endpoint_id) REFERENCES endpoints(id) ON DELETE CASCADE
);

CREATE TABLE IF NOT EXISTS ids_events (
    id TEXT PRIMARY KEY,
    org_id TEXT NOT NULL,
    endpoint_id TEXT,
    source TEXT NOT NULL,
    signature_id TEXT,
    severity TEXT NOT NULL CHECK(severity IN ('critical','high','medium','low')),
    category TEXT NOT NULL,
    src_ip TEXT,
    src_port INTEGER,
    dst_ip TEXT,
    dst_port INTEGER,
    protocol TEXT,
    vlan_id TEXT,
    message TEXT NOT NULL,
    raw_json TEXT NOT NULL DEFAULT '{}',
    action_taken TEXT DEFAULT 'alert',
    acknowledged INTEGER NOT NULL DEFAULT 0,
    created_at TEXT NOT NULL,
    FOREIGN KEY(org_id) REFERENCES organizations(id) ON DELETE CASCADE
);

CREATE TABLE IF NOT EXISTS ids_rules (
    id TEXT PRIMARY KEY,
    org_id TEXT NOT NULL,
    sid INTEGER NOT NULL,
    name TEXT NOT NULL,
    category TEXT NOT NULL,
    severity TEXT NOT NULL CHECK(severity IN ('critical','high','medium','low')),
    pattern_type TEXT NOT NULL,
    config_json TEXT NOT NULL DEFAULT '{}',
    enabled INTEGER NOT NULL DEFAULT 1,
    auto_action TEXT NOT NULL DEFAULT 'alert' CHECK(auto_action IN ('alert','block_ip','isolate_endpoint')),
    FOREIGN KEY(org_id) REFERENCES organizations(id) ON DELETE CASCADE
);

CREATE TABLE IF NOT EXISTS playbooks (
    id TEXT PRIMARY KEY,
    org_id TEXT NOT NULL,
    name TEXT NOT NULL,
    trigger_source TEXT NOT NULL,
    min_severity TEXT NOT NULL CHECK(min_severity IN ('critical','high','medium','low')),
    actions_json TEXT NOT NULL DEFAULT '[]',
    enabled INTEGER NOT NULL DEFAULT 1,
    trigger_count INTEGER NOT NULL DEFAULT 0,
    last_triggered TEXT,
    FOREIGN KEY(org_id) REFERENCES organizations(id) ON DELETE CASCADE
);

CREATE TABLE IF NOT EXISTS vlans (
    id TEXT PRIMARY KEY,
    org_id TEXT NOT NULL,
    vlan_tag INTEGER NOT NULL,
    name TEXT NOT NULL,
    cidr TEXT NOT NULL,
    gateway TEXT,
    zone TEXT NOT NULL,
    expected_isolation_json TEXT NOT NULL DEFAULT '[]',
    enabled INTEGER NOT NULL DEFAULT 1,
    last_scanned TEXT,
    FOREIGN KEY(org_id) REFERENCES organizations(id) ON DELETE CASCADE
);

CREATE TABLE IF NOT EXISTS vlan_scans (
    id TEXT PRIMARY KEY,
    org_id TEXT NOT NULL,
    initiated_by TEXT,
    target_vlans_json TEXT NOT NULL DEFAULT '[]',
    scan_profile TEXT NOT NULL DEFAULT 'fast',
    status TEXT NOT NULL DEFAULT 'queued' CHECK(status IN ('queued','running','completed','failed')),
    hosts_found INTEGER NOT NULL DEFAULT 0,
    open_ports_found INTEGER NOT NULL DEFAULT 0,
    risks_found INTEGER NOT NULL DEFAULT 0,
    cross_vlan_findings_json TEXT NOT NULL DEFAULT '[]',
    started_at TEXT NOT NULL,
    completed_at TEXT,
    FOREIGN KEY(org_id) REFERENCES organizations(id) ON DELETE CASCADE
);

CREATE TABLE IF NOT EXISTS network_hosts (
    id TEXT PRIMARY KEY,
    org_id TEXT NOT NULL,
    vlan_id TEXT,
    ip_address TEXT NOT NULL,
    mac_address TEXT,
    vendor TEXT,
    hostname TEXT,
    os_guess TEXT,
    open_ports_json TEXT NOT NULL DEFAULT '[]',
    banners_json TEXT NOT NULL DEFAULT '{}',
    tls_findings_json TEXT NOT NULL DEFAULT '[]',
    risk_findings_json TEXT NOT NULL DEFAULT '[]',
    risk_score INTEGER NOT NULL DEFAULT 0,
    is_rogue INTEGER NOT NULL DEFAULT 0,
    managed_endpoint_id TEXT,
    first_seen TEXT NOT NULL,
    last_seen TEXT NOT NULL,
    UNIQUE(org_id, ip_address),
    FOREIGN KEY(org_id) REFERENCES organizations(id) ON DELETE CASCADE
);

CREATE TABLE IF NOT EXISTS blocked_ips (
    id TEXT PRIMARY KEY,
    org_id TEXT NOT NULL,
    ip_address TEXT NOT NULL,
    reason TEXT,
    source TEXT NOT NULL DEFAULT 'manual',
    expires_at TEXT,
    created_at TEXT NOT NULL,
    UNIQUE(org_id, ip_address),
    FOREIGN KEY(org_id) REFERENCES organizations(id) ON DELETE CASCADE
);

CREATE TABLE IF NOT EXISTS audit_logs (
    id TEXT PRIMARY KEY,
    org_id TEXT NOT NULL,
    actor TEXT NOT NULL,
    action TEXT NOT NULL,
    target TEXT,
    details_json TEXT NOT NULL DEFAULT '{}',
    ip TEXT,
    created_at TEXT NOT NULL,
    FOREIGN KEY(org_id) REFERENCES organizations(id) ON DELETE CASCADE
);

CREATE TABLE IF NOT EXISTS relay_sensors (
    id TEXT PRIMARY KEY,
    org_id TEXT NOT NULL,
    name TEXT NOT NULL,
    site_name TEXT NOT NULL DEFAULT 'Default Site',
    hostname TEXT,
    os_type TEXT,
    ip_address TEXT,
    version TEXT,
    relay_secret_hash TEXT NOT NULL,
    hmac_key_enc TEXT NOT NULL,
    reachable_cidrs_json TEXT NOT NULL DEFAULT '[]',
    capabilities_json TEXT NOT NULL DEFAULT '{}',
    status TEXT NOT NULL DEFAULT 'online' CHECK(status IN ('online','offline')),
    last_seen TEXT NOT NULL,
    enrolled_at TEXT NOT NULL,
    FOREIGN KEY(org_id) REFERENCES organizations(id) ON DELETE CASCADE
);

CREATE TABLE IF NOT EXISTS relay_jobs (
    id TEXT PRIMARY KEY,
    org_id TEXT NOT NULL,
    relay_id TEXT NOT NULL,
    scan_id TEXT,
    job_type TEXT NOT NULL CHECK(job_type IN ('vlan_scan','ids_snapshot')),
    params_json TEXT NOT NULL DEFAULT '{}',
    status TEXT NOT NULL DEFAULT 'pending' CHECK(status IN ('pending','dispatched','completed','failed')),
    result_json TEXT NOT NULL DEFAULT '{}',
    created_at TEXT NOT NULL,
    completed_at TEXT,
    FOREIGN KEY(org_id) REFERENCES organizations(id) ON DELETE CASCADE,
    FOREIGN KEY(relay_id) REFERENCES relay_sensors(id) ON DELETE CASCADE
);

CREATE TABLE IF NOT EXISTS api_keys (
    id TEXT PRIMARY KEY,
    org_id TEXT NOT NULL,
    name TEXT NOT NULL,
    key_prefix TEXT NOT NULL,
    key_hash TEXT NOT NULL UNIQUE,
    scopes_json TEXT NOT NULL DEFAULT '["read","write"]',
    created_by TEXT,
    last_used_at TEXT,
    revoked INTEGER NOT NULL DEFAULT 0,
    created_at TEXT NOT NULL,
    FOREIGN KEY(org_id) REFERENCES organizations(id) ON DELETE CASCADE
);

CREATE TABLE IF NOT EXISTS webhooks (
    id TEXT PRIMARY KEY,
    org_id TEXT NOT NULL,
    name TEXT NOT NULL,
    url TEXT NOT NULL,
    secret TEXT NOT NULL,
    events_json TEXT NOT NULL DEFAULT '["threat_detected","ids_alert"]',
    enabled INTEGER NOT NULL DEFAULT 1,
    last_status TEXT,
    last_triggered TEXT,
    created_at TEXT NOT NULL,
    FOREIGN KEY(org_id) REFERENCES organizations(id) ON DELETE CASCADE
);

CREATE TABLE IF NOT EXISTS ai_agent_runs (
    id TEXT PRIMARY KEY,
    org_id TEXT NOT NULL,
    team TEXT NOT NULL CHECK(team IN ('hardening_qa','threat_intel')),
    agent_name TEXT NOT NULL,
    status TEXT NOT NULL CHECK(status IN ('running','completed','failed')),
    summary TEXT,
    findings_count INTEGER NOT NULL DEFAULT 0,
    actions_taken_count INTEGER NOT NULL DEFAULT 0,
    details_json TEXT NOT NULL DEFAULT '{}',
    started_at TEXT NOT NULL,
    completed_at TEXT,
    FOREIGN KEY(org_id) REFERENCES organizations(id) ON DELETE CASCADE
);

CREATE TABLE IF NOT EXISTS vulnerabilities (
    id TEXT PRIMARY KEY,
    org_id TEXT NOT NULL,
    cve_id TEXT NOT NULL,
    source TEXT NOT NULL,
    severity TEXT NOT NULL CHECK(severity IN ('critical','high','medium','low')),
    title TEXT NOT NULL,
    description TEXT,
    affected_component TEXT,
    is_kev INTEGER NOT NULL DEFAULT 0,
    ransomware_linked INTEGER NOT NULL DEFAULT 0,
    matched_assets_json TEXT NOT NULL DEFAULT '[]',
    patch_status TEXT NOT NULL DEFAULT 'open' CHECK(patch_status IN ('open','patched','mitigated','accepted')),
    remediation TEXT,
    published_at TEXT,
    discovered_at TEXT NOT NULL,
    UNIQUE(org_id, cve_id),
    FOREIGN KEY(org_id) REFERENCES organizations(id) ON DELETE CASCADE
);

CREATE TABLE IF NOT EXISTS patch_proposals (
    id TEXT PRIMARY KEY,
    org_id TEXT NOT NULL,
    created_by_agent TEXT NOT NULL,
    category TEXT NOT NULL CHECK(category IN ('code_fix','hardening','dependency','signature_rule','ioc_block')),
    severity TEXT NOT NULL CHECK(severity IN ('critical','high','medium','low')),
    title TEXT NOT NULL,
    target_file TEXT,
    rationale TEXT,
    patch_payload_json TEXT NOT NULL DEFAULT '{}',
    status TEXT NOT NULL DEFAULT 'pending' CHECK(status IN ('pending','applied','rolled_back','rejected')),
    qa_verified INTEGER NOT NULL DEFAULT 0,
    qa_output TEXT,
    backup_path TEXT,
    created_at TEXT NOT NULL,
    applied_at TEXT,
    FOREIGN KEY(org_id) REFERENCES organizations(id) ON DELETE CASCADE
);

CREATE TABLE IF NOT EXISTS releases (
    id TEXT PRIMARY KEY,
    org_id TEXT NOT NULL,
    version TEXT NOT NULL,
    channel TEXT NOT NULL DEFAULT 'stable' CHECK(channel IN ('canary','stable')),
    bundle_sha256 TEXT,
    sig_version TEXT,
    changelog TEXT,
    rollout_status TEXT NOT NULL DEFAULT 'active' CHECK(rollout_status IN ('draft','active','rolled_back')),
    created_by TEXT,
    created_at TEXT NOT NULL,
    FOREIGN KEY(org_id) REFERENCES organizations(id) ON DELETE CASCADE
);

CREATE TABLE IF NOT EXISTS qa_runs (
    id TEXT PRIMARY KEY,
    org_id TEXT NOT NULL,
    triggered_by TEXT NOT NULL,
    status TEXT NOT NULL CHECK(status IN ('passed','failed','error')),
    total_tests INTEGER NOT NULL DEFAULT 0,
    passed_tests INTEGER NOT NULL DEFAULT 0,
    failed_tests INTEGER NOT NULL DEFAULT 0,
    duration_sec REAL NOT NULL DEFAULT 0.0,
    output_tail TEXT,
    ai_diagnosis TEXT,
    created_at TEXT NOT NULL,
    FOREIGN KEY(org_id) REFERENCES organizations(id) ON DELETE CASCADE
);

CREATE INDEX IF NOT EXISTS idx_endpoints_org ON endpoints(org_id);
CREATE INDEX IF NOT EXISTS idx_threats_org_date ON threats(org_id, detected_at DESC);
CREATE INDEX IF NOT EXISTS idx_ids_events_org_date ON ids_events(org_id, created_at DESC);
CREATE INDEX IF NOT EXISTS idx_mdm_commands_ep ON mdm_commands(endpoint_id, status);
CREATE INDEX IF NOT EXISTS idx_network_hosts_org ON network_hosts(org_id, vlan_id);
CREATE INDEX IF NOT EXISTS idx_audit_logs_org_date ON audit_logs(org_id, created_at DESC);
CREATE INDEX IF NOT EXISTS idx_relays_org ON relay_sensors(org_id);
CREATE INDEX IF NOT EXISTS idx_relay_jobs_relay_status ON relay_jobs(relay_id, status);
CREATE INDEX IF NOT EXISTS idx_api_keys_org ON api_keys(org_id);
CREATE INDEX IF NOT EXISTS idx_webhooks_org ON webhooks(org_id);
CREATE TABLE IF NOT EXISTS ransomware_events (
    id TEXT PRIMARY KEY,
    org_id TEXT NOT NULL,
    endpoint_id TEXT,
    layer TEXT NOT NULL,
    severity TEXT NOT NULL CHECK(severity IN ('critical','high','medium','low')),
    confidence INTEGER NOT NULL DEFAULT 95,
    title TEXT NOT NULL,
    process_name TEXT,
    pid INTEGER,
    file_path TEXT,
    action_taken TEXT,
    recovered_files_count INTEGER NOT NULL DEFAULT 0,
    details_json TEXT NOT NULL DEFAULT '{}',
    created_at TEXT NOT NULL,
    FOREIGN KEY(org_id) REFERENCES organizations(id) ON DELETE CASCADE
);

CREATE TABLE IF NOT EXISTS safe_snapshots (
    id TEXT PRIMARY KEY,
    org_id TEXT NOT NULL,
    endpoint_id TEXT,
    snapshot_id TEXT NOT NULL,
    folder_path TEXT NOT NULL,
    files_count INTEGER NOT NULL DEFAULT 0,
    total_bytes INTEGER NOT NULL DEFAULT 0,
    sha256_manifest TEXT,
    status TEXT NOT NULL DEFAULT 'verified',
    created_at TEXT NOT NULL,
    FOREIGN KEY(org_id) REFERENCES organizations(id) ON DELETE CASCADE
);

CREATE INDEX IF NOT EXISTS idx_ai_runs_org ON ai_agent_runs(org_id, started_at DESC);
CREATE INDEX IF NOT EXISTS idx_vulns_org_sev ON vulnerabilities(org_id, severity, discovered_at DESC);
CREATE INDEX IF NOT EXISTS idx_patches_org_status ON patch_proposals(org_id, status, created_at DESC);
CREATE INDEX IF NOT EXISTS idx_releases_org ON releases(org_id, created_at DESC);
CREATE INDEX IF NOT EXISTS idx_qa_runs_org ON qa_runs(org_id, created_at DESC);
CREATE TABLE IF NOT EXISTS web_domains (
    id TEXT PRIMARY KEY,
    org_id TEXT NOT NULL,
    domain TEXT NOT NULL,
    status TEXT NOT NULL DEFAULT 'blocked' CHECK(status IN ('blocked','allowed')),
    category TEXT NOT NULL DEFAULT 'malware',
    source TEXT NOT NULL DEFAULT 'manual',
    reason TEXT,
    hits INTEGER NOT NULL DEFAULT 0,
    unblocked_by TEXT,
    unblocked_reason TEXT,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL,
    UNIQUE(org_id, domain),
    FOREIGN KEY(org_id) REFERENCES organizations(id) ON DELETE CASCADE
);

CREATE TABLE IF NOT EXISTS web_blocklist_feeds (
    id TEXT PRIMARY KEY,
    org_id TEXT NOT NULL,
    name TEXT NOT NULL,
    url TEXT NOT NULL,
    category TEXT NOT NULL DEFAULT 'malware',
    fmt TEXT NOT NULL DEFAULT 'domains' CHECK(fmt IN ('domains','hosts','adblock','urls')),
    enabled INTEGER NOT NULL DEFAULT 1,
    domain_count INTEGER NOT NULL DEFAULT 0,
    last_synced TEXT,
    last_error TEXT,
    created_at TEXT NOT NULL,
    FOREIGN KEY(org_id) REFERENCES organizations(id) ON DELETE CASCADE
);

CREATE TABLE IF NOT EXISTS dns_connectors (
    id TEXT PRIMARY KEY,
    org_id TEXT NOT NULL,
    name TEXT NOT NULL,
    provider TEXT NOT NULL CHECK(provider IN ('pihole_v6','technitium','adguard_home','nextdns','aegisdns')),
    url TEXT NOT NULL,
    auth_user TEXT,
    auth_secret TEXT,
    enabled INTEGER NOT NULL DEFAULT 1,
    auto_sync INTEGER NOT NULL DEFAULT 1,
    last_sync_at TEXT,
    last_status TEXT,
    created_at TEXT NOT NULL,
    FOREIGN KEY(org_id) REFERENCES organizations(id) ON DELETE CASCADE
);

CREATE INDEX IF NOT EXISTS idx_rw_events_org ON ransomware_events(org_id, created_at DESC);
CREATE INDEX IF NOT EXISTS idx_safe_snaps_org ON safe_snapshots(org_id, created_at DESC);
CREATE INDEX IF NOT EXISTS idx_web_domains_org_status ON web_domains(org_id, status, domain);
CREATE INDEX IF NOT EXISTS idx_web_feeds_org ON web_blocklist_feeds(org_id);
CREATE INDEX IF NOT EXISTS idx_dns_conn_org ON dns_connectors(org_id);
"""


def get_org_plan_limits(conn: sqlite3.Connection, org_id: str) -> tuple[str, dict[str, Any]]:
    """Return normalized plan key and quota dictionary for an organization."""
    row = conn.execute("SELECT plan FROM organizations WHERE id = ?", (org_id,)).fetchone()
    raw_plan = (row["plan"] if row else "free").lower()
    if raw_plan == "standard":
        raw_plan = "pro"
    if raw_plan not in config.PLAN_TIERS:
        raw_plan = "free"
    return raw_plan, config.PLAN_TIERS[raw_plan]


def seed_org_defaults(
    conn: sqlite3.Connection,
    org_id: str,
    include_ertech_vlans: bool = False,
) -> str:
    """Seed default policy, IDS rules, playbooks, and optional ERTechLab VLANs for an org."""
    now = utcnow()
    policy_id = new_id("pol")
    conn.execute(
        """
        INSERT INTO policies (
            id, org_id, name, realtime_protection, ransomware_canary, windows_asr,
            firewall_enforced, ids_enabled, auto_quarantine, auto_isolate_on_critical,
            scan_schedule, blocked_domains_json, excluded_paths_json, created_at
        ) VALUES (?, ?, ?, 1, 1, 1, 1, 1, 1, 0, 'daily', '[]', '[]', ?)
        """,
        (policy_id, org_id, "Aegis Balanced Hardening", now),
    )

    for rule in config.DEFAULT_IDS_RULES:
        conn.execute(
            """
            INSERT INTO ids_rules (
                id, org_id, sid, name, category, severity, pattern_type,
                config_json, enabled, auto_action
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, 1, ?)
            """,
            (
                new_id("rule"),
                org_id,
                rule["sid"],
                rule["name"],
                rule["category"],
                rule["severity"],
                rule["pattern_type"],
                json.dumps(rule["config"]),
                rule["auto_action"],
            ),
        )

    for pb in config.DEFAULT_PLAYBOOKS:
        conn.execute(
            """
            INSERT INTO playbooks (
                id, org_id, name, trigger_source, min_severity, actions_json, enabled
            ) VALUES (?, ?, ?, ?, ?, ?, ?)
            """,
            (
                new_id("pb"),
                org_id,
                pb["name"],
                pb["trigger_source"],
                pb["min_severity"],
                json.dumps(pb["actions"]),
                1 if pb["enabled"] else 0,
            ),
        )

    if include_ertech_vlans:
        for v in config.DEFAULT_ERTECH_VLANS:
            conn.execute(
                """
                INSERT INTO vlans (
                    id, org_id, vlan_tag, name, cidr, gateway, zone,
                    expected_isolation_json, enabled
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, 1)
                """,
                (
                    new_id("vlan"),
                    org_id,
                    v["vlan_tag"],
                    v["name"],
                    v["cidr"],
                    v["gateway"],
                    v["zone"],
                    json.dumps(v["expected_isolation"]),
                ),
            )
    return policy_id


def init_db() -> None:
    """Create schema and seed bootstrap ERTechLab org + admin account idempotently."""
    from server.auth import hash_password

    with db_conn() as conn:
        conn.executescript(SCHEMA_SQL)
        # Migrate existing endpoints table CHECK constraint to allow 'uninstalling' status
        ep_sql_row = conn.execute(
            "SELECT sql FROM sqlite_master WHERE type='table' AND name='endpoints'"
        ).fetchone()
        if ep_sql_row and "uninstalling" not in (ep_sql_row["sql"] or ""):
            conn.commit()
            conn.execute("PRAGMA foreign_keys=OFF;")
            conn.execute("DROP TABLE IF EXISTS endpoints_new")
            conn.execute(
                """
                CREATE TABLE endpoints_new (
                    id TEXT PRIMARY KEY,
                    org_id TEXT NOT NULL,
                    hostname TEXT NOT NULL,
                    os_type TEXT NOT NULL,
                    os_version TEXT,
                    arch TEXT,
                    ip_address TEXT,
                    mac_address TEXT,
                    vlan_id TEXT,
                    agent_version TEXT,
                    device_secret_hash TEXT NOT NULL,
                    policy_id TEXT,
                    status TEXT NOT NULL DEFAULT 'online' CHECK(status IN ('online','offline','isolated','at_risk','uninstalling')),
                    risk_score INTEGER NOT NULL DEFAULT 0,
                    posture_score INTEGER NOT NULL DEFAULT 100,
                    defender_status_json TEXT NOT NULL DEFAULT '{}',
                    firewall_status_json TEXT NOT NULL DEFAULT '{}',
                    telemetry_json TEXT NOT NULL DEFAULT '{}',
                    last_seen TEXT NOT NULL,
                    enrolled_at TEXT NOT NULL,
                    FOREIGN KEY(org_id) REFERENCES organizations(id) ON DELETE CASCADE
                )
                """
            )
            conn.execute("INSERT INTO endpoints_new SELECT * FROM endpoints")
            conn.execute("DROP TABLE endpoints")
            conn.execute("ALTER TABLE endpoints_new RENAME TO endpoints")
            conn.execute("CREATE INDEX IF NOT EXISTS idx_endpoints_org ON endpoints(org_id)")
            conn.execute("PRAGMA foreign_keys=ON;")
            conn.commit()
        row = conn.execute(
            "SELECT id FROM organizations WHERE slug = ?",
            (config.BOOTSTRAP_ORG_SLUG,),
        ).fetchone()
        if not row:
            org_id = new_id("org")
            now = utcnow()
            conn.execute(
                "INSERT INTO organizations (id, name, slug, plan, created_at) VALUES (?, ?, ?, 'enterprise', ?)",
                (org_id, config.BOOTSTRAP_ORG_NAME, config.BOOTSTRAP_ORG_SLUG, now),
            )
            seed_org_defaults(conn, org_id, include_ertech_vlans=True)
            conn.execute(
                """
                INSERT INTO users (id, org_id, email, name, role, password_hash, created_at)
                VALUES (?, ?, ?, ?, 'superadmin', ?, ?)
                """,
                (
                    new_id("usr"),
                    org_id,
                    config.BOOTSTRAP_ADMIN_EMAIL.lower(),
                    config.BOOTSTRAP_ADMIN_NAME,
                    hash_password(config.BOOTSTRAP_ADMIN_PASSWORD),
                    now,
                ),
            )
            conn.execute(
                """
                INSERT INTO audit_logs (id, org_id, actor, action, target, details_json, ip, created_at)
                VALUES (?, ?, 'system', 'bootstrap_init', ?, ?, '127.0.0.1', ?)
                """,
                (
                    new_id("aud"),
                    org_id,
                    org_id,
                    json.dumps({"vlans_seeded": len(config.DEFAULT_ERTECH_VLANS)}),
                    now,
                ),
            )
        # Ensure initial v3.0.0 release record exists for fleet versioning
        org_row = conn.execute(
            "SELECT id FROM organizations WHERE slug = ?",
            (config.BOOTSTRAP_ORG_SLUG,),
        ).fetchone()
        if org_row:
            rel_exists = conn.execute(
                "SELECT id FROM releases WHERE org_id = ? LIMIT 1",
                (org_row["id"],),
            ).fetchone()
            if not rel_exists:
                from server.scanners.signature_engine import signature_engine

                conn.execute(
                    """
                    INSERT INTO releases (
                        id, org_id, version, channel, bundle_sha256, sig_version,
                        changelog, rollout_status, created_by, created_at
                    ) VALUES (?, ?, ?, 'stable', '', ?, ?, 'active', 'system', ?)
                    """,
                    (
                        new_id("rel"),
                        org_row["id"],
                        config.APP_VERSION,
                        signature_engine.version,
                        "Initial v3.0.0 release: Dual-mode SaaS + Private LAN Relay + Autonomous AI Teams + All-OS Universal Installers",
                        utcnow(),
                    ),
                )
        # Idempotently migrate SID 9001008 onto existing organizations
        all_orgs = conn.execute("SELECT id FROM organizations").fetchall()
        for orow in all_orgs:
            oid = orow["id"]
            has_9001008 = conn.execute(
                "SELECT id FROM ids_rules WHERE org_id = ? AND sid = 9001008 LIMIT 1",
                (oid,),
            ).fetchone()
            if not has_9001008:
                conn.execute(
                    """
                    INSERT INTO ids_rules (
                        id, org_id, sid, name, category, severity, pattern_type,
                        config_json, enabled, auto_action
                    ) VALUES (?, ?, 9001008, 'Ransomware Lateral SMB/RDP Worm Propagation', 'ransomware_spread', 'critical', 'ransomware_spread', ?, 1, 'isolate_endpoint')
                    """,
                    (new_id("rule"), oid, json.dumps({"ports": [445, 3389, 135, 5985, 5986], "threshold_hosts": 3, "window_sec": 30})),
                )
            has_rw_pb = conn.execute(
                "SELECT id FROM playbooks WHERE org_id = ? AND trigger_source = 'ransomware_shield' LIMIT 1",
                (oid,),
            ).fetchone()
            if not has_rw_pb:
                conn.execute(
                    """
                    INSERT INTO playbooks (
                        id, org_id, name, trigger_source, min_severity, actions_json, enabled
                    ) VALUES (?, ?, 'Auto-Isolate on Ransomware Lateral Spread', 'ransomware_shield', 'critical', ?, 1)
                    """,
                    (new_id("pb"), oid, json.dumps(["isolate_endpoint", "block_ip", "notify_ws", "audit_log"])),
                )
            has_feeds = conn.execute(
                "SELECT id FROM web_blocklist_feeds WHERE org_id = ? LIMIT 1",
                (oid,),
            ).fetchone()
            if not has_feeds:
                now_f = utcnow()
                for wf in config.DEFAULT_WEB_FEEDS:
                    conn.execute(
                        """
                        INSERT INTO web_blocklist_feeds (id, org_id, name, url, category, fmt, enabled, created_at)
                        VALUES (?, ?, ?, ?, ?, ?, 1, ?)
                        """,
                        (new_id("wfd"), oid, wf["name"], wf["url"], wf["category"], wf["fmt"], now_f),
                    )
            else:
                # Auto-upgrade any deprecated upstream feed URLs to verified HTTP 200 mirrors
                url_upgrades = [
                    ("https://urlhaus.abuse.ch/downloads/hostfile/", "URLhaus Malware Mirror", "https://malware-filter.gitlab.io/malware-filter/urlhaus-filter-hosts.txt", "hosts"),
                    ("https://raw.githubusercontent.com/hagezi/dns-blocklists/main/domains/tif.mini.txt", "DandelionSprout Anti-Malware", "https://raw.githubusercontent.com/DandelionSprout/adfilt/master/Alternate%20versions%20Anti-Malware%20List/AntiMalwareHosts.txt", "hosts"),
                    ("https://zerodot1.gitlab.io/CoinBlockerLists/list_browser.txt", "NoCoin Cryptominers", "https://raw.githubusercontent.com/hoshsadiq/adblock-nocoin-list/master/hosts.txt", "hosts"),
                ]
                for old_url, new_name, new_url, new_fmt in url_upgrades:
                    conn.execute(
                        "UPDATE web_blocklist_feeds SET name = ?, url = ?, fmt = ?, last_error = '' WHERE org_id = ? AND url = ?",
                        (new_name, new_url, new_fmt, oid, old_url),
                    )
        # Seed default Pi-hole v6 connector entry for bootstrap ERTechLab org (enabled once password configured)
        if org_row:
            has_dns = conn.execute(
                "SELECT id FROM dns_connectors WHERE org_id = ? LIMIT 1",
                (org_row["id"],),
            ).fetchone()
            if not has_dns:
                conn.execute(
                    """
                    INSERT INTO dns_connectors (
                        id, org_id, name, provider, url, auth_user, auth_secret,
                        enabled, auto_sync, last_status, created_at
                    ) VALUES (?, ?, 'Pi-hole Primary (pihole-01)', 'pihole_v6', ?, '', ?, ?, 1, ?, ?)
                    """,
                    (
                        new_id("dns"),
                        org_row["id"],
                        config.PIHOLE_DEFAULT_URL,
                        config.PIHOLE_DEFAULT_PASSWORD,
                        1 if config.PIHOLE_DEFAULT_PASSWORD else 0,
                        "configured" if config.PIHOLE_DEFAULT_PASSWORD else "awaiting_password",
                        utcnow(),
                    ),
                )


def write_audit(
    conn: sqlite3.Connection,
    org_id: str,
    actor: str,
    action: str,
    target: str = "",
    details: dict[str, Any] | None = None,
    ip: str = "",
) -> None:
    conn.execute(
        """
        INSERT INTO audit_logs (id, org_id, actor, action, target, details_json, ip, created_at)
        VALUES (?, ?, ?, ?, ?, ?, ?, ?)
        """,
        (
            new_id("aud"),
            org_id,
            actor,
            action,
            target,
            json.dumps(details or {}),
            ip,
            utcnow(),
        ),
    )


def row_to_dict(row: sqlite3.Row | None) -> dict[str, Any] | None:
    if row is None:
        return None
    d = dict(row)
    for k in list(d.keys()):
        if k.endswith("_json") and isinstance(d[k], str):
            try:
                d[k[:-5]] = json.loads(d[k])
            except json.JSONDecodeError:
                d[k[:-5]] = {}
    return d
