"""SQLite (WAL mode) database schema, connection helpers, and seeding."""

from __future__ import annotations

import hashlib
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

CREATE TABLE IF NOT EXISTS remediation_scripts (
    id TEXT PRIMARY KEY,
    org_id TEXT NOT NULL,
    slug TEXT NOT NULL,
    title TEXT NOT NULL,
    description TEXT NOT NULL DEFAULT '',
    target_os TEXT NOT NULL CHECK(target_os IN ('windows','linux','macos','freebsd','all')),
    shell_type TEXT NOT NULL CHECK(shell_type IN ('powershell','bash','sh')),
    category TEXT NOT NULL DEFAULT 'hardening',
    risk_level TEXT NOT NULL DEFAULT 'low' CHECK(risk_level IN ('low','medium','high')),
    auto_safe INTEGER NOT NULL DEFAULT 1,
    script_body TEXT NOT NULL,
    script_sha256 TEXT NOT NULL,
    rollback_hint TEXT NOT NULL DEFAULT '',
    verify_hint TEXT NOT NULL DEFAULT '',
    source TEXT NOT NULL DEFAULT 'builtin',
    run_count INTEGER NOT NULL DEFAULT 0,
    success_count INTEGER NOT NULL DEFAULT 0,
    created_by TEXT NOT NULL DEFAULT 'system',
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL,
    FOREIGN KEY(org_id) REFERENCES organizations(id) ON DELETE CASCADE
);

CREATE TABLE IF NOT EXISTS recommendations (
    id TEXT PRIMARY KEY,
    org_id TEXT NOT NULL,
    dedupe_key TEXT NOT NULL,
    endpoint_id TEXT,
    hostname TEXT NOT NULL DEFAULT '',
    target_os TEXT NOT NULL DEFAULT 'all',
    category TEXT NOT NULL DEFAULT 'hardening',
    severity TEXT NOT NULL DEFAULT 'medium' CHECK(severity IN ('critical','high','medium','low')),
    title TEXT NOT NULL,
    description TEXT NOT NULL DEFAULT '',
    fix_action TEXT NOT NULL DEFAULT '',
    script_id TEXT,
    fix_params_json TEXT NOT NULL DEFAULT '{}',
    status TEXT NOT NULL DEFAULT 'open' CHECK(status IN ('open','remediating','fixed','failed','dismissed')),
    auto_fixable INTEGER NOT NULL DEFAULT 0,
    last_command_id TEXT,
    last_result_json TEXT NOT NULL DEFAULT '{}',
    verified_at TEXT,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL,
    UNIQUE(org_id, dedupe_key),
    FOREIGN KEY(org_id) REFERENCES organizations(id) ON DELETE CASCADE
);

CREATE TABLE IF NOT EXISTS software_packages (
    id TEXT PRIMARY KEY,
    org_id TEXT NOT NULL,
    name TEXT NOT NULL,
    vendor TEXT NOT NULL DEFAULT '',
    category TEXT NOT NULL DEFAULT 'utility',
    target_os TEXT NOT NULL CHECK(target_os IN ('windows','linux','macos','freebsd')),
    manager TEXT NOT NULL CHECK(manager IN ('winget','apt','dnf','brew','msi_url','exe_url')),
    package_ref TEXT NOT NULL,
    version TEXT NOT NULL DEFAULT 'latest',
    silent_args TEXT NOT NULL DEFAULT '',
    description TEXT NOT NULL DEFAULT '',
    icon TEXT NOT NULL DEFAULT '📦',
    is_builtin INTEGER NOT NULL DEFAULT 0,
    created_at TEXT NOT NULL,
    FOREIGN KEY(org_id) REFERENCES organizations(id) ON DELETE CASCADE
);

CREATE TABLE IF NOT EXISTS software_deployments (
    id TEXT PRIMARY KEY,
    org_id TEXT NOT NULL,
    package_id TEXT,
    package_name TEXT NOT NULL,
    endpoint_id TEXT,
    hostname TEXT NOT NULL DEFAULT '',
    target_os TEXT NOT NULL DEFAULT '',
    action TEXT NOT NULL CHECK(action IN ('install','uninstall')),
    command_id TEXT,
    status TEXT NOT NULL DEFAULT 'pending' CHECK(status IN ('pending','dispatched','installed','uninstalled','failed')),
    output_summary TEXT NOT NULL DEFAULT '',
    result_json TEXT NOT NULL DEFAULT '{}',
    deployed_by TEXT NOT NULL DEFAULT '',
    created_at TEXT NOT NULL,
    completed_at TEXT,
    FOREIGN KEY(org_id) REFERENCES organizations(id) ON DELETE CASCADE
);

CREATE TABLE IF NOT EXISTS system_logs (
    id TEXT PRIMARY KEY,
    org_id TEXT NOT NULL,
    category TEXT NOT NULL DEFAULT 'system',
    level TEXT NOT NULL DEFAULT 'info' CHECK(level IN ('debug','info','warn','error','critical')),
    source TEXT NOT NULL DEFAULT 'server',
    endpoint_id TEXT,
    hostname TEXT NOT NULL DEFAULT '',
    message TEXT NOT NULL,
    details_json TEXT NOT NULL DEFAULT '{}',
    created_at TEXT NOT NULL,
    FOREIGN KEY(org_id) REFERENCES organizations(id) ON DELETE CASCADE
);

CREATE INDEX IF NOT EXISTS idx_rem_scripts_org ON remediation_scripts(org_id, target_os);
CREATE INDEX IF NOT EXISTS idx_recs_org_status ON recommendations(org_id, status, created_at DESC);
CREATE INDEX IF NOT EXISTS idx_sw_pkgs_org ON software_packages(org_id, target_os);
CREATE INDEX IF NOT EXISTS idx_sw_deploys_org ON software_deployments(org_id, created_at DESC);
CREATE INDEX IF NOT EXISTS idx_sys_logs_org ON system_logs(org_id, created_at DESC);

CREATE TABLE IF NOT EXISTS email_alert_configs (
    org_id TEXT PRIMARY KEY,
    enabled INTEGER NOT NULL DEFAULT 1,
    recipient_email TEXT NOT NULL,
    min_severity TEXT NOT NULL DEFAULT 'high' CHECK(min_severity IN ('critical','high','medium','low')),
    provider TEXT NOT NULL DEFAULT 'cloudflare_relay' CHECK(provider IN ('cloudflare_relay','smtp')),
    relay_url TEXT NOT NULL DEFAULT '',
    relay_key TEXT NOT NULL DEFAULT '',
    smtp_host TEXT NOT NULL DEFAULT '',
    smtp_port INTEGER NOT NULL DEFAULT 587,
    smtp_user TEXT NOT NULL DEFAULT '',
    smtp_password TEXT NOT NULL DEFAULT '',
    smtp_use_tls INTEGER NOT NULL DEFAULT 1,
    from_email TEXT NOT NULL DEFAULT 'alerts@ertechlab.com',
    cooldown_sec INTEGER NOT NULL DEFAULT 1800,
    alert_mode TEXT NOT NULL DEFAULT 'post_remediation',
    max_per_hour INTEGER NOT NULL DEFAULT 4,
    updated_at TEXT NOT NULL,
    FOREIGN KEY(org_id) REFERENCES organizations(id) ON DELETE CASCADE
);

CREATE TABLE IF NOT EXISTS email_alert_logs (
    id TEXT PRIMARY KEY,
    org_id TEXT NOT NULL,
    recipient TEXT NOT NULL,
    severity TEXT NOT NULL,
    category TEXT NOT NULL,
    subject TEXT NOT NULL,
    status TEXT NOT NULL,
    provider TEXT NOT NULL,
    error TEXT NOT NULL DEFAULT '',
    created_at TEXT NOT NULL,
    FOREIGN KEY(org_id) REFERENCES organizations(id) ON DELETE CASCADE
);

CREATE INDEX IF NOT EXISTS idx_email_logs_org ON email_alert_logs(org_id, created_at DESC);

CREATE TABLE IF NOT EXISTS sec_agent_actions (
    id TEXT PRIMARY KEY,
    org_id TEXT NOT NULL,
    run_id TEXT NOT NULL,
    agent_role TEXT NOT NULL CHECK(agent_role IN ('SECOPS','SECADMIN')),
    action_type TEXT NOT NULL,
    target_table TEXT NOT NULL DEFAULT '',
    target_id TEXT NOT NULL DEFAULT '',
    title TEXT NOT NULL,
    what_changed TEXT NOT NULL DEFAULT '',
    before_state_json TEXT NOT NULL DEFAULT '{}',
    after_state_json TEXT NOT NULL DEFAULT '{}',
    fabric_score_before INTEGER NOT NULL DEFAULT 0,
    fabric_score_after INTEGER NOT NULL DEFAULT 0,
    status TEXT NOT NULL DEFAULT 'applied' CHECK(status IN ('applied','rolled_back','failed')),
    reversible INTEGER NOT NULL DEFAULT 1,
    rolled_back_at TEXT,
    rolled_back_by TEXT,
    created_at TEXT NOT NULL,
    FOREIGN KEY(org_id) REFERENCES organizations(id) ON DELETE CASCADE
);

CREATE TABLE IF NOT EXISTS agent_knowledge (
    id TEXT PRIMARY KEY,
    org_id TEXT NOT NULL,
    agent_role TEXT NOT NULL CHECK(agent_role IN ('SECOPS','SECADMIN','BOTH')),
    domain TEXT NOT NULL,
    topic TEXT NOT NULL,
    summary TEXT NOT NULL,
    playbook_steps_json TEXT NOT NULL DEFAULT '[]',
    indicators_json TEXT NOT NULL DEFAULT '[]',
    source TEXT NOT NULL DEFAULT 'builtin_curriculum',
    confidence INTEGER NOT NULL DEFAULT 95,
    learned_at TEXT NOT NULL,
    UNIQUE(org_id, domain, topic),
    FOREIGN KEY(org_id) REFERENCES organizations(id) ON DELETE CASCADE
);

CREATE INDEX IF NOT EXISTS idx_sec_actions_org ON sec_agent_actions(org_id, created_at DESC);
CREATE INDEX IF NOT EXISTS idx_sec_actions_run ON sec_agent_actions(run_id);
CREATE INDEX IF NOT EXISTS idx_agent_know_org ON agent_knowledge(org_id, domain);

CREATE TABLE IF NOT EXISTS email_action_tokens (
    id TEXT PRIMARY KEY,
    org_id TEXT NOT NULL,
    token_hash TEXT NOT NULL UNIQUE,
    action_type TEXT NOT NULL,
    action_label TEXT NOT NULL,
    target_endpoint_id TEXT,
    target_hostname TEXT NOT NULL DEFAULT '',
    target_ref TEXT NOT NULL DEFAULT '',
    params_json TEXT NOT NULL DEFAULT '{}',
    status TEXT NOT NULL DEFAULT 'pending' CHECK(status IN ('pending','executed','expired')),
    result_summary TEXT NOT NULL DEFAULT '',
    expires_at TEXT NOT NULL,
    executed_at TEXT,
    created_at TEXT NOT NULL,
    FOREIGN KEY(org_id) REFERENCES organizations(id) ON DELETE CASCADE
);

CREATE TABLE IF NOT EXISTS email_alert_mutes (
    id TEXT PRIMARY KEY,
    org_id TEXT NOT NULL,
    dedupe_key TEXT NOT NULL,
    category TEXT NOT NULL DEFAULT '',
    muted_until TEXT NOT NULL,
    created_by TEXT NOT NULL DEFAULT 'email_button',
    created_at TEXT NOT NULL,
    UNIQUE(org_id, dedupe_key),
    FOREIGN KEY(org_id) REFERENCES organizations(id) ON DELETE CASCADE
);

CREATE TABLE IF NOT EXISTS secdast_improvements (
    id TEXT PRIMARY KEY,
    org_id TEXT NOT NULL,
    run_id TEXT NOT NULL,
    category TEXT NOT NULL,
    title TEXT NOT NULL,
    summary TEXT NOT NULL,
    source_name TEXT NOT NULL DEFAULT '',
    source_url TEXT NOT NULL DEFAULT '',
    learned_from_agents TEXT NOT NULL DEFAULT '',
    payload_json TEXT NOT NULL DEFAULT '{}',
    qa_verified INTEGER NOT NULL DEFAULT 1,
    status TEXT NOT NULL DEFAULT 'applied' CHECK(status IN ('applied','rolled_back')),
    github_synced INTEGER NOT NULL DEFAULT 0,
    github_commit_sha TEXT NOT NULL DEFAULT '',
    github_url TEXT NOT NULL DEFAULT '',
    created_at TEXT NOT NULL,
    rolled_back_at TEXT,
    FOREIGN KEY(org_id) REFERENCES organizations(id) ON DELETE CASCADE
);

CREATE INDEX IF NOT EXISTS idx_email_tokens_org ON email_action_tokens(org_id, created_at DESC);
CREATE INDEX IF NOT EXISTS idx_email_mutes_org ON email_alert_mutes(org_id, muted_until);
CREATE INDEX IF NOT EXISTS idx_secdast_imp_org ON secdast_improvements(org_id, created_at DESC);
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
    seed_org_remediations_and_software(conn, org_id)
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
            seed_org_remediations_and_software(conn, oid)
        # Safe v3.10.0 migration: anti-spam alert_mode & max_per_hour on email_alert_configs
        ec_cols = {
            r["name"]
            for r in conn.execute("PRAGMA table_info(email_alert_configs)").fetchall()
        }
        migrated_alert_mode = False
        if ec_cols and "alert_mode" not in ec_cols:
            conn.execute("ALTER TABLE email_alert_configs ADD COLUMN alert_mode TEXT NOT NULL DEFAULT 'post_remediation'")
            migrated_alert_mode = True
        if ec_cols and "max_per_hour" not in ec_cols:
            conn.execute("ALTER TABLE email_alert_configs ADD COLUMN max_per_hour INTEGER NOT NULL DEFAULT 4")
        if migrated_alert_mode:
            conn.execute("UPDATE email_alert_configs SET cooldown_sec = 1800, alert_mode = 'post_remediation' WHERE cooldown_sec <= 120")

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


def sha256_text(text: str) -> str:
    return hashlib.sha256((text or "").encode("utf-8")).hexdigest()


BUILTIN_REMEDIATION_SCRIPTS: list[dict[str, Any]] = [
    # ---- Windows (.ps1) ----
    {
        "slug": "win-firewall-enforce",
        "title": "Enforce Windows Defender Firewall (All Profiles)",
        "description": "Checks Domain, Private, and Public Windows Firewall profiles and enables any disabled profile.",
        "target_os": "windows",
        "shell_type": "powershell",
        "category": "firewall",
        "risk_level": "low",
        "auto_safe": 1,
        "rollback_hint": "Set-NetFirewallProfile -Profile Domain,Private,Public -Enabled True/False as needed.",
        "verify_hint": "Get-NetFirewallProfile | Select-Object Name,Enabled",
        "script_body": (
            "$ErrorActionPreference = 'Stop'\n"
            "$profiles = Get-NetFirewallProfile\n"
            "$disabled = @($profiles | Where-Object { -not $_.Enabled })\n"
            "if ($disabled.Count -gt 0) {\n"
            "  try {\n"
            "    Set-NetFirewallProfile -Profile Domain,Private,Public -Enabled True -ErrorAction Stop\n"
            "    Write-Output ('Enabled ' + $disabled.Count + ' disabled firewall profile(s).')\n"
            "  } catch {\n"
            "    Write-Output ('ELEVATION_REQUIRED: ' + $_.Exception.Message)\n"
            "  }\n"
            "} else {\n"
            "  Write-Output 'OK: All Windows Firewall profiles (Domain, Private, Public) are ENABLED.'\n"
            "}\n"
            "$profiles | ForEach-Object { Write-Output ($_.Name + '=' + $_.Enabled) }\n"
        ),
    },
    {
        "slug": "win-defender-realtime-update",
        "title": "Verify & Update Microsoft Defender Protection",
        "description": "Audits real-time protection, behavior monitor, tamper protection, and triggers signature refresh.",
        "target_os": "windows",
        "shell_type": "powershell",
        "category": "antivirus",
        "risk_level": "low",
        "auto_safe": 1,
        "rollback_hint": "Read-only audit + signature refresh; safe to run anytime.",
        "verify_hint": "Get-MpComputerStatus | Select-Object RealTimeProtectionEnabled,AntivirusSignatureAge",
        "script_body": (
            "$s = Get-MpComputerStatus -ErrorAction SilentlyContinue\n"
            "if (-not $s) { Write-Output 'Defender status unavailable (permission limited).'; exit 0 }\n"
            "Write-Output ('RealTime=' + $s.RealTimeProtectionEnabled + ' Behavior=' + $s.BehaviorMonitorEnabled + ' Tamper=' + $s.IsTamperProtected + ' SigAgeDays=' + $s.AntivirusSignatureAge)\n"
            "if (-not $s.RealTimeProtectionEnabled) {\n"
            "  try { Set-MpPreference -DisableRealtimeMonitoring $false -ErrorAction Stop; Write-Output 'Re-enabled RealTimeProtection.' } catch { Write-Output 'ELEVATION_REQUIRED to enable RealTimeProtection.' }\n"
            "}\n"
            "if ($s.AntivirusSignatureAge -gt 1) {\n"
            "  try { Update-MpSignature -ErrorAction Stop; Write-Output 'Updated Defender signatures.' } catch { Write-Output 'ELEVATION_REQUIRED to update Defender signatures.' }\n"
            "} else { Write-Output 'OK: Defender signatures are up to date.' }\n"
        ),
    },
    {
        "slug": "win-ransomware-asr-cfa",
        "title": "Harden Anti-Ransomware (6 ASR Rules + Controlled Folder Access)",
        "description": "Checks and enables Microsoft Defender Controlled Folder Access and core anti-ransomware ASR rules.",
        "target_os": "windows",
        "shell_type": "powershell",
        "category": "ransomware",
        "risk_level": "medium",
        "auto_safe": 0,
        "rollback_hint": "Set-MpPreference -EnableControlledFolderAccess Disabled",
        "verify_hint": "Get-MpPreference | Select-Object EnableControlledFolderAccess,AttackSurfaceReductionRules_Ids",
        "script_body": (
            "$p = Get-MpPreference -ErrorAction SilentlyContinue\n"
            "if (-not $p) { Write-Output 'Defender preference unavailable.'; exit 0 }\n"
            "$guids = @('c1db55ab-c21a-4637-bb3f-a12568109d35','9e6c4e1f-7d60-472f-ba1a-a39ef669e4b2','d4f940ab-401b-4efc-aadc-ad5f3c50688a','be9ba2d9-53ea-4cdc-84e5-9b1eeee46550','3b576869-a4ec-4529-8536-b80a7769e899','5beb7efe-fd9a-4556-801d-275e5ffc04cc')\n"
            "$actions = @('Enabled','Enabled','Enabled','Enabled','Enabled','Enabled')\n"
            "Write-Output ('Current CFA=' + [int]$p.EnableControlledFolderAccess + ' ASR_Count=' + @($p.AttackSurfaceReductionRules_Ids).Count)\n"
            "try {\n"
            "  Set-MpPreference -EnableControlledFolderAccess Enabled -ErrorAction Stop\n"
            "  Add-MpPreference -AttackSurfaceReductionRules_Ids $guids -AttackSurfaceReductionRules_Actions $actions -ErrorAction Stop\n"
            "  Write-Output 'OK: Enabled CFA + 6 anti-ransomware ASR rules.'\n"
            "} catch {\n"
            "  Write-Output ('ELEVATION_REQUIRED: Run agent elevated to enforce CFA/ASR (' + $_.Exception.Message + ')')\n"
            "}\n"
        ),
    },
    {
        "slug": "win-disable-smbv1-signing",
        "title": "Audit & Disable Legacy SMBv1 + Check SMB Signing",
        "description": "Detects SMBv1 exposure (WannaCry/EternalBlue vector) and reports SMB signing configuration.",
        "target_os": "windows",
        "shell_type": "powershell",
        "category": "network",
        "risk_level": "medium",
        "auto_safe": 1,
        "rollback_hint": "Enable-WindowsOptionalFeature -Online -FeatureName SMB1Protocol",
        "verify_hint": "Get-SmbServerConfiguration | Select-Object EnableSMB1Protocol,RequireSecuritySignature",
        "script_body": (
            "$cfg = Get-SmbServerConfiguration -ErrorAction SilentlyContinue\n"
            "if (-not $cfg) { Write-Output 'SMB config check unavailable.'; exit 0 }\n"
            "Write-Output ('SMB1=' + $cfg.EnableSMB1Protocol + ' SMB2=' + $cfg.EnableSMB2Protocol + ' RequireSigning=' + $cfg.RequireSecuritySignature)\n"
            "if ($cfg.EnableSMB1Protocol) {\n"
            "  try { Set-SmbServerConfiguration -EnableSMB1Protocol $false -Force -ErrorAction Stop; Write-Output 'OK: Disabled SMBv1.' } catch { Write-Output 'ELEVATION_REQUIRED to disable SMBv1.' }\n"
            "} else { Write-Output 'OK: SMBv1 is already disabled.' }\n"
        ),
    },
    {
        "slug": "win-persistence-temp-audit",
        "title": "Audit Startup Persistence & Suspicious Temp Executables",
        "description": "Inspects HKCU/HKLM Run keys, non-Microsoft scheduled tasks, and recent executables in %TEMP%.",
        "target_os": "windows",
        "shell_type": "powershell",
        "category": "persistence",
        "risk_level": "low",
        "auto_safe": 1,
        "rollback_hint": "Read-only forensic audit script; no files deleted.",
        "verify_hint": "Compare Run keys & scheduled tasks against approved baseline.",
        "script_body": (
            "$runPaths = @('HKCU:\\Software\\Microsoft\\Windows\\CurrentVersion\\Run','HKLM:\\Software\\Microsoft\\Windows\\CurrentVersion\\Run')\n"
            "$count = 0\n"
            "foreach ($rp in $runPaths) {\n"
            "  if (Test-Path $rp) {\n"
            "    $props = Get-ItemProperty $rp -ErrorAction SilentlyContinue\n"
            "    if ($props) { $props.PSObject.Properties | Where-Object { $_.Name -notlike 'PS*' } | ForEach-Object { $count++; Write-Output ('RUN ' + $_.Name + ' = ' + $_.Value) } }\n"
            "  }\n"
            "}\n"
            "$tempExes = @(Get-ChildItem -Path $env:TEMP -Filter *.exe -File -ErrorAction SilentlyContinue | Select-Object -First 15)\n"
            "Write-Output ('SUMMARY: RunEntries=' + $count + ' TempExes=' + $tempExes.Count)\n"
            "$tempExes | ForEach-Object { Write-Output ('TEMP_EXE ' + $_.Name + ' (' + $_.Length + 'B)') }\n"
        ),
    },
    {
        "slug": "win-bitlocker-compliance",
        "title": "Check BitLocker Drive Encryption Compliance",
        "description": "Reports BitLocker protection status and encryption percentage for fixed Windows volumes.",
        "target_os": "windows",
        "shell_type": "powershell",
        "category": "compliance",
        "risk_level": "low",
        "auto_safe": 1,
        "rollback_hint": "Read-only compliance audit.",
        "verify_hint": "Get-BitLockerVolume | Select-Object MountPoint,ProtectionStatus,EncryptionPercentage",
        "script_body": (
            "$vols = Get-BitLockerVolume -ErrorAction SilentlyContinue\n"
            "if (-not $vols) {\n"
            "  Write-Output 'INFO: BitLocker cmdlet unavailable or requires Admin elevation.'\n"
            "  exit 0\n"
            "}\n"
            "foreach ($v in $vols) { Write-Output ($v.MountPoint + ' Protection=' + $v.ProtectionStatus + ' Pct=' + $v.EncryptionPercentage + '%') }\n"
        ),
    },
    {
        "slug": "win-update-audit",
        "title": "Audit Pending Windows & Winget Security Updates",
        "description": "Checks available package upgrades via winget and reports pending Windows Update status.",
        "target_os": "windows",
        "shell_type": "powershell",
        "category": "patching",
        "risk_level": "low",
        "auto_safe": 1,
        "rollback_hint": "Read-only update check.",
        "verify_hint": "winget upgrade",
        "script_body": (
            "$wg = Get-Command winget -ErrorAction SilentlyContinue\n"
            "if ($wg) {\n"
            "  $out = & $wg.Source upgrade --accept-source-agreements 2>$null | Select-Object -First 30\n"
            "  $out | ForEach-Object { Write-Output $_ }\n"
            "} else { Write-Output 'winget not installed on this host.' }\n"
            "$au = Get-ItemProperty 'HKLM:\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\WindowsUpdate\\Auto Update\\RebootRequired' -ErrorAction SilentlyContinue\n"
            "Write-Output ('RebootRequired=' + [bool]$au)\n"
        ),
    },
    {
        "slug": "win-dns-hosts-integrity",
        "title": "Verify DNS Servers & Windows Hosts File Integrity",
        "description": "Checks active DNS resolver settings and flags suspicious non-localhost redirects in the hosts file.",
        "target_os": "windows",
        "shell_type": "powershell",
        "category": "dns",
        "risk_level": "low",
        "auto_safe": 1,
        "rollback_hint": "Read-only DNS/hosts integrity check.",
        "verify_hint": "Get-Content C:\\Windows\\System32\\drivers\\etc\\hosts",
        "script_body": (
            "$dns = Get-DnsClientServerAddress -AddressFamily IPv4 -ErrorAction SilentlyContinue | Where-Object { $_.ServerAddresses.Count -gt 0 } | Select-Object -First 6\n"
            "foreach ($d in $dns) { Write-Output ('DNS ' + $d.InterfaceAlias + ': ' + ($d.ServerAddresses -join ', ')) }\n"
            "$hosts = Get-Content 'C:\\Windows\\System32\\drivers\\etc\\hosts' -ErrorAction SilentlyContinue | Where-Object { $_ -and -not $_.Trim().StartsWith('#') }\n"
            "Write-Output ('HOSTS_ACTIVE_LINES=' + @($hosts).Count)\n"
            "@($hosts) | Select-Object -First 20 | ForEach-Object { Write-Output ('HOST ' + $_) }\n"
        ),
    },
    # ---- Linux (.sh) ----
    {
        "slug": "lnx-ufw-hardening",
        "title": "Enforce UFW Default-Deny Firewall (SSH Allowed)",
        "description": "Configures UFW with deny incoming, allow outgoing, allows OpenSSH, and enables firewall.",
        "target_os": "linux",
        "shell_type": "bash",
        "category": "firewall",
        "risk_level": "medium",
        "auto_safe": 0,
        "rollback_hint": "sudo ufw disable",
        "verify_hint": "sudo ufw status verbose",
        "script_body": (
            "#!/usr/bin/env bash\nset -euo pipefail\n"
            "if ! command -v ufw >/dev/null 2>&1; then echo 'UFW not installed (install via apt/dnf).'; exit 0; fi\n"
            "ufw status verbose || true\n"
            "if [ \"$(id -u)\" -eq 0 ]; then\n"
            "  ufw default deny incoming\n  ufw default allow outgoing\n  ufw allow OpenSSH || ufw allow 22/tcp\n  ufw --force enable\n  echo 'OK: UFW enforced.'\n"
            "else echo 'ELEVATION_REQUIRED: run as root to apply UFW rules.'; fi\n"
        ),
    },
    {
        "slug": "lnx-ssh-audit",
        "title": "Audit OpenSSH Hardening Configuration",
        "description": "Checks PermitRootLogin, PasswordAuthentication, PubkeyAuthentication, and X11Forwarding.",
        "target_os": "linux",
        "shell_type": "bash",
        "category": "hardening",
        "risk_level": "low",
        "auto_safe": 1,
        "rollback_hint": "Read-only audit.",
        "verify_hint": "sshd -T | grep -E 'permitrootlogin|passwordauthentication|pubkeyauthentication'",
        "script_body": (
            "#!/usr/bin/env bash\nset -euo pipefail\n"
            "if [ -f /etc/ssh/sshd_config ]; then\n"
            "  grep -iE '^(PermitRootLogin|PasswordAuthentication|PubkeyAuthentication|X11Forwarding|MaxAuthTries)' /etc/ssh/sshd_config || echo 'All defaults active'\n"
            "else echo 'No /etc/ssh/sshd_config found.'; fi\n"
        ),
    },
    {
        "slug": "lnx-security-updates",
        "title": "Check & Apply Linux Security Upgrades",
        "description": "Audits upgradable packages on Debian/Ubuntu (apt) or RHEL/Fedora (dnf).",
        "target_os": "linux",
        "shell_type": "bash",
        "category": "patching",
        "risk_level": "low",
        "auto_safe": 1,
        "rollback_hint": "Read-only check; review package changelog before full upgrade.",
        "verify_hint": "apt list --upgradable",
        "script_body": (
            "#!/usr/bin/env bash\nset -euo pipefail\n"
            "if command -v apt >/dev/null 2>&1; then\n"
            "  apt list --upgradable 2>/dev/null | head -n 30\n"
            "elif command -v dnf >/dev/null 2>&1; then\n"
            "  dnf check-update 2>/dev/null | head -n 30 || true\n"
            "else echo 'No supported package manager found.'; fi\n"
        ),
    },
    {
        "slug": "lnx-fail2ban-status",
        "title": "Verify Fail2Ban Brute-Force Protection",
        "description": "Checks whether Fail2Ban is installed, active, and protecting sshd.",
        "target_os": "linux",
        "shell_type": "bash",
        "category": "ids",
        "risk_level": "low",
        "auto_safe": 1,
        "rollback_hint": "Read-only service check.",
        "verify_hint": "systemctl status fail2ban && fail2ban-client status",
        "script_body": (
            "#!/usr/bin/env bash\nset -euo pipefail\n"
            "if command -v fail2ban-client >/dev/null 2>&1; then\n"
            "  systemctl is-active fail2ban || true\n"
            "  fail2ban-client status || true\n"
            "else echo 'RECOMMEND: Install fail2ban to block SSH brute-force attacks.'; fi\n"
        ),
    },
    {
        "slug": "lnx-cron-suid-audit",
        "title": "Audit Linux Cron Jobs & /etc/ld.so.preload",
        "description": "Inspects crontabs, systemd timers, and ld.so.preload for rootkit or persistence indicators.",
        "target_os": "linux",
        "shell_type": "bash",
        "category": "persistence",
        "risk_level": "low",
        "auto_safe": 1,
        "rollback_hint": "Read-only audit.",
        "verify_hint": "ls -la /etc/cron* /etc/ld.so.preload",
        "script_body": (
            "#!/usr/bin/env bash\nset -euo pipefail\n"
            "echo '=== /etc/ld.so.preload ==='\n"
            "if [ -f /etc/ld.so.preload ]; then cat /etc/ld.so.preload; else echo 'CLEAN (not present)'; fi\n"
            "echo '=== /etc/cron.d ==='\nls -la /etc/cron.d 2>/dev/null || true\n"
        ),
    },
    # ---- macOS (.sh) ----
    {
        "slug": "mac-firewall-stealth",
        "title": "Verify macOS Application Firewall & Stealth Mode",
        "description": "Audits ALF firewall state, stealth mode, Gatekeeper, and SIP status on macOS.",
        "target_os": "macos",
        "shell_type": "bash",
        "category": "firewall",
        "risk_level": "low",
        "auto_safe": 1,
        "rollback_hint": "socketfilterfw --setglobalstate on/off",
        "verify_hint": "/usr/libexec/ApplicationFirewall/socketfilterfw --getglobalstate",
        "script_body": (
            "#!/usr/bin/env bash\nset -euo pipefail\n"
            "/usr/libexec/ApplicationFirewall/socketfilterfw --getglobalstate || true\n"
            "/usr/libexec/ApplicationFirewall/socketfilterfw --getstealthmode || true\n"
            "spctl --status || true\ncsrutil status || true\n"
        ),
    },
    {
        "slug": "mac-filevault-audit",
        "title": "Check macOS FileVault Encryption & Software Updates",
        "description": "Verifies FileVault disk encryption status and lists pending macOS updates.",
        "target_os": "macos",
        "shell_type": "bash",
        "category": "compliance",
        "risk_level": "low",
        "auto_safe": 1,
        "rollback_hint": "Read-only compliance check.",
        "verify_hint": "fdesetup status",
        "script_body": (
            "#!/usr/bin/env bash\nset -euo pipefail\n"
            "fdesetup status || true\n"
            "softwareupdate --list 2>&1 | head -n 25 || true\n"
        ),
    },
    {
        "slug": "mac-launchagents-audit",
        "title": "Audit macOS LaunchAgents & LaunchDaemons",
        "description": "Lists third-party persistence entries inside user and system LaunchAgents folders.",
        "target_os": "macos",
        "shell_type": "bash",
        "category": "persistence",
        "risk_level": "low",
        "auto_safe": 1,
        "rollback_hint": "Read-only audit.",
        "verify_hint": "ls -la ~/Library/LaunchAgents /Library/LaunchAgents",
        "script_body": (
            "#!/usr/bin/env bash\nset -euo pipefail\n"
            "ls -la \"$HOME/Library/LaunchAgents\" 2>/dev/null || true\n"
            "ls -la /Library/LaunchAgents 2>/dev/null || true\n"
        ),
    },
    # ---- FreeBSD (.sh) ----
    {
        "slug": "bsd-pf-audit",
        "title": "Audit FreeBSD / OPNsense PF Firewall Status",
        "description": "Reports active Packet Filter status, loaded rules count, and listening TCP sockets.",
        "target_os": "freebsd",
        "shell_type": "sh",
        "category": "firewall",
        "risk_level": "low",
        "auto_safe": 1,
        "rollback_hint": "Read-only firewall audit.",
        "verify_hint": "pfctl -s info",
        "script_body": (
            "#!/bin/sh\nset -e\n"
            "pfctl -s info 2>/dev/null || echo 'PF status requires root.'\n"
            "sockstat -4 -l 2>/dev/null | head -n 25 || true\n"
        ),
    },
]

BUILTIN_SOFTWARE_PACKAGES: list[dict[str, str]] = [
    # Windows (winget)
    {"name": "7-Zip", "vendor": "Igor Pavlov", "category": "utility", "target_os": "windows", "manager": "winget", "package_ref": "7zip.7zip", "version": "latest", "icon": "🗜️", "description": "Fast, open-source archive manager with AES-256 encryption."},
    {"name": "Google Chrome", "vendor": "Google", "category": "browser", "target_os": "windows", "manager": "winget", "package_ref": "Google.Chrome", "version": "latest", "icon": "🌐", "description": "Enterprise-ready Chromium web browser with automatic security updates."},
    {"name": "Mozilla Firefox", "vendor": "Mozilla", "category": "browser", "target_os": "windows", "manager": "winget", "package_ref": "Mozilla.Firefox", "version": "latest", "icon": "🦊", "description": "Privacy-focused open-source web browser."},
    {"name": "Visual Studio Code", "vendor": "Microsoft", "category": "developer", "target_os": "windows", "manager": "winget", "package_ref": "Microsoft.VisualStudioCode", "version": "latest", "icon": "💻", "description": "Lightweight extensible code editor for developers and DevOps."},
    {"name": "Git for Windows", "vendor": "Git Project", "category": "developer", "target_os": "windows", "manager": "winget", "package_ref": "Git.Git", "version": "latest", "icon": "🔀", "description": "Distributed version control CLI and Git Bash."},
    {"name": "Python 3.12", "vendor": "Python Software Foundation", "category": "developer", "target_os": "windows", "manager": "winget", "package_ref": "Python.Python.3.12", "version": "3.12", "icon": "🐍", "description": "Cross-platform Python runtime and package tooling."},
    {"name": "Tailscale", "vendor": "Tailscale Inc.", "category": "security", "target_os": "windows", "manager": "winget", "package_ref": "Tailscale.Tailscale", "version": "latest", "icon": "🔐", "description": "Zero-trust WireGuard mesh VPN for secure remote access."},
    {"name": "Wireshark", "vendor": "Wireshark Foundation", "category": "security", "target_os": "windows", "manager": "winget", "package_ref": "WiresharkFoundation.Wireshark", "version": "latest", "icon": "🦈", "description": "Deep packet inspection and network protocol analyzer."},
    {"name": "Notepad++", "vendor": "Don Ho", "category": "utility", "target_os": "windows", "manager": "winget", "package_ref": "Notepad++.Notepad++", "version": "latest", "icon": "📝", "description": "Fast source code and configuration file editor."},
    {"name": "PowerShell 7", "vendor": "Microsoft", "category": "admin", "target_os": "windows", "manager": "winget", "package_ref": "Microsoft.PowerShell", "version": "7.x", "icon": "⚡", "description": "Modern cross-platform PowerShell automation engine."},
    {"name": "Sysinternals Suite", "vendor": "Microsoft", "category": "security", "target_os": "windows", "manager": "winget", "package_ref": "Microsoft.Sysinternals.Suite", "version": "latest", "icon": "🛠️", "description": "Process Explorer, Autoruns, ProcMon, and incident response utilities."},
    {"name": "Cloudflare WARP", "vendor": "Cloudflare", "category": "security", "target_os": "windows", "manager": "winget", "package_ref": "Cloudflare.Warp", "version": "latest", "icon": "☁️", "description": "Encrypted DNS and Zero Trust endpoint client."},
    # Linux (apt)
    {"name": "UFW Firewall", "vendor": "Canonical", "category": "security", "target_os": "linux", "manager": "apt", "package_ref": "ufw", "version": "latest", "icon": "🧱", "description": "Uncomplicated Firewall frontend for iptables/nftables."},
    {"name": "Fail2Ban", "vendor": "Fail2Ban Team", "category": "security", "target_os": "linux", "manager": "apt", "package_ref": "fail2ban", "version": "latest", "icon": "🛡️", "description": "Automated intrusion prevention banning brute-force IPs."},
    {"name": "ClamAV Scanner", "vendor": "Cisco Talos", "category": "security", "target_os": "linux", "manager": "apt", "package_ref": "clamav", "version": "latest", "icon": "🦠", "description": "Open-source antivirus engine for Linux file scanning."},
    {"name": "htop Monitor", "vendor": "htop-dev", "category": "utility", "target_os": "linux", "manager": "apt", "package_ref": "htop", "version": "latest", "icon": "📊", "description": "Interactive process and system resource viewer."},
    # macOS (brew)
    {"name": "Visual Studio Code", "vendor": "Microsoft", "category": "developer", "target_os": "macos", "manager": "brew", "package_ref": "visual-studio-code", "version": "latest", "icon": "💻", "description": "Extensible code editor via Homebrew cask."},
    {"name": "Google Chrome", "vendor": "Google", "category": "browser", "target_os": "macos", "manager": "brew", "package_ref": "google-chrome", "version": "latest", "icon": "🌐", "description": "Enterprise Chromium browser for macOS."},
    {"name": "Tailscale", "vendor": "Tailscale Inc.", "category": "security", "target_os": "macos", "manager": "brew", "package_ref": "tailscale", "version": "latest", "icon": "🔐", "description": "Zero-trust WireGuard mesh VPN client."},
    {"name": "Wireshark", "vendor": "Wireshark Foundation", "category": "security", "target_os": "macos", "manager": "brew", "package_ref": "wireshark", "version": "latest", "icon": "🦈", "description": "Network packet analyzer for security troubleshooting."},
]


def seed_org_remediations_and_software(conn: sqlite3.Connection, org_id: str) -> None:
    """Idempotently seed built-in per-OS remediation scripts and Intune software catalog."""
    now = utcnow()
    existing_slugs = {
        r["slug"]
        for r in conn.execute("SELECT slug FROM remediation_scripts WHERE org_id = ?", (org_id,)).fetchall()
    }
    for s in BUILTIN_REMEDIATION_SCRIPTS:
        if s["slug"] in existing_slugs:
            continue
        conn.execute(
            """
            INSERT INTO remediation_scripts (
                id, org_id, slug, title, description, target_os, shell_type, category,
                risk_level, auto_safe, script_body, script_sha256, rollback_hint,
                verify_hint, source, run_count, success_count, created_by, created_at, updated_at
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 'builtin', 0, 0, 'system', ?, ?)
            """,
            (
                new_id("scr"),
                org_id,
                s["slug"],
                s["title"],
                s["description"],
                s["target_os"],
                s["shell_type"],
                s["category"],
                s["risk_level"],
                s["auto_safe"],
                s["script_body"],
                sha256_text(s["script_body"]),
                s["rollback_hint"],
                s["verify_hint"],
                now,
                now,
            ),
        )

    existing_pkgs = {
        (r["target_os"], r["manager"], r["package_ref"])
        for r in conn.execute("SELECT target_os, manager, package_ref FROM software_packages WHERE org_id = ?", (org_id,)).fetchall()
    }
    for p in BUILTIN_SOFTWARE_PACKAGES:
        key = (p["target_os"], p["manager"], p["package_ref"])
        if key in existing_pkgs:
            continue
        conn.execute(
            """
            INSERT INTO software_packages (
                id, org_id, name, vendor, category, target_os, manager,
                package_ref, version, silent_args, description, icon, is_builtin, created_at
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, '', ?, ?, 1, ?)
            """,
            (
                new_id("pkg"),
                org_id,
                p["name"],
                p["vendor"],
                p["category"],
                p["target_os"],
                p["manager"],
                p["package_ref"],
                p["version"],
                p["description"],
                p["icon"],
                now,
            ),
        )

    has_email_cfg = conn.execute(
        "SELECT org_id FROM email_alert_configs WHERE org_id = ?",
        (org_id,),
    ).fetchone()
    if not has_email_cfg:
        conn.execute(
            """
            INSERT INTO email_alert_configs (
                org_id, enabled, recipient_email, min_severity, provider,
                relay_url, relay_key, smtp_host, smtp_port, smtp_user, smtp_password,
                smtp_use_tls, from_email, cooldown_sec, updated_at
            ) VALUES (?, 1, ?, 'high', 'cloudflare_relay', '', '', '', 587, '', '', 1, ?, 120, ?)
            """,
            (org_id, config.ALERT_EMAIL_DEFAULT, config.SMTP_FROM, now),
        )

    # Seed 20 deep security mastery lessons for SECOPS & SECADMIN AI Agents
    for k in BUILTIN_AGENT_KNOWLEDGE:
        conn.execute(
            """
            INSERT OR IGNORE INTO agent_knowledge (
                id, org_id, agent_role, domain, topic, summary,
                playbook_steps_json, indicators_json, source, confidence, learned_at
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, 'builtin_curriculum', ?, ?)
            """,
            (
                new_id("knw"),
                org_id,
                k["agent_role"],
                k["domain"],
                k["topic"],
                k["summary"],
                json.dumps(k["steps"]),
                json.dumps(k["indicators"]),
                k.get("confidence", 96),
                now,
            ),
        )


BUILTIN_AGENT_KNOWLEDGE: list[dict[str, Any]] = [
    # secops
    {"agent_role": "SECOPS", "domain": "secops", "topic": "Alert Triage & MITRE ATT&CK Correlation", "summary": "Prioritize true-positive detections using kill-chain stage (Initial Access → Execution → Persistence → Lateral Movement → Exfiltration), asset criticality, and correlated IDS/EDR signals.", "steps": ["Group alerts by host/IP and 15-min window", "Check process parent/child tree & unsigned binaries", "Isolate high-confidence lateral movement or ransomware immediately", "Document root cause and auto-learn new IOC"], "indicators": ["T1059 Command Execution", "T1021 Remote Services", "T1486 Data Encrypted for Impact"]},
    {"agent_role": "SECOPS", "domain": "secops", "topic": "Active Threat Containment & Blast-Radius Reduction", "summary": "Stop attacker dwell time by severing east-west traffic, blocking external C2 IPs at firewall/DNS, terminating malicious PIDs, and preserving forensic snapshots.", "steps": ["Block external attacker IP on perimeter & blocked_ips", "Reversibly isolate host allowing only control-plane tunnel", "Capture persistence Run keys, tasks & temp binaries", "Verify clean quick scan before lifting isolation"], "indicators": ["Outbound beaconing jitter", "Multiple failed logins", "Suspicious SMB 445 fan-out"]},
    # secadmin
    {"agent_role": "SECADMIN", "domain": "secadmin", "topic": "Zero-Trust Least Privilege & Identity Hygiene", "summary": "Enforce MFA, unique strong passwords, short-lived API/enrollment tokens, RBAC separation (viewer/analyst/admin), and SSH key-only authentication across every server.", "steps": ["Disable SSH PasswordAuthentication & PermitRootLogin", "Rotate default bootstrap passwords immediately", "Use scoped read/write API keys with expiry & revocation", "Place internal admin portals behind Cloudflare Access OTP"], "indicators": ["Default creds active", "Unscoped admin keys", "Exposed port 22 on WAN"]},
    {"agent_role": "SECADMIN", "domain": "secadmin", "topic": "CIS Baseline & Compensating Control Governance", "summary": "Maintain 100% hardening score by enforcing firewall profiles, disk encryption, AV/EDR real-time shields, and documented compensating WAF/isolation controls for unpatched legacy assets.", "steps": ["Verify firewall default-drop inbound on every Linux host", "Audit Windows Defender Domain/Private/Public profiles", "Verify BitLocker / FileVault / LUKS disk encryption", "Attach compensating WAF rules when vendor patch lags"], "indicators": ["Disabled firewall profile", "Outdated agent version", "Missing encryption status"]},
    # devsecops
    {"agent_role": "SECADMIN", "domain": "devsecops", "topic": "Shift-Left SAST, Secret Scanning & CI/CD Gates", "summary": "Prevent vulnerabilities from shipping by gating every release on pytest, AST static security audits, dependency CVE scanning (OSV), and zero-secret git hygiene.", "steps": ["Scan Python AST for eval/exec/shell=True/raw subprocess", "Keep .env, tokens & device secrets strictly out of git", "Pin dependencies and verify SHA-256 on release artifacts", "Run automated rollback if post-patch QA gate fails"], "indicators": ["Hardcoded API keys", "Subprocess shell=True", "Unpinned dependency CVE"]},
    {"agent_role": "SECADMIN", "domain": "devsecops", "topic": "Container, K3s & IaC Hardening", "summary": "Run containers non-root with read-only rootfs, drop Linux capabilities, enforce NetworkPolicies between VLAN/namespace tiers, and restrict Kubernetes API access.", "steps": ["Deny privileged pods and hostNetwork unless required", "Restrict egress with nftables/NetworkPolicy", "Scan images for critical CVEs before rollout", "Store secrets encrypted at rest with rotation"], "indicators": ["Privileged container", "Open kubelet 10250", "Wildcard egress policy"]},
    # antivirus
    {"agent_role": "SECOPS", "domain": "antivirus", "topic": "Multi-Engine Detection (Hash + YARA + Entropy + ClamAV)", "summary": "Combine exact SHA-256 hashes (zero false positives) with targeted regex/YARA rules, Shannon entropy analysis, and ClamAV sidecar scanning for defense in depth.", "steps": ["Hash-scan all files <=10MB including archives & binaries", "Regex/YARA-scan scripts/text obeying rule file_types", "Skip heavy regex backtracking on media/CAD/ZIP blobs", "Quarantine hits into AES-256-GCM vault with SHA manifest"], "indicators": ["EICAR test hash", "High entropy (>7.5) drops", "Obfuscated PowerShell -enc"]},
    {"agent_role": "BOTH", "domain": "antivirus", "topic": "Living-off-the-Land Binary (LOLBin) Abuse Defense", "summary": "Detect legitimate OS tools abused by attackers: certutil downloads, mshta remote scripts, rundll32 comsvcs MiniDump, PowerShell AMSI bypass, and curl|sh droppers.", "steps": ["Monitor command-line args for download cradles & -w hidden", "Alert on rundll32 targeting lsass/comsvcs MiniDump", "Enable Defender Attack Surface Reduction (ASR) rules", "Allowlist verified admin automation explicitly"], "indicators": ["certutil -urlcache", "mshta http", "AmsiUtils reflection"]},
    # malware
    {"agent_role": "SECOPS", "domain": "malware", "topic": "Webshells, Reverse Shells & Persistence Mechanisms", "summary": "Hunt obfuscated PHP/ASPX/JSP webshells, interactive bash/nc/python/PowerShell reverse shells, registry Run keys, cron jobs, LaunchAgents, and /etc/ld.so.preload rootkits.", "steps": ["Audit HKCU/HKLM Run keys & non-Microsoft Scheduled Tasks", "Check /etc/ld.so.preload and unexpected cron entries", "Inspect outbound shells to ports 4444/1337/31337/5555", "Remediate file, kill PID, and rotate exposed credentials"], "indicators": ["eval(base64_decode", "bash -i >& /dev/tcp", "ld.so.preload entry"]},
    {"agent_role": "SECOPS", "domain": "malware", "topic": "Cryptominer & Credential-Stealer Signatures", "summary": "Identify unauthorized CPU/GPU mining pools (stratum+tcp, XMRig, SRBMiner) and credential dumpers (Mimikatz sekurlsa, LSASS dumps, /etc/shadow exfiltration).", "steps": ["Alert on stratum+tcp/ssl pool args or high idle GPU/CPU", "Verify owner intent before killing legitimate miner tools", "Block mining pool domains via Pi-hole/WebShield", "Trigger immediate password reset on credential dumper hit"], "indicators": ["stratum+tcp://", "sekurlsa::logonpasswords", "procdump lsass"]},
    # ransomware
    {"agent_role": "BOTH", "domain": "ransomware", "topic": "7-Layer Pre-Encryption Ransomware Stop", "summary": "Defeat LockBit/Akira/BlackCat style attacks before mass encryption using canary tripwires, velocity/entropy guards, shadow-copy sabotage kill-switch, CFA, 6 ASR rules, snapshots, and SMB isolation.", "steps": ["Plant forward (!000_) + reverse (zzzz_) canary decoys", "Kill vssadmin/wbadmin/bcdedit tampering instantaneously", "Keep offline/AES-256-GCM Safe-Zone snapshots verified", "Auto-isolate lateral SMB 445 / RDP 3389 fan-out"], "indicators": ["vssadmin delete shadows", "bcdedit recoveryenabled no", ".lockbit / .akira writes"]},
    {"agent_role": "SECADMIN", "domain": "ransomware", "topic": "Backup Immutability & Tested Recovery Drills", "summary": "Follow 3-2-1-1-0 backups with encrypted immutable snapshots and regular safe restoration drills so ransomware extortion always fails.", "steps": ["Run Safe 7-Layer Ransomware Drill periodically", "Verify SHA-256 integrity on restored snapshot files", "Keep backup creds isolated from domain admin", "Maintain offline recovery key escrow"], "indicators": ["Missing recent snapshot", "Backup catalog deletion", "Untested restore path"]},
    # network_ids
    {"agent_role": "SECOPS", "domain": "network_ids", "topic": "East-West VLAN Segmentation & Rogue Host Hunting", "summary": "Enforce strict isolation between Trusted/Management/Servers/K3s and untrusted IoT/Guest/Cameras/DMZ/Sandbox VLANs; investigate every unknown MAC/IP immediately.", "steps": ["Scan all 13 VLANs on schedule for drift & new ports", "Flag unexpected SMB/RDP/SSH reachability across zones", "Tag unmanaged devices as rogue until inventoried", "Verify OPNsense/Omada ACLs drop cross-zone lateral traffic"], "indicators": ["IoT talking to Mgmt VLAN", "Unknown MAC/vendor", "Port 445/3389 exposed"]},
    {"agent_role": "SECOPS", "domain": "network_ids", "topic": "Stateful IDS, ARP Spoofing & C2 Beacon Detection", "summary": "Detect TCP port scans, auth brute-force floods, ARP IP-to-MAC flips (MITM), DNS DGA high-entropy tunneling, and periodic outbound C2 beacons.", "steps": ["Keep all 8 IDS rules enabled with auto_action tuned", "Correlate Suricata EVE alerts with built-in detectors", "Auto-block repeated external scanners via playbooks", "Investigate periodic jittered outbound beacons"], "indicators": ["ARP MAC flip", "High-entropy DNS label", "12+ distinct ports in 30s"]},
    # web_waf
    {"agent_role": "SECADMIN", "domain": "web_waf", "topic": "Edge + Origin Dual-Layer WAF & TLS 1.2+/HSTS", "summary": "Protect both external internet and internal split-DNS traffic by pairing Cloudflare Edge WAF/Bot Fight Mode/TLS 1.2+/HSTS with app-layer L7 anti-scanner middleware.", "steps": ["Enforce Always-Use-HTTPS, TLS 1.2+ & 1-yr HSTS", "Block /.env, /.git, /wp-login.php, /actuator & SQLi/JNDI", "Block recon UAs (sqlmap, nikto, nmap, nuclei, gobuster)", "Use CF-Connecting-IP for accurate rate-limit & banning"], "indicators": ["sqlmap/nikto UA", "${jndi: LDAP probe", "Repeated /.env 403 hits"]},
    {"agent_role": "BOTH", "domain": "web_waf", "topic": "Malicious Domain Filtering & Safe-List Immunity", "summary": "Aggregate verified threat feeds into Pi-hole/Technitium/AdGuard/NextDNS while protecting trusted internal/business domains via scrape-immune allowlisting.", "steps": ["Refresh URLhaus, phishing & cryptominer feeds daily", "Push exact allow/deny overrides to connected DNS servers", "Verify HTTPS certificate chain & reject mixed content", "Audit newly blocked domains for false positives"], "indicators": ["Known phishing TLD", "Stratum DNS lookup", "DGA domain burst"]},
    # endpoint_mdm
    {"agent_role": "SECADMIN", "domain": "endpoint_mdm", "topic": "Intune-Class Compliance, Patching & App Control", "summary": "Maintain continuous compliance across Windows/macOS/Linux endpoints using silent package deployments (winget/apt/brew), live app inventory, BitLocker checks, and OS update audits.", "steps": ["Sync compliance scorecard & installed app inventory regularly", "Deploy security tools (Tailscale, Wireshark, UFW, Fail2Ban)", "Audit pending OS & winget/apt security upgrades weekly", "Remove or isolate stale/offline unmanaged agents"], "indicators": ["Non-compliant host score", "30+ pending app upgrades", "Missing AV/FW telemetry"]},
    {"agent_role": "SECADMIN", "domain": "endpoint_mdm", "topic": "Signed Script Execution & SHA-256 Tamper Defense", "summary": "Never allow arbitrary unsigned remote commands — verify SHA-256 hashes on every OS remediation script and regex-validate every package manager identifier before execution.", "steps": ["Hash every .ps1/.sh script at save time with SHA-256", "Reject tampered scripts on endpoint agent immediately", "Validate package IDs against strict allowlist regex", "Run all Windows subprocesses hidden (CREATE_NO_WINDOW)"], "indicators": ["SHA-256 mismatch error", "Invalid package_ref chars", "Unexpected console popup"]},
    # forensics_rollback
    {"agent_role": "BOTH", "domain": "forensics_rollback", "topic": "Atomic Change Control & 1-Click Safe Rollback", "summary": "Every automated SECOPS/SECADMIN remediation must snapshot exact before_state JSON before mutating policies, rules, threats, CVEs, or posture so any break can be undone in 1 click.", "steps": ["Capture exact before_state & after_state on every action", "Record Fabric Score delta (before → after) transparently", "Expose single-action & full-run 1-click rollback APIs", "Write immutable audit + unified system log for every revert"], "indicators": ["Missing before_state", "Unlogged policy edit", "Failed post-fix verification"]},
    {"agent_role": "BOTH", "domain": "forensics_rollback", "topic": "Post-Incident Learning & Continuous Self-Hardening", "summary": "Convert every detected attack, false positive, or failed fix into durable structured knowledge inside agent_knowledge so SECOPS & SECADMIN grow smarter over time.", "steps": ["Summarize attack vector, IOC, and winning fix after triage", "Persist lesson via /learn into agent_knowledge brain", "Update custom IDS/YARA rules or WAF expressions", "Share verified takeaways across all cluster AI agents"], "indicators": ["Repeat identical alert", "New exploit pattern", "False-positive tuning need"]},
]


def write_system_log(
    org_id: str,
    category: str,
    level: str,
    source: str,
    message: str,
    *,
    endpoint_id: str | None = None,
    hostname: str = "",
    details: dict[str, Any] | None = None,
    conn: sqlite3.Connection | None = None,
) -> str:
    """Persist a structured system log entry and stream it live via WebSocket."""
    lid = new_id("log")
    now = utcnow()
    safe_level = level if level in ("debug", "info", "warn", "error", "critical") else "info"
    payload = {
        "id": lid,
        "org_id": org_id,
        "category": category[:40],
        "level": safe_level,
        "source": source[:60],
        "endpoint_id": endpoint_id,
        "hostname": hostname[:128],
        "message": message[:500],
        "details": details or {},
        "created_at": now,
    }
    params = (
        lid,
        org_id,
        payload["category"],
        safe_level,
        payload["source"],
        endpoint_id,
        payload["hostname"],
        payload["message"],
        json.dumps(details or {}),
        now,
    )
    sql = (
        "INSERT INTO system_logs (id, org_id, category, level, source, endpoint_id, hostname, message, details_json, created_at) "
        "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)"
    )
    if conn is not None:
        conn.execute(sql, params)
    else:
        with db_conn() as c:
            c.execute(sql, params)
    try:
        from server.ws_manager import ws_manager

        ws_manager.publish_sync(org_id, "system_log", payload)
    except Exception:
        pass
    return lid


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
