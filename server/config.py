"""Configuration and constants for ERTech AegisShield."""

from __future__ import annotations

import os
import secrets
from pathlib import Path

BASE_DIR = Path(__file__).resolve().parent.parent

# Lightweight stdlib .env loader (never overrides explicit process environment variables)
_dotenv_path = BASE_DIR / ".env"
if _dotenv_path.exists():
    try:
        for _line in _dotenv_path.read_text(encoding="utf-8").splitlines():
            _s = _line.strip()
            if not _s or _s.startswith("#") or "=" not in _s:
                continue
            _k, _v = _s.split("=", 1)
            _k = _k.strip()
            _v = _v.strip().strip('"').strip("'")
            if _k and _k not in os.environ:
                os.environ[_k] = _v
    except Exception:
        pass

DATA_DIR = Path(os.getenv("AEGIS_DATA_DIR", str(BASE_DIR / "data")))
DATA_DIR.mkdir(parents=True, exist_ok=True)

DB_PATH = Path(os.getenv("AEGIS_DB_PATH", str(DATA_DIR / "aegisshield.db")))
SIGNATURES_PATH = Path(
    os.getenv("AEGIS_SIGNATURES_PATH", str(BASE_DIR / "signatures" / "default_rules.json"))
)
WEB_DIR = BASE_DIR / "web"
STATIC_DIR = WEB_DIR / "static"
TEMPLATES_DIR = WEB_DIR / "templates"
AGENT_DIR = BASE_DIR / "agent"
INSTALLERS_DIR = BASE_DIR / "installers"
PACKAGES_DIR = BASE_DIR / "dist" / "packages"

APP_NAME = "ERTech AegisShield"
APP_VERSION = "3.10.0"
APP_RELEASE_DATE = os.getenv("AEGIS_RELEASE_DATE", "2026-12-31")
ENDPOINT_OFFLINE_SEC = int(os.getenv("AEGIS_ENDPOINT_OFFLINE_SEC", "90"))
HIDE_DOCS = os.getenv("AEGIS_HIDE_DOCS", "false").lower() in ("1", "true", "yes")
BRUTE_FORCE_MAX_FAILS = int(os.getenv("AEGIS_BRUTE_FORCE_MAX_FAILS", "5"))
BRUTE_FORCE_LOCKOUT_SEC = int(os.getenv("AEGIS_BRUTE_FORCE_LOCKOUT_SEC", "900"))

# Critical Email Alerting (Cloudflare Worker Email Relay + optional direct SMTP)
ALERT_EMAIL_DEFAULT = os.getenv("AEGIS_ALERT_EMAIL", "efrain.acetech@gmail.com")
EMAIL_RELAY_URL = os.getenv("AEGIS_EMAIL_RELAY_URL", "").rstrip("/")
EMAIL_RELAY_KEY = os.getenv("AEGIS_EMAIL_RELAY_KEY", "")
SMTP_HOST = os.getenv("AEGIS_SMTP_HOST", "")
SMTP_PORT = int(os.getenv("AEGIS_SMTP_PORT", "587"))
SMTP_USER = os.getenv("AEGIS_SMTP_USER", "")
SMTP_PASSWORD = os.getenv("AEGIS_SMTP_PASSWORD", "")
SMTP_FROM = os.getenv("AEGIS_SMTP_FROM", "alerts@ertechlab.com")
GITHUB_REPO = os.getenv("AEGIS_GITHUB_REPO", "digdast/ertech-aegisshield")
GITHUB_REPO_URL = f"https://github.com/{GITHUB_REPO}"
GITHUB_RELEASES_URL = f"{GITHUB_REPO_URL}/releases"
AEGIS_MODE = os.getenv("AEGIS_MODE", "hybrid").lower()  # hybrid | saas | self_hosted
WEBHOOK_ALLOW_PRIVATE = os.getenv("AEGIS_WEBHOOK_ALLOW_PRIVATE", "false").lower() in ("1", "true", "yes")

# Autonomous AI Teams settings
AI_SCHEDULER_ENABLED = os.getenv("AEGIS_AI_SCHEDULER_ENABLED", "true").lower() in ("1", "true", "yes")
AI_QA_INTERVAL_SEC = int(os.getenv("AEGIS_AI_QA_INTERVAL_SEC", "900"))
AI_INTEL_INTERVAL_SEC = int(os.getenv("AEGIS_AI_INTEL_INTERVAL_SEC", "1800"))
AI_REMEDIATION_INTERVAL_SEC = int(os.getenv("AEGIS_AI_REMEDIATION_INTERVAL_SEC", "600"))
AI_SECAGENTS_INTERVAL_SEC = int(os.getenv("AEGIS_AI_SECAGENTS_INTERVAL_SEC", "900"))
AI_FIXER_INTERVAL_SEC = int(os.getenv("AEGIS_AI_FIXER_INTERVAL_SEC", "300"))
AI_SECDAST_INTERVAL_SEC = int(os.getenv("AEGIS_AI_SECDAST_INTERVAL_SEC", "1800"))
AI_OLLAMA_URL = os.getenv("AEGIS_OLLAMA_URL", "http://192.168.0.17:11434").rstrip("/")
AI_OLLAMA_MODEL = os.getenv("AEGIS_OLLAMA_MODEL", "qwen3-coder:30b")
ASSISTANT_OLLAMA_ENABLED = os.getenv("AEGIS_ASSISTANT_OLLAMA_ENABLED", "true").lower() in ("1", "true", "yes")

PLAN_TIERS: dict[str, dict] = {
    "free": {
        "name": "Free",
        "price_monthly": 0,
        "max_endpoints": 5,
        "max_relays": 1,
        "max_vlans": 3,
        "max_users": 1,
        "max_api_keys": 2,
        "webhooks": False,
        "siem_export": False,
    },
    "pro": {
        "name": "Pro",
        "price_monthly": 29,
        "max_endpoints": 50,
        "max_relays": 5,
        "max_vlans": 25,
        "max_users": 10,
        "max_api_keys": 10,
        "webhooks": True,
        "siem_export": True,
    },
    "enterprise": {
        "name": "Enterprise",
        "price_monthly": 149,
        "max_endpoints": 1000,
        "max_relays": 50,
        "max_vlans": 100,
        "max_users": 100,
        "max_api_keys": 50,
        "webhooks": True,
        "siem_export": True,
    },
    "self_hosted": {
        "name": "Self-Hosted",
        "price_monthly": 0,
        "max_endpoints": 10000,
        "max_relays": 200,
        "max_vlans": 500,
        "max_users": 500,
        "max_api_keys": 100,
        "webhooks": True,
        "siem_export": True,
    },
}

HOST = os.getenv("AEGIS_HOST", "0.0.0.0")
PORT = int(os.getenv("AEGIS_PORT", "8448"))
PUBLIC_URL = os.getenv("AEGIS_PUBLIC_URL", "").rstrip("/")

SESSION_TTL_HOURS = int(os.getenv("AEGIS_SESSION_TTL_HOURS", "24"))
ENROLL_TOKEN_TTL_HOURS = int(os.getenv("AEGIS_ENROLL_TOKEN_TTL_HOURS", "24"))
RATE_LIMIT_PER_MIN = int(os.getenv("AEGIS_RATE_LIMIT_PER_MIN", "120"))
SCAN_MAX_CONCURRENCY = int(os.getenv("AEGIS_SCAN_MAX_CONCURRENCY", "64"))
SCAN_ALLOW_PUBLIC = os.getenv("AEGIS_SCAN_ALLOW_PUBLIC", "false").lower() in ("1", "true", "yes")
COOKIE_SECURE = os.getenv("AEGIS_COOKIE_SECURE", "false").lower() in ("1", "true", "yes")

# Optional ClamAV & Suricata sidecar integration
CLAMD_HOST = os.getenv("CLAMD_HOST", "127.0.0.1")
CLAMD_PORT = int(os.getenv("CLAMD_PORT", "3310"))
SURICATA_EVE_PATH = os.getenv("AEGIS_SURICATA_EVE_PATH", "")
SURICATA_INGEST_KEY = os.getenv("AEGIS_SURICATA_INGEST_KEY", "")

# Default bootstrap credentials (override via env in production)
BOOTSTRAP_ORG_NAME = os.getenv("AEGIS_ORG_NAME", "ERTechLab")
BOOTSTRAP_ORG_SLUG = os.getenv("AEGIS_ORG_SLUG", "ertechlab")
BOOTSTRAP_ADMIN_EMAIL = os.getenv("AEGIS_ADMIN_EMAIL", "admin@ertechlab.com")
BOOTSTRAP_ADMIN_PASSWORD = os.getenv("AEGIS_ADMIN_PASSWORD", "AegisShield!2026")
BOOTSTRAP_ADMIN_NAME = os.getenv("AEGIS_ADMIN_NAME", "ERTechLab Admin")

# Strictly allowlisted MDM actions (no arbitrary shell execution ever)
ALLOWED_MDM_ACTIONS = frozenset(
    {
        "quick_scan",
        "full_scan",
        "persistence_sweep",
        "update_signatures",
        "quarantine_file",
        "restore_file",
        "kill_process",
        "isolate_host",
        "unisolate_host",
        "enforce_firewall",
        "defender_update",
        "collect_diagnostics",
        "apply_policy",
        "lock_screen",
        "self_update",
        "self_uninstall",
        "enable_ransomware_shield",
        "enable_cfa",
        "enable_asr_rules",
        "create_safe_snapshot",
        "restore_safe_snapshot",
        "run_remediation_script",
        "install_software",
        "uninstall_software",
        "list_installed_software",
        "check_os_updates",
        "install_os_updates",
        "sync_intune_compliance",
    }
)

# Pre-seeded ERTechLab VLAN profiles (13 total: native 0 + 12 tagged VLANs)
DEFAULT_ERTECH_VLANS = [
    {
        "vlan_tag": 0,
        "name": "Management",
        "cidr": "192.168.0.0/24",
        "gateway": "192.168.0.1",
        "zone": "management",
        "expected_isolation": ["guest", "iot", "dmz", "cameras", "sandbox"],
    },
    {
        "vlan_tag": 2,
        "name": "Core Switch",
        "cidr": "192.168.2.0/24",
        "gateway": "192.168.2.1",
        "zone": "management",
        "expected_isolation": ["guest", "iot", "dmz", "cameras", "sandbox"],
    },
    {
        "vlan_tag": 10,
        "name": "Trusted",
        "cidr": "192.168.10.0/24",
        "gateway": "192.168.10.1",
        "zone": "trusted",
        "expected_isolation": ["guest", "sandbox"],
    },
    {
        "vlan_tag": 11,
        "name": "VPN / OPNsense",
        "cidr": "192.168.11.0/24",
        "gateway": "192.168.11.254",
        "zone": "vpn",
        "expected_isolation": ["guest", "sandbox"],
    },
    {
        "vlan_tag": 20,
        "name": "Servers",
        "cidr": "192.168.20.0/24",
        "gateway": "192.168.20.1",
        "zone": "servers",
        "expected_isolation": ["guest", "iot", "sandbox"],
    },
    {
        "vlan_tag": 30,
        "name": "IoT",
        "cidr": "192.168.30.0/24",
        "gateway": "192.168.30.1",
        "zone": "iot",
        "expected_isolation": ["management", "servers", "k3s", "trusted"],
    },
    {
        "vlan_tag": 40,
        "name": "Cameras / NVR",
        "cidr": "192.168.40.0/24",
        "gateway": "192.168.40.1",
        "zone": "cameras",
        "expected_isolation": ["management", "trusted", "guest", "dmz", "sandbox"],
    },
    {
        "vlan_tag": 50,
        "name": "Guest",
        "cidr": "192.168.50.0/24",
        "gateway": "192.168.50.1",
        "zone": "guest",
        "expected_isolation": ["management", "trusted", "servers", "k3s", "cameras", "iot"],
    },
    {
        "vlan_tag": 60,
        "name": "Media / Lab",
        "cidr": "192.168.60.0/24",
        "gateway": "192.168.60.1",
        "zone": "trusted",
        "expected_isolation": ["guest", "sandbox"],
    },
    {
        "vlan_tag": 70,
        "name": "K3s Prod",
        "cidr": "192.168.70.0/24",
        "gateway": "192.168.70.1",
        "zone": "k3s",
        "expected_isolation": ["guest", "iot", "cameras", "sandbox"],
    },
    {
        "vlan_tag": 71,
        "name": "K3s Dev",
        "cidr": "192.168.71.0/24",
        "gateway": "192.168.71.1",
        "zone": "k3s",
        "expected_isolation": ["guest", "iot", "cameras", "sandbox"],
    },
    {
        "vlan_tag": 80,
        "name": "DMZ",
        "cidr": "192.168.80.0/24",
        "gateway": "192.168.80.1",
        "zone": "dmz",
        "expected_isolation": ["management", "trusted", "servers", "cameras"],
    },
    {
        "vlan_tag": 90,
        "name": "Sandbox / Quarantine",
        "cidr": "192.168.90.0/24",
        "gateway": "192.168.90.1",
        "zone": "sandbox",
        "expected_isolation": ["management", "trusted", "servers", "k3s", "cameras", "iot", "dmz"],
    },
]

DEFAULT_IDS_RULES = [
    {
        "sid": 9001001,
        "name": "TCP Port Scan Detection",
        "category": "recon",
        "severity": "high",
        "pattern_type": "port_scan",
        "config": {"threshold_ports": 12, "window_sec": 30},
        "auto_action": "alert",
    },
    {
        "sid": 9001002,
        "name": "Authentication Brute Force Flood",
        "category": "brute_force",
        "severity": "high",
        "pattern_type": "brute_force",
        "config": {"threshold_attempts": 8, "window_sec": 60},
        "auto_action": "block_ip",
    },
    {
        "sid": 9001003,
        "name": "ARP Spoofing / MAC Address Flip",
        "category": "mitm",
        "severity": "critical",
        "pattern_type": "arp_spoof",
        "config": {"alert_on_gateway_flip": True},
        "auto_action": "alert",
    },
    {
        "sid": 9001004,
        "name": "Periodic C2 Beaconing Behavior",
        "category": "c2",
        "severity": "high",
        "pattern_type": "c2_beacon",
        "config": {"min_connections": 6, "max_cv": 0.15},
        "auto_action": "alert",
    },
    {
        "sid": 9001005,
        "name": "Suspicious Backdoor / C2 Port Traffic",
        "category": "c2",
        "severity": "high",
        "pattern_type": "ioc_ip",
        "config": {"ports": [4444, 5555, 1337, 31337, 6667, 9001, 12345]},
        "auto_action": "alert",
    },
    {
        "sid": 9001006,
        "name": "Cross-VLAN Lateral Movement Attempt",
        "category": "lateral_movement",
        "severity": "critical",
        "pattern_type": "lateral_vlan",
        "config": {
            "untrusted_zones": ["guest", "iot", "dmz", "cameras", "sandbox"],
            "protected_zones": ["management", "servers", "k3s"],
        },
        "auto_action": "alert",
    },
    {
        "sid": 9001007,
        "name": "DNS Tunneling / High-Entropy Subdomain",
        "category": "exfiltration",
        "severity": "medium",
        "pattern_type": "ioc_domain",
        "config": {"min_label_len": 40, "min_entropy": 3.8},
        "auto_action": "alert",
    },
    {
        "sid": 9001008,
        "name": "Ransomware Lateral SMB/RDP Worm Propagation",
        "category": "ransomware_spread",
        "severity": "critical",
        "pattern_type": "ransomware_spread",
        "config": {"ports": [445, 3389, 135, 5985, 5986], "threshold_hosts": 3, "window_sec": 30},
        "auto_action": "isolate_endpoint",
    },
]

DEFAULT_PLAYBOOKS = [
    {
        "name": "Auto-Block Critical Brute Force",
        "trigger_source": "host_auth",
        "min_severity": "high",
        "actions": ["block_ip", "notify_ws", "audit_log"],
        "enabled": True,
    },
    {
        "name": "Auto-Isolate on Ransomware Canary Trigger",
        "trigger_source": "canary",
        "min_severity": "critical",
        "actions": ["isolate_endpoint", "notify_ws", "audit_log"],
        "enabled": True,
    },
    {
        "name": "Auto-Isolate on Ransomware Lateral Spread",
        "trigger_source": "ransomware_shield",
        "min_severity": "critical",
        "actions": ["isolate_endpoint", "block_ip", "notify_ws", "audit_log"],
        "enabled": True,
    },
    {
        "name": "Suricata Critical Alert Response",
        "trigger_source": "suricata",
        "min_severity": "critical",
        "actions": ["block_ip", "notify_ws", "audit_log"],
        "enabled": False,
    },
]

# Optional default Pi-hole v6 connector hints (never store live secrets in code)
PIHOLE_DEFAULT_URL = os.getenv("AEGIS_PIHOLE_URL", "http://192.168.0.2").rstrip("/")
PIHOLE_DEFAULT_PASSWORD = os.getenv("AEGIS_PIHOLE_PASSWORD", "")

DEFAULT_WEB_FEEDS = [
    {
        "name": "URLhaus Malware Mirror",
        "url": "https://malware-filter.gitlab.io/malware-filter/urlhaus-filter-hosts.txt",
        "category": "malware",
        "fmt": "hosts",
    },
    {
        "name": "Phishing Army Extended",
        "url": "https://phishing.army/download/phishing_army_blocklist_extended.txt",
        "category": "phishing",
        "fmt": "domains",
    },
    {
        "name": "OpenPhish Live Feed",
        "url": "https://openphish.com/feed.txt",
        "category": "phishing",
        "fmt": "urls",
    },
    {
        "name": "DandelionSprout Anti-Malware",
        "url": "https://raw.githubusercontent.com/DandelionSprout/adfilt/master/Alternate%20versions%20Anti-Malware%20List/AntiMalwareHosts.txt",
        "category": "ransomware",
        "fmt": "hosts",
    },
    {
        "name": "NoCoin Cryptominers",
        "url": "https://raw.githubusercontent.com/hoshsadiq/adblock-nocoin-list/master/hosts.txt",
        "category": "cryptominer",
        "fmt": "hosts",
    },
]

# Mandatory Google AdSense settings for public site
ADSENSE_CLIENT = "ca-pub-1596056523034714"
ADSENSE_ADS_TXT = "google.com, pub-1596056523034714, DIRECT, f08c47fec0942fa0\n"


def get_secret_key() -> str:
    """Return persistent secret key from env or auto-generated file (0600)."""
    env_key = os.getenv("AEGIS_SECRET_KEY", "").strip()
    if env_key:
        return env_key
    key_file = DATA_DIR / ".secret_key"
    if key_file.exists():
        content = key_file.read_text(encoding="utf-8").strip()
        if len(content) >= 32:
            return content
    generated = secrets.token_urlsafe(48)
    key_file.write_text(generated, encoding="utf-8")
    try:
        os.chmod(key_file, 0o600)
    except OSError:
        pass
    return generated


SECRET_KEY = get_secret_key()
