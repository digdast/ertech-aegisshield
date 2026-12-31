"""Byte — Quirky Context-Aware AI Security Guardian for ERTech AegisShield.

Provides:
- Authenticated org-aware proactive suggestions & decision-making advice (/api/assistant/*)
- Rate-limited public FAQ/onboarding helper (/api/assistant/public-*) with zero tenant data leaks
- Optional fast Ollama LLM augmentation with instant built-in cybersecurity & suite expert fallback
"""

from __future__ import annotations

from typing import Any

import httpx
from fastapi import APIRouter, Depends, Query
from pydantic import BaseModel, Field

from server import config
from server.auth import enforce_rate_limit, get_current_user
from server.database import db_conn

router = APIRouter(prefix="/api/assistant", tags=["assistant"])

BYTE_NAME = "Byte"
BYTE_TAGLINE = "AegisShield AI Security Guardian"


class AssistantChatRequest(BaseModel):
    message: str = Field(min_length=1, max_length=1200)
    view: str = Field(default="overview", max_length=40)
    history: list[dict[str, str]] = Field(default_factory=list, max_length=12)


def _gather_org_context(org_id: str) -> dict[str, int]:
    """Read lightweight org-scoped live security counts for Byte's situational awareness."""
    with db_conn() as conn:
        def _count(sql: str, params: tuple[Any, ...] = (org_id,)) -> int:
            row = conn.execute(sql, params).fetchone()
            return int(row[0]) if row and row[0] is not None else 0

        return {
            "total_endpoints": _count("SELECT COUNT(*) FROM endpoints WHERE org_id = ?"),
            "at_risk_endpoints": _count("SELECT COUNT(*) FROM endpoints WHERE org_id = ? AND status = 'at_risk'"),
            "isolated_endpoints": _count("SELECT COUNT(*) FROM endpoints WHERE org_id = ? AND status = 'isolated'"),
            "active_threats": _count("SELECT COUNT(*) FROM threats WHERE org_id = ? AND status = 'detected'"),
            "critical_threats": _count("SELECT COUNT(*) FROM threats WHERE org_id = ? AND status = 'detected' AND severity = 'critical'"),
            "unack_ids": _count("SELECT COUNT(*) FROM ids_events WHERE org_id = ? AND acknowledged = 0"),
            "quarantine_count": _count("SELECT COUNT(*) FROM quarantine_items WHERE org_id = ? AND status = 'quarantined'"),
            "vlans_count": _count("SELECT COUNT(*) FROM vlans WHERE org_id = ?"),
            "rogue_hosts": _count("SELECT COUNT(*) FROM network_hosts WHERE org_id = ? AND is_rogue = 1"),
            "blocked_domains": _count("SELECT COUNT(*) FROM web_domains WHERE org_id = ? AND status = 'blocked'"),
            "safe_domains": _count("SELECT COUNT(*) FROM web_domains WHERE org_id = ? AND status = 'allowed'"),
            "dns_connectors_enabled": _count("SELECT COUNT(*) FROM dns_connectors WHERE org_id = ? AND enabled = 1"),
            "ransomware_events_count": _count("SELECT COUNT(*) FROM ransomware_events WHERE org_id = ?"),
            "open_kevs": _count("SELECT COUNT(*) FROM vulnerabilities WHERE org_id = ? AND is_kev = 1 AND patch_status = 'open'"),
            "pending_patches": _count("SELECT COUNT(*) FROM patch_proposals WHERE org_id = ? AND status = 'pending'"),
            "relays_count": _count("SELECT COUNT(*) FROM relay_sensors WHERE org_id = ?"),
        }


def _act(label: str, action_type: str, target: str) -> dict[str, str]:
    return {"label": label, "action_type": action_type, "target": target}


def _build_suggestions(ctx: dict[str, int] | None, view: str = "overview") -> dict[str, Any]:
    """Generate quirky, prioritized, actionable suggestions based on live state & active tab."""
    if ctx is None:
        return {
            "name": BYTE_NAME,
            "tagline": BYTE_TAGLINE,
            "mood": "playful",
            "badge_count": 3,
            "greeting": "Psst — I'm Byte! I guard packets, roast ransomware, and know every button in AegisShield. Got a security question?",
            "suggestions": [
                {
                    "title": "Pick the Right OS Installer",
                    "quip": "Windows (zero popups!), macOS, Linux, FreeBSD, Docker, K3s, Android, or iOS — ask me which fits best.",
                    "priority": "medium",
                    "action_type": "ask",
                    "target": "How do I install AegisShield on Windows, macOS, and Linux?",
                    "label": "Ask Byte",
                },
                {
                    "title": "How Our 7-Layer Anti-Ransomware Works",
                    "quip": "Spoiler: ransomware hates canaries, entropy traps, and AES-256-GCM snapshots.",
                    "priority": "high",
                    "action_type": "ask",
                    "target": "Explain the 7-layer anti-ransomware shield",
                    "label": "Show Me",
                },
                {
                    "title": "Build From Source & GitHub Releases",
                    "quip": "Trust, verify, SHA-256 check, repeat. Want the exact clone & build commands?",
                    "priority": "low",
                    "action_type": "ask",
                    "target": "How do I build AegisShield from source?",
                    "label": "Build Guide",
                },
                {
                    "title": "Open SOC & MDM Console",
                    "quip": "Ready to see live defenses in action? Jump right into the command center.",
                    "priority": "medium",
                    "action_type": "link",
                    "target": "/dashboard",
                    "label": "Open Console",
                },
            ],
        }

    items: list[dict[str, Any]] = []
    mood = "confident"
    greeting = "All shields humming like a tuned server rack. Ask me anything or press Ctrl+K to warp anywhere!"

    if ctx["critical_threats"] > 0:
        mood = "alert"
        greeting = f"Whoa! {ctx['critical_threats']} CRITICAL threat(s) on deck — let's quarantine or isolate before they blink."
        items.append({
            "title": f"Triage {ctx['critical_threats']} Critical Threat(s)",
            "quip": "Don't let spicy malware throw a party. Inspect, remediate, or quarantine immediately.",
            "priority": "critical",
            "action_type": "view",
            "target": "threats",
            "label": "Open Threats",
        })
    elif ctx["at_risk_endpoints"] > 0:
        mood = "alert"
        greeting = f"Heads up! {ctx['at_risk_endpoints']} endpoint(s) look at-risk — posture check time."
        items.append({
            "title": f"Inspect {ctx['at_risk_endpoints']} At-Risk Host(s)",
            "quip": "Run a Persistence Sweep or temporarily isolate any host acting shady (you keep remote access!).",
            "priority": "high",
            "action_type": "view",
            "target": "endpoints",
            "label": "Manage Fleet",
        })

    if ctx["total_endpoints"] == 0:
        if mood == "confident":
            mood = "playful"
            greeting = "Zero endpoints enrolled yet? My shield fins are itching! Let's add your first host in 1 click."
        items.append({
            "title": "Enroll Your First Host / Workstation",
            "quip": "One click auto-generates a token with copy-paste installers for all 8 OSes.",
            "priority": "high",
            "action_type": "modal",
            "target": "add_host",
            "label": "+ Add Host",
        })

    if ctx["unack_ids"] > 0:
        items.append({
            "title": f"Review {ctx['unack_ids']} Unack IDS Alert(s)",
            "quip": "Built-in IDS + Suricata spotted something noisy. Acknowledge false alarms or block the IP.",
            "priority": "high",
            "action_type": "view",
            "target": "ids",
            "label": "Open IDS",
        })

    if ctx["ransomware_events_count"] == 0:
        items.append({
            "title": "Test Your 7-Layer Ransomware Shield",
            "quip": "Run our 100% safe sandbox drill — zero real files touched, maximum peace of mind.",
            "priority": "medium",
            "action_type": "trigger",
            "target": "btn-rw-drill",
            "label": "Run Safe Drill",
        })

    if ctx["dns_connectors_enabled"] == 0:
        items.append({
            "title": "Link Pi-hole v6 or Multi-DNS",
            "quip": "Block malicious domains network-wide in one shot — and safely unblock false positives forever.",
            "priority": "medium",
            "action_type": "view",
            "target": "webshield",
            "label": "Web & DNS Shield",
        })

    if ctx["open_kevs"] > 0 or ctx["pending_patches"] > 0:
        items.append({
            "title": f"AI Patch Queue: {ctx['open_kevs']} KEV / {ctx['pending_patches']} Patch(es)",
            "quip": "Team 1 QA-gates patches with automatic rollback. Worth a quick look!",
            "priority": "high" if ctx["open_kevs"] > 0 else "medium",
            "action_type": "view",
            "target": "ai_teams",
            "label": "Review AI Teams",
        })

    if ctx["rogue_hosts"] > 0:
        items.append({
            "title": f"Audit {ctx['rogue_hosts']} Unmanaged / Rogue Host(s)",
            "quip": "Mystery devices on your VLANs? Enroll them in MDM or quarantine them to Guest/IoT.",
            "priority": "medium",
            "action_type": "view",
            "target": "vlans",
            "label": "Cross-VLAN Map",
        })

    # Add a cheeky view-specific tip if fewer than 4 items
    view_tips = {
        "overview": ("What Should I Secure First?", "Ask Byte for a prioritized, telemetry-backed security checklist.", "ask", "What should I secure first?"),
        "endpoints": ("Clean Uninstall vs Force Remove", "Not sure which button to hit when retiring a workstation? I'll break it down.", "ask", "Should I use Remove or Remote Uninstall on an endpoint?"),
        "ransomware": ("Canary + Snapshot Strategy", "Ask me how to survive a zero-day ransomware hit without paying a dime.", "ask", "How do I recover from ransomware with zero data loss?"),
        "webshield": ("Safe Unblock Immunity", "Accidentally blocked a legit site? Mark it Safe once — scrapes will never re-block it.", "ask", "How does safe unblocking work with Pi-hole?"),
        "ids": ("Block IP vs Isolate Host", "When should you firewall an IP vs isolate an entire endpoint? Let's decide smartly.", "ask", "When should I block an IP vs isolate an endpoint?"),
        "vlans": ("Lock Down IoT & Guest VLANs", "Get best-practice firewall isolation advice for your 13 VLANs.", "ask", "How should I isolate my IoT, Guest, and Camera VLANs?"),
        "relays": ("Zero Inbound Ports Magic", "Ask how outbound-only HMAC LAN Relays scan behind strict NAT.", "ask", "How does the Private LAN Relay stay secure?"),
        "ai_teams": ("Run Live CVE Scrape", "Pull fresh CISA KEV, OSV.dev & Abuse.ch intel in one click.", "trigger", "btn-run-team2"),
        "installers": ("Verify SHA-256 Before Running", "Every installer validates the bundle checksum automatically before extracting.", "ask", "How do I build AegisShield from source?"),
        "settings": ("Hardening Checklist", "Rotate default password, switch on MFA/HTTPS, and keep API keys scoped.", "ask", "Give me a top 5 security hardening checklist"),
    }
    vt = view_tips.get(view, view_tips["overview"])
    if len(items) < 4:
        items.append({"title": vt[0], "quip": vt[1], "priority": "low", "action_type": vt[2], "target": vt[3], "label": "Ask Byte" if vt[2] == "ask" else "Run Now"})

    if mood == "confident" and items:
        if view in ("ransomware", "ids", "webshield"):
            mood = "tactical"
            greeting = view_tips[view][1]
        elif len(items) >= 3:
            mood = "playful"
            greeting = f"Ooh, I spotted {len(items)} smart ways to level up your armor. Want the quick tour?"

    return {
        "name": BYTE_NAME,
        "tagline": BYTE_TAGLINE,
        "mood": mood,
        "badge_count": min(9, len(items)),
        "greeting": greeting,
        "suggestions": items[:6],
        "stats": ctx,
    }


def _expert_brain(message: str, ctx: dict[str, int] | None, view: str = "overview") -> dict[str, Any]:
    """Quirky, authoritative built-in cybersecurity & AegisShield advisor with verified action chips."""
    q = message.lower().strip()
    actions: list[dict[str, str]] = []
    mood = "playful"

    def _has(*words: str) -> bool:
        return any(w in q for w in words)

    if _has("first", "priorit", "posture", "score", "status", "health", "audit", "what should i"):
        if ctx:
            mood = "alert" if ctx["critical_threats"] > 0 or ctx["at_risk_endpoints"] > 0 else "tactical"
            steps: list[str] = []
            if ctx["critical_threats"] > 0:
                steps.append(f"**1. Squash {ctx['critical_threats']} critical threat(s)** — open Malware & Quarantine right away.")
                actions.append(_act("Open Threats", "view", "threats"))
            if ctx["total_endpoints"] == 0:
                steps.append("**Enroll your first host/workstation** so Defender/FW/Ransomware telemetry flows in.")
                actions.append(_act("+ Add Host", "modal", "add_host"))
            if ctx["unack_ids"] > 0:
                steps.append(f"**Review {ctx['unack_ids']} unacknowledged IDS alert(s)** — block legit attackers, ack noise.")
                actions.append(_act("Open IDS", "view", "ids"))
            if ctx["dns_connectors_enabled"] == 0:
                steps.append("**Link Pi-hole v6 / DNS Shield** for instant network-wide malicious site blocking.")
                actions.append(_act("Web & DNS Shield", "view", "webshield"))
            if ctx["ransomware_events_count"] == 0:
                steps.append("**Run the Safe 7-Layer Ransomware Drill** to confirm canary + AES-256-GCM recovery works.")
                actions.append(_act("Run Safe Drill", "trigger", "btn-rw-drill"))
            if ctx["open_kevs"] > 0:
                steps.append(f"**Check {ctx['open_kevs']} open CISA KEV vulnerability(s)** under AI Teams & Patching.")
                actions.append(_act("Open AI Teams", "view", "ai_teams"))
            if not steps:
                steps.append("Your fleet looks squeaky clean! Keep scheduled **VLAN scans**, **AI CVE scrapes**, and **safe snapshots** humming.")
                actions.extend([_act("Scan VLANs", "view", "vlans"), _act("Scrape CVEs", "trigger", "btn-run-team2")])
            reply = (
                "Byte's live tactical game plan for your org:\n\n"
                + "\n".join(f"• {s}" for s in steps[:5])
                + f"\n\n*Live snapshot:* `{ctx['total_endpoints']}` hosts, `{ctx['active_threats']}` active threats, `{ctx['blocked_domains']}` blocked domains, `{ctx['vlans_count']}` VLANs."
            )
            return {"reply": reply, "mood": mood, "suggested_actions": actions[:4]}
        return {
            "reply": (
                "Start strong in 3 moves:\n"
                "• **1. Rotate the default password** in `Org & Settings` right after signing in.\n"
                "• **2. Enroll your workstations** via `+ Add Host / Workstation` (all 8 OSes, zero Windows popups!).\n"
                "• **3. Link Pi-hole v6 & run the Safe 7-Layer Ransomware Drill** to lock down endpoints + DNS together."
            ),
            "mood": "tactical",
            "suggested_actions": [_act("Open Console", "link", "/dashboard"), _act("Read Wiki", "link", "/wiki")],
        }

    if _has("ransom", "canary", "snapshot", "cfa", "asr", "encrypt", "lockbit", "vssadmin"):
        mood = "tactical"
        actions = [
            _act("Run Safe 7-Layer Drill", "trigger", "btn-rw-drill"),
            _act("Open Ransomware Shield", "view", "ransomware"),
        ] if ctx is not None else [_act("Open Console", "link", "/dashboard")]
        return {
            "reply": (
                "Ransomware is loud, greedy, and *hates* preparation. **AegisRansomShield** stops it across **7 independent layers**:\n"
                "• **L1 Canary Grid:** Forward (`!000_`) & reverse (`zzzz_`) decoys trip immediately (confidence 98).\n"
                "• **L2 Velocity/Entropy Guard:** Catches mass high-entropy writes & `.lockbit`/`.akira`/`.wcry` bursts.\n"
                "• **L3 Sabotage Kill-Switch:** Terminates `vssadmin`, `wbadmin`, `bcdedit`, and Defender-tampering attempts while strictly allowlisting OS-critical processes.\n"
                "• **L4 Kernel Hardening:** Windows Defender **Controlled Folder Access + 6 official ASR GUIDs**.\n"
                "• **L5 AES-256-GCM Snapshots:** Byte-for-byte SHA-256 verified file recovery.\n"
                "• **L6/L7 Worm Breaker (`SID 9001008`) + Auto-Isolate:** Stops SMB/RDP lateral spread (445/3389) instantly.\n\n"
                "**Byte's advice:** If ransomware hits, *never* pay first — isolate immediately (you keep the AegisShield remediation tunnel!), sweep persistence, and restore cleanly from snapshots."
            ),
            "mood": mood,
            "suggested_actions": actions,
        }

    if _has("install", "agent", "enroll", "add host", "remove", "uninstall", "windows", "macos", "linux", "freebsd", "docker", "k3s", "android", "ios"):
        actions = (
            [_act("+ Add Host / Workstation", "modal", "add_host"), _act("Open Endpoints & MDM", "view", "endpoints"), _act("Installers & Tokens", "view", "installers")]
            if ctx is not None
            else [_act("Download Hub", "link", "/#install"), _act("GitHub Releases", "link", "https://github.com/digdast/ertech-aegisshield/releases")]
        )
        return {
            "reply": (
                "Enrolling & retiring hosts is built to be painless across **all 8 OS targets**:\n"
                "• **Add a Host:** Click **`+ Add Host / Workstation`** inside Endpoints & MDM — a token auto-generates with 1-click Copy commands for Windows (`pythonw.exe` + VBS zero-popup!), macOS (`launchd`), Linux (`systemd`), FreeBSD/OPNsense, Docker, K3s, Android (Termux), and iOS.\n"
                "• **Remove vs. Remote Uninstall — which should you pick?**\n"
                "  - Pick **`Remote Uninstall & Remove`** when the host is still online: it sends `self_uninstall`, lifts isolation rules, unregisters tasks/services, deletes config, and auto-removes itself from the fleet.\n"
                "  - Pick **`Force Remove`** when the machine is already wiped, retired, or offline permanently (historical alerts stay preserved!).\n\n"
                "*Pro tip:* Every installer checks the bundle's **SHA-256 hash** before extracting. Fancy *and* safe."
            ),
            "mood": "playful",
            "suggested_actions": actions,
        }

    if _has("pihole", "pi-hole", "dns", "webshield", "unblock", "blocklist", "phish", "website", "safe override", "adguard", "technitium", "nextdns"):
        actions = (
            [_act("Open Web & DNS Shield", "view", "webshield"), _act("Sync All DNS Now", "trigger", "btn-ws-sync-dns")]
            if ctx is not None
            else [_act("Open Console", "link", "/dashboard"), _act("Read Wiki Ch.7", "link", "/wiki#ch7")]
        )
        return {
            "reply": (
                "**AegisWebShield** keeps your whole network out of sketchy neighborhoods:\n"
                "• Pulls **5 verified live feeds** (URLhaus Mirror, Phishing Army, OpenPhish, DandelionSprout, NoCoin) and serves `blocklist.txt`, `hosts.txt`, `adblock.txt`, and `rpz.zone`.\n"
                "• Syncs directly with **Pi-hole v6** (passwordless OR password API!), **Technitium**, **AdGuard Home**, **NextDNS**, and **AegisDNS**.\n"
                "• **Safe Unblock Magic:** If a trusted site gets flagged, click **`Unblock (Safe)`** once — it becomes **permanently immune to future scrapes**, drops out of all 4 feed formats, and pushes an exact allowlist override to Pi-hole/DNS.\n\n"
                "*Byte's rule of thumb:* Block aggressively, verify carefully, and never nuke the whole feed for one false positive."
            ),
            "mood": "confident",
            "suggested_actions": actions,
        }

    if _has("vlan", "relay", "network", "scan", "iot", "guest", "rogue", "camera", "dmz", "firewall", "segment"):
        actions = (
            [_act("Cross-VLAN Scanner", "view", "vlans"), _act("Network Relays", "view", "relays")]
            if ctx is not None
            else [_act("Wiki Ch.9", "link", "/wiki#ch9")]
        )
        return {
            "reply": (
                "Network segmentation is your moat! Here's how I'd lock down your **13 VLANs**:\n"
                "• **Guest (`V50`), IoT (`V80`), Cameras (`V90`), and DMZ (`V71`)** should **never** initiate connections into **Management (`V0`), Core Switch (`V2`), or Storage (`V40`)**.\n"
                "• Use **Fast Profile** (9 key ports) for quick sweeps and **Standard Profile** (29 ports + banner/TLS checks) for deep audits.\n"
                "• Scanning a remote LAN behind NAT? Drop in a **Private LAN Relay Sensor** — it polls *outbound-only* over HTTPS and signs every result with **HMAC-SHA256** (zero open inbound ports!)."
            ),
            "mood": "tactical",
            "suggested_actions": actions,
        }

    if _has("ids", "suricata", "isolate", "block ip", "port scan", "brute force", "lateral", "playbook", "arp"):
        actions = [_act("Open IDS & Playbooks", "view", "ids")] if ctx is not None else [_act("Wiki Ch.8", "link", "/wiki#ch8")]
        return {
            "reply": (
                "Great SOC decision question — **Block IP vs. Isolate Host?**\n"
                "• **Block IP** when an external/noisy source hits you (port scan `9001001`, brute-force `9001002`, C2 beacon `9001004`). Surgical, low blast radius.\n"
                "• **Isolate Host** when an internal endpoint shows compromise (ransomware canary hit, SMB/RDP worm `9001008`, confirmed RAT). AegisShield keeps *only* the control-plane tunnel open so you can still investigate & remediate remotely!\n"
                "• **Suricata EVE-JSON:** Point `AEGIS_SURICATA_EVE_PATH` to `eve.json` or POST to `/api/ids/suricata/eve` for live alert correlation.\n\n"
                "*Quirk check:* If an alert comes from `127.0.0.1` or your gateway router, investigate before blocking or you'll give yourself a timeout!"
            ),
            "mood": "tactical",
            "suggested_actions": actions,
        }

    if _has("malware", "virus", "quarantine", "eicar", "clamav", "yara", "false positive", "entropy"):
        actions = (
            [_act("Test EICAR Detection", "trigger", "btn-test-eicar"), _act("Open Malware & Vault", "view", "threats")]
            if ctx is not None
            else [_act("Wiki Ch.5", "link", "/wiki#ch5")]
        )
        return {
            "reply": (
                "Our scanner runs **4 engines in tandem**: SHA-256 IOC hashes + **26+ YARA rules** + Shannon entropy heuristic (`>=7.35` bits/byte for packed payloads) + optional **ClamAV** (`clamd`/`clamscan`).\n"
                "• **Real threat vs. False Positive?** Check file path + hash + process tree. Legit packed installers sometimes trip entropy alone; unsigned scripts in `%TEMP%` or `Downloads` with obfuscated PowerShell are almost always guilty.\n"
                "• **AES-256-GCM Vault:** Quarantined files are encrypted and renamed `.aegisq` so they literally cannot run — restore verifies SHA-256, Shred overwrites before deleting."
            ),
            "mood": "confident",
            "suggested_actions": actions,
        }

    if _has("ai", "cve", "kev", "patch", "rollback", "team 1", "team 2", "osv", "abuse"):
        actions = (
            [_act("Open AI Teams", "view", "ai_teams"), _act("Scrape Live CVEs", "trigger", "btn-run-team2")]
            if ctx is not None
            else [_act("Wiki Ch.11", "link", "/wiki#ch11")]
        )
        return {
            "reply": (
                "Oh hey, those are my robotic cousins!\n"
                "• **Team 1 (every 15 min):** `Sentinel-Auditor` runs AST security audits, `Forge-QA` executes live `pytest` + Ollama diagnosis, and `PatchSmith-Releaser` only applies patches behind a **backup + `py_compile` + QA gate** (auto-rollback if anything blinks!).\n"
                "• **Team 2 (every 30 min):** Scrapes live **CISA KEV**, **OSV.dev** dependencies, and **Abuse.ch Feodo C2** IPs — correlating CVEs against your assets and blocking verified public C2 IPs (strictly never touching RFC1918 or DNS roots like `1.1.1.1`)."
            ),
            "mood": "playful",
            "suggested_actions": actions,
        }

    if _has("source", "build", "github", "version", "release", "pyinstaller", "license", "about"):
        actions = [
            _act("GitHub Releases", "link", config.GITHUB_RELEASES_URL),
            _act("Build Guide", "link", f"{config.GITHUB_REPO_URL}/blob/main/docs/BUILD_FROM_SOURCE.md"),
        ]
        if ctx is not None:
            actions.append(_act("About Version & Date", "modal", "about"))
        return {
            "reply": (
                f"You're looking at **ERTech AegisShield `v{config.APP_VERSION}`** (released `{config.APP_RELEASE_DATE}`, MIT License)!\n"
                "• Clone: `git clone https://github.com/digdast/ertech-aegisshield.git`\n"
                "• Build reproducible all-OS release bundle + `SHA256SUMS.txt`: `python scripts/build_release.py`\n"
                "• Compile standalone zero-popup Windows `.exe`: `pyinstaller --onefile --noconsole --name aegis-agent agent/aegis_agent.py`\n"
                "• Check version & date anytime via **`Help ▾ → About`** in the top bar!"
            ),
            "mood": "confident",
            "suggested_actions": actions[:3],
        }

    if _has("harden", "checklist", "best practice", "tip", "secure", "zero trust", "password", "shortcut", "ctrl+k"):
        actions = (
            [_act("Org & Settings", "view", "settings"), _act("Policies & Hardening", "view", "policies")]
            if ctx is not None
            else [_act("Open Wiki", "link", "/wiki")]
        )
        return {
            "reply": (
                "Byte's **Top 5 Zero-Regret Hardening Moves**:\n"
                "• **1.** Rotate the default bootstrap admin password in `Org & Settings` (12+ chars, unique).\n"
                "• **2.** Put a strong API password on **Pi-hole v6** and keep `AegisWebShield` auto-sync active.\n"
                "• **3.** Deploy **Windows CFA + 6 ASR rules + Canaries** via `Ransomware Shield`.\n"
                "• **4.** Isolate `Guest`, `IoT`, `Cameras`, and `DMZ` VLANs from `Management` & `Storage`.\n"
                "• **5.** Scope API keys to `read` wherever possible and verify HTTPS/HMAC webhooks.\n\n"
                "*Shortcuts:* **`Ctrl+K`** (or `/`) = Command Palette · **`Alt+A`** = Summon me anytime!"
            ),
            "mood": "confident",
            "suggested_actions": actions,
        }

    if _has("hi", "hello", "hey", "who are you", "what can you do", "help"):
        return {
            "reply": (
                "Hey there! I'm **Byte** — your slightly caffeinated, zero-popup cybersecurity guardian for **ERTech AegisShield**.\n\n"
                "Ask me *anything* about:\n"
                "• **Decisions:** *\"What should I secure first?\"* · *\"Block IP vs isolate host?\"*\n"
                "• **Defense:** *7-layer anti-ransomware*, *Malware/YARA/ClamAV*, *Pi-hole v6 safe unblocking*\n"
                "• **Fleet & Network:** *Add/Remove MDM hosts*, *all 8 OS installers*, *13 VLANs & LAN Relays*\n"
                "• **Ops:** *Autonomous AI Teams*, *Build from source*, *Top 5 hardening checklist*\n\n"
                "Hit **`Alt+A`** anytime I wander off — I've got your six!"
            ),
            "mood": "playful",
            "suggested_actions": (
                [_act("What should I secure first?", "ask", "What should I secure first?"), _act("Run Safe Drill", "trigger", "btn-rw-drill")]
                if ctx is not None
                else [_act("What should I secure first?", "ask", "What should I secure first?"), _act("How to install?", "ask", "How do I install AegisShield on Windows, macOS, and Linux?")]
            ),
        }

    # General smart fallback still tailored to view & context
    return {
        "reply": (
            f"Ooh, good question! I didn't match an exact quick playbook for *\"{message[:80]}\"*, so here's my sharp security instinct:\n"
            "• **Follow Least Privilege:** Minimal ports, scoped API keys, isolated IoT/Guest VLANs.\n"
            "• **Verify Before Executing:** Check SHA-256 hashes on installers and run `Run Safe Drill` to prove recovery works.\n"
            "• **Ask me specifically** about **ransomware**, **Pi-hole/DNS safe unblocking**, **adding/removing MDM hosts**, **IDS vs isolation**, **13 VLANs**, **AI Teams**, or **building from source** — I'll give you exact step-by-step advice!"
        ),
        "mood": "playful",
        "suggested_actions": (
            [_act("What should I secure first?", "ask", "What should I secure first?"), _act("Open Wiki", "link", "/wiki")]
            if ctx is not None
            else [_act("Open Wiki", "link", "/wiki"), _act("Open Console", "link", "/dashboard")]
        ),
    }


async def _try_ollama_reply(
    message: str,
    view: str,
    ctx: dict[str, int] | None,
    history: list[dict[str, str]],
) -> str | None:
    """Optional fast local LLM response via cluster Ollama; returns None cleanly on timeout/offline."""
    if not config.ASSISTANT_OLLAMA_ENABLED or not config.AI_OLLAMA_URL:
        return None
    ctx_line = (
        f"Live org metrics: endpoints={ctx['total_endpoints']}, at_risk={ctx['at_risk_endpoints']}, "
        f"critical_threats={ctx['critical_threats']}, active_threats={ctx['active_threats']}, "
        f"unack_ids={ctx['unack_ids']}, blocked_domains={ctx['blocked_domains']}, "
        f"dns_enabled={ctx['dns_connectors_enabled']}, vlans={ctx['vlans_count']}, "
        f"rogue_hosts={ctx['rogue_hosts']}, open_kevs={ctx['open_kevs']}."
        if ctx is not None
        else "Public visitor mode (do NOT reveal or invent any private organization metrics)."
    )
    sys_prompt = (
        f"You are Byte, the quirky, witty, razor-sharp AI security guardian mascot inside ERTech AegisShield v{config.APP_VERSION} "
        f"(released {config.APP_RELEASE_DATE}). You know everything about cybersecurity and every feature of this suite: "
        "Multi-engine AV (SHA-256 + 26 YARA + entropy + ClamAV + AES-256-GCM vault), GravityZone-style MDM (8 OSes, 1-click Add Host, "
        "Remove vs Remote self_uninstall), 7-layer AegisRansomShield (canaries, entropy guard, sabotage kill-switch, Windows CFA + 6 ASR, "
        "snapshots, SID 9001008 worm breaker, auto-isolate), AegisWebShield (5 live feeds, Pi-hole v6/Technitium/AdGuard/NextDNS sync, "
        "scrape-immune Safe Unblocking), Built-in IDS + Suricata EVE-JSON, 13-VLAN scanner, outbound-only HMAC LAN Relays, "
        "and Autonomous AI Teams 1 & 2 (AST/QA/rollback patching + CISA KEV/OSV/Abuse.ch). "
        f"Current UI view: {view}. {ctx_line} "
        "Keep answers concise (4-8 lines max), practical, slightly quirky/funny, with concrete decision advice and short bullet points."
    )
    msgs: list[dict[str, str]] = [{"role": "system", "content": sys_prompt}]
    for h in history[-4:]:
        role = h.get("role", "")
        content = str(h.get("content", ""))[:500]
        if role in ("user", "assistant") and content:
            msgs.append({"role": role, "content": content})
    msgs.append({"role": "user", "content": message})

    try:
        async with httpx.AsyncClient(timeout=8.0) as client:
            resp = await client.post(
                f"{config.AI_OLLAMA_URL}/api/chat",
                json={"model": config.AI_OLLAMA_MODEL, "messages": msgs, "stream": False},
            )
            if resp.status_code != 200:
                return None
            data = resp.json()
            text = ((data.get("message") or {}).get("content") or "").strip()
            return text[:1800] if len(text) >= 12 else None
    except Exception:
        return None


@router.get("/suggestions")
async def get_suggestions(
    view: str = Query(default="overview", max_length=40),
    user: dict[str, Any] = Depends(get_current_user),
) -> dict[str, Any]:
    ctx = _gather_org_context(user["org_id"])
    return _build_suggestions(ctx, view=view)


@router.post("/chat")
async def assistant_chat(
    body: AssistantChatRequest,
    user: dict[str, Any] = Depends(get_current_user),
) -> dict[str, Any]:
    ctx = _gather_org_context(user["org_id"])
    expert = _expert_brain(body.message, ctx, view=body.view)
    llm_text = await _try_ollama_reply(body.message, body.view, ctx, body.history)
    return {
        "name": BYTE_NAME,
        "reply": llm_text or expert["reply"],
        "source": "ollama" if llm_text else "builtin_expert",
        "mood": expert["mood"],
        "suggested_actions": expert["suggested_actions"],
    }


@router.get("/public-suggestions", dependencies=[Depends(enforce_rate_limit("byte_pub_sug", 60, 60))])
async def get_public_suggestions() -> dict[str, Any]:
    return _build_suggestions(None, view="public")


@router.post("/public-chat", dependencies=[Depends(enforce_rate_limit("byte_pub_chat", 30, 60))])
async def public_assistant_chat(body: AssistantChatRequest) -> dict[str, Any]:
    expert = _expert_brain(body.message, None, view="public")
    llm_text = await _try_ollama_reply(body.message, "public", None, body.history)
    return {
        "name": BYTE_NAME,
        "reply": llm_text or expert["reply"],
        "source": "ollama" if llm_text else "builtin_expert",
        "mood": expert["mood"],
        "suggested_actions": expert["suggested_actions"],
    }
