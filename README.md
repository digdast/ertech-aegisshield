<div align="center">

<a href="https://security.ertechlab.com">
  <img src="docs/assets/hero-banner.png" alt="ERTech AegisShield — Unified Cyber Defense Fabric" width="100%" />
</a>

<br/>

[![Version](https://img.shields.io/badge/VERSION-v3.10.0-22c55e?style=for-the-badge&labelColor=05080f)](https://github.com/digdast/ertech-aegisshield/releases/tag/v3.10.0)
[![All Releases](https://img.shields.io/badge/RELEASES-16%20VERSIONS-06b6d4?style=for-the-badge&labelColor=05080f)](https://github.com/digdast/ertech-aegisshield/releases)
[![Release Date](https://img.shields.io/badge/RELEASED-2027--01--01-06b6d4?style=for-the-badge&labelColor=05080f)](CHANGELOG.md)
[![Live Site](https://img.shields.io/badge/LIVE-security.ertechlab.com-22c55e?style=for-the-badge&labelColor=05080f)](https://security.ertechlab.com)
[![CI & Release](https://img.shields.io/github/actions/workflow/status/digdast/ertech-aegisshield/ci-release.yml?style=for-the-badge&label=CI%20%26%20RELEASE&labelColor=05080f&color=22c55e)](https://github.com/digdast/ertech-aegisshield/actions)
[![Tests](https://img.shields.io/badge/PYTEST-52%2F52%20PASSING-22c55e?style=for-the-badge&labelColor=05080f)](tests/)
[![Platforms](https://img.shields.io/badge/PLATFORMS-8%20OS%20TARGETS-06b6d4?style=for-the-badge&labelColor=05080f)](#all-os-1-click-install--clean-uninstall-matrix)
[![Windows](https://img.shields.io/badge/WINDOWS-ZERO%20POPUPS-a78bfa?style=for-the-badge&labelColor=05080f)](#architecture-overview)
[![License](https://img.shields.io/badge/LICENSE-MIT-94a3b8?style=for-the-badge&labelColor=05080f)](LICENSE)

<br/>

**[Live Portal](https://security.ertechlab.com)** &nbsp;·&nbsp;
**[All Releases (16)](https://github.com/digdast/ertech-aegisshield/releases)** &nbsp;·&nbsp;
**[Changelog](CHANGELOG.md)** &nbsp;·&nbsp;
**[Version History](#version-history--changelog)** &nbsp;·&nbsp;
**[Architecture](#architecture-overview)** &nbsp;·&nbsp;
**[Benchmarks & Graphs](#benchmarks--defense-telemetry)** &nbsp;·&nbsp;
**[All-OS Install](#all-os-1-click-install--clean-uninstall-matrix)** &nbsp;·&nbsp;
**[Build From Source](docs/BUILD_FROM_SOURCE.md)** &nbsp;·&nbsp;
**[Wiki](https://security.ertechlab.com/wiki)**

</div>

> [!IMPORTANT]
> **Best of Every Suite. Zero Bloat.** ERTech AegisShield unifies **Bitdefender Total Security**, **GravityZone MDM**, **Norton 360 Deluxe**, **Malwarebytes**, **McAfee+**, **Windows Security**, **ClamAV**, and **Fortinet** — with **zero upsells, zero scareware, zero popup nags, and zero arbitrary shell injection.**

> [!TIP]
> **Dual-Mode Deployment (`AEGIS_MODE=hybrid|saas|self_hosted`):** Run as a **Public Multi-Tenant Cloud SaaS** (with NAT-traversing HMAC-SHA256 LAN Relay Sensors) **or** 100% **Self-Hosted** inside your own homelab, Proxmox LXC, Docker, or K3s cluster. Live production: **[https://security.ertechlab.com](https://security.ertechlab.com)**

---

## Brand Identity

<div align="center">
  <img src="docs/assets/brand-showcase.png" alt="AegisShield by ERTechLab — Standalone Brand Identity & Merged Security Icon" width="100%" />
</div>

A distinct, unmistakable product crest fusing **ERTechLab's emerald radar sweep**, **terminal `>_` status dots**, and **neon-orange aerodynamic chevron** into one faceted obsidian-and-glass cybersecurity shield — scaling crisply from `16×16` favicon to full-bleed `512×512` PWA & GitHub display.

---

## Architecture Overview

<div align="center">
  <img src="docs/assets/architecture-3d.png" alt="ERTech AegisShield Unified Dual-Mode Security Fabric 3D Architecture" width="100%" />
</div>

### Interactive System Topology

```mermaid
flowchart TB
    subgraph CLOUD["Control Plane (FastAPI + SQLite WAL + Org-Scoped WebSockets)"]
        UI["SOC & MDM Dashboard (/dashboard)"]
        WEB["Public Download Hub (/) + 15-Ch Wiki (/wiki)"]
        API["REST API + Scoped API Keys + HMAC Webhooks"]
        WS["Live Activity & Work Console (WebSocket)"]
        FEED["Dynamic Blocklist Feeds (txt / hosts / adblock / rpz)"]
        IDS["Built-In Stateful IDS (SID 9001001-9001008) + Suricata EVE"]
        AI1["AI Team 1: Sentinel AST · Forge-QA · PatchSmith"]
        AI2["AI Team 2: CISA KEV · OSV.dev · Abuse.ch Feodo"]
    end

    subgraph FLEET["All-OS Zero-Popup Endpoint Fleet (MDM)"]
        WIN["Windows 10/11/Server (pythonw + VBS Task)"]
        MAC["macOS Intel / Apple Silicon (launchd)"]
        LNX["Linux systemd + FreeBSD / OPNsense"]
        CNT["Docker Agent · K3s DaemonSet · Android Termux · iOS"]
    end

    subgraph NET["Network & DNS Enforcement Fabric"]
        RELAY["Private LAN Relay Sensor (Outbound HTTPS + HMAC-SHA256)"]
        VLANS["13 ERTechLab VLANs (0, 2, 10, 11, 20, 30, 40, 50, 60, 70, 71, 80, 90)"]
        DNS["Pi-hole v6 · Technitium · AdGuard Home · NextDNS · AegisDNS"]
    end

    WIN & MAC & LNX & CNT -- "Enroll / Heartbeat / MDM Poll" --> API
    WIN & MAC & LNX & CNT -- "Threats / Canaries / Telemetry" --> IDS
    RELAY -- "Outbound Poll + HMAC Signed Results" --> API
    RELAY --> VLANS
    IDS --> WS --> UI
    FEED --> DNS
    API --> DNS
    AI1 -- "QA-Gated Patches + Rollback" --> API
    AI2 -- "CVE Correlation + Public C2 Block" --> IDS
    WEB -. "SHA-256 Verified Bundles" .-> FLEET
```

---

## Benchmarks & Defense Telemetry

<div align="center">
  <img src="docs/assets/suite-comparison-graphs.png" alt="8-Axis Defense Capability Radar & Engineering Scorecard" width="100%" />
</div>

<br/>

<div align="center">
  <img src="docs/assets/ransomware-vlan-telemetry.png" alt="7-Layer Anti-Ransomware Shield, 13-VLAN Matrix & WebShield Pipeline" width="100%" />
</div>

### Feature Comparison Matrix

| Capability | ERTech AegisShield | Bitdefender / GZ | Norton 360 | Malwarebytes | McAfee+ | Win Security | ClamAV | Fortinet |
| :--- | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: |
| **Multi-Engine AV + YARA + ClamAV** | `Built-In` | Yes | Yes | Partial | Yes | Defender | ClamAV | AV |
| **GravityZone-Style MDM Add/Remove** | `Built-In` | Paid Tier | No | Enterprise | No | Intune | No | EMS |
| **7-Layer Anti-Ransomware + Vault** | `Built-In` | Yes | Partial | Yes | Partial | CFA | No | EDR |
| **Pi-hole / Multi-DNS + Safe Unblock** | `Built-In` | No | No | No | No | No | No | FortiGuard |
| **Built-In IDS + Suricata + Playbooks** | `Built-In` | No | Basic | No | No | No | No | FortiGate |
| **NAT-Safe Relay + 13-VLAN Scanner** | `Built-In` | Add-on | No | No | No | No | No | Analyzer |
| **Autonomous AI Hardening / QA / CVE** | `Built-In` | No | No | No | No | No | No | Partial |
| **Zero Upsells / Scareware / Popups** | `Zero` | Moderate | High | High | Very High | Clean | Clean | Clean |
| **Cloud SaaS + 100% Self-Hosted** | `Both` | Cloud | Cloud | Cloud | Cloud | Local | Local | Appliance |

---

## How Everything Works (Interactive Diagrams)

### 1. AegisRansomShield — 7-Layer Kill-Chain Interception

Every layer intercepts ransomware **independently** so no single bypass can encrypt or take over a protected host. OS-critical processes (`lsass.exe`, `explorer.exe`, `systemd`, etc.) are strictly allowlisted.

```mermaid
flowchart LR
    ATK["Ransomware Attempt"] --> L1["L1: Canary Grid (!000_ / zzzz_)"]
    L1 --> L2["L2: Velocity & Entropy Burst Guard"]
    L2 --> L3["L3: Sabotage Kill-Switch (vssadmin/wbadmin)"]
    L3 --> L4["L4: Windows CFA + 6 Official ASR GUIDs"]
    L4 --> L6["L6: SMB/RDP Worm Breaker (SID 9001008)"]
    L6 --> L7["L7: Auto-Isolate Firewall Tunnel"]
    L7 --> L5["L5: AES-256-GCM Snapshot Recovery (100% SHA-256)"]
    L5 --> SAFE["Endpoint Clean & Files Restored"]
```

### 2. AegisWebShield — Threat Scraping & Scrape-Immune Safe Unblocking

Sites marked **Safe (Unblock)** are permanently protected from being re-blocked by future internet threat-feed scrapes, automatically omitted from all 4 feed formats, and pushed as exact allowlist overrides to every connected DNS server.

```mermaid
sequenceDiagram
    participant Feeds as 5 Live Threat Feeds
    participant Shield as AegisWebShield
    participant DB as SQLite Safe Overrides
    participant Admin as SOC Admin
    participant DNS as Pi-hole v6 / Multi-DNS

    Feeds->>Shield: Periodic scrape (URLhaus, Phishing Army, OpenPhish, Dandelion, NoCoin)
    Shield->>DB: Check permanent 'allowed' Safe Overrides
    DB-->>Shield: Exclude protected & admin-approved domains
    Shield->>DNS: Serve updated blocklist.txt / hosts.txt / adblock.txt / rpz.zone
    Admin->>Shield: Click "Unblock (Safe)" on example.com
    Shield->>DB: Persist status='allowed' (immune to future scrapes)
    Shield->>DNS: Push exact allowlist override (Pi-hole v6 / Technitium / AdGuard / NextDNS)
```

### 3. NAT-Traversing Private LAN Relay Sensor (Zero Open Inbound Ports)

```mermaid
sequenceDiagram
    participant SOC as SOC Console (SaaS / Self-Host)
    participant Relay as Private LAN Relay Sensor
    participant LAN as Internal VLANs (RFC1918 Only)

    Relay->>SOC: Outbound HTTPS Poll (Relay Secret)
    SOC-->>Relay: Pending Scan Job (CIDR + Profile)
    Relay->>LAN: Bounded-Concurrency Port, Banner & TLS Sweep
    LAN-->>Relay: Discovered Hosts, Ports & Risk Findings
    Relay->>SOC: POST Results + HMAC-SHA256 Signature
    SOC->>SOC: Verify HMAC (401 on tamper) & Update Topology
    SOC-->>SOC: Stream Progress via WebSocket Activity Console
```

### 4. Autonomous AI Teams — Continuous Hardening, QA & CVE Patching

```mermaid
flowchart LR
    subgraph T1["Team 1: Hardening & QA (every 15 min)"]
        A1["Sentinel-Auditor (AST + Runtime Scan)"] --> A2["Forge-QA (Automated pytest + Ollama Diagnosis)"]
        A2 --> A3["PatchSmith-Releaser (Backup + QA Gate + Atomic Rollback)"]
    end

    subgraph T2["Team 2: Live Threat Intel (every 30 min)"]
        B1["CISA KEV Scraper"] --> B4["Asset & Endpoint Correlator"]
        B2["OSV.dev Dependency Scan"] --> B4
        B3["Abuse.ch Feodo C2 Feed"] --> B4
        B4 --> B5["Public-IP Guardrail Blocklist (Never RFC1918 / DNS Roots)"]
    end

    A3 --> REL["Semantic Versioned Release + Fleet Rollout"]
    B5 --> IDS["Central IDS & Signature Bundle"]
```

---

## Easy MDM Add & Remove Host Workflow

- **Add Host / Workstation (1-Click):** Open **Endpoints & MDM** → click **`+ Add Host / Workstation`** → a short-lived enrollment token is auto-generated → pick any OS tab (**Windows, macOS, Linux, FreeBSD, Docker, K3s/K8s, Android, iOS**) → copy the command or download the script.
- **Remove Host (2 Safe Modes):**
  - **`Remove`** (`DELETE /api/endpoints/{id}?mode=remove`) — detaches historical threat/quarantine/snapshot records and immediately removes the host from the fleet.
  - **`Remote Uninstall & Remove`** (`DELETE /api/endpoints/{id}?mode=uninstall`) — queues the allowlisted `self_uninstall` MDM action; the agent lifts isolation firewall rules, unregisters its Scheduled Task / `systemd` / `launchd` service, deletes local config, exits cleanly (zero popups via `run_hidden`), and the server auto-removes the endpoint upon completion.
- **Help & About Dropdown:** Click **`Help ▾`** in the top bar (or press `Ctrl+K`) to view live **Version `v3.4.0`**, **Release Date `2026-12-30`**, Wiki, OpenAPI Docs, and GitHub Releases.

---

## All-OS 1-Click Install & Clean Uninstall Matrix

Every installer downloads `bundle.zip` and **verifies its SHA-256 hash before extracting**. All versioned scripts and zips are mirrored on **[GitHub Releases `v3.4.0`](https://github.com/digdast/ertech-aegisshield/releases/tag/v3.4.0)** and **[security.ertechlab.com/#install](https://security.ertechlab.com/#install)**.

| Platform | 1-Click Install Command | Clean Uninstall Command |
| :--- | :--- | :--- |
| **Windows 10/11/Server** | `irm "https://security.ertechlab.com/api/installers/windows.ps1?token=TOKEN" \| iex` | `irm "https://security.ertechlab.com/api/installers/uninstall-windows.ps1" \| iex` |
| **macOS** *(Intel & Apple Silicon)* | `curl -fsSL "https://security.ertechlab.com/api/installers/macos.sh?token=TOKEN" \| bash` | `curl -fsSL "https://security.ertechlab.com/api/installers/uninstall-macos.sh" \| bash` |
| **Linux** *(`systemd`)* | `curl -fsSL "https://security.ertechlab.com/api/installers/linux.sh?token=TOKEN" \| bash` | `curl -fsSL "https://security.ertechlab.com/api/installers/uninstall-linux.sh" \| sudo bash` |
| **Universal Auto-Detect** | `curl -fsSL "https://security.ertechlab.com/api/installers/install.sh?token=TOKEN" \| sh` | Platform script above |
| **FreeBSD / OPNsense** | `fetch -o - "https://security.ertechlab.com/api/installers/freebsd.sh?token=TOKEN" \| sh` | `service aegisshield stop && rm -rf /usr/local/ertech-aegisshield` |
| **Docker Agent** | `curl -fsSL "https://security.ertechlab.com/api/installers/docker-agent.sh?token=TOKEN" \| bash` | `docker rm -f ertech-aegis-agent && docker volume rm aegis_agent_data` |
| **Kubernetes / K3s** | `kubectl apply -f "https://security.ertechlab.com/api/installers/k8s-daemonset.yaml?token=TOKEN"` | `kubectl delete daemonset ertech-aegisshield-agent -n kube-system` |
| **Android (Termux ARM64)** | `curl -fsSL "https://security.ertechlab.com/api/installers/android.sh?token=TOKEN" \| sh` | `pkill -f aegis_agent.py; rm -rf ~/ertech-aegisshield` |
| **iOS / iPadOS MDM** | Download `ertech-aegisshield.mobileconfig` | Settings → VPN & Device Management |

---

## Build From Source & Reproducible Releases

Full step-by-step instructions for every OS, Docker Compose, and standalone PyInstaller binaries live in **[docs/BUILD_FROM_SOURCE.md](docs/BUILD_FROM_SOURCE.md)**.

```bash
# 1. Clone & install
git clone https://github.com/digdast/ertech-aegisshield.git
cd ertech-aegisshield
python -m venv .venv
# Windows: .venv\Scripts\activate   |   Linux/macOS: source .venv/bin/activate
pip install -r requirements.txt

# 2. Run SOC Control Plane (http://127.0.0.1:8448)
uvicorn server.main:app --host 0.0.0.0 --port 8448

# 3. Generate reproducible all-OS release bundle + SHA256SUMS.txt
python scripts/build_release.py --server-url https://security.ertechlab.com

# 4. Run full verification suite (incl. Windows zero-popup AST audit)
AEGIS_AI_SCHEDULER_ENABLED=false python -m pytest -v

# 5. Optional: compile standalone single-file Windows agent binary
pip install pyinstaller
pyinstaller --onefile --noconsole --name aegis-agent agent/aegis_agent.py
```

---

## Version History & Changelog

GitHub's sidebar only previews the **Latest** release (`v3.10.0`) by default — **all 16 versions** with full release notes and Git tags are available under **[GitHub Releases](https://github.com/digdast/ertech-aegisshield/releases)** and **[CHANGELOG.md](CHANGELOG.md)**:

| Version | Date | Highlights |
| :--- | :---: | :--- |
| **[`v3.10.0`](https://github.com/digdast/ertech-aegisshield/releases/tag/v3.10.0)** *(Latest)* | 2027-01-01 | **`AegisFixer`** fix-first zero-spam emailer + **1-click `"Fix This Issue"` & Mute 24h email buttons**, Software Catalog 3-layer OS guard (Fail2Ban/Windows fix), and **`SECDAST`** autonomous developer agent logging to GitHub |
| **[`v3.9.1`](https://github.com/digdast/ertech-aegisshield/releases/tag/v3.9.1)** | 2026-12-31 | Authorized Bitcoin & crypto miner allowlist (`unMineable`, `srbminer-multi`, `xmrig`, `cgminer`, `bitcoind`, pool domains & `.dag`/`.blk`/`.dat` entropy) across all 5 defense layers with zero ransomware regression |
| **[`v3.9.0`](https://github.com/digdast/ertech-aegisshield/releases/tag/v3.9.0)** | 2026-12-31 | Executive SOC UI redesign (Light & Dark), single brand lockup, monochrome SVG nav icons, 6+ live interactive retina Canvas/SVG analytics charts (`/api/analytics/charts`) |
| **[`v3.8.0`](https://github.com/digdast/ertech-aegisshield/releases/tag/v3.8.0)** | 2026-12-31 | Autonomous `SECOPS` & `SECADMIN` AI agents, 1-click Drive Fabric to 100%, before/after diff audit with lossless rollback & `/learn` Knowledge Brain (20 lessons) |
| **[`v3.7.0`](https://github.com/digdast/ertech-aegisshield/releases/tag/v3.7.0)** | 2026-12-31 | Cloudflare Edge + L7 app WAF hardening, brute-force lockout, LXC 9003 `nftables` + SSH lockdown & live critical email alerts via Cloudflare Worker |
| **[`v3.6.0`](https://github.com/digdast/ertech-aegisshield/releases/tag/v3.6.0)** | 2026-12-31 | Autonomous Remediation Agent (`FixForge`), 17 per-OS script repo, Intune-class software deployment (20 apps) & live WebSocket unified log viewer |
| **[`v3.5.2`](https://github.com/digdast/ertech-aegisshield/releases/tag/v3.5.2)** | 2026-12-31 | Real-time endpoint offline staleness detection, 4s MDM polling with live progress streaming, 60× faster file scanning & persistent Windows Task startup |
| **[`v3.5.1`](https://github.com/digdast/ertech-aegisshield/releases/tag/v3.5.1)** | 2026-12-30 | Permanent `_rust` DLL crash guard (`AegisAEAD` stdlib fallback), clean-env Windows Setup Wizard & bundled VC++/`abi3t` DLLs |
| **[`v3.5.0`](https://github.com/digdast/ertech-aegisshield/releases/tag/v3.5.0)** | 2026-12-30 | Native OS MDM packaging (`.exe`, `.msi`, `.deb`, `.rpm`, `.pkg`), Byte quirky AI Security Guardian & standalone AegisShield brand crest |
| **[`v3.4.0`](https://github.com/digdast/ertech-aegisshield/releases/tag/v3.4.0)** | 2026-12-31 | Easy MDM host Add/Remove modal, remote self-uninstall, macOS uninstaller, All-OS Download Hub, Build From Source guide & GitHub CI/CD |
| **[`v3.3.0`](https://github.com/digdast/ertech-aegisshield/releases/tag/v3.3.0)** | 2026-12-30 | Universal instant hover descriptions, `Ctrl+K` Command Palette, 8s read cache & searchable 14-chapter Wiki (`/wiki`) |
| **[`v3.2.0`](https://github.com/digdast/ertech-aegisshield/releases/tag/v3.2.0)** | 2026-12-30 | **AegisWebShield** malicious website blocking & scrape-immune safe unblocking synced live with Pi-hole v6, Technitium, AdGuard & NextDNS |
| **[`v3.1.0`](https://github.com/digdast/ertech-aegisshield/releases/tag/v3.1.0)** | 2026-12-30 | **AegisRansomShield** 7-layer anti-ransomware defense (canary grid, entropy guard, sabotage kill-switch, CFA/ASR, AES-256-GCM snapshots, worm breaker) |
| **[`v3.0.0`](https://github.com/digdast/ertech-aegisshield/releases/tag/v3.0.0)** | 2026-12-30 | Live Activity & Work Console, 2 Autonomous AI Teams (Hardening/QA + CISA KEV/OSV/Abuse.ch CVE scrapers) & `security.ertechlab.com` prod launch |
| **[`v2.0.0`](https://github.com/digdast/ertech-aegisshield/releases/tag/v2.0.0)** | 2026-12-29 | Dual-mode Public Multi-Tenant SaaS + Self-Hosted Hub + NAT-traversing HMAC-SHA256 Private Network Relay Sensor |
| **[`v1.0.0`](https://github.com/digdast/ertech-aegisshield/releases/tag/v1.0.0)** | 2026-12-29 | Initial release: FastAPI SOC/MDM console, multi-engine AV/YARA/ClamAV scanner, AES-256-GCM vault, built-in IDS + Suricata & Cross-VLAN scanner |

---

## Technical Deep-Dives

<details>
<summary><strong>13 Pre-Seeded ERTechLab VLAN Profiles</strong></summary>

| Tag | Name | CIDR | Zone |
| :---: | :--- | :--- | :--- |
| `0` | Management | `192.168.0.0/24` | management |
| `2` | Core Switch | `192.168.2.0/24` | management |
| `10` | Trusted LAN | `192.168.10.0/24` | trusted |
| `11` | Workstations | `192.168.11.0/24` | trusted |
| `20` | Servers | `192.168.20.0/24` | trusted |
| `30` | Lab / Dev | `192.168.30.0/24` | lab |
| `40` | Storage | `192.168.40.0/24` | storage |
| `50` | Guest Wi-Fi | `192.168.50.0/24` | guest |
| `60` | AI Cluster | `192.168.60.0/24` | ai |
| `70` | Services | `192.168.70.0/24` | services |
| `71` | DMZ | `192.168.71.0/24` | dmz |
| `80` | IoT / Smart | `192.168.80.0/24` | iot |
| `90` | Cameras | `192.168.90.0/24` | cameras |

</details>

<details>
<summary><strong>8 Built-In Stateful IDS Detection Rules (SID 9001001–9001008)</strong></summary>

- `9001001` — TCP Port Scan Recon
- `9001002` — Authentication Brute-Force Flood
- `9001003` — ARP Spoofing / MAC Flip Detection
- `9001004` — Periodic C2 Beaconing
- `9001005` — Risky Backdoor / Exposed Service Port
- `9001006` — Cross-VLAN Lateral Movement Probe
- `9001007` — DNS Tunneling Anomaly
- `9001008` — Ransomware Lateral SMB/RDP Worm Propagation (`445, 3389, 135, 5985, 5986` → auto-isolate)

</details>

<details>
<summary><strong>5 Verified Live Malicious Website Threat Feeds</strong></summary>

1. **URLhaus Malware Mirror** (`hosts`)
2. **Phishing Army Extended** (`domains`)
3. **OpenPhish Live Feed** (`urls`)
4. **DandelionSprout Anti-Malware** (`hosts`)
5. **NoCoin Cryptominers** (`hosts`)

Subscribable endpoints: `/feeds/{org_slug}/blocklist.txt`, `/feeds/{org_slug}/hosts.txt`, `/feeds/{org_slug}/adblock.txt`, `/feeds/{org_slug}/rpz.zone`.

</details>

<details>
<summary><strong>Key REST API Endpoints</strong></summary>

- `GET /healthz` — Live status, `version`, and `release_date`
- `POST /api/auth/login` · `POST /api/auth/signup` · `GET /api/org/usage`
- `GET /api/endpoints` · `POST /api/endpoints/{id}/command` · `DELETE /api/endpoints/{id}?mode=remove|uninstall`
- `GET /api/installers/manifest` · `GET /api/installers/bundle.zip` · `GET /api/installers/selfhost.zip`
- `GET /api/installers/uninstall-windows.ps1` · `uninstall-macos.sh` · `uninstall-linux.sh`
- `POST /api/ransomware/simulate` · `POST /api/ransomware/harden-fleet`
- `POST /api/webshield/scrape` · `POST /api/webshield/domains/block` · `POST /api/webshield/domains/unblock` · `POST /api/webshield/dns/sync`
- `POST /api/vlans/scan` · `POST /api/ids/suricata/eve` · `GET /api/siem/export?fmt=cef|json`
- Full interactive OpenAPI reference: `https://security.ertechlab.com/api/docs`

</details>

---

<div align="center">

**Visual Assets Regenerated Deterministically:** `python scripts/generate_github_visuals.py`

Licensed under the **[MIT License](LICENSE)** · See **[CHANGELOG.md](CHANGELOG.md)** for full release history · Built by **ERTechLab**

</div>
