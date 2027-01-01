# Changelog

All notable changes to **ERTech AegisShield** follow Semantic Versioning.

## [3.10.0] - 2027-01-01
### Added & Fixed
- **Zero-Spam Email Engine + `AegisFixer` Auto-Fix-First Agent (`server/ai_teams/aegis_fixer.py`):**
  - Eliminated inbox alert spam by ignoring normal persistent HTTPS/Stratum ports (`443`, `3333`, etc.) in `c2_beacon` (`SID 9001004`), adding normalized dedupe keys (`\d+` & IPs collapsed), persistent SQLite cooldown (`1800s` default), hourly send caps (`max_per_hour = 4`), 1-click 24h mutes (`email_alert_mutes`), and local Windows dev-server duplicate suppression.
  - Added **`AegisFixer`** (`alert_mode = 'post_remediation'` default): automatically fixes active security issues FIRST (via `SECOPS`, `SECADMIN`, and `FixForge`), then sends **one** clean consolidated `"Security Issue(s) Fixed"` email — zero spam when nothing changed.
- **1-Click `"Fix This Issue"` & `"Mute 24h"` Email Buttons (`/alerts/remediate/{token}`, `/alerts/mute/{token}`):**
  - Every alert/resolution email includes a cryptographically random, single-use 24h action link (`email_action_tokens`, SHA-256 hashed) with a prefetch-safe confirmation card that dispatches the real remediation or rollback command without requiring login.
- **Software & Application Catalog OS Compatibility Guard (Fixed Fail2Ban on Windows):**
  - Added 3-layer OS enforcement across `agent/intune_ops.py` (pre-checks manager binary & OS before invoking subprocess — eliminates `[WinError 2]`), `POST /api/intune/deploy` (HTTP `400` with explicit OS requirement), and the Dashboard UI (OS badge, amber incompatibility banner, and disabled buttons when target host OS mismatches). Verified all 31 inline `dashboard.html` event handlers resolve cleanly.
- **`SECDAST` Autonomous Developer & Continuous Improvement Agent (`server/ai_teams/secdast_agent.py`):**
  - Learns from every AegisShield agent (`SECOPS`, `SECADMIN`, `AegisFixer`, `FixForge`, `Sentinel-AST`, `Forge-QA`, `ThreatIntel`), scrapes emerging advisories (GitHub Security Advisories API), validates & hot-reloads new live detection rules (`data/secdast_rules.json`), OS remediation scripts, and knowledge playbooks with 1-click rollback, and logs all upgrades to GitHub (`docs/SECDAST_IMPROVEMENTS.md`).

## [3.9.1] - 2026-12-31
### Fixed & Added
- **Authorized Bitcoin & Crypto Miner Allowlist (`agent/miner_allowlist.py`):**
  - Eliminated false-positive alerts on legitimate Bitcoin/crypto miners (including **unMineable / `srbminer-multi.exe`**, `xmrig`, `cgminer`, `bfgminer`, `t-rex`, `lolminer`, `nbminer`, `gminer`, `nicehash`, `bitcoind`, `bitcoin-qt`, `ckpool`, and policy `excluded_paths`).
  - Applied consistently across **all 5 defense layers**: behavioral process monitor (`MINER-STRATUM`), 7-layer ransomware entropy guard (`.dag`/`.blk`/`.dat`/`.ldb`/`.bin`/`.clbin`/`.ptx`/`.cubin`), YARA/entropy signature engine, endpoint `AegisAgent` scanner, server-side `POST /api/agent/threat` guard, and `web_shield` protected pool domains (`unmineable.com`, `nicehash.com`, `f2pool.com`, `ckpool.org`, `ocean.xyz`, `braiins.com`, etc.).
  - **Zero ransomware/malware regression:** Real ransomware (`vssadmin delete shadows`, canary tampering, ransom notes, `.lockbit` bursts) and real malware (EICAR, webshells, reverse shells, Mimikatz, ClamAV) continue to trigger and contain at 100%.

## [3.9.0] - 2026-12-31
### Redesigned & Added
- **Executive Enterprise SOC UI Redesign (Dark & Light Mode):**
  - Fixed the duplicate sidebar brand icon eyesore — replaced with a single crisp unified lockup (`aegisshield-icon.png` + clean HTML typographic wordmark `AEGISSHIELD` / `ERTechLab · v3.9.0`).
  - Replaced all uneven sidebar & topbar emojis with uniform **16px monochrome Lucide-style inline SVG icons**.
  - Elevated both **Light Mode** (`#f4f6fa` canvas, pure `#ffffff` elevated cards, crisp `#e2e8f0` hairlines, high-contrast semantic tokens) and **Dark Mode** (`#060a14` obsidian slate, crisp borders, subtle emerald/cyan accents).
  - Upgraded the **Overview Command Center** with an executive Protection Fabric Hero card, 1-click Posture actions, streamlined topbar with live `Protected` status pill and wide `Search or jump... Ctrl+K` trigger, and KPI cards featuring icon badges & inline SVG sparklines.
  - Replaced hardcoded dark-mode inline text colors (`#86efac`, `#fcd34d`, `#fca5a5`) with theme-aware CSS variables (`var(--accent-text)`, `var(--warn-text)`, `var(--danger-text)`).
- **6+ Live Real-Data Interactive Analytics Charts (`GET /api/analytics/charts` + `web/static/js/charts.js`):**
  - Zero-dependency retina Canvas & inline SVG chart engine (100% CSP-compliant, offline-safe, auto re-themes on Dark/Light toggle via `aegis-theme-change` event).
  - **24h Security Activity & Defense Timeline** (smooth spline multi-series area chart with hover crosshair, floating tooltips & clickable legend filters).
  - **7-Pillar Defense Fabric Radar Chart** (live scores vs. 100% enterprise target across Endpoint AV, Ransomware, Edge & WAF, Network IDS, VLAN Guard, Intune MDM, and Patching).
  - **Severity Breakdown Donut Chart** (Critical / High / Medium / Low / Mitigated ring with interactive legend).
  - **Protection Modules & Hardening Horizontal Bars** (tabular readiness progress bars).
  - **Managed Fleet OS Mix & Live Resource Telemetry Card** (CPU / RAM / Disk averages & status counters).
  - **Cross-VLAN Exposure & Risk Grouped Bar Chart** (hosts, open ports & flagged risks across VLANs with hover tooltips).

## [3.8.0] - 2026-12-31
### Added
- **Autonomous `SECOPS` & `SECADMIN` AI Agents (`view-secagents`):**
  - **`SECOPS` Agent:** Hunts threats, enables disabled IDS rules & SOAR playbooks, auto-blocks external attacker IPs, triages/remediates active threats, acknowledges reviewed IDS alerts, and logs operational recommendations.
  - **`SECADMIN` Agent:** Hardens policies, closes open CVEs with compensating-control rationale, brings endpoint posture baselines to 100%, ensures critical email alerts remain active, and generates DevSecOps recommendations.
  - **1-Click Drive to 100% Protection Fabric** (`POST /api/secagents/drive-100`).
- **Full Before/After Action Audit & 1-Click Rollback:** Every `SECOPS`/`SECADMIN` action saves exact `before_state_json`, `after_state_json`, and `fabric_score_before → fabric_score_after` in `sec_agent_actions` with single-action and full-run lossless rollback.
- **`/learn` Deep Security Knowledge Brain (`agent_knowledge`):** Pre-seeded **20 mastery lessons** across `secops`, `secadmin`, `devsecops`, `antivirus`, `malware`, `ransomware`, `network_ids`, `web_waf`, `endpoint_mdm`, and `forensics_rollback`, plus live `/learn` ingestion (`POST /api/secagents/learn`) via local Ollama + fallback synthesis.

## [3.7.0] - 2026-12-31
### Security & Added
- **Multi-Layer Cloudflare Edge & WAF Hardening:** Enabled TLS 1.2+ minimum, HSTS (1 yr + subdomains + nosniff), Always-Use-HTTPS, Bot Fight Mode, upgraded `drumnrace.com` Flexible→Full SSL, `ertechhome.com` security level to High, and deployed custom WAF rules blocking sensitive probes (`/.env`, `/.git`, `/wp-login.php`, `/phpmyadmin`), SQLi/XSS/Log4Shell URIs, and recon scanners (`sqlmap`, `nikto`, `nmap`, `nuclei`, etc.) across all 4 domains.
- **App-Layer L7 WAF & Brute-Force Lockout:** Added `CF-Connecting-IP` resolution, active `blocked_ips` middleware (protects split-DNS LAN traffic too), L7 anti-scanner probe blocking, 5-attempt login lockout + auto-IP ban (`BruteForceGuard`), HSTS/COOP/CORP headers, and production OpenAPI hiding (`AEGIS_HIDE_DOCS=true`).
- **Critical Email Alerting (`efrain.acetech@gmail.com`):** Deployed authenticated Cloudflare Worker Email Relay (`aegis-alert-mailer`) + SMTP STARTTLS/SSL engine (`server/notifications/email_alerts.py`), `/api/alerts/email/*` + `/api/hardening/status`, live dashboard Settings panel & Overview Hardening strip, and automatic non-blocking alerts on brute-force lockouts, critical/high IDS events, endpoint threats, and emergency ransomware isolation.
- **LXC 9003 Host Lockdown:** Applied key-only SSH hardening (`99-aegis-hardening.conf`) and persistent `nftables` default-drop inbound firewall restricting management ports to RFC1918/LAN.

## [3.6.0] - 2026-12-31
### Added
- **Autonomous Remediation Agent (`FixForge-Remediation`, AI Team 3):** Continuously audits endpoints, threats, IDS alerts, and CVEs, recommends prioritized OS-specific fixes, generates SHA-256 verified remediation scripts (`.ps1` / `.sh`), dispatches auto-safe fixes, and verifies closure (`status='fixed'`, `verified_at`).
- **Remediation Hub & OS Script Repository (`view-remediations`):** Pre-seeded with **17 real per-OS scripts** across Windows, Linux, macOS, and FreeBSD, plus custom CRUD, AI script generation (Ollama + safe deterministic fallback), preview/edit/deploy modal, and Overview **Security Recommendations & Auto-Fix** panel.
- **Intune-Class MDM & Software Deployment (`view-software`):** Pre-seeded **20-app cross-OS catalog** (`winget`, `apt`, `brew`, `dnf`, HTTPS MSI), silent install/uninstall with strict package-ref injection guards, live **Installed Apps Inventory**, **BitLocker/Defender/Firewall/ASR/CFA Compliance Scorecard**, and **OS Updates Check/Upgrade**.
- **Live Unified System & Event Logs (`view-logs`):** Real-time WebSocket-streaming log viewer merging MDM, remediations, software deployments, Intune checks, threats, IDS alerts, audit logs, and live activity progress with category/level/search filtering and JSON/TXT export.

## [3.5.2] - 2026-12-31
### Fixed & Improved
- **Real-Time Endpoint Online/Offline Detection:** Added `ENDPOINT_OFFLINE_SEC` (90s) heartbeat staleness checks (`_enrich_endpoint_liveness`) across `/api/endpoints`, `/api/endpoints/{id}`, and `/api/overview` so disconnected endpoints accurately display `offline` instead of stale `online`/`at_risk`.
- **Fast 4-Second MDM Polling & Live Progress Streaming:** Upgraded `AegisAgent.run_daemon()` to poll MDM commands every **4 seconds** (heartbeats every 30s) and added `POST /api/agent/commands/{cmd_id}/progress` so the **Live Activity & Work Console** streams real scan percentages step-by-step.
- **High-Speed Real File Scanning (140s → <2s):** Upgraded `scan_paths_detailed()` to compute SHA-256 hashes on all files up to 10 MB while skipping slow regex backtracking across large binary archives/images/PDFs and honoring rule `file_types`.
- **Rich MDM Drawer & Queue Controls:** Auto-opens Live Activity Console on command dispatch, auto-refreshes via WebSocket `command_result`/`mdm_command`/`endpoint_heartbeat`, shows offline warning banners with 1-click Re-Enroll & Clear Pending (`DELETE /api/endpoints/{id}/commands/pending`), and displays human-readable result summaries + collapsible raw JSON.
- **Persistent Windows Scheduled Task Startup:** `windows_installer_gui.py` now starts installed agents via `Start-ScheduledTask` (surviving installer/console teardown), and `windows_security.py` resolves full `powershell.exe` path with clear `permission_limited` elevation hints.

## [3.5.1] - 2026-12-30
### Fixed
- **Permanent `_rust` DLL Crash Guard (`agent/crypto_compat.py`):** Added `AegisAEAD` wrapper using hardware-accelerated `AESGCM` when available with a transparent stdlib Encrypt-then-MAC (`SHA-256-CTR` + `HMAC-SHA256`) fallback so Windows `.exe` agents can never crash with `ImportError: DLL load failed while importing _rust`.
- **Clean-Env Windows Setup Wizard:** Resolved full `powershell.exe` path, added `HKCU\...\Run` autostart fallback if Scheduled Task registration is unavailable, and bundled `python3.dll`, `abi3t-compat/python3t.dll`, `vcruntime140.dll`, and `vcruntime140_1.dll` in `scripts/build_packages.py`.
- **Fresh Installer Downloads:** Added `Cache-Control: no-store` on all native package download routes.
- **GitHub Actions RPM Build:** Added `--define "_topdir $HOME/rpmbuild"` to `rpmbuild -bb`.

## [3.5.0] - 2026-12-30
### Added
- **Native OS MDM Packaging (`.exe`, `.msi`, `.deb`, `.rpm`, `.pkg`):**
  - Standalone Windows agent binary (`aegis-agent-v3.5.0-win64.exe`) and dark-obsidian Setup Wizard (`ERTechAegisShieldSetup-v3.5.0-win64.exe`) supporting both GUI install and silent MDM flags (`/S /SERVER=... /TOKEN=...` and `/UNINSTALL`), built with PyInstaller and zero console popups.
  - WiX v4/v5 Windows Enterprise MSI manifest (`packaging/windows/AegisShield.wxs`) with `SERVERURL` / `ENROLLTOKEN` properties for GPO & Intune deployment.
  - Pure-Python deterministic Debian/Ubuntu `.deb` builder (`scripts/build_packages.py --deb` + live `/api/installers/aegisshield-agent.deb`).
  - RHEL/Rocky/Fedora RPM spec (`packaging/linux/ertech-aegisshield-agent.spec`) and macOS `.pkg` builder (`packaging/macos/build_pkg.sh`).
  - Upgraded `.github/workflows/ci-release.yml` to a **3-OS native build matrix** (`windows-latest`, `ubuntu-latest`, `macos-latest`) attaching every `.exe`, `.msi`, `.deb`, `.rpm`, `.pkg`, `.zip`, and script to GitHub Releases.
- **Byte — Quirky Viral AI Security Guardian:** Floating mascot popup with live org telemetry, Ollama LLM replies + built-in security brain fallback, and 1-click action chips (`Alt+A`).
- **Standalone AegisShield Brand Identity:** Custom viral merged security emblem (`aegisshield-icon.png`, `aegisshield-logo.svg`, PWA manifest, and multi-size `favicon.ico`).

## [3.4.0] - 2026-12-31
### Added
- **Easy MDM Host Add & Remove:** 1-click **+ Add Host / Workstation** modal in **Endpoints & MDM** with automatic token generation, OS tabs (Windows, macOS, Linux, FreeBSD/OPNsense, Docker, K3s, Android, iOS), direct script downloads, and clean uninstall commands.
- **Endpoint Removal & Remote Self-Uninstall:** `DELETE /api/endpoints/{ep_id}?mode=remove|uninstall`, `self_uninstall` allowlisted MDM action, safe SQLite `endpoints.status` migration allowing `'uninstalling'`, automatic cleanup on completion in `agent_routes.py`, and `perform_self_uninstall()` in `agent/aegis_agent.py` (using `run_hidden` with `CREATE_NO_WINDOW`).
- **macOS Clean Uninstaller:** `installers/uninstall_macos.sh` plus direct download routes `/api/installers/uninstall-windows.ps1`, `/api/installers/uninstall-linux.sh`, and `/api/installers/uninstall-macos.sh`.
- **Interactive Website All-OS Download Hub & Build From Source:** Upgraded `#install` with OS tabs, live SHA-256 display, GitHub Releases links, clean uninstallers, and a dedicated `#build-from-source` section on `landing.html`.
- **Documentation & Wiki:** Added `docs/BUILD_FROM_SOURCE.md`, `CHANGELOG.md`, `LICENSE` (MIT), and **Chapter 15** in `/wiki`.
- **Reproducible Release Tooling & GitHub CI/CD:** Added `scripts/build_release.py` and `.github/workflows/ci-release.yml` to run `pytest` on every push/PR and automatically attach all-OS installer bundles + `SHA256SUMS.txt` on `v*` tags.

## [3.3.0] - 2026-12-30
### Added
- Universal instant hover descriptions (`#aegis-tooltip`), `Ctrl+K` / `/` Command Palette, 8-second read cache, and complete 14-chapter searchable Wiki (`/wiki`).

## [3.2.0] - 2026-12-30
### Added
- **AegisWebShield** malicious website blocking & scrape-immune safe unblocking linked live to Pi-hole v6, Technitium, AdGuard Home, NextDNS, and AegisDNS with 5 verified live feeds and subscribable blocklist URLs.

## [3.1.0] - 2026-12-30
### Added
- **AegisRansomShield** 7-layer anti-ransomware protection (canary grid, velocity/entropy guard, pre-encryption sabotage kill-switch, CFA + 6 ASR GUIDs, AES-256-GCM snapshots, SMB/RDP worm breaker `SID 9001008`, safe simulation drill).

## [3.0.0] - 2026-12-30
### Added
- Live Activity & Work Console, 2 Autonomous AI Teams (Hardening/QA + CISA KEV/OSV/Abuse.ch CVE scrapers), all-OS universal installers, and live production deployment at `https://security.ertechlab.com`.

## [2.0.0] - 2026-12-29
### Added
- Dual-mode Public Commercial Multi-Tenant SaaS + Self-Hosted Distribution Hub + NAT-Traversing HMAC-SHA256 Private Network Relay Sensor.

## [1.0.0] - 2026-12-29
### Added
- Initial release of ERTech AegisShield: FastAPI SOC/MDM console, multi-engine AV/YARA/ClamAV scanner, AES-256-GCM quarantine vault, built-in IDS + Suricata EVE bridge, and Cross-VLAN scanner.
