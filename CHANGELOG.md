# Changelog

All notable changes to **ERTech AegisShield** follow Semantic Versioning.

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
