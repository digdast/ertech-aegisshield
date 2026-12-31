# ERTech AegisShield

**Unified, Zero-Bloat Endpoint Security, GravityZone-Class MDM, 7-Layer Anti-Ransomware, Web/DNS Shield, Built-In IDS, Cross-VLAN Scanner & Autonomous AI Teams.**

- **Live Website & Downloads:** https://security.ertechlab.com/
- **GitHub Repository:** https://github.com/digdast/ertech-aegisshield
- **Versioned Releases & All-OS Installers:** https://github.com/digdast/ertech-aegisshield/releases
- **Build From Source Guide:** [docs/BUILD_FROM_SOURCE.md](docs/BUILD_FROM_SOURCE.md)
- **Changelog:** [CHANGELOG.md](CHANGELOG.md)

ERTech AegisShield combines the real-world strengths of **Bitdefender Total Security**, **Bitdefender GravityZone**, **Norton 360 Deluxe**, **Malwarebytes**, **McAfee+**, **Windows Security**, **ClamAV**, and **Fortinet** — without upsells, scareware, popup nags, or resource bloat.

## Key Capabilities (v3.4.0)

- **Easy MDM Host Add & Remove:** 1-click **+ Add Host / Workstation** wizard auto-generates tokens with OS tabs for Windows, macOS, Linux, FreeBSD/OPNsense, Docker, K3s/K8s, Android & iOS; **Remove** or **Remote Uninstall & Remove (`self_uninstall`)** cleanly tears down tasks/services, firewall rules, and local config before revoking the host.
- **All-OS Website + GitHub Releases Download Hub:** Direct installer downloads, SHA-256 checksums, clean uninstallers, and reproducible release bundles (`scripts/build_release.py`) published automatically via GitHub Actions.
- **7-Layer Anti-Ransomware Shield (`AegisRansomShield`):** Forward/reverse hidden canary grid, velocity/entropy guard, pre-encryption sabotage kill-switch (with OS allowlist), Windows CFA + 6 ASR rules, AES-256-GCM snapshots, SMB/RDP worm breaker (`SID 9001008`), and safe simulation drill.
- **Malicious Website & Multi-DNS Shield (`AegisWebShield`):** Scrapes 5 verified live feeds, publishes `blocklist.txt` / `hosts.txt` / `adblock.txt` / `rpz.zone`, syncs live with **Pi-hole v6**, **Technitium**, **AdGuard Home**, **NextDNS**, and **AegisDNS**, and provides permanent scrape-immune Safe Unblocking.
- **2 Autonomous AI Teams:** Team 1 (AST hardening audit, continuous `pytest` QA, QA-gated patching w/ atomic rollback, semantic versioning); Team 2 (live CISA KEV + OSV.dev + Abuse.ch Feodo C2 scrapers).
- **Zero-Popup Windows Architecture:** All `subprocess` calls pass `CREATE_NO_WINDOW` (enforced by AST test); Windows agent runs via `pythonw.exe` + hidden VBScript Scheduled Task.
- **Built-In IDS + Suricata EVE-JSON + Cross-VLAN Scanner + Private LAN Relay Sensors:** Pre-seeded with 13 VLAN profiles, RFC1918-bounded concurrency, NAT-traversing HMAC-SHA256 relays, and CEF/JSON SIEM export.
- **Always-Visible Activity Console, Fast Hover Tooltips, `Ctrl+K` Command Palette & 15-Chapter Wiki (`/wiki`).**

## Quick Install Matrix

| OS / Platform | Installer Script | Uninstaller |
| :--- | :--- | :--- |
| Windows 10/11/Server | `irm "https://security.ertechlab.com/api/installers/windows.ps1?token=TOKEN" \| iex` | `irm "https://security.ertechlab.com/api/installers/uninstall-windows.ps1" \| iex` |
| macOS (Intel / Apple Silicon) | `curl -fsSL "https://security.ertechlab.com/api/installers/macos.sh?token=TOKEN" \| bash` | `curl -fsSL "https://security.ertechlab.com/api/installers/uninstall-macos.sh" \| bash` |
| Linux (`systemd`) | `curl -fsSL "https://security.ertechlab.com/api/installers/linux.sh?token=TOKEN" \| bash` | `curl -fsSL "https://security.ertechlab.com/api/installers/uninstall-linux.sh" \| sudo bash` |
| FreeBSD / OPNsense | `fetch -o - "https://security.ertechlab.com/api/installers/freebsd.sh?token=TOKEN" \| sh` | `service aegisshield stop && rm -rf /usr/local/ertech-aegisshield` |
| Docker Agent | `curl -fsSL "https://security.ertechlab.com/api/installers/docker-agent.sh?token=TOKEN" \| bash` | `docker rm -f ertech-aegis-agent && docker volume rm aegis_agent_data` |
| Kubernetes / K3s | `kubectl apply -f "https://security.ertechlab.com/api/installers/k8s-daemonset.yaml?token=TOKEN"` | `kubectl delete daemonset ertech-aegisshield-agent -n kube-system` |
| Android (Termux) | `curl -fsSL "https://security.ertechlab.com/api/installers/android.sh?token=TOKEN" \| sh` | `pkill -f aegis_agent.py; rm -rf ~/ertech-aegisshield` |
| iOS / iPadOS | `/api/installers/apple.mobileconfig` | Settings → VPN & Device Management |

## Build From Source & Run Tests

See [docs/BUILD_FROM_SOURCE.md](docs/BUILD_FROM_SOURCE.md) for complete instructions on running from source, generating `dist/v3.4.0/` with `scripts/build_release.py`, and building standalone PyInstaller binaries.

```powershell
python -m venv .venv
.\.venv\Scripts\Activate.ps1
pip install -r requirements.txt
uvicorn server.main:app --host 0.0.0.0 --port 8448

# Build reproducible release assets:
python scripts/build_release.py --server-url https://security.ertechlab.com

# Run verification tests:
$env:AEGIS_AI_SCHEDULER_ENABLED='false'; python -m pytest -v
```

## License

MIT License — see [LICENSE](LICENSE).
