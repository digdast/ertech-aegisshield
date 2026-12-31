"""Deterministic release artifact builder for ERTech AegisShield.

Generates versioned agent bundles, self-host stack zip, all-OS installer & uninstaller
scripts, SHA256SUMS.txt, and RELEASE_NOTES.md into dist/v<APP_VERSION>/.
"""

from __future__ import annotations

import argparse
import asyncio
import hashlib
import json
import re
import sys
from pathlib import Path
from types import SimpleNamespace

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from server import config
from server.api import installer_routes


async def _collect_artifacts(server_url: str) -> dict[str, bytes]:
    prev_public = config.PUBLIC_URL
    config.PUBLIC_URL = server_url.rstrip("/")
    req = SimpleNamespace(base_url=server_url.rstrip("/") + "/")
    ver = config.APP_VERSION
    try:
        agent_zip, _, _ = installer_routes._build_agent_bundle()
        selfhost_zip, _ = installer_routes._build_selfhost_bundle()
        from scripts.build_packages import build_deb_bytes

        deb_bytes, _ = build_deb_bytes(ver)

        artifacts: dict[str, bytes] = {
            f"ertech-aegisshield-agent-v{ver}.zip": agent_zip,
            f"ertech-aegisshield-selfhost-v{ver}.zip": selfhost_zip,
            f"ertech-aegisshield-agent_{ver}_all.deb": deb_bytes,
            "install-windows.ps1": (await installer_routes.windows_installer(req, token="")).body,
            "install-linux.sh": (await installer_routes.linux_installer(req, token="")).body,
            "install-macos.sh": (await installer_routes.macos_installer(req, token="")).body,
            "install-freebsd.sh": (await installer_routes.freebsd_installer(req, token="")).body,
            "install-universal.sh": (await installer_routes.universal_installer(req, token="")).body,
            "install-docker-agent.sh": (await installer_routes.docker_agent_installer(req, token="")).body,
            "install-android.sh": (await installer_routes.android_termux_installer(req, token="")).body,
            "k8s-daemonset.yaml": (await installer_routes.k8s_daemonset_manifest(req, token="")).body,
            "ertech-aegisshield.mobileconfig": (await installer_routes.apple_mobileconfig(req, token="")).body,
            "relay-windows.ps1": (await installer_routes.relay_windows_installer(req, token="", site="HQ-LAN")).body,
            "relay-linux.sh": (await installer_routes.relay_linux_installer(req, token="", site="HQ-LAN")).body,
            "uninstall-windows.ps1": (await installer_routes.uninstall_windows_script()).body,
            "uninstall-linux.sh": (await installer_routes.uninstall_linux_script()).body,
            "uninstall-macos.sh": (await installer_routes.uninstall_macos_script()).body,
        }
        return artifacts
    finally:
        config.PUBLIC_URL = prev_public


def parse_all_changelog_sections() -> list[dict[str, str]]:
    """Parse all `## [version] - date` entries from CHANGELOG.md (newest first)."""
    cl_path = ROOT / "CHANGELOG.md"
    if not cl_path.exists():
        return []
    text = cl_path.read_text(encoding="utf-8")
    pattern = re.compile(r"^## \[([^\]]+)\]\s*-\s*([^\r\n]+)\r?\n", re.MULTILINE)
    matches = list(pattern.finditer(text))
    sections: list[dict[str, str]] = []
    for i, m in enumerate(matches):
        ver = m.group(1).strip()
        date = m.group(2).strip()
        start = m.end()
        end = matches[i + 1].start() if i + 1 < len(matches) else len(text)
        body = text[start:end].strip()
        sections.append({"version": ver, "date": date, "body": body})
    return sections


def extract_changelog_section(version: str) -> tuple[str, str]:
    """Return (release_date, markdown_changes) for the requested version from CHANGELOG.md."""
    clean = version.lstrip("v")
    for sec in parse_all_changelog_sections():
        if sec["version"].lstrip("v") == clean:
            return sec["date"], sec["body"]
    return config.APP_RELEASE_DATE, ""


def _render_release_notes(version: str, server_url: str, hashes: dict[str, str]) -> str:
    agent_zip_name = f"ertech-aegisshield-agent-v{version}.zip"
    agent_sha = hashes.get(agent_zip_name, "")
    rel_date, changes_md = extract_changelog_section(version)
    changes_block = (
        f"## What's Changed in v{version}\n\n{changes_md}\n\n"
        if changes_md
        else f"## What's Changed in v{version}\n\nSee [CHANGELOG.md](https://github.com/{config.GITHUB_REPO}/blob/main/CHANGELOG.md) for full details.\n\n"
    )
    return f"""# ERTech AegisShield v{version} ({rel_date})

{changes_block}---

- **Live Website & Download Hub:** {server_url}/#install
- **Full Changelog:** https://github.com/{config.GITHUB_REPO}/blob/main/CHANGELOG.md
- **All Releases:** https://github.com/{config.GITHUB_REPO}/releases
- **Build From Source Guide:** https://github.com/{config.GITHUB_REPO}/blob/main/docs/BUILD_FROM_SOURCE.md
- **Agent Bundle SHA-256 (`{agent_zip_name}`):** `{agent_sha}`

## Quick Install (All OSes)

- **Windows 10/11/Server (Zero-Popup):** `irm "{server_url}/api/installers/windows.ps1?token=YOUR_TOKEN" | iex`
- **macOS (`launchd`):** `curl -fsSL "{server_url}/api/installers/macos.sh?token=YOUR_TOKEN" | bash`
- **Linux (`systemd`):** `curl -fsSL "{server_url}/api/installers/linux.sh?token=YOUR_TOKEN" | bash`
- **Universal Auto-Detect:** `curl -fsSL "{server_url}/api/installers/install.sh?token=YOUR_TOKEN" | sh`
- **FreeBSD / OPNsense:** `fetch -o - "{server_url}/api/installers/freebsd.sh?token=YOUR_TOKEN" | sh`
- **Docker Agent:** `curl -fsSL "{server_url}/api/installers/docker-agent.sh?token=YOUR_TOKEN" | bash`
- **Kubernetes / K3s DaemonSet:** `kubectl apply -f "{server_url}/api/installers/k8s-daemonset.yaml?token=YOUR_TOKEN"`
- **Android (Termux):** `curl -fsSL "{server_url}/api/installers/android.sh?token=YOUR_TOKEN" | sh`
- **iOS / iPadOS:** Download `ertech-aegisshield.mobileconfig`

## Clean Uninstallers

- **Windows:** `irm "{server_url}/api/installers/uninstall-windows.ps1" | iex`
- **macOS:** `curl -fsSL "{server_url}/api/installers/uninstall-macos.sh" | bash`
- **Linux:** `curl -fsSL "{server_url}/api/installers/uninstall-linux.sh" | sudo bash`
- **Remote MDM:** Open **Endpoints & MDM** → **Manage** → **Remote Uninstall & Remove**

## Verify Integrity

Download `SHA256SUMS.txt` alongside any artifact and run:

```bash
sha256sum -c SHA256SUMS.txt
```
"""


def build_release(server_url: str, out_dir: Path | None = None) -> dict[str, object]:
    version = config.APP_VERSION
    target = Path(out_dir) if out_dir else (ROOT / "dist" / f"v{version}")
    target.mkdir(parents=True, exist_ok=True)

    artifacts = asyncio.run(_collect_artifacts(server_url))
    hashes: dict[str, str] = {}
    for name, raw in sorted(artifacts.items()):
        (target / name).write_bytes(raw)
        hashes[name] = hashlib.sha256(raw).hexdigest()

    sums_body = "\n".join(f"{digest}  {name}" for name, digest in sorted(hashes.items())) + "\n"
    (target / "SHA256SUMS.txt").write_text(sums_body, encoding="utf-8")

    notes_body = _render_release_notes(version, server_url.rstrip("/"), hashes)
    (target / "RELEASE_NOTES.md").write_text(notes_body, encoding="utf-8")

    return {
        "version": version,
        "out_dir": str(target),
        "file_count": len(artifacts) + 2,
        "hashes": hashes,
    }


def main() -> int:
    parser = argparse.ArgumentParser(description="Build reproducible ERTech AegisShield release artifacts")
    parser.add_argument("--server-url", default="https://security.ertechlab.com", help="Control-plane URL embedded in installer scripts")
    parser.add_argument("--out-dir", default="", help="Override output directory (default: dist/v<APP_VERSION>)")
    parser.add_argument("--json", action="store_true", help="Output summary as JSON")
    args = parser.parse_args()

    out = Path(args.out_dir) if args.out_dir else None
    summary = build_release(args.server_url, out_dir=out)
    if args.json:
        print(json.dumps(summary, indent=2))
    else:
        print(f"Built ERTech AegisShield v{summary['version']} release ({summary['file_count']} files) -> {summary['out_dir']}")
        for name, digest in sorted(summary["hashes"].items()):  # type: ignore[union-attr]
            print(f"  {digest[:16]}...  {name}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
