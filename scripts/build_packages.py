"""Native OS package builder for ERTech AegisShield MDM Agent.

Supports:
  - Pure-Python deterministic Debian/Ubuntu .deb builder (works on Windows/Linux/macOS)
  - Standalone Windows .exe agent & GUI/silent Setup Wizard via PyInstaller
  - Windows .msi builder via WiX v4/v5 (when `wix` CLI is installed)
"""

from __future__ import annotations

import argparse
import gzip
import hashlib
import io
import os
import shutil
import sys
import tarfile
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from server import config
from server.proc_utils import run_hidden

PACKAGES_DIR = ROOT / "dist" / "packages"


def _ar_member(name: str, data: bytes, mode: str = "100644") -> bytes:
    """Encode a single GNU/Debian `ar` archive member with strict 60-byte header."""
    ts = int(time.time())
    hdr = f"{name:<16}{ts:<12}{0:<6}{0:<6}{mode:<8}{len(data):<10}`\n".encode("ascii")
    assert len(hdr) == 60
    pad = b"\n" if len(data) % 2 == 1 else b""
    return hdr + data + pad


def _add_tar_bytes(tf: tarfile.TarFile, arcname: str, data: bytes, mode: int = 0o644) -> None:
    info = tarfile.TarInfo(name=arcname)
    info.size = len(data)
    info.mode = mode
    info.mtime = 1767052800  # deterministic timestamp
    info.uid = 0
    info.gid = 0
    info.uname = "root"
    info.gname = "root"
    tf.addfile(info, io.BytesIO(data))


def _gzip_bytes(raw: bytes) -> bytes:
    buf = io.BytesIO()
    with gzip.GzipFile(filename="", mode="wb", fileobj=buf, mtime=0) as gz:
        gz.write(raw)
    return buf.getvalue()


def build_deb_bytes(version: str | None = None) -> tuple[bytes, str]:
    """Build a spec-compliant Debian/Ubuntu .deb package purely in Python."""
    ver = version or config.APP_VERSION
    control_text = (
        f"Package: ertech-aegisshield-agent\n"
        f"Version: {ver}\n"
        f"Section: net\n"
        f"Priority: optional\n"
        f"Architecture: all\n"
        f"Depends: python3, python3-pip\n"
        f"Maintainer: ERTechLab <admin@ertechlab.com>\n"
        f"Homepage: https://security.ertechlab.com\n"
        f"Description: ERTech AegisShield Cross-Platform Security & MDM Agent\n"
        f" Unified endpoint AV/EDR, 7-layer anti-ransomware, canary grid, AES-256-GCM\n"
        f" quarantine vault, firewall enforcement, and GravityZone-class MDM agent.\n"
    )
    postinst = (
        "#!/bin/sh\nset -e\n"
        "mkdir -p /opt/ertech-aegisshield/data\n"
        "python3 -m pip install --quiet --break-system-packages httpx psutil cryptography 2>/dev/null || true\n"
        'if [ -n "${AEGIS_SERVER:-}" ] && [ -n "${AEGIS_TOKEN:-}" ]; then\n'
        '  python3 /opt/ertech-aegisshield/agent/aegis_agent.py --enroll "$AEGIS_TOKEN" --server "$AEGIS_SERVER" --data-dir /opt/ertech-aegisshield/data --once || true\n'
        "fi\n"
        "if command -v systemctl >/dev/null 2>&1; then\n"
        "  systemctl daemon-reload || true\n"
        "  systemctl enable ertech-aegisshield.service || true\n"
        "  if [ -f /opt/ertech-aegisshield/data/agent_config.json ]; then systemctl restart ertech-aegisshield.service || true; fi\n"
        "fi\nexit 0\n"
    )
    prerm = (
        "#!/bin/sh\nset -e\n"
        "if command -v systemctl >/dev/null 2>&1; then\n"
        "  systemctl disable --now ertech-aegisshield.service 2>/dev/null || true\n"
        "fi\n"
        "if command -v iptables >/dev/null 2>&1; then\n"
        "  iptables -D OUTPUT -j AEGIS_ISOLATE 2>/dev/null || true\n"
        "  iptables -F AEGIS_ISOLATE 2>/dev/null || true\n"
        "  iptables -X AEGIS_ISOLATE 2>/dev/null || true\n"
        "fi\nexit 0\n"
    )
    postrm = (
        "#!/bin/sh\nset -e\n"
        'if [ "$1" = "purge" ]; then rm -rf /opt/ertech-aegisshield; fi\n'
        "if command -v systemctl >/dev/null 2>&1; then systemctl daemon-reload || true; fi\n"
        "exit 0\n"
    )

    ctl_buf = io.BytesIO()
    with tarfile.open(fileobj=ctl_buf, mode="w") as tf:
        _add_tar_bytes(tf, "./control", control_text.encode("utf-8"), 0o644)
        _add_tar_bytes(tf, "./postinst", postinst.encode("utf-8"), 0o755)
        _add_tar_bytes(tf, "./prerm", prerm.encode("utf-8"), 0o755)
        _add_tar_bytes(tf, "./postrm", postrm.encode("utf-8"), 0o755)
    control_tgz = _gzip_bytes(ctl_buf.getvalue())

    launcher = "#!/bin/sh\nexec /usr/bin/python3 /opt/ertech-aegisshield/agent/aegis_agent.py \"$@\"\n"
    systemd_unit = (
        "[Unit]\n"
        "Description=ERTech AegisShield Endpoint Agent\n"
        "After=network-online.target\n"
        "Wants=network-online.target\n\n"
        "[Service]\n"
        "Type=simple\n"
        "ExecStart=/usr/bin/python3 /opt/ertech-aegisshield/agent/aegis_agent.py --run --data-dir /opt/ertech-aegisshield/data\n"
        "Restart=always\nRestartSec=10\n"
        "NoNewPrivileges=true\nProtectSystem=strict\n"
        "ReadWritePaths=/opt/ertech-aegisshield/data\n\n"
        "[Install]\nWantedBy=multi-user.target\n"
    )

    data_buf = io.BytesIO()
    with tarfile.open(fileobj=data_buf, mode="w") as tf:
        for py in sorted(config.AGENT_DIR.glob("*.py")):
            _add_tar_bytes(tf, f"./opt/ertech-aegisshield/agent/{py.name}", py.read_bytes(), 0o644)
        if config.SIGNATURES_PATH.exists():
            _add_tar_bytes(tf, "./opt/ertech-aegisshield/signatures/default_rules.json", config.SIGNATURES_PATH.read_bytes(), 0o644)
        _add_tar_bytes(tf, "./usr/local/bin/aegis-agent", launcher.encode("utf-8"), 0o755)
        _add_tar_bytes(tf, "./etc/systemd/system/ertech-aegisshield.service", systemd_unit.encode("utf-8"), 0o644)
    data_tgz = _gzip_bytes(data_buf.getvalue())

    deb = (
        b"!<arch>\n"
        + _ar_member("debian-binary", b"2.0\n")
        + _ar_member("control.tar.gz", control_tgz)
        + _ar_member("data.tar.gz", data_tgz)
    )
    return deb, hashlib.sha256(deb).hexdigest()


def build_deb(out_dir: Path) -> Path:
    ver = config.APP_VERSION
    deb_bytes, sha = build_deb_bytes(ver)
    out_path = out_dir / f"ertech-aegisshield-agent_{ver}_all.deb"
    out_path.write_bytes(deb_bytes)
    print(f"BUILT_DEB: {out_path} ({len(deb_bytes):,} bytes, sha256={sha[:16]}...)")
    return out_path


def build_windows_exes(out_dir: Path) -> list[Path]:
    ver = config.APP_VERSION
    sep = ";" if os.name == "nt" else ":"
    icon = ROOT / "web" / "static" / "favicon.ico"
    work_dir = ROOT / "build" / "pyi"
    work_dir.mkdir(parents=True, exist_ok=True)
    built: list[Path] = []

    agent_name = f"aegis-agent-v{ver}-win64"
    cmd_agent = [
        sys.executable, "-m", "PyInstaller",
        "--noconfirm", "--clean", "--onefile", "--noconsole",
        "--paths", str(ROOT),
        "--name", agent_name,
        "--distpath", str(out_dir),
        "--workpath", str(work_dir / "agent"),
        "--specpath", str(work_dir),
        "--collect-submodules", "agent",
        "--collect-all", "cryptography",
        "--collect-submodules", "httpx",
        "--collect-submodules", "httpcore",
        "--collect-submodules", "certifi",
        "--hidden-import", "psutil",
        "--add-data", f"{config.SIGNATURES_PATH}{sep}signatures",
    ]
    if os.name == "nt":
        py_root = Path(sys.executable).parent
        for dll in (
            py_root / "python3.dll",
            py_root / "abi3t-compat" / "python3t.dll",
            py_root / "vcruntime140.dll",
            py_root / "vcruntime140_1.dll",
        ):
            if dll.exists():
                cmd_agent += ["--add-binary", f"{dll}{sep}."]
    if icon.exists():
        cmd_agent += ["--icon", str(icon)]
    cmd_agent.append(str(ROOT / "agent" / "aegis_agent.py"))

    print("[*] Building standalone Windows agent executable...")
    p1 = run_hidden(cmd_agent, cwd=str(ROOT), capture_output=True, text=True, timeout=300)
    if p1.returncode != 0:
        print(p1.stdout[-1000:])
        print(p1.stderr[-1500:])
        raise RuntimeError("PyInstaller agent build failed")
    agent_exe = out_dir / f"{agent_name}.exe"
    print(f"BUILT_EXE: {agent_exe} ({agent_exe.stat().st_size:,} bytes)")
    built.append(agent_exe)

    # Copy as stable name `aegis-agent.exe` inside work_dir for bundling into Setup Wizard
    staged_agent = work_dir / "aegis-agent.exe"
    shutil.copy2(agent_exe, staged_agent)

    setup_name = f"ERTechAegisShieldSetup-v{ver}-win64"
    cmd_setup = [
        sys.executable, "-m", "PyInstaller",
        "--noconfirm", "--clean", "--onefile", "--noconsole",
        "--paths", str(ROOT),
        "--name", setup_name,
        "--distpath", str(out_dir),
        "--workpath", str(work_dir / "setup"),
        "--specpath", str(work_dir),
        "--collect-submodules", "agent",
        "--add-binary", f"{staged_agent}{sep}.",
        "--add-data", f"{config.SIGNATURES_PATH}{sep}signatures",
    ]
    if icon.exists():
        cmd_setup += ["--icon", str(icon)]
    cmd_setup.append(str(ROOT / "agent" / "windows_installer_gui.py"))

    print("[*] Building Windows Setup Wizard (.exe) with bundled agent...")
    p2 = run_hidden(cmd_setup, cwd=str(ROOT), capture_output=True, text=True, timeout=300)
    if p2.returncode != 0:
        print(p2.stdout[-1000:])
        print(p2.stderr[-1500:])
        raise RuntimeError("PyInstaller setup build failed")
    setup_exe = out_dir / f"{setup_name}.exe"
    print(f"BUILT_SETUP_EXE: {setup_exe} ({setup_exe.stat().st_size:,} bytes)")
    built.append(setup_exe)
    return built


def build_windows_msi(out_dir: Path) -> Path | None:
    wix = shutil.which("wix")
    if not wix:
        print("[!] `wix` CLI not installed; skipping .msi build (run in CI or `dotnet tool install --global wix`).")
        return None
    ver = config.APP_VERSION
    agent_exe = out_dir / f"aegis-agent-v{ver}-win64.exe"
    if not agent_exe.exists():
        raise FileNotFoundError(f"Missing {agent_exe}; run --win-exe first.")
    msi_out = out_dir / f"ERTechAegisShield-v{ver}-win64.msi"
    wxs = ROOT / "packaging" / "windows" / "AegisShield.wxs"
    cmd = [
        wix, "build", str(wxs),
        "-d", f"Version={ver}",
        "-d", f"AgentExe={agent_exe}",
        "-d", f"RulesJson={config.SIGNATURES_PATH}",
        "-d", f"IconPath={ROOT / 'web' / 'static' / 'favicon.ico'}",
        "-o", str(msi_out),
    ]
    print("[*] Building enterprise Windows MSI via WiX...")
    p = run_hidden(cmd, cwd=str(ROOT), capture_output=True, text=True, timeout=180)
    if p.returncode != 0:
        print(p.stdout[-1000:])
        print(p.stderr[-1500:])
        raise RuntimeError("WiX MSI build failed")
    print(f"BUILT_MSI: {msi_out} ({msi_out.stat().st_size:,} bytes)")
    return msi_out


def main() -> int:
    parser = argparse.ArgumentParser(description="Build native OS packages for ERTech AegisShield")
    parser.add_argument("--out-dir", default=str(PACKAGES_DIR), help="Output directory")
    parser.add_argument("--deb", action="store_true", help="Build Debian/Ubuntu .deb")
    parser.add_argument("--win-exe", action="store_true", help="Build standalone Windows .exe agent & setup wizard")
    parser.add_argument("--win-msi", action="store_true", help="Build Windows .msi via WiX CLI")
    args = parser.parse_args()

    out_dir = Path(args.out_dir)
    out_dir.mkdir(parents=True, exist_ok=True)
    if not (args.deb or args.win_exe or args.win_msi):
        args.deb = True
    if args.deb:
        build_deb(out_dir)
    if args.win_exe:
        build_windows_exes(out_dir)
    if args.win_msi:
        build_windows_msi(out_dir)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
