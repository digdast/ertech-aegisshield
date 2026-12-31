"""ERTech AegisShield — Native Windows Setup Wizard & Silent MDM Installer (.exe).

Supports:
  - Interactive dark-obsidian Tkinter setup wizard (double-click)
  - Silent enterprise deployment:
      ERTechAegisShieldSetup.exe /S /SERVER=https://security.ertechlab.com /TOKEN=YOUR_TOKEN
      ERTechAegisShieldSetup.exe /UNINSTALL
"""

from __future__ import annotations

import os
import shutil
import sys
import threading
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from agent import __version__
from agent.proc_utils import popen_hidden, run_hidden

TASK_NAME = "ERTechAegisShieldAgent"
UNINSTALL_REG_KEY = r"Software\Microsoft\Windows\CurrentVersion\Uninstall\ERTechAegisShield"
DEFAULT_SERVER = "https://security.ertechlab.com"


def install_dir() -> Path:
    base = os.getenv("LOCALAPPDATA") or os.getenv("PROGRAMDATA") or str(Path.home())
    return Path(base) / "ERTech" / "AegisShield"


def _bundled_resource(rel: str) -> Path:
    meipass = getattr(sys, "_MEIPASS", "")
    if meipass:
        p = Path(meipass) / rel
        if p.exists():
            return p
    return ROOT / rel


def _powershell_exe() -> str:
    if os.name == "nt":
        sysroot = os.environ.get("SYSTEMROOT") or os.environ.get("WINDIR") or r"C:\Windows"
        full = Path(sysroot) / "System32" / "WindowsPowerShell" / "v1.0" / "powershell.exe"
        if full.exists():
            return str(full)
    return "powershell.exe"


def _register_run_key(exe_cmd: str, args: str) -> None:
    if os.name != "nt":
        return
    try:
        import winreg

        with winreg.CreateKey(winreg.HKEY_CURRENT_USER, r"Software\Microsoft\Windows\CurrentVersion\Run") as k:
            winreg.SetValueEx(k, TASK_NAME, 0, winreg.REG_SZ, f'"{exe_cmd}" {args}')
    except Exception:
        pass


def _remove_run_key() -> None:
    if os.name != "nt":
        return
    try:
        import winreg

        with winreg.OpenKey(winreg.HKEY_CURRENT_USER, r"Software\Microsoft\Windows\CurrentVersion\Run", 0, winreg.KEY_SET_VALUE) as k:
            winreg.DeleteValue(k, TASK_NAME)
    except Exception:
        pass


def _register_uninstall_entry(target_dir: Path, exe_path: Path) -> None:
    if os.name != "nt":
        return
    try:
        import winreg

        with winreg.CreateKey(winreg.HKEY_CURRENT_USER, UNINSTALL_REG_KEY) as k:
            winreg.SetValueEx(k, "DisplayName", 0, winreg.REG_SZ, f"ERTech AegisShield Agent v{__version__}")
            winreg.SetValueEx(k, "DisplayVersion", 0, winreg.REG_SZ, __version__)
            winreg.SetValueEx(k, "Publisher", 0, winreg.REG_SZ, "ERTechLab")
            winreg.SetValueEx(k, "InstallLocation", 0, winreg.REG_SZ, str(target_dir))
            winreg.SetValueEx(k, "DisplayIcon", 0, winreg.REG_SZ, str(exe_path))
            winreg.SetValueEx(k, "UninstallString", 0, winreg.REG_SZ, f'"{exe_path}" --uninstall')
            winreg.SetValueEx(k, "NoModify", 0, winreg.REG_DWORD, 1)
            winreg.SetValueEx(k, "NoRepair", 0, winreg.REG_DWORD, 1)
    except Exception:
        pass


def _remove_uninstall_entry() -> None:
    if os.name != "nt":
        return
    try:
        import winreg

        winreg.DeleteKey(winreg.HKEY_CURRENT_USER, UNINSTALL_REG_KEY)
    except Exception:
        pass


def perform_install(server_url: str, token: str, log_cb=None) -> tuple[bool, str]:
    def _log(msg: str) -> None:
        if log_cb:
            log_cb(msg)

    server_url = (server_url or DEFAULT_SERVER).strip().rstrip("/")
    token = (token or "").strip()
    target = install_dir()
    target.mkdir(parents=True, exist_ok=True)
    sig_dir = target / "signatures"
    sig_dir.mkdir(parents=True, exist_ok=True)

    try:
        _log(f"Preparing {target} ...")
        bundled_agent = _bundled_resource("aegis-agent.exe")
        dest_exe = target / "aegis-agent.exe"
        if bundled_agent.exists():
            shutil.copy2(bundled_agent, dest_exe)
            _log("Installed standalone aegis-agent.exe")
        else:
            # Fallback if launched from source without bundled exe
            src_py = _bundled_resource("agent/aegis_agent.py")
            (target / "agent").mkdir(parents=True, exist_ok=True)
            if src_py.exists():
                shutil.copy2(src_py, target / "agent" / "aegis_agent.py")
            _log("Copied agent source scripts (dev mode)")

        src_sig = _bundled_resource("signatures/default_rules.json")
        if src_sig.exists():
            shutil.copy2(src_sig, sig_dir / "default_rules.json")
            _log("Installed signature ruleset")

        exe_cmd = [str(dest_exe)] if dest_exe.exists() else [sys.executable, str(target / "agent" / "aegis_agent.py")]

        if token:
            _log(f"Enrolling endpoint with {server_url} ...")
            res = run_hidden(
                exe_cmd + ["--enroll", token, "--server", server_url, "--data-dir", str(target), "--once"],
                capture_output=True,
                text=True,
                timeout=60,
            )
            if res.returncode != 0:
                detail = (res.stderr or res.stdout or "enrollment failed").strip()[:300]
                return False, f"Enrollment failed: {detail}"
            _log("Endpoint enrolled & initial telemetry sent!")
        else:
            _log("No token supplied — installed agent binary (enroll later with --enroll).")

        if os.name == "nt":
            _log("Registering zero-popup autostart task...")
            run_arg = f'--run --data-dir "{target}"'
            ps_cmd = (
                f"$u = \"$env:USERDOMAIN\\$env:USERNAME\"; "
                f"$a = New-ScheduledTaskAction -Execute '{exe_cmd[0]}' -Argument '{run_arg}'; "
                f"$t = New-ScheduledTaskTrigger -AtLogOn -User $u; "
                f"$p = New-ScheduledTaskPrincipal -UserId $u -LogonType Interactive -RunLevel Limited; "
                f"$s = New-ScheduledTaskSettingsSet -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries -StartWhenAvailable -ExecutionTimeLimit (New-TimeSpan -Hours 0); "
                f"Register-ScheduledTask -TaskName '{TASK_NAME}' -Action $a -Trigger $t -Principal $p -Settings $s -Force | Out-Null"
            )
            task_registered = False
            try:
                task_res = run_hidden(
                    [_powershell_exe(), "-NoProfile", "-NonInteractive", "-WindowStyle", "Hidden", "-Command", ps_cmd],
                    capture_output=True,
                    timeout=30,
                )
                task_registered = task_res.returncode == 0
                if not task_registered:
                    _register_run_key(exe_cmd[0], run_arg)
                    _log("Scheduled Task unavailable — registered HKCU Run autostart.")
            except Exception:
                _register_run_key(exe_cmd[0], run_arg)
                _log("Registered HKCU Run autostart fallback.")
            _register_uninstall_entry(target, dest_exe if dest_exe.exists() else Path(sys.executable))
            if token and dest_exe.exists():
                started_via_task = False
                if task_registered:
                    try:
                        st_res = run_hidden(
                            [
                                _powershell_exe(),
                                "-NoProfile",
                                "-NonInteractive",
                                "-WindowStyle",
                                "Hidden",
                                "-Command",
                                f"Start-ScheduledTask -TaskName '{TASK_NAME}' -ErrorAction Stop",
                            ],
                            capture_output=True,
                            timeout=15,
                        )
                        started_via_task = st_res.returncode == 0
                    except Exception:
                        started_via_task = False
                if started_via_task:
                    _log("AegisShield agent started via Windows Scheduled Task (persistent).")
                else:
                    popen_hidden([str(dest_exe), "--run", "--data-dir", str(target)])
                    _log("AegisShield agent running silently in background!")

        return True, f"ERTech AegisShield v{__version__} installed cleanly."
    except Exception as exc:
        return False, str(exc)


def perform_uninstall(log_cb=None) -> tuple[bool, str]:
    def _log(msg: str) -> None:
        if log_cb:
            log_cb(msg)

    target = install_dir()
    _log("Removing Scheduled Task & stopping agent...")
    if os.name == "nt":
        ps = (
            f"Unregister-ScheduledTask -TaskName '{TASK_NAME}' -Confirm:$false -ErrorAction SilentlyContinue; "
            "Get-CimInstance Win32_Process | Where-Object { $_.Name -like 'aegis-agent*' -or $_.CommandLine -like '*aegis_agent.py*' } | "
            "ForEach-Object { Stop-Process -Id $_.ProcessId -Force -ErrorAction SilentlyContinue }; "
            "Remove-NetFirewallRule -DisplayName 'AegisShield_Isolate_*' -ErrorAction SilentlyContinue"
        )
        try:
            run_hidden(
                [_powershell_exe(), "-NoProfile", "-NonInteractive", "-WindowStyle", "Hidden", "-Command", ps],
                capture_output=True,
                timeout=30,
            )
        except Exception:
            pass
    _remove_run_key()
    _remove_uninstall_entry()
    try:
        if target.exists():
            shutil.rmtree(target, ignore_errors=True)
    except Exception:
        pass
    _log("Clean uninstall complete.")
    return True, "ERTech AegisShield Agent uninstalled cleanly."


def _parse_args(argv: list[str]) -> dict[str, object]:
    silent = False
    uninstall = False
    server = DEFAULT_SERVER
    token = ""
    i = 0
    while i < len(argv):
        a = argv[i]
        al = a.lower()
        if al in ("/s", "/qn", "/quiet", "--silent", "-s"):
            silent = True
        elif al in ("/uninstall", "--uninstall", "/remove"):
            uninstall = True
        elif al.startswith("/server="):
            server = a.split("=", 1)[1]
        elif al.startswith("serverurl="):
            server = a.split("=", 1)[1]
        elif al == "--server" and i + 1 < len(argv):
            i += 1
            server = argv[i]
        elif al.startswith("/token="):
            token = a.split("=", 1)[1]
        elif al.startswith("enrolltoken="):
            token = a.split("=", 1)[1]
        elif al == "--token" and i + 1 < len(argv):
            i += 1
            token = argv[i]
        i += 1
    return {"silent": silent, "uninstall": uninstall, "server": server, "token": token}


def _run_gui(default_server: str, default_token: str) -> int:
    import tkinter as tk
    from tkinter import messagebox

    root = tk.Tk()
    root.title(f"ERTech AegisShield v{__version__} Setup")
    root.geometry("500x360")
    root.configure(bg="#05080f")
    root.resizable(False, False)

    tk.Frame(root, bg="#22c55e", height=4).pack(fill="x")
    header = tk.Frame(root, bg="#05080f", pady=16, padx=24)
    header.pack(fill="x")
    tk.Label(header, text="AEGISSHIELD", font=("Segoe UI", 18, "bold"), fg="#f1f5f9", bg="#05080f").pack(anchor="w")
    tk.Label(header, text=f"Windows Agent Setup v{__version__}  ·  Zero-Popup Protection by ERTechLab", font=("Segoe UI", 9), fg="#7dd3fc", bg="#05080f").pack(anchor="w")

    form = tk.Frame(root, bg="#0b1220", padx=20, pady=16, highlightbackground="#1e293b", highlightthickness=1)
    form.pack(fill="x", padx=24)

    tk.Label(form, text="Control Plane Server URL", font=("Segoe UI", 9, "bold"), fg="#94a3b8", bg="#0b1220").pack(anchor="w")
    srv_var = tk.StringVar(value=default_server)
    tk.Entry(form, textvariable=srv_var, bg="#05080f", fg="#e2e8f0", insertbackground="#22c55e", relief="flat", font=("Consolas", 10)).pack(fill="x", pady=(4, 12), ipady=5)

    tk.Label(form, text="Enrollment Token (optional — from '+ Add Host')", font=("Segoe UI", 9, "bold"), fg="#94a3b8", bg="#0b1220").pack(anchor="w")
    tok_var = tk.StringVar(value=default_token)
    tk.Entry(form, textvariable=tok_var, bg="#05080f", fg="#e2e8f0", insertbackground="#22c55e", relief="flat", font=("Consolas", 10)).pack(fill="x", pady=(4, 4), ipady=5)

    status_var = tk.StringVar(value="Ready to install to %LOCALAPPDATA%\\ERTech\\AegisShield")
    tk.Label(root, textvariable=status_var, font=("Consolas", 8), fg="#86efac", bg="#05080f", wraplength=450, justify="left").pack(anchor="w", padx=24, pady=12)

    btns = tk.Frame(root, bg="#05080f", padx=24)
    btns.pack(fill="x")

    def _start_install() -> None:
        install_btn.config(state="disabled")
        def _worker() -> None:
            ok, msg = perform_install(srv_var.get(), tok_var.get(), log_cb=lambda m: root.after(0, status_var.set, m))
            def _done() -> None:
                install_btn.config(state="normal")
                status_var.set(msg)
                if ok:
                    messagebox.showinfo("AegisShield Setup", msg)
                    root.destroy()
                else:
                    messagebox.showerror("AegisShield Setup Failed", msg)
            root.after(0, _done)
        threading.Thread(target=_worker, daemon=True).start()

    def _start_uninstall() -> None:
        if not messagebox.askyesno("Uninstall AegisShield", "Remove AegisShield Agent, Scheduled Task, and isolation rules?"):
            return
        ok, msg = perform_uninstall(log_cb=status_var.set)
        messagebox.showinfo("AegisShield", msg) if ok else messagebox.showerror("AegisShield", msg)

    install_btn = tk.Button(btns, text="Install & Enroll", command=_start_install, bg="#22c55e", fg="#052e16", font=("Segoe UI", 10, "bold"), relief="flat", padx=18, pady=7, cursor="hand2")
    install_btn.pack(side="right")
    tk.Button(btns, text="Uninstall", command=_start_uninstall, bg="#1e293b", fg="#fca5a5", font=("Segoe UI", 9, "bold"), relief="flat", padx=12, pady=7, cursor="hand2").pack(side="left")

    root.mainloop()
    return 0


def main() -> int:
    opts = _parse_args(sys.argv[1:])
    if opts["uninstall"]:
        ok, msg = perform_uninstall(log_cb=print if not opts["silent"] else None)
        return 0 if ok else 1
    if opts["silent"]:
        ok, msg = perform_install(str(opts["server"]), str(opts["token"]), log_cb=None)
        return 0 if ok else 1
    return _run_gui(str(opts["server"]), str(opts["token"]))


if __name__ == "__main__":
    raise SystemExit(main())
