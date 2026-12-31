"""Standalone zero-popup Private Network Relay Sensor for ERTech AegisShield SaaS.

Runs inside a customer's NAT'd LAN (outbound-only HTTPS), polls queued cross-VLAN scan
jobs from the AegisShield control plane, executes bounded RFC1918-only scans locally,
and returns HMAC-SHA256 authenticated results without opening any inbound firewall ports.
"""

from __future__ import annotations

import argparse
import asyncio
import hashlib
import hmac
import ipaddress
import json
import os
import platform
import re
import shutil
import socket
import ssl
import sys
import time
from pathlib import Path
from typing import Any

import httpx
import psutil

AGENT_DIR = Path(__file__).resolve().parent
if str(AGENT_DIR.parent) not in sys.path:
    sys.path.insert(0, str(AGENT_DIR.parent))

from agent.proc_utils import run_hidden

FAST_PORTS = [22, 53, 80, 443, 445, 3389, 8006, 8080, 8443]
STANDARD_PORTS = [
    21, 22, 23, 25, 53, 80, 110, 139, 143, 161, 443, 445,
    554, 1433, 1883, 2375, 3306, 3389, 5432, 5900, 6379,
    6443, 8006, 8043, 8080, 8443, 9000, 9100, 27017,
]
PORT_RISKS = {
    21: ("FTP exposed (unencrypted credentials)", "medium", 15),
    23: ("Telnet exposed (plaintext shell)", "critical", 40),
    445: ("SMB file sharing exposed", "high", 25),
    2375: ("Unencrypted Docker API exposed", "critical", 50),
    3389: ("RDP exposed", "high", 25),
    5900: ("VNC exposed", "high", 22),
    6379: ("Redis exposed (check auth)", "high", 30),
    27017: ("MongoDB exposed (check auth)", "high", 30),
}


def default_relay_dir() -> Path:
    if os.name == "nt":
        base = os.getenv("LOCALAPPDATA") or str(Path.home())
        return Path(base) / "ERTech" / "AegisRelay"
    return Path.home() / ".local" / "share" / "ertech-aegisrelay"


def detect_local_cidrs() -> list[str]:
    cidrs: list[str] = []
    for addrs in psutil.net_if_addrs().values():
        for a in addrs:
            if a.family == socket.AF_INET and a.address and a.netmask:
                if a.address.startswith("127.") or a.address.startswith("169.254."):
                    continue
                try:
                    net = ipaddress.IPv4Network(f"{a.address}/{a.netmask}", strict=False)
                    if net.is_private and str(net) not in cidrs:
                        cidrs.append(str(net))
                except ValueError:
                    continue
    return cidrs[:16]


def read_local_arp() -> dict[str, str]:
    mapping: dict[str, str] = {}
    cmd = ["arp", "-a"] if os.name == "nt" else ["ip", "neigh"]
    ip_re = re.compile(r"(\d{1,3}(?:\.\d{1,3}){3})")
    mac_re = re.compile(r"([0-9a-fA-F]{2}[:-]){5}[0-9a-fA-F]{2}")
    try:
        proc = run_hidden(cmd, capture_output=True, text=True, timeout=6)
        for line in (proc.stdout or "").splitlines():
            im = ip_re.search(line)
            mm = mac_re.search(line)
            if im and mm:
                mac = mm.group(0).lower().replace("-", ":")
                if mac not in ("ff:ff:ff:ff:ff:ff", "00:00:00:00:00:00"):
                    mapping[im.group(1)] = mac
    except Exception:
        pass
    return mapping


def _validate_private_cidr(cidr: str) -> ipaddress.IPv4Network:
    net = ipaddress.ip_network(cidr.strip(), strict=False)
    if not isinstance(net, ipaddress.IPv4Network):
        raise ValueError("IPv4 only")
    if not (net.is_private or net.is_loopback):
        raise ValueError(f"Refusing non-private target {cidr}")
    if net.prefixlen < 22:
        raise ValueError(f"CIDR too large: {cidr}")
    return net


async def _probe_port(ip_s: str, port: int, timeout: float) -> bool:
    try:
        _, writer = await asyncio.wait_for(asyncio.open_connection(ip_s, port), timeout=timeout)
        writer.close()
        try:
            await writer.wait_closed()
        except Exception:
            pass
        return True
    except Exception:
        return False


async def run_local_vlan_scan(targets: list[dict[str, Any]], profile: str = "fast") -> dict[str, Any]:
    ports = FAST_PORTS if profile == "fast" else STANDARD_PORTS
    timeout = 0.25 if profile == "fast" else 0.45
    sem = asyncio.Semaphore(48)
    arp_map = read_local_arp()
    discovered: list[dict[str, Any]] = []
    scanned_vlan_ids: list[str] = []
    cross_findings: list[dict[str, Any]] = []

    for vlan in targets:
        cidr = str(vlan.get("cidr", ""))
        vid = str(vlan.get("id", ""))
        zone = str(vlan.get("zone", "trusted"))
        try:
            net = _validate_private_cidr(cidr)
        except ValueError as exc:
            cross_findings.append({"vlan_tag": vlan.get("vlan_tag", 0), "issue": str(exc), "severity": "low"})
            continue
        if vid:
            scanned_vlan_ids.append(vid)
        ips = [str(net.network_address)] if net.num_addresses == 1 else [str(i) for i in list(net.hosts())[:254]]

        found_map: dict[str, list[int]] = {}

        async def _scan_ip(ip_s: str) -> None:
            open_p: list[int] = []
            async with sem:
                res = await asyncio.gather(*[_probe_port(ip_s, p, timeout) for p in ports])
                for p, ok in zip(ports, res):
                    if ok:
                        open_p.append(p)
            if open_p or ip_s in arp_map:
                found_map[ip_s] = open_p

        await asyncio.gather(*[_scan_ip(i) for i in ips])
        for ip_s, open_p in found_map.items():
            risks = []
            score = 0
            for p in open_p:
                if p in PORT_RISKS:
                    title, sev, pts = PORT_RISKS[p]
                    risks.append({"port": p, "title": title, "severity": sev})
                    score += pts
            discovered.append(
                {
                    "vlan_id": vid,
                    "ip_address": ip_s,
                    "mac_address": arp_map.get(ip_s, ""),
                    "vendor": "LAN Device",
                    "hostname": "localhost" if ip_s == "127.0.0.1" else "",
                    "os_guess": "Windows" if (3389 in open_p or 445 in open_p) else ("Linux/Unix" if 22 in open_p else "Unknown"),
                    "open_ports": open_p,
                    "banners": {},
                    "tls_findings": [],
                    "risk_findings": risks,
                    "risk_score": min(100, score),
                    "is_rogue": 0 if ip_s == "127.0.0.1" else 1,
                }
            )
    return {
        "ok": True,
        "hosts": discovered,
        "scanned_vlan_ids": scanned_vlan_ids,
        "cross_vlan_findings": cross_findings,
    }


class RelaySensor:
    def __init__(self, data_dir: Path | None = None) -> None:
        self.data_dir = Path(data_dir or default_relay_dir())
        self.data_dir.mkdir(parents=True, exist_ok=True)
        self.cfg_file = self.data_dir / "relay_config.json"
        self.cfg: dict[str, Any] = self._load_cfg()

    def _load_cfg(self) -> dict[str, Any]:
        if self.cfg_file.exists():
            try:
                return json.loads(self.cfg_file.read_text(encoding="utf-8"))
            except Exception:
                return {}
        return {}

    def _save_cfg(self) -> None:
        self.cfg_file.write_text(json.dumps(self.cfg, indent=2), encoding="utf-8")
        try:
            os.chmod(self.cfg_file, 0o600)
        except OSError:
            pass

    def _headers(self) -> dict[str, str]:
        return {
            "X-Relay-Id": str(self.cfg.get("relay_id", "")),
            "X-Relay-Secret": str(self.cfg.get("relay_secret", "")),
        }

    def capabilities(self) -> dict[str, Any]:
        return {
            "nmap": bool(shutil.which("nmap")),
            "clamav": bool(shutil.which("clamscan") or shutil.which("clamd")),
            "suricata": bool(shutil.which("suricata")),
            "platform": platform.system().lower(),
        }

    def enroll(self, server_url: str, token: str, site_name: str = "Default Site", name: str = "") -> dict[str, Any]:
        server_url = server_url.rstrip("/")
        payload = {
            "enrollment_token": token,
            "name": name,
            "site_name": site_name,
            "hostname": socket.gethostname(),
            "os_type": platform.system().lower(),
            "version": "2.0.0",
            "reachable_cidrs": detect_local_cidrs(),
            "capabilities": self.capabilities(),
        }
        with httpx.Client(timeout=20.0) as client:
            resp = client.post(f"{server_url}/api/relay/enroll", json=payload)
            resp.raise_for_status()
            data = resp.json()
        self.cfg = {
            "server_url": server_url,
            "relay_id": data["relay_id"],
            "relay_secret": data["relay_secret"],
            "hmac_key": data["hmac_key"],
            "org_id": data["org_id"],
            "site_name": site_name,
        }
        self._save_cfg()
        return data

    def heartbeat(self) -> dict[str, Any]:
        server_url = self.cfg["server_url"].rstrip("/")
        payload = {
            "hostname": socket.gethostname(),
            "version": "2.0.0",
            "reachable_cidrs": detect_local_cidrs(),
            "capabilities": self.capabilities(),
        }
        with httpx.Client(timeout=20.0) as client:
            r = client.post(f"{server_url}/api/relay/heartbeat", json=payload, headers=self._headers())
            r.raise_for_status()
            return r.json()

    def _post_signed_result(self, job_id: str, result: dict[str, Any]) -> dict[str, Any]:
        server_url = self.cfg["server_url"].rstrip("/")
        raw = json.dumps(result).encode("utf-8")
        sig = hmac.new(self.cfg["hmac_key"].encode("utf-8"), raw, hashlib.sha256).hexdigest()
        headers = dict(self._headers())
        headers["Content-Type"] = "application/json"
        headers["X-Aegis-HMAC"] = sig
        with httpx.Client(timeout=30.0) as client:
            r = client.post(f"{server_url}/api/relay/jobs/{job_id}/result", content=raw, headers=headers)
            r.raise_for_status()
            return r.json()

    def poll_and_run_once(self) -> dict[str, Any]:
        hb = self.heartbeat()
        server_url = self.cfg["server_url"].rstrip("/")
        with httpx.Client(timeout=20.0) as client:
            r = client.get(f"{server_url}/api/relay/jobs/poll", headers=self._headers())
            r.raise_for_status()
            jobs = r.json().get("jobs", [])
        executed = 0
        for job in jobs:
            if job.get("job_type") == "vlan_scan":
                params = job.get("params") or {}
                res = asyncio.run(run_local_vlan_scan(params.get("targets") or [], params.get("scan_profile", "fast")))
                self._post_signed_result(job["id"], res)
                executed += 1
        return {"heartbeat": hb, "jobs_executed": executed}

    def run_daemon(self, interval_sec: int = 15) -> None:
        while True:
            try:
                self.poll_and_run_once()
            except Exception:
                pass
            time.sleep(max(5, interval_sec))


def main() -> int:
    parser = argparse.ArgumentParser(description="ERTech AegisShield Private Network Relay Sensor")
    parser.add_argument("--enroll", help="Org enrollment token")
    parser.add_argument("--server", help="Control-plane server URL")
    parser.add_argument("--site", default="Default Site", help="Site / branch name")
    parser.add_argument("--name", default="", help="Friendly sensor name")
    parser.add_argument("--data-dir", help="Override relay config directory")
    parser.add_argument("--once", action="store_true", help="Run one heartbeat + job poll cycle")
    parser.add_argument("--run", action="store_true", help="Run continuously")
    parser.add_argument("--interval", type=int, default=15, help="Poll interval seconds")
    args = parser.parse_args()

    sensor = RelaySensor(Path(args.data_dir) if args.data_dir else None)
    if args.enroll:
        if not args.server:
            print("ERROR: --server required with --enroll", file=sys.stderr)
            return 2
        res = sensor.enroll(args.server, args.enroll, site_name=args.site, name=args.name)
        print(json.dumps({"enrolled": True, "relay_id": res["relay_id"], "org_id": res["org_id"]}, indent=2))
        if args.once:
            print(json.dumps(sensor.poll_and_run_once(), indent=2))
        return 0
    if args.once:
        print(json.dumps(sensor.poll_and_run_once(), indent=2))
        return 0
    if args.run:
        sensor.run_daemon(args.interval)
        return 0
    parser.print_help()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
