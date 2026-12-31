"""Safe, bounded-concurrency cross-VLAN network & vulnerability scanner."""

from __future__ import annotations

import asyncio
import ipaddress
import json
import os
import re
import socket
import ssl
from datetime import datetime, timezone
from typing import Any

from server import config
from server.activity import activity_tracker
from server.database import db_conn, new_id, utcnow
from server.proc_utils import run_hidden
from server.scanners.ids_engine import ids_engine
from server.ws_manager import ws_manager

FAST_PORTS = [22, 53, 80, 443, 445, 3389, 8006, 8080, 8443]
STANDARD_PORTS = [
    21, 22, 23, 25, 53, 80, 110, 139, 143, 161, 443, 445,
    554, 1433, 1883, 2375, 3306, 3389, 5432, 5900, 6379,
    6443, 8006, 8043, 8080, 8443, 9000, 9100, 27017,
]

PORT_RISKS: dict[int, tuple[str, str, int]] = {
    21: ("FTP exposed (unencrypted credentials)", "medium", 15),
    23: ("Telnet exposed (plaintext remote shell)", "critical", 40),
    139: ("NetBIOS exposed", "medium", 12),
    445: ("SMB file sharing exposed", "high", 25),
    2375: ("Unencrypted Docker daemon API exposed (CRITICAL RCE)", "critical", 50),
    3306: ("MySQL database port exposed", "medium", 15),
    3389: ("RDP remote desktop exposed", "high", 25),
    5432: ("PostgreSQL database port exposed", "medium", 12),
    5900: ("VNC remote desktop exposed", "high", 22),
    6379: ("Redis cache port exposed (check auth)", "high", 30),
    27017: ("MongoDB database port exposed (check auth)", "high", 30),
}

OUI_VENDORS: dict[str, str] = {
    "00:1b:21": "Intel",
    "a4:bb:6d": "Dell",
    "b8:27:eb": "Raspberry Pi",
    "dc:a6:32": "Raspberry Pi",
    "e4:5f:01": "Raspberry Pi",
    "bc:24:11": "Proxmox/QEMU",
    "52:54:00": "QEMU/KVM",
    "00:0c:29": "VMware",
    "00:50:56": "VMware",
    "78:8a:20": "Ubiquiti",
    "f0:9f:c2": "Ubiquiti",
    "ac:84:c6": "TP-Link Omada",
    "50:d4:f7": "TP-Link",
    "60:32:b1": "TP-Link",
    "3c:5a:b4": "Google",
    "24:0a:c4": "Espressif IoT",
    "30:ae:a4": "Espressif IoT",
    "00:e0:4c": "Realtek",
    "d8:bb:c1": "Micro-Star/Realtek",
    "a8:5e:45": "ASUS",
    "f8:ff:c2": "Apple",
}


def validate_scan_cidr(cidr: str) -> ipaddress.IPv4Network:
    """Reject non-RFC1918 public targets unless explicitly allowed by server config."""
    net = ipaddress.ip_network(cidr.strip(), strict=False)
    if not isinstance(net, ipaddress.IPv4Network):
        raise ValueError("Only IPv4 CIDRs are supported")
    if net.prefixlen < 22 and not config.SCAN_ALLOW_PUBLIC:
        raise ValueError("CIDR too large (minimum /22 prefix for safety)")
    if not (net.is_private or net.is_loopback) and not config.SCAN_ALLOW_PUBLIC:
        raise ValueError(f"Refusing to scan non-private network {cidr} (RFC1918/loopback only)")
    return net


def lookup_vendor(mac: str) -> str:
    if not mac:
        return "Unknown"
    norm = mac.lower().replace("-", ":")
    prefix = ":".join(norm.split(":")[:3])
    return OUI_VENDORS.get(prefix, "Unknown")


def read_local_arp_table() -> dict[str, str]:
    """Read local ARP / neighbor table without spawning visible windows on Windows."""
    mapping: dict[str, str] = {}
    cmd = ["arp", "-a"] if os.name == "nt" else ["ip", "neigh"]
    try:
        proc = run_hidden(cmd, capture_output=True, text=True, timeout=6)
        out = proc.stdout or ""
    except Exception:
        return mapping
    ip_re = re.compile(r"(\d{1,3}(?:\.\d{1,3}){3})")
    mac_re = re.compile(r"([0-9a-fA-F]{2}[:-]){5}[0-9a-fA-F]{2}")
    for line in out.splitlines():
        ip_m = ip_re.search(line)
        mac_m = mac_re.search(line)
        if ip_m and mac_m:
            ip_s = ip_m.group(1)
            mac_s = mac_m.group(0).lower().replace("-", ":")
            if mac_s not in ("ff:ff:ff:ff:ff:ff", "00:00:00:00:00:00"):
                mapping[ip_s] = mac_s
    return mapping


async def _probe_port(ip_str: str, port: int, timeout: float = 0.45) -> bool:
    try:
        reader, writer = await asyncio.wait_for(asyncio.open_connection(ip_str, port), timeout=timeout)
        writer.close()
        try:
            await writer.wait_closed()
        except Exception:
            pass
        return True
    except Exception:
        return False


def _grab_banner(ip_str: str, port: int, timeout: float = 0.8) -> str:
    try:
        with socket.create_connection((ip_str, port), timeout=timeout) as sock:
            sock.settimeout(timeout)
            if port in (80, 8080, 8006, 8043):
                sock.sendall(f"HEAD / HTTP/1.0\r\nHost: {ip_str}\r\n\r\n".encode("ascii"))
            elif port in (21, 22, 25, 110, 143):
                pass
            else:
                return ""
            raw = sock.recv(256)
            return raw.decode("utf-8", errors="ignore").splitlines()[0][:120] if raw else ""
    except Exception:
        return ""


def _inspect_tls(ip_str: str, port: int, timeout: float = 1.0) -> list[dict[str, Any]]:
    findings: list[dict[str, Any]] = []
    ctx = ssl.create_default_context()
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    try:
        with socket.create_connection((ip_str, port), timeout=timeout) as raw_sock:
            with ctx.wrap_socket(raw_sock, server_hostname=ip_str) as tls_sock:
                proto = tls_sock.version() or ""
                if proto in ("TLSv1", "TLSv1.1", "SSLv3"):
                    findings.append({"port": port, "issue": f"Deprecated protocol {proto}", "severity": "high"})
                cert = tls_sock.getpeercert()
                if not cert:
                    findings.append({"port": port, "issue": "Self-signed or unverified TLS certificate", "severity": "low"})
    except Exception:
        pass
    return findings


def _evaluate_host_risks(
    open_ports: list[int],
    zone: str,
    tls_findings: list[dict[str, Any]],
) -> tuple[list[dict[str, Any]], int]:
    risks: list[dict[str, Any]] = []
    score = 0
    for p in open_ports:
        if p in PORT_RISKS:
            title, sev, pts = PORT_RISKS[p]
            # Extra penalty for SMB/RDP in untrusted zones
            if p in (445, 3389, 22) and zone in ("guest", "iot", "dmz", "sandbox"):
                sev = "critical"
                pts += 20
                title = f"{title} in {zone.upper()} zone"
            risks.append({"port": p, "title": title, "severity": sev})
            score += pts
    for tf in tls_findings:
        risks.append({"port": tf["port"], "title": tf["issue"], "severity": tf["severity"]})
        score += 15 if tf["severity"] == "high" else 5
    return risks, min(100, score)


async def scan_vlans_async(
    org_id: str,
    scan_id: str,
    vlan_rows: list[dict[str, Any]],
    scan_profile: str = "fast",
) -> dict[str, Any]:
    """Execute bounded-concurrency cross-VLAN discovery and risk assessment."""
    ports = FAST_PORTS if scan_profile == "fast" else STANDARD_PORTS
    sem = asyncio.Semaphore(config.SCAN_MAX_CONCURRENCY)
    total_vlans = max(1, len(vlan_rows))
    activity_tracker.start(
        org_id,
        "vlan_scan",
        f"Cross-VLAN Scan ({total_vlans} VLAN{'s' if total_vlans != 1 else ''} · {scan_profile})",
        step=f"Reading local ARP neighbor table across {total_vlans} target VLAN(s)...",
        activity_id=scan_id,
        metrics={"vlans_total": total_vlans, "hosts_found": 0, "open_ports_found": 0, "risks_found": 0},
    )
    arp_map = read_local_arp_table()
    activity_tracker.update(
        scan_id,
        percent=4,
        step=f"ARP table loaded ({len(arp_map)} neighbors). Starting port sweeps...",
        log=f"Read local ARP table: {len(arp_map)} neighbor(s) detected",
    )

    # Feed ARP entries into IDS ARP-spoof guard
    if arp_map:
        ids_engine.ingest_arp_entries(org_id, [{"ip": k, "mac": v} for k, v in arp_map.items()])
        activity_tracker.update(scan_id, log="Checked ARP entries against IDS ARP-spoof guard")

    with db_conn() as conn:
        conn.execute("UPDATE vlan_scans SET status = 'running' WHERE id = ?", (scan_id,))
        managed_eps = {
            r["ip_address"]: r["id"]
            for r in conn.execute("SELECT id, ip_address FROM endpoints WHERE org_id = ? AND ip_address IS NOT NULL", (org_id,)).fetchall()
        }

    total_hosts_found = 0
    total_ports_found = 0
    total_risks_found = 0
    cross_vlan_findings: list[dict[str, Any]] = []

    for idx, vlan in enumerate(vlan_rows):
        cidr = vlan["cidr"]
        vlan_id = vlan["id"]
        vlan_tag = vlan["vlan_tag"]
        zone = vlan.get("zone", "trusted")
        try:
            net = validate_scan_cidr(cidr)
        except ValueError as exc:
            cross_vlan_findings.append({"vlan_tag": vlan_tag, "issue": str(exc), "severity": "low"})
            activity_tracker.update(scan_id, log=f"Skipped VLAN {vlan_tag} ({cidr}): {exc}", level="warn")
            continue

        # Build host list: for /32 include single IP; for larger prioritize ARP + gateway + full sweep
        if net.num_addresses == 1:
            candidate_ips = [str(net.network_address)]
        elif net.num_addresses <= 256:
            candidate_ips = [str(ip) for ip in net.hosts()]
        else:
            candidate_ips = [str(ip) for ip in list(net.hosts())[:254]]

        activity_tracker.update(
            scan_id,
            step=f"VLAN {vlan_tag} ({vlan['name']} · {cidr}) — probing {len(candidate_ips)} IP(s) on {len(ports)} ports...",
            log=f"[VLAN {vlan_tag}/{vlan['name']}] Sweeping {cidr} ({len(candidate_ips)} host IPs × {len(ports)} TCP ports)",
        )

        # Keep progress responsive for fast scans on unreachable VLANs
        timeout = 0.25 if scan_profile == "fast" else 0.45
        live_hosts: dict[str, list[int]] = {}
        batch_size = 32
        total_ips = max(1, len(candidate_ips))

        async def _check_ip(ip_s: str) -> None:
            open_p: list[int] = []
            async with sem:
                tasks = [_probe_port(ip_s, p, timeout=timeout) for p in ports]
                results = await asyncio.gather(*tasks)
                for p, is_open in zip(ports, results):
                    if is_open:
                        open_p.append(p)
            if open_p or ip_s in arp_map:
                live_hosts[ip_s] = open_p

        for start_i in range(0, len(candidate_ips), batch_size):
            batch = candidate_ips[start_i : start_i + batch_size]
            before_keys = set(live_hosts.keys())
            await asyncio.gather(*[_check_ip(ip_s) for ip_s in batch])
            new_keys = sorted(set(live_hosts.keys()) - before_keys)
            done_ips = min(total_ips, start_i + len(batch))
            pct = min(98, 5 + int(((idx + (done_ips / total_ips)) / total_vlans) * 93))
            step_msg = f"VLAN {vlan_tag} ({cidr}) — {done_ips}/{total_ips} IPs · {len(live_hosts)} up here · {total_hosts_found + len(live_hosts)} total"
            for hip in new_keys[:10]:
                activity_tracker.update(
                    scan_id,
                    percent=pct,
                    step=step_msg,
                    log=f"  ↳ Host UP: {hip} (open ports: {live_hosts[hip] or 'ARP-only'})",
                    level="ok",
                )
            if not new_keys:
                activity_tracker.update(scan_id, percent=pct, step=step_msg)
            ws_manager.publish_sync(
                org_id,
                "vlan_scan_progress",
                {
                    "scan_id": scan_id,
                    "percent": pct,
                    "current_vlan": f"VLAN {vlan_tag} ({vlan['name']}) {done_ips}/{total_ips} IPs",
                    "hosts_found": total_hosts_found + len(live_hosts),
                    "open_ports_found": total_ports_found,
                    "risks_found": total_risks_found,
                },
            )

        # Save discovered hosts
        now = utcnow()
        with db_conn() as conn:
            for ip_s, open_p in live_hosts.items():
                total_hosts_found += 1
                total_ports_found += len(open_p)
                mac = arp_map.get(ip_s, "")
                vendor = lookup_vendor(mac)
                banners: dict[str, str] = {}
                tls_findings: list[dict[str, Any]] = []
                for p in open_p[:8]:
                    if scan_profile != "fast" or p in (22, 80, 8080):
                        b = _grab_banner(ip_s, p, timeout=0.45)
                        if b:
                            banners[str(p)] = b
                    if p in (443, 8443, 8043, 8006):
                        tls_findings.extend(_inspect_tls(ip_s, p, timeout=0.6))
                risks, risk_score = _evaluate_host_risks(open_p, zone, tls_findings)
                total_risks_found += len(risks)
                if risks:
                    activity_tracker.update(
                        scan_id,
                        log=f"  ⚠ Risk on {ip_s} (score {risk_score}): {risks[0]['title']}",
                        level="warn",
                    )

                managed_id = managed_eps.get(ip_s)
                is_rogue = 0 if managed_id or ip_s == vlan.get("gateway") or ip_s == "127.0.0.1" else 1
                hostname = ""
                if ip_s == "127.0.0.1":
                    hostname = "localhost"
                else:
                    try:
                        hostname = socket.getfqdn(ip_s)
                        if hostname == ip_s:
                            hostname = ""
                    except Exception:
                        hostname = ""

                conn.execute(
                    """
                    INSERT INTO network_hosts (
                        id, org_id, vlan_id, ip_address, mac_address, vendor, hostname,
                        os_guess, open_ports_json, banners_json, tls_findings_json,
                        risk_findings_json, risk_score, is_rogue, managed_endpoint_id,
                        first_seen, last_seen
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                    ON CONFLICT(org_id, ip_address) DO UPDATE SET
                        vlan_id=excluded.vlan_id,
                        mac_address=CASE WHEN excluded.mac_address != '' THEN excluded.mac_address ELSE network_hosts.mac_address END,
                        vendor=CASE WHEN excluded.vendor != 'Unknown' THEN excluded.vendor ELSE network_hosts.vendor END,
                        hostname=CASE WHEN excluded.hostname != '' THEN excluded.hostname ELSE network_hosts.hostname END,
                        open_ports_json=excluded.open_ports_json,
                        banners_json=excluded.banners_json,
                        tls_findings_json=excluded.tls_findings_json,
                        risk_findings_json=excluded.risk_findings_json,
                        risk_score=excluded.risk_score,
                        is_rogue=excluded.is_rogue,
                        managed_endpoint_id=excluded.managed_endpoint_id,
                        last_seen=excluded.last_seen
                    """,
                    (
                        new_id("host"),
                        org_id,
                        vlan_id,
                        ip_s,
                        mac,
                        vendor,
                        hostname[:128],
                        "Windows" if 3389 in open_p or 445 in open_p else ("Linux/Unix" if 22 in open_p else "Unknown"),
                        json.dumps(open_p),
                        json.dumps(banners),
                        json.dumps(tls_findings),
                        json.dumps(risks),
                        risk_score,
                        is_rogue,
                        managed_id,
                        now,
                        now,
                    ),
                )
            conn.execute("UPDATE vlans SET last_scanned = ? WHERE id = ?", (now, vlan_id))

        # Check cross-VLAN exposure against expected isolation policy
        if zone in ("guest", "iot", "dmz", "cameras", "sandbox") and live_hosts:
            cross_vlan_findings.append(
                {
                    "vlan_tag": vlan_tag,
                    "vlan_name": vlan["name"],
                    "zone": zone,
                    "reachable_hosts": len(live_hosts),
                    "severity": "medium",
                    "issue": f"Scanner reached {len(live_hosts)} host(s) inside isolated {zone.upper()} VLAN {vlan_tag} ({cidr})",
                }
            )

        pct = int(((idx + 1) / total_vlans) * 100)
        ws_manager.publish_sync(
            org_id,
            "vlan_scan_progress",
            {
                "scan_id": scan_id,
                "percent": pct,
                "current_vlan": f"VLAN {vlan_tag} ({vlan['name']})",
                "hosts_found": total_hosts_found,
                "open_ports_found": total_ports_found,
                "risks_found": total_risks_found,
            },
        )

    completed_at = utcnow()
    with db_conn() as conn:
        conn.execute(
            """
            UPDATE vlan_scans
            SET status = 'completed', hosts_found = ?, open_ports_found = ?,
                risks_found = ?, cross_vlan_findings_json = ?, completed_at = ?
            WHERE id = ?
            """,
            (
                total_hosts_found,
                total_ports_found,
                total_risks_found,
                json.dumps(cross_vlan_findings),
                completed_at,
                scan_id,
            ),
        )
    summary = {
        "scan_id": scan_id,
        "status": "completed",
        "hosts_found": total_hosts_found,
        "open_ports_found": total_ports_found,
        "risks_found": total_risks_found,
        "cross_vlan_findings": cross_vlan_findings,
        "completed_at": completed_at,
    }
    ws_manager.publish_sync(org_id, "vlan_scan_completed", summary)
    activity_tracker.finish(
        scan_id,
        status="completed",
        step=f"Done — {total_hosts_found} host(s), {total_ports_found} open port(s), {total_risks_found} risk(s)",
        log=f"Completed cross-VLAN scan: {total_hosts_found} hosts, {total_ports_found} open ports, {total_risks_found} risk findings, {len(cross_vlan_findings)} isolation notes",
        metrics={"hosts_found": total_hosts_found, "open_ports_found": total_ports_found, "risks_found": total_risks_found},
    )
    return summary
