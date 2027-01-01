"""Built-in Network IDS, Suricata EVE-JSON ingestor, and Fortinet-style Playbook engine."""

from __future__ import annotations

import ipaddress
import json
import math
import statistics
import threading
import time
from collections import Counter, defaultdict, deque
from typing import Any

from server.database import db_conn, new_id, utcnow, write_audit
from server.ws_manager import ws_manager

SEVERITY_ORDER = {"low": 1, "medium": 2, "high": 3, "critical": 4}
RISKY_C2_PORTS = frozenset({4444, 5555, 1337, 31337, 6667, 9001, 12345})
# Normal persistent TLS/HTTP/DNS/NTP/Stratum pool ports never trigger periodic C2 beacon spam
BENIGN_PERSISTENT_PORTS = frozenset({53, 80, 123, 443, 853, 3333, 8080, 8443, 14433, 14444})


def _domain_entropy(label: str) -> float:
    if not label:
        return 0.0
    counts = Counter(label)
    n = len(label)
    return -sum((c / n) * math.log2(c / n) for c in counts.values())


def _is_private(ip_str: str) -> bool:
    try:
        return ipaddress.ip_address(ip_str).is_private
    except ValueError:
        return False


class IDSEngine:
    """Stateful real-time IDS detector + Suricata EVE parser + automated playbook runner."""

    def __init__(self) -> None:
        self._lock = threading.Lock()
        # (org_id, src_ip, dst_ip) -> deque of (ts, dst_port)
        self._port_hits: dict[tuple[str, str, str], deque[tuple[float, int]]] = defaultdict(deque)
        # (org_id, src_ip) -> deque of ts
        self._auth_fails: dict[tuple[str, str], deque[float]] = defaultdict(deque)
        # (org_id, ip) -> mac
        self._arp_table: dict[tuple[str, str], str] = {}
        # (org_id, endpoint_id, dst_ip, dst_port) -> deque of ts
        self._beacons: dict[tuple[str, str, str, int], deque[float]] = defaultdict(deque)
        # (org_id, src_ip) -> deque of (ts, dst_ip) for SMB/RDP ransomware worm fan-out
        self._rw_spread: dict[tuple[str, str], deque[tuple[float, str]]] = defaultdict(deque)
        # Deduplication cooldown: (org_id, sig, src, dst) -> last_alert_ts
        self._cooldown: dict[tuple[str, str, str, str], float] = {}

    def _should_alert(self, org_id: str, sig: str, src: str, dst: str, cooldown_sec: float = 45.0) -> bool:
        key = (org_id, sig, src, dst)
        now = time.monotonic()
        last = self._cooldown.get(key, 0.0)
        if now - last < cooldown_sec:
            return False
        self._cooldown[key] = now
        return True

    def _get_rule(self, org_id: str, pattern_type: str) -> dict[str, Any] | None:
        with db_conn() as conn:
            row = conn.execute(
                "SELECT * FROM ids_rules WHERE org_id = ? AND pattern_type = ? AND enabled = 1 LIMIT 1",
                (org_id, pattern_type),
            ).fetchone()
        if not row:
            return None
        d = dict(row)
        try:
            d["config"] = json.loads(d.get("config_json", "{}"))
        except json.JSONDecodeError:
            d["config"] = {}
        return d

    def _get_zone_for_ip(self, org_id: str, ip_str: str) -> tuple[str | None, str | None]:
        if not ip_str:
            return None, None
        try:
            addr = ipaddress.ip_address(ip_str)
        except ValueError:
            return None, None
        with db_conn() as conn:
            rows = conn.execute("SELECT id, vlan_tag, cidr, zone FROM vlans WHERE org_id = ?", (org_id,)).fetchall()
        for r in rows:
            try:
                if addr in ipaddress.ip_network(r["cidr"], strict=False):
                    return str(r["vlan_tag"]), r["zone"]
            except ValueError:
                continue
        return None, None

    def record_event(
        self,
        org_id: str,
        source: str,
        signature_id: str,
        severity: str,
        category: str,
        message: str,
        *,
        endpoint_id: str | None = None,
        src_ip: str = "",
        src_port: int | None = None,
        dst_ip: str = "",
        dst_port: int | None = None,
        protocol: str = "tcp",
        vlan_id: str | None = None,
        raw: dict[str, Any] | None = None,
        auto_action: str = "alert",
    ) -> dict[str, Any]:
        sev = severity.lower() if severity.lower() in SEVERITY_ORDER else "medium"
        event_id = new_id("ids")
        now = utcnow()
        if not vlan_id and (src_ip or dst_ip):
            v, _ = self._get_zone_for_ip(org_id, src_ip or dst_ip)
            vlan_id = v

        actions_taken = [auto_action] if auto_action else ["alert"]
        # Run automated playbooks (Fortinet-style SOAR)
        pb_actions = self._evaluate_playbooks(
            org_id=org_id,
            source=source,
            severity=sev,
            src_ip=src_ip,
            endpoint_id=endpoint_id,
            reason=message,
        )
        for act in pb_actions:
            if act not in actions_taken:
                actions_taken.append(act)

        if auto_action == "block_ip" and src_ip and "block_ip" not in pb_actions:
            self._block_ip(org_id, src_ip, f"IDS {signature_id}: {message}", source)

        action_str = ",".join(actions_taken)
        with db_conn() as conn:
            conn.execute(
                """
                INSERT INTO ids_events (
                    id, org_id, endpoint_id, source, signature_id, severity, category,
                    src_ip, src_port, dst_ip, dst_port, protocol, vlan_id,
                    message, raw_json, action_taken, acknowledged, created_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 0, ?)
                """,
                (
                    event_id,
                    org_id,
                    endpoint_id,
                    source,
                    signature_id,
                    sev,
                    category,
                    src_ip,
                    src_port,
                    dst_ip,
                    dst_port,
                    protocol,
                    vlan_id,
                    message[:500],
                    json.dumps(raw or {}),
                    action_str,
                    now,
                ),
            )
        event = {
            "id": event_id,
            "org_id": org_id,
            "endpoint_id": endpoint_id,
            "source": source,
            "signature_id": signature_id,
            "severity": sev,
            "category": category,
            "src_ip": src_ip,
            "src_port": src_port,
            "dst_ip": dst_ip,
            "dst_port": dst_port,
            "protocol": protocol,
            "vlan_id": vlan_id,
            "message": message,
            "action_taken": action_str,
            "created_at": now,
        }
        ws_manager.publish_sync(org_id, "ids_alert", event)
        if sev in ("critical", "high"):
            try:
                from server.notifications.email_alerts import get_email_config, send_security_alert_async

                ecfg = get_email_config(org_id, include_secrets=False)
                if ecfg.get("alert_mode") == "post_remediation":
                    from server.ai_teams.aegis_fixer import trigger_auto_fix_and_notify_async

                    trigger_auto_fix_and_notify_async(org_id, trigger_reason=f"IDS {signature_id}: {message[:80]}")
                else:
                    send_security_alert_async(
                        org_id,
                        severity=sev,
                        category=f"ids:{category}",
                        title=message[:140],
                        details={"Source": source, "Signature": signature_id, "Src IP": src_ip, "Dst IP": dst_ip, "Dst Port": dst_port, "Action": action_str},
                        src_ip=src_ip,
                        action_type="block_ip" if src_ip else "drive_fabric_100",
                        action_label=f"Block {src_ip} & Remediate" if src_ip else "Fix This Issue Now",
                        action_endpoint_id=endpoint_id,
                        action_target_ref=src_ip,
                        action_params={"ip_address": src_ip, "ids_event_id": event_id},
                    )
            except Exception:
                pass
        return event

    def _block_ip(self, org_id: str, ip_addr: str, reason: str, source: str) -> None:
        if not ip_addr or ip_addr in ("127.0.0.1", "::1", "0.0.0.0"):
            return
        with db_conn() as conn:
            conn.execute(
                """
                INSERT INTO blocked_ips (id, org_id, ip_address, reason, source, created_at)
                VALUES (?, ?, ?, ?, ?, ?)
                ON CONFLICT(org_id, ip_address) DO UPDATE SET reason=excluded.reason, source=excluded.source
                """,
                (new_id("blk"), org_id, ip_addr, reason[:300], source, utcnow()),
            )
            write_audit(conn, org_id, "playbook", "block_ip", ip_addr, {"reason": reason, "source": source})

    def _queue_isolation(self, org_id: str, endpoint_id: str, reason: str) -> None:
        if not endpoint_id:
            return
        with db_conn() as conn:
            ep = conn.execute(
                "SELECT id, status FROM endpoints WHERE id = ? AND org_id = ?",
                (endpoint_id, org_id),
            ).fetchone()
            if not ep:
                return
            conn.execute(
                """
                INSERT INTO mdm_commands (id, org_id, endpoint_id, action, params_json, status, issued_by, created_at)
                VALUES (?, ?, ?, 'isolate_host', ?, 'pending', 'playbook', ?)
                """,
                (new_id("cmd"), org_id, endpoint_id, json.dumps({"reason": reason}), utcnow()),
            )
            conn.execute("UPDATE endpoints SET status = 'isolated' WHERE id = ?", (endpoint_id,))
            write_audit(conn, org_id, "playbook", "isolate_host", endpoint_id, {"reason": reason})

    def _evaluate_playbooks(
        self,
        org_id: str,
        source: str,
        severity: str,
        src_ip: str = "",
        endpoint_id: str | None = None,
        reason: str = "",
    ) -> list[str]:
        executed: list[str] = []
        sev_val = SEVERITY_ORDER.get(severity, 1)
        with db_conn() as conn:
            rows = conn.execute(
                "SELECT * FROM playbooks WHERE org_id = ? AND enabled = 1",
                (org_id,),
            ).fetchall()
        for row in rows:
            pb = dict(row)
            trig = pb["trigger_source"].lower()
            if trig not in ("any", source.lower()):
                continue
            if sev_val < SEVERITY_ORDER.get(pb["min_severity"].lower(), 4):
                continue
            try:
                actions = json.loads(pb["actions_json"])
            except json.JSONDecodeError:
                actions = []
            for act in actions:
                if act == "block_ip" and src_ip:
                    self._block_ip(org_id, src_ip, f"Playbook '{pb['name']}': {reason}", source)
                    executed.append("block_ip")
                elif act == "isolate_endpoint" and endpoint_id:
                    self._queue_isolation(org_id, endpoint_id, f"Playbook '{pb['name']}': {reason}")
                    executed.append("isolate_endpoint")
                elif act == "audit_log":
                    with db_conn() as conn:
                        write_audit(conn, org_id, "playbook", pb["name"], endpoint_id or src_ip, {"reason": reason})
            with db_conn() as conn:
                conn.execute(
                    "UPDATE playbooks SET trigger_count = trigger_count + 1, last_triggered = ? WHERE id = ?",
                    (utcnow(), pb["id"]),
                )
        return executed

    def evaluate_trigger(
        self,
        org_id: str,
        source: str,
        severity: str,
        reason: str,
        endpoint_id: str | None = None,
        src_ip: str = "",
    ) -> list[str]:
        """Trigger playbooks for non-IDS events such as ransomware canary alerts."""
        return self._evaluate_playbooks(org_id, source, severity, src_ip=src_ip, endpoint_id=endpoint_id, reason=reason)

    def ingest_connection(
        self,
        org_id: str,
        src_ip: str,
        dst_ip: str,
        dst_port: int,
        protocol: str = "tcp",
        endpoint_id: str | None = None,
        src_port: int | None = None,
        cooldown_sec: float = 30.0,
    ) -> list[dict[str, Any]]:
        alerts: list[dict[str, Any]] = []
        now = time.monotonic()

        # 1. Port scan detection
        ps_rule = self._get_rule(org_id, "port_scan")
        if ps_rule and src_ip and dst_ip:
            threshold = int(ps_rule["config"].get("threshold_ports", 12))
            window = float(ps_rule["config"].get("window_sec", 30))
            with self._lock:
                dq = self._port_hits[(org_id, src_ip, dst_ip)]
                dq.append((now, int(dst_port)))
                while dq and dq[0][0] < now - window:
                    dq.popleft()
                unique_ports = len({p for _, p in dq})
            if unique_ports >= threshold and self._should_alert(org_id, "port_scan", src_ip, dst_ip, cooldown_sec):
                alerts.append(
                    self.record_event(
                        org_id,
                        "builtin_ids",
                        str(ps_rule["sid"]),
                        ps_rule["severity"],
                        "recon",
                        f"Port scan detected: {src_ip} probed {unique_ports} ports on {dst_ip} within {int(window)}s",
                        endpoint_id=endpoint_id,
                        src_ip=src_ip,
                        src_port=src_port,
                        dst_ip=dst_ip,
                        dst_port=dst_port,
                        protocol=protocol,
                        auto_action=ps_rule["auto_action"],
                    )
                )

        # 2. Suspicious C2 / Backdoor port
        ioc_rule = self._get_rule(org_id, "ioc_ip")
        risky_ports = set(ioc_rule["config"].get("ports", RISKY_C2_PORTS)) if ioc_rule else RISKY_C2_PORTS
        if ioc_rule and dst_port in risky_ports and dst_ip and not dst_ip.startswith("127."):
            if self._should_alert(org_id, f"risky_port_{dst_port}", src_ip, dst_ip, cooldown_sec):
                alerts.append(
                    self.record_event(
                        org_id,
                        "builtin_ids",
                        str(ioc_rule["sid"]),
                        ioc_rule["severity"],
                        "c2",
                        f"Outbound connection to known C2/backdoor port {dst_port} ({src_ip} -> {dst_ip}:{dst_port})",
                        endpoint_id=endpoint_id,
                        src_ip=src_ip,
                        src_port=src_port,
                        dst_ip=dst_ip,
                        dst_port=dst_port,
                        protocol=protocol,
                        auto_action=ioc_rule["auto_action"],
                    )
                )

        # 3. Cross-VLAN lateral movement check
        lat_rule = self._get_rule(org_id, "lateral_vlan")
        if lat_rule and src_ip and dst_ip and _is_private(src_ip) and _is_private(dst_ip):
            src_vlan, src_zone = self._get_zone_for_ip(org_id, src_ip)
            dst_vlan, dst_zone = self._get_zone_for_ip(org_id, dst_ip)
            untrusted = set(lat_rule["config"].get("untrusted_zones", []))
            protected = set(lat_rule["config"].get("protected_zones", []))
            if src_zone in untrusted and dst_zone in protected and src_vlan != dst_vlan:
                if self._should_alert(org_id, "lateral_vlan", src_ip, dst_ip, cooldown_sec):
                    alerts.append(
                        self.record_event(
                            org_id,
                            "builtin_ids",
                            str(lat_rule["sid"]),
                            lat_rule["severity"],
                            "lateral_movement",
                            f"Cross-VLAN lateral movement blocked/flagged: VLAN {src_vlan} ({src_zone}) {src_ip} -> VLAN {dst_vlan} ({dst_zone}) {dst_ip}:{dst_port}",
                            endpoint_id=endpoint_id,
                            src_ip=src_ip,
                            dst_ip=dst_ip,
                            dst_port=dst_port,
                            protocol=protocol,
                            vlan_id=src_vlan,
                            auto_action=lat_rule["auto_action"],
                        )
                    )

        # 4. Periodic C2 Beaconing detector (external non-standard ports only; skip normal HTTPS/Stratum heartbeats)
        beacon_rule = self._get_rule(org_id, "c2_beacon")
        if beacon_rule and endpoint_id and dst_ip and not _is_private(dst_ip) and int(dst_port) not in BENIGN_PERSISTENT_PORTS:
            min_conns = int(beacon_rule["config"].get("min_connections", 6))
            max_cv = float(beacon_rule["config"].get("max_cv", 0.15))
            with self._lock:
                dq = self._beacons[(org_id, endpoint_id, dst_ip, int(dst_port))]
                dq.append(now)
                if len(dq) > 20:
                    dq.popleft()
                times = list(dq)
            if len(times) >= min_conns:
                intervals = [times[i] - times[i - 1] for i in range(1, len(times))]
                mean = statistics.mean(intervals)
                if mean >= 1.0:
                    cv = statistics.pstdev(intervals) / mean if len(intervals) > 1 else 1.0
                    if cv <= max_cv and self._should_alert(org_id, "c2_beacon", src_ip, dst_ip, cooldown_sec * 2):
                        alerts.append(
                            self.record_event(
                                org_id,
                                "builtin_ids",
                                str(beacon_rule["sid"]),
                                beacon_rule["severity"],
                                "c2",
                                f"Periodic C2 beacon pattern detected: {src_ip} -> {dst_ip}:{dst_port} (interval {mean:.1f}s, jitter CV={cv:.2f})",
                                endpoint_id=endpoint_id,
                                src_ip=src_ip,
                                dst_ip=dst_ip,
                                dst_port=dst_port,
                                protocol=protocol,
                                auto_action=beacon_rule["auto_action"],
                            )
                        )

        # 5. Ransomware Lateral SMB/RDP Worm Propagation (SID 9001008)
        rw_rule = self._get_rule(org_id, "ransomware_spread")
        if rw_rule and src_ip and dst_ip and _is_private(dst_ip):
            spread_ports = set(rw_rule["config"].get("ports", [445, 3389, 135, 5985, 5986]))
            if int(dst_port) in spread_ports:
                threshold_h = int(rw_rule["config"].get("threshold_hosts", 3))
                window_s = float(rw_rule["config"].get("window_sec", 30))
                with self._lock:
                    dq_rw = self._rw_spread[(org_id, src_ip)]
                    dq_rw.append((now, dst_ip))
                    while dq_rw and dq_rw[0][0] < now - window_s:
                        dq_rw.popleft()
                    unique_hosts = len({h for _, h in dq_rw})
                if unique_hosts >= threshold_h and self._should_alert(org_id, "ransomware_spread", src_ip, "fleet", cooldown_sec):
                    alerts.append(
                        self.record_event(
                            org_id,
                            "ransomware_shield",
                            str(rw_rule["sid"]),
                            "critical",
                            "ransomware_spread",
                            f"Ransomware lateral propagation detected: {src_ip} swept port {dst_port} across {unique_hosts} internal hosts in {int(window_s)}s",
                            endpoint_id=endpoint_id,
                            src_ip=src_ip,
                            dst_ip=dst_ip,
                            dst_port=dst_port,
                            protocol=protocol,
                            auto_action=rw_rule["auto_action"],
                        )
                    )
        return alerts

    def ingest_auth_failure(
        self,
        org_id: str,
        src_ip: str,
        username: str = "",
        endpoint_id: str | None = None,
    ) -> dict[str, Any] | None:
        rule = self._get_rule(org_id, "brute_force")
        if not rule or not src_ip:
            return None
        threshold = int(rule["config"].get("threshold_attempts", 8))
        window = float(rule["config"].get("window_sec", 60))
        now = time.monotonic()
        with self._lock:
            dq = self._auth_fails[(org_id, src_ip)]
            dq.append(now)
            while dq and dq[0] < now - window:
                dq.popleft()
            count = len(dq)
        if count >= threshold and self._should_alert(org_id, "brute_force", src_ip, username or "auth", 60.0):
            return self.record_event(
                org_id,
                "host_auth",
                str(rule["sid"]),
                rule["severity"],
                "brute_force",
                f"Brute-force detected: {count} failed logins from {src_ip} within {int(window)}s (target={username or 'unknown'})",
                endpoint_id=endpoint_id,
                src_ip=src_ip,
                protocol="auth",
                auto_action=rule["auto_action"],
            )
        return None

    def ingest_arp_entries(
        self,
        org_id: str,
        entries: list[dict[str, str]],
        endpoint_id: str | None = None,
        vlan_id: str | None = None,
    ) -> list[dict[str, Any]]:
        rule = self._get_rule(org_id, "arp_spoof")
        if not rule:
            return []
        alerts: list[dict[str, Any]] = []
        for ent in entries:
            ip_addr = ent.get("ip", "").strip()
            mac = ent.get("mac", "").strip().lower().replace("-", ":")
            if not ip_addr or not mac or mac in ("ff:ff:ff:ff:ff:ff", "00:00:00:00:00:00"):
                continue
            with self._lock:
                prev = self._arp_table.get((org_id, ip_addr))
                self._arp_table[(org_id, ip_addr)] = mac
            if prev and prev != mac and self._should_alert(org_id, "arp_spoof", ip_addr, mac, 60.0):
                alerts.append(
                    self.record_event(
                        org_id,
                        "arp_guard",
                        str(rule["sid"]),
                        rule["severity"],
                        "mitm",
                        f"ARP spoofing / MAC flip detected for {ip_addr}: {prev} -> {mac}",
                        endpoint_id=endpoint_id,
                        src_ip=ip_addr,
                        protocol="arp",
                        vlan_id=vlan_id,
                        raw={"old_mac": prev, "new_mac": mac},
                        auto_action=rule["auto_action"],
                    )
                )
        return alerts

    def ingest_dns_query(
        self,
        org_id: str,
        src_ip: str,
        domain: str,
        endpoint_id: str | None = None,
    ) -> dict[str, Any] | None:
        rule = self._get_rule(org_id, "ioc_domain")
        if not rule or not domain:
            return None
        labels = [l for l in domain.strip(".").split(".") if l]
        if not labels:
            return None
        longest = max(labels, key=len)
        min_len = int(rule["config"].get("min_label_len", 40))
        min_ent = float(rule["config"].get("min_entropy", 3.8))
        ent = _domain_entropy(longest)
        if len(longest) >= min_len and ent >= min_ent and self._should_alert(org_id, "dns_tunnel", src_ip, domain[:40], 60.0):
            return self.record_event(
                org_id,
                "dns_guard",
                str(rule["sid"]),
                rule["severity"],
                "exfiltration",
                f"Possible DNS tunneling query from {src_ip}: label len={len(longest)}, entropy={ent:.2f} ({domain[:80]})",
                endpoint_id=endpoint_id,
                src_ip=src_ip,
                dst_port=53,
                protocol="udp",
                raw={"domain": domain, "entropy": round(ent, 3)},
                auto_action=rule["auto_action"],
            )
        return None

    def ingest_suricata_eve(self, org_id: str, records: list[dict[str, Any]]) -> list[dict[str, Any]]:
        """Parse Suricata EVE-JSON alert/dns/tls/flow events into ERTech AegisShield IDS."""
        created: list[dict[str, Any]] = []
        sev_map = {1: "critical", 2: "high", 3: "medium", 4: "low"}
        for rec in records:
            if not isinstance(rec, dict):
                continue
            ev_type = str(rec.get("event_type", "")).lower()
            src_ip = str(rec.get("src_ip", ""))
            dst_ip = str(rec.get("dest_ip", ""))
            src_port = rec.get("src_port")
            dst_port = rec.get("dest_port")
            proto = str(rec.get("proto", "tcp")).lower()
            if ev_type == "alert":
                alert = rec.get("alert", {}) or {}
                sev = sev_map.get(int(alert.get("severity", 2)), "medium")
                sig_id = f"SUR-{alert.get('signature_id', '0')}"
                msg = str(alert.get("signature", "Suricata alert"))
                cat = str(alert.get("category", "ids")).lower().replace(" ", "_")
                created.append(
                    self.record_event(
                        org_id,
                        "suricata",
                        sig_id,
                        sev,
                        cat,
                        msg,
                        src_ip=src_ip,
                        src_port=src_port,
                        dst_ip=dst_ip,
                        dst_port=dst_port,
                        protocol=proto,
                        raw=rec,
                    )
                )
            elif ev_type == "dns":
                rrname = str((rec.get("dns") or {}).get("rrname", ""))
                ev = self.ingest_dns_query(org_id, src_ip, rrname)
                if ev:
                    created.append(ev)
        return created


ids_engine = IDSEngine()
