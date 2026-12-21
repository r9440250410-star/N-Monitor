import asyncio
import ipaddress
import json
import os
import sqlite3
import time
from datetime import datetime, timezone
from urllib.parse import urlparse
from typing import Dict, List, Set, Any, Optional
import httpx
from fastapi import APIRouter, HTTPException, Query, BackgroundTasks
from fastapi.responses import PlainTextResponse
from pydantic import BaseModel

threat_router = APIRouter(tags=["Threat Intelligence"])

from tenant_context import TenantPath

_FW_DIR = os.path.dirname(os.path.abspath(__file__))
DB_PATH = TenantPath("threat_intel.db", subdir="firewall_engine", default_dir=_FW_DIR)

# Default immutable safety allowlist (Major DNS providers & NTP)
BUILTIN_ALLOWLIST = {
    "1.1.1.1", "1.0.0.1",
    "8.8.8.8", "8.8.4.4",
    "9.9.9.9", "149.112.112.112",
    "208.67.222.222", "208.67.220.220",
    "cloudflare.com", "google.com", "microsoft.com"
}

# State tracking for UI
_sync_in_progress = False
_last_sync_time = 0
_next_sync_time = 0
_latest_feed_stats: Dict[str, Any] = {}


_INIT_THREAT_PATHS: Set[str] = set()

def _connect_db():
    path = os.fspath(DB_PATH)
    if path not in _INIT_THREAT_PATHS:
        _INIT_THREAT_PATHS.add(path)
        init_db()
    return sqlite3.connect(path)

def init_db():
    """Initializes the SQLite Threat Intelligence database with proper indexes."""
    with sqlite3.connect(DB_PATH) as conn:
        conn.execute("PRAGMA journal_mode=WAL")
        conn.execute("PRAGMA synchronous=NORMAL")
        
        # 1. Blocked indicators table
        conn.execute("""
            CREATE TABLE IF NOT EXISTS blocked_indicators (
                indicator TEXT PRIMARY KEY,
                type TEXT NOT NULL,          -- 'ip' or 'fqdn'
                sources TEXT NOT NULL,       -- JSON list of feed names
                first_seen INTEGER NOT NULL,
                last_seen INTEGER NOT NULL,
                active INTEGER DEFAULT 1
            )
        """)
        conn.execute("CREATE INDEX IF NOT EXISTS idx_type_active ON blocked_indicators(type, active)")
        conn.execute("CREATE INDEX IF NOT EXISTS idx_last_seen ON blocked_indicators(last_seen)")

        # 2. Allowlist table
        conn.execute("""
            CREATE TABLE IF NOT EXISTS allowlist (
                indicator TEXT PRIMARY KEY,
                reason TEXT,
                added_at INTEGER NOT NULL
            )
        """)

        # 3. Hourly sync logs
        conn.execute("""
            CREATE TABLE IF NOT EXISTS sync_logs (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                timestamp INTEGER NOT NULL,
                status TEXT NOT NULL,
                ip_count INTEGER NOT NULL,
                fqdn_count INTEGER NOT NULL,
                duration_sec REAL NOT NULL,
                feed_results TEXT NOT NULL,
                message TEXT
            )
        """)

        # 4. Threat hits / match logs table (High-scale logging)
        conn.execute("""
            CREATE TABLE IF NOT EXISTS threat_hits (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                firewall_id TEXT NOT NULL,
                firewall_name TEXT NOT NULL,
                timestamp INTEGER NOT NULL,
                src_ip TEXT NOT NULL,
                dst_ip TEXT NOT NULL,
                src_port INTEGER,
                dst_port INTEGER,
                policy_id TEXT,
                matched_indicator TEXT NOT NULL,
                exact_ip TEXT,
                target_type TEXT NOT NULL,
                feed_sources TEXT NOT NULL,
                direction TEXT DEFAULT 'External',
                action TEXT DEFAULT 'detected',
                protocol TEXT DEFAULT 'TCP',
                service TEXT DEFAULT '',
                status TEXT DEFAULT 'Intercepted',
                log_time TEXT DEFAULT '',
                src_intf TEXT DEFAULT '',
                dst_intf TEXT DEFAULT ''
            )
        """)
        conn.execute("CREATE INDEX IF NOT EXISTS idx_threat_hits_fw ON threat_hits(firewall_id, timestamp)")

        for col, col_type in [
            ("exact_ip", "TEXT"),
            ("protocol", "TEXT DEFAULT 'TCP'"),
            ("service", "TEXT DEFAULT ''"),
            ("status", "TEXT DEFAULT 'Intercepted'"),
            ("log_time", "TEXT DEFAULT ''"),
            ("src_intf", "TEXT DEFAULT ''"),
            ("dst_intf", "TEXT DEFAULT ''")
        ]:
            try:
                conn.execute(f"ALTER TABLE threat_hits ADD COLUMN {col} {col_type}")
            except Exception:
                pass

        # 5. Interface state tracking table
        conn.execute("""
            CREATE TABLE IF NOT EXISTS interface_states (
                firewall_id TEXT NOT NULL,
                firewall_name TEXT,
                interface_name TEXT NOT NULL,
                interface_type TEXT,
                ip_subnet TEXT,
                status TEXT,
                is_admin_down INTEGER DEFAULT 0,
                first_detected INTEGER,
                last_seen INTEGER,
                recovered_at INTEGER,
                is_down INTEGER DEFAULT 0,
                PRIMARY KEY (firewall_id, interface_name)
            )
        """)

        # Seed builtin allowlist
        now = int(time.time())
        for item in BUILTIN_ALLOWLIST:
            conn.execute("""
                INSERT OR IGNORE INTO allowlist (indicator, reason, added_at)
                VALUES (?, 'Builtin Safe Infrastructure', ?)
            """, (item, now))


class FastThreatMatcher:
    """
    Sub-microsecond in-memory threat matching engine for high-scale (3k-4k firewalls).
    Maintains O(1) hash sets for exact public IPs and FQDNs, plus a compiled CIDR network list.
    """
    def __init__(self):
        self.exact_ips: Dict[str, List[str]] = {}
        self.cidr_nets: List[Tuple[Any, List[str]]] = []
        self.exact_fqdns: Dict[str, List[str]] = {}
        self.allowlist: Set[str] = set(BUILTIN_ALLOWLIST)
        self.is_loaded = False
        self.last_load_time = 0

    def load(self):
        t0 = time.time()
        new_exact_ips: Dict[str, List[str]] = {}
        new_cidr_nets: List[Tuple[Any, List[str]]] = []
        new_exact_fqdns: Dict[str, List[str]] = {}
        new_allowlist = set(get_all_allowed())

        try:
            with _connect_db() as conn:
                rows = conn.execute("SELECT indicator, type, sources FROM blocked_indicators WHERE active=1").fetchall()
                for ind, typ, srcs in rows:
                    try:
                        s_list = json.loads(srcs)
                    except Exception:
                        s_list = [srcs]
                    
                    if typ == "ip":
                        if "/" in ind:
                            try:
                                net = ipaddress.ip_network(ind, strict=False)
                                new_cidr_nets.append((net, s_list))
                            except Exception:
                                pass
                        else:
                            new_exact_ips[ind] = s_list
                    else:
                        new_exact_fqdns[ind.lower().strip(".")] = s_list

            self.exact_ips = new_exact_ips
            self.cidr_nets = new_cidr_nets
            self.exact_fqdns = new_exact_fqdns
            self.allowlist = new_allowlist
            self.is_loaded = True
            self.last_load_time = time.time()
            print(f"[FastThreatMatcher] Loaded in {time.time() - t0:.2f}s: {len(self.exact_ips)} exact IPs, {len(self.cidr_nets)} CIDRs, {len(self.exact_fqdns)} FQDNs")
        except Exception as e:
            print(f"[FastThreatMatcher] Error loading matcher: {e}")

    @staticmethod
    def is_private_ip(ip_str: str) -> bool:
        """Fast RFC1918, loopback, link-local, and multicast check."""
        if not ip_str:
            return True
        s = ip_str.strip()
        # Fast prefix checks for common private ranges
        if s.startswith(("10.", "192.168.", "127.", "169.254.", "0.", "::1", "fe80:")):
            return True
        if s.startswith("172."):
            parts = s.split(".")
            if len(parts) >= 2 and parts[1].isdigit():
                sec = int(parts[1])
                if 16 <= sec <= 31:
                    return True
        try:
            ip = ipaddress.ip_address(s)
            return ip.is_private or ip.is_loopback or ip.is_multicast or ip.is_link_local or ip.is_reserved
        except Exception:
            return True  # If invalid IP, treat as private/skip

    def _match_single_ip(self, ip_str: str) -> Optional[Dict[str, Any]]:
        clean_ip = ip_str.strip()
        if clean_ip in self.allowlist:
            return None
        # 1. O(1) hash check for exact IP
        if clean_ip in self.exact_ips:
            return {"indicator": clean_ip, "sources": self.exact_ips[clean_ip]}
        # 2. CIDR subnet check
        try:
            addr = ipaddress.ip_address(clean_ip)
            for net, srcs in self.cidr_nets:
                if addr in net:
                    return {"indicator": str(net), "sources": srcs}
        except Exception:
            pass
        return None

    def _match_single_fqdn(self, domain_str: str) -> Optional[Dict[str, Any]]:
        clean = domain_str.strip().lower().strip(".")
        if clean in self.allowlist:
            return None
        # 1. Exact match
        if clean in self.exact_fqdns:
            return {"indicator": clean, "sources": self.exact_fqdns[clean]}
        # 2. Suffix match (e.g. sub.bad-domain.top matches bad-domain.top)
        parts = clean.split(".")
        for i in range(1, len(parts) - 1):
            parent = ".".join(parts[i:])
            if parent in self.exact_fqdns:
                return {"indicator": parent, "sources": self.exact_fqdns[parent]}
        return None

    def check_traffic_log(self, entry: Dict[str, Any]) -> Optional[Dict[str, Any]]:
        """
        Scans a single FortiGate traffic log record.
        Matches public IPs and FQDNs for both:
        1. User behind firewall hitting Blocked IP or Blocked FQDN (Outbound).
        2. Blocked IP or FQDN targeting firewall or internal IP (Inbound).
        Extracts exact source & destination IP addresses from packet telemetry.
        """
        if not self.is_loaded:
            self.load()

        # Robust extraction from all possible FortiOS syslog & REST API keys
        src_ip = str(entry.get("srcip") or entry.get("src") or entry.get("src_ip") or entry.get("transip") or entry.get("remip") or "").strip()
        dst_ip = str(entry.get("dstip") or entry.get("dst") or entry.get("dst_ip") or entry.get("locip") or "").strip()
        
        # Robust extraction of domain/FQDN from all FortiOS keys (DNS, Web, SSL, Proxy)
        domain = str(
            entry.get("hostname") or 
            entry.get("dstname") or 
            entry.get("qname") or 
            entry.get("domain") or 
            entry.get("sni") or 
            entry.get("server") or 
            entry.get("url") or 
            ""
        ).strip()

        # Clean URL/domain string down to pure host/FQDN
        if domain.startswith(("http://", "https://")):
            parts = domain.split("/")
            domain = parts[2] if len(parts) > 2 else domain
        if "/" in domain:
            domain = domain.split("/")[0]
        if ":" in domain and not domain.startswith("::"):
            domain = domain.split(":")[0]

        policy_id = str(entry.get("policyid") or entry.get("policy_id") or "0")
        try:
            src_port = int(entry.get("srcport") or entry.get("src_port") or 0)
        except Exception:
            src_port = 0
        try:
            dst_port = int(entry.get("dstport") or entry.get("dst_port") or 0)
        except Exception:
            dst_port = 0
        service = str(entry.get("service") or entry.get("app") or "").strip()

        # Robust log timestamp extraction from appliance packet telemetry
        log_ts = 0
        if "eventtime" in entry:
            try:
                raw_ev = int(entry["eventtime"])
                if raw_ev > 1_000_000_000_000_000_000:
                    log_ts = int(raw_ev / 1_000_000_000)
                elif raw_ev > 1_000_000_000_000_000:
                    log_ts = int(raw_ev / 1_000_000)
                elif raw_ev > 1_000_000_000_000:
                    log_ts = int(raw_ev / 1_000)
                else:
                    log_ts = raw_ev
            except Exception:
                pass
        if not log_ts and "_metadata" in entry and isinstance(entry["_metadata"], dict):
            raw_meta = entry["_metadata"].get("timestamp", 0)
            log_ts = int(raw_meta / 1000) if raw_meta > 1_000_000_000_000 else int(raw_meta)
        if not log_ts and "itime" in entry:
            try:
                log_ts = int(entry["itime"])
            except Exception:
                pass
        if not log_ts and "date" in entry and "time" in entry:
            try:
                dt_str = f"{entry['date']} {entry['time']}"
                log_ts = int(datetime.strptime(dt_str, "%Y-%m-%d %H:%M:%S").replace(tzinfo=timezone.utc).timestamp())
            except Exception:
                pass
        if not log_ts:
            log_ts = int(time.time())

        # Protocol mapping
        proto_raw = entry.get("proto") or entry.get("protocol") or 0
        try:
            proto_num = int(proto_raw)
        except Exception:
            proto_num = 0
        proto_map = {1: "ICMP", 6: "TCP", 17: "UDP", 47: "GRE", 50: "ESP", 89: "OSPF"}
        proto_name = proto_map.get(proto_num, "")
        if not proto_name and isinstance(proto_raw, str) and not str(proto_raw).isdigit():
            proto_name = str(proto_raw).upper()

        if proto_name and service and service.upper() != proto_name:
            protocol_display = f"{proto_name} ({service})"
        elif proto_name:
            protocol_display = proto_name
        elif service:
            protocol_display = service
        else:
            protocol_display = "TCP" if (src_port or dst_port) else "IP"

        # Action & status extraction
        raw_action = str(entry.get("action") or entry.get("status") or "intercepted").lower().strip()
        if raw_action in ("deny", "drop", "block", "blocked"):
            status_display = "Blocked (Deny)"
        elif "rst" in raw_action:
            status_display = "Reset (RST)"
        elif "timeout" in raw_action:
            status_display = "Timeout (Dropped)"
        elif raw_action in ("close", "server-rst", "client-rst"):
            status_display = "Terminated (RST)"
        elif raw_action in ("accept", "pass"):
            status_display = "Intercepted (Flagged)"
        else:
            status_display = raw_action.capitalize()

        date_str = str(entry.get("date") or "").strip()
        time_str = str(entry.get("time") or "").strip()
        if date_str and time_str:
            log_time_str = f"{date_str} {time_str}"
        else:
            log_time_str = datetime.fromtimestamp(log_ts, tz=timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")

        src_intf = str(entry.get("srcintf") or entry.get("src_intf") or "")
        dst_intf = str(entry.get("dstintf") or entry.get("dst_intf") or "")

        # 1. Check public destination IP (User behind firewall hitting blocked IP)
        if dst_ip and not self.is_private_ip(dst_ip):
            match = self._match_single_ip(dst_ip)
            if match:
                return {
                    "matched_indicator": match["indicator"],
                    "exact_ip": dst_ip,
                    "target_type": "dst_ip",
                    "matched_value": dst_ip,
                    "feed_sources": match["sources"],
                    "src_ip": src_ip if src_ip else "Internal Client",
                    "dst_ip": dst_ip,
                    "src_port": src_port,
                    "dst_port": dst_port,
                    "service": service or protocol_display,
                    "policy_id": policy_id,
                    "direction": "Outbound" if self.is_private_ip(src_ip) else "External",
                    "timestamp": log_ts,
                    "log_time": log_time_str,
                    "time_str": log_time_str,
                    "protocol": protocol_display,
                    "proto_num": proto_num,
                    "action": raw_action,
                    "status": status_display,
                    "src_intf": src_intf,
                    "dst_intf": dst_intf
                }

        # 2. Check public source IP (External attacker/blocked IP hitting firewall or internal IP)
        if src_ip and not self.is_private_ip(src_ip):
            match = self._match_single_ip(src_ip)
            if match:
                return {
                    "matched_indicator": match["indicator"],
                    "exact_ip": src_ip,
                    "target_type": "src_ip",
                    "matched_value": src_ip,
                    "feed_sources": match["sources"],
                    "src_ip": src_ip,
                    "dst_ip": dst_ip if dst_ip else "Firewall Gateway",
                    "src_port": src_port,
                    "dst_port": dst_port,
                    "service": service or protocol_display,
                    "policy_id": policy_id,
                    "direction": "Inbound",
                    "timestamp": log_ts,
                    "log_time": log_time_str,
                    "time_str": log_time_str,
                    "protocol": protocol_display,
                    "proto_num": proto_num,
                    "action": raw_action,
                    "status": status_display,
                    "src_intf": src_intf,
                    "dst_intf": dst_intf
                }

        # 3. Check extracted domain / FQDN (DNS query or web/HTTP request to blocked FQDN)
        if domain:
            match = self._match_single_fqdn(domain)
            if match:
                return {
                    "matched_indicator": match["indicator"],
                    "exact_ip": domain,
                    "target_type": "fqdn",
                    "matched_value": domain,
                    "feed_sources": match["sources"],
                    "src_ip": src_ip if src_ip else "Internal Client",
                    "dst_ip": dst_ip if (dst_ip and dst_ip != domain) else domain,
                    "src_port": src_port,
                    "dst_port": dst_port,
                    "service": service or protocol_display,
                    "policy_id": policy_id,
                    "direction": "Outbound (DNS/Web)" if self.is_private_ip(src_ip) else "Inbound (FQDN)",
                    "timestamp": log_ts,
                    "log_time": log_time_str,
                    "time_str": log_time_str,
                    "protocol": protocol_display,
                    "proto_num": proto_num,
                    "action": raw_action,
                    "status": status_display,
                    "src_intf": src_intf,
                    "dst_intf": dst_intf
                }

        # 4. If dst_ip contains an FQDN/domain name instead of an IP (e.g. proxy or non-resolved log)
        if dst_ip and not dst_ip.replace(".", "").isdigit() and "." in dst_ip:
            match = self._match_single_fqdn(dst_ip)
            if match:
                return {
                    "matched_indicator": match["indicator"],
                    "exact_ip": dst_ip,
                    "target_type": "fqdn",
                    "matched_value": dst_ip,
                    "feed_sources": match["sources"],
                    "src_ip": src_ip if src_ip else "Internal Client",
                    "dst_ip": dst_ip,
                    "src_port": src_port,
                    "dst_port": dst_port,
                    "service": service or protocol_display,
                    "policy_id": policy_id,
                    "direction": "Outbound (FQDN)" if self.is_private_ip(src_ip) else "External",
                    "timestamp": log_ts,
                    "log_time": log_time_str,
                    "time_str": log_time_str,
                    "protocol": protocol_display,
                    "proto_num": proto_num,
                    "action": raw_action,
                    "status": status_display,
                    "src_intf": src_intf,
                    "dst_intf": dst_intf
                }

        return None

    def prune_old_hits(self, retention_seconds: int = 600):
        """Purges logs and threat hits older than the 10-minute retention window from local DB."""
        cutoff = int(time.time()) - retention_seconds
        try:
            with _connect_db() as conn:
                conn.execute("DELETE FROM threat_hits WHERE timestamp < ?", (cutoff,))
        except Exception as e:
            print(f"[FastThreatMatcher] Error pruning hits: {e}")

    def get_recent_hits(self, fw_id: str, retention_seconds: int = 600) -> List[Dict[str, Any]]:
        """Returns threat hits recorded within the 10-minute retention window with exact IPs and complete flow details."""
        cutoff = int(time.time()) - retention_seconds
        hits = []
        try:
            with _connect_db() as conn:
                conn.row_factory = sqlite3.Row
                rows = conn.execute("""
                    SELECT * FROM threat_hits 
                    WHERE firewall_id = ? AND timestamp >= ? 
                    ORDER BY timestamp DESC
                """, (fw_id, cutoff)).fetchall()
                for r in rows:
                    exact = r["exact_ip"] if "exact_ip" in r.keys() and r["exact_ip"] else r["matched_indicator"]
                    keys = r.keys()
                    protocol = r["protocol"] if "protocol" in keys and r["protocol"] else "TCP"
                    service = r["service"] if "service" in keys and r["service"] else ""
                    action = r["action"] if "action" in keys and r["action"] else "intercepted"
                    status = r["status"] if "status" in keys and r["status"] else "Intercepted"
                    log_time = r["log_time"] if "log_time" in keys and r["log_time"] else datetime.fromtimestamp(r["timestamp"]).strftime("%Y-%m-%d %H:%M:%S")
                    src_intf = r["src_intf"] if "src_intf" in keys and r["src_intf"] else ""
                    dst_intf = r["dst_intf"] if "dst_intf" in keys and r["dst_intf"] else ""

                    hits.append({
                        "id": r["id"],
                        "firewall_id": r["firewall_id"],
                        "firewall_name": r["firewall_name"],
                        "timestamp": r["timestamp"],
                        "time_str": log_time,
                        "log_time": log_time,
                        "src_ip": r["src_ip"] if r["src_ip"] else "Local Appliance",
                        "dst_ip": r["dst_ip"],
                        "exact_ip": exact,
                        "matched_value": exact,
                        "src_port": r["src_port"] if r["src_port"] is not None else 0,
                        "dst_port": r["dst_port"] if r["dst_port"] is not None else 0,
                        "policy_id": r["policy_id"],
                        "matched_indicator": r["matched_indicator"],
                        "target_type": r["target_type"],
                        "feed_sources": json.loads(r["feed_sources"]) if r["feed_sources"] else [],
                        "direction": r["direction"],
                        "action": action,
                        "status": status,
                        "protocol": protocol,
                        "service": service,
                        "src_intf": src_intf,
                        "dst_intf": dst_intf
                    })
        except Exception as e:
            print(f"[FastThreatMatcher] Error reading recent hits: {e}")
        return hits

    def record_hit(self, fw_id: str, fw_name: str, hit: Dict[str, Any], custom_ts: Optional[int] = None):
        """Persists a threat hit to SQLite, enforcing exact flow telemetry, port details, and 10-minute retention."""
        ts = int(custom_ts or hit.get("timestamp") or time.time())
        exact_ip = hit.get("exact_ip") or hit.get("matched_value") or (hit.get("src_ip") if hit.get("target_type") == "src_ip" else hit.get("dst_ip"))
        src_ip = hit.get("src_ip", "")
        dst_ip = hit.get("dst_ip", "")
        src_port = int(hit.get("src_port") or 0)
        dst_port = int(hit.get("dst_port") or 0)
        protocol = hit.get("protocol") or "TCP"
        service = hit.get("service") or ""
        action = hit.get("action") or "intercepted"
        status = hit.get("status") or "Intercepted"
        log_time = hit.get("log_time") or hit.get("time_str") or datetime.fromtimestamp(ts).strftime("%Y-%m-%d %H:%M:%S")
        src_intf = hit.get("src_intf") or ""
        dst_intf = hit.get("dst_intf") or ""

        try:
            with _connect_db() as conn:
                # Deduplicate only truly identical packets (same flow and same timestamp within 2s)
                existing = conn.execute("""
                    SELECT id FROM threat_hits 
                    WHERE firewall_id = ? AND exact_ip = ? AND src_ip = ? AND src_port = ? AND dst_port = ? AND abs(timestamp - ?) <= 2
                """, (fw_id, exact_ip, src_ip, src_port, dst_port, ts)).fetchone()
                if not existing:
                    conn.execute("""
                        INSERT INTO threat_hits (
                            firewall_id, firewall_name, timestamp, src_ip, dst_ip,
                            src_port, dst_port, policy_id, matched_indicator, exact_ip, target_type, feed_sources, direction, action,
                            protocol, service, status, log_time, src_intf, dst_intf
                        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                    """, (
                        fw_id, fw_name, ts,
                        src_ip, dst_ip,
                        src_port, dst_port,
                        str(hit.get("policy_id", "")),
                        hit.get("matched_indicator", ""),
                        exact_ip,
                        hit.get("target_type", "ip"),
                        json.dumps(hit.get("feed_sources", [])),
                        hit.get("direction", "External"),
                        action,
                        protocol, service, status, log_time, src_intf, dst_intf
                    ))
        except Exception as e:
            print(f"[FastThreatMatcher] Error recording hit: {e}")

    def clear_hits_for_firewall(self, fw_id: str):
        """Clears all threat hit records for a specific firewall from SQLite."""
        try:
            with _connect_db() as conn:
                conn.execute("DELETE FROM threat_hits WHERE firewall_id = ?", (fw_id,))
        except Exception as e:
            print(f"[FastThreatMatcher] Error clearing hits for {fw_id}: {e}")

threat_matcher = FastThreatMatcher()


def record_interface_state(fw_id: str, fw_name: str, if_name: str, if_type: str, ip: str, is_admin_down: bool, status: str, now_ts: int):
    """
    Tracks interface lifecycle in SQLite database across polling cycles.
    Preserves exact first_detected timestamp when interface remains down.
    Updates recovered_at when interface returns to UP.
    """
    is_down_val = 1 if (status == "DOWN" and not is_admin_down) else 0
    is_admin_val = 1 if is_admin_down else 0

    try:
        with _connect_db() as conn:
            conn.row_factory = sqlite3.Row
            cur = conn.cursor()
            existing = cur.execute(
                "SELECT * FROM interface_states WHERE firewall_id = ? AND interface_name = ?",
                (fw_id, if_name)
            ).fetchone()

            if existing:
                prev_down = existing["is_down"]
                if is_down_val == 1:
                    if prev_down == 1:
                        # Interface was already DOWN on previous call: keep first_detected identical!
                        cur.execute("""
                            UPDATE interface_states 
                            SET last_seen = ?, ip_subnet = ?, status = ?, is_admin_down = ?, is_down = 1, firewall_name = ?
                            WHERE firewall_id = ? AND interface_name = ?
                        """, (now_ts, ip, status, is_admin_val, fw_name, fw_id, if_name))
                    else:
                        # Interface just transitioned from UP -> DOWN: record new first_detected incident time!
                        cur.execute("""
                            UPDATE interface_states 
                            SET first_detected = ?, last_seen = ?, ip_subnet = ?, status = ?, is_admin_down = ?, is_down = 1, recovered_at = NULL, firewall_name = ?
                            WHERE firewall_id = ? AND interface_name = ?
                        """, (now_ts, now_ts, ip, status, is_admin_val, fw_name, fw_id, if_name))
                else:
                    # Interface is UP or ADMIN DOWN
                    if prev_down == 1:
                        # Interface recovered!
                        cur.execute("""
                            UPDATE interface_states 
                            SET last_seen = ?, recovered_at = ?, ip_subnet = ?, status = ?, is_admin_down = ?, is_down = 0, firewall_name = ?
                            WHERE firewall_id = ? AND interface_name = ?
                        """, (now_ts, now_ts, ip, status, is_admin_val, fw_name, fw_id, if_name))
                    else:
                        cur.execute("""
                            UPDATE interface_states 
                            SET last_seen = ?, ip_subnet = ?, status = ?, is_admin_down = ?, is_down = 0, firewall_name = ?
                            WHERE firewall_id = ? AND interface_name = ?
                        """, (now_ts, ip, status, is_admin_val, fw_name, fw_id, if_name))
            else:
                # Brand new interface recorded for the first time
                cur.execute("""
                    INSERT INTO interface_states (
                        firewall_id, firewall_name, interface_name, interface_type, ip_subnet,
                        status, is_admin_down, first_detected, last_seen, recovered_at, is_down
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, NULL, ?)
                """, (fw_id, fw_name, if_name, if_type, ip, status, is_admin_val, now_ts, now_ts, is_down_val))
    except Exception as e:
        print(f"[InterfaceTracker] Error recording state for {fw_id}:{if_name}: {e}")


def prune_removed_interfaces(
    fw_id: str,
    present_names: Set[str],
    check_system: bool = False,
    check_ipsec: bool = False,
    check_ssl: bool = False,
) -> List[str]:
    """
    Removes stale interface/tunnel rows from SQLite interface_states once they
    no longer exist on the live firewall so deleted tunnels/ports never remain
    stuck as 'DOWN' / Critical alerts.
    Returns list of pruned interface names.
    """
    removed: List[str] = []
    if not (check_system or check_ipsec or check_ssl):
        return removed
    try:
        with _connect_db() as conn:
            conn.row_factory = sqlite3.Row
            rows = conn.execute(
                "SELECT interface_name, interface_type FROM interface_states WHERE firewall_id = ?",
                (fw_id,),
            ).fetchall()
            for r in rows:
                name = r["interface_name"]
                itype = (r["interface_type"] or "").strip()
                if name in present_names:
                    continue
                should_prune = (
                    (itype == "IPsec VPN" and check_ipsec)
                    or (itype == "SSL VPN" and check_ssl)
                    or (itype not in ("IPsec VPN", "SSL VPN") and check_system)
                )
                if should_prune:
                    conn.execute(
                        "DELETE FROM interface_states WHERE firewall_id = ? AND interface_name = ?",
                        (fw_id, name),
                    )
                    removed.append(name)
            if removed:
                print(f"[InterfaceTracker] Pruned removed interface/tunnel state(s) for {fw_id}: {removed}")
    except Exception as e:
        print(f"[InterfaceTracker] Error pruning interfaces for {fw_id}: {e}")
    return removed


def delete_firewall_interface_states(fw_id: str) -> None:
    """Deletes all interface_states rows belonging to a deleted firewall."""
    try:
        with _connect_db() as conn:
            conn.execute("DELETE FROM interface_states WHERE firewall_id = ?", (fw_id,))
    except Exception as e:
        print(f"[InterfaceTracker] Error deleting interface states for {fw_id}: {e}")


def get_down_interface_alerts(fw_id: str) -> List[Dict[str, Any]]:
    """Returns active operational link down events from SQLite with persistent first_detected incident times."""
    alerts = []
    try:
        with _connect_db() as conn:
            conn.row_factory = sqlite3.Row
            rows = conn.execute("""
                SELECT * FROM interface_states 
                WHERE firewall_id = ? AND is_down = 1 AND is_admin_down = 0
                ORDER BY first_detected ASC
            """, (fw_id,)).fetchall()
            for r in rows:
                first_det = r["first_detected"]
                alerts.append({
                    "fw_id": r["firewall_id"],
                    "fw_name": r["firewall_name"],
                    "interface_name": r["interface_name"],
                    "type": r["interface_type"],
                    "ip": r["ip_subnet"],
                    "status": r["status"],
                    "is_admin_down": False,
                    "first_detected": first_det,
                    "first_detected_iso": datetime.fromtimestamp(first_det).strftime("%Y-%m-%d %H:%M:%S"),
                    "incident_time": first_det,
                    "incident_time_iso": datetime.fromtimestamp(first_det).strftime("%Y-%m-%d %H:%M:%S"),
                    "last_seen": r["last_seen"],
                    "description": f"{r['interface_name']} ({r['ip_subnet']}) - {r['status']}"
                })
    except Exception as e:
        print(f"[InterfaceTracker] Error fetching down alerts for {fw_id}: {e}")
    return alerts



def get_all_allowed() -> Set[str]:
    """Returns set of all allowed indicators from database."""
    allowed = set(BUILTIN_ALLOWLIST)
    try:
        with _connect_db() as conn:
            rows = conn.execute("SELECT indicator FROM allowlist").fetchall()
            for r in rows:
                allowed.add(r[0].lower().strip())
    except Exception as e:
        print(f"[ThreatIntel] Error loading allowlist: {e}")
    return allowed


def valid_ip_or_cidr(value: str) -> Optional[str]:
    """Validates and normalizes IPv4/IPv6/CIDR notation, rejecting private/bogon networks."""
    try:
        val = value.strip()
        if not val or val.startswith(("#", ";", "//")):
            return None
        net = ipaddress.ip_network(val, strict=False)
        if net.is_private or net.is_loopback or net.is_multicast or net.is_link_local or net.is_reserved:
            return None
        # Return CIDR if subnet, or single host IP
        return str(net) if "/" in val else str(net.network_address)
    except (ValueError, TypeError):
        return None


def extract_fqdn(line: str) -> Optional[str]:
    """Extracts, cleans, and validates a clean FQDN domain name."""
    line = line.strip().lower()
    if not line or line.startswith(("#", "!", ";", "//")):
        return None
    # Strip hosts file prefixes (e.g. 0.0.0.0 evil.com or 127.0.0.1 evil.com)
    parts = line.split()
    if len(parts) >= 2 and parts[0] in ("0.0.0.0", "127.0.0.1"):
        line = parts[1]
    # Extract hostname if full URL provided (e.g. https://bad-site.com/path)
    if "://" in line:
        try:
            line = urlparse(line).hostname or ""
        except Exception:
            return None
    # Strip any port or trailing path
    line = line.split(":")[0].split("/")[0].strip(".")
    if not line or len(line) < 3 or "." not in line:
        return None
    # Ensure it is not an IP address
    if valid_ip_or_cidr(line):
        return None
    # Valid hostname chars: alphanumeric, dot, hyphen
    if all(c.isalnum() or c in ".-" for c in line) and not line.startswith("-") and not line.endswith("-"):
        return line
    return None


async def fetch_all_feeds() -> Dict[str, Any]:
    """
    Fetches US/Global IP & FQDN feeds asynchronously every 1 hour,
    deduplicates them, validates syntax, strips allowlisted items,
    and upserts into SQLite.
    """
    global _sync_in_progress, _last_sync_time, _next_sync_time, _latest_feed_stats
    if _sync_in_progress:
        return {"status": "Already in progress"}

    _sync_in_progress = True
    start_time = time.time()
    now = int(start_time)
    
    feed_results: Dict[str, Dict[str, Any]] = {}
    ip_map: Dict[str, Set[str]] = {}
    fqdn_map: Dict[str, Set[str]] = {}

    allowed_set = get_all_allowed()

    def add_ip(raw: str, source: str):
        clean = valid_ip_or_cidr(raw)
        if clean and clean.lower() not in allowed_set:
            ip_map.setdefault(clean, set()).add(source)

    def add_fqdn(raw: str, source: str):
        clean = extract_fqdn(raw)
        if clean and clean.lower() not in allowed_set:
            fqdn_map.setdefault(clean, set()).add(source)

    headers = {
        "User-Agent": "FirewallMonitor-ThreatIntel/5.0 (+https://github.com/fortigate-monitor)"
    }

    async with httpx.AsyncClient(timeout=25.0, follow_redirects=True, headers=headers) as client:

        # 1. Spamhaus DROP (Global/US BGP Hijack & Cybercrime CIDRs)
        try:
            r = await client.get("https://www.spamhaus.org/drop/drop_v4.json")
            if r.status_code == 200:
                count = 0
                for line in r.text.splitlines():
                    line = line.strip()
                    if not line:
                        continue
                    try:
                        obj = json.loads(line)
                        if "cidr" in obj:
                            add_ip(obj["cidr"], "Spamhaus-DROP")
                            count += 1
                    except Exception:
                        pass
                feed_results["Spamhaus-DROP"] = {"status": "OK", "count": count, "type": "CIDR"}
            else:
                feed_results["Spamhaus-DROP"] = {"status": f"HTTP {r.status_code}", "count": 0, "type": "CIDR"}
        except Exception as e:
            feed_results["Spamhaus-DROP"] = {"status": f"Error: {str(e)[:40]}", "count": 0, "type": "CIDR"}

        # 2. Proofpoint Emerging Threats (Compromised IPs)
        try:
            r = await client.get("https://rules.emergingthreats.net/blockrules/compromised-ips.txt")
            if r.status_code == 200:
                count = 0
                for line in r.text.splitlines():
                    line = line.strip()
                    if line and not line.startswith("#"):
                        add_ip(line, "EmergingThreats")
                        count += 1
                feed_results["EmergingThreats"] = {"status": "OK", "count": count, "type": "IP"}
            else:
                feed_results["EmergingThreats"] = {"status": f"HTTP {r.status_code}", "count": 0, "type": "IP"}
        except Exception as e:
            feed_results["EmergingThreats"] = {"status": f"Error: {str(e)[:40]}", "count": 0, "type": "IP"}

        # 3. CINS Army (Sentinel IPS Active Bad Guys)
        try:
            r = await client.get("https://cinsscore.com/list/ci-badguys.txt")
            if r.status_code == 200:
                count = 0
                for line in r.text.splitlines():
                    line = line.strip()
                    if line and not line.startswith("#"):
                        add_ip(line, "CINS-Army")
                        count += 1
                feed_results["CINS-Army"] = {"status": "OK", "count": count, "type": "IP"}
            else:
                feed_results["CINS-Army"] = {"status": f"HTTP {r.status_code}", "count": 0, "type": "IP"}
        except Exception as e:
            feed_results["CINS-Army"] = {"status": f"Error: {str(e)[:40]}", "count": 0, "type": "IP"}

        # 4. SANS Internet Storm Center (DShield Top Attacking Subnets)
        try:
            r = await client.get("https://feeds.dshield.org/block.txt")
            if r.status_code == 200:
                count = 0
                for line in r.text.splitlines():
                    line = line.strip()
                    if line and not line.startswith(("#", "Start")):
                        cols = line.split("\t")
                        if len(cols) >= 3:
                            start_ip = cols[0].strip()
                            mask = cols[2].strip()
                            add_ip(f"{start_ip}/{mask}", "SANS-DShield")
                            count += 1
                feed_results["SANS-DShield"] = {"status": "OK", "count": count, "type": "CIDR"}
            else:
                feed_results["SANS-DShield"] = {"status": f"HTTP {r.status_code}", "count": 0, "type": "CIDR"}
        except Exception as e:
            feed_results["SANS-DShield"] = {"status": f"Error: {str(e)[:40]}", "count": 0, "type": "CIDR"}

        # 5. OpenPhish (Live Phishing Domains)
        try:
            r = await client.get("https://openphish.com/feed.txt")
            if r.status_code == 200:
                count = 0
                for line in r.text.splitlines():
                    line = line.strip()
                    if line and not line.startswith("#"):
                        add_fqdn(line, "OpenPhish")
                        count += 1
                feed_results["OpenPhish"] = {"status": "OK", "count": count, "type": "FQDN"}
            else:
                feed_results["OpenPhish"] = {"status": f"HTTP {r.status_code}", "count": 0, "type": "FQDN"}
        except Exception as e:
            feed_results["OpenPhish"] = {"status": f"Error: {str(e)[:40]}", "count": 0, "type": "FQDN"}

        # 6. Phishing Army (Aggregated Phishing Blocklist)
        try:
            # We take a sample or complete feed with reasonable size
            r = await client.get("https://phishing.army/download/phishing_army_blocklist.txt")
            if r.status_code == 200:
                count = 0
                # Stream parse lines
                for line in r.text.splitlines():
                    line = line.strip()
                    if line and not line.startswith("#"):
                        add_fqdn(line, "PhishingArmy")
                        count += 1
                feed_results["PhishingArmy"] = {"status": "OK", "count": count, "type": "FQDN"}
            else:
                feed_results["PhishingArmy"] = {"status": f"HTTP {r.status_code}", "count": 0, "type": "FQDN"}
        except Exception as e:
            feed_results["PhishingArmy"] = {"status": f"Error: {str(e)[:40]}", "count": 0, "type": "FQDN"}

    # Atomic SQLite Commit
    duration = round(time.time() - start_time, 2)
    total_ips = len(ip_map)
    total_fqdns = len(fqdn_map)

    try:
        with _connect_db() as conn:
            cursor = conn.cursor()

            # Batch upsert IPs in chunks of 500
            ip_records = [
                (ip, json.dumps(sorted(sources)), now, now)
                for ip, sources in ip_map.items()
            ]
            for i in range(0, len(ip_records), 500):
                chunk = ip_records[i:i+500]
                cursor.executemany("""
                    INSERT INTO blocked_indicators (indicator, type, sources, first_seen, last_seen, active)
                    VALUES (?, 'ip', ?, ?, ?, 1)
                    ON CONFLICT(indicator) DO UPDATE SET
                        sources = excluded.sources,
                        last_seen = excluded.last_seen,
                        active = 1
                """, chunk)

            # Batch upsert FQDNs in chunks of 500
            fqdn_records = [
                (domain, json.dumps(sorted(sources)), now, now)
                for domain, sources in fqdn_map.items()
            ]
            for i in range(0, len(fqdn_records), 500):
                chunk = fqdn_records[i:i+500]
                cursor.executemany("""
                    INSERT INTO blocked_indicators (indicator, type, sources, first_seen, last_seen, active)
                    VALUES (?, 'fqdn', ?, ?, ?, 1)
                    ON CONFLICT(indicator) DO UPDATE SET
                        sources = excluded.sources,
                        last_seen = excluded.last_seen,
                        active = 1
                """, chunk)

            # Auto-aging: expire entries not seen in any feed for 24 hours (86,400s)
            cursor.execute("UPDATE blocked_indicators SET active = 0 WHERE last_seen < ?", (now - 86400,))

            # Record Sync Log
            status_summary = "Success" if (total_ips > 0 or total_fqdns > 0) else "Partial"
            cursor.execute("""
                INSERT INTO sync_logs (timestamp, status, ip_count, fqdn_count, duration_sec, feed_results, message)
                VALUES (?, ?, ?, ?, ?, ?, ?)
            """, (
                now, status_summary, total_ips, total_fqdns, duration,
                json.dumps(feed_results),
                f"Aggregated {total_ips} active IPs & {total_fqdns} active FQDNs in {duration}s"
            ))
            conn.commit()

        # Update in-memory threat matcher immediately
        threat_matcher.load()

        _last_sync_time = now
        _next_sync_time = now + 3600
        _latest_feed_stats = feed_results

        print(f"[ThreatIntel] Hourly Sync Complete: {total_ips} IPs, {total_fqdns} FQDNs in {duration}s")
        return {
            "status": "Success",
            "ip_count": total_ips,
            "fqdn_count": total_fqdns,
            "duration_sec": duration,
            "feeds": feed_results
        }
    except Exception as e:
        print(f"[ThreatIntel] DB write error: {e}")
        return {"status": "Error", "detail": str(e)}
    finally:
        _sync_in_progress = False


async def hourly_sync_scheduler():
    """Background task running every 3600 seconds (1 hour)."""
    init_db()
    threat_matcher.load()
    print("[ThreatIntel] Hourly Threat Intelligence Aggregator scheduler started.")
    
    # Check if DB has any active records; if empty, run initial sync immediately
    has_data = False
    try:
        with _connect_db() as conn:
            cnt = conn.execute("SELECT count(*) FROM blocked_indicators WHERE active=1").fetchone()[0]
            has_data = (cnt > 0)
    except Exception:
        has_data = False

    if not has_data:
        print("[ThreatIntel] No indicators found in DB. Starting initial threat feed synchronization...")
        await fetch_all_feeds()
    else:
        global _last_sync_time, _next_sync_time
        try:
            with _connect_db() as conn:
                r = conn.execute("SELECT timestamp FROM sync_logs ORDER BY id DESC LIMIT 1").fetchone()
                if r:
                    _last_sync_time = r[0]
                    _next_sync_time = r[0] + 3600
        except Exception:
            pass

    # Hourly loop
    while True:
        await asyncio.sleep(3600)  # Sleep exactly 1 hour
        try:
            print("[ThreatIntel] 1-hour interval reached. Fetching latest global threat feeds...")
            await fetch_all_feeds()
        except Exception as e:
            print(f"[ThreatIntel] Scheduler loop exception: {e}")


# =====================================================================
# FORTIGATE THREAT FEED EXTERNAL CONNECTOR ENDPOINTS
# =====================================================================

@threat_router.get("/feeds/blocked-ips.txt", response_class=PlainTextResponse)
def serve_blocked_ips():
    """
    Exposes clean plain-text list of active blocked IPs and CIDRs
    for FortiGate External Threat Feed Connectors.
    One entry per line, strictly deduplicated and validated.
    """
    try:
        with _connect_db() as conn:
            rows = conn.execute("""
                SELECT indicator FROM blocked_indicators 
                WHERE type='ip' AND active=1 
                ORDER BY indicator ASC
            """).fetchall()
        return "\n".join(r[0] for r in rows)
    except Exception as e:
        return f"# Error generating IP feed: {e}"


@threat_router.get("/feeds/blocked-fqdns.txt", response_class=PlainTextResponse)
def serve_blocked_fqdns():
    """
    Exposes clean plain-text list of active blocked FQDN domain names
    for FortiGate DNS / Domain Threat Feed Connectors.
    One entry per line, strictly deduplicated and validated.
    """
    try:
        with _connect_db() as conn:
            rows = conn.execute("""
                SELECT indicator FROM blocked_indicators 
                WHERE type='fqdn' AND active=1 
                ORDER BY indicator ASC
            """).fetchall()
        return "\n".join(r[0] for r in rows)
    except Exception as e:
        return f"# Error generating FQDN feed: {e}"


# =====================================================================
# REST API FOR UI MANAGEMENT & STATUS
# =====================================================================

class AllowlistRequest(BaseModel):
    indicator: str
    reason: Optional[str] = "Manual Safe Allowlist"

class CustomBlockRequest(BaseModel):
    indicator: str
    reason: Optional[str] = "Manual User Block"


@threat_router.post("/api/threat-intel/blocked-indicators")
def add_custom_blocked_indicator(req: CustomBlockRequest):
    """Allows user to manually define an IP, CIDR subnet, or FQDN to block immediately across the fleet."""
    raw = req.indicator.strip()
    if not raw:
        raise HTTPException(status_code=400, detail="Indicator cannot be empty")
    
    clean_ip = valid_ip_or_cidr(raw)
    clean_fqdn = extract_fqdn(raw)
    
    if clean_ip:
        ind = clean_ip
        ind_type = "ip"
    elif clean_fqdn:
        ind = clean_fqdn
        ind_type = "fqdn"
    else:
        # Check if user entered a raw domain like evil.com or badsite.org
        raw_clean = raw.lower().strip().strip(".")
        if all(c.isalnum() or c in ".-" for c in raw_clean) and "." in raw_clean and len(raw_clean) >= 3:
            ind = raw_clean
            ind_type = "fqdn"
        else:
            raise HTTPException(status_code=400, detail="Invalid indicator format. Must be a valid public IP, CIDR subnet, or domain name.")

    now = int(time.time())
    try:
        with _connect_db() as conn:
            # Strip from safe allowlist if previously added
            conn.execute("DELETE FROM allowlist WHERE indicator = ?", (ind,))
            # Upsert into blocked_indicators with active=1 and User-Defined source
            conn.execute("""
                INSERT INTO blocked_indicators (indicator, type, sources, first_seen, last_seen, active)
                VALUES (?, ?, '["User-Defined"]', ?, ?, 1)
                ON CONFLICT(indicator) DO UPDATE SET active = 1, last_seen = excluded.last_seen
            """, (ind, ind_type, now, now))
            conn.commit()

        # Reload in-memory ultra-fast matcher immediately
        threat_matcher.load()
        return {"message": f"Successfully blocked {ind}", "indicator": ind, "type": ind_type}
    except Exception as e:
        raise HTTPException(status_code=500, detail=f"Error blocking indicator: {e}")


@threat_router.delete("/api/threat-intel/blocked-indicators/{indicator}")
def deactivate_blocked_indicator(indicator: str):
    """Deactivates a blocked indicator (sets active=0)."""
    ind = indicator.strip().lower()
    try:
        with _connect_db() as conn:
            conn.execute("UPDATE blocked_indicators SET active = 0 WHERE indicator = ?", (ind,))
            conn.commit()
        threat_matcher.load()
        return {"message": f"Deactivated '{ind}' from active blocking"}
    except Exception as e:
        raise HTTPException(status_code=500, detail=str(e))


@threat_router.get("/api/threat-intel/summary")
def get_threat_summary():
    """Returns high-level statistics, feed status, and sync countdown."""
    global _last_sync_time, _next_sync_time, _sync_in_progress, _latest_feed_stats
    now = int(time.time())
    if _next_sync_time > now:
        next_in_seconds = _next_sync_time - now
    elif _last_sync_time > 0:
        elapsed = (now - _last_sync_time) % 3600
        next_in_seconds = max(60, 3600 - elapsed)
    else:
        next_in_seconds = 3600

    ip_count = 0
    fqdn_count = 0
    allowlist_count = 0
    recent_logs = []

    try:
        with _connect_db() as conn:
            ip_count = conn.execute("SELECT count(*) FROM blocked_indicators WHERE type='ip' AND active=1").fetchone()[0]
            fqdn_count = conn.execute("SELECT count(*) FROM blocked_indicators WHERE type='fqdn' AND active=1").fetchone()[0]
            allowlist_count = conn.execute("SELECT count(*) FROM allowlist").fetchone()[0]

            # Fetch last sync log if not in memory
            log_row = conn.execute("""
                SELECT id, timestamp, status, ip_count, fqdn_count, duration_sec, feed_results, message 
                FROM sync_logs ORDER BY id DESC LIMIT 1
            """).fetchone()
            if log_row:
                if not _last_sync_time:
                    _last_sync_time = log_row[1]
                    _next_sync_time = log_row[1] + 3600
                    next_in_seconds = max(0, _next_sync_time - now)
                if not _latest_feed_stats:
                    try:
                        _latest_feed_stats = json.loads(log_row[6])
                    except Exception:
                        pass
    except Exception as e:
        print(f"[ThreatIntel] Error querying summary: {e}")

    # Standard feed list metadata
    default_feeds = [
        {"name": "Spamhaus-DROP", "provider": "The Spamhaus Project (Global)", "type": "BGP Hijack & Crime CIDRs", "interval": "Every 1 hour"},
        {"name": "EmergingThreats", "provider": "Proofpoint (US)", "type": "Active Compromised IPs", "interval": "Every 1 hour"},
        {"name": "CINS-Army", "provider": "Sentinel IPS (US)", "type": "High-Confidence Scanners", "interval": "Every 1 hour"},
        {"name": "SANS-DShield", "provider": "SANS Institute (US)", "type": "Top Attacking /24 Subnets", "interval": "Every 1 hour"},
        {"name": "OpenPhish", "provider": "OpenPhish Global Feed", "type": "Active Zero-Day Phishing Domains", "interval": "Every 1 hour"},
        {"name": "PhishingArmy", "provider": "Phishing Army Collective", "type": "Verified Phishing FQDNs", "interval": "Every 1 hour"},
    ]

    for f in default_feeds:
        stats = _latest_feed_stats.get(f["name"], {})
        f["status"] = stats.get("status", "Standby")
        f["count"] = stats.get("count", 0)

    return {
        "sync_in_progress": _sync_in_progress,
        "last_sync_timestamp": _last_sync_time,
        "next_sync_seconds": next_in_seconds,
        "total_active_ips": ip_count,
        "total_active_fqdns": fqdn_count,
        "total_active_indicators": ip_count + fqdn_count,
        "allowlist_count": allowlist_count,
        "feeds": default_feeds,
        "fortigate_urls": {
            "blocked_ips_feed": "/feeds/blocked-ips.txt",
            "blocked_fqdns_feed": "/feeds/blocked-fqdns.txt"
        }
    }


@threat_router.get("/api/threat-intel/indicators")
def get_indicators(
    search: Optional[str] = Query(None, description="Search indicator or source"),
    type: Optional[str] = Query("all", description="'all', 'ip', or 'fqdn'"),
    active_only: bool = Query(True, description="Only active non-expired indicators"),
    page: int = Query(1, ge=1),
    page_size: int = Query(50, ge=10, le=200)
):
    """Returns paginated, searchable list of blocked indicators."""
    offset = (page - 1) * page_size
    query_parts = []
    params = []

    if active_only:
        query_parts.append("active = 1")
    if type in ("ip", "fqdn"):
        query_parts.append("type = ?")
        params.append(type)
    if search:
        search_clean = f"%{search.strip().lower()}%"
        query_parts.append("(indicator LIKE ? OR sources LIKE ?)")
        params.extend([search_clean, search_clean])

    where_clause = ("WHERE " + " AND ".join(query_parts)) if query_parts else ""

    try:
        with _connect_db() as conn:
            conn.row_factory = sqlite3.Row
            count_sql = f"SELECT count(*) FROM blocked_indicators {where_clause}"
            total_items = conn.execute(count_sql, params).fetchone()[0]

            data_sql = f"""
                SELECT indicator, type, sources, first_seen, last_seen, active 
                FROM blocked_indicators {where_clause}
                ORDER BY last_seen DESC, indicator ASC
                LIMIT ? OFFSET ?
            """
            rows = conn.execute(data_sql, params + [page_size, offset]).fetchall()

            items = []
            for r in rows:
                try:
                    srcs = json.loads(r["sources"])
                except Exception:
                    srcs = [r["sources"]]
                items.append({
                    "indicator": r["indicator"],
                    "type": r["type"],
                    "sources": srcs,
                    "first_seen": r["first_seen"],
                    "last_seen": r["last_seen"],
                    "active": bool(r["active"])
                })

            total_pages = (total_items + page_size - 1) // page_size
            return {
                "items": items,
                "total": total_items,
                "page": page,
                "page_size": page_size,
                "total_pages": total_pages
            }
    except Exception as e:
        raise HTTPException(status_code=500, detail=f"Error querying indicators: {e}")


@threat_router.post("/api/threat-intel/sync-now")
async def trigger_manual_sync(background_tasks: BackgroundTasks):
    """Triggers an immediate threat feed sync."""
    global _sync_in_progress
    if _sync_in_progress:
        return {"message": "Sync is already running. Please wait a few moments."}
    
    background_tasks.add_task(fetch_all_feeds)
    return {"message": "Threat intelligence feed synchronization started in background."}


@threat_router.get("/api/threat-intel/allowlist")
def get_allowlist():
    """Returns all custom safe allowlist entries."""
    try:
        with _connect_db() as conn:
            conn.row_factory = sqlite3.Row
            rows = conn.execute("SELECT indicator, reason, added_at FROM allowlist ORDER BY added_at DESC").fetchall()
            return [dict(r) for r in rows]
    except Exception as e:
        raise HTTPException(status_code=500, detail=str(e))


@threat_router.post("/api/threat-intel/allowlist")
def add_to_allowlist(req: AllowlistRequest):
    """Adds an indicator to allowlist and immediately deactivates it from blocklist."""
    ind = req.indicator.strip().lower()
    if not ind:
        raise HTTPException(status_code=400, detail="Indicator cannot be empty")

    now = int(time.time())
    try:
        with _connect_db() as conn:
            conn.execute("""
                INSERT OR REPLACE INTO allowlist (indicator, reason, added_at)
                VALUES (?, ?, ?)
            """, (ind, req.reason or "User Allowed", now))

            # Deactivate immediately if present in blocked_indicators
            conn.execute("UPDATE blocked_indicators SET active = 0 WHERE indicator = ?", (ind,))
            conn.commit()
        threat_matcher.load()
        return {"message": f"Successfully allowed '{ind}'"}
    except Exception as e:
        raise HTTPException(status_code=500, detail=str(e))


@threat_router.delete("/api/threat-intel/allowlist/{indicator}")
def remove_from_allowlist(indicator: str):
    """Removes an indicator from the allowlist and restores it to active blocked if present in threat DB."""
    ind = indicator.strip().lower()
    if ind in BUILTIN_ALLOWLIST:
        raise HTTPException(status_code=400, detail="Cannot remove critical system DNS/infrastructure allowlist entries.")

    try:
        with _connect_db() as conn:
            conn.execute("DELETE FROM allowlist WHERE indicator = ?", (ind,))
            # Reactivate if it was in blocked_indicators
            conn.execute("UPDATE blocked_indicators SET active = 1 WHERE indicator = ?", (ind,))
            conn.commit()
        threat_matcher.load()
        return {"message": f"Removed '{ind}' from allowlist."}
    except Exception as e:
        raise HTTPException(status_code=500, detail=str(e))


@threat_router.get("/api/threat-intel/sync-logs")
def get_sync_logs():
    """Returns the last 20 hourly synchronization logs."""
    try:
        with _connect_db() as conn:
            conn.row_factory = sqlite3.Row
            rows = conn.execute("""
                SELECT id, timestamp, status, ip_count, fqdn_count, duration_sec, feed_results, message 
                FROM sync_logs ORDER BY id DESC LIMIT 20
            """).fetchall()
            logs = []
            for r in rows:
                item = dict(r)
                try:
                    item["feed_results"] = json.loads(item["feed_results"])
                except Exception:
                    pass
                logs.append(item)
            return logs
    except Exception as e:
        raise HTTPException(status_code=500, detail=str(e))


@threat_router.get("/api/threat-intel/hits")
def get_fleet_threat_hits(limit: int = Query(50, ge=1, le=200)):
    """Returns recent threat hits across all firewalls."""
    try:
        with _connect_db() as conn:
            conn.row_factory = sqlite3.Row
            rows = conn.execute("""
                SELECT id, firewall_id, firewall_name, timestamp, src_ip, dst_ip,
                       src_port, dst_port, policy_id, matched_indicator, exact_ip, target_type, feed_sources, direction, action
                FROM threat_hits ORDER BY id DESC LIMIT ?
            """, (limit,)).fetchall()
            hits = []
            for r in rows:
                item = dict(r)
                if not item.get("exact_ip"):
                    item["exact_ip"] = item.get("matched_indicator")
                try:
                    item["feed_sources"] = json.loads(item["feed_sources"])
                except Exception:
                    pass
                hits.append(item)
            return hits
    except Exception as e:
        raise HTTPException(status_code=500, detail=str(e))


@threat_router.get("/api/threat-intel/hits/{fw_id}")
def get_firewall_threat_hits(fw_id: str, limit: int = Query(20, ge=1, le=100)):
    """Returns threat hits for a specific firewall."""
    try:
        with _connect_db() as conn:
            conn.row_factory = sqlite3.Row
            rows = conn.execute("""
                SELECT id, firewall_id, firewall_name, timestamp, src_ip, dst_ip,
                       src_port, dst_port, policy_id, matched_indicator, exact_ip, target_type, feed_sources, direction, action
                FROM threat_hits WHERE firewall_id = ? ORDER BY id DESC LIMIT ?
            """, (fw_id, limit)).fetchall()
            hits = []
            for r in rows:
                item = dict(r)
                if not item.get("exact_ip"):
                    item["exact_ip"] = item.get("matched_indicator")
                try:
                    item["feed_sources"] = json.loads(item["feed_sources"])
                except Exception:
                    pass
                hits.append(item)
            return hits
    except Exception as e:
        raise HTTPException(status_code=500, detail=str(e))
