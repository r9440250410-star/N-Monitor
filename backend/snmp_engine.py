import asyncio
from datetime import datetime, timezone
import json
import os
import re
import sqlite3
import time
from typing import Any, Dict, List, Optional, Tuple
import uuid

from fastapi import APIRouter, HTTPException
from fastapi.responses import PlainTextResponse
import httpx
from pydantic import BaseModel
from monitoring_store import record_monitoring_event
from pysnmp.hlapi.v3arch.asyncio import (
    CommunityData,
    ContextData,
    ObjectIdentity,
    ObjectType,
    SnmpEngine,
    UdpTransportTarget,
    UsmUserData,
    bulk_walk_cmd,
    get_cmd,
    usmAesCfb128Protocol,
    usmAesCfb192Protocol,
    usmAesCfb256Protocol,
    usmDESPrivProtocol,
    usmHMAC128SHA224AuthProtocol,
    usmHMAC192SHA256AuthProtocol,
    usmHMAC256SHA384AuthProtocol,
    usmHMAC384SHA512AuthProtocol,
    usmHMACMD5AuthProtocol,
    usmHMACSHAAuthProtocol,
    usmNoAuthProtocol,
    usmNoPrivProtocol,
    walk_cmd,
)

from tenant_context import TenantPath, reset_current_account_id, set_current_account_id
from user_auth import list_active_account_ids

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
SNMP_TARGETS_FILE = TenantPath("snmp_targets.json")
SNMP_CONFIG_FILE = TenantPath("snmp_config.json")
SNMP_CACHE_FILE = TenantPath("snmp_cache.json")
SNMP_METRICS_DB = TenantPath("snmp_metrics.db")
RETENTION_30D_SECONDS = 30 * 86400

snmp_router = APIRouter()


def _init_snmp_metrics_db() -> None:
    conn = sqlite3.connect(SNMP_METRICS_DB)
    try:
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS snmp_metrics (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                target_id TEXT NOT NULL,
                ts INTEGER NOT NULL,
                cpu_pct REAL NOT NULL,
                mem_pct REAL NOT NULL,
                sessions INTEGER NOT NULL
            )
            """
        )
        conn.execute(
            "CREATE INDEX IF NOT EXISTS idx_snmp_metrics_target_ts ON snmp_metrics(target_id, ts)"
        )
        conn.commit()
    finally:
        conn.close()


def _record_snmp_metric(target_id: str, ts: int, cpu_pct: float, mem_pct: float, sessions: int) -> None:
    try:
        _init_snmp_metrics_db()
        cutoff = int(ts) - RETENTION_30D_SECONDS
        conn = sqlite3.connect(SNMP_METRICS_DB)
        try:
            conn.execute(
                "INSERT INTO snmp_metrics (target_id, ts, cpu_pct, mem_pct, sessions) VALUES (?, ?, ?, ?, ?)",
                (target_id, int(ts), float(cpu_pct), float(mem_pct), int(sessions)),
            )
            conn.execute("DELETE FROM snmp_metrics WHERE ts < ?", (cutoff,))
            conn.commit()
        finally:
            conn.close()
    except Exception:
        pass


def _query_snmp_metrics(target_id: str, window_seconds: int = 86400) -> Dict[str, List[Dict[str, Any]]]:
    win = max(300, min(RETENTION_30D_SECONDS, int(window_seconds or 86400)))
    since_ts = int(time.time()) - win
    _init_snmp_metrics_db()
    conn = sqlite3.connect(SNMP_METRICS_DB)
    try:
        rows = conn.execute(
            "SELECT ts, cpu_pct, mem_pct, sessions FROM snmp_metrics WHERE target_id = ? AND ts >= ? ORDER BY ts ASC",
            (target_id, since_ts),
        ).fetchall()
        if len(rows) < 2:
            prev_row = conn.execute(
                "SELECT ts, cpu_pct, mem_pct, sessions FROM snmp_metrics WHERE target_id = ? AND ts < ? ORDER BY ts DESC LIMIT 1",
                (target_id, since_ts),
            ).fetchone()
            if prev_row:
                rows = [prev_row] + list(rows)
    finally:
        conn.close()

    if len(rows) > 360:
        step = len(rows) / 360.0
        rows = [rows[int(i * step)] for i in range(360)]

    cpu_s: List[Dict[str, Any]] = []
    mem_s: List[Dict[str, Any]] = []
    sess_s: List[Dict[str, Any]] = []
    for ts_v, c_v, m_v, s_v in rows:
        dt_obj = datetime.fromtimestamp(int(ts_v), tz=timezone.utc)
        t_str = dt_obj.strftime("%Y-%m-%d %H:%M:%S")
        t_short = dt_obj.strftime("%H:%M:%S")
        cpu_s.append({"ts": int(ts_v), "value": round(float(c_v), 1), "time_str": t_str, "time_short": t_short})
        mem_s.append({"ts": int(ts_v), "value": round(float(m_v), 1), "time_str": t_str, "time_short": t_short})
        sess_s.append({"ts": int(ts_v), "value": float(s_v), "time_str": t_str, "time_short": t_short})

    return {
        "cpu_time_series": cpu_s,
        "mem_time_series": mem_s,
        "session_time_series": sess_s,
    }


_init_snmp_metrics_db()

# Standard MIB OID Prefixes
OID_SYS_DESCR = "1.3.6.1.2.1.1.1.0"
OID_SYS_OBJECT_ID = "1.3.6.1.2.1.1.2.0"
OID_SYS_UPTIME = "1.3.6.1.2.1.1.3.0"
OID_SYS_NAME = "1.3.6.1.2.1.1.5.0"
OID_SYS_LOCATION = "1.3.6.1.2.1.1.6.0"

# UCD-SNMP-MIB (Linux Net-SNMP)
OID_UCD_CPU_USER = "1.3.6.1.4.1.2021.11.9.0"
OID_UCD_CPU_SYS = "1.3.6.1.4.1.2021.11.10.0"
OID_UCD_CPU_IDLE = "1.3.6.1.4.1.2021.11.11.0"
OID_UCD_CPU_RAW_USER = "1.3.6.1.4.1.2021.11.50.0"
OID_UCD_CPU_RAW_NICE = "1.3.6.1.4.1.2021.11.51.0"
OID_UCD_CPU_RAW_SYS = "1.3.6.1.4.1.2021.11.52.0"
OID_UCD_CPU_RAW_IDLE = "1.3.6.1.4.1.2021.11.53.0"
OID_UCD_CPU_RAW_WAIT = "1.3.6.1.4.1.2021.11.54.0"
OID_UCD_CPU_RAW_SOFTIRQ = "1.3.6.1.4.1.2021.11.61.0"
OID_UCD_LOAD_1 = "1.3.6.1.4.1.2021.10.1.3.1"
OID_UCD_LOAD_5 = "1.3.6.1.4.1.2021.10.1.3.2"
OID_UCD_LOAD_15 = "1.3.6.1.4.1.2021.10.1.3.3"
OID_UCD_MEM_TOTAL = "1.3.6.1.4.1.2021.4.5.0"
OID_UCD_MEM_AVAIL = "1.3.6.1.4.1.2021.4.6.0"
OID_UCD_MEM_BUFFER = "1.3.6.1.4.1.2021.4.14.0"
OID_UCD_MEM_CACHED = "1.3.6.1.4.1.2021.4.15.0"
OID_UCD_DSK_PATH = "1.3.6.1.4.1.2021.9.1.2"
OID_UCD_DSK_TOTAL = "1.3.6.1.4.1.2021.9.1.6"
OID_UCD_DSK_USED = "1.3.6.1.4.1.2021.9.1.8"
OID_UCD_DSK_PCT = "1.3.6.1.4.1.2021.9.1.9"

# FORTINET-FORTIGATE-MIB (FortiGate Firewall SNMP)
OID_FG_SYS_VER = "1.3.6.1.4.1.12356.101.4.1.1.0"
OID_FG_CPU = "1.3.6.1.4.1.12356.101.4.1.3.0"
OID_FG_MEM = "1.3.6.1.4.1.12356.101.4.1.4.0"
OID_FG_MEM_CAP = "1.3.6.1.4.1.12356.101.4.1.5.0"
OID_FG_DISK_USED = "1.3.6.1.4.1.12356.101.4.1.6.0"
OID_FG_DISK_CAP = "1.3.6.1.4.1.12356.101.4.1.7.0"
OID_FG_SESS = "1.3.6.1.4.1.12356.101.4.1.8.0"
OID_FG_LOW_MEM = "1.3.6.1.4.1.12356.101.4.1.9.0"
OID_FG_LOW_MEM_CAP = "1.3.6.1.4.1.12356.101.4.1.10.0"
OID_FG_SES_RATE1 = "1.3.6.1.4.1.12356.101.4.1.11.0"
OID_FG_UPTIME = "1.3.6.1.4.1.12356.101.4.1.20.0"
OID_FG_PROC_USAGE = "1.3.6.1.4.1.12356.101.4.4.2.1.2"
OID_FG_VWL_HC_NAME = "1.3.6.1.4.1.12356.101.4.9.2.1.2"
OID_FG_VWL_HC_LATENCY = "1.3.6.1.4.1.12356.101.4.9.2.1.4"
OID_FG_LIC_DESC = "1.3.6.1.4.1.12356.101.4.6.3.1.2.1.1"
OID_FG_LIC_EXPIRY = "1.3.6.1.4.1.12356.101.4.6.3.1.2.1.2"
OID_FG_HA_MODE = "1.3.6.1.4.1.12356.101.13.1.1.0"
OID_FG_HA_SERIAL = "1.3.6.1.4.1.12356.101.13.2.1.1.2"
OID_FG_HA_SYNC_STATUS = "1.3.6.1.4.1.12356.101.13.2.1.1.12"
OID_FG_HA_MASTER_SERIAL = "1.3.6.1.4.1.12356.101.13.2.1.1.16"
OID_FG_VPN_P1_NAME = "1.3.6.1.4.1.12356.101.12.2.2.1.2"
OID_FG_VPN_P2_NAME = "1.3.6.1.4.1.12356.101.12.2.2.1.3"
OID_FG_VPN_REM_GW = "1.3.6.1.4.1.12356.101.12.2.2.1.4"
OID_FG_VPN_STATUS = "1.3.6.1.4.1.12356.101.12.2.2.1.20"
OID_FG_SSL_USERS = "1.3.6.1.4.1.12356.101.12.2.3.1.2"
OID_FG_IPS_DETECTED = "1.3.6.1.4.1.12356.101.9.2.1.1.2"
OID_FG_IPS_BLOCKED = "1.3.6.1.4.1.12356.101.9.2.1.1.3"
OID_FG_AV_DETECTED = "1.3.6.1.4.1.12356.101.10.1.2.1.2"
OID_FG_AV_BLOCKED = "1.3.6.1.4.1.12356.101.10.1.2.1.3"

KNOWN_SERVICE_PORTS = {
    "sshd": [22],
    "nginx": [80, 443],
    "httpd": [80, 443],
    "apache2": [80, 443],
    "mysqld": [3306],
    "mariadbd": [3306],
    "postgres": [5432],
    "redis": [6379],
    "valkey": [6379],
    "snmpd": [161],
    "uvicorn": [8443, 8000],
    "gunicorn": [8000],
    "dockerd": [2375, 2376],
    "sqlservr": [1433],
    "w3wp": [80, 443],
    "winrm": [5985, 5986],
    "termservice": [3389],
    "svchost": [135, 3389, 5985],
}

# HOST-RESOURCES-MIB
OID_HR_PROC_LOAD = "1.3.6.1.2.1.25.3.3.1.2"
OID_HR_STORAGE_TYPE = "1.3.6.1.2.1.25.2.3.1.2"
OID_HR_STORAGE_DESCR = "1.3.6.1.2.1.25.2.3.1.3"
OID_HR_STORAGE_UNITS = "1.3.6.1.2.1.25.2.3.1.4"
OID_HR_STORAGE_SIZE = "1.3.6.1.2.1.25.2.3.1.5"
OID_HR_STORAGE_USED = "1.3.6.1.2.1.25.2.3.1.6"
OID_HR_DEV_TYPE = "1.3.6.1.2.1.25.3.2.1.2"
OID_HR_DEV_DESCR = "1.3.6.1.2.1.25.3.2.1.3"
OID_HR_DISK_CAP = "1.3.6.1.2.1.25.3.6.1.4"

OID_HR_SWRUN_NAME = "1.3.6.1.2.1.25.4.2.1.2"
OID_HR_SWRUN_PARAMS = "1.3.6.1.2.1.25.4.2.1.5"
OID_HR_SWRUN_STATUS = "1.3.6.1.2.1.25.4.2.1.7"
OID_HR_SWRUN_PERF_CPU = "1.3.6.1.2.1.25.5.1.1.1"
OID_HR_SWRUN_PERF_MEM = "1.3.6.1.2.1.25.5.1.1.2"

# TCP-MIB & UDP-MIB
OID_TCP_CURR_ESTAB = "1.3.6.1.2.1.6.9.0"
OID_TCP_CONN_STATE = "1.3.6.1.2.1.6.13.1.1"        # legacy IPv4
OID_TCP_CONNECTION_STATE = "1.3.6.1.2.1.6.19.1.7"  # RFC4022 v4/v6 active connections
OID_TCP_LISTENER_PROCESS = "1.3.6.1.2.1.6.20.1.4"  # RFC4022 v4/v6 listening ports -> PID
OID_UDP_LOCAL_PORT = "1.3.6.1.2.1.7.5.1.2"
OID_UDP_ENDPOINT_PROCESS = "1.3.6.1.2.1.7.7.1.8"

# UCD-SNMP-MIB::dskTable
OID_UCD_DSK_PATH = "1.3.6.1.4.1.2021.9.1.2"
OID_UCD_DSK_TOTAL = "1.3.6.1.4.1.2021.9.1.6"
OID_UCD_DSK_USED = "1.3.6.1.4.1.2021.9.1.8"
OID_UCD_DSK_PERCENT = "1.3.6.1.4.1.2021.9.1.9"

# IF-MIB & IP-MIB
OID_IF_DESCR = "1.3.6.1.2.1.2.2.1.2"
OID_IF_MTU = "1.3.6.1.2.1.2.2.1.4"
OID_IF_SPEED = "1.3.6.1.2.1.2.2.1.5"
OID_IF_ADMIN_STATUS = "1.3.6.1.2.1.2.2.1.7"
OID_IF_OPER_STATUS = "1.3.6.1.2.1.2.2.1.8"
OID_IF_IN_OCTETS = "1.3.6.1.2.1.2.2.1.10"
OID_IF_IN_DISCARDS = "1.3.6.1.2.1.2.2.1.13"
OID_IF_IN_ERRORS = "1.3.6.1.2.1.2.2.1.14"
OID_IF_OUT_OCTETS = "1.3.6.1.2.1.2.2.1.16"
OID_IF_OUT_DISCARDS = "1.3.6.1.2.1.2.2.1.19"
OID_IF_OUT_ERRORS = "1.3.6.1.2.1.2.2.1.20"
OID_IF_HC_IN_OCTETS = "1.3.6.1.2.1.31.1.1.1.6"
OID_IF_HC_OUT_OCTETS = "1.3.6.1.2.1.31.1.1.1.10"
OID_IP_AD_ENT_IFIDX = "1.3.6.1.2.1.4.20.1.2"
OID_IF_OUT_OCTETS = "1.3.6.1.2.1.2.2.1.16"

TCP_STATE_NAMES = {
    1: "closed",
    2: "listen",
    3: "synSent",
    4: "synReceived",
    5: "established",
    6: "finWait1",
    7: "finWait2",
    8: "closeWait",
    9: "lastAck",
    10: "closing",
    11: "timeWait",
    12: "deleteTCB",
}

SW_STATUS_NAMES = {
    1: "running",
    2: "runnable",
    3: "notRunnable",
    4: "invalid",
}


def default_snmp_config() -> Dict[str, Any]:
    return {
        "poll_interval_seconds": 300,
        "cpu_warn_pct": 75,
        "cpu_crit_pct": 90,
        "mem_warn_pct": 80,
        "mem_crit_pct": 95,
        "hung_socket_threshold": 25,
        "default_services": [
            {"name": "sshd", "label": "OpenSSH Server", "os": "Linux", "enabled": True},
            {"name": "systemd", "label": "Systemd Init", "os": "Linux", "enabled": True},
            {"name": "crond", "label": "Cron Daemon", "os": "Linux", "enabled": True},
            {"name": "nginx", "label": "Nginx HTTP", "os": "All", "enabled": False},
            {"name": "httpd", "label": "Apache HTTPD", "os": "Linux", "enabled": False},
            {"name": "mysqld", "label": "MySQL / MariaDB", "os": "All", "enabled": False},
            {"name": "postgres", "label": "PostgreSQL", "os": "All", "enabled": False},
            {"name": "dockerd", "label": "Docker Engine", "os": "Linux", "enabled": False},
            {"name": "svchost", "label": "Windows Service Host", "os": "Windows", "enabled": True},
            {"name": "lsass", "label": "Windows LSA", "os": "Windows", "enabled": True},
        ],
        "default_ports": [
            {"port": 22, "proto": "TCP", "label": "SSH", "os": "Linux", "enabled": True},
            {"port": 443, "proto": "TCP", "label": "HTTPS", "os": "All", "enabled": False},
            {"port": 80, "proto": "TCP", "label": "HTTP", "os": "All", "enabled": False},
            {"port": 3306, "proto": "TCP", "label": "MySQL", "os": "All", "enabled": False},
            {"port": 5432, "proto": "TCP", "label": "PostgreSQL", "os": "All", "enabled": False},
            {"port": 3389, "proto": "TCP", "label": "RDP", "os": "Windows", "enabled": True},
            {"port": 8443, "proto": "TCP", "label": "App HTTPS", "os": "All", "enabled": False},
        ],
    }


def _atomic_write(path: str, data: Any) -> None:
    tmp = f"{path}.tmp"
    with open(tmp, "w", encoding="utf-8") as f:
        json.dump(data, f, indent=2)
    os.replace(tmp, path)


def load_snmp_config() -> Dict[str, Any]:
    defaults = default_snmp_config()
    if not os.path.exists(SNMP_CONFIG_FILE):
        return defaults
    try:
        with open(SNMP_CONFIG_FILE, "r", encoding="utf-8") as f:
            raw = json.load(f)
        if not isinstance(raw, dict):
            return defaults
        for k, v in defaults.items():
            raw.setdefault(k, v)
        return raw
    except Exception:
        return defaults


def save_snmp_config(cfg: Dict[str, Any]) -> None:
    _atomic_write(SNMP_CONFIG_FILE, cfg)


def load_snmp_targets() -> List[Dict[str, Any]]:
    if not os.path.exists(SNMP_TARGETS_FILE):
        return []
    try:
        with open(SNMP_TARGETS_FILE, "r", encoding="utf-8") as f:
            d = json.load(f)
        return d if isinstance(d, list) else []
    except Exception:
        return []


def save_snmp_targets(targets: List[Dict[str, Any]]) -> None:
    _atomic_write(SNMP_TARGETS_FILE, targets)


def load_snmp_cache() -> Dict[str, Any]:
    if not os.path.exists(SNMP_CACHE_FILE):
        return {}
    try:
        with open(SNMP_CACHE_FILE, "r", encoding="utf-8") as f:
            d = json.load(f)
        return d if isinstance(d, dict) else {}
    except Exception:
        return {}


def save_snmp_cache(cache: Dict[str, Any]) -> None:
    _atomic_write(SNMP_CACHE_FILE, cache)


def _build_auth_data(cfg: Dict[str, Any]):
    ver = (cfg.get("snmp_version") or "v2c").lower()
    if ver == "v3":
        user = (cfg.get("v3_username") or "snmpuser").strip()
        ap = (cfg.get("v3_auth_proto") or "SHA").upper()
        pp = (cfg.get("v3_priv_proto") or "AES128").upper()
        auth_map = {
            "MD5": usmHMACMD5AuthProtocol,
            "SHA": usmHMACSHAAuthProtocol,
            "SHA224": usmHMAC128SHA224AuthProtocol,
            "SHA256": usmHMAC192SHA256AuthProtocol,
            "SHA384": usmHMAC256SHA384AuthProtocol,
            "SHA512": usmHMAC384SHA512AuthProtocol,
            "NONE": usmNoAuthProtocol,
        }
        priv_map = {
            "DES": usmDESPrivProtocol,
            "AES": usmAesCfb128Protocol,
            "AES128": usmAesCfb128Protocol,
            "AES192": usmAesCfb192Protocol,
            "AES256": usmAesCfb256Protocol,
            "NONE": usmNoPrivProtocol,
        }
        auth_key = cfg.get("v3_auth_key") or None
        priv_key = cfg.get("v3_priv_key") or None
        a_proto = auth_map.get(ap, usmHMACSHAAuthProtocol) if auth_key else usmNoAuthProtocol
        p_proto = priv_map.get(pp, usmAesCfb128Protocol) if (auth_key and priv_key) else usmNoPrivProtocol
        return UsmUserData(
            userName=user,
            authKey=auth_key,
            privKey=priv_key,
            authProtocol=a_proto,
            privProtocol=p_proto,
        )
    comm = (cfg.get("community") or "public").strip()
    return CommunityData(comm, mpModel=1)


def _format_uptime(ticks: int) -> str:
    if ticks <= 0:
        return "0m"
    total_sec = int(ticks // 100)
    days = total_sec // 86400
    hours = (total_sec % 86400) // 3600
    mins = (total_sec % 3600) // 60
    if days > 0:
        return f"{days}d {hours}h {mins}m"
    if hours > 0:
        return f"{hours}h {mins}m"
    return f"{mins}m"


def _to_int(val: Any) -> Optional[int]:
    try:
        s = str(val)
        if "No Such" in s or s == "" or s == "None":
            return None
        return int(val)
    except Exception:
        return None


def _to_float(val: Any) -> Optional[float]:
    try:
        s = str(val).strip()
        if "No Such" in s or not s or s == "None":
            return None
        return float(s)
    except Exception:
        return None


def _match_local_cloud_instance(host: str, sys_name: str = "") -> Dict[str, str]:
    """Match an SNMP target locally against N-Monitor's cached AWS EC2 instances (no API calls)."""
    h_l = str(host or "").strip().lower()
    s_l = str(sys_name or "").strip().lower()
    needles = {x for x in (h_l, s_l) if x and x != "-"}
    if not needles:
        return {}
    aws_cache_path = os.path.join(BASE_DIR, "aws_compute_cache.json")
    try:
        if os.path.exists(aws_cache_path):
            with open(aws_cache_path, "r", encoding="utf-8") as f:
                data = json.load(f) or {}
            for inst in data.get("instances") or []:
                cands = {
                    str(inst.get(k) or "").strip().lower()
                    for k in ("instance_id", "private_ip", "public_ip", "private_dns_name", "public_dns_name")
                }
                cands.discard("")
                cands.discard("-")
                if needles & cands:
                    return {
                        "instance_id": str(inst.get("instance_id") or ""),
                        "instance_name": str(inst.get("display_name") or ""),
                        "region": str(inst.get("region") or ""),
                        "availability_zone": str(inst.get("availability_zone") or ""),
                        "os_name": str(inst.get("platform_details") or ""),
                        "account_id": str(inst.get("account_id") or ""),
                        "account_name": str(inst.get("account_label") or ""),
                    }
    except Exception:
        pass
    return {}


def _calc_raw_cpu_pct(prev_raw: Dict[str, Any], cur_raw: Dict[str, int]) -> Optional[Tuple[float, Optional[float], Optional[float]]]:
    """Compute real interval CPU% from Net-SNMP ssCpuRaw* tick counter deltas."""
    if not prev_raw or not cur_raw or "idle" not in cur_raw or "idle" not in prev_raw:
        return None
    keys = ("user", "nice", "sys", "idle", "wait", "softirq")
    deltas: Dict[str, int] = {}
    for k in keys:
        cur_v = cur_raw.get(k)
        prev_v = prev_raw.get(k)
        if cur_v is not None and prev_v is not None:
            d = int(cur_v) - int(prev_v)
            if d < 0:
                d = (2 ** 32) + d if int(prev_v) < 2 ** 32 else 0
            deltas[k] = max(0, d)
        else:
            deltas[k] = 0
    total = sum(deltas.values())
    if total <= 0:
        return None
    used = total - deltas["idle"]
    cpu_pct = round(max(0.0, min(100.0, (used / total) * 100.0)), 1)
    user_pct = round(((deltas["user"] + deltas["nice"]) / total) * 100.0, 1)
    sys_pct = round(((deltas["sys"] + deltas["softirq"]) / total) * 100.0, 1)
    return (cpu_pct, user_pct, sys_pct)


def _to_str(val: Any) -> str:
    s = str(val) if val is not None else ""
    if "No Such" in s:
        return ""
    return s.strip()


async def _snmp_walk_map(
    engine: SnmpEngine,
    auth_data,
    transport,
    base_oid: str,
    max_rows: int = 2000,
) -> Dict[str, Any]:
    rows: Dict[str, Any] = {}
    prefix = base_oid + "."
    count = 0
    bulk_failed = False
    try:
        async for err_ind, err_stat, _err_idx, var_binds in bulk_walk_cmd(
            engine,
            auth_data,
            transport,
            ContextData(),
            0,
            25,
            ObjectType(ObjectIdentity(base_oid)),
            lexicographicMode=False,
        ):
            if err_ind or err_stat:
                bulk_failed = (count == 0)
                break
            for vb in var_binds:
                oid_str = str(vb[0])
                if not oid_str.startswith(prefix) and oid_str != base_oid:
                    return rows
                suffix = oid_str[len(prefix):] if oid_str.startswith(prefix) else ""
                rows[suffix] = vb[1]
                count += 1
                if count >= max_rows:
                    return rows
    except Exception:
        bulk_failed = (count == 0)

    if bulk_failed:
        try:
            async for err_ind, err_stat, _err_idx, var_binds in walk_cmd(
                engine,
                auth_data,
                transport,
                ContextData(),
                ObjectType(ObjectIdentity(base_oid)),
                lexicographicMode=False,
            ):
                if err_ind or err_stat:
                    break
                for vb in var_binds:
                    oid_str = str(vb[0])
                    if not oid_str.startswith(prefix) and oid_str != base_oid:
                        return rows
                    suffix = oid_str[len(prefix):] if oid_str.startswith(prefix) else ""
                    rows[suffix] = vb[1]
                    count += 1
                    if count >= max_rows:
                        return rows
        except Exception:
            pass
    return rows


def _extract_tcp_port_and_ip_count(suffix: str, addr_type_hint: str) -> Optional[Tuple[int, str]]:
    """
    Parse local port cleanly from either RFC1213 tcpConnTable suffix
    (<ip4_a>.<b >. <c>.<d>.<port>...) or RFC4022 tcpConnectionState suffix
    (<lType>.<len>.<addr_octets...>.<lPort>.<rType>.<len>.<rAddr...>.<rPort>).
    """
    parts = [p for p in suffix.split(".") if p.isdigit()]
    if addr_type_hint == "legacy" and len(parts) >= 5:
        try:
            return int(parts[4]), f"{'.'.join(parts[0:4])}:{parts[4]}"
        except Exception:
            return None
    if addr_type_hint == "rfc4022" and len(parts) >= 4:
        try:
            idx = 0
            # tcpConnectionState index may start with InetAddressType(1|2|0) then address octets (4 or 16) OR length-prefixed
            atype = int(parts[0])
            if atype in (1, 2):
                alen = 4 if atype == 1 else 16
                # Check if length sub-identifier is included or raw fixed octets
                if len(parts) > 2 + alen and int(parts[1]) == alen:
                    port_idx = 2 + alen
                elif len(parts) > 1 + alen:
                    port_idx = 1 + alen
                else:
                    return None
                return int(parts[port_idx]), f"port:{parts[port_idx]}"
        except Exception:
            return None
    return None


def _effective_services_and_ports(target: Dict[str, Any], gcfg: Dict[str, Any]) -> Tuple[List[str], List[int]]:
    os_type = (target.get("os_type") or "Linux").lower()
    use_global = bool(target.get("use_global_defaults", True))
    svcs: List[str] = []
    ports: List[int] = []

    if use_global:
        for s in gcfg.get("default_services", []):
            if not s.get("enabled", True):
                continue
            sos = (s.get("os") or "All").lower()
            if sos == "all" or sos in os_type or os_type in sos:
                nm = (s.get("name") or "").strip()
                if nm and nm.lower() not in [x.lower() for x in svcs]:
                    svcs.append(nm)
        for p in gcfg.get("default_ports", []):
            if not p.get("enabled", True):
                continue
            pos = (p.get("os") or "All").lower()
            if pos == "all" or pos in os_type or os_type in pos:
                pt = _to_int(p.get("port"))
                if pt and pt not in ports:
                    ports.append(pt)

    for raw_s in (target.get("required_services") or []):
        nm = str(raw_s).strip()
        if nm and nm.lower() not in [x.lower() for x in svcs]:
            svcs.append(nm)
    for raw_p in (target.get("required_ports") or []):
        pt = _to_int(raw_p)
        if pt and pt not in ports:
            ports.append(pt)

    return svcs, sorted(ports)


async def _poll_windows_exporter_target(
    target: Dict[str, Any],
    prev_entry: Optional[Dict[str, Any]] = None,
    is_probe: bool = False,
) -> Dict[str, Any]:
    """Poll a Windows host running N-Monitor Windows Exporter (/metrics.json)."""
    host = (target.get("host") or "").strip()
    port = int(target.get("port") or 9182)
    exp_user = (target.get("exporter_username") or "").strip()
    token = (target.get("exporter_token") or target.get("v3_auth_key") or "").strip()
    use_tls = bool(target.get("exporter_tls", False))
    timeout_sec = 60 if int(target.get("request_timeout_sec") or 30) == 60 else 30
    prev = prev_entry or {}
    t_id = target.get("id") or "test"
    env_role = str(target.get("role") or "Production")
    now_ts = int(time.time())
    now_iso = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S")
    gcfg = load_snmp_config()
    req_services, req_ports = _effective_services_and_ports(target, gcfg)

    scheme = "https" if use_tls else "http"
    base_url = f"{scheme}://{host}:{port}"
    url = f"{base_url}/metrics.json"
    headers = {"Accept": "application/json"}
    basic_auth = httpx.BasicAuth(exp_user, token) if (exp_user and token) else None
    if token and not exp_user:
        headers["Authorization"] = f"Bearer {token}"

    def _parse_prom_metrics(text: str) -> Dict[str, Any]:
        """Parse Prometheus windows_exporter /metrics text format into unified telemetry dict."""
        hostname = ""
        os_cap = "Windows Server"
        os_ver = ""
        uptime_raw = 0.0
        cores_val = 0
        mem_total_b = 0.0
        mem_free_b = 0.0
        disk_size: Dict[str, float] = {}
        disk_free: Dict[str, float] = {}
        svc_running: Dict[str, bool] = {}
        svc_meta: Dict[str, Dict[str, str]] = {}
        svc_pids: Dict[str, int] = {}
        cpu_modes: Dict[str, float] = {}
        cpu_cores_set = set()
        tcp_estab_v = 0
        has_tcp_metric = False
        nic_bw: Dict[str, float] = {}
        nic_rx: Dict[str, float] = {}
        nic_tx: Dict[str, float] = {}
        nic_ips: Dict[str, List[str]] = {}
        nic_up: Dict[str, bool] = {}

        label_re = re.compile(r'(\w+)="((?:\\.|[^"\\])*)"')
        for raw_line in text.splitlines():
            line = raw_line.strip()
            if not line or line.startswith("#"):
                continue
            sp_idx = line.rfind(" ")
            if sp_idx <= 0:
                continue
            metric_part = line[:sp_idx].strip()
            try:
                val = float(line[sp_idx + 1:].strip())
            except ValueError:
                continue
            if "{" in metric_part and metric_part.endswith("}"):
                b_idx = metric_part.index("{")
                mname = metric_part[:b_idx]
                lbls = {k: v.replace('\\"', '"').replace('\\\\', '\\') for k, v in label_re.findall(metric_part[b_idx + 1:-1])}
            else:
                mname = metric_part
                lbls = {}

            if mname in ("windows_cs_hostname", "windows_os_hostname") and lbls.get("hostname"):
                hostname = lbls["hostname"]
            elif mname == "windows_os_info":
                os_cap = lbls.get("product") or os_cap
                os_ver = lbls.get("version") or os_ver
            elif mname in ("windows_system_system_up_time", "windows_system_boot_time_timestamp"):
                uptime_raw = val
            elif mname == "windows_cs_logical_processors":
                cores_val = int(val)
            elif mname == "windows_cpu_logical_processor" and lbls.get("core"):
                cpu_cores_set.add(lbls["core"])
            elif mname in ("windows_os_visible_memory_bytes", "windows_cs_physical_memory_bytes", "windows_memory_physical_total_bytes"):
                if val > mem_total_b:
                    mem_total_b = val
            elif mname in ("windows_os_physical_memory_free_bytes", "windows_memory_physical_free_bytes", "windows_memory_available_bytes"):
                if val > mem_free_b:
                    mem_free_b = val
            elif mname == "windows_logical_disk_size_bytes":
                vol = lbls.get("volume", "")
                if vol and "harddiskvolume" not in vol.lower():
                    disk_size[vol] = val
            elif mname == "windows_logical_disk_free_bytes":
                vol = lbls.get("volume", "")
                if vol and "harddiskvolume" not in vol.lower():
                    disk_free[vol] = val
            elif mname == "windows_service_info":
                sn = lbls.get("service") or lbls.get("name") or ""
                if sn:
                    svc_meta[sn] = {
                        "display_name": lbls.get("display_name") or sn,
                        "path_name": lbls.get("path_name") or "",
                    }
            elif mname == "windows_service_process":
                sn = lbls.get("service") or lbls.get("name") or ""
                pid_s = lbls.get("process_id") or ""
                if sn and pid_s.isdigit():
                    svc_pids[sn] = int(pid_s)
            elif mname == "windows_service_state":
                sn = lbls.get("service") or lbls.get("name") or ""
                st = (lbls.get("state") or "").lower()
                if sn and st == "running" and val >= 0.5:
                    svc_running[sn] = True
                elif sn and sn not in svc_running:
                    svc_running[sn] = False
            elif mname in ("windows_cpu_time_total", "windows_cpu_time_seconds_total"):
                core = lbls.get("core", "")
                mode = (lbls.get("mode") or "").lower()
                if core:
                    cpu_cores_set.add(core)
                if mode:
                    cpu_modes[mode] = cpu_modes.get(mode, 0.0) + val
            elif mname in ("windows_tcp_connections_established", "windows_tcp_connection_state"):
                has_tcp_metric = True
                if not lbls.get("state") or lbls.get("state") == "established":
                    tcp_estab_v = int(val)
            elif mname == "windows_net_current_bandwidth_bytes":
                nic = lbls.get("nic", "")
                if nic:
                    nic_bw[nic] = val
            elif mname == "windows_net_bytes_received_total":
                nic = lbls.get("nic", "")
                if nic:
                    nic_rx[nic] = val
            elif mname == "windows_net_bytes_sent_total":
                nic = lbls.get("nic", "")
                if nic:
                    nic_tx[nic] = val
            elif mname == "windows_net_nic_address_info":
                nic = lbls.get("nic", "")
                addr = lbls.get("address", "")
                if nic and addr and lbls.get("family", "ipv4").lower() == "ipv4":
                    nic_ips.setdefault(nic, [])
                    if addr not in nic_ips[nic]:
                        nic_ips[nic].append(addr)
            elif mname == "windows_net_nic_operation_status":
                nic = lbls.get("nic", "")
                if nic and (lbls.get("status") or "").lower() == "up":
                    nic_up[nic] = val >= 0.5

        uptime_sec = int(max(0, now_ts - uptime_raw)) if uptime_raw > 1_000_000_000 else int(max(0, uptime_raw))
        mem_used_b = max(0.0, mem_total_b - mem_free_b)
        mem_tot_gb = round(mem_total_b / (1024 ** 3), 2) if mem_total_b > 0 else 0.0
        mem_usd_gb = round(mem_used_b / (1024 ** 3), 2) if mem_total_b > 0 else 0.0
        mem_p = round((mem_used_b / mem_total_b) * 100.0, 1) if mem_total_b > 0 else 0.0

        d_list = []
        for vol, tot_b in sorted(disk_size.items()):
            if tot_b <= 0:
                continue
            fr_b = disk_free.get(vol, 0.0)
            us_b = max(0.0, tot_b - fr_b)
            mnt = f"{vol}\\" if not vol.endswith("\\") else vol
            d_list.append({
                "mount": mnt,
                "label": "",
                "used_gb": round(us_b / (1024 ** 3), 2),
                "total_gb": round(tot_b / (1024 ** 3), 2),
                "percent": round((us_b / tot_b) * 100.0, 1),
            })

        s_list = [
            {
                "name": sn,
                "display_name": svc_meta.get(sn, {}).get("display_name", sn),
                "path_name": svc_meta.get(sn, {}).get("path_name", ""),
                "state": "Running" if is_up else "Stopped",
                "pid": svc_pids.get(sn, 0),
            }
            for sn, is_up in svc_running.items()
        ]
        p_list = [
            {"pid": svc_pids[sn], "name": svc_meta.get(sn, {}).get("display_name", sn), "cpu_sec": 0.0, "mem_mb": 0.0}
            for sn in svc_running
            if svc_running[sn] and svc_pids.get(sn, 0) > 0
        ]
        n_list = []
        for idx_i, nic in enumerate(sorted(set(nic_bw.keys()) | set(nic_rx.keys()) | set(nic_ips.keys())), 1):
            is_up = nic_up.get(nic, True)
            n_list.append({
                "index": str(idx_i), "name": nic, "ips": nic_ips.get(nic, []), "speed_mbps": int((nic_bw.get(nic, 0) * 8) / 1_000_000),
                "admin_status": "up" if is_up else "down", "oper_status": "up" if is_up else "down",
                "in_bytes": int(nic_rx.get(nic, 0)), "out_bytes": int(nic_tx.get(nic, 0)),
            })

        return {
            "hostname": hostname or target.get("name") or host,
            "os_caption": os_cap,
            "os_version": os_ver,
            "uptime_seconds": uptime_sec,
            "cpu_cores": cores_val or len(cpu_cores_set) or 1,
            "cpu_modes": cpu_modes,
            "cpu_percent": 0.0,
            "memory_percent": mem_p,
            "memory_used_gb": mem_usd_gb,
            "memory_total_gb": mem_tot_gb,
            "disks": d_list,
            "services": s_list,
            "processes": p_list,
            "tcp_states": {"established": tcp_estab_v, "listen": 0, "close_wait": 0, "syn_recv": 0, "time_wait": 0},
            "has_tcp_sessions": has_tcp_metric,
            "tcp_ports": [],
            "udp_ports": [],
            "interfaces": n_list,
        }

    try:
        t_start_scrape = time.monotonic()
        async with httpx.AsyncClient(verify=False, auth=basic_auth, timeout=httpx.Timeout(float(timeout_sec), connect=10.0)) as client:
            resp = await client.get(url, headers=headers)
            if resp.status_code == 404:
                prom_url = f"{base_url}/metrics"
                prom_hdrs = {"Accept": "text/plain"}
                if token and not exp_user:
                    prom_hdrs["Authorization"] = f"Bearer {token}"
                prom_resp = await client.get(prom_url, headers=prom_hdrs)
                if prom_resp.status_code == 401:
                    raise ConnectionError("Windows Exporter rejected Bearer Token (401 Unauthorized).")
                if prom_resp.status_code == 403:
                    raise ConnectionError("Windows Exporter blocked this N-Monitor IP (403 Forbidden).")
                if prom_resp.status_code >= 400:
                    raise ConnectionError(f"Windows Exporter returned HTTP {prom_resp.status_code}: {prom_resp.text[:160]}")
                data = _parse_prom_metrics(prom_resp.text)
                prev_modes = prev.get("cpu_raw_counters") or {}
                cur_modes = data.get("cpu_modes") or {}
                if not prev_modes and cur_modes and (time.monotonic() - t_start_scrape) < 5.0:
                    await asyncio.sleep(0.35)
                    prom_resp2 = await client.get(prom_url, headers=prom_hdrs)
                    if prom_resp2.status_code == 200:
                        data2 = _parse_prom_metrics(prom_resp2.text)
                        prev_modes = cur_modes
                        cur_modes = data2.get("cpu_modes") or {}
                        data["cpu_modes"] = cur_modes
                if prev_modes and cur_modes:
                    d_tot = sum(max(0.0, cur_modes.get(k, 0.0) - prev_modes.get(k, 0.0)) for k in set(cur_modes) | set(prev_modes))
                    d_idle = max(0.0, cur_modes.get("idle", 0.0) - prev_modes.get("idle", 0.0))
                    if d_tot > 0:
                        data["cpu_percent"] = round(max(0.0, min(100.0, ((d_tot - d_idle) / d_tot) * 100.0)), 1)
            else:
                if resp.status_code == 401:
                    raise ConnectionError("Windows Exporter rejected Bearer Token (401 Unauthorized).")
                if resp.status_code == 403:
                    raise ConnectionError("Windows Exporter blocked this N-Monitor IP (403 Forbidden — check allowed_ips).")
                if resp.status_code >= 400:
                    raise ConnectionError(f"Windows Exporter returned HTTP {resp.status_code}: {resp.text[:160]}")
                data = resp.json()
    except Exception as exc:
        err_desc = f"{type(exc).__name__}: {exc}" if str(exc) else type(exc).__name__
        msg = f"Windows Exporter unreachable at {url}: {err_desc}"
        cloud_err = _match_local_cloud_instance(host, target.get("name") or "")
        err_disp_name = cloud_err.get("instance_name") or target.get("name") or host
        new_events = list(prev.get("events") or [])
        if prev.get("status") != "Down":
            new_events.insert(0, {"timestamp": now_ts, "time_iso": now_iso, "type": "UNREACHABLE", "subject": err_disp_name, "detail": str(exc)})
        if not is_probe:
            record_monitoring_event(
                category="SNMP", resource_type="SNMP Host", resource_id=t_id,
                resource_name=err_disp_name, action="DOWN", severity="critical",
                summary=f"{err_disp_name} ({host}): Windows Exporter Unreachable",
                details=msg, source="windows_exporter", ts=now_ts, environment=env_role,
                meta={"raw_resource_id": cloud_err.get("instance_id") or host, "host": host, "os_name": "Windows"},
            )
        return {
            "id": t_id, "name": target.get("name") or host, "sys_name": prev.get("sys_name") or target.get("name") or host,
            "sys_descr": prev.get("sys_descr") or "", "host": host, "port": port,
            "os_type": "Windows", "snmp_version": "exporter", "role": env_role,
            "enabled": bool(target.get("enabled", True)), "status": "Down",
            "status_summary": "Windows Exporter Unreachable", "error": msg,
            "timeout_error": "timed out" in str(exc).lower() or "timeout" in str(exc).lower(),
            "uptime": prev.get("uptime") or "N/A", "uptime_ticks": prev.get("uptime_ticks") or 0,
            "last_reboot_iso": prev.get("last_reboot_iso") or "-", "last_reboot_reason": prev.get("last_reboot_reason") or "",
            "last_down_reason": msg, "last_down_iso": now_iso,
            "cpu_percent": 0.0, "memory_percent": 0.0, "memory_used_gb": 0.0, "memory_total_gb": 0.0,
            "sessions_established": 0, "disks": [], "block_devices": [],
            "service_checks": prev.get("service_checks") or [], "port_checks": prev.get("port_checks") or [],
            "discovered_ports": [], "top_processes": [], "total_processes": 0, "interfaces": [],
            "cpu_time_series": prev.get("cpu_time_series") or [], "mem_time_series": prev.get("mem_time_series") or [],
            "session_time_series": prev.get("session_time_series") or [],
            "service_pid_map": prev.get("service_pid_map") or {}, "service_state_map": prev.get("service_state_map") or {},
            "if_counters": prev.get("if_counters") or {}, "events": new_events[:60],
            "last_polled_ts": now_ts, "last_polled_iso": now_iso,
        }

    sys_name = str(data.get("hostname") or target.get("name") or host)
    os_cap = str(data.get("os_caption") or "Windows Server")
    os_ver = str(data.get("os_version") or "")
    sys_descr = f"{os_cap} ({os_ver})".strip()
    uptime_sec = int(data.get("uptime_seconds") or 0)
    uptime_ticks = uptime_sec * 100
    uptime_str = _format_uptime(uptime_ticks)
    cpu_pct = round(float(data.get("cpu_percent") or 0.0), 1)
    cpu_cores = int(data.get("cpu_cores") or 1)
    mem_pct = round(float(data.get("memory_percent") or 0.0), 1)
    mem_used_gb = round(float(data.get("memory_used_gb") or 0.0), 2)
    mem_total_gb = round(float(data.get("memory_total_gb") or 0.0), 2)
    raw_disks = data.get("disks") or []
    disks = []
    for dk in raw_disks:
        if not isinstance(dk, dict):
            continue
        tot_g = float(dk.get("total_gb") or 0.0)
        if dk.get("used_gb") is not None:
            usd_g = float(dk.get("used_gb") or 0.0)
        elif dk.get("free_gb") is not None and tot_g > 0:
            usd_g = max(0.0, tot_g - float(dk.get("free_gb") or 0.0))
        else:
            usd_g = 0.0
        pct_d = float(dk.get("percent")) if dk.get("percent") is not None else (round((usd_g / tot_g) * 100.0, 1) if tot_g > 0 else 0.0)
        disks.append({
            "mount": str(dk.get("mount") or dk.get("volume") or "C:\\"),
            "label": str(dk.get("label") or ""),
            "used_gb": round(usd_g, 2),
            "total_gb": round(tot_g, 2),
            "percent": round(pct_d, 1),
        })
    st_tot = data.get("tcp_states") or {"established": 0, "listen": 0, "close_wait": 0, "syn_recv": 0, "time_wait": 0}
    tcp_estab = int(st_tot.get("established") or 0)

    port_map: Dict[int, Dict[str, int]] = {}
    for tp in (data.get("tcp_ports") or []):
        lp = int(tp.get("port") or 0)
        if lp > 0:
            port_map[lp] = {
                "listen": int(tp.get("listen") or 0),
                "established": int(tp.get("established") or 0),
                "close_wait": int(tp.get("close_wait") or 0),
                "syn_recv": int(tp.get("syn_recv") or 0),
            }
    udp_set = {int(u) for u in (data.get("udp_ports") or []) if str(u).isdigit()}
    hung_thresh = int(gcfg.get("hung_socket_threshold") or 25)
    mon_ports = {int(x) for x in (target.get("monitored_ports") or []) if str(x).isdigit()}

    # If exporter didn't provide per-port TCP table (e.g. Prometheus windows_exporter),
    # concurrently probe required + monitored + standard Windows/server TCP ports.
    if not port_map:
        common_win_ports = {
            21, 22, 23, 25, 53, 80, 88, 110, 135, 139, 143, 389, 443, 445, 464, 465,
            587, 636, 993, 995, 1433, 1434, 1521, 2179, 2375, 2376, 3000, 3268, 3269,
            3306, 3389, 5000, 5432, 5672, 5900, 5985, 5986, 6379, 8000, 8080, 8443,
            9000, 9090, 9100, 9182, 9200, 27017, int(port),
        }
        probe_ports = sorted(set(req_ports) | mon_ports | common_win_ports)
        if probe_ports:
            async def _tcp_probe(tp_num: int) -> Tuple[int, bool]:
                try:
                    _r, _w = await asyncio.wait_for(asyncio.open_connection(host, tp_num), timeout=1.0)
                    _w.close()
                    try:
                        await _w.wait_closed()
                    except Exception:
                        pass
                    return tp_num, True
                except Exception:
                    return tp_num, False

            probe_res = await asyncio.gather(*(_tcp_probe(p) for p in probe_ports))
            req_or_mon = set(req_ports) | mon_ports
            for p_num, is_open in probe_res:
                if is_open or p_num in req_or_mon:
                    port_map[p_num] = {
                        "listen": 1 if is_open else 0,
                        "established": 0,
                        "close_wait": 0,
                        "syn_recv": 0,
                    }

    all_ports = sorted(set(req_ports) | mon_ports | {p for p, v in port_map.items() if v["listen"] > 0} | udp_set)
    port_checks = []
    for rp in all_ports:
        ps = port_map.get(rp, {"listen": 0, "established": 0, "close_wait": 0, "syn_recv": 0})
        is_udp = rp in udp_set
        is_listen = ps["listen"] > 0 or is_udp
        stalled = ps["close_wait"] + ps["syn_recv"]
        pst = "Stopped" if not is_listen else ("Hung" if stalled >= hung_thresh else "Listening")
        port_checks.append({
            "port": rp, "protocol": "UDP" if (is_udp and ps["listen"] == 0) else "TCP",
            "status": pst, "required": rp in req_ports, "monitored": rp in mon_ports,
            "established": ps["established"], "close_wait": ps["close_wait"], "syn_recv": ps["syn_recv"],
        })
    discovered_ports = sorted(
        [{"port": lp, "established": inf["established"], "close_wait": inf["close_wait"]} for lp, inf in port_map.items() if inf["listen"] > 0],
        key=lambda x: x["port"],
    )
    if not st_tot.get("listen") and discovered_ports:
        st_tot["listen"] = len(discovered_ports)

    win_svcs = data.get("services") or []
    win_procs = data.get("processes") or []
    proc_by_pid = {int(p.get("pid") or 0): p for p in win_procs if p.get("pid")}
    service_checks = []
    for svc_name in req_services:
        needle = svc_name.lower()
        matched_svcs = [
            s for s in win_svcs
            if needle in str(s.get("name") or "").lower()
            or needle in str(s.get("display_name") or "").lower()
            or needle in str(s.get("path_name") or "").lower()
        ]
        matched_procs = [p for p in win_procs if needle in str(p.get("name") or "").lower()]
        running_pids = sorted({int(s.get("pid") or 0) for s in matched_svcs if str(s.get("state") or "").lower() == "running" and int(s.get("pid") or 0) > 0} | {int(p.get("pid") or 0) for p in matched_procs if int(p.get("pid") or 0) > 0})
        is_running = any(str(s.get("state") or "").lower() == "running" for s in matched_svcs) or len(matched_procs) > 0
        mem_mb = round(sum(float(proc_by_pid.get(pid, {}).get("mem_mb") or 0.0) for pid in running_pids), 1)
        cpu_s = round(sum(float(proc_by_pid.get(pid, {}).get("cpu_sec") or 0.0) for pid in running_pids), 1)
        service_checks.append({
            "name": svc_name,
            "status": "Running" if is_running else "Stopped",
            "ports": _match_listening_ports_static(svc_name, set(port_map.keys()) | udp_set),
            "process_count": len(running_pids) if running_pids else len(matched_svcs),
            "pids": running_pids[:8],
            "mem_mb": mem_mb,
            "cpu_sec": cpu_s,
        })

    top_processes = sorted(win_procs, key=lambda p: (float(p.get("mem_mb") or 0), float(p.get("cpu_sec") or 0)), reverse=True)[:40]
    prev_if_counters = prev.get("if_counters") or {}
    prev_polled_ts = int(prev.get("last_polled_ts") or 0)
    dt_sec = max(1, now_ts - prev_polled_ts) if prev_polled_ts > 0 else 0
    cur_if_counters: Dict[str, Dict[str, int]] = {}
    interfaces = []
    for nic in (data.get("interfaces") or []):
        nic_idx = str(nic.get("index") or "")
        nic_name = str(nic.get("name") or nic.get("descr") or "NIC")
        sp_mbps = int(nic.get("speed_mbps") or 0)
        sp_str = f"{round(sp_mbps / 1000, 1):g} Gbps" if sp_mbps >= 1000 else (f"{sp_mbps} Mbps" if sp_mbps > 0 else "-")
        op_st = str(nic.get("oper_status") or "up").lower()
        st_label = "Up" if op_st == "up" else "Down"
        in_b = int(nic.get("in_bytes") or 0)
        out_b = int(nic.get("out_bytes") or 0)
        cur_if_counters[nic_idx or nic_name] = {"in": in_b, "out": out_b}
        rx_mbps = 0.0
        tx_mbps = 0.0
        p_cnt = prev_if_counters.get(nic_idx or nic_name)
        if p_cnt and dt_sec > 0:
            d_in = max(0, in_b - int(p_cnt.get("in") or 0))
            d_out = max(0, out_b - int(p_cnt.get("out") or 0))
            rx_mbps = round((d_in * 8) / (dt_sec * 1_000_000), 3)
            tx_mbps = round((d_out * 8) / (dt_sec * 1_000_000), 3)
        interfaces.append({
            "index": nic_idx,
            "name": nic_name,
            "ips": nic.get("ips") or [],
            "mtu": 1500,
            "speed": sp_str,
            "speed_mbps": sp_mbps,
            "status": st_label,
            "admin_status": str(nic.get("admin_status") or "up"),
            "oper_status": op_st,
            "rx_mbps": rx_mbps,
            "tx_mbps": tx_mbps,
            "in_mbps": rx_mbps,
            "out_mbps": tx_mbps,
            "in_errors": 0, "out_errors": 0, "in_discards": 0, "out_discards": 0,
        })

    cloud_match = _match_local_cloud_instance(host, sys_name)
    disp_host_name = cloud_match.get("instance_name") or target.get("name") or sys_name or host
    stopped_svcs = [s for s in service_checks if s["status"] == "Stopped"]
    stopped_ports = [p for p in port_checks if p.get("required") and p["status"] == "Stopped"]
    reasons = []
    if stopped_svcs:
        reasons.append(f"{len(stopped_svcs)} Service(s) Stopped")
    if stopped_ports:
        reasons.append(f"{len(stopped_ports)} Port(s) Stopped")
    if cpu_pct >= float(gcfg.get("cpu_crit_pct") or 90):
        reasons.append(f"CPU Critical ({cpu_pct}%)")
    if mem_pct >= float(gcfg.get("mem_crit_pct") or 95):
        reasons.append(f"Memory Critical ({mem_pct}%)")
    overall_status = "Critical" if (stopped_svcs or stopped_ports or cpu_pct >= float(gcfg.get("cpu_crit_pct") or 90) or mem_pct >= float(gcfg.get("mem_crit_pct") or 95)) else (
        "Warning" if (cpu_pct >= float(gcfg.get("cpu_warn_pct") or 75) or mem_pct >= float(gcfg.get("mem_warn_pct") or 80)) else "Healthy"
    )

    if not is_probe and t_id != "test":
        _record_snmp_metric(t_id, now_ts, cpu_pct, mem_pct, tcp_estab)
    pt_lbl = datetime.fromtimestamp(now_ts, timezone.utc).strftime("%H:%M:%S")
    cpu_series = (list(prev.get("cpu_time_series") or []) + [{"ts": now_ts, "label": pt_lbl, "value": cpu_pct}])[-60:]
    mem_series = (list(prev.get("mem_time_series") or []) + [{"ts": now_ts, "label": pt_lbl, "value": mem_pct}])[-60:]
    sess_series = (list(prev.get("session_time_series") or []) + [{"ts": now_ts, "label": pt_lbl, "value": tcp_estab}])[-60:]
    last_reboot_ts = now_ts - uptime_sec if uptime_sec > 0 else 0
    last_reboot_iso = datetime.fromtimestamp(last_reboot_ts, timezone.utc).strftime("%Y-%m-%d %H:%M:%S") if last_reboot_ts > 0 else "-"

    return {
        "id": t_id, "name": disp_host_name, "sys_name": sys_name, "sys_descr": sys_descr,
        "sys_location": "Windows Exporter", "host": host, "port": port,
        "instance_id": cloud_match.get("instance_id") or "", "region": cloud_match.get("region") or "",
        "availability_zone": cloud_match.get("availability_zone") or "", "os_info": os_cap,
        "account_name": cloud_match.get("account_name") or "", "account_id": cloud_match.get("account_id") or "",
        "os_type": "Windows", "snmp_version": "exporter", "role": env_role,
        "enabled": bool(target.get("enabled", True)), "status": overall_status,
        "status_summary": " | ".join(reasons) if reasons else f"All {len(service_checks)} Services & {len(port_checks)} Ports OK",
        "error": None, "uptime": uptime_str, "uptime_ticks": uptime_ticks,
        "last_reboot_iso": last_reboot_iso, "last_reboot_reason": "", "last_down_reason": "", "last_down_iso": "",
        "host_restarted": False, "cpu_percent": cpu_pct, "cpu_cores": cpu_cores,
        "cpu_user": None, "cpu_sys": None, "cpu_raw_counters": data.get("cpu_modes") or {},
        "load_avg": {"m1": None, "m5": None, "m15": None},
        "memory_percent": mem_pct, "memory_used_gb": mem_used_gb, "memory_total_gb": mem_total_gb,
        "sessions_established": tcp_estab, "tcp_state_totals": st_tot,
        "disks": disks, "block_devices": [], "service_checks": service_checks,
        "port_checks": port_checks, "discovered_ports": discovered_ports,
        "top_processes": top_processes, "total_processes": len(win_procs),
        "interfaces": interfaces, "fg_data": {},
        "cpu_time_series": cpu_series, "mem_time_series": mem_series, "session_time_series": sess_series,
        "service_pid_map": {}, "service_state_map": {}, "port_state_map": {}, "active_alerts": [],
        "has_tcp_sessions": bool(data.get("has_tcp_sessions", bool(data.get("tcp_ports")))),
        "if_counters": cur_if_counters, "events": list(prev.get("events") or [])[:60],
        "last_polled_ts": now_ts, "last_polled_iso": now_iso,
    }


def _match_listening_ports_static(svc_name: str, listening_set: set) -> List[int]:
    low_n = (svc_name or "").lower()
    found: List[int] = []
    for svc_k, kports in KNOWN_SERVICE_PORTS.items():
        if svc_k in low_n:
            for kp in kports:
                if kp in listening_set and kp not in found:
                    found.append(kp)
    return sorted(found)


async def poll_single_snmp_target(
    target: Dict[str, Any],
    prev_entry: Optional[Dict[str, Any]] = None,
    global_cfg: Optional[Dict[str, Any]] = None,
    is_probe: bool = False,
) -> Dict[str, Any]:
    """Poll or probe an SNMP endpoint bounded by its configured timeout (30s recommended, or 60s)."""
    timeout_sec = max(5, min(120, int(target.get("request_timeout_sec") or 30)))
    try:
        return await asyncio.wait_for(
            _poll_single_snmp_target_impl(
                target,
                prev_entry=prev_entry,
                global_cfg=global_cfg,
                is_probe=is_probe,
                timeout_sec=timeout_sec,
            ),
            timeout=float(timeout_sec),
        )
    except asyncio.TimeoutError:
        prev = prev_entry or {}
        t_id = target.get("id") or "test"
        host = (target.get("host") or "").strip()
        port = int(target.get("port") or 161)
        now_ts = int(time.time())
        now_iso = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S")
        env_role = str(target.get("role") or "Production")
        msg = (
            f"SNMP authentication / polling timed out after {timeout_sec}s for {host}:{port}. "
            f"Verify UDP port {port} firewall/reachability and credentials, or try a 60s timeout."
        )
        new_events = list(prev.get("events") or [])
        if prev.get("status") != "Down":
            new_events.insert(0, {
                "timestamp": now_ts,
                "time_iso": now_iso,
                "type": "UNREACHABLE",
                "subject": target.get("name") or host,
                "detail": msg,
            })
        if not is_probe:
            record_monitoring_event(
                category="SNMP",
                resource_type="SNMP Host",
                resource_id=t_id,
                resource_name=target.get("name") or host,
                action="DOWN",
                severity="critical",
                summary=f"SNMP Host '{target.get('name') or host}' timed out ({timeout_sec}s)",
                details=msg,
                source="snmp_poll",
                ts=now_ts,
                environment=env_role,
            )
        return {
            "id": t_id,
            "name": target.get("name") or host,
            "sys_name": prev.get("sys_name") or target.get("name") or host,
            "sys_descr": prev.get("sys_descr") or "",
            "host": host,
            "port": port,
            "os_type": target.get("os_type", "Linux"),
            "snmp_version": target.get("snmp_version", "v2c"),
            "role": env_role,
            "enabled": bool(target.get("enabled", True)),
            "status": "Down",
            "status_summary": f"SNMP Request Timed Out ({timeout_sec}s)",
            "error": msg,
            "timeout_error": True,
            "uptime": prev.get("uptime") or "N/A",
            "uptime_ticks": prev.get("uptime_ticks") or 0,
            "last_reboot_iso": prev.get("last_reboot_iso") or "-",
            "last_reboot_reason": prev.get("last_reboot_reason") or "",
            "last_down_reason": msg,
            "last_down_iso": now_iso,
            "cpu_percent": 0.0,
            "memory_percent": 0.0,
            "memory_used_gb": 0.0,
            "memory_total_gb": 0.0,
            "sessions_established": 0,
            "disks": [],
            "block_devices": [],
            "service_checks": prev.get("service_checks") or [],
            "port_checks": prev.get("port_checks") or [],
            "discovered_ports": [],
            "top_processes": [],
            "total_processes": 0,
            "interfaces": [],
            "cpu_time_series": prev.get("cpu_time_series") or [],
            "mem_time_series": prev.get("mem_time_series") or [],
            "session_time_series": prev.get("session_time_series") or [],
            "service_pid_map": prev.get("service_pid_map") or {},
            "service_state_map": prev.get("service_state_map") or {},
            "if_counters": prev.get("if_counters") or {},
            "events": new_events[:60],
            "last_polled_ts": now_ts,
            "last_polled_iso": now_iso,
        }


async def _poll_single_snmp_target_impl(
    target: Dict[str, Any],
    prev_entry: Optional[Dict[str, Any]] = None,
    global_cfg: Optional[Dict[str, Any]] = None,
    is_probe: bool = False,
    timeout_sec: int = 30,
) -> Dict[str, Any]:
    gcfg = global_cfg or load_snmp_config()
    prev = prev_entry or {}
    t_id = target.get("id") or "test"
    env_role = str(target.get("role") or "Production")
    host = (target.get("host") or "").strip()
    port = int(target.get("port") or 161)
    now_ts = int(time.time())
    now_iso = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S")
    time_short = datetime.now().strftime("%H:%M:%S")

    req_services, req_ports = _effective_services_and_ports(target, gcfg)

    if not host:
        return {
            "id": t_id,
            "name": target.get("name", "SNMP Endpoint"),
            "host": host,
            "port": port,
            "os_type": target.get("os_type", "Linux"),
            "snmp_version": target.get("snmp_version", "v2c"),
            "role": target.get("role", "Production"),
            "status": "Down",
            "status_reason": "Missing Target Host / IP",
            "error": "Target IP/Host is empty.",
            "last_polled_ts": now_ts,
            "last_polled_iso": now_iso,
        }

    if (target.get("snmp_version") or "").lower() == "exporter":
        return await _poll_windows_exporter_target(target, prev_entry=prev_entry, is_probe=is_probe)

    engine = SnmpEngine()
    auth_data = _build_auth_data(target)
    try:
        pkt_timeout = 4.0 if timeout_sec >= 60 else 3.0
        transport = await UdpTransportTarget.create((host, port), timeout=pkt_timeout, retries=1)
        # 1. Core System + UCD Scalars (Linux) + TCP Established
        is_windows = (target.get("os_type") or "").lower() == "windows"
        core_oids = [
            ObjectType(ObjectIdentity(OID_SYS_DESCR)),
            ObjectType(ObjectIdentity(OID_SYS_OBJECT_ID)),
            ObjectType(ObjectIdentity(OID_SYS_UPTIME)),
            ObjectType(ObjectIdentity(OID_SYS_NAME)),
            ObjectType(ObjectIdentity(OID_SYS_LOCATION)),
            ObjectType(ObjectIdentity(OID_TCP_CURR_ESTAB)),
        ]
        if not is_windows:
            core_oids.extend([
                ObjectType(ObjectIdentity(OID_UCD_CPU_IDLE)),
                ObjectType(ObjectIdentity(OID_UCD_CPU_USER)),
                ObjectType(ObjectIdentity(OID_UCD_CPU_SYS)),
                ObjectType(ObjectIdentity(OID_UCD_CPU_RAW_USER)),
                ObjectType(ObjectIdentity(OID_UCD_CPU_RAW_NICE)),
                ObjectType(ObjectIdentity(OID_UCD_CPU_RAW_SYS)),
                ObjectType(ObjectIdentity(OID_UCD_CPU_RAW_IDLE)),
                ObjectType(ObjectIdentity(OID_UCD_CPU_RAW_WAIT)),
                ObjectType(ObjectIdentity(OID_UCD_CPU_RAW_SOFTIRQ)),
                ObjectType(ObjectIdentity(OID_UCD_LOAD_1)),
                ObjectType(ObjectIdentity(OID_UCD_LOAD_5)),
                ObjectType(ObjectIdentity(OID_UCD_LOAD_15)),
                ObjectType(ObjectIdentity(OID_UCD_MEM_TOTAL)),
                ObjectType(ObjectIdentity(OID_UCD_MEM_AVAIL)),
                ObjectType(ObjectIdentity(OID_UCD_MEM_BUFFER)),
                ObjectType(ObjectIdentity(OID_UCD_MEM_CACHED)),
            ])
        err_ind, err_stat, _err_idx, sys_vbs = await get_cmd(
            engine,
            auth_data,
            transport,
            ContextData(),
            *core_oids,
        )
        if err_ind or err_stat:
            err_text = str(err_ind or err_stat)
            if "wrong snmp pdu digest" in err_text.lower() or "wrongdigest" in err_text.lower():
                raise ConnectionError(
                    "SNMPv3 Authentication Failed (Wrong SNMP PDU digest / usmStatsWrongDigests): "
                    "Target agent is reachable on UDP 161, but rejected the SNMPv3 username, auth protocol, or auth password."
                )
            raise ConnectionError(f"SNMP request failed ({err_text})")

        scalars = {str(vb[0]): vb[1] for vb in sys_vbs}
        sys_descr = _to_str(scalars.get(OID_SYS_DESCR))
        sys_name = _to_str(scalars.get(OID_SYS_NAME)) or target.get("name") or host
        sys_location = _to_str(scalars.get(OID_SYS_LOCATION))
        uptime_ticks = _to_int(scalars.get(OID_SYS_UPTIME)) or 0
        uptime_str = _format_uptime(uptime_ticks)
        tcp_curr_estab = _to_int(scalars.get(OID_TCP_CURR_ESTAB)) or 0

        # 1b. FortiGate Enterprise MIB scalars & tables when os_type == FortiGate
        is_fortigate = (target.get("os_type") or "").lower() == "fortigate"
        fg_scalars: Dict[str, Any] = {}
        fg_data: Dict[str, Any] = {}
        if is_fortigate:
            try:
                f_ei, f_es, _fi, f_vbs = await get_cmd(
                    engine, auth_data, transport, ContextData(),
                    ObjectType(ObjectIdentity(OID_FG_SYS_VER)),
                    ObjectType(ObjectIdentity(OID_FG_CPU)),
                    ObjectType(ObjectIdentity(OID_FG_MEM)),
                    ObjectType(ObjectIdentity(OID_FG_MEM_CAP)),
                    ObjectType(ObjectIdentity(OID_FG_DISK_USED)),
                    ObjectType(ObjectIdentity(OID_FG_DISK_CAP)),
                    ObjectType(ObjectIdentity(OID_FG_SESS)),
                    ObjectType(ObjectIdentity(OID_FG_LOW_MEM)),
                    ObjectType(ObjectIdentity(OID_FG_LOW_MEM_CAP)),
                    ObjectType(ObjectIdentity(OID_FG_SES_RATE1)),
                    ObjectType(ObjectIdentity(OID_FG_UPTIME)),
                    ObjectType(ObjectIdentity(OID_FG_HA_MODE)),
                )
                if not f_ei and not f_es:
                    fg_scalars = {str(vb[0]): vb[1] for vb in f_vbs}
            except Exception:
                fg_scalars = {}

            fg_proc_map = await _snmp_walk_map(engine, auth_data, transport, OID_FG_PROC_USAGE, max_rows=64)
            fg_vwl_names = await _snmp_walk_map(engine, auth_data, transport, OID_FG_VWL_HC_NAME, max_rows=64)
            fg_vwl_lats = await _snmp_walk_map(engine, auth_data, transport, OID_FG_VWL_HC_LATENCY, max_rows=64)
            fg_ha_serials = await _snmp_walk_map(engine, auth_data, transport, OID_FG_HA_SERIAL, max_rows=16)
            fg_ha_syncs = await _snmp_walk_map(engine, auth_data, transport, OID_FG_HA_SYNC_STATUS, max_rows=16)
            fg_ha_masters = await _snmp_walk_map(engine, auth_data, transport, OID_FG_HA_MASTER_SERIAL, max_rows=16)
            fg_vpn_p1 = await _snmp_walk_map(engine, auth_data, transport, OID_FG_VPN_P1_NAME, max_rows=128)
            fg_vpn_p2 = await _snmp_walk_map(engine, auth_data, transport, OID_FG_VPN_P2_NAME, max_rows=128)
            fg_vpn_gw = await _snmp_walk_map(engine, auth_data, transport, OID_FG_VPN_REM_GW, max_rows=128)
            fg_vpn_st = await _snmp_walk_map(engine, auth_data, transport, OID_FG_VPN_STATUS, max_rows=128)
            fg_ssl_map = await _snmp_walk_map(engine, auth_data, transport, OID_FG_SSL_USERS, max_rows=32)
            fg_lic_desc = await _snmp_walk_map(engine, auth_data, transport, OID_FG_LIC_DESC, max_rows=64)
            fg_lic_exp = await _snmp_walk_map(engine, auth_data, transport, OID_FG_LIC_EXPIRY, max_rows=64)
            fg_ips_det = await _snmp_walk_map(engine, auth_data, transport, OID_FG_IPS_DETECTED, max_rows=32)
            fg_ips_blk = await _snmp_walk_map(engine, auth_data, transport, OID_FG_IPS_BLOCKED, max_rows=32)
            fg_av_det = await _snmp_walk_map(engine, auth_data, transport, OID_FG_AV_DETECTED, max_rows=32)
            fg_av_blk = await _snmp_walk_map(engine, auth_data, transport, OID_FG_AV_BLOCKED, max_rows=32)

            ha_mode_code = _to_int(fg_scalars.get(OID_FG_HA_MODE))
            ha_mode_map = {1: "Standalone", 2: "Active-Active", 3: "Active-Passive"}
            ha_members = []
            for idx, s_raw in fg_ha_serials.items():
                ser = _to_str(s_raw)
                m_ser = _to_str(fg_ha_masters.get(idx))
                sync_c = _to_int(fg_ha_syncs.get(idx))
                ha_members.append({
                    "serial": ser,
                    "role": "Primary / Master" if (m_ser and ser == m_ser) else ("Secondary / Slave" if m_ser else "Standalone"),
                    "sync_status": "In-Sync" if sync_c == 1 else ("Out-of-Sync" if sync_c == 0 else "Unknown"),
                    "master_serial": m_ser or "-",
                })

            vpn_tunnels = []
            for idx, st_raw in fg_vpn_st.items():
                st_c = _to_int(st_raw)
                vpn_tunnels.append({
                    "name": _to_str(fg_vpn_p2.get(idx)) or _to_str(fg_vpn_p1.get(idx)) or f"Tunnel {idx}",
                    "phase1": _to_str(fg_vpn_p1.get(idx)) or "-",
                    "remote_gw": _to_str(fg_vpn_gw.get(idx)) or "-",
                    "status": "UP" if st_c == 2 else "DOWN",
                })

            licenses = []
            for idx, ld_raw in fg_lic_desc.items():
                licenses.append({
                    "name": _to_str(ld_raw),
                    "expiry": _to_str(fg_lic_exp.get(idx)) or "-",
                })

            health_checks = []
            for idx, hname in fg_vwl_names.items():
                lat_val = _to_float(fg_vwl_lats.get(idx))
                health_checks.append({
                    "name": _to_str(hname),
                    "latency_ms": round(lat_val, 2) if lat_val is not None else None,
                })

            fg_data = {
                "low_mem_pct": _to_float(fg_scalars.get(OID_FG_LOW_MEM)),
                "low_mem_cap_kb": _to_int(fg_scalars.get(OID_FG_LOW_MEM_CAP)),
                "ses_rate_1s": _to_int(fg_scalars.get(OID_FG_SES_RATE1)),
                "per_core_cpu": [{"core": k, "usage": _to_int(v) or 0} for k, v in fg_proc_map.items()],
                "health_checks": health_checks,
                "ha_mode": ha_mode_map.get(ha_mode_code, "Standalone" if ha_mode_code is None else str(ha_mode_code)),
                "ha_members": ha_members,
                "vpn_tunnels": vpn_tunnels,
                "ssl_vpn_users": sum(_to_int(v) or 0 for v in fg_ssl_map.values()) if fg_ssl_map else 0,
                "licenses": licenses,
                "ips_detected": sum(_to_int(v) or 0 for v in fg_ips_det.values()),
                "ips_blocked": sum(_to_int(v) or 0 for v in fg_ips_blk.values()),
                "av_detected": sum(_to_int(v) or 0 for v in fg_av_det.values()),
                "av_blocked": sum(_to_int(v) or 0 for v in fg_av_blk.values()),
                "upstream_public_ip": host,
            }

        fg_ver = _to_str(fg_scalars.get(OID_FG_SYS_VER))
        if fg_ver and not sys_descr:
            sys_descr = f"FortiGate {fg_ver}"

        # 2. CPU Utilization (FortiGate MIB, UCD, hrProcessorLoad)
        hr_cpus = await _snmp_walk_map(engine, auth_data, transport, OID_HR_PROC_LOAD, max_rows=256)
        core_loads = [v for v in (_to_int(val) for val in hr_cpus.values()) if v is not None]
        ucd_idle = _to_float(scalars.get(OID_UCD_CPU_IDLE))
        ucd_user = _to_float(scalars.get(OID_UCD_CPU_USER))
        ucd_sys = _to_float(scalars.get(OID_UCD_CPU_SYS))
        cur_raw_cpu: Dict[str, int] = {}
        for rk, roid in (
            ("user", OID_UCD_CPU_RAW_USER),
            ("nice", OID_UCD_CPU_RAW_NICE),
            ("sys", OID_UCD_CPU_RAW_SYS),
            ("idle", OID_UCD_CPU_RAW_IDLE),
            ("wait", OID_UCD_CPU_RAW_WAIT),
            ("softirq", OID_UCD_CPU_RAW_SOFTIRQ),
        ):
            rv = _to_int(scalars.get(roid))
            if rv is not None:
                cur_raw_cpu[rk] = rv

        fg_cpu = _to_float(fg_scalars.get(OID_FG_CPU))
        # If first poll / probe has raw counters but no previous snapshot, sample a brief 0.35s delta
        raw_cpu_calc = _calc_raw_cpu_pct(prev.get("cpu_raw_counters") or {}, cur_raw_cpu)
        if raw_cpu_calc is None and "idle" in cur_raw_cpu and fg_cpu is None:
            try:
                await asyncio.sleep(0.35)
                r_ei, r_es, _ri, r_vbs = await get_cmd(
                    engine, auth_data, transport, ContextData(),
                    ObjectType(ObjectIdentity(OID_UCD_CPU_RAW_USER)),
                    ObjectType(ObjectIdentity(OID_UCD_CPU_RAW_NICE)),
                    ObjectType(ObjectIdentity(OID_UCD_CPU_RAW_SYS)),
                    ObjectType(ObjectIdentity(OID_UCD_CPU_RAW_IDLE)),
                    ObjectType(ObjectIdentity(OID_UCD_CPU_RAW_WAIT)),
                    ObjectType(ObjectIdentity(OID_UCD_CPU_RAW_SOFTIRQ)),
                )
                if not r_ei and not r_es:
                    r_sc = {str(vb[0]): vb[1] for vb in r_vbs}
                    cur_raw_2: Dict[str, int] = {}
                    for rk, roid in (
                        ("user", OID_UCD_CPU_RAW_USER),
                        ("nice", OID_UCD_CPU_RAW_NICE),
                        ("sys", OID_UCD_CPU_RAW_SYS),
                        ("idle", OID_UCD_CPU_RAW_IDLE),
                        ("wait", OID_UCD_CPU_RAW_WAIT),
                        ("softirq", OID_UCD_CPU_RAW_SOFTIRQ),
                    ):
                        rv2 = _to_int(r_sc.get(roid))
                        if rv2 is not None:
                            cur_raw_2[rk] = rv2
                    raw_cpu_calc = _calc_raw_cpu_pct(cur_raw_cpu, cur_raw_2)
                    if cur_raw_2:
                        cur_raw_cpu = cur_raw_2
            except Exception:
                pass

        load_1m = _to_float(scalars.get(OID_UCD_LOAD_1))
        load_5m = _to_float(scalars.get(OID_UCD_LOAD_5))
        load_15m = _to_float(scalars.get(OID_UCD_LOAD_15))

        if fg_cpu is not None:
            cpu_pct = round(fg_cpu, 1)
        elif raw_cpu_calc is not None:
            cpu_pct, r_u, r_s = raw_cpu_calc
            ucd_user = r_u
            ucd_sys = r_s
        elif core_loads:
            cpu_pct = round(sum(core_loads) / len(core_loads), 1)
        elif ucd_idle is not None and 0.0 < ucd_idle <= 100.0:
            cpu_pct = round(100.0 - ucd_idle, 1)
        else:
            cpu_pct = 0.0

        # 3. Memory & Fixed Disks (UCD + hrStorageTable)
        st_types = await _snmp_walk_map(engine, auth_data, transport, OID_HR_STORAGE_TYPE, max_rows=128)
        st_descrs = await _snmp_walk_map(engine, auth_data, transport, OID_HR_STORAGE_DESCR, max_rows=128)
        st_units = await _snmp_walk_map(engine, auth_data, transport, OID_HR_STORAGE_UNITS, max_rows=128)
        st_sizes = await _snmp_walk_map(engine, auth_data, transport, OID_HR_STORAGE_SIZE, max_rows=128)
        st_useds = await _snmp_walk_map(engine, auth_data, transport, OID_HR_STORAGE_USED, max_rows=128)

        mem_total_kb = _to_int(scalars.get(OID_UCD_MEM_TOTAL))
        mem_avail_kb = _to_int(scalars.get(OID_UCD_MEM_AVAIL))
        mem_buf_kb = _to_int(scalars.get(OID_UCD_MEM_BUFFER)) or 0
        mem_cache_kb = _to_int(scalars.get(OID_UCD_MEM_CACHED)) or 0

        mem_pct = 0.0
        mem_used_gb = 0.0
        mem_total_gb = 0.0
        disks: List[Dict[str, Any]] = []

        fg_mem = _to_float(fg_scalars.get(OID_FG_MEM))
        fg_mem_cap_kb = _to_int(fg_scalars.get(OID_FG_MEM_CAP))
        fg_dsk_used_mb = _to_int(fg_scalars.get(OID_FG_DISK_USED))
        fg_dsk_cap_mb = _to_int(fg_scalars.get(OID_FG_DISK_CAP))
        fg_sess = _to_int(fg_scalars.get(OID_FG_SESS))
        if fg_sess is not None:
            tcp_curr_estab = fg_sess

        if fg_mem is not None:
            mem_pct = round(fg_mem, 1)
            if fg_mem_cap_kb and fg_mem_cap_kb > 0:
                mem_total_gb = round(fg_mem_cap_kb / (1024 * 1024), 2)
                mem_used_gb = round((mem_total_gb * mem_pct) / 100.0, 2)
        elif mem_total_kb and mem_total_kb > 0 and mem_avail_kb is not None:
            actual_avail_kb = min(mem_total_kb, mem_avail_kb + mem_buf_kb + mem_cache_kb)
            used_kb = max(0, mem_total_kb - actual_avail_kb)
            mem_pct = round((used_kb / mem_total_kb) * 100.0, 1)
            mem_used_gb = round(used_kb / (1024 * 1024), 2)
            mem_total_gb = round(mem_total_kb / (1024 * 1024), 2)

        if fg_dsk_cap_mb and fg_dsk_cap_mb > 0 and fg_dsk_used_mb is not None:
            disks.append({
                "mount": "FortiGate Flash / Log Disk",
                "used_gb": round(fg_dsk_used_mb / 1024.0, 2),
                "total_gb": round(fg_dsk_cap_mb / 1024.0, 2),
                "percent": round((fg_dsk_used_mb / fg_dsk_cap_mb) * 100.0, 1),
            })

        for idx, st_oid in st_types.items():
            stype = str(st_oid)
            descr = _to_str(st_descrs.get(idx)) or f"Storage {idx}"
            unit = _to_int(st_units.get(idx)) or 0
            size_u = _to_int(st_sizes.get(idx)) or 0
            used_u = _to_int(st_useds.get(idx)) or 0
            if unit <= 0 or size_u <= 0:
                continue
            total_bytes = size_u * unit
            used_bytes = used_u * unit
            pct = round((used_bytes / total_bytes) * 100.0, 1)
            if stype.endswith(".25.2.1.2") or descr.lower() == "physical memory":
                if mem_total_gb == 0.0:
                    mem_total_gb = round(total_bytes / (1024 ** 3), 2)
                    mem_used_gb = round(used_bytes / (1024 ** 3), 2)
                    mem_pct = pct
            elif stype.endswith((".25.2.1.4", ".25.2.1.5", ".25.2.1.10")):
                # Fixed / removable / network disk mount or volume
                if descr.startswith(("/", "C:", "D:", "E:")) or ":\\" in descr:
                    if not any(descr.startswith(skip) for skip in ("/sys", "/proc", "/dev", "/run", "/boot/efi")):
                        clean_mount = re.sub(r"^([A-Za-z]:\\)\s*Label:.*$", r"\1", descr).strip() or descr
                        disks.append({
                            "mount": clean_mount,
                            "used_gb": round(used_bytes / (1024 ** 3), 2),
                            "total_gb": round(total_bytes / (1024 ** 3), 2),
                            "percent": pct,
                        })

        # Also check UCD-SNMP-MIB::dskTable (1.3.6.1.4.1.2021.9.1) for mounts not already present
        dsk_paths = await _snmp_walk_map(engine, auth_data, transport, OID_UCD_DSK_PATH, max_rows=64)
        if dsk_paths:
            dsk_totals = await _snmp_walk_map(engine, auth_data, transport, OID_UCD_DSK_TOTAL, max_rows=64)
            dsk_useds = await _snmp_walk_map(engine, auth_data, transport, OID_UCD_DSK_USED, max_rows=64)
            dsk_pcts = await _snmp_walk_map(engine, auth_data, transport, OID_UCD_DSK_PCT, max_rows=64)
            seen_mounts = {d["mount"] for d in disks}
            for idx, p_raw in dsk_paths.items():
                mp = _to_str(p_raw)
                if not mp or mp in seen_mounts or any(mp.startswith(skip) for skip in ("/sys", "/proc", "/dev", "/run", "/boot/efi")):
                    continue
                tot_kb = _to_int(dsk_totals.get(idx)) or 0
                usd_kb = _to_int(dsk_useds.get(idx)) or 0
                pct_v = _to_float(dsk_pcts.get(idx))
                if tot_kb > 0:
                    disks.append({
                        "mount": mp,
                        "used_gb": round(usd_kb / (1024 * 1024), 2),
                        "total_gb": round(tot_kb / (1024 * 1024), 2),
                        "percent": round(pct_v, 1) if pct_v is not None else round((usd_kb / tot_kb) * 100.0, 1),
                    })
                    seen_mounts.add(mp)

        # Also walk hrDeviceTable + hrDiskStorageCapacity so unmounted / newly attached raw drives appear immediately
        block_devices: List[Dict[str, Any]] = []
        hr_dev_types = await _snmp_walk_map(engine, auth_data, transport, OID_HR_DEV_TYPE, max_rows=128)
        if hr_dev_types:
            hr_dev_descrs = await _snmp_walk_map(engine, auth_data, transport, OID_HR_DEV_DESCR, max_rows=128)
            hr_disk_caps = await _snmp_walk_map(engine, auth_data, transport, OID_HR_DISK_CAP, max_rows=128)
            for idx, dt_oid in hr_dev_types.items():
                if str(dt_oid).endswith(".25.3.1.6"):
                    descr = _to_str(hr_dev_descrs.get(idx)) or f"Disk {idx}"
                    cap_kb = _to_int(hr_disk_caps.get(idx)) or 0
                    block_devices.append({
                        "device": descr,
                        "capacity_gb": round(cap_kb / (1024 * 1024), 2) if cap_kb > 0 else 0.0,
                        "kind": "LVM Volume" if "lvm" in descr.lower() else "Block Disk",
                    })

        # 4. Production Ports & TCP Sessions (RFC4022 tcpListenerTable + tcpConnectionState + legacy tcpConnTable)
        tcp_listeners = await _snmp_walk_map(engine, auth_data, transport, OID_TCP_LISTENER_PROCESS, max_rows=1000)
        tcp_legacy = await _snmp_walk_map(engine, auth_data, transport, OID_TCP_CONN_STATE, max_rows=2000)
        tcp_v46 = await _snmp_walk_map(engine, auth_data, transport, OID_TCP_CONNECTION_STATE, max_rows=2000)
        udp_ports_raw = await _snmp_walk_map(engine, auth_data, transport, OID_UDP_LOCAL_PORT, max_rows=500)
        udp_ep_raw = await _snmp_walk_map(engine, auth_data, transport, OID_UDP_ENDPOINT_PROCESS, max_rows=500)

        port_stats: Dict[int, Dict[str, int]] = {}
        state_totals = {"established": 0, "listen": 0, "close_wait": 0, "syn_recv": 0, "time_wait": 0}

        # Parse RFC4022 tcpListenerTable (<addrType>.<len>.<addr...>.<port> -> PID)
        seen_listen_ports = set()
        for sfx in tcp_listeners.keys():
            parts = [p for p in sfx.split(".") if p.isdigit()]
            if parts:
                try:
                    lp = int(parts[-1])
                    if 0 < lp <= 65535:
                        ent = port_stats.setdefault(lp, {"listen": 0, "established": 0, "close_wait": 0, "syn_recv": 0})
                        ent["listen"] += 1
                        seen_listen_ports.add(lp)
                except Exception:
                    pass
        state_totals["listen"] = len(seen_listen_ports)

        def _acc_tcp(suf: str, val: Any, hint: str):
            st = _to_int(val)
            if not st:
                return
            parsed = _extract_tcp_port_and_ip_count(suf, hint)
            if not parsed:
                return
            lport, _ = parsed
            ent = port_stats.setdefault(lport, {"listen": 0, "established": 0, "close_wait": 0, "syn_recv": 0})
            if st == 2:
                ent["listen"] += 1
                seen_listen_ports.add(lport)
                state_totals["listen"] = len(seen_listen_ports)
            elif st == 5:
                ent["established"] += 1
                state_totals["established"] += 1
            elif st == 8:
                ent["close_wait"] += 1
                state_totals["close_wait"] += 1
            elif st == 4:
                ent["syn_recv"] += 1
                state_totals["syn_recv"] += 1
            elif st == 11:
                state_totals["time_wait"] += 1

        if tcp_v46:
            for sfx, val in tcp_v46.items():
                _acc_tcp(sfx, val, "rfc4022")
        if tcp_legacy:
            for sfx, val in tcp_legacy.items():
                _acc_tcp(sfx, val, "legacy")

        udp_listening = set()
        for val in udp_ports_raw.values():
            up = _to_int(val)
            if up and 0 < up <= 65535:
                udp_listening.add(up)
        for sfx in udp_ep_raw.keys():
            parts = [p for p in sfx.split(".") if p.isdigit()]
            if len(parts) >= 3:
                try:
                    # <lType>.<len>.<lAddr...>.<lPort>.<rType>...
                    atype = int(parts[0])
                    if atype in (1, 2):
                        alen = 4 if atype == 1 else 16
                        pidx = 2 + alen if len(parts) > 2 + alen and int(parts[1]) == alen else 1 + alen
                        if pidx < len(parts):
                            up = int(parts[pidx])
                            if 0 < up <= 65535:
                                udp_listening.add(up)
                except Exception:
                    pass

        if fg_sess is not None:
            tcp_curr_estab = fg_sess
        elif tcp_curr_estab == 0 and state_totals["established"] > 0:
            tcp_curr_estab = state_totals["established"]

        hung_thresh = int(gcfg.get("hung_socket_threshold") or 25)
        high_sess_thresh = max(50, hung_thresh * 4)
        monitored_port_set = {int(x) for x in (target.get("monitored_ports") or []) if str(x).isdigit()}
        prev_port_states: Dict[str, str] = prev.get("port_state_map") or {}
        cur_port_states: Dict[str, str] = {}
        active_alerts: List[Dict[str, Any]] = []

        req_port_set = set(req_ports)
        all_ports = sorted(req_port_set | monitored_port_set | {lp for lp, inf in port_stats.items() if inf["listen"] > 0} | udp_listening)
        port_checks: List[Dict[str, Any]] = []
        for rp in all_ports:
            ps = port_stats.get(rp, {"listen": 0, "established": 0, "close_wait": 0, "syn_recv": 0})
            is_udp = rp in udp_listening
            is_listening = ps["listen"] > 0 or is_udp
            is_req = rp in req_port_set
            is_mon = rp in monitored_port_set
            stalled_cnt = ps["close_wait"] + ps["syn_recv"]
            if not is_listening:
                p_status = "Stopped"
            elif stalled_cnt >= hung_thresh:
                p_status = "Hung"
            else:
                p_status = "Listening"

            cur_port_states[str(rp)] = p_status
            old_pst = prev_port_states.get(str(rp), "")
            if is_mon or is_req:
                if old_pst == "Stopped" and p_status == "Listening":
                    active_alerts.append({"severity": "info", "kind": "STARTED", "subject": f"Port {rp}", "message": f"Port {rp} started listening", "time_iso": now_iso})
                elif old_pst == "Listening" and p_status == "Stopped":
                    active_alerts.append({"severity": "critical", "kind": "STOPPED", "subject": f"Port {rp}", "message": f"Port {rp} stopped listening", "time_iso": now_iso})
                if p_status == "Hung":
                    active_alerts.append({"severity": "critical", "kind": "HUNG", "subject": f"Port {rp}", "message": f"Port {rp} hung ({stalled_cnt} stalled sockets)", "time_iso": now_iso})
                elif is_mon and ps["established"] >= high_sess_thresh:
                    active_alerts.append({"severity": "warning", "kind": "HIGH_SESSION", "subject": f"Port {rp}", "message": f"High sessions on Port {rp} ({ps['established']} ESTABLISHED)", "time_iso": now_iso})

            port_checks.append({
                "port": rp,
                "protocol": "UDP" if (is_udp and ps["listen"] == 0) else "TCP",
                "status": p_status,
                "required": is_req,
                "monitored": is_mon,
                "established": ps["established"],
                "close_wait": ps["close_wait"],
                "syn_recv": ps["syn_recv"],
            })

        # Discovered listening ports list (real active listeners on the host)
        discovered_ports = sorted(
            [
                {
                    "port": lp,
                    "established": info["established"],
                    "close_wait": info["close_wait"],
                }
                for lp, info in port_stats.items()
                if info["listen"] > 0
            ],
            key=lambda x: x["port"],
        )

        # 5. Services / Processes (hrSWRunTable + hrSWRunPerfTable)
        sw_names = await _snmp_walk_map(engine, auth_data, transport, OID_HR_SWRUN_NAME, max_rows=1500)
        sw_params = await _snmp_walk_map(engine, auth_data, transport, OID_HR_SWRUN_PARAMS, max_rows=1500)
        sw_statuses = await _snmp_walk_map(engine, auth_data, transport, OID_HR_SWRUN_STATUS, max_rows=1500)
        sw_cpu = await _snmp_walk_map(engine, auth_data, transport, OID_HR_SWRUN_PERF_CPU, max_rows=1500)
        sw_mem = await _snmp_walk_map(engine, auth_data, transport, OID_HR_SWRUN_PERF_MEM, max_rows=1500)

        all_listening_set = {lp for lp, inf in port_stats.items() if inf["listen"] > 0} | udp_listening

        def _match_listening_ports(proc_name: str, proc_params: str = "") -> List[int]:
            found: List[int] = []
            low_n = proc_name.lower()
            low_p = (proc_params or "").lower()
            for svc_k, kports in KNOWN_SERVICE_PORTS.items():
                if svc_k in low_n or svc_k in low_p:
                    for kp in kports:
                        if kp in all_listening_set and kp not in found:
                            found.append(kp)
            for lp in all_listening_set:
                if f":{lp}" in low_p or f"--port {lp}" in low_p or f" {lp}" in low_p:
                    if lp not in found:
                        found.append(lp)
            return sorted(found)

        processes: List[Dict[str, Any]] = []
        for pid_str, nm_raw in sw_names.items():
            pname = _to_str(nm_raw)
            if not pname:
                continue
            pparams = _to_str(sw_params.get(pid_str))
            st_code = _to_int(sw_statuses.get(pid_str)) or 1
            cpu_cs = _to_int(sw_cpu.get(pid_str)) or 0
            mem_kb = _to_int(sw_mem.get(pid_str)) or 0
            processes.append({
                "pid": _to_int(pid_str) or 0,
                "name": pname,
                "params": pparams,
                "ports": _match_listening_ports(pname, pparams),
                "raw_status": SW_STATUS_NAMES.get(st_code, "running"),
                "is_hung": st_code == 3,
                "cpu_sec": round(cpu_cs / 100.0, 1),
                "mem_mb": round(mem_kb / 1024.0, 1),
            })

        prev_svc_pids: Dict[str, List[int]] = prev.get("service_pid_map") or {}
        prev_svc_states: Dict[str, str] = prev.get("service_state_map") or {}
        cur_svc_pids: Dict[str, List[int]] = {}
        cur_svc_states: Dict[str, str] = {}
        service_checks: List[Dict[str, Any]] = []
        new_events: List[Dict[str, Any]] = list(prev.get("events") or [])

        cloud_match = _match_local_cloud_instance(host, sys_name)
        disp_host_name = cloud_match.get("instance_name") or target.get("name") or sys_name or host
        cloud_inst_id = cloud_match.get("instance_id") or ""
        cloud_region = cloud_match.get("region") or ""
        cloud_az = cloud_match.get("availability_zone") or ""
        cloud_os = cloud_match.get("os_name") or str(target.get("os_type") or "Linux")
        cloud_acct_id = cloud_match.get("account_id") or ""
        cloud_acct_name = cloud_match.get("account_name") or ""
        snmp_meta = {
            "raw_resource_id": cloud_inst_id or host,
            "account_id": cloud_acct_id,
            "account_name": cloud_acct_name,
            "region": cloud_region,
            "availability_zone": cloud_az,
            "host": host,
            "os_name": cloud_os,
        }

        def _record_event(ev_type: str, target_label: str, detail: str):
            new_events.insert(0, {
                "timestamp": now_ts,
                "time_iso": now_iso,
                "type": ev_type,
                "subject": target_label,
                "detail": detail,
            })
            if not is_probe:
                is_host_ev = target_label in (sys_name, disp_host_name, host, "Host")
                rtype = "SNMP Port" if "Port " in str(target_label) else ("SNMP Host" if is_host_ev else "SNMP Service")
                sev = "critical" if ev_type in ("STOPPED", "HUNG", "UNREACHABLE", "HIGH_CPU", "HIGH_MEM", "DOWN") else ("warning" if ev_type in ("RESTARTED", "HIGH_SESSION") else "info")
                rname_clean = disp_host_name if is_host_ev else f"{disp_host_name} ({target_label})"
                act_pretty = ev_type.replace("_", " ").title()
                sum_clean = (
                    f"{disp_host_name} ({host}): {act_pretty}"
                    if is_host_ev
                    else f"{target_label} on {disp_host_name} ({host}): {act_pretty}"
                )
                record_monitoring_event(
                    category="SNMP",
                    resource_type=rtype,
                    resource_id=f"{t_id}:{target_label}",
                    resource_name=rname_clean,
                    action=ev_type,
                    severity=sev,
                    summary=sum_clean,
                    details=detail,
                    source="snmp_poll",
                    ts=now_ts,
                    environment=env_role,
                    meta=snmp_meta,
                )

        last_reboot_ts = now_ts - int(uptime_ticks // 100) if uptime_ticks > 0 else 0
        last_reboot_iso = datetime.fromtimestamp(last_reboot_ts, timezone.utc).strftime("%Y-%m-%d %H:%M:%S") if last_reboot_ts > 0 else (prev.get("last_reboot_iso") or "-")
        last_reboot_reason = prev.get("last_reboot_reason") or ""
        last_down_reason = prev.get("last_down_reason") or ""
        last_down_iso = prev.get("last_down_iso") or ""

        # Host Reboot / Restart / Recovery Detection
        if prev.get("status") == "Down":
            _record_event("RECOVERED", disp_host_name, f"Host Status: Down -> Online; Host: {disp_host_name} ({host})")

        prev_ticks = _to_int(prev.get("uptime_ticks")) or 0
        host_restarted = False
        if prev_ticks > 0 and uptime_ticks < prev_ticks:
            host_restarted = True
            last_reboot_reason = f"Uptime: {_format_uptime(prev_ticks)} -> {uptime_str}; Host Status: Rebooted at {now_iso}"
            _record_event("RESTARTED", disp_host_name, last_reboot_reason)

        for svc_name in req_services:
            needle = svc_name.lower()
            matched = [
                p for p in processes
                if needle in p["name"].lower() or needle in p["params"].lower()
            ]
            pids = sorted([p["pid"] for p in matched if p["pid"] > 0])
            cur_svc_pids[svc_name] = pids
            old_pids = prev_svc_pids.get(svc_name, [])
            old_state = prev_svc_states.get(svc_name, "")

            if not matched:
                s_state = "Stopped"
                if old_state and old_state not in ("Stopped", ""):
                    _record_event("STOPPED", svc_name, f"Service Status: {old_state} -> Stopped; Active PIDs: {','.join(map(str, old_pids[:5])) or '-'} -> None")
            elif any(p["is_hung"] for p in matched):
                s_state = "Hung"
                if old_state != "Hung":
                    _record_event("HUNG", svc_name, f"Service Status: {old_state or 'Running'} -> Hung; Active PIDs: {','.join(map(str, pids[:5]))}")
            elif old_pids and pids and set(pids) != set(old_pids) and not (set(pids) & set(old_pids)):
                s_state = "Restarted"
                _record_event("RESTARTED", svc_name, f"Service Status: {old_state or 'Running'} -> Restarted; Active PIDs: {','.join(map(str, old_pids[:3]))} -> {','.join(map(str, pids[:3]))}")
            else:
                s_state = "Running"
                if not old_state and prev_svc_states:
                    _record_event("NEW_FOUND", svc_name, f"Service Discovery: Not Monitored -> Running; Active PIDs: - -> {','.join(map(str, pids[:5]))}")
                elif old_state in ("Stopped", "Hung"):
                    _record_event("STARTED", svc_name, f"Service Status: {old_state} -> Running; Active PIDs: {','.join(map(str, old_pids[:3])) or 'None'} -> {','.join(map(str, pids[:3]))}")

            cur_svc_states[svc_name] = s_state
            tot_mem_mb = round(sum(p["mem_mb"] for p in matched), 1)
            tot_cpu_sec = round(sum(p["cpu_sec"] for p in matched), 1)
            svc_ports: List[int] = []
            for p in matched:
                for pt in (p.get("ports") or []):
                    if pt not in svc_ports:
                        svc_ports.append(pt)
            if not svc_ports:
                svc_ports = _match_listening_ports(svc_name, "")
            service_checks.append({
                "name": svc_name,
                "status": s_state,
                "ports": sorted(svc_ports),
                "process_count": len(matched),
                "pids": pids[:8],
                "mem_mb": tot_mem_mb,
                "cpu_sec": tot_cpu_sec,
            })

        # 6. Network Interfaces (IF-MIB + IP-MIB)
        if_descrs = await _snmp_walk_map(engine, auth_data, transport, OID_IF_DESCR, max_rows=128)
        if_mtus = await _snmp_walk_map(engine, auth_data, transport, OID_IF_MTU, max_rows=128)
        if_speeds = await _snmp_walk_map(engine, auth_data, transport, OID_IF_SPEED, max_rows=128)
        if_admins = await _snmp_walk_map(engine, auth_data, transport, OID_IF_ADMIN_STATUS, max_rows=128)
        if_opers = await _snmp_walk_map(engine, auth_data, transport, OID_IF_OPER_STATUS, max_rows=128)
        if_hc_in = await _snmp_walk_map(engine, auth_data, transport, OID_IF_HC_IN_OCTETS, max_rows=128)
        if_hc_out = await _snmp_walk_map(engine, auth_data, transport, OID_IF_HC_OUT_OCTETS, max_rows=128)
        if_in_octs = await _snmp_walk_map(engine, auth_data, transport, OID_IF_IN_OCTETS, max_rows=128)
        if_out_octs = await _snmp_walk_map(engine, auth_data, transport, OID_IF_OUT_OCTETS, max_rows=128)
        if_in_disc = await _snmp_walk_map(engine, auth_data, transport, OID_IF_IN_DISCARDS, max_rows=128)
        if_out_disc = await _snmp_walk_map(engine, auth_data, transport, OID_IF_OUT_DISCARDS, max_rows=128)
        if_in_err = await _snmp_walk_map(engine, auth_data, transport, OID_IF_IN_ERRORS, max_rows=128)
        if_out_err = await _snmp_walk_map(engine, auth_data, transport, OID_IF_OUT_ERRORS, max_rows=128)
        ip_if_map = await _snmp_walk_map(engine, auth_data, transport, OID_IP_AD_ENT_IFIDX, max_rows=256)

        if_to_ips: Dict[str, List[str]] = {}
        for ip_str, ifidx_raw in ip_if_map.items():
            ifidx = str(_to_int(ifidx_raw) or "")
            if ifidx:
                if_to_ips.setdefault(ifidx, []).append(ip_str)

        prev_if_counters: Dict[str, dict] = prev.get("if_counters") or {}
        prev_poll_ts = _to_int(prev.get("last_polled_ts")) or now_ts
        dt_sec = max(1, now_ts - prev_poll_ts)
        cur_if_counters: Dict[str, dict] = {}
        interfaces: List[Dict[str, Any]] = []

        for idx, d_raw in if_descrs.items():
            ifname = _to_str(d_raw)
            if not ifname or ifname == "lo":
                continue
            spd = _to_int(if_speeds.get(idx)) or 0
            adm = _to_int(if_admins.get(idx)) or 1
            oper = _to_int(if_opers.get(idx)) or 2
            mtu = _to_int(if_mtus.get(idx)) or 0
            ino = _to_int(if_hc_in.get(idx))
            if ino is None:
                ino = _to_int(if_in_octs.get(idx)) or 0
            outo = _to_int(if_hc_out.get(idx))
            if outo is None:
                outo = _to_int(if_out_octs.get(idx)) or 0
            cur_if_counters[ifname] = {"in": ino, "out": outo}

            rx_mbps = 0.0
            tx_mbps = 0.0
            if ifname in prev_if_counters and now_ts > prev_poll_ts:
                pin = prev_if_counters[ifname].get("in", ino)
                pout = prev_if_counters[ifname].get("out", outo)
                din = (ino - pin) if ino >= pin else 0
                dout = (outo - pout) if outo >= pout else 0
                rx_mbps = round((din * 8) / (dt_sec * 1_000_000), 3)
                tx_mbps = round((dout * 8) / (dt_sec * 1_000_000), 3)

            spd_str = f"{spd // 1_000_000} Mbps" if spd >= 1_000_000 else (f"{spd} bps" if spd else "Auto")
            interfaces.append({
                "name": ifname,
                "admin_status": "UP" if adm == 1 else "DOWN",
                "status": "UP" if oper == 1 else "DOWN",
                "speed": spd_str,
                "mtu": mtu,
                "rx_mbps": rx_mbps,
                "tx_mbps": tx_mbps,
                "in_discards": _to_int(if_in_disc.get(idx)) or 0,
                "out_discards": _to_int(if_out_disc.get(idx)) or 0,
                "in_errors": _to_int(if_in_err.get(idx)) or 0,
                "out_errors": _to_int(if_out_err.get(idx)) or 0,
                "ip_addresses": if_to_ips.get(str(idx), []),
            })

        # Persist to dedicated 30-day snmp_metrics.db and keep rolling 24h in cache
        _record_snmp_metric(t_id, now_ts, cpu_pct, mem_pct, tcp_curr_estab)
        cutoff_24h = now_ts - 86400
        def _append_hist(lst: List[dict], val: float) -> List[dict]:
            out = [pt for pt in (lst or []) if (pt.get("ts") or now_ts) >= cutoff_24h]
            out.append({"ts": now_ts, "value": val, "time_str": now_iso, "time_short": time_short})
            return out

        cpu_series = _append_hist(prev.get("cpu_time_series"), cpu_pct)
        mem_series = _append_hist(prev.get("mem_time_series"), mem_pct)
        sess_series = _append_hist(prev.get("session_time_series"), float(tcp_curr_estab))

        # Top 12 Processes sorted by Memory then CPU
        top_processes = sorted(processes, key=lambda p: (p["mem_mb"], p["cpu_sec"]), reverse=True)[:12]

        # Compute Overall Health Status
        stopped_svcs = [s for s in service_checks if s["status"] == "Stopped"]
        hung_svcs = [s for s in service_checks if s["status"] == "Hung"]
        restarted_svcs = [s for s in service_checks if s["status"] == "Restarted"]
        stopped_ports = [p for p in port_checks if p.get("required") and p["status"] == "Stopped"]
        hung_ports = [p for p in port_checks if p["status"] == "Hung"]

        cpu_crit = float(gcfg.get("cpu_crit_pct") or 90)
        cpu_warn = float(gcfg.get("cpu_warn_pct") or 75)
        mem_crit = float(gcfg.get("mem_crit_pct") or 95)
        mem_warn = float(gcfg.get("mem_warn_pct") or 80)

        reasons: List[str] = []
        if stopped_svcs:
            reasons.append(f"Service Stopped: {', '.join(s['name'] for s in stopped_svcs[:3])}")
        if hung_svcs:
            reasons.append(f"Service Hung: {', '.join(s['name'] for s in hung_svcs[:3])}")
        if stopped_ports:
            reasons.append(f"Port Stopped: {', '.join(str(p['port']) for p in stopped_ports[:4])}")
        if hung_ports:
            reasons.append(f"Port Hung: {', '.join(str(p['port']) for p in hung_ports[:4])}")
        if cpu_pct >= cpu_crit:
            reasons.append(f"High CPU ({cpu_pct}%)")
        if mem_pct >= mem_crit:
            reasons.append(f"High Memory ({mem_pct}%)")

        if stopped_svcs or hung_svcs or stopped_ports or hung_ports or cpu_pct >= cpu_crit or mem_pct >= mem_crit:
            overall_status = "Critical"
        elif restarted_svcs or host_restarted or cpu_pct >= cpu_warn or mem_pct >= mem_warn:
            overall_status = "Warning"
            if host_restarted:
                reasons.append("Host Restarted")
            if restarted_svcs:
                reasons.append(f"Service Restarted: {', '.join(s['name'] for s in restarted_svcs[:3])}")
            if not reasons:
                reasons.append(f"Elevated Resource Usage (CPU {cpu_pct}% / RAM {mem_pct}%)")
        else:
            overall_status = "Healthy"

        if cpu_pct >= cpu_warn:
            sev = "critical" if cpu_pct >= cpu_crit else "warning"
            prev_cpu = prev.get("cpu_percent")
            prev_cpu_s = f"{prev_cpu}%" if prev_cpu is not None else "Normal"
            active_alerts.append({"key": "high_cpu", "severity": sev, "event_type": "HIGH_CPU", "kind": "HIGH_CPU", "subject": "CPU Utilization", "title": f"High CPU ({cpu_pct}%)", "detail": f"Threshold {cpu_warn}%", "message": f"High CPU utilization ({cpu_pct}%)", "time_iso": now_iso})
            _record_event("HIGH_CPU", disp_host_name, f"CPU Utilization: {prev_cpu_s} -> {cpu_pct}% (Threshold: {cpu_warn}%)")
        if mem_pct >= mem_warn:
            sev = "critical" if mem_pct >= mem_crit else "warning"
            prev_mem = prev.get("memory_percent")
            prev_mem_s = f"{prev_mem}%" if prev_mem is not None else "Normal"
            active_alerts.append({"key": "high_mem", "severity": sev, "event_type": "HIGH_MEM", "kind": "HIGH_MEM", "subject": "Memory Utilization", "title": f"High Memory ({mem_pct}%)", "detail": f"Threshold {mem_warn}%", "message": f"High Memory utilization ({mem_pct}%)", "time_iso": now_iso})
            _record_event("HIGH_MEM", disp_host_name, f"Memory Utilization: {prev_mem_s} -> {mem_pct}% (Threshold: {mem_warn}%)")
        for s in restarted_svcs:
            active_alerts.append({"key": f"svc_restarted_{s['name']}", "severity": "warning", "event_type": "RESTARTED", "kind": "RESTARTED", "subject": s["name"], "title": f"Service '{s['name']}' Restarted", "detail": f"PIDs: {', '.join(map(str, s.get('pids') or []))}", "message": f"Service '{s['name']}' restarted", "time_iso": now_iso})
        for s in stopped_svcs:
            active_alerts.append({"key": f"svc_stopped_{s['name']}", "severity": "critical", "event_type": "STOPPED", "kind": "STOPPED", "subject": s["name"], "title": f"Service '{s['name']}' Stopped", "detail": "Not found in SNMP process table", "message": f"Service '{s['name']}' stopped", "time_iso": now_iso})
        for s in hung_svcs:
            active_alerts.append({"key": f"svc_hung_{s['name']}", "severity": "critical", "event_type": "HUNG", "kind": "HUNG", "subject": s["name"], "title": f"Service '{s['name']}' Hung", "detail": "notRunnable state detected", "message": f"Service '{s['name']}' hung", "time_iso": now_iso})
        for al in active_alerts:
            al.setdefault("key", f"{al.get('kind', 'alert')}_{al.get('subject', '')}".lower().replace(" ", "_"))
            al.setdefault("event_type", al.get("kind", "ALERT"))
            al.setdefault("title", al.get("message", al.get("subject", "Alert")))
            al.setdefault("detail", al.get("time_iso", ""))
            if al.get("kind") in ("STARTED", "STOPPED", "HUNG", "HIGH_SESSION"):
                _record_event(al["kind"], al["subject"], al["message"])

        return {
            "id": t_id,
            "name": disp_host_name,
            "sys_name": sys_name,
            "sys_descr": sys_descr,
            "sys_location": sys_location,
            "host": host,
            "port": port,
            "instance_id": cloud_inst_id,
            "region": cloud_region,
            "availability_zone": cloud_az,
            "os_info": cloud_os,
            "account_name": cloud_acct_name,
            "account_id": cloud_acct_id,
            "os_type": target.get("os_type", "Linux"),
            "snmp_version": target.get("snmp_version", "v2c"),
            "role": target.get("role", "Production"),
            "enabled": bool(target.get("enabled", True)),
            "status": overall_status,
            "status_summary": " | ".join(reasons) if reasons else f"All {len(service_checks)} Services & {len(port_checks)} Ports OK",
            "error": None,
            "uptime": uptime_str,
            "uptime_ticks": uptime_ticks,
            "last_reboot_iso": last_reboot_iso,
            "last_reboot_reason": last_reboot_reason,
            "last_down_reason": last_down_reason,
            "last_down_iso": last_down_iso,
            "host_restarted": host_restarted,
            "cpu_percent": cpu_pct,
            "cpu_cores": len(core_loads),
            "cpu_user": ucd_user,
            "cpu_sys": ucd_sys,
            "cpu_raw_counters": cur_raw_cpu,
            "load_avg": {"m1": load_1m, "m5": load_5m, "m15": load_15m},
            "memory_percent": mem_pct,
            "memory_used_gb": mem_used_gb,
            "memory_total_gb": mem_total_gb,
            "sessions_established": tcp_curr_estab,
            "tcp_state_totals": state_totals,
            "disks": disks,
            "block_devices": block_devices,
            "service_checks": service_checks,
            "port_checks": port_checks,
            "discovered_ports": discovered_ports,
            "top_processes": top_processes,
            "total_processes": len(processes),
            "interfaces": interfaces,
            "fg_data": fg_data,
            "cpu_time_series": cpu_series,
            "mem_time_series": mem_series,
            "session_time_series": sess_series,
            "service_pid_map": cur_svc_pids,
            "service_state_map": cur_svc_states,
            "port_state_map": cur_port_states,
            "active_alerts": active_alerts,
            "if_counters": cur_if_counters,
            "events": new_events[:60],
            "last_polled_ts": now_ts,
            "last_polled_iso": now_iso,
        }

    except Exception as exc:
        cloud_err = _match_local_cloud_instance(host, target.get("name") or "")
        err_disp_name = cloud_err.get("instance_name") or target.get("name") or host
        err_inst_id = cloud_err.get("instance_id") or ""
        new_events = list(prev.get("events") or [])
        if prev.get("status") != "Down":
            new_events.insert(0, {
                "timestamp": now_ts,
                "time_iso": now_iso,
                "type": "UNREACHABLE",
                "subject": err_disp_name,
                "detail": str(exc),
            })
        if not is_probe:
            record_monitoring_event(
                category="SNMP",
                resource_type="SNMP Host",
                resource_id=t_id,
                resource_name=err_disp_name,
                action="DOWN",
                severity="critical",
                summary=f"{err_disp_name} ({host}): Unreachable / Down",
                details=f"Host Status: {prev.get('status') or 'Healthy'} -> Down / Unreachable; Reason: {exc}",
                source="snmp_poll",
                ts=now_ts,
                environment=env_role,
                meta={
                    "raw_resource_id": err_inst_id or host,
                    "account_id": cloud_err.get("account_id") or "",
                    "account_name": cloud_err.get("account_name") or "",
                    "region": cloud_err.get("region") or "",
                    "availability_zone": cloud_err.get("availability_zone") or "",
                    "host": host,
                    "os_name": cloud_err.get("os_name") or str(target.get("os_type") or "Linux"),
                },
            )
        return {
            "id": t_id,
            "name": target.get("name") or host,
            "sys_name": prev.get("sys_name") or target.get("name") or host,
            "sys_descr": prev.get("sys_descr") or "",
            "host": host,
            "port": port,
            "os_type": target.get("os_type", "Linux"),
            "snmp_version": target.get("snmp_version", "v2c"),
            "role": target.get("role", "Production"),
            "enabled": bool(target.get("enabled", True)),
            "status": "Down",
            "status_summary": "SNMP Agent Unreachable / Timeout",
            "error": str(exc),
            "uptime": prev.get("uptime") or "N/A",
            "uptime_ticks": prev.get("uptime_ticks") or 0,
            "last_reboot_iso": prev.get("last_reboot_iso") or "-",
            "last_reboot_reason": prev.get("last_reboot_reason") or "",
            "last_down_reason": str(exc),
            "last_down_iso": now_iso,
            "cpu_percent": 0.0,
            "memory_percent": 0.0,
            "memory_used_gb": 0.0,
            "memory_total_gb": 0.0,
            "sessions_established": 0,
            "disks": [],
            "block_devices": [],
            "service_checks": prev.get("service_checks") or [],
            "port_checks": prev.get("port_checks") or [],
            "discovered_ports": [],
            "top_processes": [],
            "total_processes": 0,
            "interfaces": [],
            "cpu_time_series": prev.get("cpu_time_series") or [],
            "mem_time_series": prev.get("mem_time_series") or [],
            "session_time_series": prev.get("session_time_series") or [],
            "service_pid_map": prev.get("service_pid_map") or {},
            "service_state_map": prev.get("service_state_map") or {},
            "if_counters": prev.get("if_counters") or {},
            "events": new_events[:60],
            "last_polled_ts": now_ts,
            "last_polled_iso": now_iso,
        }
    finally:
        try:
            engine.close_dispatcher()
        except Exception:
            pass


# In-memory live cache seeded from disk
snmp_live_cache: Dict[str, Any] = load_snmp_cache()
_snmp_task: Optional[asyncio.Task] = None


def _backfill_snmp_cache_into_db(cache_dict: Dict[str, Any]) -> None:
    """Seed snmp_metrics.db with any historical samples already saved in snmp_cache.json."""
    if not isinstance(cache_dict, dict) or not cache_dict:
        return
    try:
        _init_snmp_metrics_db()
        cutoff = int(time.time()) - RETENTION_30D_SECONDS
        conn = sqlite3.connect(SNMP_METRICS_DB)
        try:
            for tid, entry in cache_dict.items():
                if not isinstance(entry, dict):
                    continue
                cpu_pts = entry.get("cpu_time_series") or []
                mem_map = {int(p.get("ts") or 0): float(p.get("value") or 0.0) for p in (entry.get("mem_time_series") or []) if p.get("ts")}
                sess_map = {int(p.get("ts") or 0): int(float(p.get("value") or 0)) for p in (entry.get("session_time_series") or []) if p.get("ts")}
                existing_ts = {
                    r[0]
                    for r in conn.execute("SELECT ts FROM snmp_metrics WHERE target_id = ?", (tid,)).fetchall()
                }
                to_insert = []
                for p in cpu_pts:
                    ts_v = int(p.get("ts") or 0)
                    if ts_v >= cutoff and ts_v not in existing_ts:
                        to_insert.append((
                            tid,
                            ts_v,
                            float(p.get("value") or 0.0),
                            float(mem_map.get(ts_v, 0.0)),
                            int(sess_map.get(ts_v, 0)),
                        ))
                        existing_ts.add(ts_v)
                if to_insert:
                    conn.executemany(
                        "INSERT INTO snmp_metrics (target_id, ts, cpu_pct, mem_pct, sessions) VALUES (?, ?, ?, ?, ?)",
                        to_insert,
                    )
            conn.commit()
        finally:
            conn.close()
    except Exception:
        pass


_backfill_snmp_cache_into_db(snmp_live_cache)


async def poll_all_snmp_targets() -> Dict[str, Any]:
    targets = load_snmp_targets()
    gcfg = load_snmp_config()
    enabled = [t for t in targets if t.get("enabled", True)]

    if not enabled:
        return {
            "timestamp": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
            "targets": [],
            "summary": {"total": len(targets), "healthy": 0, "warning": 0, "critical": 0, "down": 0},
        }

    # Bound concurrent SNMP polls based on host CPU cores (20 on 2 vCPU, up to 40 on 4-8+ vCPU)
    # so 100-300+ targets never flood UDP sockets or stall the event loop waiting for a slot.
    max_conc = max(12, min(40, (os.cpu_count() or 2) * 10))
    sem = asyncio.Semaphore(max_conc)

    async def _bounded_poll(t_cfg: Dict[str, Any]) -> Any:
        async with sem:
            return await poll_single_snmp_target(t_cfg, snmp_live_cache.get(t_cfg["id"]), gcfg)

    results = await asyncio.gather(
        *[_bounded_poll(t) for t in enabled],
        return_exceptions=True,
    )
    valid_ids = {t["id"] for t in targets}
    for k in [k for k in list(snmp_live_cache.keys()) if k not in valid_ids]:
        snmp_live_cache.pop(k, None)

    for res in results:
        if isinstance(res, dict) and res.get("id"):
            snmp_live_cache[res["id"]] = res

    save_snmp_cache(snmp_live_cache)
    return get_snmp_dashboard_payload()


def get_snmp_dashboard_payload(window_seconds: int = 86400) -> Dict[str, Any]:
    targets = load_snmp_targets()
    gcfg = load_snmp_config()
    disk_cache = load_snmp_cache()
    if disk_cache:
        snmp_live_cache.clear()
        snmp_live_cache.update(disk_cache)
    win = max(300, min(RETENTION_30D_SECONDS, int(window_seconds or 86400)))
    entries: List[Dict[str, Any]] = []
    for t in targets:
        live = dict(disk_cache.get(t["id"]) or snmp_live_cache.get(t["id"]) or {})
        db_series = _query_snmp_metrics(t["id"], win)
        if db_series["cpu_time_series"]:
            live["cpu_time_series"] = db_series["cpu_time_series"]
            live["mem_time_series"] = db_series["mem_time_series"]
            live["session_time_series"] = db_series["session_time_series"]
        else:
            cutoff = int(time.time()) - win
            for ts_key in ("cpu_time_series", "mem_time_series", "session_time_series"):
                if isinstance(live.get(ts_key), list):
                    live[ts_key] = [pt for pt in live[ts_key] if int(pt.get("ts") or 0) >= cutoff]
        svcs, ports = _effective_services_and_ports(t, gcfg)
        cm = _match_local_cloud_instance(t.get("host", ""), live.get("sys_name") or t.get("name") or "")
        disp_name = cm.get("instance_name") or live.get("name") or live.get("sys_name") or t.get("name") or t.get("host")
        entry = {
            **live,
            "id": t["id"],
            "name": disp_name,
            "host": t.get("host", ""),
            "port": t.get("port", 161),
            "instance_id": cm.get("instance_id") or live.get("instance_id") or "",
            "region": cm.get("region") or live.get("region") or "",
            "availability_zone": cm.get("availability_zone") or live.get("availability_zone") or "",
            "os_info": cm.get("os_name") or live.get("os_info") or t.get("os_type", "Linux"),
            "account_name": cm.get("account_name") or live.get("account_name") or "",
            "account_id": cm.get("account_id") or live.get("account_id") or "",
            "os_type": t.get("os_type", "Linux"),
            "snmp_version": t.get("snmp_version", "v2c"),
            "community": "***" if t.get("community") else "",
            "v3_username": t.get("v3_username", ""),
            "role": t.get("role", "Production"),
            "use_global_defaults": bool(t.get("use_global_defaults", True)),
            "required_services": t.get("required_services", []),
            "required_ports": t.get("required_ports", []),
            "monitored_ports": t.get("monitored_ports", []),
            "effective_services": svcs,
            "effective_ports": ports,
            "enabled": bool(t.get("enabled", True)),
            "status": live.get("status") or ("Disabled" if not t.get("enabled", True) else "Pending Poll"),
        }
        entries.append(entry)

    return {
        "timestamp": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "config": gcfg,
        "summary": {
            "total": len(entries),
            "healthy": sum(1 for e in entries if e["status"] == "Healthy"),
            "warning": sum(1 for e in entries if e["status"] == "Warning"),
            "critical": sum(1 for e in entries if e["status"] == "Critical"),
            "down": sum(1 for e in entries if e["status"] == "Down"),
            "services_stopped": sum(
                sum(1 for s in (e.get("service_checks") or []) if s.get("status") == "Stopped")
                for e in entries
            ),
            "services_hung": sum(
                sum(1 for s in (e.get("service_checks") or []) if s.get("status") == "Hung")
                for e in entries
            ),
            "ports_stopped": sum(
                sum(1 for p in (e.get("port_checks") or []) if p.get("status") == "Stopped")
                for e in entries
            ),
        },
        "targets": entries,
    }


async def _poll_one_tenant_snmp(acct_id: str, sem: asyncio.Semaphore) -> None:
    async with sem:
        ctx_tok = set_current_account_id(acct_id)
        try:
            targets = load_snmp_targets()
            if any(t.get("enabled", True) for t in targets):
                await poll_all_snmp_targets()
        finally:
            reset_current_account_id(ctx_tok)


async def _snmp_polling_loop() -> None:
    await asyncio.sleep(2)
    from tenant_context import get_dynamic_sync_concurrency
    while True:
        try:
            acct_ids = list_active_account_ids()
            sem = asyncio.Semaphore(get_dynamic_sync_concurrency(len(acct_ids)))
            await asyncio.gather(*[_poll_one_tenant_snmp(a, sem) for a in acct_ids], return_exceptions=True)
        except Exception:
            pass
        interval = max(30, int(load_snmp_config().get("poll_interval_seconds") or 300))
        await asyncio.sleep(interval)


async def start_snmp_engine() -> None:
    global _snmp_task
    if _snmp_task is None or _snmp_task.done():
        _snmp_task = asyncio.create_task(_snmp_polling_loop())


async def stop_snmp_engine() -> None:
    global _snmp_task
    if _snmp_task is not None:
        _snmp_task.cancel()
        try:
            await _snmp_task
        except asyncio.CancelledError:
            pass
        _snmp_task = None


class SnmpTargetPayload(BaseModel):
    name: str
    host: str
    port: int = 161
    os_type: str = "Linux"
    snmp_version: str = "v2c"
    community: str = "public"
    v3_username: str = ""
    v3_auth_proto: str = "SHA"
    v3_auth_key: str = ""
    v3_priv_proto: str = "AES128"
    v3_priv_key: str = ""
    exporter_username: str = ""
    exporter_token: str = ""
    exporter_tls: bool = False
    role: str = "Production"
    use_global_defaults: bool = True
    required_services: List[str] = []
    required_ports: List[int] = []
    request_timeout_sec: int = 30
    enabled: bool = True


class SnmpGlobalConfigPayload(BaseModel):
    poll_interval_seconds: int = 300
    cpu_warn_pct: int = 75
    cpu_crit_pct: int = 90
    mem_warn_pct: int = 80
    mem_crit_pct: int = 95
    hung_socket_threshold: int = 25
    default_services: List[Dict[str, Any]]
    default_ports: List[Dict[str, Any]]


@snmp_router.get("/api/snmp/windows-exporter/{filename}")
def api_get_windows_exporter_file(filename: str):
    allowed = {"nmon_windows_exporter.ps1", "install-nmon-exporter.ps1"}
    if filename not in allowed:
        raise HTTPException(status_code=404, detail="File not found")
    fpath = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "windows-exporter", filename)
    if not os.path.exists(fpath):
        raise HTTPException(status_code=404, detail="Exporter script not found on server")
    with open(fpath, "r", encoding="utf-8") as f:
        return PlainTextResponse(f.read(), media_type="text/plain; charset=utf-8")


@snmp_router.get("/api/snmp/targets")
def api_get_snmp_targets(window_seconds: int = 86400):
    return get_snmp_dashboard_payload(window_seconds=window_seconds)


@snmp_router.get("/api/snmp/targets/{target_id}/metrics")
def api_get_snmp_target_metrics(target_id: str, window_seconds: int = 86400):
    return {"target_id": target_id, "window_seconds": window_seconds, **_query_snmp_metrics(target_id, window_seconds)}


@snmp_router.post("/api/snmp/targets/{target_id}/ports/{port}/monitor")
def api_toggle_snmp_port_monitor(target_id: str, port: int):
    targets = load_snmp_targets()
    for i, t in enumerate(targets):
        if t.get("id") == target_id:
            mports = [int(x) for x in (t.get("monitored_ports") or []) if str(x).isdigit()]
            if port in mports:
                mports = [x for x in mports if x != port]
                monitored = False
            else:
                mports.append(port)
                monitored = True
            t["monitored_ports"] = sorted(set(mports))
            targets[i] = t
            save_snmp_targets(targets)
            if target_id in snmp_live_cache and isinstance(snmp_live_cache[target_id], dict):
                for pc in (snmp_live_cache[target_id].get("port_checks") or []):
                    if pc.get("port") == port:
                        pc["monitored"] = monitored
                save_snmp_cache(snmp_live_cache)
            return {"target_id": target_id, "port": port, "monitored": monitored, "monitored_ports": t["monitored_ports"]}
    raise HTTPException(status_code=404, detail="SNMP target not found.")


@snmp_router.post("/api/snmp/test")
async def api_test_snmp_target(payload: SnmpTargetPayload):
    res = await poll_single_snmp_target(payload.model_dump(), prev_entry=None, is_probe=True)
    if res.get("status") == "Down":
        code = 504 if res.get("timeout_error") else 502
        raise HTTPException(status_code=code, detail=res.get("error") or "SNMP endpoint unreachable")
    return res


@snmp_router.post("/api/snmp/targets")
async def api_create_snmp_target(payload: SnmpTargetPayload):
    host = (payload.host or "").strip()
    if not host:
        raise HTTPException(status_code=400, detail="Target IP or hostname is required.")
    targets = load_snmp_targets()
    from user_auth import get_tenant_quotas
    quotas = get_tenant_quotas()
    max_snmp = int(quotas.get("max_snmp", 100))
    if len(targets) >= max_snmp:
        raise HTTPException(
            status_code=403,
            detail=f"SNMP target quota exceeded ({len(targets)}/{max_snmp} configured). Contact administrator to increase quota.",
        )
    if any((t.get("host") or "").strip().lower() == host.lower() and int(t.get("port") or 161) == int(payload.port or 161) for t in targets):
        raise HTTPException(status_code=409, detail=f"SNMP endpoint {host}:{payload.port} is already configured.")
    rec = payload.model_dump()
    rec["id"] = f"snmp-{str(uuid.uuid4())[:8]}"
    rec["host"] = host
    rec["name"] = (payload.name or host).strip()
    rec["created_at"] = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    targets.append(rec)
    save_snmp_targets(targets)

    live = await poll_single_snmp_target(rec, prev_entry=None)
    cm = _match_local_cloud_instance(host, live.get("sys_name") or "")
    if cm.get("instance_name"):
        rec["name"] = cm["instance_name"]
        save_snmp_targets(targets)
    elif live.get("sys_name"):
        rec["name"] = live["sys_name"]
        save_snmp_targets(targets)
    snmp_live_cache[rec["id"]] = live
    save_snmp_cache(snmp_live_cache)
    record_monitoring_event(
        category="SNMP",
        resource_type="SNMP Host",
        resource_id=rec["id"],
        resource_name=rec.get("name") or host,
        action="CREATED",
        severity="info",
        summary=f"{rec.get('name') or host} ({host}): Added to SNMP Monitoring",
        details=f"Host {host}:{rec.get('port', 161)} added via N-Monitor UI",
        source="snmp_target_create",
        environment=str(rec.get("role") or "Production"),
        meta={
            "raw_resource_id": cm.get("instance_id") or host,
            "account_id": cm.get("account_id") or "",
            "account_name": cm.get("account_name") or "",
            "region": cm.get("region") or "",
            "availability_zone": cm.get("availability_zone") or "",
            "host": host,
            "os_name": cm.get("os_name") or str(rec.get("os_type") or "Linux"),
        },
    )
    return live


@snmp_router.put("/api/snmp/targets/{target_id}")
async def api_update_snmp_target(target_id: str, payload: SnmpTargetPayload):
    targets = load_snmp_targets()
    for i, t in enumerate(targets):
        if t.get("id") == target_id:
            upd = payload.model_dump()
            # Preserve existing credentials when frontend submits masked/blank placeholder
            if upd.get("community") == "***":
                upd["community"] = t.get("community", "public")
            if upd.get("snmp_version") == "v3":
                if not upd.get("v3_auth_key"):
                    upd["v3_auth_key"] = t.get("v3_auth_key", "")
                if not upd.get("v3_priv_key"):
                    upd["v3_priv_key"] = t.get("v3_priv_key", "")
            if upd.get("snmp_version") == "exporter" and (not upd.get("exporter_token") or upd.get("exporter_token") == "***"):
                upd["exporter_token"] = t.get("exporter_token", "")
            upd["id"] = target_id
            upd["created_at"] = t.get("created_at", "")
            targets[i] = upd
            save_snmp_targets(targets)
            live = await poll_single_snmp_target(upd, prev_entry=snmp_live_cache.get(target_id))
            snmp_live_cache[target_id] = live
            save_snmp_cache(snmp_live_cache)
            cm_u = _match_local_cloud_instance(upd.get("host", ""), live.get("sys_name") or upd.get("name") or "")
            u_name = cm_u.get("instance_name") or upd.get("name") or upd.get("host")
            u_host = str(upd.get("host") or "-")
            record_monitoring_event(
                category="SNMP",
                resource_type="SNMP Host",
                resource_id=target_id,
                resource_name=u_name,
                action="MODIFIED",
                severity="info",
                summary=f"{u_name} ({u_host}): SNMP Endpoint Modified via UI",
                details=f"Host {u_host}:{upd.get('port', 161)} settings updated via N-Monitor UI",
                source="snmp_target_update",
                environment=str(upd.get("role") or "Production"),
                meta={
                    "raw_resource_id": cm_u.get("instance_id") or u_host,
                    "account_id": cm_u.get("account_id") or "",
                    "account_name": cm_u.get("account_name") or "",
                    "region": cm_u.get("region") or "",
                    "availability_zone": cm_u.get("availability_zone") or "",
                    "host": u_host,
                    "os_name": cm_u.get("os_name") or str(upd.get("os_type") or "Linux"),
                },
            )
            return live
    raise HTTPException(status_code=404, detail="SNMP target not found.")


@snmp_router.delete("/api/snmp/targets/{target_id}")
def api_delete_snmp_target(target_id: str):
    targets = load_snmp_targets()
    removed = next((t for t in targets if t.get("id") == target_id), None)
    new_targets = [t for t in targets if t.get("id") != target_id]
    if len(new_targets) == len(targets):
        raise HTTPException(status_code=404, detail="SNMP target not found.")
    save_snmp_targets(new_targets)
    snmp_live_cache.pop(target_id, None)
    save_snmp_cache(snmp_live_cache)
    if removed:
        cm_del = _match_local_cloud_instance(removed.get("host", ""), removed.get("name") or "")
        r_name = cm_del.get("instance_name") or str(removed.get("name") or removed.get("host") or target_id)
        r_host = str(removed.get("host") or "-")
        record_monitoring_event(
            category="SNMP",
            resource_type="SNMP Host",
            resource_id=target_id,
            resource_name=r_name,
            action="REMOVED",
            severity="warning",
            summary=f"{r_name} ({r_host}): Removed from SNMP Monitoring",
            details=f"Host {r_host}:{removed.get('port', 161)} deleted from SNMP monitoring",
            source="snmp_target_delete",
            environment=str(removed.get("role") or "Production"),
            meta={
                "raw_resource_id": cm_del.get("instance_id") or r_host,
                "account_id": cm_del.get("account_id") or "",
                "account_name": cm_del.get("account_name") or "",
                "region": cm_del.get("region") or "",
                "availability_zone": cm_del.get("availability_zone") or "",
                "host": r_host,
                "os_name": cm_del.get("os_name") or str(removed.get("os_type") or "Linux"),
            },
        )
    return {"deleted": True, "id": target_id}


@snmp_router.post("/api/snmp/targets/{target_id}/poll")
async def api_poll_one_snmp_target(target_id: str):
    targets = load_snmp_targets()
    target = next((t for t in targets if t.get("id") == target_id), None)
    if not target:
        raise HTTPException(status_code=404, detail="SNMP target not found.")
    disk_cache = load_snmp_cache()
    if disk_cache:
        snmp_live_cache.update(disk_cache)
    live = await poll_single_snmp_target(target, prev_entry=snmp_live_cache.get(target_id))
    snmp_live_cache[target_id] = live
    save_snmp_cache(snmp_live_cache)
    return live


@snmp_router.get("/api/snmp/config")
def api_get_snmp_config():
    return load_snmp_config()


@snmp_router.post("/api/snmp/config")
def api_save_snmp_config(cfg: SnmpGlobalConfigPayload):
    data = cfg.model_dump()
    data["poll_interval_seconds"] = max(30, min(3600, int(data["poll_interval_seconds"])))
    save_snmp_config(data)
    return data
