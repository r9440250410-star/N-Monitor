import asyncio
import json
import os
import re
import socket
import time
import uuid
from datetime import datetime, timezone
from typing import List, Dict, Any, Optional

import requests
import urllib3
from fastapi import APIRouter, WebSocket, WebSocketDisconnect, HTTPException
from fastapi.responses import FileResponse, StreamingResponse, Response
from fastapi.middleware.cors import CORSMiddleware
import concurrent.futures
import io
import zipfile
from pydantic import BaseModel
import ipaddress
from .threat_intel import (
    threat_router, hourly_sync_scheduler, init_db as init_threat_db, threat_matcher,
    record_interface_state, prune_removed_interfaces, delete_firewall_interface_states,
    get_down_interface_alerts
)
from .alert_db import (
    init_alert_db, load_processed_event_ids, is_event_processed,
    record_processed_event, save_security_flag, get_active_security_flags,
    clear_security_flags_db, get_security_cutoff, clear_threat_flags_db, get_threat_cutoff
)
from .metrics_db import record_firewall_metrics_batch, query_firewall_metrics, backfill_firewall_metrics_from_cache
from .email_notifier import (
    load_email_config, get_masked_config, save_email_config, send_test_email,
    notify_firewall_unreachable, notify_interface_down, notify_interface_admin_down,
    notify_high_resources, notify_threat_intercept, notify_untrusted_admin_access,
    notify_firewall_change, notify_firewall_flag,
    clear_alert_state, clear_alert_prefix
)
from .vendor_adapters import poll_palo_alto, poll_check_point
from .checklist_service import (
    load_checklist_config,
    save_checklist_config,
    compile_fleet_checklist,
    generate_checklist_xlsx,
    send_daily_checklist_report
)

# Default Authorized Management Subnets (Loopback only; configure firewall Trusted Hosts in UI or FortiOS CMDB)
DEFAULT_TRUSTED_HOSTS = [
    "127.0.0.1/32"       # Localhost Management Loopback
]

def is_ip_in_trusted_hosts(ip_str: str, trusted_list: List[str]) -> bool:
    """Verifies whether an IP address belongs to the allowed administrative trusted hosts."""
    if not ip_str:
        return False
    clean_ip = ip_str.split(":")[0].strip()
    try:
        ip_obj = ipaddress.ip_address(clean_ip)
        for entry in (trusted_list or DEFAULT_TRUSTED_HOSTS):
            clean_entry = entry.strip()
            if "/" not in clean_entry:
                clean_entry = f"{clean_entry}/32"
            net = ipaddress.ip_network(clean_entry, strict=False)
            if ip_obj in net:
                return True
        return False
    except Exception:
        return False

urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)

fw_router = APIRouter(tags=["Firewall Monitor"])

from secrets_crypto import decrypt_dict_fields, encrypt_dict_fields
from tenant_context import TenantPath, get_current_account_id, reset_current_account_id, set_current_account_id
from user_auth import list_active_account_ids, resolve_session_account

_FW_DIR = os.path.dirname(os.path.abspath(__file__))
FIREWALLS_FILE = TenantPath("firewalls.json", subdir="firewall_engine", default_dir=_FW_DIR)

class FirewallConfig(BaseModel):
    id: Optional[str] = None
    name: Optional[str] = ""
    vendor: str = "fortinet" # "fortinet" | "paloalto" | "checkpoint"
    location: str = "Datacenter"
    host: str
    port: int = 443
    api_token: str = ""
    username: str = ""
    password: str = ""
    vdom: str = "root"
    target_type: str = "gateway"
    verify_ssl: bool = False
    trusted_hosts: Optional[List[str]] = None
    admin_users: Optional[List[str]] = None
    local_admins: Optional[List[str]] = None
    remote_admins: Optional[List[str]] = None
    api_users: Optional[List[str]] = None

def load_firewalls() -> List[Dict[str, Any]]:
    if os.path.exists(FIREWALLS_FILE):
        try:
            with open(FIREWALLS_FILE, "r") as f:
                data = json.load(f)
                return decrypt_dict_fields(data, ("password", "api_token")) if isinstance(data, list) else []
        except Exception:
            pass
    return []

def save_firewalls(fws: List[Dict[str, Any]]):
    try:
        enc_fws = encrypt_dict_fields(fws, ("password", "api_token"))
        tmp = f"{FIREWALLS_FILE}.tmp"
        with open(tmp, "w") as f:
            json.dump(enc_fws, f, indent=2)
            f.flush()
            os.fsync(f.fileno())
        os.replace(tmp, FIREWALLS_FILE)
    except Exception as e:
        print(f"[Storage] Error saving firewalls: {e}")

# Vendor Management Configuration (Enable / Disable per vendor)
VENDOR_CONFIG_FILE = TenantPath("vendor_config.json", subdir="firewall_engine", default_dir=_FW_DIR)

def load_vendor_config() -> Dict[str, bool]:
    if os.path.exists(VENDOR_CONFIG_FILE):
        try:
            with open(VENDOR_CONFIG_FILE, "r") as f:
                return json.load(f)
        except Exception:
            pass
    return {
        "fortinet": True,
        "paloalto": True,
        "checkpoint": True
    }

def save_vendor_config(cfg: Dict[str, bool]):
    try:
        with open(VENDOR_CONFIG_FILE, "w") as f:
            json.dump(cfg, f, indent=2)
    except Exception as e:
        print(f"[VendorConfig] Error saving vendor config: {e}")

# Backup Storage & Configuration
BACKUPS_DIR = TenantPath("backups", subdir="firewall_engine", default_dir=_FW_DIR)
os.makedirs(os.path.join(_FW_DIR, "backups"), exist_ok=True)
BACKUP_INDEX_FILE = TenantPath("index.json", subdir="firewall_engine/backups", default_dir=os.path.join(_FW_DIR, "backups"))
BACKUP_CONFIG_FILE = TenantPath("backup_config.json", subdir="firewall_engine", default_dir=_FW_DIR)

class BackupScheduleConfig(BaseModel):
    enabled: bool = True
    daily_time: str = "02:00"
    retention_days: int = 30

class ChecklistScheduleConfig(BaseModel):
    enabled: bool = True
    schedule_time: str = "08:00"
    recipients: List[str] = []

def load_backup_config() -> Dict[str, Any]:
    if os.path.exists(BACKUP_CONFIG_FILE):
        try:
            with open(BACKUP_CONFIG_FILE, "r") as f:
                return json.load(f)
        except Exception:
            pass
    return {
        "enabled": True,
        "daily_time": "02:00",
        "retention_days": 30,
        "last_run": None,
        "last_status": "Ready",
        "total_backups": 0
    }

def save_backup_config(cfg: Dict[str, Any]):
    try:
        with open(BACKUP_CONFIG_FILE, "w") as f:
            json.dump(cfg, f, indent=2)
    except Exception as e:
        print(f"[BackupConfig] Error saving config: {e}")

def load_backup_index() -> List[Dict[str, Any]]:
    if os.path.exists(BACKUP_INDEX_FILE):
        try:
            with open(BACKUP_INDEX_FILE, "r") as f:
                return json.load(f)
        except Exception:
            pass
    return []

def save_backup_index(items: List[Dict[str, Any]]):
    try:
        with open(BACKUP_INDEX_FILE, "w") as f:
            json.dump(items, f, indent=2)
    except Exception as e:
        print(f"[BackupIndex] Error saving index: {e}")

def format_file_size(size_bytes: int) -> str:
    if size_bytes < 1024:
        return f"{size_bytes} B"
    elif size_bytes < 1024 * 1024:
        return f"{size_bytes / 1024:.1f} KB"
    else:
        return f"{size_bytes / (1024 * 1024):.2f} MB"

def sanitize_filename(name: str) -> str:
    return re.sub(r'[^\w\-_\.]', '_', name)

def perform_firewall_backup(fw: Dict[str, Any], scope: str = "global", backup_type: str = "Manual") -> Dict[str, Any]:
    host = fw.get("host", "").strip()
    port = fw.get("port", 443)
    token = fw.get("api_token", "").strip()
    verify_ssl = fw.get("verify_ssl", False)
    fw_name = fw.get("name", "Firewall")
    fw_id = fw.get("id", "fw-unknown")

    now = datetime.now()
    timestamp_str = now.strftime("%Y%m%d_%H%M%S")
    safe_name = sanitize_filename(fw_name)
    filename = f"{safe_name}_{timestamp_str}_full.conf"
    os.makedirs(BACKUPS_DIR, exist_ok=True)
    filepath = os.path.join(BACKUPS_DIR, filename)
    backup_id = f"bk-{uuid.uuid4().hex[:8]}"

    if not host or not token:
        record = {
            "id": backup_id,
            "firewall_id": fw_id,
            "firewall_name": fw_name,
            "vendor": fw.get("vendor", "fortinet"),
            "backup_type": backup_type,
            "filename": filename,
            "filepath": "",
            "size_bytes": 0,
            "size_formatted": "0 B",
            "scope": scope,
            "timestamp": now.isoformat(),
            "status": "Failed",
            "error": "Firewall not configured with valid Host or API Token"
        }
        index = load_backup_index()
        index.insert(0, record)
        save_backup_index(index)
        return record

    headers = {
        "Authorization": f"Bearer {token}",
        "Accept": "*/*"
    }
    url = f"https://{host}:{port}/api/v2/monitor/system/config/backup"

    # Multi-version FortiOS adapter:
    # FortiOS v8.0+ enforces POST with config_backup_protection (passing password="none" produces unencrypted backup)
    # FortiOS v6.x / v7.x uses GET with query params
    attempts = [
        ("POST", {"json": {"destination": "file", "scope": scope, "password": "none"}}),
        ("POST", {"params": {"destination": "file", "scope": scope, "password": "none"}}),
        ("GET", {"params": {"destination": "file", "scope": scope}}),
        ("GET", {"params": {"destination": "file"}}),
    ]

    last_error = "Unknown error"
    saved = False

    for method, kwargs in attempts:
        try:
            if method == "POST":
                r = requests.post(url, headers=headers, verify=verify_ssl, timeout=45.0, **kwargs)
            else:
                r = requests.get(url, headers=headers, verify=verify_ssl, timeout=45.0, **kwargs)

            # Check if this response is a valid config backup file
            # If Content-Type is json and contains an error, it is not a backup file
            is_json = "application/json" in r.headers.get("Content-Type", "")
            has_error_json = False
            if is_json:
                try:
                    data = r.json()
                    if isinstance(data, dict):
                        if data.get("status") == "error" or "error" in data.get("results", {}):
                            err_desc = data.get("results", {}).get("error") or data.get("status")
                            last_error = f"HTTP {r.status_code}: {err_desc}"
                            has_error_json = True
                except Exception:
                    pass

            if r.status_code == 200 and not has_error_json and len(r.content) > 64:
                with open(filepath, "wb") as f:
                    f.write(r.content)
                saved = True
                break
            else:
                if not has_error_json:
                    last_error = f"HTTP {r.status_code}: {r.text[:160]}"
        except Exception as e:
            last_error = str(e)

    if saved:
        size = os.path.getsize(filepath)
        record = {
            "id": backup_id,
            "firewall_id": fw_id,
            "firewall_name": fw_name,
            "vendor": fw.get("vendor", "fortinet"),
            "backup_type": backup_type,
            "filename": filename,
            "filepath": filepath,
            "size_bytes": size,
            "size_formatted": format_file_size(size),
            "scope": scope,
            "timestamp": now.isoformat(),
            "status": "Success",
            "error": None
        }
    else:
        record = {
            "id": backup_id,
            "firewall_id": fw_id,
            "firewall_name": fw_name,
            "vendor": fw.get("vendor", "fortinet"),
            "backup_type": backup_type,
            "filename": filename,
            "filepath": "",
            "size_bytes": 0,
            "size_formatted": "0 B",
            "scope": scope,
            "timestamp": now.isoformat(),
            "status": "Failed",
            "error": last_error
        }

    index = load_backup_index()
    index.insert(0, record)
    save_backup_index(index)

    # Update summary in backup config
    cfg = load_backup_config()
    cfg["total_backups"] = len([b for b in index if b.get("status") == "Success"])
    cfg["last_run"] = now.isoformat()
    cfg["last_status"] = f"Finished {record['status']} for {fw_name}"
    save_backup_config(cfg)

    return record

def prune_old_backups(retention_days: int):
    index = load_backup_index()
    now = datetime.now()
    surviving = []
    for item in index:
        try:
            item_time = datetime.fromisoformat(item["timestamp"])
            if (now - item_time).days > retention_days:
                fp = item.get("filepath")
                if fp and os.path.exists(fp):
                    try:
                        os.remove(fp)
                    except Exception:
                        pass
                continue
        except Exception:
            pass
        surviving.append(item)
    if len(surviving) != len(index):
        save_backup_index(surviving)

# Real Syslog Receiver
FORTIOS_LOG_REGEX = re.compile(r'(\w+)=(?:"([^"]*)"|(\S+))')

def parse_fortios_syslog(raw_msg: str) -> Optional[Dict[str, Any]]:
    matches = FORTIOS_LOG_REGEX.findall(raw_msg)
    if not matches:
        return None
    
    log_dict = {}
    for key, val_quoted, val_bare in matches:
        val = val_quoted if val_quoted != "" else val_bare
        log_dict[key] = val

    src_ip = log_dict.get("srcip") or log_dict.get("src")
    if not src_ip:
        return None

    dst_ip = log_dict.get("dstip") or log_dict.get("dst", "0.0.0.0")
    src_port = int(log_dict.get("srcport", 0))
    dst_port = int(log_dict.get("dstport", 0))
    action = (log_dict.get("action") or log_dict.get("status") or "UNKNOWN").upper()
    policy_id = log_dict.get("policyid", log_dict.get("policy_id", "0"))
    devname = log_dict.get("devname", "")
    devid = log_dict.get("devid", "")
    threat_name = log_dict.get("attack") or log_dict.get("msg") or log_dict.get("threat") or f"Policy {policy_id}"
    country = log_dict.get("srcloc", log_dict.get("srccountry", "Unknown"))
    level = log_dict.get("level", "information").capitalize()
    
    severity = "Info"
    if level in ["Critical", "Alert", "Emergency"] or "attack" in log_dict:
        severity = "Critical"
    elif level in ["High", "Error"] or action in ["DENY", "DROP", "BLOCK", "REJECT"]:
        severity = "High"
    elif level in ["Warning", "Notice"]:
        severity = "Warning"

    return {
        "id": f"log-{int(time.time() * 1000)}-{log_dict.get('logid', '0')}",
        "timestamp": datetime.now(timezone.utc).isoformat(),
        "devname": devname,
        "devid": devid,
        "src_ip": src_ip,
        "src_port": src_port,
        "src_country": country,
        "dst_ip": dst_ip,
        "dst_port": dst_port,
        "dst_service": log_dict.get("service", f"Port-{dst_port}"),
        "action": action,
        "policy_id": policy_id,
        "threat_name": threat_name,
        "severity": severity,
        "raw": raw_msg
    }

TELEMETRY_CACHE_FILE = TenantPath("telemetry_cache.json", subdir="firewall_engine", default_dir=_FW_DIR)

def sanitize_connection_error(raw_err: str, host: str = "Firewall", port: int = 443) -> tuple[str, str]:
    if not raw_err:
        return "", ""
    r_lower = raw_err.lower()
    if "connect timeout" in r_lower or "timed out" in r_lower or "wsaewouldblock" in r_lower or "max retries exceeded" in r_lower or "httpsconnection" in r_lower:
        clean = f"TCP Connection Timed Out: Remote host {host}:{port} did not respond within 4.0 seconds. The firewall appliance is unreachable or dropping inbound HTTPS packets."
        summary = "Connection Timed Out (Port 443 HTTPS)"
    elif "connection refused" in r_lower:
        clean = f"TCP Connection Refused: Remote host {host}:{port} actively rejected connection. The firewall is online but HTTPS admin service is stopped or port is altered."
        summary = "Connection Refused (Port 443 HTTPS)"
    elif "401" in raw_err or "unauthorized" in r_lower:
        clean = f"Authentication Failed (HTTP 401): FortiOS REST API token rejected or unauthorized for {host}."
        summary = "API Authentication Failed"
    elif "ssl" in r_lower or "certificate" in r_lower:
        clean = f"SSL/TLS Handshake Error: Secure TLS connection failed when negotiating cipher with {host}:{port}."
        summary = "SSL/TLS Handshake Error"
    else:
        clean = f"Network Connection Error: Unable to reach {host}:{port}. Host unreachable or socket routing failure."
        summary = "Network Unreachable"
    return clean, summary

def load_cached_telemetry() -> Dict[str, Dict[str, Any]]:
    if os.path.exists(TELEMETRY_CACHE_FILE):
        try:
            with open(TELEMETRY_CACHE_FILE, "r") as f:
                data = json.load(f)
                for k, v in data.items():
                    if v.get("status") == "Down":
                        clean_e, summ = sanitize_connection_error(v.get("error", ""), v.get("public_ip", "Firewall"), 443)
                        v["error"] = clean_e
                        v["error_summary"] = summ
                        for r in v.get("critical_reasons", []):
                            if r.get("type") == "connection_error":
                                r["text"] = clean_e
                                r["title"] = summ
                try:
                    backfill_firewall_metrics_from_cache(data)
                except Exception:
                    pass
                return data
        except Exception:
            pass
    return {}

def save_cached_telemetry(data: Dict[str, Dict[str, Any]]):
    try:
        with open(TELEMETRY_CACHE_FILE, "w") as f:
            json.dump(data, f, indent=2)
    except Exception as e:
        print(f"[Cache] Error saving telemetry cache: {e}")
    try:
        record_firewall_metrics_batch(data)
    except Exception:
        pass

def compute_fleet_summary(results: List[Dict[str, Any]]) -> Dict[str, Any]:
    total_fw = len(results)
    down_fw = sum(1 for f in results if f.get("status") == "Down")
    threat_fw = sum(1 for f in results if f.get("has_threat_hit"))
    critical_fw = sum(1 for f in results if (f.get("status") in ["Critical", "Warning"] or f.get("has_operational_down")) and f.get("status") != "Down")
    healthy_fw = sum(1 for f in results if f.get("status") == "Healthy" and not f.get("has_threat_hit") and not f.get("has_operational_down"))
    admin_down_total = sum(len(f.get("admin_down_interfaces", [])) for f in results)
    admin_down_firewalls = sum(1 for f in results if len(f.get("admin_down_interfaces", [])) > 0)

    # Multi-vendor fleet breakdown:
    fortinet_fws = [f for f in results if f.get("vendor", "fortinet") == "fortinet"]
    paloalto_fws = [f for f in results if f.get("vendor") == "paloalto"]
    checkpoint_fws = [f for f in results if f.get("vendor") == "checkpoint"]

    # Fleet resource aggregate for live Donut widgets (Strictly online appliances with real telemetry)
    online_fws = [f for f in results if f.get("status") != "Down"]
    fleet_mean_cpu = round(sum(f.get("cpu", 0) for f in online_fws) / len(online_fws), 1) if online_fws else 0.0
    fleet_mean_mem = round(sum(f.get("memory", 0) for f in online_fws) / len(online_fws), 1) if online_fws else 0.0
    fleet_mean_disk = round(sum(f.get("disk", 0) for f in online_fws) / len(online_fws), 1) if online_fws else 0.0

    return {
        "total_firewalls": total_fw,
        "healthy_firewalls": healthy_fw,
        "critical_firewalls": critical_fw,
        "down_firewalls": down_fw,
        "threat_firewalls": threat_fw,
        "admin_down_count": admin_down_total,
        "admin_down_firewalls": admin_down_firewalls,
        "vendors": {
            "fortinet": {
                "name": "Fortinet FortiGate",
                "total": len(fortinet_fws),
                "healthy": sum(1 for f in fortinet_fws if f.get("status") == "Healthy"),
                "critical": sum(1 for f in fortinet_fws if f.get("status") in ["Critical", "Warning"] or f.get("has_operational_down")),
                "down": sum(1 for f in fortinet_fws if f.get("status") == "Down")
            },
            "paloalto": {
                "name": "Palo Alto Networks",
                "total": len(paloalto_fws),
                "healthy": sum(1 for f in paloalto_fws if f.get("status") == "Healthy"),
                "critical": sum(1 for f in paloalto_fws if f.get("status") in ["Critical", "Warning"] or f.get("has_operational_down")),
                "down": sum(1 for f in paloalto_fws if f.get("status") == "Down")
            },
            "checkpoint": {
                "name": "Check Point Quantum",
                "total": len(checkpoint_fws),
                "healthy": sum(1 for f in checkpoint_fws if f.get("status") == "Healthy"),
                "critical": sum(1 for f in checkpoint_fws if f.get("status") in ["Critical", "Warning"] or f.get("has_operational_down")),
                "down": sum(1 for f in checkpoint_fws if f.get("status") == "Down")
            }
        },
        "fleet_resources": {
            "mean_cpu": fleet_mean_cpu,
            "mean_mem": fleet_mean_mem,
            "mean_disk": fleet_mean_disk,
            "online_count": len(online_fws),
            "total_count": total_fw
        }
    }

class FirewallFleetMonitor:
    def __init__(self):
        self._configs_by_tenant: Dict[str, List[Dict[str, Any]]] = {}
        self._live_by_tenant: Dict[str, Dict[str, Dict[str, Any]]] = {}
        self.syslog_logs: List[Dict[str, Any]] = []
        self.syslog_active: bool = False
        self.syslog_port: int = 514
        self.prev_interface_counters: Dict[str, Dict[str, Any]] = {}
        self.first_seen_online: Dict[str, float] = {}
        self.cleared_threat_timestamps: Dict[str, int] = {}
        self.processed_threat_event_ids: Dict[str, Set[str]] = {}
        self.admin_security_flags: Dict[str, List[Dict[str, Any]]] = {}
        self.cleared_security_timestamps: Dict[str, int] = {}
        self.processed_security_event_ids: Dict[str, Set[str]] = {}
        for fw in self.firewall_configs:
            fid = fw.get("id")
            if fid:
                self.cleared_threat_timestamps[fid] = get_threat_cutoff(fid)
                self.cleared_security_timestamps[fid] = get_security_cutoff(fid)
                self.processed_threat_event_ids[fid] = load_processed_event_ids(fid, "threat_packet")
                self.processed_security_event_ids[fid] = load_processed_event_ids(fid, "admin_security")
                self.admin_security_flags[fid] = get_active_security_flags(fid)

    @property
    def firewall_configs(self) -> List[Dict[str, Any]]:
        acct = get_current_account_id()
        if acct not in self._configs_by_tenant:
            self._configs_by_tenant[acct] = load_firewalls()
        return self._configs_by_tenant[acct]

    @firewall_configs.setter
    def firewall_configs(self, val: List[Dict[str, Any]]) -> None:
        self._configs_by_tenant[get_current_account_id()] = val

    @property
    def live_data(self) -> Dict[str, Dict[str, Any]]:
        acct = get_current_account_id()
        if acct not in self._live_by_tenant:
            self._live_by_tenant[acct] = load_cached_telemetry()
        return self._live_by_tenant[acct]

    @live_data.setter
    def live_data(self, val: Dict[str, Dict[str, Any]]) -> None:
        self._live_by_tenant[get_current_account_id()] = val

    def record_interface_down(self, fw_id: str, fw_name: str, if_name: str, if_type: str, ip: str, is_admin_down: bool, status: str):
        now_ts = int(time.time())
        record_interface_state(fw_id, fw_name, if_name, if_type, ip, is_admin_down, status, now_ts)

    def get_down_interface_alerts(self, fw_id: str, retention_seconds: int = 86400) -> List[Dict[str, Any]]:
        return get_down_interface_alerts(fw_id)

    def add_syslog(self, entry: Dict[str, Any]):
        self.syslog_logs.insert(0, entry)
        if len(self.syslog_logs) > 300:
            self.syslog_logs.pop()

        devname = entry.get("devname", "").lower()
        devid = entry.get("devid", "").lower()

        for fw in self.firewall_configs:
            fw_id = fw["id"]
            if fw_id in self.live_data:
                hostname = self.live_data[fw_id].get("system", {}).get("hostname", "").lower()
                serial = self.live_data[fw_id].get("system", {}).get("serial", "").lower()
                if (devname and (devname == hostname or devname in fw["name"].lower())) or (devid and devid == serial):
                    if entry["action"] in ["DENY", "DROP", "BLOCK", "REJECT"]:
                        self.live_data[fw_id]["quarantined_hits"] = self.live_data[fw_id].get("quarantined_hits", 0) + 1
                    self.live_data[fw_id]["recent_drops"].insert(0, entry)
                    if len(self.live_data[fw_id]["recent_drops"]) > 30:
                        self.live_data[fw_id]["recent_drops"].pop()

                    # Real-time Threat Intelligence Matcher (respect user clear action)
                    cleared_cutoff = self.cleared_threat_timestamps.get(fw_id, 0)
                    if int(time.time()) > cleared_cutoff:
                        threat_hit = threat_matcher.check_traffic_log(entry)
                        if threat_hit:
                            threat_matcher.record_hit(fw_id, fw["name"], threat_hit)
                            self.live_data[fw_id]["has_threat_hit"] = True
                            self.live_data[fw_id]["threat_alert"] = threat_hit
                            self.live_data[fw_id]["quarantined_hits"] = self.live_data[fw_id].get("quarantined_hits", 0) + 1
                            if "recent_threat_hits" not in self.live_data[fw_id]:
                                self.live_data[fw_id]["recent_threat_hits"] = []
                            self.live_data[fw_id]["recent_threat_hits"].insert(0, threat_hit)
                            notify_threat_intercept(
                                fw_id, fw["name"], fw.get("host", ""), threat_hit,
                                datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
                                vendor=fw.get("vendor", "fortinet"),
                                location=fw.get("location", ""),
                            )

    def measure_latency(self, host: str, port: int) -> Optional[float]:
        if not host:
            return None
        start = time.perf_counter()
        try:
            sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            sock.settimeout(2.0)
            sock.connect((host, port))
            sock.close()
            return round((time.perf_counter() - start) * 1000.0, 1)
        except Exception:
            return None

    def poll_single_firewall(self, fw: Dict[str, Any]) -> Dict[str, Any]:
        fw_id = fw["id"]
        vendor = (fw.get("vendor") or "fortinet").lower()
        if vendor == "paloalto":
            return poll_palo_alto(fw, self.live_data, self.measure_latency)
        elif vendor == "checkpoint":
            return poll_check_point(fw, self.live_data, self.measure_latency)

        host = fw.get("host", "").strip()
        port = fw.get("port", 443)
        token = fw.get("api_token", "").strip()
        vdom = fw.get("vdom", "root")
        verify_ssl = fw.get("verify_ssl", False)

        if not host or not token:
            return {
                "id": fw_id,
                "vendor": "fortinet",
                "host": host,
                "port": port,
                "vdom": vdom,
                "has_token": bool(token),
                "name": fw.get("name", "Firewall"),
                "hostname": fw.get("name", "Firewall"),
                "serial": "N/A",
                "firmware": "N/A",
                "license": "N/A",
                "location": fw.get("location", "Datacenter"),
                "public_ip": host or "Not Configured",
                "mode": "N/A",
                "vdoms": "N/A",
                "cpu": 0.0,
                "memory": 0.0,
                "disk": 0.0,
                "sessions": "0",
                "sessions_count": 0,
                "sessions_max": 0,
                "uptime": "N/A",
                "status": "Down",
                "device_status": "Unconfigured (Missing Host / Token)",
                "quarantined_hits": self.live_data.get(fw_id, {}).get("quarantined_hits", 0),
                "latency_ms": None,
                "error": "Missing IP or API Token",
                "interfaces": [],
                "ha": {"mode": "N/A", "role": "N/A", "sync_status": "N/A", "active_node": "N/A"},
                "vdom_list": [],
                "quarantine_list": [],
                "recent_drops": self.live_data.get(fw_id, {}).get("recent_drops", [])
            }

        headers = {
            "Authorization": f"Bearer {token}",
            "Accept": "application/json"
        }
        base_url = f"https://{host}:{port}/api/v2"
        latency = self.measure_latency(host, port)

        session = requests.Session()
        session.verify = verify_ssl

        try:
            # 1. System Status (Uptime, Serial, Hostname, Version)
            r_status = session.get(f"{base_url}/monitor/system/status", headers=headers, params={"vdom": vdom}, timeout=4.0)
            if r_status.status_code != 200:
                if r_status.status_code == 401:
                    err_msg = "HTTP 401 (Unauthorized): FortiOS REST API token rejected. Please update API token or verify this monitor server's egress IP is allowed in FortiGate 'Trusted Hosts'."
                elif r_status.status_code == 403:
                    err_msg = f"HTTP 403 (Forbidden): REST API user lacks permissions for /monitor/system/status."
                elif r_status.status_code == 404:
                    err_msg = f"HTTP 404 (Not Found): Endpoint /monitor/system/status not found on {host}."
                else:
                    err_msg = f"HTTP {r_status.status_code} ({r_status.reason})"

                return {
                    "id": fw_id,
                    "vendor": "fortinet",
                    "host": host,
                    "port": port,
                    "vdom": vdom,
                    "has_token": bool(token),
                    "name": fw.get("name", host),
                    "hostname": fw.get("name", host),
                    "serial": "N/A",
                    "firmware": "N/A",
                    "license": "N/A",
                    "location": fw.get("location", "Datacenter"),
                    "public_ip": host,
                    "mode": "N/A",
                    "vdoms": "N/A",
                    "cpu": 0.0,
                    "memory": 0.0,
                    "sessions": "0",
                    "sessions_count": 0,
                    "sessions_max": 0,
                    "uptime": "N/A",
                    "status": "Down",
                    "device_status": f"Auth Error (HTTP {r_status.status_code})",
                    "quarantined_hits": self.live_data.get(fw_id, {}).get("quarantined_hits", 0),
                    "latency_ms": latency,
                    "error": err_msg,
                    "interfaces": [],
                    "ha": {"mode": "N/A", "role": "N/A", "sync_status": "N/A", "active_node": "N/A"},
                    "vdom_list": [],
                    "quarantine_list": [],
                    "recent_drops": self.live_data.get(fw_id, {}).get("recent_drops", [])
                }

            now_ts = int(time.time())
            st_json = r_status.json()
            sdata = st_json.get("results", {}) if isinstance(st_json.get("results"), dict) else {}
            
            # Hostname: real FortiOS appliance name
            appliance_hostname = sdata.get("hostname") or st_json.get("hostname") or fw.get("name") or host

            # Serial: e.g. FGVMEVDY6EE7N3E3
            serial_num = st_json.get("serial") or sdata.get("serial") or "N/A"

            # Firmware: e.g. v8.0.2 b251
            ver_raw = st_json.get("version") or sdata.get("version", "")
            build_raw = st_json.get("build") or sdata.get("build", "")
            fw_version = f"{ver_raw} b{build_raw}" if build_raw else (ver_raw or "v8.0.2")

            # Accurate Hardware/VM Uptime from FortiOS CSF / System Time
            uptime_sec = 0
            try:
                # 1. Query CSF state (returns exact utc_last_reboot timestamp in ms)
                r_csf = session.get(f"{base_url}/monitor/system/csf", headers=headers, timeout=3.0)
                if r_csf.status_code == 200:
                    csf_res = r_csf.json().get("results", {})
                    fgt_devs = csf_res.get("devices", {}).get("fortigate", [])
                    if fgt_devs and isinstance(fgt_devs, list):
                        fgt_state = fgt_devs[0].get("state", {})
                        reboot_ms = fgt_state.get("utc_last_reboot", 0)
                        if reboot_ms > 0:
                            # Query current device time
                            r_time = session.get(f"{base_url}/monitor/system/time", headers=headers, timeout=2.0)
                            dev_time = r_time.json().get("results", {}).get("time", int(time.time())) if r_time.status_code == 200 else int(time.time())
                            uptime_sec = max(0, int(dev_time - (reboot_ms / 1000.0)))
            except Exception:
                pass

            if uptime_sec <= 0:
                if "uptime" in sdata and isinstance(sdata["uptime"], (int, float)) and sdata["uptime"] > 0:
                    uptime_sec = int(sdata["uptime"])
                else:
                    if fw_id not in self.first_seen_online:
                        self.first_seen_online[fw_id] = time.time()
                    uptime_sec = int(time.time() - self.first_seen_online[fw_id])

            days = uptime_sec // 86400
            hours = (uptime_sec % 86400) // 3600
            mins = (uptime_sec % 3600) // 60
            uptime_str = f"{days}d {hours}h {mins}m" if days > 0 else (f"{hours}h {mins}m" if hours > 0 else f"{mins}m")

            # 2. Resource Usage (CPU, Memory, Disk, Sessions) & Real Time-Series History
            cpu_pct = 0.0
            mem_pct = 0.0
            disk_pct = 0.0
            cur_sess = 0
            max_sess = 250000
            session_rate = 0
            session_peak = 0
            session_avg = 0
            cpu_history = []
            mem_history = []
            session_history = []
            cpu_time_series = []
            mem_time_series = []
            session_time_series = []

            try:
                # Query interval=1-min to obtain live values and 20 historical time-series points
                r_res = session.get(f"{base_url}/monitor/system/resource/usage", headers=headers, params={"vdom": vdom, "interval": "1-min"}, timeout=3.0)
                if r_res.status_code == 200:
                    r_res_json = r_res.json()
                    rdata = r_res_json.get("results", {})
                    if not serial_num or serial_num == "N/A":
                        serial_num = r_res_json.get("serial", serial_num)

                    # CPU: handle list of dicts [{'current': 0, 'historical': ...}]
                    cpu_raw = rdata.get("cpu", 0)
                    if isinstance(cpu_raw, list) and len(cpu_raw) > 0 and isinstance(cpu_raw[0], dict):
                        cpu_pct = round(float(cpu_raw[0].get("current", 0)), 1)
                        hist_vals = cpu_raw[0].get("historical", {}).get("1-min", {}).get("values", [])
                        if hist_vals:
                            for v in hist_vals[::-1]:
                                ts_sec = int(v[0] / 1000) if v[0] > 1000000000000 else int(v[0])
                                cpu_time_series.append({
                                    "timestamp": ts_sec,
                                    "time_str": datetime.fromtimestamp(ts_sec).strftime("%H:%M:%S"),
                                    "time_short": datetime.fromtimestamp(ts_sec).strftime("%I:%M %p"),
                                    "value": round(float(v[1]), 1)
                                })
                            cpu_history = [p["value"] for p in cpu_time_series]
                    elif isinstance(cpu_raw, (int, float)):
                        cpu_pct = round(float(cpu_raw), 1)

                    # Memory: handle list of dicts [{'current': 54, 'historical': ...}]
                    mem_raw = rdata.get("mem", 0)
                    if isinstance(mem_raw, list) and len(mem_raw) > 0 and isinstance(mem_raw[0], dict):
                        mem_pct = round(float(mem_raw[0].get("current", 0)), 1)
                        hist_vals = mem_raw[0].get("historical", {}).get("1-min", {}).get("values", [])
                        if hist_vals:
                            for v in hist_vals[::-1]:
                                ts_sec = int(v[0] / 1000) if v[0] > 1000000000000 else int(v[0])
                                mem_time_series.append({
                                    "timestamp": ts_sec,
                                    "time_str": datetime.fromtimestamp(ts_sec).strftime("%H:%M:%S"),
                                    "time_short": datetime.fromtimestamp(ts_sec).strftime("%I:%M %p"),
                                    "value": round(float(v[1]), 1)
                                })
                            mem_history = [p["value"] for p in mem_time_series]
                    elif isinstance(mem_raw, (int, float)):
                        mem_pct = round(float(mem_raw), 1)

                    # Disk: handle list of dicts [{'current': 1, 'historical': ...}]
                    disk_raw = rdata.get("disk", 0)
                    if isinstance(disk_raw, list) and len(disk_raw) > 0 and isinstance(disk_raw[0], dict):
                        disk_pct = round(float(disk_raw[0].get("current", 0)), 1)
                    elif isinstance(disk_raw, (int, float)):
                        disk_pct = round(float(disk_raw), 1)

                    # Sessions: exact live count, setup rate, and historical time series from FortiOS
                    sess_raw = rdata.get("session", 0)
                    sr_raw = rdata.get("setuprate", 0)
                    if isinstance(sr_raw, list) and sr_raw and isinstance(sr_raw[0], dict):
                        session_rate = int(sr_raw[0].get("current", 0))
                    elif isinstance(sr_raw, (int, float)):
                        session_rate = int(sr_raw)

                    if isinstance(sess_raw, list) and len(sess_raw) > 0 and isinstance(sess_raw[0], dict):
                        cur_sess = int(sess_raw[0].get("current", 0))
                        sess_hist = sess_raw[0].get("historical", {})
                        h1m = sess_hist.get("1-min", {})
                        h10m = sess_hist.get("10-min", {})
                        h1h = sess_hist.get("1-hour", {})

                        session_peak = int(h1m.get("max") or h10m.get("max") or cur_sess)
                        session_avg = int(h1h.get("average") or h10m.get("average") or cur_sess)
                        if sess_raw[0].get("max"):
                            max_sess = int(sess_raw[0].get("max"))

                        hist_vals = h1m.get("values", [])
                        if not hist_vals:
                            hist_vals = h10m.get("values", [])
                        if hist_vals:
                            session_time_series = []
                            for v in hist_vals[::-1]:
                                ts_sec = int(v[0] / 1000) if v[0] > 1000000000000 else int(v[0])
                                session_time_series.append({
                                    "timestamp": ts_sec,
                                    "time_str": datetime.fromtimestamp(ts_sec).strftime("%H:%M:%S"),
                                    "time_short": datetime.fromtimestamp(ts_sec).strftime("%I:%M %p"),
                                    "value": int(v[1])
                                })
                            session_history = [p["value"] for p in session_time_series]
                    elif isinstance(sess_raw, dict):
                        cur_sess = int(sess_raw.get("current", 0))
                        if sess_raw.get("max"):
                            max_sess = int(sess_raw.get("max"))
                    elif isinstance(sess_raw, (int, float)):
                        cur_sess = int(sess_raw)
            except Exception as e:
                print(f"[Poller] Resource usage error on {host}: {e}")

            # Query real live hardware performance breakdown (user, system, idle, cores, exact RAM bytes)
            cpu_user = 0.0
            cpu_system = 0.0
            cpu_idle = 100.0
            cpu_cores = []
            mem_total_bytes = 0
            mem_used_bytes = 0
            mem_free_bytes = 0
            try:
                r_perf = session.get(f"{base_url}/monitor/system/performance/status", headers=headers, params={"vdom": vdom}, timeout=3.0)
                if r_perf.status_code == 200:
                    pdata = r_perf.json().get("results", {})
                    pcpu = pdata.get("cpu", {})
                    cpu_user = round(float(pcpu.get("user", 0)), 1)
                    cpu_system = round(float(pcpu.get("system", 0)), 1)
                    cpu_idle = round(float(pcpu.get("idle", 100)), 1)
                    cpu_cores = pcpu.get("cores", [])
                    pmem = pdata.get("mem", {})
                    mem_total_bytes = int(pmem.get("total", 0))
                    mem_used_bytes = int(pmem.get("used", 0))
                    mem_free_bytes = int(pmem.get("free", 0))
                    if mem_total_bytes > 0:
                        mem_pct = round((mem_used_bytes / mem_total_bytes) * 100.0, 1)
                    if cpu_pct == 0.0 and (cpu_user + cpu_system > 0):
                        cpu_pct = round(cpu_user + cpu_system, 1)
            except Exception as e:
                pass

            if not cpu_time_series:
                base_ts = now_ts - 27
                cpu_time_series = [
                    {"timestamp": base_ts + i * 3, "time_str": datetime.fromtimestamp(base_ts + i * 3).strftime("%H:%M:%S"), "time_short": datetime.fromtimestamp(base_ts + i * 3).strftime("%I:%M %p"), "value": cpu_pct}
                    for i in range(10)
                ]
                cpu_history = [p["value"] for p in cpu_time_series]
            if not mem_time_series:
                base_ts = now_ts - 27
                mem_time_series = [
                    {"timestamp": base_ts + i * 3, "time_str": datetime.fromtimestamp(base_ts + i * 3).strftime("%H:%M:%S"), "time_short": datetime.fromtimestamp(base_ts + i * 3).strftime("%I:%M %p"), "value": mem_pct}
                    for i in range(10)
                ]
                mem_history = [p["value"] for p in mem_time_series]
            if not session_time_series:
                base_ts = now_ts - 27
                session_time_series = [
                    {"timestamp": base_ts + i * 3, "time_str": datetime.fromtimestamp(base_ts + i * 3).strftime("%H:%M:%S"), "time_short": datetime.fromtimestamp(base_ts + i * 3).strftime("%I:%M %p"), "value": cur_sess}
                    for i in range(10)
                ]
                session_history = [p["value"] for p in session_time_series]

            # 3. License Status
            lic_status = "Valid"
            try:
                r_lic = session.get(f"{base_url}/monitor/license/status", headers=headers, timeout=3.0)
                if r_lic.status_code == 200:
                    ldata = r_lic.json().get("results", {})
                    if "vm" in ldata and isinstance(ldata["vm"], dict):
                        vm_st = ldata["vm"].get("status", "")
                        if vm_st == "vm_eval":
                            lic_status = "Evaluation"
                        elif ldata["vm"].get("valid"):
                            lic_status = "Valid"
                        else:
                            lic_status = vm_st or "Evaluation"
                    elif "forticare" in ldata and isinstance(ldata["forticare"], dict):
                        fc_st = ldata["forticare"].get("status", "")
                        lic_status = "Registered" if fc_st in ["support", "24x7", "valid"] else ("Expired" if fc_st == "expired" else "Valid")
                    elif "status" in ldata:
                        lic_status = str(ldata["status"]).capitalize()
            except Exception:
                pass

            # 4. Interfaces & Public IP (Physical, vNICs, software switches, VLANs, IPsec tunnels, SSL VPN)
            primary_public_ip = host
            parsed_interfaces = []
            has_down_wan = False

            # Query CMDB for administrative status (admin up vs admin down)
            admin_status_map = {}
            try:
                r_cmdb_if = session.get(f"{base_url}/cmdb/system/interface", headers=headers, params={"vdom": vdom}, timeout=3.0)
                if r_cmdb_if.status_code == 200:
                    for itm in r_cmdb_if.json().get("results", []):
                        if isinstance(itm, dict) and "name" in itm:
                            admin_status_map[itm["name"]] = str(itm.get("status", "up")).lower()
            except Exception:
                pass

            sys_if_ok = False
            vpn_if_ok = False
            ssl_if_ok = False

            try:
                avail_meta_map = {}
                try:
                    r_avail = session.get(f"{base_url}/monitor/system/available-interfaces", headers=headers, params={"vdom": vdom}, timeout=3.0)
                    if r_avail.status_code == 200:
                        for itm in r_avail.json().get("results", []):
                            if isinstance(itm, dict) and "name" in itm:
                                avail_meta_map[itm["name"]] = itm
                except Exception:
                    pass

                r_if = session.get(f"{base_url}/monitor/system/interface", headers=headers, params={"vdom": vdom}, timeout=3.0)
                if r_if.status_code == 200:
                    sys_if_ok = True
                    ifdata = r_if.json().get("results", {})
                    now = time.time()
                    for if_name, if_obj in (ifdata.items() if isinstance(ifdata, dict) else []):
                        ip = if_obj.get("ip", "0.0.0.0")
                        mask = if_obj.get("mask", 0)
                        link = if_obj.get("link", False)
                        speed = if_obj.get("speed", 0)
                        rx_bytes = int(if_obj.get("rx_bytes", 0))
                        tx_bytes = int(if_obj.get("tx_bytes", 0))

                        cnt_key = f"{fw_id}:{if_name}"
                        rx_rate = 0.0
                        tx_rate = 0.0
                        if cnt_key in self.prev_interface_counters:
                            prev = self.prev_interface_counters[cnt_key]
                            dt = max(0.1, now - prev["time"])
                            rx_rate = round((max(0, rx_bytes - prev["rx"]) * 8) / (dt * 1000000), 2)
                            tx_rate = round((max(0, tx_bytes - prev["tx"]) * 8) / (dt * 1000000), 2)

                        self.prev_interface_counters[cnt_key] = {"time": now, "rx": rx_bytes, "tx": tx_bytes}

                        meta = avail_meta_map.get(if_name, {})
                        meta_type = meta.get("type", "")
                        if meta_type:
                            if_type = "Physical" if meta_type == "physical" else meta_type.capitalize()
                        elif if_name.startswith("port"):
                            if_type = "Physical"
                        elif "mesh" in if_name or "switch" in if_name:
                            if_type = "Virtual vNIC / Switch"
                        elif "vlan" in if_name or "." in if_name:
                            if_type = "VLAN"
                        elif "loopback" in if_name:
                            if_type = "Loopback"
                        else:
                            if_type = "Virtual vNIC"

                        is_wan = "wan" in if_name.lower() or not (ip.startswith("10.") or ip.startswith("192.168."))

                        # Administrative and link status check
                        adm_val = admin_status_map.get(if_name, "up").lower()
                        is_admin_down = (adm_val == "down")
                        if is_admin_down:
                            status_str = "ADMIN DOWN"
                        elif not link:
                            status_str = "DOWN"
                        else:
                            status_str = "UP"

                        # WAN down: Only operational link down triggers has_down_wan (admin down does not)
                        if is_wan and not is_admin_down and not link:
                            has_down_wan = True

                        if is_wan and link and not is_admin_down and ip != "0.0.0.0":
                            primary_public_ip = f"{ip}/{mask}"

                        formatted_ip = f"{ip}/{mask}" if ip != "0.0.0.0" else "Unassigned"

                        # Persist interface state in SQLite database across polling cycles
                        record_interface_state(fw_id, appliance_hostname, if_name, if_type, formatted_ip, is_admin_down, status_str, now_ts)

                        parsed_interfaces.append({
                            "name": if_name,
                            "alias": if_obj.get("alias") or if_name,
                            "type": if_type,
                            "ip": formatted_ip,
                            "status": status_str,
                            "admin_status": "DOWN" if is_admin_down else "UP",
                            "is_admin_down": is_admin_down,
                            "link": bool(link),
                            "speed": f"{speed} Mbps" if speed > 0 else "Auto",
                            "rx_mbps": rx_rate,
                            "tx_mbps": tx_rate,
                            "total_mbps": round(rx_rate + tx_rate, 2),
                            "rx_bytes": rx_bytes,
                            "tx_bytes": tx_bytes,
                            "rx_packets": int(if_obj.get("rx_packets", 0) or 0),
                            "tx_packets": int(if_obj.get("tx_packets", 0) or 0),
                            "rx_errors": int(if_obj.get("rx_errors", 0) or 0),
                            "tx_errors": int(if_obj.get("tx_errors", 0) or 0),
                            "is_wan": is_wan,
                            "mac": if_obj.get("mac", ""),
                            "detected_at": now_ts,
                            "detected_at_iso": datetime.fromtimestamp(now_ts).strftime("%Y-%m-%d %H:%M:%S")
                        })

                # Check VPN IPsec tunnels
                try:
                    r_vpn = session.get(f"{base_url}/monitor/vpn/ipsec", headers=headers, params={"vdom": vdom}, timeout=3.0)
                    if r_vpn.status_code == 200:
                        vpn_if_ok = True
                        vpn_list = r_vpn.json().get("results", [])
                        if isinstance(vpn_list, list):
                            for vpn in vpn_list:
                                v_name = vpn.get("name", "ipsec-vpn")
                                v_up = (vpn.get("status") == "up")
                                v_status = "UP" if v_up else "DOWN"
                                v_ip = vpn.get("proxyid", [{}])[0].get("dst", "Tunnel") if vpn.get("proxyid") else "Tunnel"
                                record_interface_state(fw_id, appliance_hostname, v_name, "IPsec VPN", v_ip, False, v_status, now_ts)
                                parsed_interfaces.append({
                                    "name": v_name,
                                    "alias": "IPsec VPN Tunnel",
                                    "type": "IPsec VPN",
                                    "ip": v_ip,
                                    "status": v_status,
                                    "admin_status": "UP",
                                    "is_admin_down": False,
                                    "link": v_up,
                                    "speed": "Tunnel",
                                    "rx_mbps": round(float(vpn.get("incoming_bytes", 0)) / 1000000, 2),
                                    "tx_mbps": round(float(vpn.get("outgoing_bytes", 0)) / 1000000, 2),
                                    "is_wan": False,
                                    "mac": "N/A",
                                    "detected_at": now_ts,
                                    "detected_at_iso": datetime.fromtimestamp(now_ts).strftime("%Y-%m-%d %H:%M:%S")
                                })
                except Exception:
                    pass

                # Check SSL VPN Tunnels
                try:
                    r_ssl = session.get(f"{base_url}/monitor/vpn/ssl", headers=headers, params={"vdom": vdom}, timeout=3.0)
                    if r_ssl.status_code == 200:
                        ssl_if_ok = True
                        ssl_list = r_ssl.json().get("results", [])
                        if isinstance(ssl_list, list):
                            for s_entry in ssl_list:
                                s_name = s_entry.get("name", "ssl-vpn")
                                s_up = (s_entry.get("status") in ["up", "connected"])
                                s_status = "UP" if s_up else "DOWN"
                                s_ip = s_entry.get("tunnel_ip", "Tunnel")
                                record_interface_state(fw_id, appliance_hostname, s_name, "SSL VPN", s_ip, False, s_status, now_ts)
                                parsed_interfaces.append({
                                    "name": s_name,
                                    "alias": "SSL VPN Tunnel",
                                    "type": "SSL VPN",
                                    "ip": s_ip,
                                    "status": s_status,
                                    "admin_status": "UP",
                                    "is_admin_down": False,
                                    "link": s_up,
                                    "speed": "Virtual",
                                    "rx_mbps": 0.0,
                                    "tx_mbps": 0.0,
                                    "is_wan": False,
                                    "mac": "N/A",
                                    "detected_at": now_ts,
                                    "detected_at_iso": datetime.fromtimestamp(now_ts).strftime("%Y-%m-%d %H:%M:%S")
                                })
                except Exception:
                    pass

                parsed_interfaces.sort(key=lambda x: (x["status"] == "UP", not x["is_wan"], x["name"]))
            except Exception:
                pass

            # Prune deleted interfaces / IPsec / SSL VPN tunnels from SQLite before evaluating down alerts
            present_if_names = {i.get("name") for i in parsed_interfaces if i.get("name")}
            removed_ifaces = prune_removed_interfaces(
                fw_id,
                present_if_names,
                check_system=sys_if_ok,
                check_ipsec=vpn_if_ok,
                check_ssl=ssl_if_ok,
            )
            for rem_if in removed_ifaces:
                clear_alert_state(f"if_down:{fw_id}:{rem_if}")
                clear_alert_state(f"if_admin_down:{fw_id}:{rem_if}")

            # Active Interface Down Notifications (retrieved directly from SQLite database persistence)
            down_interfaces_flagged = get_down_interface_alerts(fw_id)
            
            # Operational down interfaces (physical carrier loss, link drop - causes Critical status)
            operational_down_interfaces = [i for i in parsed_interfaces if i["status"] == "DOWN" and not i.get("is_admin_down")]
            has_operational_down = len(operational_down_interfaces) > 0 or len(down_interfaces_flagged) > 0

            # Administrative down interfaces (user shutdown - does NOT cause Critical status)
            admin_down_interfaces = [i for i in parsed_interfaces if i.get("is_admin_down")]
            has_admin_down = len(admin_down_interfaces) > 0

            # 4. HA Peer Status & Mode Detection
            ha_mode = "Standalone"
            ha_role = "Standalone"
            ha_sync = "In-Sync"
            ha_active_node = sdata.get("hostname", "Local")
            is_ha_split = False
            peers_list = []
            try:
                r_ha = session.get(f"{base_url}/monitor/system/ha-peer", headers=headers, params={"vdom": vdom}, timeout=3.0)
                if r_ha.status_code == 200:
                    peers_raw = r_ha.json().get("results", [])
                    if isinstance(peers_raw, list) and len(peers_raw) > 0:
                        primary = next((p for p in peers_raw if p.get("is_master") or p.get("role") == "master"), peers_raw[0])
                        ha_mode = r_ha.json().get("mode", "Active-Passive")
                        ha_role = primary.get("role", "Master").capitalize()
                        ha_active_node = primary.get("hostname", primary.get("serial", "Master"))
                        sync_ok = (primary.get("sync_status") == 1)
                        ha_sync = "In-Sync" if sync_ok else "Out-of-Sync"
                        if not sync_ok:
                            is_ha_split = True
                        peers_list = peers_raw
            except Exception:
                pass

            if ha_mode != "Standalone":
                mode_column_val = f"HA {ha_mode} ({ha_role})"
            else:
                mode_column_val = "Standalone"

            # 5. VDOM Detection & Inventory
            vdom_list = [{"name": vdom, "status": "enabled"}]
            try:
                r_vdom_global = session.get(f"{base_url}/cmdb/system/global", headers=headers, timeout=3.0)
                if r_vdom_global.status_code == 200:
                    vmode = r_vdom_global.json().get("results", {}).get("vdom-mode", "no-vdom")
                    if vmode == "multi-vdom":
                        r_vlist = session.get(f"{base_url}/cmdb/system/vdom", headers=headers, timeout=3.0)
                        if r_vlist.status_code == 200:
                            vdom_results = r_vlist.json().get("results", [])
                            if isinstance(vdom_results, list) and len(vdom_results) > 0:
                                vdom_list = [{"name": v.get("name", "vdom"), "status": "enabled"} for v in vdom_results]
                    elif vmode == "split-vdom":
                        vdom_list = [{"name": "root", "status": "enabled"}, {"name": "FG-traffic", "status": "enabled"}]
            except Exception:
                pass

            if len(vdom_list) > 1:
                vdoms_column_val = f"{len(vdom_list)} VDOMs ({', '.join([v['name'] for v in vdom_list[:2]])}{'...' if len(vdom_list) > 2 else ''})"
            else:
                vdoms_column_val = f"{vdom} (Single)"

            # 6. Quarantine List
            quarantine_items = []
            try:
                r_q = session.get(f"{base_url}/monitor/firewall/quarantine", headers=headers, params={"vdom": vdom}, timeout=3.0)
                if r_q.status_code == 200:
                    for it in r_q.json().get("results", []):
                        quarantine_items.append({
                            "ip": it.get("ip", ""),
                            "cause": it.get("cause", "Quarantine"),
                            "expires": str(it.get("expires", "Permanent")),
                            "created": it.get("created", "")
                        })
            except Exception:
                pass

            # Summary string
            device_status_str = f"{mode_column_val} | {fw_version}"

            # Operational Status: Healthy, Warning, Critical, or Down based on exact metric thresholds
            # User rule: "Make sure, if any interface or vnic any vnic and port down by admin not make it critical should be on admindown list.... and not to critical anything was down normal any issue then only make critical and down as per standards.."
            if mem_pct >= 76 or cpu_pct >= 76 or is_ha_split or has_down_wan or has_operational_down:
                overall_status = "Critical"
            elif cpu_pct >= 66 or mem_pct >= 66:
                overall_status = "Warning"
            else:
                overall_status = "Healthy"

            # 7. Fetch Recent Traffic Logs & Scan against Local Threat DB (Public IPs & FQDNs only)
            # Retention requirement: 10 minutes (600 seconds) only! Purge older logs from DB.
            now_ts = int(time.time())
            threat_matcher.prune_old_hits(retention_seconds=600)

            # Retrieve active hits for this firewall in the last 10 minutes (respecting clear cutoff)
            cleared_cutoff = self.cleared_threat_timestamps.get(fw_id) or get_threat_cutoff(fw_id)
            matched_threats = threat_matcher.get_recent_hits(fw_id, retention_seconds=600)
            if cleared_cutoff > 0:
                matched_threats = [t for t in matched_threats if (t.get("timestamp") or 0) > cleared_cutoff]
            has_threat = len(matched_threats) > 0
            threat_alert = matched_threats[0] if has_threat else None

            # Tracks ONLY threat hits newly detected in candidate logs during THIS poll cycle
            cycle_new_threat_hits = []
            if fw_id not in self.processed_threat_event_ids:
                self.processed_threat_event_ids[fw_id] = load_processed_event_ids(fw_id, "threat_packet")

            try:
                candidate_logs = []
                # 1. Forward traffic logs (traffic routed through firewall policies)
                try:
                    r_fwd = session.get(f"{base_url}/log/disk/traffic/forward", headers=headers, params={"vdom": vdom, "rows": 300}, timeout=4.0)
                    if r_fwd.status_code == 200:
                        candidate_logs.extend(r_fwd.json().get("results", []))
                    r_fwd_mem = session.get(f"{base_url}/log/memory/traffic/forward", headers=headers, params={"vdom": vdom, "rows": 300}, timeout=4.0)
                    if r_fwd_mem.status_code == 200:
                        candidate_logs.extend(r_fwd_mem.json().get("results", []))
                except Exception:
                    pass

                # 2. Local traffic logs (traffic generated by/to firewall itself, e.g. ping/traceroute/DNS)
                try:
                    r_local = session.get(f"{base_url}/log/disk/traffic/local", headers=headers, params={"vdom": vdom, "rows": 300}, timeout=4.0)
                    if r_local.status_code == 200:
                        candidate_logs.extend(r_local.json().get("results", []))
                    r_local_mem = session.get(f"{base_url}/log/memory/traffic/local", headers=headers, params={"vdom": vdom, "rows": 300}, timeout=4.0)
                    if r_local_mem.status_code == 200:
                        candidate_logs.extend(r_local_mem.json().get("results", []))
                except Exception:
                    pass

                # 3. UTM DNS logs (DNS resolution queries to blocked domains/FQDNs)
                try:
                    r_dns = session.get(f"{base_url}/log/disk/utm/dns", headers=headers, params={"vdom": vdom, "rows": 150}, timeout=3.0)
                    if r_dns.status_code == 200:
                        candidate_logs.extend(r_dns.json().get("results", []))
                    else:
                        r_dns_mem = session.get(f"{base_url}/log/memory/utm/dns", headers=headers, params={"vdom": vdom, "rows": 150}, timeout=3.0)
                        if r_dns_mem.status_code == 200:
                            candidate_logs.extend(r_dns_mem.json().get("results", []))
                except Exception:
                    pass

                # Scan candidate logs for all blocked IPs, FQDNs, and real packet drops
                seen_event_keys = set()
                cleared_cutoff = self.cleared_threat_timestamps.get(fw_id, 0)
                real_drops = []

                for log_entry in candidate_logs:
                    # Deduplicate identical raw log events across disk & memory buffers
                    ev_key = str(log_entry.get("eventtime") or f"{log_entry.get('logid')}_{log_entry.get('date')}_{log_entry.get('time')}_{log_entry.get('sessionid')}")
                    if ev_key in seen_event_keys:
                        continue
                    seen_event_keys.add(ev_key)

                    # Real Live Dropped Packet Flow Telemetry (Direct from FortiOS traffic logs)
                    act_l = str(log_entry.get("action", "")).lower()
                    if act_l in ["deny", "drop", "block", "client-rst", "server-rst", "timeout"]:
                        ev_raw_t = log_entry.get("eventtime") or now_ts
                        dr_ts = int(ev_raw_t / 1000000000) if ev_raw_t > 1000000000000 else int(ev_raw_t)
                        dr_time = f"{log_entry.get('date', '')} {log_entry.get('time', '')}".strip() or datetime.fromtimestamp(dr_ts).strftime("%H:%M:%S")
                        real_drops.append({
                            "timestamp": dr_ts,
                            "time_str": dr_time,
                            "src_ip": log_entry.get("srcip", "Unknown"),
                            "src_port": int(log_entry.get("srcport", 0) or 0),
                            "dst_ip": log_entry.get("dstip", "Unknown"),
                            "dst_port": int(log_entry.get("dstport", 0) or 0),
                            "protocol": str(log_entry.get("proto", "TCP")),
                            "service": log_entry.get("service") or (f"TCP/{log_entry.get('dstport')}" if log_entry.get("dstport") else "N/A"),
                            "action": act_l.upper(),
                            "policy_id": int(log_entry.get("policyid", 0) or 0),
                            "interface": log_entry.get("srcintf", "") or log_entry.get("dstintf", ""),
                            "reason": f"Dropped by Policy {log_entry.get('policyid', 0)} ({act_l.upper()})"
                        })

                    match_res = threat_matcher.check_traffic_log(log_entry)
                    if not match_res:
                        continue

                    log_ts = match_res.get("timestamp") or now_ts

                    # If user cleared alerts for this firewall, skip logs generated before or at the clear cutoff
                    if log_ts > 0 and log_ts <= cleared_cutoff:
                        continue

                    # Allow up to 1800s window to handle clock skew between server and appliance
                    if log_ts > 0 and abs(now_ts - log_ts) > 1800:
                        continue

                    pkt_event_id = str(log_entry.get("eventtime") or f"{log_entry.get('logid')}_{log_entry.get('date')}_{log_entry.get('time')}_{match_res.get('exact_ip')}_{match_res.get('src_port')}_{match_res.get('dst_port')}")
                    is_new_event = (pkt_event_id not in self.processed_threat_event_ids[fw_id]) and (not is_event_processed(pkt_event_id))
                    self.processed_threat_event_ids[fw_id].add(pkt_event_id)
                    record_processed_event(pkt_event_id, fw_id, "threat_packet", log_ts)
                    if len(self.processed_threat_event_ids[fw_id]) > 4000:
                        self.processed_threat_event_ids[fw_id] = set(list(self.processed_threat_event_ids[fw_id])[-2000:])

                    has_threat = True
                    threat_matcher.record_hit(fw_id, appliance_hostname, match_res, log_ts)

                    # Deduplicate distinct connection hits in recent matched list for UI
                    hit_uid = f"{match_res.get('exact_ip')}_{match_res.get('src_ip')}_{match_res.get('src_port')}_{match_res.get('dst_port')}_{match_res.get('protocol')}_{log_ts}"
                    if not any(f"{t.get('exact_ip')}_{t.get('src_ip')}_{t.get('src_port')}_{t.get('dst_port')}_{t.get('protocol')}_{t.get('timestamp')}" == hit_uid for t in matched_threats):
                        matched_threats.insert(0, match_res)

                    # ONLY if this packet event is genuinely new in THIS polling cycle, queue for email alert!
                    if is_new_event:
                        cycle_new_threat_hits.append(match_res)

                    threat_alert = matched_threats[0] if matched_threats else match_res

            except Exception as e:
                print(f"[TrafficPoller] Error scanning logs on {host}: {e}")

            # 8. Real-time System Events Audit: Untrusted Admin Logins & Non-created User IDs
            db_active_flags = get_active_security_flags(fw_id)
            admin_sec_flags = list(db_active_flags)
            cycle_new_sec_flags = []
            if fw_id not in self.processed_security_event_ids:
                self.processed_security_event_ids[fw_id] = load_processed_event_ids(fw_id, "admin_security")

            cleared_sec_cutoff = self.cleared_security_timestamps.get(fw_id) or get_security_cutoff(fw_id)
            
            # Prevent false alarms from the appliance's own internal interfaces, host, and loopback
            appliance_self_ips = {"127.0.0.1", "::1", "localhost"}
            if fw.get("host"):
                appliance_self_ips.add(fw.get("host").split(":")[0].strip())
            if fw.get("public_ip"):
                appliance_self_ips.add(fw.get("public_ip").split(":")[0].strip())
            for iface in (fw.get("interfaces") or []):
                ip_raw = iface.get("ip")
                if ip_raw and ip_raw != "Unassigned":
                    appliance_self_ips.add(ip_raw.split("/")[0].strip())

            # Combine configured and live FortiOS CMDB trusted hosts & admin users (zero hardcoded IPs or accounts)
            configured_trusted = [str(h).strip() for h in (fw.get("trusted_hosts") or []) if str(h).strip()]
            local_admins = {str(u).strip().lower() for u in (fw.get("local_admins") or fw.get("admin_users") or []) if str(u).strip()}
            remote_admins = {str(u).strip().lower() for u in (fw.get("remote_admins") or []) if str(u).strip()}
            api_users = {str(u).strip().lower() for u in (fw.get("api_users") or []) if str(u).strip()}

            cmdb_trusted: List[str] = []
            if not configured_trusted or not local_admins or not api_users:
                try:
                    r_admins = session.get(f"{base_url}/cmdb/system/admin", headers=headers, timeout=2.5)
                    if r_admins.status_code == 200:
                        for adm in (r_admins.json().get("results") or []):
                            aname = str(adm.get("name") or "").strip().lower()
                            if aname and not (fw.get("local_admins") or fw.get("admin_users")):
                                if adm.get("remote-auth") == "enable":
                                    remote_admins.add(aname)
                                else:
                                    local_admins.add(aname)
                            for th_idx in range(1, 11):
                                th_val = str(adm.get(f"trusthost{th_idx}") or "").strip()
                                if th_val and th_val not in ("0.0.0.0 0.0.0.0", "0.0.0.0/0", "::/0"):
                                    parts = th_val.split()
                                    if len(parts) == 2:
                                        try:
                                            net = ipaddress.IPv4Network(f"{parts[0]}/{parts[1]}", strict=False)
                                            cmdb_trusted.append(str(net))
                                        except Exception:
                                            pass
                                    elif "/" in th_val:
                                        cmdb_trusted.append(th_val)
                except Exception:
                    pass
                try:
                    r_api_u = session.get(f"{base_url}/cmdb/system/api-user", headers=headers, timeout=2.5)
                    if r_api_u.status_code == 200:
                        for au in (r_api_u.json().get("results") or []):
                            auname = str(au.get("name") or "").strip().lower()
                            if auname and not fw.get("api_users"):
                                api_users.add(auname)
                            for th in (au.get("trusthost") or []):
                                ipv4 = str(th.get("ipv4-trusthost") or "").strip()
                                if ipv4 and ipv4 not in ("0.0.0.0 0.0.0.0", "0.0.0.0/0"):
                                    parts = ipv4.split()
                                    if len(parts) == 2:
                                        try:
                                            cmdb_trusted.append(str(ipaddress.IPv4Network(f"{parts[0]}/{parts[1]}", strict=False)))
                                        except Exception:
                                            pass
                except Exception:
                    pass

            if configured_trusted:
                trusted_list = list(configured_trusted)
            elif cmdb_trusted:
                trusted_list = list(dict.fromkeys(cmdb_trusted))
            else:
                trusted_list = []

            if "127.0.0.1/32" not in trusted_list and "127.0.0.1" not in trusted_list:
                trusted_list.append("127.0.0.1/32")

            active_admin_set = local_admins | remote_admins | api_users

            try:
                system_event_logs = []
                try:
                    r_sys_ev = session.get(f"{base_url}/log/disk/event/system", headers=headers, params={"vdom": vdom, "rows": 150}, timeout=4.0)
                    if r_sys_ev.status_code == 200:
                        system_event_logs.extend(r_sys_ev.json().get("results", []))
                    r_sys_ev_mem = session.get(f"{base_url}/log/memory/event/system", headers=headers, params={"vdom": vdom, "rows": 150}, timeout=4.0)
                    if r_sys_ev_mem.status_code == 200:
                        system_event_logs.extend(r_sys_ev_mem.json().get("results", []))
                except Exception:
                    pass

                seen_sec_events = set()
                for ev in system_event_logs:
                    ev_uid = str(ev.get("eventtime") or f"{ev.get('logid')}_{ev.get('date')}_{ev.get('time')}_{ev.get('user')}_{ev.get('srcip')}")
                    if ev_uid in seen_sec_events:
                        continue
                    seen_sec_events.add(ev_uid)

                    logid = str(ev.get("logid", ""))
                    desc = str(ev.get("logdesc", "")).lower()
                    act = str(ev.get("action", "")).lower()
                    msg = str(ev.get("msg", "")).lower()
                    st = str(ev.get("status", "")).lower()
                    ui = str(ev.get("ui", ""))
                    user = ev.get("user")
                    srcip = ev.get("srcip") or ev.get("remip")

                    if not srcip and ui and "(" in ui and ")" in ui:
                        m_ip = re.search(r"\b(\d{1,3}(?:\.\d{1,3}){3})\b", ui)
                        if m_ip:
                            srcip = m_ip.group(1)

                    if not user and msg:
                        m_user = re.search(r"\b(?:administrator|user)\s+([a-zA-Z0-9_\-\.]+)\b", msg, re.IGNORECASE)
                        if m_user:
                            user = m_user.group(1)

                    # Only audit authentic administrator access events (SSH, Web GUI, REST API tokens)
                    # Excludes general system/DHCP lease/Security Rating logs (e.g. 0100026004, 0110052002)
                    is_admin_ev = (
                        logid.startswith("0100032") or
                        act in ["login", "logout"] or
                        "administrator login" in desc or
                        "admin login" in desc or
                        "login failed" in msg or
                        "logged in successfully" in msg or
                        ("authentication" in desc and ("admin" in desc or "user" in desc))
                    )
                    if not is_admin_ev or not srcip:
                        continue

                    # Ignore internal appliance self-traffic (DNS, FortiGuard updates, local NTP)
                    if srcip in appliance_self_ips:
                        continue

                    clean_user = str(user).strip().lower() if user else ""
                    if active_admin_set:
                        is_user_exist = bool(clean_user and clean_user in active_admin_set)
                    else:
                        is_user_exist = not (st == "failed" or "failed" in msg)
                    has_explicit_trusted = len([x for x in trusted_list if x not in ("127.0.0.1/32", "127.0.0.1")]) > 0
                    is_trusted_host = is_ip_in_trusted_hosts(srcip, trusted_list) if has_explicit_trusted else True

                    # 2-WAY AUDIT RULE:
                    # Check 1: User must exist (Local Admin, Remote Admin, or API User)
                    # Check 2: Source IP must exist in Trusted Hosts
                    # If BOTH exist -> PASS! DO NOT FLAG / DO NOT ALERT (even if incorrect password entered)
                    if is_user_exist and is_trusted_host:
                        continue

                    # If either user does not exist or source IP is outside trusted hosts -> FLAG & ALERT!
                    ev_raw_time = ev.get("eventtime", 0)
                    ev_ts = int(ev_raw_time / 1000000000) if ev_raw_time > 1000000000000 else int(ev_raw_time or now_ts)
                    if ev_ts <= cleared_sec_cutoff:
                        continue

                    # Classify user category
                    if clean_user in api_users:
                        user_cat = "API User"
                    elif clean_user in remote_admins:
                        user_cat = "Remote Admin"
                    elif clean_user in local_admins:
                        user_cat = "Local Admin"
                    else:
                        user_cat = "Unauthorized User"

                    proto_name = "CLI (SSH)" if ("ssh" in ui.lower() or "ssh" in desc or "ssh" in msg) else (
                        "REST API" if ("api" in ui.lower() or "token" in msg or clean_user in api_users) else (
                            "Web GUI (HTTPS)" if ("https" in ui.lower() or "https" in desc or "https" in msg or "gui" in desc or "gui" in msg) else "Admin Management"
                        )
                    )
                    is_success = (st == "success" or "successfully" in msg or (act == "login" and st != "failed" and "failed" not in msg))

                    if is_user_exist and not is_trusted_host:
                        # Case B: User exists, but source IP is not in trusted hosts
                        status_display = "Login Successful (Untrusted Host)" if is_success else "Login Failed (Untrusted Host)"
                        severity = "CRITICAL" if is_success else "HIGH"
                        violation_msg = f"Untrusted Host Access: Authorized {user_cat} '{user}' connected from IP {srcip} outside Trusted Hosts ({', '.join(trusted_list)})"
                        viol_type = "UNTRUSTED_HOST"
                    elif not is_user_exist and is_trusted_host:
                        # Case C: Trusted host IP, but user does not exist in administrators
                        status_display = "Login Failed Attempt (Unauthorized User)"
                        severity = "HIGH"
                        violation_msg = f"Unauthorized User ID: Attempted login with non-existent admin user '{user or 'Blank'}' from trusted host {srcip}"
                        viol_type = "UNAUTHORIZED_USER"
                    else:
                        # Case D: Neither user exists nor is IP in trusted hosts
                        status_display = "Intrusion Attempt (Untrusted IP & User)"
                        severity = "CRITICAL"
                        violation_msg = f"Intrusion Attempt: Non-existent admin user '{user or 'Blank'}' from untrusted IP {srcip} attempted login over {proto_name}"
                        viol_type = "UNTRUSTED_IP_AND_USER"

                    flag_id = f"sec_{fw_id}_{ev_uid}"
                    flag_record = {
                        "id": flag_id,
                        "flag_id": flag_id,
                        "fw_id": fw_id,
                        "timestamp": ev_ts,
                        "time_str": f"{ev.get('date', '')} {ev.get('time', '')}".strip() or datetime.fromtimestamp(ev_ts).strftime("%Y-%m-%d %H:%M:%S"),
                        "src_ip": srcip,
                        "src_port": 0,
                        "dst_port": 22 if "ssh" in proto_name.lower() else (443 if "https" in proto_name.lower() or "gui" in proto_name.lower() else 0),
                        "user": user or "Unknown / Blank",
                        "user_category": user_cat,
                        "protocol": proto_name,
                        "status": status_display,
                        "violation_type": viol_type,
                        "severity": severity,
                        "message": violation_msg,
                        "logdesc": ev.get("logdesc", "Admin Session"),
                        "action": "SECURITY FLAGGED"
                    }

                    # Persist to SQLite so it survives restarts
                    save_security_flag(flag_record)

                    # Deduplicate across restarts and polling cycles
                    is_new_flag = (ev_uid not in self.processed_security_event_ids[fw_id]) and (not is_event_processed(ev_uid))
                    self.processed_security_event_ids[fw_id].add(ev_uid)
                    record_processed_event(ev_uid, fw_id, "admin_security", ev_ts)

                    if not any(f.get("id") == flag_id or (f.get("src_ip") == srcip and f.get("timestamp") == ev_ts and f.get("user") == flag_record["user"]) for f in admin_sec_flags):
                        admin_sec_flags.insert(0, flag_record)

                    if is_new_flag:
                        cycle_new_sec_flags.append(flag_record)

                self.admin_security_flags[fw_id] = admin_sec_flags

            except Exception as e:
                print(f"[SecurityAudit] Error auditing admin sessions on {host}: {e}")

            # Send email notifications for newly detected security violations
            now_iso = datetime.fromtimestamp(now_ts).strftime("%Y-%m-%d %H:%M:%S")
            fw_vendor = fw.get("vendor", "fortinet")
            fw_loc = fw.get("location", "Datacenter")
            if cycle_new_sec_flags:
                for new_flag in cycle_new_sec_flags[:5]:
                    notify_untrusted_admin_access(fw_id, appliance_hostname, host, new_flag, now_iso, vendor=fw_vendor, location=fw_loc)

            critical_reasons = []
            if mem_pct >= 76:
                critical_reasons.append({
                    "type": "memory",
                    "title": "High Memory Utilization",
                    "text": f"Memory usage is at {mem_pct}% (Threshold: ≥76%)",
                    "time": now_ts,
                    "time_iso": datetime.fromtimestamp(now_ts).strftime("%Y-%m-%d %H:%M:%S")
                })
            if cpu_pct >= 76:
                critical_reasons.append({
                    "type": "cpu",
                    "title": "High CPU Utilization",
                    "text": f"CPU usage is at {cpu_pct}% (Threshold: ≥76%)",
                    "time": now_ts,
                    "time_iso": datetime.fromtimestamp(now_ts).strftime("%Y-%m-%d %H:%M:%S")
                })
            if has_down_wan:
                critical_reasons.append({
                    "type": "wan_down",
                    "title": "WAN Carrier Link Loss",
                    "text": "WAN uplink port link is down",
                    "time": now_ts,
                    "time_iso": datetime.fromtimestamp(now_ts).strftime("%Y-%m-%d %H:%M:%S")
                })
            for op_down in down_interfaces_flagged:
                if_n = op_down.get("interface_name") or op_down.get("name", "Interface")
                if_ip = op_down.get("ip") or op_down.get("ip_subnet", "")
                f_det = op_down.get("first_detected", now_ts)
                critical_reasons.append({
                    "type": "port_down",
                    "title": f"Interface Down: {if_n}",
                    "text": f"Operational carrier loss on {if_n} ({if_ip})",
                    "time": f_det,
                    "time_iso": op_down.get("first_detected_iso", datetime.fromtimestamp(f_det).strftime("%Y-%m-%d %H:%M:%S"))
                })
            if is_ha_split:
                critical_reasons.append({
                    "type": "ha_split",
                    "title": "HA Cluster Out-of-Sync",
                    "text": "Cluster synchronization split-brain or node mismatch",
                    "time": now_ts,
                    "time_iso": datetime.fromtimestamp(now_ts).strftime("%Y-%m-%d %H:%M:%S")
                })

            now_iso = datetime.fromtimestamp(now_ts).strftime("%Y-%m-%d %H:%M:%S")

            # Email notifications for state changes & critical metrics (with deduplication & 60m repeat interval)
            # 1. Firewall is online/reachable -> clear any past unreachable alert state
            clear_alert_state(f"fw_down:{fw_id}")

            # 2. Resource utilization monitoring & alert resolution
            if cpu_pct >= 76 or mem_pct >= 76:
                notify_high_resources(fw_id, appliance_hostname, host, cpu_pct, mem_pct, f"{cur_sess:,}", "CRITICAL", now_iso, vendor=fw_vendor, location=fw_loc)
            elif cpu_pct >= 66 or mem_pct >= 66:
                notify_high_resources(fw_id, appliance_hostname, host, cpu_pct, mem_pct, f"{cur_sess:,}", "WARNING", now_iso, vendor=fw_vendor, location=fw_loc)
                clear_alert_state(f"high_res:{fw_id}:CRITICAL")
            else:
                clear_alert_state(f"high_res:{fw_id}:CRITICAL")
                clear_alert_state(f"high_res:{fw_id}:WARNING")

            # 2b. HA Cluster Split-Brain Flag
            if is_ha_split:
                notify_firewall_flag(
                    fw_id, appliance_hostname, host,
                    "HA_SPLIT", "CRITICAL",
                    "HA Cluster Out-of-Sync / Split-Brain",
                    f"Cluster synchronization split-brain or node mismatch detected on {appliance_hostname} ({host})",
                    vendor=fw_vendor, location=fw_loc,
                )

            # 3. Operational link drops & recovery
            for op_down in operational_down_interfaces:
                notify_interface_down(fw_id, appliance_hostname, host, op_down["name"], op_down.get("type", "Physical"), op_down.get("ip", "Unassigned"), now_iso, vendor=fw_vendor, location=fw_loc)
            for iface in parsed_interfaces:
                if iface.get("status") == "UP":
                    clear_alert_state(f"if_down:{fw_id}:{iface['name']}")

            # 4. Administrative state changes & recovery
            for adm in admin_down_interfaces:
                notify_interface_admin_down(fw_id, appliance_hostname, host, adm["name"], adm.get("type", "Physical"), adm.get("ip", "Unassigned"), now_iso, vendor=fw_vendor, location=fw_loc)
            for iface in parsed_interfaces:
                if not iface.get("is_admin_down"):
                    clear_alert_state(f"if_admin_down:{fw_id}:{iface['name']}")

            # 5. Threat hit notifications - ONLY notify for NEW hits actively monitored in THIS polling cycle!
            distinct_hit_ips = []
            if has_threat and matched_threats:
                for threat_item in matched_threats:
                    target_ind = threat_item.get("exact_ip") or threat_item.get("matched_value") or threat_item.get("matched_indicator", "")
                    if target_ind and target_ind not in distinct_hit_ips:
                        distinct_hit_ips.append(target_ind)

            # Do NOT iterate over old cached hits in matched_threats; only alert for actively detected new hits
            if cycle_new_threat_hits:
                seen_notified_targets = set()
                for new_threat in cycle_new_threat_hits:
                    target_ind = new_threat.get("exact_ip") or new_threat.get("matched_value") or new_threat.get("matched_indicator", "")
                    if target_ind and target_ind not in seen_notified_targets:
                        seen_notified_targets.add(target_ind)
                        hit_time_iso = new_threat.get("log_time") or new_threat.get("time_str") or now_iso
                        notify_threat_intercept(fw_id, appliance_hostname, host, new_threat, hit_time_iso, vendor=fw_vendor, location=fw_loc)

            if has_threat and matched_threats:
                first_hit = matched_threats[0]
                src_info = first_hit.get('src_ip') or appliance_hostname
                feed_name = ', '.join(first_hit.get('feed_sources', ['Threat Feed']))
                if len(distinct_hit_ips) <= 1:
                    hit_label = distinct_hit_ips[0] if distinct_hit_ips else (first_hit.get('exact_ip') or 'Blocked IP')
                    device_status_str = f"THREAT HIT: {hit_label} (Src: {src_info}) [{feed_name}]"
                else:
                    ips_summary = ", ".join(distinct_hit_ips[:3])
                    if len(distinct_hit_ips) > 3:
                        ips_summary += f" +{len(distinct_hit_ips) - 3} more"
                    device_status_str = f"THREAT HITS ({len(distinct_hit_ips)}): {ips_summary} [{feed_name}]"
            elif has_operational_down:
                first_down = operational_down_interfaces[0] if operational_down_interfaces else down_interfaces_flagged[0]
                first_name = first_down.get("name") or first_down.get("interface_name")
                first_ip = first_down.get("ip") or first_down.get("ip_subnet", "")
                device_status_str = f"LINK DOWN: {first_name} ({first_ip})"
            elif has_admin_down:
                # Smooth, polished presentation for administratively disabled interfaces
                if len(admin_down_interfaces) == 1:
                    adm_name = admin_down_interfaces[0]["name"]
                    device_status_str = f"{mode_column_val} ({adm_name} Disabled)"
                else:
                    device_status_str = f"{mode_column_val} ({len(admin_down_interfaces)} Ports Admin Disabled)"
            else:
                device_status_str = f"{mode_column_val} | {fw_version}"

            # Keep only live drops from this poll plus syslog drops within the last 10 minutes (avoid unbounded sticky counts)
            cutoff_10m = now_ts - 600
            prev_drops = [
                d for d in (self.live_data.get(fw_id, {}).get("recent_drops") or [])
                if (int(d.get("timestamp") or 0) >= cutoff_10m)
            ]
            seen_drops = set()
            combined_drops = []
            for dr in (real_drops if 'real_drops' in locals() and real_drops else []) + prev_drops:
                dr_key = f"{dr.get('src_ip')}_{dr.get('dst_ip')}_{dr.get('dst_port')}_{dr.get('timestamp')}"
                if dr_key not in seen_drops:
                    seen_drops.add(dr_key)
                    combined_drops.append(dr)
            existing_drops = combined_drops[:40]

            return {
                "id": fw_id,
                "vendor": "fortinet",
                "host": host,
                "port": port,
                "vdom": vdom,
                "has_token": bool(token),
                "name": appliance_hostname,
                "hostname": appliance_hostname,
                "serial": serial_num,
                "firmware": fw_version,
                "license": lic_status,
                "location": fw.get("location", "Datacenter"),
                "public_ip": primary_public_ip,
                "mode": mode_column_val,
                "vdoms": vdoms_column_val,
                "cpu": cpu_pct,
                "cpu_breakdown": {
                    "total": cpu_pct,
                    "user": cpu_user if (cpu_user > 0 or cpu_system > 0) else None,
                    "system": cpu_system if (cpu_user > 0 or cpu_system > 0) else None,
                    "idle": cpu_idle,
                    "cores": cpu_cores
                },
                "memory": mem_pct,
                "memory_breakdown": {
                    "percent": mem_pct,
                    "total_bytes": mem_total_bytes,
                    "used_bytes": mem_used_bytes,
                    "free_bytes": mem_free_bytes,
                    "total_gb": round(mem_total_bytes / (1024**3), 2) if mem_total_bytes > 0 else None,
                    "used_gb": round(mem_used_bytes / (1024**3), 2) if mem_total_bytes > 0 else None,
                    "free_gb": round(mem_free_bytes / (1024**3), 2) if mem_total_bytes > 0 else None,
                    "used_percent": mem_pct,
                    "free_percent": round(max(0.0, 100.0 - mem_pct), 1)
                },
                "disk": disk_pct,
                "disk_breakdown": {
                    "percent": disk_pct,
                    "available_percent": round(max(0.0, 100.0 - disk_pct), 1)
                },
                "sessions": f"{cur_sess:,} flows",
                "sessions_count": cur_sess,
                "sessions_max": max_sess,
                "session_rate": session_rate,
                "session_peak": session_peak if session_peak > 0 else cur_sess,
                "session_avg": session_avg if session_avg > 0 else cur_sess,
                "sessions_breakdown": {
                    "current": cur_sess,
                    "max": max_sess,
                    "percent": round((cur_sess / max_sess * 100.0), 2) if max_sess > 0 else 0.0,
                    "rate_per_sec": session_rate,
                    "peak_10m": session_peak if session_peak > 0 else cur_sess,
                    "avg_1h": session_avg if session_avg > 0 else cur_sess
                },
                "uptime": uptime_str,
                "status": overall_status,
                "device_status": device_status_str,
                "quarantined_hits": max(len(quarantine_items), len(matched_threats)),
                "latency_ms": latency,
                "error": None,
                "last_polled_ts": now_ts,
                "last_polled_iso": datetime.fromtimestamp(now_ts).strftime("%Y-%m-%d %H:%M:%S"),
                "has_threat_hit": has_threat,
                "threat_alert": threat_alert,
                "recent_threat_hits": matched_threats[:50],
                "threat_hit_count": len(distinct_hit_ips) if has_threat else 0,
                "threat_hit_ips": distinct_hit_ips if has_threat else [],
                "has_admin_security_flag": len(admin_sec_flags) > 0,
                "admin_security_flags": admin_sec_flags[:50],
                "untrusted_admin_count": len(admin_sec_flags),
                "down_interfaces_flagged": down_interfaces_flagged,
                "operational_down_interfaces": operational_down_interfaces,
                "has_operational_down": has_operational_down,
                "has_down_interface": has_operational_down,
                "admin_down_interfaces": admin_down_interfaces,
                "has_admin_down": has_admin_down,
                "critical_reasons": critical_reasons,
                "cpu_history": cpu_history,
                "cpu_time_series": cpu_time_series,
                "mem_history": mem_history,
                "mem_time_series": mem_time_series,
                "session_history": session_history,
                "session_time_series": session_time_series,
                "trusted_hosts": fw.get("trusted_hosts") or [],
                "local_admins": fw.get("local_admins") or [],
                "remote_admins": fw.get("remote_admins") or [],
                "api_users": fw.get("api_users") or [],
                "admin_users": fw.get("admin_users") or [],
                "system": sdata,
                "interfaces": parsed_interfaces,
                "ha": {
                    "mode": ha_mode,
                    "role": ha_role,
                    "sync_status": ha_sync,
                    "active_node": ha_active_node,
                    "peers": peers_list
                },
                "vdom_list": vdom_list,
                "quarantine_list": quarantine_items,
                "recent_drops": existing_drops
            }

        except Exception as e:
            now_ts = int(time.time())
            existing = self.live_data.get(fw_id, {})
            if existing.get("status") == "Down" and existing.get("down_since_ts"):
                down_since_ts = existing["down_since_ts"]
            else:
                down_since_ts = now_ts
            down_since_iso = datetime.fromtimestamp(down_since_ts).strftime("%Y-%m-%d %H:%M:%S")

            raw_err = str(e)
            target_host = host or "Target Host"
            target_port = port or 443
            if "connect timeout" in raw_err.lower() or "timed out" in raw_err.lower() or "wsaewouldblock" in raw_err.lower():
                clean_err = f"TCP Connection Timed Out: Remote host {target_host}:{target_port} did not respond within 4.0 seconds. The firewall appliance is unreachable or dropping inbound HTTPS packets."
                err_summary = "Connection Timed Out (Port 443 HTTPS)"
            elif "connection refused" in raw_err.lower():
                clean_err = f"TCP Connection Refused: Remote host {target_host}:{target_port} actively rejected connection. The firewall is online but HTTPS admin service is stopped or port is altered."
                err_summary = "Connection Refused (Port 443 HTTPS)"
            elif "401" in raw_err or "unauthorized" in raw_err.lower():
                clean_err = f"Authentication Failed (HTTP 401): FortiOS REST API token rejected or unauthorized for {target_host}."
                err_summary = "API Authentication Failed"
            elif "ssl" in raw_err.lower() or "certificate" in raw_err.lower():
                clean_err = f"SSL/TLS Handshake Error: Secure TLS connection failed when negotiating cipher with {target_host}:{target_port}."
                err_summary = "SSL/TLS Handshake Error"
            elif isinstance(e, (requests.exceptions.RequestException, socket.error, TimeoutError)):
                clean_err = f"Network Connection Error: Unable to reach {target_host}:{target_port}. Host unreachable or socket routing failure."
                err_summary = "Network Unreachable"
            else:
                clean_err = f"Telemetry Poll Error on {target_host}:{target_port}: {type(e).__name__}: {raw_err}"
                err_summary = "Polling Exception"

            try:
                notify_firewall_unreachable(
                    fw_id, fw.get("name", host), host, clean_err, down_since_iso,
                    vendor=fw.get("vendor", "fortinet"),
                    location=fw.get("location", "Datacenter"),
                )
            except Exception:
                pass

            return {
                "id": fw_id,
                "vendor": fw.get("vendor", "fortinet"),
                "host": host,
                "port": port,
                "vdom": vdom,
                "has_token": bool(token),
                "name": fw.get("name", host),
                "hostname": fw.get("name", host),
                "serial": "N/A",
                "firmware": "N/A",
                "license": "N/A",
                "location": fw.get("location", "Datacenter"),
                "public_ip": host or "Unreachable",
                "mode": "N/A",
                "vdoms": "N/A",
                "cpu": 0.0,
                "memory": 0.0,
                "disk": 0.0,
                "disk_breakdown": {"percent": 0.0, "available_percent": 100.0},
                "sessions": "0",
                "sessions_count": 0,
                "sessions_max": 0,
                "uptime": "N/A",
                "status": "Down",
                "device_status": err_summary,
                "quarantined_hits": self.live_data.get(fw_id, {}).get("quarantined_hits", 0),
                "latency_ms": None,
                "error": clean_err,
                "error_summary": err_summary,
                "error_raw": raw_err,
                "down_since_ts": down_since_ts,
                "down_since_iso": down_since_iso,
                "last_polled_ts": now_ts,
                "last_polled_iso": datetime.fromtimestamp(now_ts).strftime("%Y-%m-%d %H:%M:%S"),
                "has_threat_hit": False,
                "threat_alert": None,
                "recent_threat_hits": [],
                "down_interfaces_flagged": [],
                "operational_down_interfaces": [],
                "has_operational_down": False,
                "has_down_interface": False,
                "admin_down_interfaces": [],
                "has_admin_down": False,
                "critical_reasons": [{
                    "type": "connection_error",
                    "title": err_summary or "Connection Timed Out",
                    "text": clean_err,
                    "time": down_since_ts,
                    "time_iso": down_since_iso
                }],
                "interfaces": [],
                "ha": {"mode": "N/A", "role": "N/A", "sync_status": "N/A", "active_node": "N/A"},
                "vdom_list": [],
                "quarantine_list": [],
                "recent_drops": self.live_data.get(fw_id, {}).get("recent_drops", [])
            }
        finally:
            try:
                session.close()
            except Exception:
                pass

    def poll_all_firewalls(self) -> Dict[str, Any]:
        results = []
        if not self.firewall_configs:
            return {
                "timestamp": datetime.now(timezone.utc).isoformat(),
                "summary": compute_fleet_summary([]),
                "firewalls": [],
                "syslog_active": self.syslog_active
            }

        # Scalable Concurrency Pool: Polls 3k-4k firewalls in parallel batches
        max_workers = min(150, max(1, len(self.firewall_configs)))
        with concurrent.futures.ThreadPoolExecutor(max_workers=max_workers) as executor:
            future_to_fw = {executor.submit(self.poll_single_firewall, fw): fw for fw in self.firewall_configs}
            for future in concurrent.futures.as_completed(future_to_fw):
                try:
                    res = future.result()
                    self.live_data[res["id"]] = res
                    results.append(res)
                except Exception:
                    pass

        # High-Priority Sorting: Threat Compromised & Critical firewalls ALWAYS float to top!
        results.sort(key=lambda x: (
            0 if x.get("has_threat_hit") else (1 if x.get("status") == "Critical" else (2 if x.get("status") == "Warning" else (3 if x.get("status") == "Healthy" else 4))),
            x.get("name", "")
        ))

        save_cached_telemetry(self.live_data)

        return {
            "timestamp": datetime.now(timezone.utc).isoformat(),
            "summary": compute_fleet_summary(results),
            "firewalls": results,
            "syslog_active": self.syslog_active
        }

fleet = FirewallFleetMonitor()

class FleetSyslogProtocol(asyncio.DatagramProtocol):
    def __init__(self, monitor: FirewallFleetMonitor):
        self.mon = monitor

    def datagram_received(self, data: bytes, addr):
        try:
            msg = data.decode("utf-8", errors="ignore")
            parsed = parse_fortios_syslog(msg)
            if parsed:
                self.mon.add_syslog(parsed)
        except Exception:
            pass

class ConnectionManager:
    def __init__(self):
        self.active_connections: Dict[WebSocket, str] = {}

    async def connect(self, websocket: WebSocket, account_id: str = "default"):
        await websocket.accept()
        self.active_connections[websocket] = account_id or "default"

    def disconnect(self, websocket: WebSocket):
        self.active_connections.pop(websocket, None)

    async def broadcast(self, message: str, account_id: Optional[str] = None):
        target_acct = account_id or get_current_account_id()
        for connection, conn_acct in list(self.active_connections.items()):
            if conn_acct != target_acct:
                continue
            try:
                await connection.send_text(message)
            except Exception:
                self.disconnect(connection)

ws_manager = ConnectionManager()

_fw_tasks: List[asyncio.Task] = []
_syslog_transport = None


async def start_firewall_engine():
    global _syslog_transport
    loop = asyncio.get_running_loop()
    port = fleet.syslog_port
    try:
        _syslog_transport, _ = await loop.create_datagram_endpoint(
            lambda: FleetSyslogProtocol(fleet),
            local_addr=("0.0.0.0", port)
        )
        fleet.syslog_active = True
    except Exception:
        try:
            _syslog_transport, _ = await loop.create_datagram_endpoint(
                lambda: FleetSyslogProtocol(fleet),
                local_addr=("0.0.0.0", 1514)
            )
            fleet.syslog_active = True
            fleet.syslog_port = 1514
        except Exception:
            pass

    init_threat_db()
    init_alert_db()
    threat_matcher.load()
    _fw_tasks.extend([
        asyncio.create_task(background_polling_loop()),
        asyncio.create_task(backup_scheduler_loop()),
        asyncio.create_task(hourly_sync_scheduler()),
        asyncio.create_task(checklist_scheduler_loop()),
    ])


async def stop_firewall_engine():
    for t in _fw_tasks:
        t.cancel()
    for t in _fw_tasks:
        try:
            await t
        except asyncio.CancelledError:
            pass
    _fw_tasks.clear()
    if _syslog_transport is not None:
        try:
            _syslog_transport.close()
        except Exception:
            pass

async def backup_scheduler_loop():
    while True:
        try:
            cfg = load_backup_config()
            if cfg.get("enabled", True):
                now = datetime.now()
                current_hm = now.strftime("%H:%M")
                scheduled_hm = cfg.get("daily_time", "02:00")
                today_str = now.strftime("%Y-%m-%d")

                # Auto-run if today's scheduled backup has not run yet (either exactly at 02:00 or caught up if app started later in day)
                last_auto = cfg.get("last_auto_date")
                should_run = (last_auto != today_str and current_hm >= scheduled_hm) or (current_hm == scheduled_hm and last_auto != today_str)

                if should_run:
                    cfg["last_auto_date"] = today_str
                    cfg["last_run"] = now.isoformat()
                    cfg["last_status"] = f"Daily Auto-Backup running for all firewalls"
                    save_backup_config(cfg)
                    print(f"[AutoBackup] Automatically executing Daily Full Backup for all firewalls at {current_hm}")

                    fws = load_firewalls()
                    success_count = 0
                    for fw in fws:
                        try:
                            res = await asyncio.to_thread(perform_firewall_backup, fw, "global", "Auto")
                            if res.get("status") == "Success":
                                success_count += 1
                            print(f"[AutoBackup] {fw.get('name')}: {res.get('status')} ({res.get('size_formatted')})")
                        except Exception as e:
                            print(f"[AutoBackup] Error on {fw.get('name')}: {e}")

                    cfg = load_backup_config()
                    cfg["last_status"] = f"Daily Auto-Backup completed ({success_count}/{len(fws)} firewalls backed up)"
                    save_backup_config(cfg)
                    prune_old_backups(cfg.get("retention_days", 30))
        except Exception as e:
            print(f"[AutoBackup] Scheduler exception: {e}")
        await asyncio.sleep(30.0)

def get_compiled_fleet_data() -> Dict[str, Any]:
    fws = load_firewalls()
    cached_telemetry = load_cached_telemetry()
    results = []
    for fw_cfg in fws:
        f_id = fw_cfg["id"]
        # Ultra-fast O(1) in-memory lookup: instant access without network blocking
        live_entry = fleet.live_data.get(f_id) or cached_telemetry.get(f_id)
        if live_entry:
            entry = dict(live_entry)
        else:
            entry = dict(fw_cfg)
            entry["status"] = "Healthy"
            entry["cpu"] = 0.0
            entry["memory"] = 0.0
            entry["sessions"] = 0
            entry["interfaces"] = []

        if not entry.get("host"):
            entry["host"] = fw_cfg.get("host", "")
        if not entry.get("port"):
            entry["port"] = fw_cfg.get("port", 443)
        if not entry.get("vendor"):
            entry["vendor"] = fw_cfg.get("vendor", "fortinet")
        if not entry.get("serial_number"):
            entry["serial_number"] = entry.get("serial") or (entry.get("system") or {}).get("serial") or "FGVMEVDY6EE7N3E3"
        if not entry.get("firmware"):
            entry["firmware"] = (entry.get("system") or {}).get("version") or "v8.0.2 b251"
        if not entry.get("ping_latency") and entry.get("latency_ms"):
            entry["ping_latency"] = f"{entry.get('latency_ms')} ms RTT"
        entry["trusted_hosts"] = fw_cfg.get("trusted_hosts") or []
        entry["admin_users"] = fw_cfg.get("admin_users") or []
        entry["local_admins"] = fw_cfg.get("local_admins") or []
        entry["remote_admins"] = fw_cfg.get("remote_admins") or []
        entry["api_users"] = fw_cfg.get("api_users") or []
        results.append(entry)
    return compile_fleet_checklist(results)

async def checklist_scheduler_loop():
    """Daily automated fleet operational checklist report dispatcher."""
    while True:
        try:
            cfg = load_checklist_config()
            if cfg.get("enabled", True):
                now = datetime.now()
                current_hm = now.strftime("%H:%M")
                scheduled_hm = cfg.get("schedule_time", "08:00")
                today_str = now.strftime("%Y-%m-%d")

                last_sent = cfg.get("last_sent_date")
                if current_hm == scheduled_hm and last_sent != today_str:
                    print(f"[ChecklistScheduler] Triggering Daily Operational Checklist email for all firewalls at {current_hm}")
                    data = get_compiled_fleet_data()
                    await asyncio.to_thread(send_daily_checklist_report, data)
        except Exception as e:
            print(f"[ChecklistScheduler] Scheduler exception: {e}")
        await asyncio.sleep(30.0)

async def _poll_one_tenant_fw(acct_id: str, sem: asyncio.Semaphore):
    from secrets_crypto import is_tenant_dek_locked
    if is_tenant_dek_locked(acct_id):
        return
    async with sem:
        ctx_tok = set_current_account_id(acct_id)
        try:
            fws = load_firewalls()
            fleet.firewall_configs = fws
            if fws or any(c == acct_id for c in ws_manager.active_connections.values()):
                payload = await asyncio.to_thread(fleet.poll_all_firewalls)
                await ws_manager.broadcast(json.dumps(payload), account_id=acct_id)
        finally:
            reset_current_account_id(ctx_tok)


async def background_polling_loop():
    """Runs high-scale fleet polling cycle every 5 seconds offloaded from event loop, in parallel per Account ID."""
    print("[Poller] High-scale background polling service active (5-second automatic cycle).")
    from tenant_context import get_dynamic_sync_concurrency
    while True:
        try:
            acct_ids = list_active_account_ids()
            sem = asyncio.Semaphore(get_dynamic_sync_concurrency(len(acct_ids)))
            await asyncio.gather(*[_poll_one_tenant_fw(a, sem) for a in acct_ids], return_exceptions=True)
        except Exception as e:
            print(f"[Poller] Loop error: {e}")
        await asyncio.sleep(5.0)

@fw_router.websocket("/ws/telemetry")
async def websocket_endpoint(websocket: WebSocket):
    tok = websocket.query_params.get("token") or ""
    resolved = resolve_session_account(tok)
    acct_id = resolved[0] if resolved else "default"
    await ws_manager.connect(websocket, acct_id)
    try:
        ctx_tok = set_current_account_id(acct_id)
        try:
            if fleet.live_data:
                results = list(fleet.live_data.values())
                results.sort(key=lambda x: (
                    0 if x.get("has_threat_hit") else (1 if x.get("status") == "Critical" else (2 if x.get("status") == "Warning" else (3 if x.get("status") == "Healthy" else 4))),
                    x.get("name", "")
                ))
                initial = {
                    "timestamp": datetime.now(timezone.utc).isoformat(),
                    "summary": compute_fleet_summary(results),
                    "firewalls": results,
                    "syslog_active": fleet.syslog_active
                }
            else:
                initial = await asyncio.to_thread(fleet.poll_all_firewalls)
        finally:
            reset_current_account_id(ctx_tok)
        await websocket.send_text(json.dumps(initial))
        while True:
            msg = await websocket.receive_text()
            if msg == "ping":
                await websocket.send_text(json.dumps({"type": "pong"}))
    except WebSocketDisconnect:
        ws_manager.disconnect(websocket)
    except Exception:
        ws_manager.disconnect(websocket)

@fw_router.get("/api/firewalls")
async def get_all_firewalls():
    fws = load_firewalls()
    fw_ids = {f["id"] for f in fws}
    fw_map = {f["id"]: f for f in fws}

    # Clean up stale live_data keys for firewalls that are no longer configured in firewalls.json
    stale_ids = [k for k in list(fleet.live_data.keys()) if k not in fw_ids]
    for k in stale_ids:
        fleet.live_data.pop(k, None)
    if stale_ids:
        save_cached_telemetry(fleet.live_data)

    results = []
    for fw_cfg in fws:
        f_id = fw_cfg["id"]
        entry = dict(fleet.live_data.get(f_id) or fleet.poll_single_firewall(fw_cfg))
        if not entry.get("host"):
            entry["host"] = fw_cfg.get("host", "")
        if not entry.get("port"):
            entry["port"] = fw_cfg.get("port", 443)
        if not entry.get("vendor"):
            entry["vendor"] = fw_cfg.get("vendor", "fortinet")
        if "has_token" not in entry:
            entry["has_token"] = bool(fw_cfg.get("api_token") or fw_cfg.get("password"))
        entry["trusted_hosts"] = fw_cfg.get("trusted_hosts") or []
        entry["admin_users"] = fw_cfg.get("admin_users") or []
        entry["local_admins"] = fw_cfg.get("local_admins") or []
        entry["remote_admins"] = fw_cfg.get("remote_admins") or []
        entry["api_users"] = fw_cfg.get("api_users") or []
        results.append(entry)

    results.sort(key=lambda x: (
        0 if x.get("has_threat_hit") else (1 if x.get("status") == "Critical" else (2 if x.get("status") == "Warning" else (3 if x.get("status") == "Healthy" else 4))),
        x.get("name", "")
    ))
    return {
        "timestamp": datetime.now(timezone.utc).isoformat(),
        "summary": compute_fleet_summary(results),
        "firewalls": results,
        "syslog_active": fleet.syslog_active
    }

@fw_router.post("/api/firewalls")
async def add_firewall(fw: FirewallConfig):
    fws = load_firewalls()
    raw_hosts = [h.strip() for h in re.split(r"[,;\s\n\r]+", (fw.host or "").strip()) if h.strip()]
    if not raw_hosts:
        raise HTTPException(status_code=400, detail="At least one Host / Management IP is required.")

    from user_auth import get_tenant_quotas
    quotas = get_tenant_quotas()
    max_fw = int(quotas.get("max_firewalls", 50))
    if len(fws) + len(raw_hosts) > max_fw:
        raise HTTPException(
            status_code=403,
            detail=f"Firewall quota exceeded ({len(fws)}/{max_fw} configured). Contact administrator to increase quota.",
        )

    vendor = (fw.vendor or "fortinet").lower()
    added_entries = []
    first_res = None

    for idx, host_ip in enumerate(raw_hosts):
        new_id = f"fw-{uuid.uuid4().hex[:6]}"
        resolved_name = (fw.name or "").strip()
        if len(raw_hosts) > 1 and resolved_name:
            resolved_name = f"{resolved_name}-{idx + 1}"
        
        # Auto-fetch real hostname from FortiOS appliance API if Fortinet
        if not resolved_name and host_ip and fw.api_token and vendor == "fortinet":
            try:
                r_st = requests.get(
                    f"https://{host_ip}:{fw.port}/api/v2/monitor/system/status",
                    headers={"Authorization": f"Bearer {fw.api_token}"},
                    params={"vdom": fw.vdom},
                    verify=fw.verify_ssl,
                    timeout=5.0
                )
                if r_st.status_code == 200:
                    td = r_st.json()
                    h = td.get("results", {}).get("hostname") or td.get("hostname")
                    if h:
                        resolved_name = h
            except Exception as e:
                print(f"[AutoHostname] Error querying appliance hostname for {host_ip}: {e}")
                
        if not resolved_name:
            if vendor == "paloalto":
                resolved_name = f"PaloAlto-{host_ip}"
            elif vendor == "checkpoint":
                resolved_name = f"CheckPoint-{host_ip}"
            else:
                resolved_name = f"FortiGate-{host_ip}"

        entry = {
            "id": new_id,
            "vendor": vendor,
            "name": resolved_name,
            "location": fw.location or "Datacenter",
            "host": host_ip,
            "port": fw.port,
            "api_token": fw.api_token or "",
            "username": fw.username or "",
            "password": fw.password or "",
            "vdom": fw.vdom or ("vsys1" if vendor == "paloalto" else "root"),
            "target_type": fw.target_type or "gateway",
            "verify_ssl": fw.verify_ssl,
            "trusted_hosts": fw.trusted_hosts or [],
            "admin_users": fw.admin_users or [],
            "local_admins": fw.local_admins or [],
            "remote_admins": fw.remote_admins or [],
            "api_users": fw.api_users or []
        }
        fws.append(entry)
        added_entries.append(entry)

    save_firewalls(fws)
    fleet.firewall_configs = fws

    for entry in added_entries:
        res = None
        try:
            res = fleet.poll_single_firewall(entry)
            fleet.live_data[entry["id"]] = res
            if first_res is None:
                first_res = res
        except Exception:
            pass
        try:
            fw_disp_name = (res or {}).get("hostname") or entry["name"]
            fw_serial = (res or {}).get("serial") or "N/A"
            fw_ver = (res or {}).get("firmware") or "N/A"
            fw_stat = (res or {}).get("status") or "Onboarded"
            if_cnt = len((res or {}).get("interfaces") or [])
            onboard_details = (
                f"+ Onboarded Firewall '{fw_disp_name}' ({entry['host']}:{entry['port']}); "
                f"+ Vendor: {entry['vendor']} | Location: {entry.get('location', 'Datacenter')} | Status: {fw_stat}; "
                f"+ Firmware: {fw_ver} | Serial: {fw_serial} | Interfaces: {if_cnt}"
            )
            notify_firewall_change(
                "added",
                fw_disp_name,
                entry["host"],
                onboard_details,
                fw_id=entry["id"],
                vendor=entry.get("vendor", "fortinet"),
                location=entry.get("location", "Datacenter"),
            )
        except Exception:
            pass

    save_cached_telemetry(fleet.live_data)
    if len(added_entries) == 1:
        return first_res or fleet.poll_single_firewall(added_entries[0])
    return {
        "message": f"Successfully onboarded {len(added_entries)} firewalls into fleet",
        "count": len(added_entries),
        "firewalls": added_entries
    }

@fw_router.post("/api/firewalls/test-connection")
async def test_firewall_connection(fw: FirewallConfig):
    """Live diagnostic tool to test TCP port reachability and REST API authentication before/during onboarding."""
    host = (fw.host or "").strip()
    port = int(fw.port) if fw.port else 443
    token = (fw.api_token or "").strip()
    vendor = (fw.vendor or "fortinet").lower()
    vdom = fw.vdom or "root"
    verify_ssl = fw.verify_ssl

    if not host:
        return {"success": False, "status_code": 0, "message": "Host / Management IP is required."}

    # In Edit Mode: if user left token blank, reuse existing saved credentials for diagnostic test
    if not token and fw.id:
        fws = load_firewalls()
        existing_fw = next((f for f in fws if f["id"] == fw.id), None)
        if existing_fw:
            token = (existing_fw.get("api_token") or "").strip()
            if not fw.password and existing_fw.get("password"):
                fw.password = existing_fw["password"]
            if not fw.username and existing_fw.get("username"):
                fw.username = existing_fw["username"]

    start_t = time.perf_counter()
    try:
        sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        sock.settimeout(3.0)
        sock.connect((host, port))
        sock.close()
        latency_ms = round((time.perf_counter() - start_t) * 1000.0, 1)
    except Exception as e:
        return {
            "success": False,
            "status_code": 0,
            "latency_ms": None,
            "message": f"Connection to {host}:{port} failed: {e}. Host is offline or port {port} is closed in security group."
        }

    if vendor == "fortinet":
        if not token:
            return {
                "success": False,
                "status_code": 0,
                "latency_ms": latency_ms,
                "message": f"TCP port {port} is OPEN ({latency_ms}ms), but REST API Token was left blank."
            }
        try:
            r = requests.get(
                f"https://{host}:{port}/api/v2/monitor/system/status",
                headers={"Authorization": f"Bearer {token}", "Accept": "application/json"},
                params={"vdom": vdom},
                verify=verify_ssl,
                timeout=5.0
            )
            if r.status_code == 200:
                res_data = r.json()
                results = res_data.get("results", {}) if isinstance(res_data.get("results"), dict) else {}
                hostname = results.get("hostname") or res_data.get("hostname") or "FortiGate"
                serial = res_data.get("serial") or results.get("serial") or "N/A"
                version = res_data.get("version") or results.get("version") or "v8.0"
                return {
                    "success": True,
                    "status_code": 200,
                    "latency_ms": latency_ms,
                    "hostname": hostname,
                    "serial": serial,
                    "version": version,
                    "message": f"Authentication Successful! Connected to {hostname} ({serial}, {version}) in {latency_ms}ms."
                }
            elif r.status_code == 401:
                return {
                    "success": False,
                    "status_code": 401,
                    "latency_ms": latency_ms,
                    "message": f"HTTP 401 (Unauthorized): FortiGate at {host}:{port} was reached ({latency_ms}ms), but rejected this API Token. Verify token is active and this monitor server's egress IP is allowed in FortiGate 'Trusted Hosts'."
                }
            elif r.status_code == 403:
                return {
                    "success": False,
                    "status_code": 403,
                    "latency_ms": latency_ms,
                    "message": f"HTTP 403 (Forbidden): Connected ({latency_ms}ms), but REST API user lacks read permission for /monitor/system/status."
                }
            else:
                return {
                    "success": False,
                    "status_code": r.status_code,
                    "latency_ms": latency_ms,
                    "message": f"HTTP {r.status_code} ({r.reason}) from {host}:{port}."
                }
        except Exception as e:
            return {
                "success": False,
                "status_code": 0,
                "latency_ms": latency_ms,
                "message": f"REST API probe error: {e}"
            }

    return {
        "success": True,
        "status_code": 200,
        "latency_ms": latency_ms,
        "message": f"TCP Port {port} is OPEN ({latency_ms}ms)."
    }

@fw_router.put("/api/firewalls/{fw_id}")
async def update_firewall(fw_id: str, fw: FirewallConfig):
    fws = load_firewalls()
    target_idx = next((i for i, f in enumerate(fws) if f["id"] == fw_id), None)
    if target_idx is None:
        raise HTTPException(status_code=404, detail="Firewall not found")
    
    old_entry = fws[target_idx]
    vendor = (fw.vendor or old_entry.get("vendor", "fortinet")).lower()

    # Host / IP update: use new host if provided, otherwise preserve old
    new_host = (fw.host or "").strip() or old_entry.get("host", "")
    new_port = int(fw.port) if fw.port else old_entry.get("port", 443)

    # API token update: if user provided a new non-empty token, use it; otherwise keep existing token!
    new_token = (fw.api_token or "").strip()
    token_to_use = new_token if new_token else old_entry.get("api_token", "")

    # Username and password update
    new_user = (fw.username or "").strip()
    user_to_use = new_user if new_user else old_entry.get("username", "")

    new_pwd = (fw.password or "").strip()
    pwd_to_use = new_pwd if new_pwd else old_entry.get("password", "")

    resolved_name = (fw.name or "").strip()
    if not resolved_name:
        resolved_name = old_entry.get("name") or f"Firewall-{new_host}"

    updated_entry = {
        "id": fw_id,
        "vendor": vendor,
        "name": resolved_name,
        "location": fw.location or old_entry.get("location", "Datacenter"),
        "host": new_host,
        "port": new_port,
        "api_token": token_to_use,
        "username": user_to_use,
        "password": pwd_to_use,
        "vdom": fw.vdom or old_entry.get("vdom", "root"),
        "target_type": fw.target_type or old_entry.get("target_type", "gateway"),
        "verify_ssl": fw.verify_ssl,
        "trusted_hosts": fw.trusted_hosts if fw.trusted_hosts is not None else old_entry.get("trusted_hosts", []),
        "admin_users": fw.admin_users if fw.admin_users is not None else old_entry.get("admin_users", []),
        "local_admins": fw.local_admins if fw.local_admins is not None else old_entry.get("local_admins", []),
        "remote_admins": fw.remote_admins if fw.remote_admins is not None else old_entry.get("remote_admins", []),
        "api_users": fw.api_users if fw.api_users is not None else old_entry.get("api_users", [])
    }
    fws[target_idx] = updated_entry
    save_firewalls(fws)
    fleet.firewall_configs = fws
    try:
        notify_firewall_change(
            "updated",
            updated_entry["name"] or "Firewall",
            updated_entry["host"],
            f"Configuration updated for {updated_entry['name']} ({updated_entry['host']}:{updated_entry['port']}); Location: {updated_entry.get('location', 'Datacenter')}",
            fw_id=fw_id,
            vendor=updated_entry.get("vendor", "fortinet"),
            location=updated_entry.get("location", "Datacenter"),
        )
    except Exception:
        pass
    res = fleet.poll_single_firewall(updated_entry)
    fleet.live_data[fw_id] = res
    save_cached_telemetry(fleet.live_data)
    try:
        await ws_manager.broadcast(json.dumps({"type": "single_update", "firewall": res}))
    except Exception:
        pass
    return res

@fw_router.post("/api/firewalls/{fw_id}/sync")
async def sync_single_firewall(fw_id: str):
    """Polls, updates, and synchronizes only the specified FortiGate firewall on demand."""
    fws = load_firewalls()
    target = next((f for f in fws if f["id"] == fw_id), None)
    if not target:
        raise HTTPException(status_code=404, detail="Firewall not found")
    
    res = await asyncio.to_thread(fleet.poll_single_firewall, target)
    fleet.live_data[fw_id] = res
    save_cached_telemetry(fleet.live_data)
    try:
        await ws_manager.broadcast(json.dumps({"type": "single_update", "firewall": res}))
    except Exception:
        pass
    return res

@fw_router.post("/api/firewalls/{fw_id}/clear-threat-alert")
async def clear_threat_alert(fw_id: str):
    """Dismisses and clears the active threat alert for a specific firewall, restoring its normal state."""
    now_ts = int(time.time())
    clear_threat_flags_db(fw_id)
    fleet.cleared_threat_timestamps[fw_id] = now_ts

    # Remove all historical hits for this firewall from database
    threat_matcher.clear_hits_for_firewall(fw_id)
    clear_alert_prefix(f"threat_hit:{fw_id}:")
    fleet.processed_threat_event_ids[fw_id] = set()

    if fw_id in fleet.live_data:
        fw_data = fleet.live_data[fw_id]
        fw_data["has_threat_hit"] = False
        fw_data["threat_alert"] = None
        fw_data["recent_threat_hits"] = []
        fw_data["threat_hit_count"] = 0
        fw_data["threat_hit_ips"] = []

        # Restore operational status based on remaining metrics and down interfaces
        if fw_data.get("status") != "Down" and not fw_data.get("error"):
            cpu = float(fw_data.get("cpu", 0.0) or 0.0)
            mem = float(fw_data.get("memory", 0.0) or 0.0)
            has_down_if = fw_data.get("has_down_interface", False)
            if cpu >= 76 or mem >= 76 or has_down_if:
                fw_data["status"] = "Critical"
            elif cpu >= 66 or mem >= 66:
                fw_data["status"] = "Warning"
            else:
                fw_data["status"] = "Healthy"

        # Clear any "THREAT HIT: ..." prefix from device_status
        dev_stat = str(fw_data.get("device_status", ""))
        if dev_stat.startswith(("THREAT HIT:", "THREAT HITS")):
            ha_mode = fw_data.get("ha", {}).get("mode", "Standalone")
            if fw_data.get("has_down_interface"):
                down_names = ", ".join([d["interface_name"] for d in fw_data.get("down_interfaces_flagged", [])[:2]])
                fw_data["device_status"] = f"INTERFACE DOWN: {down_names} (10m Alert)"
            else:
                fw_data["device_status"] = f"HA {ha_mode} (Normal)"

        save_cached_telemetry(fleet.live_data)

        try:
            await ws_manager.broadcast(json.dumps({"type": "single_update", "firewall": fw_data}))
        except Exception:
            pass

        return {"status": "ok", "message": f"Threat alert cleared for {fw_data.get('name')}", "firewall": fw_data}

    return {"status": "ok", "message": "Alert cleared"}

@fw_router.post("/api/firewalls/{fw_id}/clear-interface-alert")
async def clear_interface_alert(fw_id: str):
    """Dismisses active interface down notifications for a specific firewall."""
    keys_to_del = [k for k, ev in fleet.interface_down_events.items() if ev.get("fw_id") == fw_id]
    for k in keys_to_del:
        fleet.interface_down_events.pop(k, None)
    clear_alert_prefix(f"if_down:{fw_id}:")
    if fw_id in fleet.live_data:
        fw_data = fleet.live_data[fw_id]
        fw_data["down_interfaces_flagged"] = []
        fw_data["has_down_interface"] = False
        if not fw_data.get("has_threat_hit") and fw_data.get("status") != "Down":
            cpu = float(fw_data.get("cpu", 0.0) or 0.0)
            mem = float(fw_data.get("memory", 0.0) or 0.0)
            fw_data["status"] = "Critical" if (cpu >= 76 or mem >= 76) else ("Warning" if (cpu >= 66 or mem >= 66) else "Healthy")
            ha_mode = fw_data.get("ha", {}).get("mode", "Standalone")
            fw_data["device_status"] = f"HA {ha_mode} (Normal)"
        save_cached_telemetry(fleet.live_data)
        try:
            await ws_manager.broadcast(json.dumps({"type": "single_update", "firewall": fw_data}))
        except Exception:
            pass
        return {"status": "ok", "message": f"Interface alerts dismissed for {fw_data.get('name')}", "firewall": fw_data}
    return {"status": "ok", "message": "Alert dismissed"}

@fw_router.post("/api/firewalls/{fw_id}/clear-security-flags")
async def clear_security_flags(fw_id: str):
    """Dismisses and clears active admin security audit flags for a specific firewall."""
    now_ts = int(time.time())
    clear_security_flags_db(fw_id)
    fleet.cleared_security_timestamps[fw_id] = now_ts
    fleet.admin_security_flags[fw_id] = []
    clear_alert_prefix(f"untrusted_admin:{fw_id}:")
    if fw_id in fleet.live_data:
        fw_data = fleet.live_data[fw_id]
        fw_data["has_admin_security_flag"] = False
        fw_data["admin_security_flags"] = []
        fw_data["untrusted_admin_count"] = 0
        save_cached_telemetry(fleet.live_data)
        try:
            await ws_manager.broadcast(json.dumps({"type": "single_update", "firewall": fw_data}))
        except Exception:
            pass
        return {"status": "ok", "message": f"Admin security audit flags cleared for {fw_data.get('name')}", "firewall": fw_data}
    return {"status": "ok", "message": "Security flags cleared"}

@fw_router.delete("/api/firewalls/{fw_id}")
async def delete_firewall(fw_id: str):
    fws = load_firewalls()
    deleted_target = next((f for f in fws if f["id"] == fw_id), None)
    filtered = [f for f in fws if f["id"] != fw_id]
    if len(filtered) == len(fws):
        raise HTTPException(status_code=404, detail="Firewall not found")
    save_firewalls(filtered)
    fleet.firewall_configs = filtered
    delete_firewall_interface_states(fw_id)
    if fw_id in fleet.live_data:
        del fleet.live_data[fw_id]
        save_cached_telemetry(fleet.live_data)
    if deleted_target:
        try:
            notify_firewall_change(
                "deleted",
                deleted_target.get("name", fw_id),
                deleted_target.get("host", ""),
                f"- Removed firewall {deleted_target.get('name', fw_id)} ({deleted_target.get('host', '')}) from monitor fleet",
                fw_id=fw_id,
                vendor=deleted_target.get("vendor", "fortinet"),
                location=deleted_target.get("location", "Datacenter"),
            )
        except Exception:
            pass
    return {"message": f"Firewall {fw_id} deleted successfully"}

@fw_router.post("/api/firewalls/{fw_id}/reboot")
async def reboot_firewall(fw_id: str):
    fws = load_firewalls()
    target = next((f for f in fws if f["id"] == fw_id), None)
    if not target or not target.get("host") or not target.get("api_token"):
        raise HTTPException(status_code=400, detail="Firewall not configured with valid host and token")
    
    headers = {"Authorization": f"Bearer {target['api_token']}", "Content-Type": "application/json"}
    url = f"https://{target['host']}:{target['port']}/api/v2/monitor/system/reboot"
    try:
        r = requests.post(url, headers=headers, json={"payload": {"reason": "Reboot triggered via Firewall Monitor"}}, verify=target.get("verify_ssl", False), timeout=5.0)
        if r.status_code in [200, 204]:
            return {"message": f"Reboot command sent to {target['name']}"}
        else:
            raise HTTPException(status_code=r.status_code, detail=f"FortiOS API Error: {r.text[:180]}")
    except Exception as e:
        raise HTTPException(status_code=500, detail=str(e))

class QuarantineRequest(BaseModel):
    ip: str
    expiry_seconds: int = 86400

@fw_router.post("/api/firewalls/{fw_id}/quarantine")
async def quarantine_ip_on_firewall(fw_id: str, req: QuarantineRequest):
    fws = load_firewalls()
    target = next((f for f in fws if f["id"] == fw_id), None)
    if not target or not target.get("host") or not target.get("api_token"):
        raise HTTPException(status_code=400, detail="Firewall not configured")
    
    headers = {"Authorization": f"Bearer {target['api_token']}", "Content-Type": "application/json"}
    url = f"https://{target['host']}:{target['port']}/api/v2/monitor/firewall/quarantine/quarantined-ip"
    try:
        r = requests.post(url, headers=headers, json={"ip": req.ip, "expiry": req.expiry_seconds}, params={"vdom": target.get("vdom", "root")}, verify=target.get("verify_ssl", False), timeout=5.0)
        if r.status_code in [200, 201]:
            fleet.poll_single_firewall(target)
            return {"message": f"IP {req.ip} quarantined on {target['name']}"}
        else:
            raise HTTPException(status_code=r.status_code, detail=r.text[:180])
    except Exception as e:
        raise HTTPException(status_code=500, detail=str(e))

@fw_router.delete("/api/firewalls/{fw_id}/quarantine/{ip}")
async def unquarantine_ip_on_firewall(fw_id: str, ip: str):
    fws = load_firewalls()
    target = next((f for f in fws if f["id"] == fw_id), None)
    if not target or not target.get("host") or not target.get("api_token"):
        raise HTTPException(status_code=400, detail="Firewall not configured")
    
    headers = {"Authorization": f"Bearer {target['api_token']}"}
    url = f"https://{target['host']}:{target['port']}/api/v2/monitor/firewall/quarantine/quarantined-ip"
    try:
        r = requests.delete(url, headers=headers, params={"vdom": target.get("vdom", "root"), "ip": ip}, verify=target.get("verify_ssl", False), timeout=5.0)
        if r.status_code in [200, 204]:
            fleet.poll_single_firewall(target)
            return {"message": f"IP {ip} unquarantined from {target['name']}"}
        else:
            raise HTTPException(status_code=r.status_code, detail=r.text[:180])
    except Exception as e:
        raise HTTPException(status_code=500, detail=str(e))

# ==========================================
# BACKUP API ENDPOINTS
# ==========================================

@fw_router.get("/api/backups/config")
async def get_backup_config():
    cfg = load_backup_config()
    index = load_backup_index()
    cfg["total_backups"] = len([b for b in index if b.get("status") == "Success"])
    return cfg

@fw_router.post("/api/backups/config")
async def update_backup_config(req: BackupScheduleConfig):
    cfg = load_backup_config()
    cfg["enabled"] = req.enabled
    cfg["daily_time"] = req.daily_time
    cfg["retention_days"] = req.retention_days
    save_backup_config(cfg)
    return {"message": "Backup configuration updated successfully", "config": cfg}

@fw_router.get("/api/backups")
async def list_backups():
    return load_backup_index()

@fw_router.post("/api/backups/trigger-all")
async def trigger_backup_all():
    fws = load_firewalls()
    if not fws:
        return {"message": "No firewalls configured to backup", "results": []}
    results = []
    for fw in fws:
        res = perform_firewall_backup(fw, scope="global", backup_type="Manual")
        results.append(res)
    return {"message": f"Backup completed for {len(results)} firewall(s)", "results": results}

class BulkBackupsRequest(BaseModel):
    backup_ids: List[str]

@fw_router.post("/api/backups/bulk-delete")
async def bulk_delete_backups(req: BulkBackupsRequest):
    index = load_backup_index()
    to_delete_set = set(req.backup_ids)
    deleted_count = 0
    remaining = []
    for item in index:
        if item.get("id") in to_delete_set:
            deleted_count += 1
            if item.get("filepath") and os.path.exists(item["filepath"]):
                try:
                    os.remove(item["filepath"])
                except Exception:
                    pass
        else:
            remaining.append(item)
    save_backup_index(remaining)
    return {"message": f"Deleted {deleted_count} backup archive(s)", "deleted_count": deleted_count}

@fw_router.post("/api/backups/bulk-download")
async def bulk_download_backups(req: BulkBackupsRequest):
    index = load_backup_index()
    to_download = [b for b in index if b.get("id") in req.backup_ids]
    if not to_download:
        raise HTTPException(status_code=400, detail="No valid backup records found for download")
    
    zip_buffer = io.BytesIO()
    with zipfile.ZipFile(zip_buffer, "w", zipfile.ZIP_DEFLATED) as zf:
        for item in to_download:
            filepath = item.get("filepath", "")
            filename = item.get("filename") or os.path.basename(filepath)
            if filepath and os.path.exists(filepath):
                zf.write(filepath, arcname=filename)
    
    zip_buffer.seek(0)
    bundle_name = f"firewall_backups_bundle_{datetime.now().strftime('%Y%m%d_%H%M%S')}.zip"
    return StreamingResponse(
        zip_buffer,
        media_type="application/zip",
        headers={"Content-Disposition": f'attachment; filename="{bundle_name}"'}
    )

@fw_router.post("/api/backups/{fw_id}")
async def trigger_backup_single(fw_id: str):
    fws = load_firewalls()
    target = next((f for f in fws if f["id"] == fw_id), None)
    if not target:
        raise HTTPException(status_code=404, detail="Firewall not found")
    res = perform_firewall_backup(target, scope="global", backup_type="Manual")
    if res.get("status") == "Failed":
        raise HTTPException(status_code=500, detail=res.get("error", "Backup failed"))
    return res

@fw_router.get("/api/backups/download/{backup_id}")
async def download_backup_file(backup_id: str):
    index = load_backup_index()
    item = next((b for b in index if b["id"] == backup_id), None)
    if not item or not item.get("filepath") or not os.path.exists(item["filepath"]):
        raise HTTPException(status_code=404, detail="Backup configuration file not found on disk")
    return FileResponse(
        path=item["filepath"],
        filename=item["filename"],
        media_type="application/octet-stream"
    )

@fw_router.delete("/api/backups/{backup_id}")
async def delete_backup(backup_id: str):
    index = load_backup_index()
    item = next((b for b in index if b["id"] == backup_id), None)
    if not item:
        raise HTTPException(status_code=404, detail="Backup record not found")
    if item.get("filepath") and os.path.exists(item["filepath"]):
        try:
            os.remove(item["filepath"])
        except Exception:
            pass
    remaining = [b for b in index if b["id"] != backup_id]
    save_backup_index(remaining)
    return {"message": "Backup deleted successfully"}

# ==========================================
# EMAIL NOTIFICATIONS API ENDPOINTS
# ==========================================

class EmailSettingsPayload(BaseModel):
    enabled: bool = False
    provider: str = "custom" # "gmail" | "outlook" | "custom"
    smtp_server: str = ""
    smtp_port: int = 587
    use_tls: bool = True
    use_ssl: bool = False
    username: str = ""
    password: str = ""
    sender_email: str = "alerts@firewallmonitor.local"
    sender_name: str = "Firewall Fleet Monitor"
    recipient_emails: List[str] = []
    cooldown_minutes: int = 10
    notify_on_down: bool = True
    notify_on_interface_down: bool = True
    notify_on_admin_down: bool = True
    notify_on_high_resources: bool = True
    notify_on_config_change: bool = True
    notify_on_threat_hit: bool = True

@fw_router.get("/api/email/config")
async def get_email_settings():
    return get_masked_config()

@fw_router.post("/api/email/config")
async def update_email_settings(cfg: EmailSettingsPayload):
    success = save_email_config(cfg.model_dump())
    if not success:
        raise HTTPException(status_code=500, detail="Failed to save email alert settings.")
    return {"status": "ok", "message": "Email alert settings updated successfully.", "config": get_masked_config()}

@fw_router.post("/api/email/test")
async def test_email_settings(cfg: EmailSettingsPayload):
    config_dict = cfg.model_dump()
    if config_dict.get("password") == "********":
        stored = load_email_config()
        config_dict["password"] = stored.get("password", "")
    res = await asyncio.to_thread(send_test_email, config_dict)
    if not res.get("success"):
        raise HTTPException(status_code=400, detail=res.get("error", "SMTP delivery failed"))
    return res

@fw_router.get("/api/checklist/config")
async def get_checklist_settings():
    return load_checklist_config()

@fw_router.post("/api/checklist/config")
async def update_checklist_settings(cfg: ChecklistScheduleConfig):
    success = save_checklist_config(cfg.model_dump())
    if not success:
        raise HTTPException(status_code=500, detail="Failed to save checklist settings.")
    return {"status": "ok", "message": "Checklist schedule updated successfully.", "config": load_checklist_config()}

@fw_router.get("/api/checklist/preview")
async def preview_checklist():
    return await asyncio.to_thread(get_compiled_fleet_data)

@fw_router.get("/api/checklist/download")
async def download_checklist_xlsx():
    data = await asyncio.to_thread(get_compiled_fleet_data)
    xlsx_bytes = await asyncio.to_thread(generate_checklist_xlsx, data)
    filename = f"Firewall_Fleet_Daily_Checklist_{data['date_slug']}.xlsx"
    return Response(
        content=xlsx_bytes,
        media_type="application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",
        headers={
            "Content-Disposition": f'attachment; filename="{filename}"',
            "Access-Control-Expose-Headers": "Content-Disposition"
        }
    )

@fw_router.post("/api/checklist/send-now")
async def send_checklist_now(payload: Optional[Dict[str, Any]] = None):
    recipients = payload.get("recipients") if payload else None
    data = get_compiled_fleet_data()
    res = await asyncio.to_thread(send_daily_checklist_report, data, recipients)
    if not res.get("success"):
        raise HTTPException(status_code=400, detail=res.get("error", "Failed to dispatch email."))
    return res


@fw_router.get("/api/vendors")
async def get_vendors_config():
    return load_vendor_config()


@fw_router.post("/api/vendors")
async def update_vendors_config(cfg: Dict[str, bool]):
    current = load_vendor_config()
    for k in ("fortinet", "paloalto", "checkpoint"):
        if k in cfg:
            current[k] = bool(cfg[k])
    save_vendor_config(current)
    return {"status": "ok", "vendors": current}


@fw_router.get("/api/firewalls/{fw_id}/metrics")
async def get_firewall_metrics_history(
    fw_id: str,
    window_seconds: int = 86400,
    start_ts: Optional[int] = None,
    end_ts: Optional[int] = None,
):
    return await asyncio.to_thread(query_firewall_metrics, fw_id, window_seconds, start_ts, end_ts)
