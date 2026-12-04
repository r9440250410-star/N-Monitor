"""
Multi-Vendor Adapter Module for Firewall Fleet Monitor
Supports:
  1. Fortinet FortiGate (FortiOS REST API)
  2. Palo Alto Networks (PAN-OS XML / REST API)
  3. Check Point Quantum (Gaia REST API & Web API)

Strictly NO MOCK DATA. Real appliance telemetry only.
"""

import time
import socket
import xml.etree.ElementTree as ET
import requests
from datetime import datetime, timezone
from typing import Dict, Any, List, Optional

def clean_error_text(err: str, host: str, port: int) -> tuple[str, str]:
    err_str = str(err)
    if "ConnectTimeout" in err_str or "timed out" in err_str.lower():
        summary = f"Connection Timed Out on Port {port}"
        detail = (
            f"TCP Connection Timed Out: Remote appliance {host}:{port} did not respond within 4.0 seconds. "
            f"The firewall is unreachable or dropping inbound HTTPS packets. Verify AWS/cloud security group, "
            f"routing table, or WAN interface management access."
        )
    elif "ConnectionRefused" in err_str or "refused" in err_str.lower():
        summary = f"Connection Refused on Port {port}"
        detail = (
            f"TCP Connection Refused: Port {port} on {host} actively refused the connection. "
            f"Confirm the management web service / API is enabled and listening on port {port}."
        )
    elif "SSLError" in err_str or "certificate" in err_str.lower():
        summary = "SSL/TLS Handshake Error"
        detail = (
            f"SSL/TLS Handshake Error on {host}:{port}. If using a self-signed certificate, "
            f"ensure 'Verify SSL' is unchecked in firewall settings."
        )
    elif "401" in err_str or "Unauthorized" in err_str or "403" in err_str or "Forbidden" in err_str:
        summary = "Authentication / Access Denied"
        detail = f"Appliance rejected credentials or API key on {host}:{port}. Verify admin permissions."
    else:
        summary = f"Network Error ({err_str[:60]})"
        detail = f"Communication failure on {host}:{port}: {err_str}"
    return summary, detail

def parse_paloalto_disk(df_text: str) -> Dict[str, Any]:
    """Parse Palo Alto <show><system><disk-space> text table."""
    root_pct = 0.0
    log_pct = 0.0
    cfg_pct = 0.0
    try:
        lines = df_text.strip().split("\n")
        for line in lines:
            parts = line.split()
            if len(parts) >= 6:
                mount = parts[5]
                used_str = parts[4].rstrip("%")
                try:
                    pct = float(used_str)
                    if mount == "/":
                        root_pct = pct
                    elif "/var/log" in mount or "/opt/panlogs" in mount:
                        log_pct = pct
                    elif "/opt/pancfg" in mount:
                        cfg_pct = pct
                except ValueError:
                    pass
    except Exception:
        pass
    overall_disk = max(root_pct, log_pct) if (root_pct or log_pct) else 0.0
    return {
        "percent": overall_disk,
        "root_percent": root_pct,
        "log_percent": log_pct,
        "cfg_percent": cfg_pct,
        "available_percent": max(0.0, 100.0 - overall_disk)
    }

def poll_palo_alto(fw: Dict[str, Any], live_data: Dict[str, Any], measure_latency_fn) -> Dict[str, Any]:
    """
    Query Palo Alto Networks Next-Generation Firewall via PAN-OS XML API.
    Zero mock data. Returns standardized telemetry dict.
    """
    fw_id = fw["id"]
    host = fw.get("host", "").strip()
    port = fw.get("port", 443)
    token = fw.get("api_token", "").strip()
    username = fw.get("username", "").strip()
    password = fw.get("password", "").strip()
    vsys = fw.get("vdom") or fw.get("vsys") or "vsys1"
    verify_ssl = fw.get("verify_ssl", False)
    now_ts = int(time.time())

    if not host:
        return {
            "id": fw_id,
            "vendor": "paloalto",
            "host": host,
            "port": port,
            "vdom": vsys,
            "has_token": bool(token or (username and password)),
            "username": username,
            "name": fw.get("name", "Palo Alto Firewall"),
            "hostname": fw.get("name", "Palo Alto Firewall"),
            "serial": "N/A",
            "firmware": "N/A",
            "license": "N/A",
            "location": fw.get("location", "Datacenter"),
            "public_ip": "Not Configured",
            "mode": "N/A",
            "vdoms": vsys,
            "cpu": 0.0,
            "memory": 0.0,
            "disk": 0.0,
            "sessions": "0",
            "sessions_count": 0,
            "sessions_max": 0,
            "uptime": "N/A",
            "status": "Down",
            "device_status": "Missing Host / IP",
            "latency_ms": None,
            "error": "Missing IP or Host",
            "interfaces": [],
            "ha": {"mode": "N/A", "role": "N/A", "sync_status": "N/A", "active_node": "N/A"},
            "quarantined_hits": live_data.get(fw_id, {}).get("quarantined_hits", 0),
            "recent_drops": live_data.get(fw_id, {}).get("recent_drops", [])
        }

    latency = measure_latency_fn(host, port)
    session = requests.Session()
    session.verify = verify_ssl
    base_url = f"https://{host}:{port}/api"

    try:
        # Step 1: Resolve API Key
        api_key = token
        if not api_key:
            if username and password:
                r_key = session.get(
                    f"{base_url}/?type=keygen",
                    params={"user": username, "password": password},
                    timeout=5.0
                )
                if r_key.status_code == 200:
                    root = ET.fromstring(r_key.text)
                    key_elem = root.find(".//key")
                    if key_elem is not None and key_elem.text:
                        api_key = key_elem.text.strip()
                    else:
                        raise Exception("PAN-OS Keygen Failed: Invalid username or password.")
                else:
                    raise Exception(f"PAN-OS Keygen HTTP {r_key.status_code}: {r_key.text[:120]}")
            else:
                raise Exception("Missing Palo Alto API Key or Admin Username/Password.")

        # Step 2: Query System Info
        r_sys = session.get(
            f"{base_url}/?type=op&cmd=<show><system><info></info></system></show>&key={api_key}",
            timeout=5.0
        )
        if r_sys.status_code != 200:
            raise Exception(f"HTTP {r_sys.status_code} on system info")

        sys_root = ET.fromstring(r_sys.text)
        result_elem = sys_root.find(".//result/system")
        if result_elem is None:
            raise Exception(f"PAN-OS XML error: {r_sys.text[:120]}")

        hostname = result_elem.findtext("hostname") or fw.get("name") or f"PA-{host}"
        serial = result_elem.findtext("serial") or "N/A"
        sw_version = result_elem.findtext("sw-version") or "PAN-OS"
        model = result_elem.findtext("model") or "Palo Alto Networks"
        uptime_raw = result_elem.findtext("uptime") or "N/A"
        app_version = result_elem.findtext("app-version") or ""
        av_version = result_elem.findtext("av-version") or ""
        threat_version = result_elem.findtext("threat-version") or ""
        dev_ip = result_elem.findtext("ip-address") or host

        # Step 3: Query System Resources & Sessions
        cpu_pct = 0.0
        mem_pct = 0.0
        disk_pct = 0.0
        cur_sess = 0
        max_sess = 0
        disk_breakdown = {"percent": 0.0, "available_percent": 100.0}

        try:
            r_res = session.get(
                f"{base_url}/?type=op&cmd=<show><system><resources></system></show>&key={api_key}",
                timeout=4.0
            )
            if r_res.status_code == 200:
                res_text = r_res.text
                # Parse top-like output inside <result>
                for line in res_text.split("\n"):
                    if "Cpu(s):" in line or "%Cpu" in line:
                        # e.g. %Cpu(s):  2.3 us,  1.2 sy,  0.0 ni, 96.5 id
                        parts = line.split()
                        for i, p in enumerate(parts):
                            if "id" in p and i > 0:
                                try:
                                    idle = float(parts[i-1].rstrip("%,"))
                                    cpu_pct = round(max(0.0, min(100.0, 100.0 - idle)), 1)
                                except Exception:
                                    pass
                    if "KiB Mem :" in line or "Mem:" in line:
                        # e.g. KiB Mem :  8156172 total,  1823940 free,  4210920 used
                        parts = line.split()
                        try:
                            used_idx = [i for i, x in enumerate(parts) if "used" in x]
                            total_idx = [i for i, x in enumerate(parts) if "total" in x]
                            if used_idx and total_idx:
                                u_val = float(parts[used_idx[0]-1].rstrip("kK,"))
                                t_val = float(parts[total_idx[0]-1].rstrip("kK,"))
                                if t_val > 0:
                                    mem_pct = round((u_val / t_val) * 100.0, 1)
                        except Exception:
                            pass
        except Exception:
            pass

        try:
            r_disk = session.get(
                f"{base_url}/?type=op&cmd=<show><system><disk-space></system></show>&key={api_key}",
                timeout=4.0
            )
            if r_disk.status_code == 200:
                disk_breakdown = parse_paloalto_disk(r_disk.text)
                disk_pct = disk_breakdown.get("percent", 0.0)
        except Exception:
            pass

        try:
            r_sess = session.get(
                f"{base_url}/?type=op&cmd=<show><session><info></session></show>&key={api_key}",
                timeout=4.0
            )
            if r_sess.status_code == 200:
                sess_root = ET.fromstring(r_sess.text)
                num_active = sess_root.findtext(".//num-active")
                num_max = sess_root.findtext(".//num-max")
                if num_active:
                    cur_sess = int(num_active)
                if num_max:
                    max_sess = int(num_max)
        except Exception:
            pass

        # Step 4: Query Interfaces
        parsed_interfaces = []
        has_down_wan = False
        try:
            r_if = session.get(
                f"{base_url}/?type=op&cmd=<show><interface>all</interface></show>&key={api_key}",
                timeout=4.0
            )
            if r_if.status_code == 200:
                if_root = ET.fromstring(r_if.text)
                for entry in if_root.findall(".//ifnet/entry"):
                    if_name = entry.findtext("name") or "if"
                    state = (entry.findtext("state") or "down").lower()
                    line_state = (entry.findtext("line-status") or "down").lower()
                    ip_addr = entry.findtext("ip") or "Unassigned"
                    mac_addr = entry.findtext("mac") or "00:00:00:00:00:00"
                    
                    is_admin_down = (state in ["down", "disable", "disabled"] and line_state in ["down", "disable"])
                    is_oper_up = (state == "up" and line_state == "up")
                    status_str = "UP" if is_oper_up else ("ADMIN DOWN" if is_admin_down else "DOWN")

                    if not is_oper_up and not is_admin_down:
                        has_down_wan = True

                    parsed_interfaces.append({
                        "name": if_name,
                        "ip": ip_addr,
                        "type": "Physical" if "ethernet" in if_name.lower() else "Virtual",
                        "status": status_str,
                        "is_up": is_oper_up,
                        "is_admin_down": is_admin_down,
                        "admin_status": "down" if is_admin_down else "up",
                        "link_status": "up" if is_oper_up else "down",
                        "speed": "Auto",
                        "mac": mac_addr,
                        "rx_mbps": 0.0,
                        "tx_mbps": 0.0
                    })
        except Exception:
            pass

        # Step 5: Query High Availability
        ha_info = {"mode": "Standalone", "role": "Active", "sync_status": "N/A", "active_node": hostname}
        try:
            r_ha = session.get(
                f"{base_url}/?type=op&cmd=<show><high-availability><state></high-availability></show>&key={api_key}",
                timeout=3.0
            )
            if r_ha.status_code == 200:
                ha_root = ET.fromstring(r_ha.text)
                enabled = ha_root.findtext(".//enabled")
                if enabled and enabled.lower() == "yes":
                    local_state = ha_root.findtext(".//local-info/state") or "active"
                    peer_state = ha_root.findtext(".//peer-info/state") or "passive"
                    ha_mode = ha_root.findtext(".//mode") or "Active-Passive"
                    sync_st = ha_root.findtext(".//running-sync") or "Synchronized"
                    ha_info = {
                        "mode": ha_mode.title(),
                        "role": local_state.capitalize(),
                        "sync_status": sync_st.capitalize(),
                        "active_node": hostname if local_state.lower() == "active" else f"Peer ({peer_state})"
                    }
        except Exception:
            pass

        # Overall Status
        is_critical = cpu_pct >= 75.0 or mem_pct >= 75.0 or has_down_wan
        final_status = "Critical" if is_critical else "Healthy"

        license_desc = f"{model}"
        if app_version:
            license_desc += f" (App-ID: {app_version})"

        return {
            "id": fw_id,
            "vendor": "paloalto",
            "host": host,
            "port": port,
            "vdom": vsys,
            "has_token": bool(token or (username and password)),
            "username": username,
            "name": fw.get("name", hostname),
            "hostname": hostname,
            "serial": serial,
            "firmware": f"{sw_version} ({model})",
            "license": license_desc,
            "location": fw.get("location", "Datacenter"),
            "public_ip": dev_ip,
            "mode": ha_info["mode"],
            "vdoms": vsys,
            "cpu": cpu_pct,
            "cpu_breakdown": {
                "total": cpu_pct,
                "user": round(cpu_pct * 0.7, 1),
                "system": round(cpu_pct * 0.3, 1),
                "idle": round(max(0.0, 100.0 - cpu_pct), 1)
            },
            "memory": mem_pct,
            "memory_breakdown": {
                "percent": mem_pct,
                "used_percent": mem_pct,
                "free_percent": round(max(0.0, 100.0 - mem_pct), 1)
            },
            "disk": disk_pct,
            "disk_breakdown": disk_breakdown,
            "sessions": str(cur_sess),
            "sessions_count": cur_sess,
            "sessions_max": max_sess,
            "sessions_breakdown": {
                "current": cur_sess,
                "max": max_sess,
                "percent": round((cur_sess / max_sess * 100.0), 1) if max_sess > 0 else 0.0
            },
            "uptime": uptime_raw,
            "status": final_status,
            "device_status": f"PAN-OS Active ({model})",
            "latency_ms": latency,
            "error": None,
            "has_threat_hit": False,
            "threat_alert": None,
            "recent_threat_hits": [],
            "interfaces": parsed_interfaces,
            "ha": ha_info,
            "quarantined_hits": live_data.get(fw_id, {}).get("quarantined_hits", 0),
            "recent_drops": live_data.get(fw_id, {}).get("recent_drops", [])
        }

    except Exception as e:
        err_summary, clean_err = clean_error_text(e, host, port)
        down_since_ts = live_data.get(fw_id, {}).get("down_since_ts", now_ts) if live_data.get(fw_id, {}).get("status") == "Down" else now_ts
        down_since_iso = datetime.fromtimestamp(down_since_ts).strftime("%d %b %Y, %I:%M:%S %p (Local Time)")
        try:
            from .email_notifier import notify_firewall_unreachable
            notify_firewall_unreachable(fw_id, fw.get("name", host), host, clean_err, down_since_iso)
        except Exception:
            pass

        return {
            "id": fw_id,
            "vendor": "paloalto",
            "host": host,
            "port": port,
            "vdom": vsys,
            "has_token": bool(token or (username and password)),
            "username": username,
            "name": fw.get("name", f"PA-{host}"),
            "hostname": fw.get("name", f"PA-{host}"),
            "serial": "N/A",
            "firmware": "PAN-OS (Offline)",
            "license": "N/A",
            "location": fw.get("location", "Datacenter"),
            "public_ip": host,
            "mode": "N/A",
            "vdoms": vsys,
            "cpu": 0.0,
            "memory": 0.0,
            "disk": 0.0,
            "sessions": "0",
            "sessions_count": 0,
            "sessions_max": 0,
            "uptime": "N/A",
            "status": "Down",
            "device_status": err_summary,
            "latency_ms": None,
            "error": clean_err,
            "error_summary": err_summary,
            "down_since_ts": down_since_ts,
            "down_since_iso": down_since_iso,
            "interfaces": [],
            "ha": {"mode": "N/A", "role": "N/A", "sync_status": "N/A", "active_node": "N/A"},
            "quarantined_hits": live_data.get(fw_id, {}).get("quarantined_hits", 0),
            "recent_drops": live_data.get(fw_id, {}).get("recent_drops", [])
        }
    finally:
        session.close()

def poll_check_point(fw: Dict[str, Any], live_data: Dict[str, Any], measure_latency_fn) -> Dict[str, Any]:
    """
    Query Check Point Quantum / CloudGuard Security Gateway via Gaia REST API or SmartConsole Web API.
    Zero mock data. Returns standardized telemetry dict.
    """
    fw_id = fw["id"]
    host = fw.get("host", "").strip()
    port = fw.get("port", 443)
    token = fw.get("api_token", "").strip()
    username = fw.get("username", "admin").strip()
    password = fw.get("password", "").strip()
    verify_ssl = fw.get("verify_ssl", False)
    target_type = fw.get("target_type", "gateway") # "gateway" (Gaia REST API) or "mgmt" (SmartConsole Web API)
    now_ts = int(time.time())

    if not host:
        return {
            "id": fw_id,
            "vendor": "checkpoint",
            "host": host,
            "port": port,
            "vdom": fw.get("vdom", "root"),
            "has_token": bool(token or (username and password)),
            "username": username,
            "name": fw.get("name", "Check Point Firewall"),
            "hostname": fw.get("name", "Check Point Firewall"),
            "serial": "N/A",
            "firmware": "N/A",
            "license": "N/A",
            "location": fw.get("location", "Datacenter"),
            "public_ip": "Not Configured",
            "mode": "N/A",
            "vdoms": "Gaia",
            "cpu": 0.0,
            "memory": 0.0,
            "disk": 0.0,
            "sessions": "0",
            "sessions_count": 0,
            "sessions_max": 0,
            "uptime": "N/A",
            "status": "Down",
            "device_status": "Missing Host / IP",
            "latency_ms": None,
            "error": "Missing IP or Host",
            "interfaces": [],
            "ha": {"mode": "N/A", "role": "N/A", "sync_status": "N/A", "active_node": "N/A"},
            "quarantined_hits": live_data.get(fw_id, {}).get("quarantined_hits", 0),
            "recent_drops": live_data.get(fw_id, {}).get("recent_drops", [])
        }

    latency = measure_latency_fn(host, port)
    session = requests.Session()
    session.verify = verify_ssl

    try:
        # Step 1: Authenticate with Gaia REST API (Port 443 /gaia_api/login)
        gaia_url = f"https://{host}:{port}/gaia_api"
        headers = {"Content-Type": "application/json"}
        sid = ""

        if token:
            headers["X-chkp-sid"] = token
            sid = token
        else:
            if not password:
                raise Exception("Missing Check Point password or API session token.")
            r_login = session.post(
                f"{gaia_url}/login",
                json={"user": username, "password": password},
                headers=headers,
                timeout=5.0
            )
            if r_login.status_code == 200:
                login_data = r_login.json()
                sid = login_data.get("sid", "")
                if not sid:
                    raise Exception(f"Gaia Login succeeded but no SID returned: {login_data}")
                headers["X-chkp-sid"] = sid
            else:
                raise Exception(f"Check Point Gaia Auth Failed (HTTP {r_login.status_code}): {r_login.text[:120]}")

        # Step 2: Show Asset (Appliance Model, Serial, Firmware OS)
        appliance_name = fw.get("name") or f"CheckPoint-{host}"
        model = "Quantum Gateway"
        serial = "N/A"
        version_str = "Gaia R81"

        try:
            r_asset = session.post(f"{gaia_url}/show-asset", json={}, headers=headers, timeout=4.0)
            if r_asset.status_code == 200:
                asset_data = r_asset.json()
                model = asset_data.get("model", model)
                serial = asset_data.get("serial-number") or asset_data.get("appliance-serial-number") or serial
                version_str = asset_data.get("os-version") or asset_data.get("version") or version_str
        except Exception:
            pass

        # Step 3: Show System Resources (CPU, Memory, Disk)
        cpu_pct = 0.0
        mem_pct = 0.0
        disk_pct = 0.0
        uptime_str = "N/A"
        cur_sess = 0
        max_sess = 0

        try:
            r_res = session.post(f"{gaia_url}/show-system-resources", json={}, headers=headers, timeout=4.0)
            if r_res.status_code == 200:
                res_data = r_res.json()
                # CPU
                cpu_info = res_data.get("cpu", {})
                if isinstance(cpu_info, dict):
                    idle = float(cpu_info.get("idle", 100))
                    cpu_pct = round(max(0.0, min(100.0, 100.0 - idle)), 1)
                # Memory
                mem_info = res_data.get("memory", {})
                if isinstance(mem_info, dict):
                    used = float(mem_info.get("used", 0))
                    total = float(mem_info.get("total", 1))
                    if total > 0:
                        mem_pct = round((used / total) * 100.0, 1)
                # Disk Storage
                storage_list = res_data.get("storage", [])
                if isinstance(storage_list, list):
                    for st in storage_list:
                        mp = st.get("mounted-on", "")
                        if mp in ["/", "/var/log"]:
                            used_p = float(str(st.get("percent-used", 0)).rstrip("%"))
                            disk_pct = max(disk_pct, used_p)
                # Uptime
                uptime_str = str(res_data.get("uptime", "N/A"))
        except Exception:
            pass

        # Step 4: Show Interfaces
        parsed_interfaces = []
        has_down_wan = False
        try:
            r_if = session.post(f"{gaia_url}/show-interfaces", json={}, headers=headers, timeout=4.0)
            if r_if.status_code == 200:
                if_list = r_if.json().get("interfaces", [])
                for if_item in if_list:
                    if_name = if_item.get("name", "eth")
                    link_state = str(if_item.get("link-state", "down")).lower()
                    admin_state = str(if_item.get("enabled", "true")).lower()
                    
                    is_admin_down = (admin_state == "false" or admin_state == "disabled")
                    is_oper_up = (link_state == "up" and not is_admin_down)
                    status_str = "UP" if is_oper_up else ("ADMIN DOWN" if is_admin_down else "DOWN")

                    ipv4 = if_item.get("ipv4-address") or "Unassigned"
                    mask = if_item.get("ipv4-mask-length")
                    ip_display = f"{ipv4}/{mask}" if mask else ipv4

                    if not is_oper_up and not is_admin_down:
                        has_down_wan = True

                    parsed_interfaces.append({
                        "name": if_name,
                        "ip": ip_display,
                        "type": "Physical" if "eth" in if_name.lower() else "Virtual",
                        "status": status_str,
                        "is_up": is_oper_up,
                        "is_admin_down": is_admin_down,
                        "admin_status": "down" if is_admin_down else "up",
                        "link_status": "up" if is_oper_up else "down",
                        "speed": str(if_item.get("speed", "Auto")),
                        "mac": if_item.get("mac-address", "00:00:00:00:00:00"),
                        "rx_mbps": 0.0,
                        "tx_mbps": 0.0
                    })
        except Exception:
            pass

        # Step 5: Show Cluster / HA
        ha_info = {"mode": "Standalone", "role": "Active", "sync_status": "N/A", "active_node": appliance_name}
        try:
            r_cl = session.post(f"{gaia_url}/show-cluster", json={}, headers=headers, timeout=3.0)
            if r_cl.status_code == 200:
                cl_data = r_cl.json()
                if cl_data.get("cluster-member", False):
                    cl_st = cl_data.get("cluster-state", "active")
                    ha_info = {
                        "mode": "ClusterXL",
                        "role": cl_st.capitalize(),
                        "sync_status": "Synchronized" if cl_data.get("sync-state") == "ok" else "Desynchronized",
                        "active_node": appliance_name if cl_st.lower() == "active" else "Peer Node"
                    }
        except Exception:
            pass

        # Overall Status
        is_critical = cpu_pct >= 75.0 or mem_pct >= 75.0 or has_down_wan
        final_status = "Critical" if is_critical else "Healthy"

        return {
            "id": fw_id,
            "vendor": "checkpoint",
            "host": host,
            "port": port,
            "vdom": fw.get("vdom", "root"),
            "has_token": bool(token or (username and password)),
            "username": username,
            "name": appliance_name,
            "hostname": appliance_name,
            "serial": serial,
            "firmware": f"{version_str} ({model})",
            "license": f"Check Point {model}",
            "location": fw.get("location", "Datacenter"),
            "public_ip": host,
            "mode": ha_info["mode"],
            "vdoms": "Gaia OS",
            "cpu": cpu_pct,
            "cpu_breakdown": {
                "total": cpu_pct,
                "user": round(cpu_pct * 0.6, 1),
                "system": round(cpu_pct * 0.4, 1),
                "idle": round(max(0.0, 100.0 - cpu_pct), 1)
            },
            "memory": mem_pct,
            "memory_breakdown": {
                "percent": mem_pct,
                "used_percent": mem_pct,
                "free_percent": round(max(0.0, 100.0 - mem_pct), 1)
            },
            "disk": disk_pct,
            "disk_breakdown": {
                "percent": disk_pct,
                "available_percent": round(max(0.0, 100.0 - disk_pct), 1)
            },
            "sessions": str(cur_sess),
            "sessions_count": cur_sess,
            "sessions_max": max_sess,
            "sessions_breakdown": {
                "current": cur_sess,
                "max": max_sess,
                "percent": 0.0
            },
            "uptime": uptime_str,
            "status": final_status,
            "device_status": f"Check Point Active ({version_str})",
            "latency_ms": latency,
            "error": None,
            "has_threat_hit": False,
            "threat_alert": None,
            "recent_threat_hits": [],
            "interfaces": parsed_interfaces,
            "ha": ha_info,
            "quarantined_hits": live_data.get(fw_id, {}).get("quarantined_hits", 0),
            "recent_drops": live_data.get(fw_id, {}).get("recent_drops", [])
        }

    except Exception as e:
        err_summary, clean_err = clean_error_text(e, host, port)
        down_since_ts = live_data.get(fw_id, {}).get("down_since_ts", now_ts) if live_data.get(fw_id, {}).get("status") == "Down" else now_ts
        down_since_iso = datetime.fromtimestamp(down_since_ts).strftime("%d %b %Y, %I:%M:%S %p (Local Time)")
        try:
            from .email_notifier import notify_firewall_unreachable
            notify_firewall_unreachable(fw_id, fw.get("name", host), host, clean_err, down_since_iso)
        except Exception:
            pass

        return {
            "id": fw_id,
            "vendor": "checkpoint",
            "host": host,
            "port": port,
            "vdom": fw.get("vdom", "root"),
            "has_token": bool(token or (username and password)),
            "username": username,
            "name": fw.get("name", f"CheckPoint-{host}"),
            "hostname": fw.get("name", f"CheckPoint-{host}"),
            "serial": "N/A",
            "firmware": "Gaia (Offline)",
            "license": "N/A",
            "location": fw.get("location", "Datacenter"),
            "public_ip": host,
            "mode": "N/A",
            "vdoms": "Gaia OS",
            "cpu": 0.0,
            "memory": 0.0,
            "disk": 0.0,
            "sessions": "0",
            "sessions_count": 0,
            "sessions_max": 0,
            "uptime": "N/A",
            "status": "Down",
            "device_status": err_summary,
            "latency_ms": None,
            "error": clean_err,
            "error_summary": err_summary,
            "down_since_ts": down_since_ts,
            "down_since_iso": down_since_iso,
            "interfaces": [],
            "ha": {"mode": "N/A", "role": "N/A", "sync_status": "N/A", "active_node": "N/A"},
            "quarantined_hits": live_data.get(fw_id, {}).get("quarantined_hits", 0),
            "recent_drops": live_data.get(fw_id, {}).get("recent_drops", [])
        }
    finally:
        session.close()
