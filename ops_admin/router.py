"""
Isolated Platform Ops & Health Router (/ops-admin & /api/ops-admin/*).
All telemetry & state live under /home/ec2-user/n-monitor/ops_admin/ — never inside DB/<tenant>/.
Zero mock data. Restricted strictly to default workspace Admin.
"""

from collections import deque
from datetime import datetime, timezone
import json
import os
import shutil
import socket
import sqlite3
import subprocess
import threading
import time
from typing import Any, Deque, Dict, List, Optional

from fastapi import APIRouter, HTTPException, Request
from fastapi.responses import FileResponse

OPS_DIR = os.path.dirname(os.path.abspath(__file__))
PROJECT_ROOT = os.path.abspath(os.path.join(OPS_DIR, ".."))
DB_ROOT = os.path.join(PROJECT_ROOT, "DB")
OPS_DB_PATH = os.path.join(OPS_DIR, "ops_telemetry.db")
OPS_HTML_PATH = os.path.join(OPS_DIR, "ops_admin.html")

ops_router = APIRouter()

_lock = threading.Lock()
_APP_BOOT_TS = time.time()
_in_flight = 0
_total_requests = 0
_manual_sync_requests = 0
_status_2xx = 0
_status_4xx = 0
_status_5xx = 0
_slow_count = 0
_latencies_ms: Deque[float] = deque(maxlen=500)
_recent_issues: Deque[Dict[str, Any]] = deque(maxlen=120)
_recent_syncs: Deque[Dict[str, Any]] = deque(maxlen=60)
_prev_cpu_sample: Optional[tuple] = None


def _init_ops_db() -> None:
    con = sqlite3.connect(OPS_DB_PATH, timeout=5)
    try:
        con.execute(
            """
            CREATE TABLE IF NOT EXISTS api_events (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                ts INTEGER NOT NULL,
                time_iso TEXT NOT NULL,
                method TEXT NOT NULL,
                path TEXT NOT NULL,
                account_id TEXT NOT NULL,
                status_code INTEGER NOT NULL,
                latency_ms REAL NOT NULL,
                kind TEXT NOT NULL
            )
            """
        )
        con.execute("CREATE INDEX IF NOT EXISTS idx_ops_api_ts ON api_events(ts DESC)")
        con.commit()
    finally:
        con.close()


_init_ops_db()


def begin_api_request() -> float:
    global _in_flight
    with _lock:
        _in_flight += 1
    return time.perf_counter()


def end_api_request(
    start_perf: float,
    method: str,
    path: str,
    account_id: str,
    status_code: int,
) -> None:
    global _in_flight, _total_requests, _manual_sync_requests, _status_2xx, _status_4xx, _status_5xx, _slow_count
    dur_ms = round((time.perf_counter() - start_perf) * 1000.0, 1)
    is_manual_sync = ("/sync" in path.lower()) or (method == "POST" and ("poll" in path.lower() or "validate" in path.lower()))
    slow_thresh = 60000.0 if is_manual_sync else 3000.0
    is_slow = dur_ms >= slow_thresh
    is_err = status_code >= 400 and not (path == "/favicon.ico" and status_code == 404)
    now_ts = int(time.time())
    now_iso = datetime.fromtimestamp(now_ts, tz=timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")

    with _lock:
        _in_flight = max(0, _in_flight - 1)
        _total_requests += 1
        if is_manual_sync:
            _manual_sync_requests += 1
            _recent_syncs.appendleft({
                "time_iso": now_iso,
                "trigger": "Manual",
                "method": method,
                "path": path,
                "account_id": account_id or "default",
                "status_code": status_code,
                "latency_ms": dur_ms,
                "result": "Failed" if is_err else ("Slow" if is_slow else "OK"),
            })
        if 200 <= status_code < 400:
            _status_2xx += 1
        elif 400 <= status_code < 500:
            _status_4xx += 1
        else:
            _status_5xx += 1
        if is_slow:
            _slow_count += 1
        _latencies_ms.append(dur_ms)
        if is_err or is_slow:
            kind = "SLOW/HUNG" if is_slow else ("5XX_ERROR" if status_code >= 500 else "4XX_ERROR")
            _recent_issues.appendleft({
                "ts": now_ts,
                "time_iso": now_iso,
                "method": method,
                "path": path,
                "account_id": account_id or "default",
                "status_code": status_code,
                "latency_ms": dur_ms,
                "kind": kind,
            })

    if is_err or is_slow:
        try:
            kind = "TIMEOUT/HUNG" if is_slow else ("5XX_ERROR" if status_code >= 500 else "4XX_ERROR")
            con = sqlite3.connect(OPS_DB_PATH, timeout=2)
            con.execute(
                "INSERT INTO api_events (ts, time_iso, method, path, account_id, status_code, latency_ms, kind) VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
                (now_ts, now_iso, method, path, account_id or "default", int(status_code), dur_ms, kind),
            )
            cutoff = now_ts - (7 * 86400)
            con.execute("DELETE FROM api_events WHERE ts < ?", (cutoff,))
            con.commit()
            con.close()
        except Exception:
            pass


def _read_vm_metrics() -> Dict[str, Any]:
    global _prev_cpu_sample
    cpu_pct = None
    try:
        with open("/proc/stat", "r", encoding="utf-8") as f:
            parts = f.readline().split()
        if parts and parts[0] == "cpu":
            vals = [int(x) for x in parts[1:9]]
            idle = vals[3] + (vals[4] if len(vals) > 4 else 0)
            total = sum(vals)
            if _prev_cpu_sample is not None:
                p_idle, p_total = _prev_cpu_sample
                d_total = total - p_total
                d_idle = idle - p_idle
                if d_total > 0:
                    cpu_pct = round(100.0 * (1.0 - (d_idle / d_total)), 1)
            _prev_cpu_sample = (idle, total)
    except Exception:
        pass

    mem_total_gb = mem_used_gb = mem_pct = None
    try:
        info = {}
        with open("/proc/meminfo", "r", encoding="utf-8") as f:
            for line in f:
                if ":" in line:
                    k, v = line.split(":", 1)
                    info[k.strip()] = int(v.strip().split()[0])
        tot_kb = info.get("MemTotal", 0)
        avail_kb = info.get("MemAvailable", info.get("MemFree", 0))
        if tot_kb > 0:
            used_kb = max(0, tot_kb - avail_kb)
            mem_total_gb = round(tot_kb / (1024 * 1024), 2)
            mem_used_gb = round(used_kb / (1024 * 1024), 2)
            mem_pct = round(100.0 * used_kb / tot_kb, 1)
    except Exception:
        pass

    load_1 = load_5 = load_15 = None
    try:
        with open("/proc/loadavg", "r", encoding="utf-8") as f:
            lp = f.read().split()
            load_1, load_5, load_15 = float(lp[0]), float(lp[1]), float(lp[2])
    except Exception:
        pass

    host_uptime_sec = None
    try:
        with open("/proc/uptime", "r", encoding="utf-8") as f:
            host_uptime_sec = int(float(f.read().split()[0]))
    except Exception:
        pass

    du = shutil.disk_usage(PROJECT_ROOT)
    disk_total_gb = round(du.total / (1024 ** 3), 2)
    disk_used_gb = round(du.used / (1024 ** 3), 2)
    disk_pct = round(100.0 * du.used / du.total, 1) if du.total else 0.0

    services = []
    for svc in ("n-monitor.service", "n-monitor-worker.service", "nginx.service"):
        st = "unknown"
        pid = "-"
        mem_mb = None
        try:
            r = subprocess.run(
                ["systemctl", "show", svc, "--property=ActiveState,MainPID,MemoryCurrent"],
                capture_output=True, text=True, timeout=3
            )
            kv = {}
            for ln in r.stdout.splitlines():
                if "=" in ln:
                    k, v = ln.split("=", 1)
                    kv[k.strip()] = v.strip()
            st = kv.get("ActiveState", "unknown")
            pid = kv.get("MainPID", "-")
            mc = kv.get("MemoryCurrent", "")
            if mc.isdigit() and int(mc) < (1 << 60):
                mem_mb = round(int(mc) / (1024 * 1024), 1)
        except Exception:
            pass
        services.append({"name": svc, "status": st, "pid": pid, "memory_mb": mem_mb})

    return {
        "hostname": socket.gethostname(),
        "cpu_cores": os.cpu_count() or 1,
        "cpu_percent": cpu_pct,
        "mem_total_gb": mem_total_gb,
        "mem_used_gb": mem_used_gb,
        "mem_percent": mem_pct,
        "disk_total_gb": disk_total_gb,
        "disk_used_gb": disk_used_gb,
        "disk_percent": disk_pct,
        "load_1m": load_1,
        "load_5m": load_5,
        "load_15m": load_15,
        "host_uptime_seconds": host_uptime_sec,
        "app_uptime_seconds": int(time.time() - _APP_BOOT_TS),
        "services": services,
    }


def _read_json_file(path: str, default: Any) -> Any:
    if not os.path.exists(path):
        return default
    try:
        with open(path, "r", encoding="utf-8") as f:
            return json.load(f)
    except Exception:
        return default


def _dir_size_mb(path: str) -> float:
    total = 0
    if not os.path.exists(path):
        return 0.0
    for root, _, files in os.walk(path):
        for fn in files:
            try:
                total += os.path.getsize(os.path.join(root, fn))
            except Exception:
                pass
    return round(total / (1024 * 1024), 2)


def _scan_tenants_load() -> Dict[str, Any]:
    tenants_db = os.path.join(DB_ROOT, "tenants.db")
    sessions_file = os.path.join(DB_ROOT, "sessions.json")
    sessions = _read_json_file(sessions_file, {})
    now_ts = time.time()
    sess_by_acct: Dict[str, int] = {}
    if isinstance(sessions, dict):
        for s in sessions.values():
            if not isinstance(s, dict):
                continue
            exp = s.get("expires_at") or s.get("exp") or 0
            if exp and float(exp) < now_ts:
                continue
            aid = str(s.get("account_id") or "default")
            sess_by_acct[aid] = sess_by_acct.get(aid, 0) + 1

    rows = []
    if os.path.exists(tenants_db):
        try:
            con = sqlite3.connect(tenants_db, timeout=3)
            rows = con.execute(
                "SELECT account_id, company_name, status, owner_email, created_at FROM tenants ORDER BY created_at ASC"
            ).fetchall()
            con.close()
        except Exception:
            rows = []

    tenants_out = []
    total_oci = total_aws = total_snmp = total_fw = 0
    for aid, comp_name, status, owner_email, created_at in rows:
        tdir = os.path.join(DB_ROOT, aid)
        disk_mb = _dir_size_mb(tdir)

        oci_cnt = 0
        last_sync_at = ""
        sync_errors: List[str] = []
        for fn, keys in (
            ("compute_cache.json", ("instances", "dedicated_hosts", "instance_pools", "reserved_public_ips")),
            ("network_cache.json", ("vcns", "subnets", "route_tables", "security_lists", "nsgs", "gateways")),
            ("storage_cache.json", ("block_volumes", "boot_volumes", "volume_groups", "file_systems", "buckets")),
            ("lb_cache.json", ("application_lbs", "network_lbs")),
            ("connectivity_cache.json", ("ipsec_connections", "cpes", "drgs", "virtual_circuits", "api_gateways", "kubernetes_clusters")),
            ("oci_db_cache.json", ("databases", "backups")),
            ("oracle_services_cache.json", ("functions_apps", "container_instances", "streams", "queues")),
            ("security_cache.json", ("network_firewalls", "waf_firewalls", "waf_policies", "identity_domains", "iam_policies", "compartments")),
        ):
            c = _read_json_file(os.path.join(tdir, fn), {})
            if isinstance(c, dict):
                for k in keys:
                    v = c.get(k)
                    if isinstance(v, list):
                        oci_cnt += len([x for x in v if not isinstance(x, dict) or str(x.get("lifecycle_state") or "").upper() not in ("DELETED", "TERMINATED")])
                si = c.get("sync_info") or {}
                ls = str(si.get("last_sync_at") or "")
                if ls and ls > last_sync_at:
                    last_sync_at = ls
                err = str(si.get("last_error") or "").strip()
                if err:
                    sync_errors.append(f"{fn.replace('_cache.json','')}: {err[:100]}")

        aws_cnt = 0
        for fn, keys in (
            ("aws_compute_cache.json", ("instances", "eips", "network_interfaces")),
            ("aws_vpc_cache.json", ("vpcs", "subnets", "route_tables", "security_groups", "gateways")),
            ("aws_storage_cache.json", ("volumes", "snapshots")),
            ("aws_lb_cache.json", ("load_balancers", "target_groups")),
            ("aws_db_cache.json", ("db_instances", "db_clusters")),
            ("aws_cc_cache.json", ("vpn_connections", "transit_gateways")),
        ):
            c = _read_json_file(os.path.join(tdir, fn), {})
            if isinstance(c, dict):
                for k in keys:
                    v = c.get(k)
                    if isinstance(v, list):
                        aws_cnt += len(v)

        snmp_t = _read_json_file(os.path.join(tdir, "snmp_targets.json"), [])
        snmp_cnt = len(snmp_t) if isinstance(snmp_t, list) else 0

        fw_t = _read_json_file(os.path.join(tdir, "firewall_engine", "firewalls.json"), [])
        if not fw_t:
            fw_t = _read_json_file(os.path.join(tdir, "firewalls.json"), [])
        fw_cnt = len(fw_t) if isinstance(fw_t, list) else 0

        users_raw = _read_json_file(os.path.join(tdir, "users.json"), [])
        users_cnt = len(users_raw) if isinstance(users_raw, list) else len((users_raw or {}).get("users") or [])

        total_oci += oci_cnt
        total_aws += aws_cnt
        total_snmp += snmp_cnt
        total_fw += fw_cnt

        tenants_out.append({
            "account_id": aid,
            "company_name": comp_name or aid,
            "status": status or "active",
            "owner_email": owner_email or "-",
            "created_at": created_at or "-",
            "users_count": users_cnt,
            "active_sessions": sess_by_acct.get(aid, 0),
            "oci_resources": oci_cnt,
            "aws_resources": aws_cnt,
            "snmp_targets": snmp_cnt,
            "firewalls": fw_cnt,
            "total_resources": oci_cnt + aws_cnt + snmp_cnt + fw_cnt,
            "disk_mb": disk_mb,
            "last_sync_at": last_sync_at or "-",
            "sync_errors": sync_errors,
        })

    return {
        "total_tenants": len(tenants_out),
        "active_sessions": sum(sess_by_acct.values()),
        "total_resources": total_oci + total_aws + total_snmp + total_fw,
        "total_db_mb": _dir_size_mb(DB_ROOT),
        "tenants": tenants_out,
    }


def _require_default_admin(request: Request) -> Dict[str, Any]:
    tok_hdr = request.headers.get("x-auth-token") or ""
    if not tok_hdr:
        auth_hdr = request.headers.get("authorization") or ""
        if auth_hdr.lower().startswith("bearer "):
            tok_hdr = auth_hdr[7:].strip()
    import sys
    bdir = os.path.join(PROJECT_ROOT, "backend")
    if bdir not in sys.path:
        sys.path.insert(0, bdir)
    from user_auth import resolve_session_user
    resolved = resolve_session_user(tok_hdr)
    if not resolved:
        raise HTTPException(status_code=401, detail="Authentication required.")
    acct_id, _, user_obj = resolved
    role = str((user_obj or {}).get("role") or "").strip().lower()
    if acct_id != "default" or role != "admin":
        raise HTTPException(status_code=403, detail="Platform Ops Admin is restricted to default workspace Admin.")
    return user_obj


def send_platform_boot_alert() -> None:
    """Send an email notification via default tenant SMTP when the platform boots/restarts."""
    try:
        import sys
        bdir = os.path.join(PROJECT_ROOT, "backend")
        if bdir not in sys.path:
            sys.path.insert(0, bdir)
        from tenant_context import set_current_account_id, reset_current_account_id
        from notifications_engine import load_notif_config, _send_email_smtp
        tok = set_current_account_id("default")
        try:
            cfg = load_notif_config()
            if not cfg.get("authenticated") or not cfg.get("email") or not cfg.get("password"):
                return
            rcpts = sorted({
                str(s.get("recipient_email")).strip()
                for s in (cfg.get("subscriptions") or [])
                if s.get("enabled", True) and "@" in str(s.get("recipient_email") or "")
            })
            if not rcpts:
                return
            host = socket.gethostname()
            now_s = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")
            subj = f"[N-Monitor] [Platform Health] Service Started / Restarted on {host}"
            html_body = (
                f"<div style='font-family:Calibri,Arial,sans-serif;font-weight:400;padding:16px;background:#f8fafc;'>"
                f"<div style='max-width:680px;margin:0 auto;background:#fff;border:1px solid #cbd5e1;border-radius:10px;padding:18px;'>"
                f"<div style='font-size:16px;color:#0f172a;margin-bottom:8px;'><strong>N-Monitor Platform Boot / Restart Notice</strong></div>"
                f"<div style='font-size:13.5px;color:#334155;'>Host: <strong>{host}</strong><br/>Started at: <strong>{now_s}</strong><br/>Dashboard: https://cloudpulseops.com/ops-admin</div>"
                f"</div></div>"
            )
            txt_body = f"N-Monitor Platform Boot / Restart Notice\nHost: {host}\nStarted at: {now_s}\nDashboard: https://cloudpulseops.com/ops-admin"
            for rcpt in rcpts:
                _send_email_smtp(cfg, rcpt, subj, html_body, txt_body)
        finally:
            reset_current_account_id(tok)
    except Exception:
        pass


@ops_router.get("/ops-admin")
def serve_ops_admin_page():
    if not os.path.exists(OPS_HTML_PATH):
        raise HTTPException(status_code=404, detail="ops_admin.html not found.")
    return FileResponse(OPS_HTML_PATH, media_type="text/html", headers={"Cache-Control": "no-store"})


@ops_router.get("/api/ops-admin/overview")
def get_ops_admin_overview(request: Request):
    user = _require_default_admin(request)
    vm = _read_vm_metrics()
    tenants = _scan_tenants_load()
    with _lock:
        lats = sorted(_latencies_ms)
        n_lat = len(lats)
        p50 = lats[n_lat // 2] if n_lat else 0.0
        p95 = lats[min(n_lat - 1, int(n_lat * 0.95))] if n_lat else 0.0
        api_stats = {
            "in_flight": _in_flight,
            "total_requests": _total_requests,
            "manual_sync_requests": _manual_sync_requests,
            "status_2xx": _status_2xx,
            "status_4xx": _status_4xx,
            "status_5xx": _status_5xx,
            "slow_requests": _slow_count,
            "p50_ms": p50,
            "p95_ms": p95,
            "recent_issues": list(_recent_issues)[:40],
            "recent_syncs": list(_recent_syncs)[:25],
        }
    return {
        "viewer": user.get("username") or "admin",
        "generated_at": datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC"),
        "vm": vm,
        "platform": tenants,
        "api": api_stats,
    }
