import asyncio
from contextlib import asynccontextmanager
from datetime import datetime, timedelta, timezone
import json
import os
import shutil
import sqlite3
import sys
import threading
import time
import uuid

_oci_metrics_lock = threading.Lock()
_oke_metrics_lock = threading.Lock()

_APP_START_TS = time.time()
_PROJECT_ROOT_OPS = os.path.abspath(os.path.join(os.path.dirname(os.path.abspath(__file__)), ".."))
if _PROJECT_ROOT_OPS not in sys.path:
    sys.path.insert(0, _PROJECT_ROOT_OPS)
from ops_admin.router import ops_router, begin_api_request, end_api_request, send_platform_boot_alert


class _ResilientStream:
    """Wrap stdout/stderr so closed PTY descriptors (EIO/EPIPE) never crash pollers."""

    def __init__(self, stream):
        self._stream = stream
        self._fallback = None

    def _target(self):
        return self._fallback if self._fallback is not None else self._stream

    def write(self, data):
        try:
            return self._target().write(data)
        except OSError:
            if self._fallback is None:
                try:
                    self._fallback = open(os.devnull, "w", encoding="utf-8")
                except Exception:
                    return 0
            try:
                return self._fallback.write(data)
            except Exception:
                return 0

    def flush(self):
        try:
            return self._target().flush()
        except OSError:
            return None

    def isatty(self):
        try:
            return self._target().isatty()
        except Exception:
            return False

    def __getattr__(self, name):
        return getattr(self._target(), name)


if not isinstance(sys.stdout, _ResilientStream):
    sys.stdout = _ResilientStream(sys.stdout)
if not isinstance(sys.stderr, _ResilientStream):
    sys.stderr = _ResilientStream(sys.stderr)
from typing import Any, Dict, List, Optional
from fastapi import FastAPI, HTTPException, Request
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import FileResponse
from pydantic import BaseModel

from oci_collector import (
    collect_tenancy_instance_metrics,
    normalize_tenancy_fields,
    sync_tenancy_compute,
    sync_tenancy_connectivity,
    sync_tenancy_load_balancers,
    sync_tenancy_networking,
    sync_tenancy_security,
    sync_tenancy_storage,
    utc_now_iso,
    validate_oci_credentials,
)
from firewall_engine.router import (
    fw_router,
    threat_router,
    start_firewall_engine,
    stop_firewall_engine,
)
from user_auth import user_router
from snmp_engine import snmp_router, start_snmp_engine, stop_snmp_engine
from monitoring_store import (
    check_cloud_instance_thresholds,
    monitoring_router,
    oci_sync_notification_batch,
    purge_cloud_baseline,
    record_oci_cache_diff,
)
from costing_engine import costing_router, start_costing_scheduler, stop_costing_scheduler
from aws_router import aws_router, start_aws_sync, stop_aws_sync
from notifications_engine import notifications_router
from oci_db_collector import sync_tenancy_databases
from oci_services_collector import sync_tenancy_oracle_services
from oci_excel_report import oci_excel_router
from secrets_crypto import decrypt_dict_fields, encrypt_dict_fields, preserve_locked_fields_from_file
from tenant_context import TenantPath, get_current_account_id, get_tenant_dir, reset_current_account_id, set_current_account_id
from user_auth import list_active_account_ids, resolve_session_account

SYNC_INTERVAL_MINUTES = 60
SYNC_INTERVAL_SECONDS = SYNC_INTERVAL_MINUTES * 60

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
DATA_FILE = TenantPath("tenancies.json")
NETWORK_CACHE_FILE = TenantPath("network_cache.json")
COMPUTE_CACHE_FILE = TenantPath("compute_cache.json")
STORAGE_CACHE_FILE = TenantPath("storage_cache.json")
LB_CACHE_FILE = TenantPath("lb_cache.json")
CONNECTIVITY_CACHE_FILE = TenantPath("connectivity_cache.json")
SECURITY_CACHE_FILE = TenantPath("security_cache.json")
OCI_DB_CACHE_FILE = TenantPath("oci_db_cache.json")
OKE_METRICS_HISTORY_FILE = TenantPath("oke_metrics_history.json")
OCI_METRICS_HISTORY_FILE = TenantPath("oci_metrics_history.json")
ORACLE_SERVICES_CACHE_FILE = TenantPath("oracle_services_cache.json")
FRONTEND_OCI_DB_JS = os.path.abspath(os.path.join(BASE_DIR, "..", "frontend", "oci_db.js"))
FRONTEND_ORACLE_SERVICES_JS = os.path.abspath(os.path.join(BASE_DIR, "..", "frontend", "oracle_services.js"))
FRONTEND_INDEX = os.path.abspath(os.path.join(BASE_DIR, "..", "frontend", "index.html"))

sync_lock = asyncio.Lock()
_domain_locks: Dict[str, asyncio.Lock] = {}


def _get_domain_lock(domain: str) -> asyncio.Lock:
    key = f"{get_current_account_id()}:{domain}"
    lk = _domain_locks.get(key)
    if lk is None:
        lk = asyncio.Lock()
        _domain_locks[key] = lk
    return lk


def empty_network_cache() -> Dict[str, Any]:
    return {
        "sync_info": {
            "last_sync_at": None,
            "next_sync_at": None,
            "sync_interval_minutes": SYNC_INTERVAL_MINUTES,
            "is_syncing": False,
            "last_error": "",
            "tenancy_results": [],
        },
        "vcns": [],
        "subnets": [],
        "route_tables": [],
        "security_lists": [],
        "nsgs": [],
        "gateways": [],
        "private_service_accesses": [],
    }


def empty_compute_cache() -> Dict[str, Any]:
    return {
        "sync_info": {
            "last_sync_at": None,
            "next_sync_at": None,
            "sync_interval_minutes": SYNC_INTERVAL_MINUTES,
            "is_syncing": False,
            "last_error": "",
            "tenancy_results": [],
        },
        "instances": [],
        "maintenance_events": [],
        "dedicated_hosts": [],
        "instance_configs": [],
        "instance_pools": [],
        "autoscaling_configs": [],
        "capacity_reservations": [],
        "custom_images": [],
        "reserved_public_ips": [],
    }


def empty_storage_cache() -> Dict[str, Any]:
    return {
        "sync_info": {
            "last_sync_at": None,
            "next_sync_at": None,
            "sync_interval_minutes": SYNC_INTERVAL_MINUTES,
            "is_syncing": False,
            "last_error": "",
            "tenancy_results": [],
        },
        "block_volumes": [],
        "block_volume_backups": [],
        "block_volume_replicas": [],
        "boot_volumes": [],
        "boot_volume_backups": [],
        "boot_volume_replicas": [],
        "volume_groups": [],
        "volume_group_backups": [],
        "volume_group_replicas": [],
        "backup_policies": [],
        "file_systems": [],
        "mount_targets": [],
        "outbound_connectors": [],
        "snapshot_policies": [],
        "buckets": [],
        "private_endpoints": [],
    }


def _atomic_write_json(path: str, data: Any) -> None:
    tmp_path = f"{path}.tmp"
    with open(tmp_path, "w", encoding="utf-8") as f:
        json.dump(data, f, indent=2)
        f.flush()
        os.fsync(f.fileno())
    os.replace(tmp_path, path)


def load_tenancies() -> List[dict]:
    """Load saved tenancy configurations from disk without any default/mock entries."""
    if not os.path.exists(DATA_FILE):
        return []
    try:
        with open(DATA_FILE, "r", encoding="utf-8") as f:
            data = json.load(f)
            return decrypt_dict_fields(data, ("private_key_pem",)) if isinstance(data, list) else []
    except Exception:
        return []


def save_tenancies(data: List[dict]) -> None:
    safe = preserve_locked_fields_from_file(DATA_FILE, data, ("private_key_pem",))
    _atomic_write_json(DATA_FILE, encrypt_dict_fields(safe, ("private_key_pem",)))


def load_network_cache() -> Dict[str, Any]:
    if not os.path.exists(NETWORK_CACHE_FILE):
        return empty_network_cache()
    try:
        with open(NETWORK_CACHE_FILE, "r", encoding="utf-8") as f:
            data = json.load(f)
            if isinstance(data, dict) and "sync_info" in data:
                return data
    except Exception:
        pass
    return empty_network_cache()


DELETED_RETENTION_SECONDS = 3 * 86400  # Keep deleted OCI resources visible as DELETED for 3 days


def _retain_deleted_oci_items(cache_file: Any, new_cache: Dict[str, Any]) -> Dict[str, Any]:
    """Retain deleted OCI resources in cache with status/lifecycle_state='DELETED' for 3 days before purging."""
    if not isinstance(new_cache, dict):
        return new_cache
    si = new_cache.get("sync_info") or {}
    if si.get("last_error"):
        return new_cache
    fpath = os.fspath(cache_file)
    if not os.path.exists(fpath):
        return new_cache
    try:
        with open(fpath, "r", encoding="utf-8") as f:
            prev_cache = json.load(f)
        if not isinstance(prev_cache, dict):
            return new_cache
    except Exception:
        return new_cache

    now_ts = int(time.time())
    now_iso = utc_now_iso()
    for key, val in list(new_cache.items()):
        if not isinstance(val, list) or not isinstance(prev_cache.get(key), list):
            continue
        live_ids = set()
        for it in val:
            if isinstance(it, dict):
                rid = str(it.get("id") or it.get("ocid") or "")
                if rid:
                    live_ids.add(rid)
        if not live_ids and len(prev_cache[key]) > 0 and si.get("last_sync_at") is None:
            continue
        for old_it in prev_cache[key]:
            if not isinstance(old_it, dict):
                continue
            oid = str(old_it.get("id") or old_it.get("ocid") or "")
            if not oid or oid in live_ids:
                continue
            if old_it.get("is_deleted"):
                dts = int(old_it.get("deleted_ts") or now_ts)
                if (now_ts - dts) < DELETED_RETENTION_SECONDS:
                    val.append(old_it)
            else:
                tomb = dict(old_it)
                tomb["is_deleted"] = True
                tomb["lifecycle_state"] = "DELETED"
                tomb["status"] = "DELETED"
                tomb["deleted_at"] = now_iso
                tomb["deleted_ts"] = now_ts
                val.append(tomb)
    return new_cache


def save_network_cache(cache: Dict[str, Any]) -> None:
    _retain_deleted_oci_items(NETWORK_CACHE_FILE, cache)
    _atomic_write_json(NETWORK_CACHE_FILE, cache)
    record_oci_cache_diff("network", cache)


def load_compute_cache() -> Dict[str, Any]:
    if not os.path.exists(COMPUTE_CACHE_FILE):
        return empty_compute_cache()
    try:
        with open(COMPUTE_CACHE_FILE, "r", encoding="utf-8") as f:
            data = json.load(f)
            if isinstance(data, dict) and "sync_info" in data:
                return data
    except Exception:
        pass
    return empty_compute_cache()


def save_compute_cache(cache: Dict[str, Any]) -> None:
    _retain_deleted_oci_items(COMPUTE_CACHE_FILE, cache)
    _atomic_write_json(COMPUTE_CACHE_FILE, cache)
    record_oci_cache_diff("compute", cache)


def load_storage_cache() -> Dict[str, Any]:
    if not os.path.exists(STORAGE_CACHE_FILE):
        return empty_storage_cache()
    try:
        with open(STORAGE_CACHE_FILE, "r", encoding="utf-8") as f:
            data = json.load(f)
            if isinstance(data, dict) and "sync_info" in data:
                return data
    except Exception:
        pass
    return empty_storage_cache()


def save_storage_cache(cache: Dict[str, Any]) -> None:
    _retain_deleted_oci_items(STORAGE_CACHE_FILE, cache)
    _atomic_write_json(STORAGE_CACHE_FILE, cache)
    record_oci_cache_diff("storage", cache)


def sanitize_tenancy(item: dict) -> dict:
    """Strip raw private key material before returning records to the UI."""
    copy_item = dict(item)
    copy_item["has_private_key"] = bool(copy_item.get("private_key_pem"))
    copy_item["private_key_pem"] = ""
    return copy_item


def _compute_summary(cache: Dict[str, Any]) -> Dict[str, int]:
    sec_lists = cache.get("security_lists", [])
    nsgs = cache.get("nsgs", [])
    sec_rules_count = sum(
        len(sl.get("ingress_rules", [])) + len(sl.get("egress_rules", []))
        for sl in sec_lists
    )
    nsg_rules_count = sum(len(n.get("rules", [])) for n in nsgs)
    return {
        "vcns": len(cache.get("vcns", [])),
        "subnets": len(cache.get("subnets", [])),
        "route_tables": len(cache.get("route_tables", [])),
        "security_lists": len(sec_lists),
        "security_rules": sec_rules_count,
        "nsgs": len(nsgs),
        "nsg_rules": nsg_rules_count,
        "gateways": len(cache.get("gateways", [])),
        "private_service_accesses": len(cache.get("private_service_accesses", [])),
    }


def _compute_storage_summary(cache: Dict[str, Any]) -> Dict[str, int]:
    block_total = sum(
        len(cache.get(k, []))
        for k in [
            "block_volumes", "block_volume_backups", "block_volume_replicas",
            "boot_volumes", "boot_volume_backups", "boot_volume_replicas",
            "volume_groups", "volume_group_backups", "volume_group_replicas", "backup_policies",
        ]
    )
    file_total = sum(
        len(cache.get(k, []))
        for k in ["file_systems", "mount_targets", "outbound_connectors", "snapshot_policies"]
    )
    obj_total = len(cache.get("buckets", [])) + len(cache.get("private_endpoints", []))
    return {
        "block_storage": block_total,
        "file_storage": file_total,
        "object_storage": obj_total,
        "block_volumes": len(cache.get("block_volumes", [])),
        "block_volume_backups": len(cache.get("block_volume_backups", [])),
        "block_volume_replicas": len(cache.get("block_volume_replicas", [])),
        "boot_volumes": len(cache.get("boot_volumes", [])),
        "boot_volume_backups": len(cache.get("boot_volume_backups", [])),
        "boot_volume_replicas": len(cache.get("boot_volume_replicas", [])),
        "volume_groups": len(cache.get("volume_groups", [])),
        "volume_group_backups": len(cache.get("volume_group_backups", [])),
        "volume_group_replicas": len(cache.get("volume_group_replicas", [])),
        "backup_policies": len(cache.get("backup_policies", [])),
        "file_systems": len(cache.get("file_systems", [])),
        "mount_targets": len(cache.get("mount_targets", [])),
        "outbound_connectors": len(cache.get("outbound_connectors", [])),
        "snapshot_policies": len(cache.get("snapshot_policies", [])),
        "buckets": len(cache.get("buckets", [])),
        "private_endpoints": len(cache.get("private_endpoints", [])),
    }


def _sync_storage_blocking() -> Dict[str, Any]:
    tenancies = load_tenancies()
    enabled_tenancies = [t for t in tenancies if t.get("enabled", True)]

    st_cache = empty_storage_cache()
    now_dt = datetime.now(timezone.utc)
    next_dt = now_dt + timedelta(minutes=SYNC_INTERVAL_MINUTES)

    if not enabled_tenancies:
        st_cache["sync_info"]["last_sync_at"] = now_dt.strftime("%Y-%m-%dT%H:%M:%SZ")
        st_cache["sync_info"]["next_sync_at"] = next_dt.strftime("%Y-%m-%dT%H:%M:%SZ")
        save_storage_cache(st_cache)
        return st_cache

    errors: List[str] = []
    tenancy_results: List[dict] = []
    keys = [
        "block_volumes", "block_volume_backups", "block_volume_replicas",
        "boot_volumes", "boot_volume_backups", "boot_volume_replicas",
        "volume_groups", "volume_group_backups", "volume_group_replicas", "backup_policies",
        "file_systems", "mount_targets", "outbound_connectors", "snapshot_policies",
        "buckets", "private_endpoints",
    ]

    for tenancy in enabled_tenancies:
        try:
            res = sync_tenancy_storage(tenancy)
            for k in keys:
                st_cache[k].extend(res[k])
            tenancy_results.append({
                "tenancy_id": tenancy["id"],
                "tenancy_name": tenancy["tenancy_name"],
                "status": "ok",
                "regions": res["regions"],
            })
        except Exception as exc:
            err_msg = str(exc)
            errors.append(f"{tenancy['tenancy_name']}: {err_msg}")
            tenancy_results.append({
                "tenancy_id": tenancy["id"],
                "tenancy_name": tenancy["tenancy_name"],
                "status": "error",
                "regions": [],
                "message": err_msg,
            })

    st_cache["sync_info"] = {
        "last_sync_at": now_dt.strftime("%Y-%m-%dT%H:%M:%SZ"),
        "next_sync_at": next_dt.strftime("%Y-%m-%dT%H:%M:%SZ"),
        "sync_interval_minutes": SYNC_INTERVAL_MINUTES,
        "is_syncing": False,
        "last_error": " | ".join(errors),
        "tenancy_results": tenancy_results,
    }
    save_storage_cache(st_cache)
    return st_cache


def empty_lb_cache() -> Dict[str, Any]:
    return {
        "sync_info": {
            "last_sync_at": None,
            "next_sync_at": None,
            "sync_interval_minutes": SYNC_INTERVAL_MINUTES,
            "is_syncing": False,
            "last_error": "",
            "tenancy_results": [],
        },
        "application_lbs": [],
        "network_lbs": [],
    }


def load_lb_cache() -> Dict[str, Any]:
    if not os.path.exists(LB_CACHE_FILE):
        return empty_lb_cache()
    try:
        with open(LB_CACHE_FILE, "r", encoding="utf-8") as f:
            data = json.load(f)
            if isinstance(data, dict) and "sync_info" in data:
                return data
    except Exception:
        pass
    return empty_lb_cache()


def save_lb_cache(cache: Dict[str, Any]) -> None:
    _retain_deleted_oci_items(LB_CACHE_FILE, cache)
    _atomic_write_json(LB_CACHE_FILE, cache)
    record_oci_cache_diff("lb", cache)


def _compute_lb_summary(cache: Dict[str, Any]) -> Dict[str, int]:
    return {
        "application_lbs": len(cache.get("application_lbs", [])),
        "network_lbs": len(cache.get("network_lbs", [])),
    }


def empty_connectivity_cache() -> Dict[str, Any]:
    return {
        "sync_info": {
            "last_sync_at": None,
            "next_sync_at": None,
            "sync_interval_minutes": SYNC_INTERVAL_MINUTES,
            "is_syncing": False,
            "last_error": "",
            "tenancy_results": [],
        },
        "ipsec_connections": [],
        "cpes": [],
        "drgs": [],
        "api_gateways": [],
        "apis": [],
        "kubernetes_clusters": [],
        "virtual_circuits": [],
        "cross_connect_groups": [],
        "cross_connects": [],
    }


def load_connectivity_cache() -> Dict[str, Any]:
    if not os.path.exists(CONNECTIVITY_CACHE_FILE):
        return empty_connectivity_cache()
    try:
        with open(CONNECTIVITY_CACHE_FILE, "r", encoding="utf-8") as f:
            data = json.load(f)
            if isinstance(data, dict) and "sync_info" in data:
                return data
    except Exception:
        pass
    return empty_connectivity_cache()


def save_connectivity_cache(cache: Dict[str, Any]) -> None:
    _retain_deleted_oci_items(CONNECTIVITY_CACHE_FILE, cache)
    _atomic_write_json(CONNECTIVITY_CACHE_FILE, cache)
    record_oci_cache_diff("connectivity", cache)


def _compute_connectivity_summary(cache: Dict[str, Any]) -> Dict[str, int]:
    ipsecs = cache.get("ipsec_connections", [])
    total_tunnels = sum(len(c.get("tunnels", [])) for c in ipsecs)
    up_tunnels = sum(1 for c in ipsecs for t in c.get("tunnels", []) if str(t.get("status", "")).upper() == "UP")
    return {
        "ipsec_connections": len(ipsecs),
        "cpes": len(cache.get("cpes", [])),
        "drgs": len(cache.get("drgs", [])),
        "api_gateways": len(cache.get("api_gateways", [])),
        "apis": len(cache.get("apis", [])),
        "kubernetes_clusters": len(cache.get("kubernetes_clusters", [])),
        "virtual_circuits": len(cache.get("virtual_circuits", [])),
        "cross_connect_groups": len(cache.get("cross_connect_groups", [])),
        "cross_connects": len(cache.get("cross_connects", [])),
        "fastconnect": len(cache.get("virtual_circuits", [])) + len(cache.get("cross_connect_groups", [])) + len(cache.get("cross_connects", [])),
        "ipsec_tunnels": total_tunnels,
        "ipsec_tunnels_up": up_tunnels,
    }


def _sync_connectivity_blocking() -> Dict[str, Any]:
    tenancies = load_tenancies()
    enabled_tenancies = [t for t in tenancies if t.get("enabled", True)]

    conn_cache = empty_connectivity_cache()
    now_dt = datetime.now(timezone.utc)
    next_dt = now_dt + timedelta(minutes=SYNC_INTERVAL_MINUTES)

    if not enabled_tenancies:
        conn_cache["sync_info"]["last_sync_at"] = now_dt.strftime("%Y-%m-%dT%H:%M:%SZ")
        conn_cache["sync_info"]["next_sync_at"] = next_dt.strftime("%Y-%m-%dT%H:%M:%SZ")
        save_connectivity_cache(conn_cache)
        return conn_cache

    errors: List[str] = []
    tenancy_results: List[dict] = []

    for tenancy in enabled_tenancies:
        try:
            res = sync_tenancy_connectivity(tenancy)
            conn_cache["ipsec_connections"].extend(res["ipsec_connections"])
            conn_cache["cpes"].extend(res["cpes"])
            conn_cache.setdefault("drgs", []).extend(res.get("drgs", []))
            conn_cache.setdefault("api_gateways", []).extend(res.get("api_gateways", []))
            conn_cache.setdefault("apis", []).extend(res.get("apis", []))
            conn_cache.setdefault("kubernetes_clusters", []).extend(res.get("kubernetes_clusters", []))
            conn_cache.setdefault("virtual_circuits", []).extend(res.get("virtual_circuits", []))
            conn_cache.setdefault("cross_connect_groups", []).extend(res.get("cross_connect_groups", []))
            conn_cache.setdefault("cross_connects", []).extend(res.get("cross_connects", []))
            tenancy_results.append({
                "tenancy_id": tenancy["id"],
                "tenancy_name": tenancy["tenancy_name"],
                "status": "ok",
                "regions": res["regions"],
            })
        except Exception as exc:
            err_msg = str(exc)
            errors.append(f"{tenancy['tenancy_name']}: {err_msg}")
            tenancy_results.append({
                "tenancy_id": tenancy["id"],
                "tenancy_name": tenancy["tenancy_name"],
                "status": "error",
                "regions": [],
                "message": err_msg,
            })

    conn_cache["sync_info"] = {
        "last_sync_at": now_dt.strftime("%Y-%m-%dT%H:%M:%SZ"),
        "next_sync_at": next_dt.strftime("%Y-%m-%dT%H:%M:%SZ"),
        "sync_interval_minutes": SYNC_INTERVAL_MINUTES,
        "is_syncing": False,
        "last_error": " | ".join(errors),
        "tenancy_results": tenancy_results,
    }
    save_connectivity_cache(conn_cache)
    for oke_c in (conn_cache.get("kubernetes_clusters") or []):
        try:
            _refresh_oke_metrics_history_for_cluster(oke_c, force_backfill=True)
        except Exception:
            pass
    return conn_cache


def empty_oci_db_cache() -> Dict[str, Any]:
    return {
        "sync_info": {
            "last_sync_at": None,
            "next_sync_at": None,
            "sync_interval_minutes": SYNC_INTERVAL_MINUTES,
            "is_syncing": False,
            "last_error": "",
            "tenancy_results": [],
        },
        "databases": [],
        "backups": [],
    }


def load_oci_db_cache() -> Dict[str, Any]:
    if not os.path.exists(OCI_DB_CACHE_FILE):
        return empty_oci_db_cache()
    try:
        with open(OCI_DB_CACHE_FILE, "r", encoding="utf-8") as f:
            data = json.load(f)
            if isinstance(data, dict) and "sync_info" in data:
                return data
    except Exception:
        pass
    return empty_oci_db_cache()


def save_oci_db_cache(cache: Dict[str, Any]) -> None:
    _retain_deleted_oci_items(OCI_DB_CACHE_FILE, cache)
    _atomic_write_json(OCI_DB_CACHE_FILE, cache)
    record_oci_cache_diff("databases", cache)


def _compute_oci_db_summary(cache: Dict[str, Any]) -> Dict[str, int]:
    dbs = cache.get("databases", [])
    bkps = cache.get("backups", [])
    avail = sum(1 for d in dbs if str(d.get("lifecycle_state", "")).upper() in ("AVAILABLE", "ACTIVE", "RUNNING"))
    adb_cnt = sum(1 for d in dbs if d.get("service_family") == "Autonomous Database")
    base_cnt = sum(1 for d in dbs if d.get("service_family") == "Base Database Service")
    mysql_cnt = sum(1 for d in dbs if d.get("service_family") == "MySQL HeatWave")
    psql_cnt = sum(1 for d in dbs if d.get("service_family") == "OCI PostgreSQL")
    exadata_cnt = sum(1 for d in dbs if d.get("service_family") == "Exadata Cloud Service")
    nosql_cnt = sum(1 for d in dbs if d.get("service_family") == "NoSQL Database")
    return {
        "total_databases": len(dbs),
        "available_databases": avail,
        "autonomous_dbs": adb_cnt,
        "base_dbs": base_cnt,
        "mysql_dbs": mysql_cnt,
        "postgresql_dbs": psql_cnt,
        "exadata_dbs": exadata_cnt,
        "nosql_dbs": nosql_cnt,
        "total_backups": len(bkps),
    }


def _sync_oci_db_blocking() -> Dict[str, Any]:
    tenancies = load_tenancies()
    enabled_tenancies = [t for t in tenancies if t.get("enabled", True)]

    db_cache = empty_oci_db_cache()
    now_dt = datetime.now(timezone.utc)
    next_dt = now_dt + timedelta(minutes=SYNC_INTERVAL_MINUTES)

    if not enabled_tenancies:
        db_cache["sync_info"]["last_sync_at"] = now_dt.strftime("%Y-%m-%dT%H:%M:%SZ")
        db_cache["sync_info"]["next_sync_at"] = next_dt.strftime("%Y-%m-%dT%H:%M:%SZ")
        save_oci_db_cache(db_cache)
        return db_cache

    errors: List[str] = []
    tenancy_results: List[dict] = []

    for tenancy in enabled_tenancies:
        try:
            res = sync_tenancy_databases(tenancy)
            db_cache["databases"].extend(res.get("databases", []))
            db_cache["backups"].extend(res.get("backups", []))
            tenancy_results.append({
                "tenancy_id": tenancy["id"],
                "tenancy_name": tenancy["tenancy_name"],
                "status": "ok",
                "regions": res.get("regions", []),
            })
        except Exception as exc:
            err_msg = str(exc)
            errors.append(f"{tenancy['tenancy_name']}: {err_msg}")
            tenancy_results.append({
                "tenancy_id": tenancy["id"],
                "tenancy_name": tenancy["tenancy_name"],
                "status": "error",
                "regions": [],
                "message": err_msg,
            })

    db_cache["sync_info"] = {
        "last_sync_at": now_dt.strftime("%Y-%m-%dT%H:%M:%SZ"),
        "next_sync_at": next_dt.strftime("%Y-%m-%dT%H:%M:%SZ"),
        "sync_interval_minutes": SYNC_INTERVAL_MINUTES,
        "is_syncing": False,
        "last_error": " | ".join(errors),
        "tenancy_results": tenancy_results,
    }
    save_oci_db_cache(db_cache)
    return db_cache


def _sync_lb_blocking() -> Dict[str, Any]:
    tenancies = load_tenancies()
    enabled_tenancies = [t for t in tenancies if t.get("enabled", True)]

    lb_cache = empty_lb_cache()
    now_dt = datetime.now(timezone.utc)
    next_dt = now_dt + timedelta(minutes=SYNC_INTERVAL_MINUTES)

    if not enabled_tenancies:
        lb_cache["sync_info"]["last_sync_at"] = now_dt.strftime("%Y-%m-%dT%H:%M:%SZ")
        lb_cache["sync_info"]["next_sync_at"] = next_dt.strftime("%Y-%m-%dT%H:%M:%SZ")
        save_lb_cache(lb_cache)
        return lb_cache

    errors: List[str] = []
    tenancy_results: List[dict] = []

    for tenancy in enabled_tenancies:
        try:
            res = sync_tenancy_load_balancers(tenancy)
            lb_cache["application_lbs"].extend(res["application_lbs"])
            lb_cache["network_lbs"].extend(res["network_lbs"])
            tenancy_results.append({
                "tenancy_id": tenancy["id"],
                "tenancy_name": tenancy["tenancy_name"],
                "status": "ok",
                "regions": res["regions"],
            })
        except Exception as exc:
            err_msg = str(exc)
            errors.append(f"{tenancy['tenancy_name']}: {err_msg}")
            tenancy_results.append({
                "tenancy_id": tenancy["id"],
                "tenancy_name": tenancy["tenancy_name"],
                "status": "error",
                "regions": [],
                "message": err_msg,
            })

    lb_cache["sync_info"] = {
        "last_sync_at": now_dt.strftime("%Y-%m-%dT%H:%M:%SZ"),
        "next_sync_at": next_dt.strftime("%Y-%m-%dT%H:%M:%SZ"),
        "sync_interval_minutes": SYNC_INTERVAL_MINUTES,
        "is_syncing": False,
        "last_error": " | ".join(errors),
        "tenancy_results": tenancy_results,
    }
    save_lb_cache(lb_cache)
    return lb_cache


def _compute_instances_summary(cache: Dict[str, Any]) -> Dict[str, int]:
    return {
        "instances": len(cache.get("instances", [])),
        "maintenance_events": len(cache.get("maintenance_events", [])),
        "dedicated_hosts": len(cache.get("dedicated_hosts", [])),
        "instance_configs": len(cache.get("instance_configs", [])),
        "instance_pools": len(cache.get("instance_pools", [])),
        "autoscaling_configs": len(cache.get("autoscaling_configs", [])),
        "capacity_reservations": len(cache.get("capacity_reservations", [])),
        "custom_images": len(cache.get("custom_images", [])),
        "reserved_public_ips": len(cache.get("reserved_public_ips", [])),
    }


def _sync_compute_blocking() -> Dict[str, Any]:
    tenancies = load_tenancies()
    enabled_tenancies = [t for t in tenancies if t.get("enabled", True)]

    comp_cache = empty_compute_cache()
    now_dt = datetime.now(timezone.utc)
    next_dt = now_dt + timedelta(minutes=SYNC_INTERVAL_MINUTES)

    if not enabled_tenancies:
        comp_cache["sync_info"]["last_sync_at"] = now_dt.strftime("%Y-%m-%dT%H:%M:%SZ")
        comp_cache["sync_info"]["next_sync_at"] = next_dt.strftime("%Y-%m-%dT%H:%M:%SZ")
        save_compute_cache(comp_cache)
        return comp_cache

    errors: List[str] = []
    tenancy_results: List[dict] = []

    for tenancy in enabled_tenancies:
        try:
            res = sync_tenancy_compute(tenancy)
            comp_cache["instances"].extend(res["instances"])
            comp_cache["maintenance_events"].extend(res["maintenance_events"])
            comp_cache["dedicated_hosts"].extend(res["dedicated_hosts"])
            comp_cache["instance_configs"].extend(res["instance_configs"])
            comp_cache["instance_pools"].extend(res["instance_pools"])
            comp_cache["autoscaling_configs"].extend(res["autoscaling_configs"])
            comp_cache["capacity_reservations"].extend(res["capacity_reservations"])
            comp_cache["custom_images"].extend(res["custom_images"])
            comp_cache["reserved_public_ips"].extend(res.get("reserved_public_ips", []))

            tenancy_results.append({
                "tenancy_id": tenancy["id"],
                "tenancy_name": tenancy["tenancy_name"],
                "status": "ok",
                "instances": len(res["instances"]),
                "regions": res["regions"],
            })
        except Exception as exc:
            err_msg = str(exc)
            errors.append(f"{tenancy['tenancy_name']}: {err_msg}")
            tenancy_results.append({
                "tenancy_id": tenancy["id"],
                "tenancy_name": tenancy["tenancy_name"],
                "status": "error",
                "instances": 0,
                "regions": [],
                "message": err_msg,
            })

    for tenancy in enabled_tenancies:
        try:
            met_map = collect_tenancy_instance_metrics(tenancy, comp_cache["instances"])
            for inst in comp_cache["instances"]:
                met = met_map.get(inst.get("id"))
                if met:
                    inst["cpu_percent"] = met.get("cpu_percent")
                    inst["memory_percent"] = met.get("memory_percent")
                    if met.get("monitoring_metrics") is not None:
                        inst["monitoring_metrics"] = met.get("monitoring_metrics")
                    if met.get("lifecycle_state"):
                        inst["lifecycle_state"] = met["lifecycle_state"]
                    inst["metrics_updated_at"] = met.get("metrics_updated_at")
        except Exception:
            pass

    comp_cache["sync_info"] = {
        "last_sync_at": now_dt.strftime("%Y-%m-%dT%H:%M:%SZ"),
        "next_sync_at": next_dt.strftime("%Y-%m-%dT%H:%M:%SZ"),
        "sync_interval_minutes": SYNC_INTERVAL_MINUTES,
        "is_syncing": False,
        "last_error": " | ".join(errors),
        "tenancy_results": tenancy_results,
    }
    save_compute_cache(comp_cache)
    check_cloud_instance_thresholds("OCI", comp_cache.get("instances", []))
    return comp_cache


def _sync_all_tenancies_blocking() -> Dict[str, Any]:
    with oci_sync_notification_batch():
        tenancies = load_tenancies()
        enabled_tenancies = [t for t in tenancies if t.get("enabled", True)]

        cache = empty_network_cache()
        now_dt = datetime.now(timezone.utc)
        next_dt = now_dt + timedelta(minutes=SYNC_INTERVAL_MINUTES)

        if not enabled_tenancies:
            cache["sync_info"]["last_sync_at"] = now_dt.strftime("%Y-%m-%dT%H:%M:%SZ")
            cache["sync_info"]["next_sync_at"] = next_dt.strftime("%Y-%m-%dT%H:%M:%SZ")
            save_network_cache(cache)
            _sync_compute_blocking()
            _sync_storage_blocking()
            _sync_lb_blocking()
            _sync_connectivity_blocking()
            return cache

        errors: List[str] = []
        tenancy_results: List[dict] = []
        updated_tenancies = list(tenancies)

        for idx, tenancy in enumerate(updated_tenancies):
            if not tenancy.get("enabled", True):
                continue
            try:
                res = sync_tenancy_networking(tenancy)
                cache["vcns"].extend(res["vcns"])
                cache["subnets"].extend(res["subnets"])
                cache["route_tables"].extend(res["route_tables"])
                cache["security_lists"].extend(res["security_lists"])
                cache["nsgs"].extend(res["nsgs"])
                cache["gateways"].extend(res["gateways"])
                cache["private_service_accesses"].extend(res.get("private_service_accesses", []))

                tenancy["auth_status"] = "Authenticated"
                tenancy["auth_message"] = (
                    f"Synced {len(res['vcns'])} VCN(s) across {len(res['regions'])} region(s)"
                )
                tenancy["last_synced_at"] = now_dt.strftime("%Y-%m-%dT%H:%M:%SZ")
                updated_tenancies[idx] = tenancy

                tenancy_results.append({
                    "tenancy_id": tenancy["id"],
                    "tenancy_name": tenancy["tenancy_name"],
                    "status": "ok",
                    "regions": res["regions"],
                    "vcns": len(res["vcns"]),
                    "subnets": len(res["subnets"]),
                    "message": tenancy["auth_message"],
                })
            except Exception as exc:
                err_msg = str(exc)
                errors.append(f"{tenancy['tenancy_name']}: {err_msg}")
                tenancy["auth_status"] = "Sync Error"
                tenancy["auth_message"] = err_msg
                updated_tenancies[idx] = tenancy

                tenancy_results.append({
                    "tenancy_id": tenancy["id"],
                    "tenancy_name": tenancy["tenancy_name"],
                    "status": "error",
                    "regions": [],
                    "vcns": 0,
                    "subnets": 0,
                    "message": err_msg,
                })

        save_tenancies(updated_tenancies)
        cache["sync_info"] = {
            "last_sync_at": now_dt.strftime("%Y-%m-%dT%H:%M:%SZ"),
            "next_sync_at": next_dt.strftime("%Y-%m-%dT%H:%M:%SZ"),
            "sync_interval_minutes": SYNC_INTERVAL_MINUTES,
            "is_syncing": False,
            "last_error": " | ".join(errors),
            "tenancy_results": tenancy_results,
        }
        save_network_cache(cache)
        _sync_compute_blocking()
        _sync_storage_blocking()
        _sync_lb_blocking()
        _sync_connectivity_blocking()
        _sync_oci_db_blocking()
        return cache


async def run_sync_locked() -> Dict[str, Any]:
    async with _get_domain_lock("network"):
        return await asyncio.to_thread(_sync_all_tenancies_blocking)


async def run_compute_sync_locked() -> Dict[str, Any]:
    async with _get_domain_lock("compute"):
        return await asyncio.to_thread(_sync_compute_blocking)


async def run_storage_sync_locked() -> Dict[str, Any]:
    async with _get_domain_lock("storage"):
        return await asyncio.to_thread(_sync_storage_blocking)


async def run_lb_sync_locked() -> Dict[str, Any]:
    async with _get_domain_lock("lb"):
        return await asyncio.to_thread(_sync_lb_blocking)


async def run_connectivity_sync_locked() -> Dict[str, Any]:
    async with _get_domain_lock("connectivity"):
        return await asyncio.to_thread(_sync_connectivity_blocking)


async def run_oci_db_sync_locked() -> Dict[str, Any]:
    async with _get_domain_lock("databases"):
        return await asyncio.to_thread(_sync_oci_db_blocking)


OCI_SERVICE_INTERVALS_MINUTES = {
    "compute": 5,
    "lb": 5,
    "connectivity": 5,
    "databases": 10,
    "oracle_services": 10,
    "network": 30,
    "storage": 60,
    "security": 5,
}


async def _sync_one_tenant_oci(acct_id: str, sem: asyncio.Semaphore) -> None:
    from secrets_crypto import is_tenant_dek_locked
    if is_tenant_dek_locked(acct_id):
        return
    async with sem:
        ctx_tok = set_current_account_id(acct_id)
        try:
            tenancies = load_tenancies()
            if not any(t.get("enabled", True) for t in tenancies):
                return
            now_utc = datetime.now(timezone.utc)
            jobs = [
                ("compute", load_compute_cache, run_compute_sync_locked, OCI_SERVICE_INTERVALS_MINUTES["compute"] * 60),
                ("lb", load_lb_cache, run_lb_sync_locked, OCI_SERVICE_INTERVALS_MINUTES["lb"] * 60),
                ("connectivity", load_connectivity_cache, run_connectivity_sync_locked, OCI_SERVICE_INTERVALS_MINUTES["connectivity"] * 60),
                ("databases", load_oci_db_cache, run_oci_db_sync_locked, OCI_SERVICE_INTERVALS_MINUTES["databases"] * 60),
                ("oracle_services", load_oracle_services_cache, run_oracle_services_sync_locked, OCI_SERVICE_INTERVALS_MINUTES["oracle_services"] * 60),
                ("network", load_network_cache, run_sync_locked, OCI_SERVICE_INTERVALS_MINUTES["network"] * 60),
                ("storage", load_storage_cache, run_storage_sync_locked, OCI_SERVICE_INTERVALS_MINUTES["storage"] * 60),
                ("security", load_security_cache, run_security_sync_locked, OCI_SERVICE_INTERVALS_MINUTES["security"] * 60),
            ]
            for svc_name, loader, runner, interval_sec in jobs:
                try:
                    cobj = loader()
                    last_sync = (cobj.get("sync_info") or {}).get("last_sync_at")
                    due = not last_sync
                    if last_sync:
                        try:
                            last_dt = datetime.strptime(last_sync, "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=timezone.utc)
                            due = (now_utc - last_dt).total_seconds() >= interval_sec
                        except Exception:
                            due = True
                    if due:
                        await runner()
                except Exception:
                    pass
        finally:
            reset_current_account_id(ctx_tok)


async def periodic_oci_sync_loop() -> None:
    """Bounded-parallel per-tenant OCI background sync loop (scales dynamically for 10-30+ tenants)."""
    from tenant_context import get_dynamic_sync_concurrency
    while True:
        try:
            acct_ids = list_active_account_ids()
            sem = asyncio.Semaphore(get_dynamic_sync_concurrency(len(acct_ids)))
            await asyncio.gather(*[_sync_one_tenant_oci(a, sem) for a in acct_ids], return_exceptions=True)
        except Exception:
            pass

        await asyncio.sleep(60)


def _refresh_instance_metrics_blocking() -> None:
    tenancies = [t for t in load_tenancies() if t.get("enabled", True)]
    if not tenancies:
        return
    comp_cache = load_compute_cache()
    insts = comp_cache.get("instances", [])
    if not insts:
        return
    combined: Dict[str, dict] = {}
    for tenancy in tenancies:
        try:
            combined.update(collect_tenancy_instance_metrics(tenancy, insts))
        except Exception:
            pass
    if not combined:
        return
    for inst in insts:
        met = combined.get(inst.get("id"))
        if met:
            inst["cpu_percent"] = met.get("cpu_percent")
            inst["memory_percent"] = met.get("memory_percent")
            if met.get("monitoring_metrics") is not None:
                inst["monitoring_metrics"] = met.get("monitoring_metrics")
            if met.get("lifecycle_state"):
                inst["lifecycle_state"] = met["lifecycle_state"]
            inst["metrics_updated_at"] = met.get("metrics_updated_at")
    save_compute_cache(comp_cache)
    check_cloud_instance_thresholds("OCI", insts)


async def periodic_instance_metrics_loop() -> None:
    """Refresh per-instance CPU, Memory, and lifecycle state from OCI Monitoring every 60 seconds."""
    await asyncio.sleep(3)
    while True:
        try:
            if not _get_domain_lock("connectivity").locked():
                await asyncio.to_thread(_refresh_instance_metrics_blocking)
        except Exception:
            pass
        await asyncio.sleep(60)


async def periodic_ipsec_status_loop() -> None:
    """Refresh Customer Connectivity IPsec connections & tunnel UP/DOWN status every 5 minutes."""
    await asyncio.sleep(300)
    while True:
        try:
            tenancies = load_tenancies()
            if any(t.get("enabled", True) for t in tenancies):
                await run_connectivity_sync_locked()
        except Exception:
            pass
        await asyncio.sleep(300)


@asynccontextmanager
async def lifespan(_app: FastAPI):
    role = (os.environ.get("NMON_ROLE") or "all").strip().lower()
    if role == "api":
        try:
            from firewall_engine.router import init_threat_db, init_alert_db, threat_matcher
            init_threat_db()
            init_alert_db()
            threat_matcher.load()
        except Exception:
            pass
        yield
        return

    task = asyncio.create_task(periodic_oci_sync_loop())
    inst_metrics_task = asyncio.create_task(periodic_instance_metrics_loop())
    ipsec_status_task = asyncio.create_task(periodic_ipsec_status_loop())
    backup_task = asyncio.create_task(periodic_backup_loop())
    await start_firewall_engine()
    await start_snmp_engine()
    start_costing_scheduler()
    await start_aws_sync()
    threading.Thread(target=send_platform_boot_alert, daemon=True).start()
    try:
        yield
    finally:
        await stop_aws_sync()
        await stop_costing_scheduler()
        await stop_snmp_engine()
        await stop_firewall_engine()
        for bg in (task, inst_metrics_task, ipsec_status_task, backup_task):
            bg.cancel()
            try:
                await bg
            except asyncio.CancelledError:
                pass


app = FastAPI(title="N-Monitor API", lifespan=lifespan)


@app.middleware("http")
async def tenant_isolation_middleware(request: Request, call_next):
    tok_hdr = request.headers.get("x-auth-token") or ""
    if not tok_hdr:
        auth_hdr = request.headers.get("authorization") or ""
        if auth_hdr.lower().startswith("bearer "):
            tok_hdr = auth_hdr[7:].strip()
    from user_auth import resolve_session_user
    resolved = resolve_session_user(tok_hdr)
    acct_id = resolved[0] if resolved else "default"
    user_obj = resolved[2] if resolved else None
    ctx_tok = set_current_account_id(acct_id)
    req_path = request.url.path or ""
    track_ops = not (req_path.startswith("/api/ops-admin") or req_path == "/ops-admin")
    op_t0 = begin_api_request() if track_ops else 0.0
    op_status = 500
    try:
        if user_obj and request.method.upper() in ("POST", "PUT", "PATCH", "DELETE"):
            path = (request.url.path or "").lower()
            role = str(user_obj.get("role") or "Operator").strip().lower()
            if not path.startswith("/api/auth/"):
                if role == "viewer":
                    from fastapi.responses import JSONResponse
                    op_status = 403
                    return JSONResponse(status_code=403, content={"detail": "Viewer role has read-only access."})
                if role == "operator":
                    op_allowed = (
                        path.endswith("/sync")
                        or "/sync/" in path
                        or "/track" in path
                        or "/dot" in path
                        or path.startswith("/api/monitoring/")
                        or path == "/api/notifications/test"
                    )
                    if not op_allowed:
                        from fastapi.responses import JSONResponse
                        op_status = 403
                        return JSONResponse(
                            status_code=403,
                            content={"detail": "Operator role cannot modify credentials, devices, or system configuration. Contact your workspace Admin."},
                        )
        resp = await call_next(request)
        op_status = getattr(resp, "status_code", 200)
        return resp
    finally:
        if track_ops:
            end_api_request(op_t0, request.method.upper(), req_path, acct_id, op_status)
        reset_current_account_id(ctx_tok)

app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)
app.include_router(fw_router)
app.include_router(threat_router)
app.include_router(user_router)
app.include_router(snmp_router)
app.include_router(monitoring_router)
app.include_router(costing_router)
app.include_router(aws_router)
app.include_router(notifications_router)
app.include_router(oci_excel_router)
app.include_router(ops_router)


class TenancyValidatePayload(BaseModel):
    user_ocid: str
    tenancy_ocid: str
    region: str
    fingerprint: str
    private_key_pem: Optional[str] = ""
    edit_id: Optional[str] = None


class TenancyCreate(BaseModel):
    user_ocid: str
    tenancy_ocid: str
    region: str
    fingerprint: str
    private_key_pem: str
    tenancy_name: Optional[str] = None
    user_name: Optional[str] = None
    enabled: bool = True


class TenancyUpdate(BaseModel):
    tenancy_name: Optional[str] = None
    tenancy_ocid: Optional[str] = None
    user_name: Optional[str] = None
    user_ocid: Optional[str] = None
    fingerprint: Optional[str] = None
    region: Optional[str] = None
    private_key_pem: Optional[str] = None
    enabled: Optional[bool] = None


@app.get("/")
def serve_ui():
    """Serve the frontend HTML when accessed over HTTP."""
    if os.path.exists(FRONTEND_INDEX):
        return FileResponse(
            FRONTEND_INDEX,
            media_type="text/html",
            headers={"Cache-Control": "no-store, no-cache, must-revalidate"},
        )
    raise HTTPException(status_code=404, detail="Frontend index.html not found.")


@app.get("/n-monitor-logo.jpg")
def serve_logo():
    """Serve the N-Monitor brand logo image."""
    logo_path = os.path.join(os.path.dirname(FRONTEND_INDEX), "n-monitor-logo.jpg")
    if os.path.exists(logo_path):
        return FileResponse(
            logo_path,
            media_type="image/jpeg",
            headers={"Cache-Control": "public, max-age=3600"},
        )
    raise HTTPException(status_code=404, detail="Logo not found.")


BACKUP_DIR = os.path.join(os.path.dirname(os.path.abspath(__file__)), "backups")
BACKUP_KEEP_LAST = 7


def _list_backups_blocking() -> List[Dict[str, Any]]:
    if not os.path.isdir(BACKUP_DIR):
        return []
    out: List[Dict[str, Any]] = []
    for entry in sorted(os.listdir(BACKUP_DIR), reverse=True):
        full = os.path.join(BACKUP_DIR, entry)
        if not os.path.isdir(full) or not entry.startswith("backup_"):
            continue
        files = []
        tot_bytes = 0
        for root, _dirs, fnames in os.walk(full):
            for fn in fnames:
                fp = os.path.join(root, fn)
                try:
                    sz = os.path.getsize(fp)
                except OSError:
                    sz = 0
                tot_bytes += sz
                files.append(os.path.relpath(fp, full))
        out.append({
            "name": entry,
            "path": full,
            "created_at": datetime.fromtimestamp(os.path.getmtime(full), timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
            "file_count": len(files),
            "size_mb": round(tot_bytes / (1024 * 1024), 2),
            "files": sorted(files),
        })
    return out


def create_system_backup_blocking(keep_last: int = BACKUP_KEEP_LAST) -> Dict[str, Any]:
    """Create a hot SQLite + configuration snapshot backup and rotate old snapshots."""
    base_dir = get_tenant_dir()
    os.makedirs(BACKUP_DIR, exist_ok=True)
    ts_str = datetime.now(timezone.utc).strftime("%Y%m%d_%H%M%SZ")
    dest_dir = os.path.join(BACKUP_DIR, f"backup_{ts_str}")
    os.makedirs(dest_dir, exist_ok=True)

    backed_up: List[str] = []
    for db_name in ("monitoring_events.db", "snmp_metrics.db"):
        src_db = os.path.join(base_dir, db_name)
        if os.path.exists(src_db):
            dst_db = os.path.join(dest_dir, db_name)
            src_conn = sqlite3.connect(src_db, timeout=15)
            dst_conn = sqlite3.connect(dst_db)
            try:
                src_conn.backup(dst_conn)
                backed_up.append(db_name)
            finally:
                dst_conn.close()
                src_conn.close()

    for rel_cfg in (
        "tenancies.json",
        "aws_accounts.json",
        "notifications_config.json",
        "users.json",
        "snmp_targets.json",
        os.path.join("firewall_engine", "firewalls.json"),
    ):
        src_cfg = os.path.join(base_dir, rel_cfg)
        if os.path.exists(src_cfg):
            dst_cfg = os.path.join(dest_dir, os.path.basename(rel_cfg))
            shutil.copy2(src_cfg, dst_cfg)
            backed_up.append(os.path.basename(rel_cfg))

    all_bkps = sorted(
        [d for d in os.listdir(BACKUP_DIR) if d.startswith("backup_") and os.path.isdir(os.path.join(BACKUP_DIR, d))],
        reverse=True,
    )
    for stale in all_bkps[max(1, int(keep_last)):]:
        shutil.rmtree(os.path.join(BACKUP_DIR, stale), ignore_errors=True)

    tot_bytes = sum(
        os.path.getsize(os.path.join(dest_dir, fn))
        for fn in os.listdir(dest_dir)
        if os.path.isfile(os.path.join(dest_dir, fn))
    )
    return {
        "status": "ok",
        "name": f"backup_{ts_str}",
        "created_at": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "file_count": len(backed_up),
        "files": backed_up,
        "size_mb": round(tot_bytes / (1024 * 1024), 2),
    }


async def periodic_backup_loop() -> None:
    """Run an automatic daily hot backup (and initial startup backup if >24h old)."""
    while True:
        try:
            existing = await asyncio.to_thread(_list_backups_blocking)
            needs_backup = True
            if existing:
                try:
                    latest_dt = datetime.strptime(existing[0]["created_at"], "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=timezone.utc)
                    if (datetime.now(timezone.utc) - latest_dt).total_seconds() < 86400:
                        needs_backup = False
                except Exception:
                    pass
            if needs_backup:
                await asyncio.to_thread(create_system_backup_blocking)
        except Exception as exc:
            print(f"[Backup] Auto-backup error: {exc}", flush=True)
        await asyncio.sleep(3600)


@app.get("/api/health")
def health_check():
    base_dir = get_tenant_dir()
    du = shutil.disk_usage(base_dir)
    db_stats: Dict[str, Any] = {}
    for db_name in ("monitoring_events.db", "snmp_metrics.db"):
        p = os.path.join(base_dir, db_name)
        if os.path.exists(p):
            ok = False
            try:
                c = sqlite3.connect(p, timeout=5)
                res = c.execute("PRAGMA quick_check").fetchone()
                c.close()
                ok = bool(res and res[0] == "ok")
            except Exception:
                ok = False
            db_stats[db_name] = {
                "size_mb": round(os.path.getsize(p) / (1024 * 1024), 2),
                "integrity": "ok" if ok else "error",
            }
    backups = _list_backups_blocking()
    tenancies = load_tenancies()
    return {
        "status": "ok",
        "uptime_seconds": int(time.time() - _APP_START_TS),
        "sync_interval_minutes": SYNC_INTERVAL_MINUTES,
        "oci_tenancies_total": len(tenancies),
        "oci_tenancies_enabled": sum(1 for t in tenancies if t.get("enabled", True)),
        "disk": {
            "total_gb": round(du.total / (1024 ** 3), 2),
            "used_gb": round(du.used / (1024 ** 3), 2),
            "free_gb": round(du.free / (1024 ** 3), 2),
            "used_pct": round((du.used / du.total) * 100, 1) if du.total else 0.0,
        },
        "databases": db_stats,
        "backups_retained": len(backups),
        "last_backup": backups[0] if backups else None,
    }


@app.post("/api/system/backup")
async def trigger_system_backup():
    return await asyncio.to_thread(create_system_backup_blocking)


@app.get("/api/system/backups")
async def list_system_backups():
    return {"backups": await asyncio.to_thread(_list_backups_blocking)}


@app.get("/api/tenancies/oci")
def list_oci_tenancies():
    return [sanitize_tenancy(item) for item in load_tenancies()]


@app.post("/api/tenancies/oci/validate")
async def validate_oci_payload(payload: TenancyValidatePayload):
    pem = (payload.private_key_pem or "").strip()
    if not pem and payload.edit_id:
        for existing in load_tenancies():
            if existing["id"] == payload.edit_id:
                pem = existing.get("private_key_pem", "")
                break

    required_fields = {
        "User OCID": payload.user_ocid.strip(),
        "Tenancy OCID": payload.tenancy_ocid.strip(),
        "Region": payload.region.strip(),
        "Fingerprint": payload.fingerprint.strip(),
        "Key": pem,
    }
    missing = [label for label, val in required_fields.items() if not val]
    if missing:
        raise HTTPException(
            status_code=400,
            detail=f"Missing required field(s): {', '.join(missing)}.",
        )

    candidate = {
        "user_ocid": required_fields["User OCID"],
        "tenancy_ocid": required_fields["Tenancy OCID"],
        "region": required_fields["Region"],
        "fingerprint": required_fields["Fingerprint"],
        "private_key_pem": required_fields["Key"],
    }

    is_valid, info = await asyncio.to_thread(validate_oci_credentials, candidate)
    if not is_valid:
        raise HTTPException(status_code=400, detail=info.get("message", "Validation failed."))

    return {
        "valid": True,
        "tenancy_name": info["tenancy_name"],
        "user_name": info["user_name"],
        "region": info["region"],
        "message": info["message"],
    }


@app.post("/api/tenancies/oci")
async def create_oci_tenancy(payload: TenancyCreate):
    required_fields = {
        "User OCID": payload.user_ocid.strip(),
        "Tenancy OCID": payload.tenancy_ocid.strip(),
        "Region": payload.region.strip(),
        "Fingerprint": payload.fingerprint.strip(),
        "Key": payload.private_key_pem.strip(),
    }
    missing = [label for label, val in required_fields.items() if not val]
    if missing:
        raise HTTPException(
            status_code=400,
            detail=f"Missing required field(s): {', '.join(missing)}.",
        )

    from user_auth import get_tenant_quotas
    existing_tenancies = load_tenancies()
    quotas = get_tenant_quotas()
    max_oci = int(quotas.get("max_oci_tenancies", 5))
    if len(existing_tenancies) >= max_oci:
        raise HTTPException(
            status_code=403,
            detail=f"OCI tenancy quota exceeded ({len(existing_tenancies)}/{max_oci} configured). Contact administrator to increase quota.",
        )

    candidate = normalize_tenancy_fields({
        "id": str(uuid.uuid4()),
        "provider": "OCI",
        "tenancy_name": (payload.tenancy_name or "").strip(),
        "tenancy_ocid": required_fields["Tenancy OCID"],
        "user_name": (payload.user_name or "").strip(),
        "user_ocid": required_fields["User OCID"],
        "fingerprint": required_fields["Fingerprint"],
        "region": required_fields["Region"],
        "private_key_pem": required_fields["Key"],
        "enabled": payload.enabled,
    })

    is_valid, info = await asyncio.to_thread(validate_oci_credentials, candidate)
    if not is_valid:
        raise HTTPException(status_code=400, detail=info.get("message", "Validation failed."))

    candidate["tenancy_name"] = info["tenancy_name"]
    candidate["user_name"] = info["user_name"]
    candidate["auth_status"] = "Authenticated"
    candidate["auth_message"] = info["message"]
    candidate["last_validated_at"] = utc_now_iso()

    items = load_tenancies()
    items.append(candidate)
    save_tenancies(items)

    if candidate["enabled"]:
        acct_ctx = get_current_account_id()
        async def _bg_initial_oci_sync() -> None:
            tok_bg = set_current_account_id(acct_ctx)
            try:
                await run_sync_locked()
                try:
                    from costing_engine import sync_oci_costing
                    await sync_oci_costing(manual=False)
                except Exception:
                    pass
            except Exception:
                pass
            finally:
                reset_current_account_id(tok_bg)
        asyncio.create_task(_bg_initial_oci_sync())

    return sanitize_tenancy(candidate)


@app.put("/api/tenancies/oci/{item_id}")
async def update_oci_tenancy(item_id: str, payload: TenancyUpdate):
    items = load_tenancies()
    for idx, item in enumerate(items):
        if item["id"] != item_id:
            continue

        candidate = dict(item)
        updatable = {
            "tenancy_ocid": payload.tenancy_ocid,
            "user_ocid": payload.user_ocid,
            "fingerprint": payload.fingerprint,
            "region": payload.region,
        }
        for key, value in updatable.items():
            if value is not None:
                cleaned = value.strip()
                if not cleaned:
                    raise HTTPException(status_code=400, detail=f"{key} cannot be empty.")
                candidate[key] = cleaned

        if payload.private_key_pem is not None and payload.private_key_pem.strip() != "":
            candidate["private_key_pem"] = payload.private_key_pem.strip()
        if payload.enabled is not None:
            candidate["enabled"] = payload.enabled

        candidate = normalize_tenancy_fields(candidate)
        if candidate.get("enabled", True):
            is_valid, info = await asyncio.to_thread(validate_oci_credentials, candidate)
            if not is_valid:
                raise HTTPException(status_code=400, detail=info.get("message", "Validation failed."))
            candidate["tenancy_name"] = info["tenancy_name"]
            candidate["user_name"] = info["user_name"]
            candidate["auth_status"] = "Authenticated"
            candidate["auth_message"] = info["message"]
            candidate["last_validated_at"] = utc_now_iso()

        items[idx] = candidate
        save_tenancies(items)

        await run_sync_locked()
        for refreshed in load_tenancies():
            if refreshed["id"] == item_id:
                return sanitize_tenancy(refreshed)
        return sanitize_tenancy(candidate)

    raise HTTPException(status_code=404, detail="Tenancy configuration not found.")


@app.post("/api/tenancies/oci/{item_id}/validate")
async def validate_oci_tenancy_endpoint(item_id: str):
    items = load_tenancies()
    for idx, item in enumerate(items):
        if item["id"] == item_id:
            is_valid, info = await asyncio.to_thread(validate_oci_credentials, item)
            if is_valid:
                item["tenancy_name"] = info["tenancy_name"]
                item["user_name"] = info["user_name"]
                item["auth_status"] = "Authenticated"
                item["auth_message"] = info["message"]
            else:
                item["auth_status"] = "Auth Error"
                item["auth_message"] = info.get("message", "Validation failed.")
            item["last_validated_at"] = utc_now_iso()
            items[idx] = item
            save_tenancies(items)
            if not is_valid:
                raise HTTPException(status_code=400, detail=item["auth_message"])
            return sanitize_tenancy(item)
    raise HTTPException(status_code=404, detail="Tenancy configuration not found.")


@app.patch("/api/tenancies/oci/{item_id}/toggle")
async def toggle_oci_tenancy(item_id: str):
    items = load_tenancies()
    for idx, item in enumerate(items):
        if item["id"] == item_id:
            item["enabled"] = not item.get("enabled", True)
            items[idx] = item
            save_tenancies(items)
            await run_sync_locked()
            return {"id": item_id, "enabled": item["enabled"]}
    raise HTTPException(status_code=404, detail="Tenancy configuration not found.")


@app.delete("/api/tenancies/oci/{item_id}")
async def delete_oci_tenancy(item_id: str):
    items = load_tenancies()
    removed = next((i for i in items if i["id"] == item_id), None)
    new_items = [i for i in items if i["id"] != item_id]
    if len(new_items) == len(items):
        raise HTTPException(status_code=404, detail="Tenancy configuration not found.")
    save_tenancies(new_items)
    if removed:
        purge_cloud_baseline(
            "OCI",
            tenancy_id=str(removed.get("id") or ""),
            tenancy_name=str(removed.get("tenancy_name") or ""),
            clear_all=(len(new_items) == 0),
        )
    await run_sync_locked()
    return {"deleted": True, "id": item_id}


def _sync_single_oci_tenancy_blocking(item_id: str) -> Dict[str, Any]:
    tenancies = load_tenancies()
    target = next((t for t in tenancies if t.get("id") == item_id), None)
    if not target:
        raise HTTPException(status_code=404, detail="Tenancy configuration not found.")
    if not target.get("enabled", True):
        raise HTTPException(status_code=400, detail="Tenancy is disabled. Enable it before syncing.")

    now_dt = datetime.now(timezone.utc)
    now_iso = now_dt.strftime("%Y-%m-%dT%H:%M:%SZ")
    next_iso = (now_dt + timedelta(minutes=SYNC_INTERVAL_MINUTES)).strftime("%Y-%m-%dT%H:%M:%SZ")

    def _merge_cache(cache_obj: dict, list_keys: List[str], new_res: dict) -> dict:
        for k in list_keys:
            existing = [x for x in (cache_obj.get(k) or []) if x.get("tenancy_id") != item_id]
            existing.extend(new_res.get(k, []))
            cache_obj[k] = existing
        si = cache_obj.setdefault("sync_info", {})
        si["last_sync_at"] = now_iso
        si["next_sync_at"] = next_iso
        si["sync_interval_minutes"] = SYNC_INTERVAL_MINUTES
        return cache_obj

    errors: List[str] = []
    domains_cfg = [
        ("network", sync_tenancy_networking, load_network_cache, save_network_cache,
         ["vcns", "subnets", "route_tables", "security_lists", "nsgs", "gateways", "private_service_accesses"]),
        ("compute", sync_tenancy_compute, load_compute_cache, save_compute_cache,
         ["instances", "maintenance_events", "dedicated_hosts", "instance_configs",
          "instance_pools", "autoscaling_configs", "capacity_reservations", "custom_images", "reserved_public_ips"]),
        ("storage", sync_tenancy_storage, load_storage_cache, save_storage_cache,
         ["block_volumes", "block_volume_backups", "block_volume_replicas",
          "boot_volumes", "boot_volume_backups", "boot_volume_replicas",
          "volume_groups", "volume_group_backups", "volume_group_replicas", "backup_policies",
          "file_systems", "mount_targets", "outbound_connectors", "snapshot_policies",
          "buckets", "private_endpoints"]),
        ("load_balancers", sync_tenancy_load_balancers, load_lb_cache, save_lb_cache,
         ["load_balancers", "network_load_balancers"]),
        ("connectivity", sync_tenancy_connectivity, load_connectivity_cache, save_connectivity_cache,
         ["ipsec_connections", "cpes", "drgs", "api_gateways", "apis", "kubernetes_clusters",
          "virtual_circuits", "cross_connect_groups", "cross_connects"]),
        ("security", sync_tenancy_security, load_security_cache, save_security_cache,
         ["network_firewalls", "waf_firewalls", "identity_domains", "network_sources", "iam_policies", "compartments"]),
        ("databases", sync_tenancy_databases, load_oci_db_cache, save_oci_db_cache,
         ["databases", "backups"]),
        ("oracle_services", sync_tenancy_oracle_services, load_oracle_services_cache, save_oracle_services_cache,
         ["functions_apps", "container_instances", "ocir_repos", "artifact_repos", "stream_pools", "streams", "kafka_connect_configs", "connectors", "queues"]),
    ]
    from concurrent.futures import ThreadPoolExecutor, as_completed
    results_map: Dict[str, Any] = {}
    with ThreadPoolExecutor(max_workers=6) as pool:
        futs = {pool.submit(fn, target): dname for dname, fn, _l, _s, _k in domains_cfg}
        for fut in as_completed(futs):
            dname = futs[fut]
            try:
                results_map[dname] = fut.result()
            except Exception as exc:
                errors.append(f"{dname}: {exc}")

    for dname, _fn, loader, saver, keys in domains_cfg:
        if dname not in results_map:
            continue
        try:
            cobj = loader()
            _merge_cache(cobj, keys, results_map[dname])
            saver(cobj)
        except Exception as exc:
            errors.append(f"{dname}: {exc}")

    target["auth_status"] = "Authenticated" if not errors else "Partial"
    target["last_synced_at"] = now_iso
    save_tenancies([target if t.get("id") == item_id else t for t in tenancies])
    return {"status": "ok" if not errors else "partial", "tenancy_id": item_id, "last_sync_at": now_iso, "errors": errors}


@app.post("/api/tenancies/{item_id}/sync")
async def sync_single_tenancy(item_id: str):
    async with _get_domain_lock(f"tenancy:{item_id}"):
        return await asyncio.to_thread(_sync_single_oci_tenancy_blocking, item_id)


@app.get("/api/network/oci")
def get_oci_network():
    cache = load_network_cache()
    return {
        "summary": _compute_summary(cache),
        **cache,
    }


def _run_scoped_oci_sync(
    fn,
    empty_fn,
    loader,
    saver,
    keys: List[str],
    tenancy_id: Optional[str] = None,
    region: Optional[str] = None,
) -> Dict[str, Any]:
    """Sync one OCI domain, optionally scoped to a single tenancy_id and/or region."""
    t_filter = tenancy_id if tenancy_id and tenancy_id != "ALL" else None
    r_filter = region if region and region != "ALL" else None

    tenancies = load_tenancies()
    enabled_tenancies = [t for t in tenancies if t.get("enabled", True)]
    if t_filter:
        enabled_tenancies = [t for t in enabled_tenancies if t.get("id") == t_filter]
    if r_filter:
        enabled_tenancies = [{**t, "_region_filter": r_filter} for t in enabled_tenancies]

    now_dt = datetime.now(timezone.utc)
    next_dt = now_dt + timedelta(minutes=SYNC_INTERVAL_MINUTES)
    now_iso = now_dt.strftime("%Y-%m-%dT%H:%M:%SZ")
    next_iso = next_dt.strftime("%Y-%m-%dT%H:%M:%SZ")

    # Full un-scoped sync starts fresh; scoped sync preserves other tenancies/regions
    cache = empty_fn() if (not t_filter and not r_filter) else loader()
    for k in keys:
        if k not in cache or not isinstance(cache[k], list):
            cache[k] = []

    if t_filter or r_filter:
        def _keep_item(item: dict) -> bool:
            if not isinstance(item, dict):
                return True
            t_match = (not t_filter) or (item.get("tenancy_id") == t_filter)
            r_match = (not r_filter) or ((item.get("region") or item.get("home_region")) == r_filter)
            return not (t_match and r_match)

        for k in keys:
            cache[k] = [it for it in cache[k] if _keep_item(it)]

    errors: List[str] = []
    tenancy_results: List[dict] = []
    for tenancy in enabled_tenancies:
        try:
            res = fn(tenancy)
            for k in keys:
                cache[k].extend(res.get(k, []))
            tenancy_results.append({
                "tenancy_id": tenancy["id"],
                "tenancy_name": tenancy["tenancy_name"],
                "status": "ok",
                "regions": res.get("regions", []),
            })
        except Exception as exc:
            errors.append(f"{tenancy.get('tenancy_name', tenancy.get('id'))}: {exc}")
            tenancy_results.append({
                "tenancy_id": tenancy["id"],
                "tenancy_name": tenancy["tenancy_name"],
                "status": "error",
                "regions": [],
                "message": str(exc),
            })

    cache["sync_info"] = {
        "last_sync_at": now_iso,
        "next_sync_at": next_iso,
        "sync_interval_minutes": SYNC_INTERVAL_MINUTES,
        "is_syncing": False,
        "last_error": " | ".join(errors),
        "tenancy_results": tenancy_results,
    }
    saver(cache)
    return cache


@app.post("/api/network/sync")
async def trigger_oci_network_sync(tenancy_id: Optional[str] = None, region: Optional[str] = None):
    if (tenancy_id and tenancy_id != "ALL") or (region and region != "ALL"):
        async with _get_domain_lock("network"):
            cache = await asyncio.to_thread(
                _run_scoped_oci_sync,
                sync_tenancy_networking,
                empty_network_cache,
                load_network_cache,
                save_network_cache,
                ["vcns", "subnets", "route_tables", "security_lists", "nsgs", "gateways", "private_service_accesses"],
                tenancy_id,
                region,
            )
    else:
        cache = await run_sync_locked()
    return {"summary": _compute_summary(cache), **cache}


@app.get("/api/instances/oci")
def get_oci_instances():
    cache = load_compute_cache()
    return {
        "summary": _compute_instances_summary(cache),
        **cache,
    }


@app.post("/api/instances/sync")
async def trigger_oci_instances_sync(tenancy_id: Optional[str] = None, region: Optional[str] = None):
    if (tenancy_id and tenancy_id != "ALL") or (region and region != "ALL"):
        async with _get_domain_lock("compute"):
            cache = await asyncio.to_thread(
                _run_scoped_oci_sync,
                sync_tenancy_compute,
                empty_compute_cache,
                load_compute_cache,
                save_compute_cache,
                ["instances", "maintenance_events", "dedicated_hosts", "instance_configs", "instance_pools", "autoscaling_configs", "capacity_reservations", "custom_images", "reserved_public_ips"],
                tenancy_id,
                region,
            )
    else:
        cache = await run_compute_sync_locked()
    return {"summary": _compute_instances_summary(cache), **cache}


@app.get("/api/storage/oci")
def get_oci_storage():
    cache = load_storage_cache()
    return {
        "summary": _compute_storage_summary(cache),
        **cache,
    }


@app.post("/api/storage/sync")
async def trigger_oci_storage_sync(tenancy_id: Optional[str] = None, region: Optional[str] = None):
    if (tenancy_id and tenancy_id != "ALL") or (region and region != "ALL"):
        async with _get_domain_lock("storage"):
            cache = await asyncio.to_thread(
                _run_scoped_oci_sync,
                sync_tenancy_storage,
                empty_storage_cache,
                load_storage_cache,
                save_storage_cache,
                ["block_volumes", "block_volume_backups", "block_volume_replicas", "boot_volumes", "boot_volume_backups", "boot_volume_replicas", "volume_groups", "volume_group_backups", "volume_group_replicas", "backup_policies", "file_systems", "mount_targets", "outbound_connectors", "snapshot_policies", "buckets", "private_endpoints"],
                tenancy_id,
                region,
            )
    else:
        cache = await run_storage_sync_locked()
    return {"summary": _compute_storage_summary(cache), **cache}


@app.get("/api/load-balancers/oci")
def get_oci_load_balancers():
    cache = load_lb_cache()
    return {
        "summary": _compute_lb_summary(cache),
        **cache,
    }


@app.post("/api/load-balancers/sync")
async def trigger_oci_lb_sync(tenancy_id: Optional[str] = None, region: Optional[str] = None):
    if (tenancy_id and tenancy_id != "ALL") or (region and region != "ALL"):
        async with _get_domain_lock("lb"):
            cache = await asyncio.to_thread(
                _run_scoped_oci_sync,
                sync_tenancy_load_balancers,
                empty_lb_cache,
                load_lb_cache,
                save_lb_cache,
                ["application_lbs", "network_lbs"],
                tenancy_id,
                region,
            )
    else:
        cache = await run_lb_sync_locked()
    return {"summary": _compute_lb_summary(cache), **cache}


@app.get("/api/connectivity/oci")
def get_oci_connectivity():
    cache = load_connectivity_cache()
    return {
        "summary": _compute_connectivity_summary(cache),
        **cache,
    }


def _load_oke_metrics_history() -> Dict[str, Any]:
    if not os.path.exists(OKE_METRICS_HISTORY_FILE):
        return {}
    try:
        with open(OKE_METRICS_HISTORY_FILE, "r", encoding="utf-8") as f:
            d = json.load(f)
            return d if isinstance(d, dict) else {}
    except Exception:
        return {}


def _save_oke_metrics_history(hist: Dict[str, Any]) -> None:
    _atomic_write_json(OKE_METRICS_HISTORY_FILE, hist)


def _refresh_oke_metrics_history_for_cluster(cluster: dict, force_backfill: bool = False) -> Dict[str, Any]:
    import oci
    from oci_collector import build_oci_config

    cid = cluster.get("id") or ""
    if not cid:
        return {}
    hist = _load_oke_metrics_history()
    existing = hist.get(cid)
    if existing and not force_backfill:
        return existing
    tenancy = next((t for t in load_tenancies() if t.get("id") == cluster.get("tenancy_id")), None)
    if not tenancy:
        return existing or {}

    reg_cfg = build_oci_config(tenancy, region_override=cluster.get("region"))
    mon = oci.monitoring.MonitoringClient(reg_cfg)
    comp_id = cluster.get("compartment_id")
    end_t = datetime.now(timezone.utc)
    # Backfill 30d at 1h + recent 24h at 5m on first store; incremental syncs refresh recent 6h at 5m
    windows = [(720, "1h"), (24, "5m"), (6, "1m")] if not existing else [(6, "1m")]

    def _q(ns: str, m_name: str, d_key: str, d_val: str, stat: str = "mean") -> List[dict]:
        merged_pts: Dict[str, Optional[float]] = {}
        for lookback_h, res_str in windows:
            start_t = end_t - timedelta(hours=lookback_h)
            try:
                q = f'{m_name}[{res_str}]{{{d_key} = "{d_val}"}}.{stat}()'
                det = oci.monitoring.models.SummarizeMetricsDataDetails(
                    namespace=ns, query=q, start_time=start_t, end_time=end_t, resolution=res_str
                )
                data = mon.summarize_metrics_data(compartment_id=comp_id, summarize_metrics_data_details=det).data
                if not data:
                    continue
                pts = getattr(data[0], "aggregated_datapoints", None) or []
                for p in pts:
                    ts_s = p.timestamp.strftime("%Y-%m-%dT%H:%M:%SZ") if getattr(p, "timestamp", None) else ""
                    if ts_s:
                        merged_pts[ts_s] = round(float(p.value), 2) if getattr(p, "value", None) is not None else None
            except Exception:
                pass
        return [{"ts": ts_s, "val": val} for ts_s, val in sorted(merged_pts.items())]

    node_ids = [
        nd.get("id")
        for np in (cluster.get("node_pools") or [])
        for nd in (np.get("nodes") or [])
        if nd.get("id")
    ]

    def _avg_nodes(m_name: str) -> List[dict]:
        if not node_ids:
            return []
        by_ts: Dict[str, List[float]] = {}
        for nid in node_ids[:10]:
            for pt in _q("oci_computeagent", m_name, "resourceId", nid, "mean"):
                if pt["ts"] and pt["val"] is not None:
                    by_ts.setdefault(pt["ts"], []).append(pt["val"])
        return [{"ts": ts, "val": round(sum(vs) / len(vs), 2)} for ts, vs in sorted(by_ts.items())]

    new_series = {
        "api_server_requests": _q("oci_oke", "APIServerRequestCount", "resourceId", cid, "sum"),
        "api_server_latency_ms": _q("oci_oke", "APIServerRequestDuration", "resourceId", cid, "mean"),
        "api_server_responses": _q("oci_oke", "APIServerResponseCount", "resourceId", cid, "sum"),
        "unschedulable_pods": _q("oci_oke", "UnschedulablePods", "resourceId", cid, "mean"),
        "node_cpu_avg": _avg_nodes("CpuUtilization"),
        "node_mem_avg": _avg_nodes("MemoryUtilization"),
        "node_disk_iops_avg": _avg_nodes("DiskIopsRead"),
        "node_net_bytes_avg": _avg_nodes("NetworksBytesIn"),
    }

    cutoff = (end_t - timedelta(days=30)).strftime("%Y-%m-%dT%H:%M:%SZ")
    merged = {}
    old_series = (existing or {}).get("series") or {}
    for k, pts in new_series.items():
        by_ts = {p["ts"]: p["val"] for p in (old_series.get(k) or []) if p.get("ts") and p["ts"] >= cutoff}
        for p in pts:
            if p.get("ts") and p["ts"] >= cutoff:
                by_ts[p["ts"]] = p["val"]
        merged[k] = [{"ts": ts, "val": val} for ts, val in sorted(by_ts.items())]

    entry = {"updated_at": end_t.strftime("%Y-%m-%dT%H:%M:%SZ"), "series": merged}
    with _oke_metrics_lock:
        hist = _load_oke_metrics_history()
        hist[cid] = entry
        _save_oke_metrics_history(hist)
    return entry


@app.get("/api/connectivity/oci/oke/metrics")
def get_oci_oke_metrics_history(cluster_id: str, hours: float = 24):
    hrs = max(0.08, min(float(hours or 24), 720.0))
    conn_cache = load_connectivity_cache()
    cluster = next((c for c in (conn_cache.get("kubernetes_clusters") or []) if c.get("id") == cluster_id), None)
    if not cluster:
        raise HTTPException(status_code=404, detail="OKE cluster not found in cache")

    # Strictly read from local 30d history DB (only backfill once if never stored yet)
    hist = _load_oke_metrics_history()
    entry = hist.get(cluster_id)
    if not entry:
        entry = _refresh_oke_metrics_history_for_cluster(cluster, force_backfill=True)

    cutoff_iso = (datetime.now(timezone.utc) - timedelta(hours=hrs)).strftime("%Y-%m-%dT%H:%M:%SZ")
    raw_series = (entry or {}).get("series") or {}
    filtered = {
        k: [p for p in (pts or []) if p.get("ts", "") >= cutoff_iso]
        for k, pts in raw_series.items()
    }
    return {
        "cluster_id": cluster_id,
        "hours": hrs,
        "source": "local_db_30d",
        "updated_at": (entry or {}).get("updated_at"),
        "series": filtered,
    }


_OCI_METRIC_SPECS = {
    "instances": {
        "namespace": "oci_computeagent",
        "dim_key": "resourceId",
        "metrics": [
            ("cpu_percent", "CpuUtilization", "mean"),
            ("memory_percent", "MemoryUtilization", "mean"),
            ("disk_iops_read", "DiskIopsRead", "mean"),
            ("disk_iops_written", "DiskIopsWritten", "mean"),
            ("net_bytes_in", "NetworksBytesIn", "mean"),
            ("net_bytes_out", "NetworksBytesOut", "mean"),
        ],
    },
    "alb": {
        "namespace": "oci_lbaas",
        "dim_key": "resourceId",
        "use_grouping": True,
        "metrics": [
            ("http_requests", "HttpRequests", "sum", 'lbComponent = "Loadbalancer"'),
            ("http_responses", "HttpResponses", "sum", 'lbComponent = "Loadbalancer"'),
            ("active_connections", "ActiveConnections", "sum", 'lbComponent = "Loadbalancer"'),
            ("bytes_received", "BytesReceived", "sum", 'lbComponent = "Loadbalancer"'),
            ("bytes_sent", "BytesSent", "sum", 'lbComponent = "Loadbalancer"'),
            ("unhealthy_backends", "UnHealthyBackendServers", "mean", ""),
            ("peak_bandwidth", "PeakBandwidth", "max", 'lbComponent = "Loadbalancer"'),
            ("http_4xx", "HttpResponses4xx", "sum", 'lbComponent = "Loadbalancer"'),
            ("http_5xx", "HttpResponses5xx", "sum", 'lbComponent = "Loadbalancer"'),
        ],
    },
    "nlb": {
        "namespace": "oci_nlb",
        "dim_key": "resourceId",
        "metrics": [
            ("processed_bytes", "ProcessedBytes", "sum"),
            ("processed_packets", "ProcessedPackets", "sum"),
            ("active_connections", "ActiveConnections", "mean"),
            ("new_connections", "NewConnections", "sum"),
            ("ingress_dropped_sl", "IngressPacketsDroppedBySL", "sum"),
            ("egress_dropped_sl", "EgressPacketsDroppedBySL", "sum"),
        ],
    },
    "ipsec": {
        "namespace": "oci_vpn",
        "dim_key": "parentResourceId",
        "use_grouping": True,
        "metrics": [
            ("tunnel_state", "TunnelState", "mean"),
            ("bytes_received", "BytesReceived", "sum"),
            ("bytes_sent", "BytesSent", "sum"),
            ("packets_received", "PacketsReceived", "sum"),
            ("packets_sent", "PacketsSent", "sum"),
            ("packets_error", "PacketsError", "sum"),
            ("packets_discarded", "PacketsDiscarded", "sum"),
        ],
    },
    "ipsec_tunnel": {
        "namespace": "oci_vpn",
        "dim_key": "publicIp",
        "use_grouping": True,
        "metrics": [
            ("tunnel_state", "TunnelState", "mean"),
            ("bytes_received", "BytesReceived", "sum"),
            ("bytes_sent", "BytesSent", "sum"),
            ("packets_received", "PacketsReceived", "sum"),
            ("packets_sent", "PacketsSent", "sum"),
            ("packets_error", "PacketsError", "sum"),
            ("packets_discarded", "PacketsDiscarded", "sum"),
        ],
    },
    "fastconnect": {
        "namespace": "oci_fastconnect",
        "dim_key": "resourceId",
        "metrics": [
            ("bytes_in", "BytesIn", "sum"),
            ("bytes_out", "BytesOut", "sum"),
            ("packets_in", "PacketsIn", "sum"),
            ("packets_out", "PacketsOut", "sum"),
            ("connection_state", "ConnectionState", "mean"),
            ("drop_packets", "PacketsDropped", "sum"),
        ],
    },
    "postgresql": {
        "namespace": "oci_postgresql",
        "dim_key": "resourceId",
        "metrics": [
            ("cpu_utilization", "CpuUtilization", "max"),
            ("db_connections", "Connections", "max"),
            ("memory_utilization", "MemoryUtilization", "max"),
            ("used_storage", "UsedStorage", "max"),
            ("write_latency", "WriteLatency", "max"),
            ("read_latency", "ReadLatency", "max"),
            ("active_sessions", "ActiveSessions", "max"),
            ("idle_sessions", "IdleSessions", "max"),
            ("long_running_queries", "LongRunningQueriesOverFiveMinutes", "max"),
        ],
    },
    "mysql": {
        "namespace": "oci_mysql_database",
        "dim_key": "resourceId",
        "metrics": [
            ("cpu_utilization", "CPUUtilization", "max"),
            ("memory_usage", "MemoryUsed", "max"),
            ("memory_utilization", "MemoryUtilization", "max"),
            ("disk_space_utilization", "DbVolumeUtilization", "max"),
            ("current_connections", "CurrentConnections", "max"),
            ("active_connections", "ActiveConnections", "max"),
            ("network_receive_bytes", "NetworkReceiveBytes", "max"),
            ("network_transmit_bytes", "NetworkTransmitBytes", "max"),
            ("storage_usage", "StorageUsed", "max"),
        ],
    },
    "autonomous": {
        "namespace": "oci_autonomous_database",
        "dim_key": "resourceId",
        "metrics": [
            ("cpu_utilization", "CpuUtilization", "max"),
            ("storage_utilization", "StorageUtilization", "max"),
            ("sessions", "Sessions", "max"),
            ("execute_count", "ExecuteCount", "max"),
            ("database_availability", "DatabaseAvailability", "max"),
            ("failed_connections", "FailedLogons", "max"),
        ],
    },
    "base_db": {
        "namespace": "oci_database",
        "dim_key": "resourceId",
        "metrics": [
            ("cpu_utilization", "CpuUtilization", "max"),
            ("memory_utilization", "MemoryUtilization", "max"),
            ("load_average", "LoadAverage", "max"),
        ],
    },
    "nosql": {
        "namespace": "oci_nosql",
        "dim_key": "resourceId",
        "metrics": [
            ("read_units", "ReadUnits", "max"),
            ("write_units", "WriteUnits", "max"),
            ("storage_utilization", "StorageUtilization", "max"),
        ],
    },
    "api_gateway": {
        "namespace": "oci_apigateway",
        "dim_key": "resourceId",
        "metrics": [
            ("http_requests", "HttpRequests", "sum"),
            ("http_responses", "HttpResponses", "sum"),
            ("latency", "Latency", "max"),
        ],
    },
    "network_firewall": {
        "namespace": "oci_network_firewall",
        "dim_key": "resourceId",
        "metrics": [
            ("packets_received", "PacketsReceived", "sum"),
            ("packets_sent", "PacketsSent", "sum"),
            ("bytes_received", "BytesReceived", "sum"),
            ("bytes_sent", "BytesSent", "sum"),
            ("active_sessions", "ActiveSessions", "max"),
        ],
    },
}


def _load_oci_metrics_history() -> Dict[str, Any]:
    if not os.path.exists(OCI_METRICS_HISTORY_FILE):
        return {}
    try:
        with open(OCI_METRICS_HISTORY_FILE, "r", encoding="utf-8") as f:
            d = json.load(f)
            return d if isinstance(d, dict) else {}
    except Exception:
        return {}


def _save_oci_metrics_history(hist: Dict[str, Any]) -> None:
    _atomic_write_json(OCI_METRICS_HISTORY_FILE, hist)


def _find_oci_resource_for_metrics(domain: str, resource_id: str) -> Optional[dict]:
    if domain == "instances":
        return next((x for x in (load_compute_cache().get("instances") or []) if x.get("id") == resource_id), None)
    if domain == "alb":
        lb_c = load_lb_cache()
        return next((x for x in (lb_c.get("application_lbs") or lb_c.get("load_balancers") or []) if x.get("id") == resource_id), None)
    if domain == "nlb":
        lb_c = load_lb_cache()
        return next((x for x in (lb_c.get("network_lbs") or lb_c.get("network_load_balancers") or []) if x.get("id") == resource_id), None)
    if domain == "ipsec":
        return next((x for x in (load_connectivity_cache().get("ipsec_connections") or []) if x.get("id") == resource_id), None)
    if domain == "ipsec_tunnel":
        for ipsc in (load_connectivity_cache().get("ipsec_connections") or []):
            for tun in (ipsc.get("tunnels") or []):
                if tun.get("id") == resource_id:
                    return {
                        "id": tun.get("id"),
                        "dim_val": tun.get("vpn_ip") or "",
                        "tenancy_id": ipsc.get("tenancy_id"),
                        "region": ipsc.get("region"),
                        "compartment_id": ipsc.get("compartment_id"),
                    }
        return None
    if domain == "fastconnect":
        return next((x for x in (load_connectivity_cache().get("virtual_circuits") or []) if x.get("id") == resource_id), None)
    if domain in ("postgresql", "mysql", "autonomous", "base_db", "nosql"):
        return next((x for x in (load_oci_db_cache().get("databases") or []) if x.get("id") == resource_id), None)
    if domain == "api_gateway":
        return next((x for x in (load_connectivity_cache().get("api_gateways") or []) if x.get("id") == resource_id), None)
    if domain == "network_firewall":
        return next((x for x in (load_security_cache().get("network_firewalls") or []) if x.get("id") == resource_id), None)
    return None


def _refresh_oci_metrics_history(domain: str, resource_id: str, force_backfill: bool = False) -> Dict[str, Any]:
    import oci
    from oci_collector import build_oci_config

    spec = _OCI_METRIC_SPECS.get(domain)
    if not spec:
        return {}
    hist = _load_oci_metrics_history()
    hkey = f"{domain}::{resource_id}"
    existing = hist.get(hkey)
    if existing and not force_backfill:
        updated_s = str(existing.get("updated_at") or "")
        if updated_s:
            try:
                upd_dt = datetime.strptime(updated_s, "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=timezone.utc)
                if (datetime.now(timezone.utc) - upd_dt).total_seconds() < 300:
                    return existing
            except Exception:
                pass

    res_obj = _find_oci_resource_for_metrics(domain, resource_id)
    if not res_obj:
        return existing or {}

    tenancies = load_tenancies()
    tenancy = next((t for t in tenancies if t.get("id") == res_obj.get("tenancy_id")), None)
    if not tenancy and tenancies:
        tenancy = next((t for t in tenancies if t.get("enabled", True)), None)
    if not tenancy:
        return existing or {}

    reg = res_obj.get("region") or tenancy.get("region")
    comp_id = res_obj.get("compartment_id") or tenancy.get("tenancy_ocid")
    reg_cfg = build_oci_config(tenancy, region_override=reg)
    mon = oci.monitoring.MonitoringClient(reg_cfg)
    end_t = datetime.now(timezone.utc)
    windows = [(720, "1h"), (24, "5m"), (6, "1m")] if not existing else [(6, "1m")]
    ns = spec["namespace"]
    d_key = spec["dim_key"]
    d_val = res_obj.get("dim_val") if res_obj.get("dim_val") is not None else resource_id
    if not d_val:
        return existing or {}
    use_grouping = bool(spec.get("use_grouping"))

    def _q(m_name: str, stat: str, extra_filter: str = "") -> List[dict]:
        merged_pts: Dict[str, Optional[float]] = {}
        dim_expr = f'{d_key} = "{d_val}"' + (f', {extra_filter}' if extra_filter else '')
        agg_fn = f'grouping().{stat}()' if use_grouping else f'{stat}()'
        for lookback_h, res_str in windows:
            start_t = end_t - timedelta(hours=lookback_h)
            try:
                q = f'{m_name}[{res_str}]{{{dim_expr}}}.{agg_fn}'
                det = oci.monitoring.models.SummarizeMetricsDataDetails(
                    namespace=ns, query=q, start_time=start_t, end_time=end_t, resolution=res_str
                )
                data = mon.summarize_metrics_data(compartment_id=comp_id, summarize_metrics_data_details=det).data or []
                for s_item in data:
                    pts = getattr(s_item, "aggregated_datapoints", None) or []
                    for p in pts:
                        ts_s = p.timestamp.strftime("%Y-%m-%dT%H:%M:%SZ") if getattr(p, "timestamp", None) else ""
                        if ts_s and getattr(p, "value", None) is not None:
                            merged_pts[ts_s] = round(float(p.value), 2)
            except Exception:
                pass
        return [{"ts": ts_s, "val": val} for ts_s, val in sorted(merged_pts.items())]

    from concurrent.futures import ThreadPoolExecutor
    new_series: Dict[str, List[dict]] = {}
    with ThreadPoolExecutor(max_workers=6) as pool:
        futs = {}
        for m_item in spec["metrics"]:
            out_key, m_name, stat = m_item[0], m_item[1], m_item[2]
            extra_f = m_item[3] if len(m_item) > 3 else ""
            futs[pool.submit(_q, m_name, stat, extra_f)] = out_key
        for fut, out_key in futs.items():
            try:
                pts = fut.result()
                if domain == "mysql" and out_key in ("network_receive_bytes", "network_transmit_bytes"):
                    pts = [{"ts": p["ts"], "val": round(float(p["val"]) / (1024 * 1024), 2)} for p in pts if p.get("val") is not None]
                new_series[out_key] = pts
            except Exception:
                new_series[out_key] = []

    cutoff = (end_t - timedelta(days=30)).strftime("%Y-%m-%dT%H:%M:%SZ")
    merged: Dict[str, List[dict]] = {}
    old_series = (existing or {}).get("series") or {}
    for k, pts in new_series.items():
        by_ts: Dict[str, Optional[float]] = {}
        for p in (old_series.get(k) or []):
            if p.get("ts") and p["ts"] >= cutoff:
                by_ts[p["ts"]] = p.get("val")
        for p in pts:
            if p.get("ts") and p["ts"] >= cutoff:
                by_ts[p["ts"]] = p.get("val")
        merged[k] = [{"ts": ts_s, "val": val} for ts_s, val in sorted(by_ts.items())]

    entry = {
        "domain": domain,
        "resource_id": resource_id,
        "resource_name": res_obj.get("display_name") or res_obj.get("name") or resource_id,
        "updated_at": end_t.strftime("%Y-%m-%dT%H:%M:%SZ"),
        "series": merged,
    }
    with _oci_metrics_lock:
        hist = _load_oci_metrics_history()
        hist[hkey] = entry
        _save_oci_metrics_history(hist)
    return entry


@app.get("/api/oci/metrics")
async def get_oci_metrics_history(domain: str, resource_id: str, hours: int = 720):
    if domain not in _OCI_METRIC_SPECS:
        raise HTTPException(status_code=400, detail=f"Unsupported metrics domain: {domain}")
    hrs = max(1, min(720, int(hours or 720)))
    entry = await asyncio.to_thread(_refresh_oci_metrics_history, domain, resource_id, False)
    cutoff = (datetime.now(timezone.utc) - timedelta(hours=hrs)).strftime("%Y-%m-%dT%H:%M:%SZ")
    series = (entry or {}).get("series") or {}
    filtered = {
        k: [p for p in pts if (p.get("ts") or "") >= cutoff]
        for k, pts in series.items()
    }
    return {
        "domain": domain,
        "resource_id": resource_id,
        "hours": hrs,
        "source": "local_db_30d",
        "updated_at": (entry or {}).get("updated_at"),
        "series": filtered,
    }


@app.post("/api/connectivity/sync")
async def trigger_oci_connectivity_sync(tenancy_id: Optional[str] = None, region: Optional[str] = None):
    if (tenancy_id and tenancy_id != "ALL") or (region and region != "ALL"):
        async with _get_domain_lock("connectivity"):
            cache = await asyncio.to_thread(
                _run_scoped_oci_sync,
                sync_tenancy_connectivity,
                empty_connectivity_cache,
                load_connectivity_cache,
                save_connectivity_cache,
                ["ipsec_connections", "cpes", "drgs", "api_gateways", "apis", "kubernetes_clusters", "virtual_circuits", "cross_connect_groups", "cross_connects"],
                tenancy_id,
                region,
            )
    else:
        cache = await run_connectivity_sync_locked()
    return {"summary": _compute_connectivity_summary(cache), **cache}


@app.get("/oci-db-ui.js")
def serve_oci_db_ui():
    if os.path.exists(FRONTEND_OCI_DB_JS):
        return FileResponse(FRONTEND_OCI_DB_JS, media_type="application/javascript")
    return FileResponse("", status_code=404)


_OCI_SPLIT_UI_MODULES = {
    "/oci-network-ui.js": os.path.abspath(os.path.join(BASE_DIR, "..", "frontend", "oci_network.js")),
    "/oci-compute-ui.js": os.path.abspath(os.path.join(BASE_DIR, "..", "frontend", "oci_compute.js")),
    "/oci-storage-ui.js": os.path.abspath(os.path.join(BASE_DIR, "..", "frontend", "oci_storage.js")),
    "/oci-security-ui.js": os.path.abspath(os.path.join(BASE_DIR, "..", "frontend", "oci_security.js")),
    "/oci-lb-cc-ui.js": os.path.abspath(os.path.join(BASE_DIR, "..", "frontend", "oci_lb_cc.js")),
}


@app.get("/oci-network-ui.js")
@app.get("/oci-compute-ui.js")
@app.get("/oci-storage-ui.js")
@app.get("/oci-security-ui.js")
@app.get("/oci-lb-cc-ui.js")
def serve_oci_split_ui(request: Request):
    path = _OCI_SPLIT_UI_MODULES.get(request.url.path)
    if path and os.path.exists(path):
        return FileResponse(path, media_type="application/javascript")
    return FileResponse("", status_code=404)


@app.get("/api/databases/oci")
def get_oci_databases():
    cache = load_oci_db_cache()
    return {
        "summary": _compute_oci_db_summary(cache),
        **cache,
    }


def empty_security_cache() -> Dict[str, Any]:
    return {
        "sync_info": {
            "last_sync_at": None,
            "next_sync_at": None,
            "sync_interval_minutes": SYNC_INTERVAL_MINUTES,
            "is_syncing": False,
            "last_error": "",
            "tenancy_results": [],
        },
        "network_firewalls": [],
        "waf_firewalls": [],
        "waf_policies": [],
        "identity_domains": [],
        "network_sources": [],
        "iam_policies": [],
        "compartments": [],
    }


def load_security_cache() -> Dict[str, Any]:
    if not os.path.exists(SECURITY_CACHE_FILE):
        return empty_security_cache()
    try:
        with open(SECURITY_CACHE_FILE, "r", encoding="utf-8") as f:
            data = json.load(f)
            if isinstance(data, dict) and "sync_info" in data:
                return data
    except Exception:
        pass
    return empty_security_cache()


def save_security_cache(cache: Dict[str, Any]) -> None:
    _atomic_write_json(SECURITY_CACHE_FILE, cache)
    record_oci_cache_diff("security", cache)


def _compute_security_summary(cache: Dict[str, Any]) -> Dict[str, int]:
    nfws = cache.get("network_firewalls", [])
    wafs = cache.get("waf_firewalls", [])
    doms = cache.get("identity_domains", [])
    nsrcs = cache.get("network_sources", [])
    pols = cache.get("iam_policies", [])
    comps = cache.get("compartments", [])
    id_total = len(doms) + len(nsrcs) + len(pols) + len(comps)
    return {
        "network_firewalls": len(nfws),
        "waf_firewalls": len(wafs),
        "identity_domains": len(doms),
        "network_sources": len(nsrcs),
        "iam_policies": len(pols),
        "compartments": len(comps),
        "identity_total": id_total,
        "total": len(nfws) + len(wafs) + id_total,
    }


def _sync_security_blocking() -> Dict[str, Any]:
    tenancies = load_tenancies()
    enabled_tenancies = [t for t in tenancies if t.get("enabled", True)]
    sec_cache = empty_security_cache()
    now_dt = datetime.now(timezone.utc)
    next_dt = now_dt + timedelta(minutes=SYNC_INTERVAL_MINUTES)
    if not enabled_tenancies:
        sec_cache["sync_info"]["last_sync_at"] = now_dt.strftime("%Y-%m-%dT%H:%M:%SZ")
        sec_cache["sync_info"]["next_sync_at"] = next_dt.strftime("%Y-%m-%dT%H:%M:%SZ")
        save_security_cache(sec_cache)
        return sec_cache
    errors: List[str] = []
    tenancy_results: List[dict] = []
    for tenancy in enabled_tenancies:
        try:
            res = sync_tenancy_security(tenancy)
            sec_cache["network_firewalls"].extend(res.get("network_firewalls", []))
            sec_cache["waf_firewalls"].extend(res.get("waf_firewalls", []))
            sec_cache["waf_policies"].extend(res.get("waf_policies", []))
            sec_cache["identity_domains"].extend(res.get("identity_domains", []))
            sec_cache["network_sources"].extend(res.get("network_sources", []))
            sec_cache["iam_policies"].extend(res.get("iam_policies", []))
            sec_cache["compartments"].extend(res.get("compartments", []))
            tenancy_results.append({"tenancy_id": tenancy["id"], "tenancy_name": tenancy["tenancy_name"], "status": "ok", "regions": res.get("regions", [])})
        except Exception as exc:
            errors.append(f"{tenancy['tenancy_name']}: {exc}")
            tenancy_results.append({"tenancy_id": tenancy["id"], "tenancy_name": tenancy["tenancy_name"], "status": "error", "regions": [], "message": str(exc)})
    sec_cache["sync_info"] = {
        "last_sync_at": now_dt.strftime("%Y-%m-%dT%H:%M:%SZ"),
        "next_sync_at": next_dt.strftime("%Y-%m-%dT%H:%M:%SZ"),
        "sync_interval_minutes": SYNC_INTERVAL_MINUTES,
        "is_syncing": False,
        "last_error": " | ".join(errors),
        "tenancy_results": tenancy_results,
    }
    save_security_cache(sec_cache)
    return sec_cache


async def run_security_sync_locked() -> Dict[str, Any]:
    async with _get_domain_lock("security"):
        return await asyncio.to_thread(_sync_security_blocking)


@app.get("/api/security/oci")
def get_oci_security():
    cache = load_security_cache()
    return {"summary": _compute_security_summary(cache), **cache}


@app.post("/api/security/sync")
async def trigger_oci_security_sync(tenancy_id: Optional[str] = None, region: Optional[str] = None):
    if (tenancy_id and tenancy_id != "ALL") or (region and region != "ALL"):
        async with _get_domain_lock("security"):
            cache = await asyncio.to_thread(
                _run_scoped_oci_sync,
                sync_tenancy_security,
                empty_security_cache,
                load_security_cache,
                save_security_cache,
                ["network_firewalls", "waf_firewalls", "identity_domains", "network_sources", "iam_policies", "compartments"],
                tenancy_id,
                region,
            )
    else:
        cache = await run_security_sync_locked()
    return {"summary": _compute_security_summary(cache), **cache}


@app.post("/api/databases/oci/sync")
async def trigger_oci_databases_sync(tenancy_id: Optional[str] = None, region: Optional[str] = None):
    if (tenancy_id and tenancy_id != "ALL") or (region and region != "ALL"):
        async with _get_domain_lock("databases"):
            cache = await asyncio.to_thread(
                _run_scoped_oci_sync,
                sync_tenancy_databases,
                empty_oci_db_cache,
                load_oci_db_cache,
                save_oci_db_cache,
                ["databases", "backups"],
                tenancy_id,
                region,
            )
    else:
        cache = await run_oci_db_sync_locked()
    return {"summary": _compute_oci_db_summary(cache), **cache}


def empty_oracle_services_cache() -> Dict[str, Any]:
    return {
        "sync_info": {
            "last_sync_at": None,
            "next_sync_at": None,
            "sync_interval_minutes": SYNC_INTERVAL_MINUTES,
            "is_syncing": False,
            "last_error": "",
            "tenancy_results": [],
        },
        "functions_apps": [],
        "container_instances": [],
        "ocir_repos": [],
        "artifact_repos": [],
        "stream_pools": [],
        "streams": [],
        "kafka_connect_configs": [],
        "connectors": [],
        "queues": [],
    }


def load_oracle_services_cache() -> Dict[str, Any]:
    if not os.path.exists(ORACLE_SERVICES_CACHE_FILE):
        return empty_oracle_services_cache()
    try:
        with open(ORACLE_SERVICES_CACHE_FILE, "r", encoding="utf-8") as f:
            data = json.load(f)
            if isinstance(data, dict) and "sync_info" in data:
                return data
    except Exception:
        pass
    return empty_oracle_services_cache()


def save_oracle_services_cache(cache: Dict[str, Any]) -> None:
    _atomic_write_json(ORACLE_SERVICES_CACHE_FILE, cache)
    record_oci_cache_diff("oracle_services", cache)


def _compute_oracle_services_summary(cache: Dict[str, Any]) -> Dict[str, int]:
    apps = cache.get("functions_apps", [])
    cis = cache.get("container_instances", [])
    repos = cache.get("ocir_repos", [])
    arepos = cache.get("artifact_repos", [])
    pools = cache.get("stream_pools", [])
    strms = cache.get("streams", [])
    kccs = cache.get("kafka_connect_configs", [])
    conns = cache.get("connectors", [])
    qs = cache.get("queues", [])
    return {
        "functions_apps": len(apps),
        "functions_total": sum(int(a.get("functions_count", len(a.get("functions", [])))) for a in apps),
        "container_instances": len(cis),
        "ocir_repos": len(repos),
        "artifact_repos": len(arepos),
        "stream_pools": len(pools),
        "streams": len(strms),
        "kafka_connect_configs": len(kccs),
        "connectors": len(conns),
        "queues": len(qs),
        "total": len(apps) + len(cis) + len(repos) + len(arepos) + len(pools) + len(strms) + len(kccs) + len(conns) + len(qs),
    }


def _sync_oracle_services_blocking() -> Dict[str, Any]:
    tenancies = load_tenancies()
    enabled_tenancies = [t for t in tenancies if t.get("enabled", True)]
    os_cache = empty_oracle_services_cache()
    now_dt = datetime.now(timezone.utc)
    next_dt = now_dt + timedelta(minutes=SYNC_INTERVAL_MINUTES)
    if not enabled_tenancies:
        os_cache["sync_info"]["last_sync_at"] = now_dt.strftime("%Y-%m-%dT%H:%M:%SZ")
        os_cache["sync_info"]["next_sync_at"] = next_dt.strftime("%Y-%m-%dT%H:%M:%SZ")
        save_oracle_services_cache(os_cache)
        return os_cache
    errors: List[str] = []
    tenancy_results: List[dict] = []
    for tenancy in enabled_tenancies:
        try:
            res = sync_tenancy_oracle_services(tenancy)
            for k in ("functions_apps", "container_instances", "ocir_repos", "artifact_repos", "stream_pools", "streams", "kafka_connect_configs", "connectors", "queues"):
                os_cache[k].extend(res.get(k, []))
            tenancy_results.append({"tenancy_id": tenancy["id"], "tenancy_name": tenancy["tenancy_name"], "status": "ok", "regions": res.get("regions", [])})
        except Exception as exc:
            errors.append(f"{tenancy['tenancy_name']}: {exc}")
            tenancy_results.append({"tenancy_id": tenancy["id"], "tenancy_name": tenancy["tenancy_name"], "status": "error", "regions": [], "message": str(exc)})
    os_cache["sync_info"] = {
        "last_sync_at": now_dt.strftime("%Y-%m-%dT%H:%M:%SZ"),
        "next_sync_at": next_dt.strftime("%Y-%m-%dT%H:%M:%SZ"),
        "sync_interval_minutes": SYNC_INTERVAL_MINUTES,
        "is_syncing": False,
        "last_error": " | ".join(errors),
        "tenancy_results": tenancy_results,
    }
    save_oracle_services_cache(os_cache)
    return os_cache


async def run_oracle_services_sync_locked() -> Dict[str, Any]:
    async with _get_domain_lock("oracle_services"):
        return await asyncio.to_thread(_sync_oracle_services_blocking)


@app.get("/oracle-services-ui.js")
def serve_oracle_services_ui():
    if os.path.exists(FRONTEND_ORACLE_SERVICES_JS):
        return FileResponse(FRONTEND_ORACLE_SERVICES_JS, media_type="application/javascript")
    return FileResponse("", status_code=404)


@app.get("/api/oracle-services/oci")
def get_oracle_services_oci():
    cache = load_oracle_services_cache()
    return {"summary": _compute_oracle_services_summary(cache), **cache}


@app.post("/api/oracle-services/oci/sync")
async def trigger_oracle_services_sync(tenancy_id: Optional[str] = None, region: Optional[str] = None):
    if (tenancy_id and tenancy_id != "ALL") or (region and region != "ALL"):
        async with _get_domain_lock("oracle_services"):
            cache = await asyncio.to_thread(
                _run_scoped_oci_sync,
                sync_tenancy_oracle_services,
                empty_oracle_services_cache,
                load_oracle_services_cache,
                save_oracle_services_cache,
                ["functions_apps", "container_instances", "ocir_repos", "artifact_repos", "stream_pools", "streams", "kafka_connect_configs", "connectors", "queues"],
                tenancy_id,
                region,
            )
    else:
        cache = await run_oracle_services_sync_locked()
    return {"summary": _compute_oracle_services_summary(cache), **cache}


def empty_security_cache() -> Dict[str, Any]:
    return {
        "sync_info": {
            "last_sync_at": None,
            "next_sync_at": None,
            "sync_interval_minutes": SYNC_INTERVAL_MINUTES,
            "is_syncing": False,
            "last_error": "",
            "tenancy_results": [],
        },
        "network_firewalls": [],
        "waf_firewalls": [],
        "waf_policies": [],
        "identity_domains": [],
        "network_sources": [],
        "iam_policies": [],
        "compartments": [],
    }


def load_security_cache() -> Dict[str, Any]:
    if not os.path.exists(SECURITY_CACHE_FILE):
        return empty_security_cache()
    try:
        with open(SECURITY_CACHE_FILE, "r", encoding="utf-8") as f:
            data = json.load(f)
            if isinstance(data, dict) and "sync_info" in data:
                return data
    except Exception:
        pass
    return empty_security_cache()


def save_security_cache(cache: Dict[str, Any]) -> None:
    _atomic_write_json(SECURITY_CACHE_FILE, cache)
    record_oci_cache_diff("security", cache)


def _compute_security_summary(cache: Dict[str, Any]) -> Dict[str, int]:
    nfws = cache.get("network_firewalls", [])
    wafs = cache.get("waf_firewalls", [])
    doms = cache.get("identity_domains", [])
    nsrcs = cache.get("network_sources", [])
    pols = cache.get("iam_policies", [])
    comps = cache.get("compartments", [])
    id_total = len(doms) + len(nsrcs) + len(pols) + len(comps)
    return {
        "network_firewalls": len(nfws),
        "waf_firewalls": len(wafs),
        "identity_domains": len(doms),
        "network_sources": len(nsrcs),
        "iam_policies": len(pols),
        "compartments": len(comps),
        "identity_total": id_total,
        "total": len(nfws) + len(wafs) + id_total,
    }


def _sync_security_blocking() -> Dict[str, Any]:
    tenancies = load_tenancies()
    enabled_tenancies = [t for t in tenancies if t.get("enabled", True)]
    sec_cache = empty_security_cache()
    now_dt = datetime.now(timezone.utc)
    next_dt = now_dt + timedelta(minutes=SYNC_INTERVAL_MINUTES)
    if not enabled_tenancies:
        sec_cache["sync_info"]["last_sync_at"] = now_dt.strftime("%Y-%m-%dT%H:%M:%SZ")
        sec_cache["sync_info"]["next_sync_at"] = next_dt.strftime("%Y-%m-%dT%H:%M:%SZ")
        save_security_cache(sec_cache)
        return sec_cache
    errors: List[str] = []
    tenancy_results: List[dict] = []
    for tenancy in enabled_tenancies:
        try:
            res = sync_tenancy_security(tenancy)
            sec_cache["network_firewalls"].extend(res.get("network_firewalls", []))
            sec_cache["waf_firewalls"].extend(res.get("waf_firewalls", []))
            sec_cache["waf_policies"].extend(res.get("waf_policies", []))
            sec_cache["identity_domains"].extend(res.get("identity_domains", []))
            sec_cache["network_sources"].extend(res.get("network_sources", []))
            sec_cache["iam_policies"].extend(res.get("iam_policies", []))
            sec_cache["compartments"].extend(res.get("compartments", []))
            tenancy_results.append({"tenancy_id": tenancy["id"], "tenancy_name": tenancy["tenancy_name"], "status": "ok", "regions": res.get("regions", [])})
        except Exception as exc:
            errors.append(f"{tenancy['tenancy_name']}: {exc}")
            tenancy_results.append({"tenancy_id": tenancy["id"], "tenancy_name": tenancy["tenancy_name"], "status": "error", "regions": [], "message": str(exc)})
    sec_cache["sync_info"] = {
        "last_sync_at": now_dt.strftime("%Y-%m-%dT%H:%M:%SZ"),
        "next_sync_at": next_dt.strftime("%Y-%m-%dT%H:%M:%SZ"),
        "sync_interval_minutes": SYNC_INTERVAL_MINUTES,
        "is_syncing": False,
        "last_error": " | ".join(errors),
        "tenancy_results": tenancy_results,
    }
    save_security_cache(sec_cache)
    return sec_cache


async def run_security_sync_locked() -> Dict[str, Any]:
    async with _get_domain_lock("security"):
        return await asyncio.to_thread(_sync_security_blocking)
