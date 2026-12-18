import asyncio
from contextlib import asynccontextmanager
from datetime import datetime, timedelta, timezone
import json
import os
import sys
import uuid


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
from fastapi import FastAPI, HTTPException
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

SYNC_INTERVAL_MINUTES = 60
SYNC_INTERVAL_SECONDS = SYNC_INTERVAL_MINUTES * 60

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
DATA_FILE = os.path.join(BASE_DIR, "tenancies.json")
NETWORK_CACHE_FILE = os.path.join(BASE_DIR, "network_cache.json")
COMPUTE_CACHE_FILE = os.path.join(BASE_DIR, "compute_cache.json")
STORAGE_CACHE_FILE = os.path.join(BASE_DIR, "storage_cache.json")
LB_CACHE_FILE = os.path.join(BASE_DIR, "lb_cache.json")
CONNECTIVITY_CACHE_FILE = os.path.join(BASE_DIR, "connectivity_cache.json")
SECURITY_CACHE_FILE = os.path.join(BASE_DIR, "security_cache.json")
OCI_DB_CACHE_FILE = os.path.join(BASE_DIR, "oci_db_cache.json")
OKE_METRICS_HISTORY_FILE = os.path.join(BASE_DIR, "oke_metrics_history.json")
ORACLE_SERVICES_CACHE_FILE = os.path.join(BASE_DIR, "oracle_services_cache.json")
FRONTEND_OCI_DB_JS = os.path.abspath(os.path.join(BASE_DIR, "..", "frontend", "oci_db.js"))
FRONTEND_ORACLE_SERVICES_JS = os.path.abspath(os.path.join(BASE_DIR, "..", "frontend", "oracle_services.js"))
FRONTEND_INDEX = os.path.abspath(os.path.join(BASE_DIR, "..", "frontend", "index.html"))

sync_lock = asyncio.Lock()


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
    os.replace(tmp_path, path)


def load_tenancies() -> List[dict]:
    """Load saved tenancy configurations from disk without any default/mock entries."""
    if not os.path.exists(DATA_FILE):
        return []
    try:
        with open(DATA_FILE, "r", encoding="utf-8") as f:
            data = json.load(f)
            return data if isinstance(data, list) else []
    except Exception:
        return []


def save_tenancies(data: List[dict]) -> None:
    _atomic_write_json(DATA_FILE, data)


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


def save_network_cache(cache: Dict[str, Any]) -> None:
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
    async with sync_lock:
        return await asyncio.to_thread(_sync_all_tenancies_blocking)


async def run_compute_sync_locked() -> Dict[str, Any]:
    async with sync_lock:
        return await asyncio.to_thread(_sync_compute_blocking)


async def run_storage_sync_locked() -> Dict[str, Any]:
    async with sync_lock:
        return await asyncio.to_thread(_sync_storage_blocking)


async def run_lb_sync_locked() -> Dict[str, Any]:
    async with sync_lock:
        return await asyncio.to_thread(_sync_lb_blocking)


async def run_connectivity_sync_locked() -> Dict[str, Any]:
    async with sync_lock:
        return await asyncio.to_thread(_sync_connectivity_blocking)


async def run_oci_db_sync_locked() -> Dict[str, Any]:
    async with sync_lock:
        return await asyncio.to_thread(_sync_oci_db_blocking)


OCI_SERVICE_INTERVALS_MINUTES = {
    "compute": 5,
    "lb": 5,
    "connectivity": 5,
    "databases": 10,
    "oracle_services": 10,
    "network": 30,
    "storage": 60,
    "security": 60,
}


async def periodic_oci_sync_loop() -> None:
    """
    Independent per-service OCI background sync loop (no single point of failure).
    Intervals:
      - 5 mins:  Compute, Load Balancers, Connectivity (IPsec/FastConnect/DRG/OKE)
      - 10 mins: Databases, Oracle Service's (Functions/OCIR/Artifact/Streaming/Queue)
      - 30 mins: Networking (VCN/Subnet/RT/SL/NSG/Gateways/DNS)
      - 60 mins: Storage, Security & Identity (Costing runs every 60m in costing_engine.py)
    Each service runs in its own isolated try/except block.
    """
    while True:
        try:
            tenancies = load_tenancies()
            has_enabled = any(t.get("enabled", True) for t in tenancies)
            if has_enabled:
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
                        # Isolate failure so other OCI services continue syncing normally
                        pass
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
            if not sync_lock.locked():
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
    task = asyncio.create_task(periodic_oci_sync_loop())
    inst_metrics_task = asyncio.create_task(periodic_instance_metrics_loop())
    ipsec_status_task = asyncio.create_task(periodic_ipsec_status_loop())
    await start_firewall_engine()
    await start_snmp_engine()
    start_costing_scheduler()
    await start_aws_sync()
    try:
        yield
    finally:
        await stop_aws_sync()
        await stop_costing_scheduler()
        await stop_snmp_engine()
        await stop_firewall_engine()
        for bg in (task, inst_metrics_task, ipsec_status_task):
            bg.cancel()
            try:
                await bg
            except asyncio.CancelledError:
                pass


app = FastAPI(title="N-Monitor API", lifespan=lifespan)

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


@app.get("/api/health")
def health_check():
    return {"status": "ok", "sync_interval_minutes": SYNC_INTERVAL_MINUTES}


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
        await run_sync_locked()
        for refreshed in load_tenancies():
            if refreshed["id"] == candidate["id"]:
                return sanitize_tenancy(refreshed)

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
         ["vcns", "subnets", "route_tables", "security_lists", "nsgs", "gateways"]),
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
    async with sync_lock:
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
        async with sync_lock:
            cache = await asyncio.to_thread(
                _run_scoped_oci_sync,
                sync_tenancy_networking,
                empty_network_cache,
                load_network_cache,
                save_network_cache,
                ["vcns", "subnets", "route_tables", "security_lists", "nsgs", "gateways"],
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
        async with sync_lock:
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
        async with sync_lock:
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
        async with sync_lock:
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
    windows = [(720, "1h"), (24, "5m")] if not existing else [(6, "5m")]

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


@app.post("/api/connectivity/sync")
async def trigger_oci_connectivity_sync(tenancy_id: Optional[str] = None, region: Optional[str] = None):
    if (tenancy_id and tenancy_id != "ALL") or (region and region != "ALL"):
        async with sync_lock:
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
    async with sync_lock:
        return await asyncio.to_thread(_sync_security_blocking)


@app.get("/api/security/oci")
def get_oci_security():
    cache = load_security_cache()
    return {"summary": _compute_security_summary(cache), **cache}


@app.post("/api/security/sync")
async def trigger_oci_security_sync(tenancy_id: Optional[str] = None, region: Optional[str] = None):
    if (tenancy_id and tenancy_id != "ALL") or (region and region != "ALL"):
        async with sync_lock:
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
        async with sync_lock:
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
    async with sync_lock:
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
        async with sync_lock:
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
    async with sync_lock:
        return await asyncio.to_thread(_sync_security_blocking)


@app.get("/api/security/oci")
def get_oci_security():
    cache = load_security_cache()
    return {"summary": _compute_security_summary(cache), **cache}


@app.post("/api/security/sync")
async def trigger_oci_security_sync():
    cache = await run_security_sync_locked()
    return {"summary": _compute_security_summary(cache), **cache}
