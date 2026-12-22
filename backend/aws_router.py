"""
AWS FastAPI Router & Cache Store.

Completely decoupled from OCI routes and caches:
- Accounts stored in backend/aws_accounts.json
- VPC cache stored in backend/aws_vpc_cache.json
- Frontend AWS module served at /aws-ui.js from frontend/aws.js
"""

import asyncio
from datetime import datetime, timedelta, timezone
import json
import os
from typing import Any, Dict, List, Optional
import uuid

from fastapi import APIRouter, HTTPException
from fastapi.responses import FileResponse
from pydantic import BaseModel

from aws_collector import (
    AWS_STANDARD_REGIONS,
    normalize_aws_account_fields,
    sync_aws_account_vpc,
    utc_now_iso,
    validate_aws_credentials,
)
from aws_compute_collector import (
    collect_aws_ec2_metrics_for_account,
    sync_aws_account_compute,
)
from aws_cc_collector import sync_aws_account_connectivity
from aws_db_collector import sync_aws_account_databases
from aws_lb_collector import sync_aws_account_lb
from aws_storage_collector import sync_aws_account_storage
from monitoring_store import check_cloud_instance_thresholds, purge_cloud_baseline, record_aws_cache_diff, record_monitoring_event
from secrets_crypto import decrypt_dict_fields, encrypt_dict_fields, preserve_locked_fields_from_file
from tenant_context import TenantPath, reset_current_account_id, set_current_account_id
from user_auth import list_active_account_ids

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
AWS_ACCOUNTS_FILE = TenantPath("aws_accounts.json")
AWS_VPC_CACHE_FILE = TenantPath("aws_vpc_cache.json")
AWS_COMPUTE_CACHE_FILE = TenantPath("aws_compute_cache.json")
AWS_STORAGE_CACHE_FILE = TenantPath("aws_storage_cache.json")
AWS_LB_CACHE_FILE = TenantPath("aws_lb_cache.json")
AWS_DB_CACHE_FILE = TenantPath("aws_db_cache.json")
AWS_CC_CACHE_FILE = TenantPath("aws_cc_cache.json")
FRONTEND_AWS_JS = os.path.abspath(os.path.join(BASE_DIR, "..", "frontend", "aws.js"))

AWS_SYNC_INTERVAL_MINUTES = 5
AWS_SYNC_INTERVAL_SECONDS = AWS_SYNC_INTERVAL_MINUTES * 60

aws_router = APIRouter()
_aws_sync_lock = asyncio.Lock()
_aws_compute_sync_lock = asyncio.Lock()
_aws_storage_sync_lock = asyncio.Lock()
_aws_lb_sync_lock = asyncio.Lock()
_aws_db_sync_lock = asyncio.Lock()
_aws_cc_sync_lock = asyncio.Lock()
_aws_bg_task: Optional[asyncio.Task] = None
_aws_metrics_task: Optional[asyncio.Task] = None


def _atomic_write_json(path: str, payload: Any) -> None:
    tmp = f"{path}.tmp"
    with open(tmp, "w", encoding="utf-8") as f:
        json.dump(payload, f, indent=2)
    os.replace(tmp, path)


def load_aws_accounts() -> List[Dict[str, Any]]:
    if not os.path.exists(AWS_ACCOUNTS_FILE):
        return []
    try:
        with open(AWS_ACCOUNTS_FILE, "r", encoding="utf-8") as f:
            data = json.load(f)
        if not isinstance(data, list):
            return []
        return [normalize_aws_account_fields(item) for item in decrypt_dict_fields(data, ("secret_access_key",))]
    except Exception:
        return []


def save_aws_accounts(items: List[Dict[str, Any]]) -> None:
    safe = preserve_locked_fields_from_file(AWS_ACCOUNTS_FILE, items, ("secret_access_key",))
    _atomic_write_json(AWS_ACCOUNTS_FILE, encrypt_dict_fields(safe, ("secret_access_key",)))


def empty_aws_vpc_cache() -> Dict[str, Any]:
    return {
        "sync_info": {
            "last_sync_at": None,
            "next_sync_at": None,
            "sync_interval_minutes": AWS_SYNC_INTERVAL_MINUTES,
            "is_syncing": False,
            "last_error": "",
            "account_results": [],
        },
        "vpcs": [],
        "subnets": [],
        "route_tables": [],
        "security_groups": [],
        "network_acls": [],
        "gateways": [],
        "endpoints": [],
    }


def load_aws_vpc_cache() -> Dict[str, Any]:
    if not os.path.exists(AWS_VPC_CACHE_FILE):
        return empty_aws_vpc_cache()
    try:
        with open(AWS_VPC_CACHE_FILE, "r", encoding="utf-8") as f:
            data = json.load(f)
        if isinstance(data, dict):
            base = empty_aws_vpc_cache()
            base.update(data)
            return base
    except Exception:
        pass
    return empty_aws_vpc_cache()


def save_aws_vpc_cache(cache: Dict[str, Any], diff_events: bool = True) -> None:
    _atomic_write_json(AWS_VPC_CACHE_FILE, cache)
    if diff_events:
        record_aws_cache_diff("vpc", cache)


def empty_aws_compute_cache() -> Dict[str, Any]:
    return {
        "sync_info": {
            "last_sync_at": None,
            "next_sync_at": None,
            "sync_interval_minutes": AWS_SYNC_INTERVAL_MINUTES,
            "is_syncing": False,
            "last_error": "",
            "account_results": [],
        },
        "instances": [],
        "reserved_instances": [],
        "amis": [],
        "elastic_ips": [],
        "network_interfaces": [],
        "launch_configurations": [],
        "launch_templates": [],
        "auto_scaling_groups": [],
        "maintenance_events": [],
        "dedicated_hosts": [],
        "placement_groups": [],
        "capacity_reservations": [],
        "key_pairs": [],
    }


def load_aws_compute_cache() -> Dict[str, Any]:
    if not os.path.exists(AWS_COMPUTE_CACHE_FILE):
        return empty_aws_compute_cache()
    try:
        with open(AWS_COMPUTE_CACHE_FILE, "r", encoding="utf-8") as f:
            data = json.load(f)
        if isinstance(data, dict):
            base = empty_aws_compute_cache()
            base.update(data)
            return base
    except Exception:
        pass
    return empty_aws_compute_cache()


def save_aws_compute_cache(cache: Dict[str, Any], diff_events: bool = True) -> None:
    _atomic_write_json(AWS_COMPUTE_CACHE_FILE, cache)
    if diff_events:
        record_aws_cache_diff("compute", cache)


def _compute_aws_compute_summary(cache: Dict[str, Any]) -> Dict[str, Any]:
    insts = cache.get("instances", [])
    running = sum(1 for i in insts if str(i.get("state", "")).lower() == "running")
    launch_cfgs = cache.get("launch_configurations") or cache.get("launch_templates") or []
    return {
        "instances": len(insts),
        "instances_running": running,
        "reserved_instances": len(cache.get("reserved_instances", [])),
        "amis": len(cache.get("amis", [])),
        "elastic_ips": len(cache.get("elastic_ips", [])),
        "network_interfaces": len(cache.get("network_interfaces", [])),
        "launch_configurations": len(launch_cfgs),
        "launch_templates": len(launch_cfgs),
        "auto_scaling_groups": len(cache.get("auto_scaling_groups", [])),
        "maintenance_events": len(cache.get("maintenance_events", [])),
        "dedicated_hosts": len(cache.get("dedicated_hosts", [])),
        "placement_groups": len(cache.get("placement_groups", [])),
        "capacity_reservations": len(cache.get("capacity_reservations", [])),
        "key_pairs": len(cache.get("key_pairs", [])),
    }


def _empty_domain_cache(list_keys: List[str]) -> Dict[str, Any]:
    base: Dict[str, Any] = {
        "sync_info": {
            "last_sync_at": None,
            "next_sync_at": None,
            "sync_interval_minutes": AWS_SYNC_INTERVAL_MINUTES,
            "is_syncing": False,
            "last_error": "",
            "account_results": [],
        }
    }
    for k in list_keys:
        base[k] = []
    return base


def _load_domain_cache(file_path: str, list_keys: List[str]) -> Dict[str, Any]:
    base = _empty_domain_cache(list_keys)
    if not os.path.exists(file_path):
        return base
    try:
        with open(file_path, "r", encoding="utf-8") as f:
            data = json.load(f)
        if isinstance(data, dict):
            base.update(data)
    except Exception:
        pass
    return base


def _save_domain_cache(file_path: str, diff_domain: str, cache: Dict[str, Any], diff_events: bool = True) -> None:
    _atomic_write_json(file_path, cache)
    if diff_events:
        record_aws_cache_diff(diff_domain, cache)


def _preserve_failed_scope_items(
    prev_cache: Dict[str, Any],
    combined: Dict[str, List[Dict[str, Any]]],
    list_keys: List[str],
    account_results: List[Dict[str, Any]],
) -> None:
    """Keep cached items for any account/region whose sync failed or returned partial."""
    if not isinstance(prev_cache, dict):
        return
    for res in account_results:
        st = str(res.get("status") or "").lower()
        if st not in ("error", "partial"):
            continue
        acct_db_id = str(res.get("id") or "")
        acct_id = str(res.get("account_id") or "")
        failed_regions = set()
        if st == "partial":
            for part in str(res.get("error") or "").split(";"):
                if ":" in part:
                    reg = part.split(":", 1)[0].strip()
                    if reg:
                        failed_regions.add(reg)
        for k in list_keys:
            existing_ids = {x.get("id") for x in combined[k] if isinstance(x, dict) and x.get("id")}
            for item in (prev_cache.get(k) or []):
                if not isinstance(item, dict):
                    continue
                same_acct = (acct_db_id and item.get("account_db_id") == acct_db_id) or (
                    acct_id and item.get("account_id") == acct_id
                )
                if not same_acct:
                    continue
                if st == "partial" and failed_regions and item.get("region") not in failed_regions:
                    continue
                if item.get("id") not in existing_ids:
                    combined[k].append(item)
                    if item.get("id"):
                        existing_ids.add(item["id"])


def _sync_aws_domain_blocking(
    file_path: str,
    diff_domain: str,
    list_keys: List[str],
    collector_fn: Any,
) -> Dict[str, Any]:
    prev_cache = _load_domain_cache(file_path, list_keys)
    accounts = load_aws_accounts()
    enabled_accounts = [a for a in accounts if a.get("enabled", True)]
    now = datetime.now(timezone.utc)
    now_iso = now.strftime("%Y-%m-%dT%H:%M:%SZ")
    next_iso = (now + timedelta(seconds=AWS_SYNC_INTERVAL_SECONDS)).strftime("%Y-%m-%dT%H:%M:%SZ")

    if not enabled_accounts:
        cache = _empty_domain_cache(list_keys)
        cache["sync_info"]["last_sync_at"] = now_iso
        cache["sync_info"]["next_sync_at"] = next_iso
        _save_domain_cache(file_path, diff_domain, cache, diff_events=False)
        return cache

    combined: Dict[str, List[Dict[str, Any]]] = {k: [] for k in list_keys}
    account_results: List[Dict[str, Any]] = []
    errors: List[str] = []

    for acct in enabled_accounts:
        label = acct.get("account_label") or acct.get("account_name") or acct.get("account_id") or "AWS Account"
        if not (acct.get("secret_access_key") or "").strip():
            err_msg = "Workspace encryption key locked — please sign out and sign in again to unlock AWS credentials."
            errors.append(f"{label}: {err_msg}")
            account_results.append({
                "id": acct["id"],
                "account_id": acct.get("account_id", ""),
                "account_name": label,
                "status": "error",
                "error": err_msg,
            })
            continue
        try:
            res = collector_fn(acct)
            for k in list_keys:
                combined[k].extend(res.get(k, []))
            reg_errs = res.get("region_errors", [])
            if reg_errs:
                errors.extend([f"{label} ({e})" for e in reg_errs])
            account_results.append({
                "id": acct["id"],
                "account_id": res.get("account_id", acct.get("account_id", "")),
                "account_name": res.get("account_label", label),
                "status": "partial" if reg_errs else "ok",
                "regions_scanned": res.get("regions_scanned", []),
                "error": "; ".join(reg_errs) if reg_errs else "",
            })
        except Exception as exc:
            err_msg = str(exc)
            errors.append(f"{label}: {err_msg}")
            account_results.append({
                "id": acct["id"],
                "account_id": acct.get("account_id", ""),
                "account_name": label,
                "status": "error",
                "error": err_msg,
            })

    _preserve_failed_scope_items(prev_cache, combined, list_keys, account_results)
    cache = {
        "sync_info": {
            "last_sync_at": now_iso,
            "next_sync_at": next_iso,
            "sync_interval_minutes": AWS_SYNC_INTERVAL_MINUTES,
            "is_syncing": False,
            "last_error": "; ".join(errors),
            "account_results": account_results,
        },
        **combined,
    }
    _save_domain_cache(file_path, diff_domain, cache, diff_events=True)
    return cache


_AWS_STORAGE_KEYS = ["volumes", "snapshots", "lifecycle_policies"]
_AWS_LB_KEYS = ["load_balancers", "target_groups", "trust_stores"]


def _compute_aws_storage_summary(cache: Dict[str, Any]) -> Dict[str, Any]:
    vols = cache.get("volumes", [])
    return {
        "volumes": len(vols),
        "volumes_total_gb": sum(int(v.get("size_gb") or 0) for v in vols),
        "snapshots": len(cache.get("snapshots", [])),
        "lifecycle_policies": len(cache.get("lifecycle_policies", [])),
    }


def _compute_aws_lb_summary(cache: Dict[str, Any]) -> Dict[str, Any]:
    tgs = cache.get("target_groups", [])
    return {
        "load_balancers": len(cache.get("load_balancers", [])),
        "target_groups": len(tgs),
        "trust_stores": len(cache.get("trust_stores", [])),
        "healthy_targets": sum(int(tg.get("healthy_targets") or 0) for tg in tgs),
        "unhealthy_targets": sum(int(tg.get("unhealthy_targets") or 0) for tg in tgs),
    }


async def run_aws_storage_sync_locked() -> Dict[str, Any]:
    async with _aws_storage_sync_lock:
        return await asyncio.to_thread(
            _sync_aws_domain_blocking,
            AWS_STORAGE_CACHE_FILE,
            "storage",
            _AWS_STORAGE_KEYS,
            sync_aws_account_storage,
        )


async def run_aws_lb_sync_locked() -> Dict[str, Any]:
    async with _aws_lb_sync_lock:
        return await asyncio.to_thread(
            _sync_aws_domain_blocking,
            AWS_LB_CACHE_FILE,
            "lb",
            _AWS_LB_KEYS,
            sync_aws_account_lb,
        )


_AWS_DB_KEYS = ("db_clusters", "db_instances", "db_cluster_snapshots", "db_snapshots")


def _compute_aws_db_summary(cache: Dict[str, Any]) -> Dict[str, int]:
    dbs = cache.get("db_instances", []) or []
    clusters = cache.get("db_clusters", []) or []
    cl_snaps = cache.get("db_cluster_snapshots", []) or []
    db_snaps = cache.get("db_snapshots", []) or []
    return {
        "db_clusters": len(clusters),
        "db_instances": len(dbs),
        "available": sum(1 for d in dbs if str(d.get("status") or "").lower() == "available"),
        "multi_az": sum(1 for d in dbs if d.get("multi_az")),
        "aurora_pg": sum(1 for d in dbs if "aurora-postgresql" in str(d.get("engine") or "").lower()),
        "pending_maintenance": sum(1 for d in dbs if d.get("pending_maintenance")),
        "snapshots": len(cl_snaps) + len(db_snaps),
    }


async def run_aws_db_sync_locked() -> Dict[str, Any]:
    async with _aws_db_sync_lock:
        return await asyncio.to_thread(
            _sync_aws_domain_blocking,
            AWS_DB_CACHE_FILE,
            "db",
            _AWS_DB_KEYS,
            sync_aws_account_databases,
        )


_AWS_CC_KEYS = (
    "customer_gateways", "vpn_gateways", "vpn_concentrators",
    "vpn_connections", "client_vpn_endpoints",
    "transit_gateways", "tgw_attachments", "tgw_policy_tables",
    "tgw_route_tables", "tgw_multicast_domains", "tgw_metering_policies",
)


def _compute_aws_cc_summary(cache: Dict[str, Any]) -> Dict[str, int]:
    vpns = cache.get("vpn_connections", []) or []
    return {
        "customer_gateways": len(cache.get("customer_gateways", []) or []),
        "vpn_gateways": len(cache.get("vpn_gateways", []) or []),
        "vpn_concentrators": len(cache.get("vpn_concentrators", []) or []),
        "vpn_connections": len(vpns),
        "vpn_tunnels_up": sum(int(v.get("tunnels_up") or 0) for v in vpns),
        "vpn_tunnels_total": sum(int(v.get("tunnels_total") or 0) for v in vpns),
        "client_vpn_endpoints": len(cache.get("client_vpn_endpoints", []) or []),
        "transit_gateways": len(cache.get("transit_gateways", []) or []),
        "tgw_attachments": len(cache.get("tgw_attachments", []) or []),
        "tgw_policy_tables": len(cache.get("tgw_policy_tables", []) or []),
        "tgw_route_tables": len(cache.get("tgw_route_tables", []) or []),
        "tgw_multicast_domains": len(cache.get("tgw_multicast_domains", []) or []),
        "tgw_metering_policies": len(cache.get("tgw_metering_policies", []) or []),
    }


async def run_aws_cc_sync_locked() -> Dict[str, Any]:
    async with _aws_cc_sync_lock:
        return await asyncio.to_thread(
            _sync_aws_domain_blocking,
            AWS_CC_CACHE_FILE,
            "connectivity",
            _AWS_CC_KEYS,
            sync_aws_account_connectivity,
        )


async def run_all_aws_domain_syncs() -> None:
    await asyncio.gather(
        run_aws_vpc_sync_locked(),
        run_aws_compute_sync_locked(),
        run_aws_storage_sync_locked(),
        run_aws_lb_sync_locked(),
        run_aws_db_sync_locked(),
        run_aws_cc_sync_locked(),
    )


def sanitize_aws_account(item: Dict[str, Any]) -> Dict[str, Any]:
    out = dict(item)
    has_secret = bool(out.get("secret_access_key"))
    has_token = bool(out.get("session_token"))
    out.pop("secret_access_key", None)
    out.pop("session_token", None)
    key_id = out.get("access_key_id", "")
    if len(key_id) > 8:
        out["access_key_masked"] = f"{key_id[:4]}...{key_id[-4:]}"
    else:
        out["access_key_masked"] = key_id or "-"
    out["has_secret_key"] = has_secret
    out["has_session_token"] = has_token
    return out


def _compute_aws_vpc_summary(cache: Dict[str, Any]) -> Dict[str, Any]:
    sgs = cache.get("security_groups", [])
    nacls = cache.get("network_acls", [])
    sg_rules = sum(len(g.get("inbound_rules", [])) + len(g.get("outbound_rules", [])) for g in sgs)
    nacl_rules = sum(len(n.get("inbound_rules", [])) + len(n.get("outbound_rules", [])) for n in nacls)
    return {
        "vpcs": len(cache.get("vpcs", [])),
        "subnets": len(cache.get("subnets", [])),
        "route_tables": len(cache.get("route_tables", [])),
        "security_groups": len(sgs),
        "sg_rules": sg_rules,
        "network_acls": len(nacls),
        "nacl_rules": nacl_rules,
        "gateways": len(cache.get("gateways", [])),
        "endpoints": len(cache.get("endpoints", [])),
    }


def _sync_all_aws_blocking() -> Dict[str, Any]:
    prev_cache = load_aws_vpc_cache()
    accounts = load_aws_accounts()
    enabled_accounts = [a for a in accounts if a.get("enabled", True)]

    now = datetime.now(timezone.utc)
    now_iso = now.strftime("%Y-%m-%dT%H:%M:%SZ")
    next_iso = (now + timedelta(seconds=AWS_SYNC_INTERVAL_SECONDS)).strftime("%Y-%m-%dT%H:%M:%SZ")

    if not enabled_accounts:
        cache = empty_aws_vpc_cache()
        cache["sync_info"]["last_sync_at"] = now_iso
        cache["sync_info"]["next_sync_at"] = next_iso
        save_aws_vpc_cache(cache, diff_events=False)
        return cache

    combined: Dict[str, List[Dict[str, Any]]] = {
        "vpcs": [],
        "subnets": [],
        "route_tables": [],
        "security_groups": [],
        "network_acls": [],
        "gateways": [],
        "endpoints": [],
    }
    account_results: List[Dict[str, Any]] = []
    errors: List[str] = []

    for acct in enabled_accounts:
        label = acct.get("account_label") or acct.get("account_name") or acct.get("account_id") or "AWS Account"
        if not (acct.get("secret_access_key") or "").strip():
            err_msg = "Workspace encryption key locked — please sign out and sign in again to unlock AWS credentials."
            errors.append(f"{label}: {err_msg}")
            account_results.append({
                "id": acct["id"],
                "account_id": acct.get("account_id", ""),
                "account_name": label,
                "status": "error",
                "error": err_msg,
            })
            continue
        try:
            res = sync_aws_account_vpc(acct)
            for key in combined:
                combined[key].extend(res.get(key, []))
            reg_errs = res.get("region_errors", [])
            if reg_errs:
                errors.extend([f"{label} ({e})" for e in reg_errs])
            account_results.append({
                "id": acct["id"],
                "account_id": res.get("account_id", acct.get("account_id", "")),
                "account_name": res.get("account_label", label),
                "status": "partial" if reg_errs else "ok",
                "regions_scanned": res.get("regions_scanned", []),
                "vpcs": len(res.get("vpcs", [])),
                "subnets": len(res.get("subnets", [])),
                "error": "; ".join(reg_errs) if reg_errs else "",
            })
        except Exception as exc:
            err_msg = str(exc)
            errors.append(f"{label}: {err_msg}")
            account_results.append({
                "id": acct["id"],
                "account_id": acct.get("account_id", ""),
                "account_name": label,
                "status": "error",
                "error": err_msg,
            })

    _preserve_failed_scope_items(prev_cache, combined, list(combined.keys()), account_results)
    cache = {
        "sync_info": {
            "last_sync_at": now_iso,
            "next_sync_at": next_iso,
            "sync_interval_minutes": AWS_SYNC_INTERVAL_MINUTES,
            "is_syncing": False,
            "last_error": "; ".join(errors),
            "account_results": account_results,
        },
        **combined,
    }
    save_aws_vpc_cache(cache)
    return cache


async def run_aws_vpc_sync_locked() -> Dict[str, Any]:
    async with _aws_sync_lock:
        return await asyncio.to_thread(_sync_all_aws_blocking)


def _sync_all_aws_compute_blocking() -> Dict[str, Any]:
    prev_cache = load_aws_compute_cache()
    accounts = load_aws_accounts()
    enabled_accounts = [a for a in accounts if a.get("enabled", True)]

    now = datetime.now(timezone.utc)
    now_iso = now.strftime("%Y-%m-%dT%H:%M:%SZ")
    next_iso = (now + timedelta(seconds=AWS_SYNC_INTERVAL_SECONDS)).strftime("%Y-%m-%dT%H:%M:%SZ")

    if not enabled_accounts:
        cache = empty_aws_compute_cache()
        cache["sync_info"]["last_sync_at"] = now_iso
        cache["sync_info"]["next_sync_at"] = next_iso
        save_aws_compute_cache(cache, diff_events=False)
        return cache

    combined: Dict[str, List[Dict[str, Any]]] = {
        "instances": [],
        "reserved_instances": [],
        "amis": [],
        "elastic_ips": [],
        "network_interfaces": [],
        "launch_configurations": [],
        "launch_templates": [],
        "auto_scaling_groups": [],
        "maintenance_events": [],
        "dedicated_hosts": [],
        "placement_groups": [],
        "capacity_reservations": [],
        "key_pairs": [],
    }
    account_results: List[Dict[str, Any]] = []
    errors: List[str] = []

    for acct in enabled_accounts:
        label = acct.get("account_label") or acct.get("account_name") or acct.get("account_id") or "AWS Account"
        if not (acct.get("secret_access_key") or "").strip():
            err_msg = "Workspace encryption key locked — please sign out and sign in again to unlock AWS credentials."
            errors.append(f"{label}: {err_msg}")
            account_results.append({
                "id": acct["id"],
                "account_id": acct.get("account_id", ""),
                "account_name": label,
                "status": "error",
                "error": err_msg,
            })
            continue
        try:
            res = sync_aws_account_compute(acct)
            for key in combined:
                combined[key].extend(res.get(key, []))
            reg_errs = res.get("region_errors", [])
            if reg_errs:
                errors.extend([f"{label} ({e})" for e in reg_errs])
            account_results.append({
                "id": acct["id"],
                "account_id": res.get("account_id", acct.get("account_id", "")),
                "account_name": res.get("account_label", label),
                "status": "partial" if reg_errs else "ok",
                "regions_scanned": res.get("regions_scanned", []),
                "instances": len(res.get("instances", [])),
                "error": "; ".join(reg_errs) if reg_errs else "",
            })
        except Exception as exc:
            err_msg = str(exc)
            errors.append(f"{label}: {err_msg}")
            account_results.append({
                "id": acct["id"],
                "account_id": acct.get("account_id", ""),
                "account_name": label,
                "status": "error",
                "error": err_msg,
            })

    _preserve_failed_scope_items(prev_cache, combined, list(combined.keys()), account_results)
    cache = {
        "sync_info": {
            "last_sync_at": now_iso,
            "next_sync_at": next_iso,
            "sync_interval_minutes": AWS_SYNC_INTERVAL_MINUTES,
            "is_syncing": False,
            "last_error": "; ".join(errors),
            "account_results": account_results,
        },
        **combined,
    }
    save_aws_compute_cache(cache, diff_events=True)
    check_cloud_instance_thresholds("AWS", cache.get("instances", []))
    return cache


async def run_aws_compute_sync_locked() -> Dict[str, Any]:
    async with _aws_compute_sync_lock:
        return await asyncio.to_thread(_sync_all_aws_compute_blocking)


def _refresh_aws_ec2_metrics_blocking() -> None:
    accounts = [a for a in load_aws_accounts() if a.get("enabled", True)]
    if not accounts:
        return
    cache = load_aws_compute_cache()
    insts = cache.get("instances", [])
    if not insts:
        return
    combined: Dict[str, Dict[str, Any]] = {}
    for acct in accounts:
        try:
            combined.update(collect_aws_ec2_metrics_for_account(acct, insts))
        except Exception:
            pass
    if not combined:
        return
    for inst in insts:
        met = combined.get(inst.get("instance_id"))
        if met:
            for k in (
                "cpu_percent",
                "memory_percent",
                "network_in_bytes",
                "network_out_bytes",
                "network_packets_in",
                "network_packets_out",
                "metrics_history",
                "metrics_updated_at",
            ):
                if k in met:
                    inst[k] = met[k]
    save_aws_compute_cache(cache, diff_events=False)
    check_cloud_instance_thresholds("AWS", insts)


async def _periodic_aws_metrics_loop() -> None:
    await asyncio.sleep(10)
    while True:
        try:
            for acct_id in list_active_account_ids():
                ctx_tok = set_current_account_id(acct_id)
                try:
                    if any(a.get("enabled", True) for a in load_aws_accounts()):
                        await asyncio.to_thread(_refresh_aws_ec2_metrics_blocking)
                finally:
                    reset_current_account_id(ctx_tok)
        except Exception:
            pass
        await asyncio.sleep(30)


async def _sync_one_tenant_aws(acct_id: str, sem: asyncio.Semaphore) -> None:
    from secrets_crypto import is_tenant_dek_locked
    if is_tenant_dek_locked(acct_id):
        return
    async with sem:
        ctx_tok = set_current_account_id(acct_id)
        try:
            accounts = load_aws_accounts()
            if not any(a.get("enabled", True) for a in accounts):
                return
            now_dt = datetime.now(timezone.utc)
            domain_checks = (
                (load_aws_vpc_cache(), run_aws_vpc_sync_locked),
                (load_aws_compute_cache(), run_aws_compute_sync_locked),
                (_load_domain_cache(AWS_STORAGE_CACHE_FILE, _AWS_STORAGE_KEYS), run_aws_storage_sync_locked),
                (_load_domain_cache(AWS_LB_CACHE_FILE, _AWS_LB_KEYS), run_aws_lb_sync_locked),
                (_load_domain_cache(AWS_DB_CACHE_FILE, _AWS_DB_KEYS), run_aws_db_sync_locked),
                (_load_domain_cache(AWS_CC_CACHE_FILE, _AWS_CC_KEYS), run_aws_cc_sync_locked),
            )
            for cache_obj, sync_coro in domain_checks:
                last_at = (cache_obj.get("sync_info") or {}).get("last_sync_at")
                due = not last_at
                if last_at:
                    try:
                        last_dt = datetime.strptime(last_at, "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=timezone.utc)
                        due = (now_dt - last_dt).total_seconds() >= AWS_SYNC_INTERVAL_SECONDS
                    except Exception:
                        due = True
                if due:
                    await sync_coro()
        finally:
            reset_current_account_id(ctx_tok)


async def _periodic_aws_sync_loop() -> None:
    await asyncio.sleep(8)
    from tenant_context import get_dynamic_sync_concurrency
    while True:
        try:
            acct_ids = list_active_account_ids()
            sem = asyncio.Semaphore(get_dynamic_sync_concurrency(len(acct_ids)))
            await asyncio.gather(*[_sync_one_tenant_aws(a, sem) for a in acct_ids], return_exceptions=True)
        except Exception:
            pass
        await asyncio.sleep(60)


async def start_aws_sync() -> None:
    global _aws_bg_task, _aws_metrics_task
    if _aws_bg_task is None or _aws_bg_task.done():
        _aws_bg_task = asyncio.create_task(_periodic_aws_sync_loop())
    if _aws_metrics_task is None or _aws_metrics_task.done():
        _aws_metrics_task = asyncio.create_task(_periodic_aws_metrics_loop())


async def stop_aws_sync() -> None:
    global _aws_bg_task, _aws_metrics_task
    for task_ref in (_aws_bg_task, _aws_metrics_task):
        if task_ref is not None:
            task_ref.cancel()
            try:
                await task_ref
            except asyncio.CancelledError:
                pass
    _aws_bg_task = None
    _aws_metrics_task = None


class AwsValidatePayload(BaseModel):
    auth_mode: str = "access_key"
    account_label: Optional[str] = ""
    access_key_id: Optional[str] = ""
    secret_access_key: Optional[str] = ""
    session_token: Optional[str] = ""
    role_arn: Optional[str] = ""
    external_id: Optional[str] = ""
    role_session_name: Optional[str] = "n-monitor-session"
    region: str = "us-east-1"
    regions: Optional[List[str]] = None
    sync_all_regions: bool = False
    edit_id: Optional[str] = None


class AwsAccountCreate(BaseModel):
    auth_mode: str = "access_key"
    account_label: Optional[str] = ""
    access_key_id: Optional[str] = ""
    secret_access_key: Optional[str] = ""
    session_token: Optional[str] = ""
    role_arn: Optional[str] = ""
    external_id: Optional[str] = ""
    role_session_name: Optional[str] = "n-monitor-session"
    region: str = "us-east-1"
    regions: Optional[List[str]] = None
    sync_all_regions: bool = False
    enabled: bool = True


class AwsAccountUpdate(BaseModel):
    auth_mode: Optional[str] = None
    account_label: Optional[str] = None
    access_key_id: Optional[str] = None
    secret_access_key: Optional[str] = None
    session_token: Optional[str] = None
    role_arn: Optional[str] = None
    external_id: Optional[str] = None
    role_session_name: Optional[str] = None
    region: Optional[str] = None
    regions: Optional[List[str]] = None
    sync_all_regions: Optional[bool] = None
    enabled: Optional[bool] = None


def _validate_required_auth_fields(cfg: Dict[str, Any]) -> None:
    mode = cfg["auth_mode"]
    if mode == "access_key":
        missing = []
        if not cfg.get("access_key_id"):
            missing.append("Access Key ID")
        if not cfg.get("secret_access_key"):
            missing.append("Secret Access Key")
        if not cfg.get("region"):
            missing.append("Region")
        if missing:
            raise HTTPException(status_code=400, detail=f"Missing required field(s): {', '.join(missing)}.")
    elif mode == "assume_role":
        if not cfg.get("role_arn"):
            raise HTTPException(status_code=400, detail="Role ARN is required for AssumeRole authentication.")
        if cfg.get("access_key_id") and not cfg.get("secret_access_key"):
            raise HTTPException(status_code=400, detail="Secret Access Key is required when Access Key ID is provided.")
    elif mode == "instance_profile":
        if not cfg.get("region"):
            raise HTTPException(status_code=400, detail="Region is required.")


@aws_router.get("/aws-ui.js")
def serve_aws_ui_script():
    if os.path.exists(FRONTEND_AWS_JS):
        return FileResponse(
            FRONTEND_AWS_JS,
            media_type="application/javascript",
            headers={"Cache-Control": "no-store, no-cache, must-revalidate"},
        )
    raise HTTPException(status_code=404, detail="Frontend aws.js not found.")


@aws_router.get("/api/aws/regions")
def list_aws_standard_regions():
    return {"regions": AWS_STANDARD_REGIONS}


@aws_router.get("/api/aws/accounts")
def list_aws_accounts():
    return [sanitize_aws_account(item) for item in load_aws_accounts()]


@aws_router.post("/api/aws/accounts/validate")
async def validate_aws_account_payload(payload: AwsValidatePayload):
    raw = payload.model_dump()
    if payload.edit_id:
        for existing in load_aws_accounts():
            if existing["id"] == payload.edit_id:
                if not (raw.get("secret_access_key") or "").strip():
                    raw["secret_access_key"] = existing.get("secret_access_key", "")
                if not (raw.get("session_token") or "").strip() and not (payload.access_key_id or "").strip():
                    raw["session_token"] = existing.get("session_token", "")
                break

    candidate = normalize_aws_account_fields(raw)
    _validate_required_auth_fields(candidate)

    is_valid, info = await asyncio.to_thread(validate_aws_credentials, candidate)
    if not is_valid:
        raise HTTPException(status_code=400, detail=info.get("message", "AWS validation failed."))

    return {
        "valid": True,
        "account_id": info["account_id"],
        "account_alias": info["account_alias"],
        "account_name": info["account_name"],
        "caller_arn": info["caller_arn"],
        "region": info["region"],
        "enabled_regions": info["enabled_regions"],
        "message": info["message"],
    }


@aws_router.post("/api/aws/accounts")
async def create_aws_account(payload: AwsAccountCreate):
    candidate = normalize_aws_account_fields({
        "id": str(uuid.uuid4()),
        **payload.model_dump(),
    })
    _validate_required_auth_fields(candidate)

    is_valid, info = await asyncio.to_thread(validate_aws_credentials, candidate)
    if not is_valid:
        raise HTTPException(status_code=400, detail=info.get("message", "AWS validation failed."))

    candidate["account_id"] = info["account_id"]
    candidate["account_alias"] = info["account_alias"]
    candidate["account_name"] = info["account_name"]
    candidate["caller_arn"] = info["caller_arn"]
    candidate["enabled_regions"] = info["enabled_regions"]
    candidate["auth_status"] = "Authenticated"
    candidate["auth_message"] = info["message"]
    candidate["last_validated_at"] = utc_now_iso()

    items = load_aws_accounts()
    items.append(candidate)
    save_aws_accounts(items)

    acct_id = str(candidate.get("account_id") or "")
    acct_lbl = str(candidate.get("account_label") or candidate.get("account_name") or f"AWS-{acct_id}")
    record_monitoring_event(
        category="AWS Account",
        resource_type="AWS Account",
        resource_id=acct_id or candidate["id"],
        resource_name=acct_lbl,
        action="CREATED",
        severity="info",
        summary=f"AWS Account '{acct_lbl}' added via N-Monitor UI",
        details=f"+ Added AWS Account via UI | Region: {candidate.get('region', '-')} | Auth Mode: {candidate.get('auth_mode', '-')}",
        source="ui_aws_account",
        meta={
            "raw_resource_id": acct_id or candidate["id"],
            "account_id": acct_id,
            "account_name": acct_lbl,
            "region": str(candidate.get("region") or ""),
        },
    )

    if candidate["enabled"]:
        await run_all_aws_domain_syncs()

    return sanitize_aws_account(candidate)


@aws_router.put("/api/aws/accounts/{item_id}")
async def update_aws_account(item_id: str, payload: AwsAccountUpdate):
    items = load_aws_accounts()
    for idx, item in enumerate(items):
        if item["id"] != item_id:
            continue

        merged = dict(item)
        updates = payload.model_dump(exclude_unset=True)
        for k, v in updates.items():
            if k in ("secret_access_key", "session_token") and (v is None or str(v).strip() == ""):
                continue
            if v is not None:
                merged[k] = v

        candidate = normalize_aws_account_fields(merged)
        _validate_required_auth_fields(candidate)

        is_valid, info = await asyncio.to_thread(validate_aws_credentials, candidate)
        if not is_valid:
            raise HTTPException(status_code=400, detail=info.get("message", "AWS validation failed."))

        candidate["account_id"] = info["account_id"]
        candidate["account_alias"] = info["account_alias"]
        candidate["account_name"] = info["account_name"]
        candidate["caller_arn"] = info["caller_arn"]
        candidate["enabled_regions"] = info["enabled_regions"]
        candidate["auth_status"] = "Authenticated"
        candidate["auth_message"] = info["message"]
        candidate["last_validated_at"] = utc_now_iso()

        items[idx] = candidate
        save_aws_accounts(items)
        acct_id = str(candidate.get("account_id") or "")
        acct_lbl = str(candidate.get("account_label") or candidate.get("account_name") or f"AWS-{acct_id}")
        changed_parts = []
        for fld in ("account_label", "auth_mode", "region", "regions", "sync_all_regions", "enabled"):
            if item.get(fld) != candidate.get(fld):
                changed_parts.append(f"{fld}: {item.get(fld)} -> {candidate.get(fld)}")
        if updates.get("access_key_id") and updates.get("access_key_id") != item.get("access_key_id"):
            changed_parts.append("access_key_id updated")
        if updates.get("secret_access_key"):
            changed_parts.append("secret_access_key rotated")
        record_monitoring_event(
            category="AWS Account",
            resource_type="AWS Account",
            resource_id=acct_id or candidate["id"],
            resource_name=acct_lbl,
            action="MODIFIED",
            severity="info",
            summary=f"AWS Account '{acct_lbl}' modified via N-Monitor UI",
            details="; ".join(changed_parts) if changed_parts else "AWS account settings updated via UI",
            source="ui_aws_account",
            meta={
                "raw_resource_id": acct_id or candidate["id"],
                "account_id": acct_id,
                "account_name": acct_lbl,
                "region": str(candidate.get("region") or ""),
            },
        )
        await run_all_aws_domain_syncs()
        return sanitize_aws_account(candidate)

    raise HTTPException(status_code=404, detail="AWS account configuration not found.")


@aws_router.patch("/api/aws/accounts/{item_id}/toggle")
async def toggle_aws_account(item_id: str):
    items = load_aws_accounts()
    for idx, item in enumerate(items):
        if item["id"] == item_id:
            new_state = not item.get("enabled", True)
            items[idx]["enabled"] = new_state
            save_aws_accounts(items)
            acct_id = str(item.get("account_id") or "")
            acct_lbl = str(item.get("account_label") or item.get("account_name") or f"AWS-{acct_id}")
            record_monitoring_event(
                category="AWS Account",
                resource_type="AWS Account",
                resource_id=acct_id or item["id"],
                resource_name=acct_lbl,
                action="MODIFIED",
                severity="info",
                summary=f"AWS Account '{acct_lbl}' {'enabled' if new_state else 'disabled'} via N-Monitor UI",
                details=f"enabled: {item.get('enabled', True)} -> {new_state}",
                source="ui_aws_account",
                meta={
                    "raw_resource_id": acct_id or item["id"],
                    "account_id": acct_id,
                    "account_name": acct_lbl,
                    "region": str(item.get("region") or ""),
                },
            )
            await run_all_aws_domain_syncs()
            return sanitize_aws_account(items[idx])
    raise HTTPException(status_code=404, detail="AWS account configuration not found.")


@aws_router.delete("/api/aws/accounts/{item_id}")
async def delete_aws_account(item_id: str):
    items = load_aws_accounts()
    removed = next((item for item in items if item["id"] == item_id), None)
    if not removed:
        raise HTTPException(status_code=404, detail="AWS account configuration not found.")
    new_items = [item for item in items if item["id"] != item_id]
    save_aws_accounts(new_items)
    acct_id = str(removed.get("account_id") or "")
    acct_lbl = str(removed.get("account_label") or removed.get("account_name") or f"AWS-{acct_id}")
    purge_cloud_baseline("AWS", account_id=acct_id, clear_all=(len(new_items) == 0))
    record_monitoring_event(
        category="AWS Account",
        resource_type="AWS Account",
        resource_id=acct_id or item_id,
        resource_name=acct_lbl,
        action="REMOVED",
        severity="warning",
        summary=f"AWS Account '{acct_lbl}' removed from N-Monitor UI",
        details=f"- Removed AWS Account via UI | Account ID: {acct_id or '-'} | Region: {removed.get('region', '-')}",
        source="ui_aws_account",
        meta={
            "raw_resource_id": acct_id or item_id,
            "account_id": acct_id,
            "account_name": acct_lbl,
            "region": str(removed.get("region") or ""),
        },
    )
    await run_all_aws_domain_syncs()
    return {"deleted": True, "id": item_id}


def _sync_single_aws_account_blocking(item_id: str) -> Dict[str, Any]:
    accounts = load_aws_accounts()
    target = next((a for a in accounts if a.get("id") == item_id or a.get("account_id") == item_id), None)
    if not target:
        raise HTTPException(status_code=404, detail="AWS account configuration not found.")
    if not target.get("enabled", True):
        raise HTTPException(status_code=400, detail="AWS account is disabled. Enable it before syncing.")

    acct_id = str(target.get("account_id") or "")
    now_dt = datetime.now(timezone.utc)
    now_iso = now_dt.strftime("%Y-%m-%dT%H:%M:%SZ")
    next_iso = (now_dt + timedelta(seconds=AWS_SYNC_INTERVAL_SECONDS)).strftime("%Y-%m-%dT%H:%M:%SZ")

    def _keep_other(x: dict) -> bool:
        if acct_id and str(x.get("account_id") or "") == acct_id:
            return False
        if x.get("account_record_id") == target.get("id"):
            return False
        return True

    def _merge(cache_obj: dict, keys: List[str], new_res: dict) -> dict:
        for k in keys:
            kept = [x for x in (cache_obj.get(k) or []) if _keep_other(x)]
            kept.extend(new_res.get(k, []))
            cache_obj[k] = kept
        si = cache_obj.setdefault("sync_info", {})
        si["last_sync_at"] = now_iso
        si["next_sync_at"] = next_iso
        si["sync_interval_minutes"] = AWS_SYNC_INTERVAL_MINUTES
        return cache_obj

    errors: List[str] = []
    # VPC
    try:
        res_v = sync_aws_account_vpc(target)
        c_v = load_aws_vpc_cache()
        _merge(c_v, ["vpcs", "subnets", "route_tables", "security_groups", "network_acls", "gateways", "endpoints"], res_v)
        save_aws_vpc_cache(c_v)
    except Exception as exc:
        errors.append(f"vpc: {exc}")
    # Compute
    try:
        res_c = sync_aws_account_compute(target)
        c_c = load_aws_compute_cache()
        _merge(c_c, ["instances", "reserved_instances", "amis", "elastic_ips", "network_interfaces",
                     "launch_configurations", "launch_templates", "auto_scaling_groups",
                     "maintenance_events", "dedicated_hosts", "placement_groups",
                     "capacity_reservations", "key_pairs"], res_c)
        save_aws_compute_cache(c_c)
    except Exception as exc:
        errors.append(f"compute: {exc}")
    # Storage, LB, DB, CC
    for dname, fn, fpath, keys in [
        ("storage", sync_aws_account_storage, AWS_STORAGE_CACHE_FILE, _AWS_STORAGE_KEYS),
        ("load_balancers", sync_aws_account_lb, AWS_LB_CACHE_FILE, _AWS_LB_KEYS),
        ("databases", sync_aws_account_databases, AWS_DB_CACHE_FILE, _AWS_DB_KEYS),
        ("connectivity", sync_aws_account_connectivity, AWS_CC_CACHE_FILE, _AWS_CC_KEYS),
    ]:
        try:
            res_d = fn(target)
            c_d = _load_domain_cache(fpath, keys)
            _merge(c_d, keys, res_d)
            _save_domain_cache(fpath, dname, c_d)
        except Exception as exc:
            errors.append(f"{dname}: {exc}")

    target["last_synced_at"] = now_iso
    save_aws_accounts([target if a.get("id") == target.get("id") else a for a in accounts])
    return {"status": "ok" if not errors else "partial", "account_id": acct_id or item_id, "last_sync_at": now_iso, "errors": errors}


@aws_router.post("/api/aws/accounts/{item_id}/sync")
async def sync_single_aws_account(item_id: str):
    async with _aws_sync_lock:
        return await asyncio.to_thread(_sync_single_aws_account_blocking, item_id)


@aws_router.get("/api/aws/vpc")
def get_aws_vpc():
    cache = load_aws_vpc_cache()
    return {
        "summary": _compute_aws_vpc_summary(cache),
        **cache,
    }


@aws_router.post("/api/aws/vpc/sync")
async def trigger_aws_vpc_sync():
    cache = await run_aws_vpc_sync_locked()
    return {
        "summary": _compute_aws_vpc_summary(cache),
        **cache,
    }


@aws_router.get("/api/aws/compute")
def get_aws_compute():
    cache = load_aws_compute_cache()
    return {
        "summary": _compute_aws_compute_summary(cache),
        **cache,
    }


@aws_router.post("/api/aws/compute/sync")
async def trigger_aws_compute_sync():
    cache = await run_aws_compute_sync_locked()
    return {
        "summary": _compute_aws_compute_summary(cache),
        **cache,
    }


@aws_router.get("/api/aws/storage")
def get_aws_storage():
    cache = _load_domain_cache(AWS_STORAGE_CACHE_FILE, _AWS_STORAGE_KEYS)
    return {
        "summary": _compute_aws_storage_summary(cache),
        **cache,
    }


@aws_router.post("/api/aws/storage/sync")
async def trigger_aws_storage_sync():
    cache = await run_aws_storage_sync_locked()
    return {
        "summary": _compute_aws_storage_summary(cache),
        **cache,
    }


@aws_router.get("/api/aws/load-balancing")
def get_aws_load_balancing():
    cache = _load_domain_cache(AWS_LB_CACHE_FILE, _AWS_LB_KEYS)
    return {
        "summary": _compute_aws_lb_summary(cache),
        **cache,
    }


@aws_router.post("/api/aws/load-balancing/sync")
async def trigger_aws_lb_sync():
    cache = await run_aws_lb_sync_locked()
    return {
        "summary": _compute_aws_lb_summary(cache),
        **cache,
    }


@aws_router.get("/api/aws/databases")
def get_aws_databases():
    cache = _load_domain_cache(AWS_DB_CACHE_FILE, _AWS_DB_KEYS)
    return {
        "summary": _compute_aws_db_summary(cache),
        **cache,
    }


@aws_router.post("/api/aws/databases/sync")
async def trigger_aws_db_sync():
    cache = await run_aws_db_sync_locked()
    return {
        "summary": _compute_aws_db_summary(cache),
        **cache,
    }


@aws_router.get("/api/aws/connectivity")
def get_aws_connectivity():
    cache = _load_domain_cache(AWS_CC_CACHE_FILE, _AWS_CC_KEYS)
    return {
        "summary": _compute_aws_cc_summary(cache),
        **cache,
    }


@aws_router.post("/api/aws/connectivity/sync")
async def trigger_aws_cc_sync():
    cache = await run_aws_cc_sync_locked()
    return {
        "summary": _compute_aws_cc_summary(cache),
        **cache,
    }
