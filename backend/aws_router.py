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
from monitoring_store import check_cloud_instance_thresholds, record_aws_cache_diff

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
AWS_ACCOUNTS_FILE = os.path.join(BASE_DIR, "aws_accounts.json")
AWS_VPC_CACHE_FILE = os.path.join(BASE_DIR, "aws_vpc_cache.json")
AWS_COMPUTE_CACHE_FILE = os.path.join(BASE_DIR, "aws_compute_cache.json")
FRONTEND_AWS_JS = os.path.abspath(os.path.join(BASE_DIR, "..", "frontend", "aws.js"))

AWS_SYNC_INTERVAL_MINUTES = 60
AWS_SYNC_INTERVAL_SECONDS = AWS_SYNC_INTERVAL_MINUTES * 60

aws_router = APIRouter()
_aws_sync_lock = asyncio.Lock()
_aws_compute_sync_lock = asyncio.Lock()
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
        return [normalize_aws_account_fields(item) for item in data]
    except Exception:
        return []


def save_aws_accounts(items: List[Dict[str, Any]]) -> None:
    _atomic_write_json(AWS_ACCOUNTS_FILE, items)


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


def save_aws_vpc_cache(cache: Dict[str, Any]) -> None:
    _atomic_write_json(AWS_VPC_CACHE_FILE, cache)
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
        "maintenance_events": [],
        "dedicated_hosts": [],
        "launch_templates": [],
        "auto_scaling_groups": [],
        "placement_groups": [],
        "capacity_reservations": [],
        "amis": [],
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
    return {
        "instances": len(insts),
        "instances_running": running,
        "maintenance_events": len(cache.get("maintenance_events", [])),
        "dedicated_hosts": len(cache.get("dedicated_hosts", [])),
        "launch_templates": len(cache.get("launch_templates", [])),
        "auto_scaling_groups": len(cache.get("auto_scaling_groups", [])),
        "placement_groups": len(cache.get("placement_groups", [])),
        "capacity_reservations": len(cache.get("capacity_reservations", [])),
        "amis": len(cache.get("amis", [])),
        "key_pairs": len(cache.get("key_pairs", [])),
    }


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
    accounts = load_aws_accounts()
    enabled_accounts = [a for a in accounts if a.get("enabled", True)]

    now = datetime.now(timezone.utc)
    now_iso = now.strftime("%Y-%m-%dT%H:%M:%SZ")
    next_iso = (now + timedelta(seconds=AWS_SYNC_INTERVAL_SECONDS)).strftime("%Y-%m-%dT%H:%M:%SZ")

    if not enabled_accounts:
        cache = empty_aws_vpc_cache()
        cache["sync_info"]["last_sync_at"] = now_iso
        cache["sync_info"]["next_sync_at"] = next_iso
        save_aws_vpc_cache(cache)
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
    accounts = load_aws_accounts()
    enabled_accounts = [a for a in accounts if a.get("enabled", True)]

    now = datetime.now(timezone.utc)
    now_iso = now.strftime("%Y-%m-%dT%H:%M:%SZ")
    next_iso = (now + timedelta(seconds=AWS_SYNC_INTERVAL_SECONDS)).strftime("%Y-%m-%dT%H:%M:%SZ")

    if not enabled_accounts:
        cache = empty_aws_compute_cache()
        cache["sync_info"]["last_sync_at"] = now_iso
        cache["sync_info"]["next_sync_at"] = next_iso
        save_aws_compute_cache(cache, diff_events=True)
        return cache

    combined: Dict[str, List[Dict[str, Any]]] = {
        "instances": [],
        "maintenance_events": [],
        "dedicated_hosts": [],
        "launch_templates": [],
        "auto_scaling_groups": [],
        "placement_groups": [],
        "capacity_reservations": [],
        "amis": [],
        "key_pairs": [],
    }
    account_results: List[Dict[str, Any]] = []
    errors: List[str] = []

    for acct in enabled_accounts:
        label = acct.get("account_label") or acct.get("account_name") or acct.get("account_id") or "AWS Account"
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
                "network_in_bytes",
                "network_out_bytes",
                "disk_read_bytes",
                "disk_write_bytes",
                "status_check_failed",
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
            if not _aws_compute_sync_lock.locked():
                await asyncio.to_thread(_refresh_aws_ec2_metrics_blocking)
        except Exception:
            pass
        await asyncio.sleep(60)


async def _periodic_aws_sync_loop() -> None:
    await asyncio.sleep(8)
    while True:
        wait_seconds = AWS_SYNC_INTERVAL_SECONDS
        try:
            accounts = load_aws_accounts()
            if any(a.get("enabled", True) for a in accounts):
                vpc_cache = load_aws_vpc_cache()
                vpc_last = vpc_cache.get("sync_info", {}).get("last_sync_at")
                comp_cache = load_aws_compute_cache()
                comp_last = comp_cache.get("sync_info", {}).get("last_sync_at")
                if not vpc_last:
                    await run_aws_vpc_sync_locked()
                else:
                    last_dt = datetime.strptime(vpc_last, "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=timezone.utc)
                    elapsed = (datetime.now(timezone.utc) - last_dt).total_seconds()
                    if elapsed >= AWS_SYNC_INTERVAL_SECONDS:
                        await run_aws_vpc_sync_locked()
                    else:
                        wait_seconds = max(10, int(AWS_SYNC_INTERVAL_SECONDS - elapsed))
                if not comp_last:
                    await run_aws_compute_sync_locked()
                else:
                    c_dt = datetime.strptime(comp_last, "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=timezone.utc)
                    c_elapsed = (datetime.now(timezone.utc) - c_dt).total_seconds()
                    if c_elapsed >= AWS_SYNC_INTERVAL_SECONDS:
                        await run_aws_compute_sync_locked()
        except Exception:
            wait_seconds = AWS_SYNC_INTERVAL_SECONDS
        await asyncio.sleep(wait_seconds)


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

    if candidate["enabled"]:
        await asyncio.gather(run_aws_vpc_sync_locked(), run_aws_compute_sync_locked())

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
        await asyncio.gather(run_aws_vpc_sync_locked(), run_aws_compute_sync_locked())
        return sanitize_aws_account(candidate)

    raise HTTPException(status_code=404, detail="AWS account configuration not found.")


@aws_router.patch("/api/aws/accounts/{item_id}/toggle")
async def toggle_aws_account(item_id: str):
    items = load_aws_accounts()
    for idx, item in enumerate(items):
        if item["id"] == item_id:
            items[idx]["enabled"] = not item.get("enabled", True)
            save_aws_accounts(items)
            await asyncio.gather(run_aws_vpc_sync_locked(), run_aws_compute_sync_locked())
            return sanitize_aws_account(items[idx])
    raise HTTPException(status_code=404, detail="AWS account configuration not found.")


@aws_router.delete("/api/aws/accounts/{item_id}")
async def delete_aws_account(item_id: str):
    items = load_aws_accounts()
    new_items = [item for item in items if item["id"] != item_id]
    if len(new_items) == len(items):
        raise HTTPException(status_code=404, detail="AWS account configuration not found.")
    save_aws_accounts(new_items)
    await asyncio.gather(run_aws_vpc_sync_locked(), run_aws_compute_sync_locked())
    return {"deleted": True, "id": item_id}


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
