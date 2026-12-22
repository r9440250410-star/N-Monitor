"""Real OCI Costing & Usage collector with IST timestamps, live SGD->INR FX,
6-hour background scheduler, 2/hr manual sync limit, Credits, Tenancy Name,
and Per-Day / Weekly / MTD / 30d / Custom Date-Time queries.
"""

from __future__ import annotations

import asyncio
from datetime import datetime, timedelta, timezone
import json
import os
import time
from typing import Any, Dict, List, Optional, Tuple
import urllib.request

from fastapi import APIRouter, Body, HTTPException, Query
import oci

from aws_collector import _build_boto_session
from oci_collector import build_oci_config

from secrets_crypto import decrypt_dict_fields
from tenant_context import TenantPath, reset_current_account_id, set_current_account_id, tenant_path
from user_auth import list_active_account_ids

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
TENANCIES_FILE = TenantPath("tenancies.json")
AWS_ACCOUNTS_FILE = TenantPath("aws_accounts.json")
COSTING_CACHE_FILE = TenantPath("costing_cache.json")
COSTING_LIFETIME_FILE = TenantPath("costing_lifetime.json")
AWS_COSTING_LIFETIME_FILE = TenantPath("aws_costing_lifetime.json")
CREDITS_CONFIG_FILE = TenantPath("costing_credits_config.json")
COSTING_INTERVAL_SECONDS = 3600  # 60 minutes
MANUAL_SYNC_LIMIT_PER_HOUR = 2
IST_TZ = timezone(timedelta(hours=5, minutes=30))


def _load_decrypted_tenancies() -> List[Dict[str, Any]]:
    raw = _load_json_safe(TENANCIES_FILE, [])
    if not isinstance(raw, list):
        return []
    return decrypt_dict_fields(raw, ("private_key_pem",))


def _load_decrypted_aws_accounts() -> List[Dict[str, Any]]:
    raw = _load_json_safe(AWS_ACCOUNTS_FILE, [])
    if not isinstance(raw, list):
        return []
    return decrypt_dict_fields(raw, ("secret_access_key",))

costing_router = APIRouter()
_costing_task: Optional[asyncio.Task] = None


def _ist_iso(ts: Optional[int] = None) -> str:
    t = int(ts if ts is not None else time.time())
    return datetime.fromtimestamp(t, tz=IST_TZ).strftime("%Y-%m-%d %H:%M:%S IST")


def _load_json_safe(path: str, default: Any) -> Any:
    if not os.path.exists(path):
        return default
    try:
        with open(path, "r", encoding="utf-8") as f:
            return json.load(f)
    except Exception:
        return default


def _save_costing_cache(data: Dict[str, Any]) -> None:
    tmp = f"{COSTING_CACHE_FILE}.tmp"
    with open(tmp, "w", encoding="utf-8") as f:
        json.dump(data, f, indent=2)
    os.replace(tmp, COSTING_CACHE_FILE)


def _fetch_fx_to_inr(base_currency: str = "SGD") -> Tuple[Optional[float], str]:
    base = (base_currency or "SGD").strip().upper()
    for url, src in (
        (f"https://open.er-api.com/v6/latest/{base}", "open.er-api.com"),
        (f"https://api.frankfurter.app/latest?from={base}&to=INR", "frankfurter.app"),
    ):
        try:
            req = urllib.request.Request(url, headers={"User-Agent": "N-Monitor/1.0"})
            with urllib.request.urlopen(req, timeout=8) as r:
                d = json.loads(r.read().decode("utf-8"))
                rate = (d.get("rates") or {}).get("INR")
                if rate and float(rate) > 0:
                    return round(float(rate), 4), src
        except Exception:
            continue
    return None, "unavailable"


def _fetch_sgd_to_inr_rate() -> Tuple[Optional[float], str]:
    return _fetch_fx_to_inr("SGD")


def _load_credits_config() -> Dict[str, Any]:
    d = _load_json_safe(CREDITS_CONFIG_FILE, {})
    return d if isinstance(d, dict) else {}


def _save_credits_config(cfg: Dict[str, Any]) -> None:
    tmp = f"{CREDITS_CONFIG_FILE}.tmp"
    with open(tmp, "w", encoding="utf-8") as f:
        json.dump(cfg, f, indent=2)
    os.replace(tmp, CREDITS_CONFIG_FILE)


def _apply_user_credit_grants(
    credits_obj: Dict[str, Any],
    cloud: str,
    account_keys: List[str],
    fx_rate: Optional[float],
) -> Dict[str, Any]:
    """Apply user-configured Credit Grant totals (for Free Trial / Promotional Credits not exposed by cloud APIs)."""
    cfg = _load_credits_config()
    matched = []
    for k, v in cfg.items():
        if not isinstance(v, dict) or v.get("cloud") != cloud:
            continue
        if not account_keys or v.get("account_key") in account_keys or k in account_keys:
            matched.append(v)
    if not matched:
        return credits_obj

    grant_total = sum(float(m.get("total_credits") or 0.0) for m in matched)
    if grant_total <= 0:
        return credits_obj

    out = dict(credits_obj)
    used_val = float(out.get("used") or 0.0)
    if float(out.get("total") or 0.0) <= 0.0:
        out["total"] = round(grant_total, 2)
        out["free"] = round(max(0.0, grant_total - used_val), 2)
        out["user_configured_total"] = True
        notes = [str(m.get("note") or "").strip() for m in matched if m.get("note")]
        if notes:
            out["grant_note"] = ", ".join(dict.fromkeys(notes))
        if fx_rate:
            out["total_inr"] = round(out["total"] * fx_rate, 2)
            out["free_inr"] = round(out["free"] * fx_rate, 2)
    return out


def _build_resource_name_index() -> Dict[str, str]:
    idx: Dict[str, str] = {}
    cache_files = [
        ("network_cache.json", ["vcns", "subnets", "route_tables", "security_lists", "nsgs", "gateways"]),
        ("compute_cache.json", ["instances"]),
        ("storage_cache.json", [
            "block_volumes", "block_volume_backups", "boot_volumes", "boot_volume_backups",
            "volume_groups", "backup_policies", "file_systems", "mount_targets", "buckets", "private_endpoints",
        ]),
        ("lb_cache.json", ["application_lbs", "network_lbs"]),
        ("connectivity_cache.json", ["ipsec_connections", "cpes", "drgs"]),
    ]
    for fname, keys in cache_files:
        data = _load_json_safe(tenant_path(fname), {})
        if not isinstance(data, dict):
            continue
        for k in keys:
            for item in (data.get(k) or []):
                if not isinstance(item, dict):
                    continue
                rid = str(item.get("id") or "").strip()
                rname = str(item.get("display_name") or item.get("name") or "").strip()
                if rid and rname:
                    idx[rid] = rname
                for v in (item.get("vnics") or []):
                    if isinstance(v, dict) and v.get("id"):
                        idx[str(v["id"])] = f"{rname or 'Instance'} ({v.get('private_ip') or v.get('display_name') or 'VNIC'})"
    return idx


def _friendly_resource_name(rid: str, service: str, name_idx: Dict[str, str]) -> str:
    if not rid or rid == "-":
        return service or "-"
    if rid in name_idx:
        return name_idx[rid]
    if rid.startswith("ocid1."):
        parts = rid.split(".")
        rtype = parts[1] if len(parts) > 1 else "resource"
        tail = rid[-8:] if len(rid) > 8 else rid
        return f"{rtype} (...{tail})"
    return rid


def _aggregate_items(
    raw_items: List[Dict[str, Any]],
    fx_rate: Optional[float],
    days_count: int,
    time_start_ist: str,
    time_end_ist: str,
) -> Dict[str, Any]:
    currency = "SGD"
    svc_map: Dict[str, Dict[str, Any]] = {}
    res_map: Dict[Tuple[str, str, str, str, str], Dict[str, Any]] = {}
    day_totals: Dict[str, float] = {}

    for it in raw_items:
        svc = it["service"]
        rid = it["resource_id"]
        rname = it["resource_name"]
        comp = it["compartment"]
        tenancy_name = it.get("tenancy_name") or "-"
        sku = it["sku_name"]
        amt = float(it["cost"] or 0.0)
        qty = float(it["quantity"] or 0.0)
        cur = it["currency"] or "SGD"
        day_str = it["date_ist"]
        currency = cur

        day_totals[day_str] = day_totals.get(day_str, 0.0) + amt

        if svc not in svc_map:
            svc_map[svc] = {"service": svc, "cost": 0.0, "currency": cur, "rids": set(), "sku_count": 0}
        svc_map[svc]["cost"] += amt
        if rid and rid != "-":
            svc_map[svc]["rids"].add(rid)
        svc_map[svc]["sku_count"] += 1

        rkey = (tenancy_name, svc, rid, comp, sku)
        if rkey not in res_map:
            res_map[rkey] = {
                "tenancy_name": tenancy_name,
                "service": svc,
                "resource_id": rid,
                "resource_name": rname,
                "compartment": comp,
                "sku_name": sku,
                "quantity": 0.0,
                "cost": 0.0,
                "currency": cur,
                "days": {},
            }
        res_map[rkey]["quantity"] += qty
        res_map[rkey]["cost"] += amt
        res_map[rkey]["days"][day_str] = round(res_map[rkey]["days"].get(day_str, 0.0) + amt, 4)

    eff_days = max(1, days_count)
    services = []
    for v in svc_map.values():
        c = round(v["cost"], 4)
        c_inr = round(c * fx_rate, 2) if fx_rate else None
        per_day = round(c / eff_days, 4)
        services.append({
            "service": v["service"],
            "cost": c,
            "cost_inr": c_inr,
            "daily_rate": per_day,
            "daily_rate_inr": round(per_day * fx_rate, 2) if fx_rate else None,
            "weekly_rate": round(per_day * 7, 4),
            "weekly_rate_inr": round(per_day * 7 * fx_rate, 2) if fx_rate else None,
            "currency": v["currency"],
            "resource_count": len(v["rids"]) or v["sku_count"],
            "sku_count": v["sku_count"],
        })
    services.sort(key=lambda x: (-x["cost"], -x["sku_count"], x["service"]))

    resources = []
    for r in res_map.values():
        c = round(r["cost"], 4)
        c_inr = round(c * fx_rate, 2) if fx_rate else None
        active_days = max(1, len(r["days"]))
        per_day = round(c / active_days, 4)
        resources.append({
            "tenancy_name": r["tenancy_name"],
            "service": r["service"],
            "resource_id": r["resource_id"],
            "resource_name": r["resource_name"],
            "compartment": r["compartment"],
            "sku_name": r["sku_name"],
            "quantity": round(r["quantity"], 4),
            "cost": c,
            "cost_inr": c_inr,
            "daily_rate": per_day,
            "daily_rate_inr": round(per_day * fx_rate, 2) if fx_rate else None,
            "weekly_rate": round(per_day * 7, 4),
            "weekly_rate_inr": round(per_day * 7 * fx_rate, 2) if fx_rate else None,
            "currency": r["currency"],
            "active_days": active_days,
        })
    resources.sort(key=lambda x: (-x["cost"], x["service"], x["resource_name"]))

    total_cost = round(sum(s["cost"] for s in services), 4)
    return {
        "currency": currency,
        "total_cost": total_cost,
        "total_cost_inr": round(total_cost * fx_rate, 2) if fx_rate else None,
        "daily_avg_cost": round(total_cost / eff_days, 4),
        "daily_avg_inr": round((total_cost / eff_days) * fx_rate, 2) if fx_rate else None,
        "weekly_est_cost": round((total_cost / eff_days) * 7, 4),
        "weekly_est_inr": round((total_cost / eff_days) * 7 * fx_rate, 2) if fx_rate else None,
        "services": services,
        "resources": resources,
        "time_start": time_start_ist,
        "time_end": time_end_ist,
    }


def _query_oci_usage_items(
    client: Any,
    tenancy_id: str,
    tenancy_name: str,
    start_utc: datetime,
    end_utc: datetime,
    granularity: str,
    name_idx: Dict[str, str],
) -> List[Dict[str, Any]]:
    details = oci.usage_api.models.RequestSummarizedUsagesDetails(
        tenant_id=tenancy_id,
        time_usage_started=start_utc,
        time_usage_ended=end_utc,
        granularity=granularity,
        is_aggregate_by_time=False,
        compartment_depth=6,
        query_type="COST",
        group_by=["service", "resourceId", "compartmentName", "skuName"],
    )
    items_all = []
    next_page = None
    while True:
        kw = {"page": next_page} if next_page else {}
        resp = client.request_summarized_usages(details, **kw)
        items_all.extend(resp.data.items or [])
        next_page = resp.headers.get("opc-next-page") if hasattr(resp, "headers") else None
        if not next_page:
            break

    out: List[Dict[str, Any]] = []
    for it in items_all:
        svc = str(it.service or "Other")
        rid = str(it.resource_id or "-")
        ts_val = it.time_usage_started
        if isinstance(ts_val, datetime):
            dt_ist = ts_val.astimezone(IST_TZ) if ts_val.tzinfo else ts_val.replace(tzinfo=timezone.utc).astimezone(IST_TZ)
            date_ist = dt_ist.strftime("%Y-%m-%d %H:%M" if granularity == "HOURLY" else "%Y-%m-%d")
        else:
            date_ist = str(ts_val)[:10]
        out.append({
            "tenancy_name": tenancy_name,
            "service": svc,
            "resource_id": rid,
            "resource_name": _friendly_resource_name(rid, svc, name_idx),
            "compartment": str(it.compartment_name or "-"),
            "sku_name": str(it.sku_name or "-"),
            "quantity": float(it.computed_quantity or 0.0),
            "cost": float(it.computed_amount or 0.0),
            "currency": str(it.currency or "SGD").strip() or "SGD",
            "date_ist": date_ist,
        })
    return out


def _fetch_real_credits(
    cfg_home: Any,
    usage_client: Any,
    tenancy_id: str,
    fx_rate: Optional[float],
    fallback_used_cost: float = 0.0,
) -> Dict[str, Any]:
    """Query real OCI Credits & Active Subscriptions (onesubscription + tenant_manager_control_plane + ALLCREDIT). Zero mock values."""
    total_val = 0.0
    used_val = 0.0
    free_val = 0.0
    currency = "SGD"
    source_note = "PAYG / No Active Universal Credits"
    sub_info: Dict[str, Any] = {}
    try:
        sub_c = oci.onesubscription.SubscriptionClient(cfg_home)
        ss_c = oci.onesubscription.SubscribedServiceClient(cfg_home)
        subs = sub_c.list_subscriptions(compartment_id=tenancy_id).data or []
        found_sub = False
        for s in subs:
            if getattr(s, "currency", None) and getattr(s.currency, "iso_code", None):
                currency = s.currency.iso_code
            svcs = ss_c.list_subscribed_services(compartment_id=tenancy_id, subscription_id=s.id).data or []
            for sv in svcs:
                found_sub = True
                total_val += float(getattr(sv, "total_value", 0) or 0)
                used_val += float(getattr(sv, "used_amount", 0) or 0)
                avail_amt = getattr(sv, "available_amount", None)
                if avail_amt is not None:
                    free_val += float(avail_amt or 0)
        if found_sub:
            if total_val > 0 and free_val == 0:
                free_val = max(0.0, total_val - used_val)
            source_note = "OCI Subscription Credits"
    except Exception:
        pass

    if total_val == 0.0 and used_val == 0.0:
        try:
            end_dt = datetime.now(timezone.utc).replace(hour=0, minute=0, second=0, microsecond=0) + timedelta(days=1)
            start_dt = end_dt - timedelta(days=365)
            resp = usage_client.request_summarized_usages(oci.usage_api.models.RequestSummarizedUsagesDetails(
                tenant_id=tenancy_id,
                time_usage_started=start_dt,
                time_usage_ended=end_dt,
                granularity="MONTHLY",
                is_aggregate_by_time=True,
                query_type="ALLCREDIT",
            ))
            for it in (resp.data.items or []):
                amt = abs(float(it.computed_amount or 0.0))
                used_val += amt
                if it.currency:
                    currency = str(it.currency)
            if used_val > 0:
                source_note = "OCI Usage Credit Ledger"
        except Exception:
            pass

    # Fallback: query real Active Subscription from tenant_manager_control_plane (FREE_AND_TRIAL / CLOUDCM)
    if not sub_info:
        try:
            tm_c = oci.tenant_manager_control_plane.SubscriptionClient(cfg_home)
            coll = tm_c.list_subscriptions(compartment_id=tenancy_id).data
            items = getattr(coll, "items", None) or []
            for s in items:
                full_s = tm_c.get_subscription(subscription_id=s.id).data
                tier = str(getattr(full_s, "subscription_tier", "") or "")
                svc_name = str(getattr(full_s, "service_name", "") or "")
                curr_code = str(getattr(full_s, "cloud_amount_currency", "") or "")
                csi = str(getattr(full_s, "csi_number", "") or "")
                classic_id = str(getattr(full_s, "classic_subscription_id", "") or "")
                skus = getattr(full_s, "skus", None) or []
                sku_code = str(getattr(skus[0], "sku", "") or "") if skus else ""
                sku_desc = str(getattr(skus[0], "description", "") or "") if skus else ""
                start_dt = str(getattr(skus[0], "start_date", "") or "")[:10] if skus else ""
                end_dt = str(getattr(skus[0], "end_date", "") or "")[:10] if skus else ""
                if curr_code:
                    currency = curr_code
                sub_info = {
                    "service_name": svc_name,
                    "tier": tier,
                    "csi_number": csi,
                    "classic_subscription_id": classic_id,
                    "sku": sku_code,
                    "sku_description": sku_desc,
                    "start_date": start_dt,
                    "end_date": end_dt,
                }
                if tier == "FREE_AND_TRIAL":
                    if used_val == 0.0 and fallback_used_cost > 0:
                        used_val = round(fallback_used_cost, 2)
                    source_note = f"FREE_AND_TRIAL ({svc_name or 'OCI'})"
                elif tier:
                    source_note = f"{tier} ({svc_name or 'OCI'})"
                break
        except Exception:
            pass

    return {
        "currency": currency,
        "total": round(total_val, 2),
        "total_inr": round(total_val * fx_rate, 2) if fx_rate else None,
        "used": round(used_val, 2),
        "used_inr": round(used_val * fx_rate, 2) if fx_rate else None,
        "free": round(free_val, 2),
        "free_inr": round(free_val * fx_rate, 2) if fx_rate else None,
        "note": source_note,
        "subscription": sub_info,
    }


def _manual_limit_info(cache: Dict[str, Any], now_ts: Optional[int] = None) -> Dict[str, Any]:
    t = int(now_ts if now_ts is not None else time.time())
    hist = [int(x) for x in (cache.get("manual_sync_timestamps") or []) if (t - int(x)) < 3600]
    remaining = max(0, MANUAL_SYNC_LIMIT_PER_HOUR - len(hist))
    next_allowed_ist = _ist_iso(min(hist) + 3600) if remaining == 0 and hist else None
    return {
        "manual_sync_timestamps": hist,
        "manual_sync_limit": MANUAL_SYNC_LIMIT_PER_HOUR,
        "manual_sync_remaining": remaining,
        "manual_sync_next_ist": next_allowed_ist,
    }


def _run_costing_sync_blocking(manual: bool = False) -> Dict[str, Any]:
    now_ts = int(time.time())
    prev_cache = _load_json_safe(COSTING_CACHE_FILE, {})
    limit_meta = _manual_limit_info(prev_cache, now_ts)
    hist = list(limit_meta["manual_sync_timestamps"])
    if manual:
        hist.append(now_ts)
    limit_meta = _manual_limit_info({"manual_sync_timestamps": hist}, now_ts)

    now_ist = _ist_iso(now_ts)
    next_ist = _ist_iso(now_ts + COSTING_INTERVAL_SECONDS)
    fx_rate, fx_src = _fetch_sgd_to_inr_rate()
    tenancies = _load_decrypted_tenancies()
    enabled = [t for t in tenancies if isinstance(t, dict) and t.get("enabled", True)]

    if not enabled:
        payload = {
            "manual_sync_timestamps": limit_meta["manual_sync_timestamps"],
            "sync_info": {
                "last_sync_at": now_ist,
                "last_sync_ts": now_ts,
                "next_sync_at": next_ist,
                "interval_hours": 1,
                "interval_minutes": 60,
                "fx_sgd_to_inr": fx_rate,
                "fx_source": fx_src,
                "tenancies": [],
                "credits": {"currency": "SGD", "total": 0.0, "used": 0.0, "free": 0.0, "note": "No tenancy configured"},
                "manual_sync_limit": MANUAL_SYNC_LIMIT_PER_HOUR,
                "manual_sync_remaining": limit_meta["manual_sync_remaining"],
                "manual_sync_next_ist": limit_meta["manual_sync_next_ist"],
                "status": "no_tenancy",
                "last_error": "No enabled Oracle Cloud tenancy configured in Settings.",
            },
            "windows": {},
        }
        _save_costing_cache(payload)
        return payload

    name_idx = _build_resource_name_index()
    end_utc = datetime.now(timezone.utc).replace(hour=0, minute=0, second=0, microsecond=0) + timedelta(days=1)
    start_30d_utc = end_utc - timedelta(days=30)

    all_30d_items: List[Dict[str, Any]] = []
    tenancy_infos: List[Dict[str, str]] = []
    credits_agg = {"currency": "SGD", "total": 0.0, "total_inr": 0.0 if fx_rate else None, "used": 0.0, "used_inr": 0.0 if fx_rate else None, "free": 0.0, "free_inr": 0.0 if fx_rate else None, "note": "PAYG / No Active Universal Credits"}
    errors: List[str] = []

    for t in enabled:
        t_label = str(t.get("name") or t.get("tenancy_ocid") or "Tenancy")
        if str(t.get("private_key_pem") or "").startswith("enc:"):
            errors.append(f"{t_label}: Workspace encryption key locked — please sign out and sign in again to unlock OCI credentials.")
            continue
        try:
            cfg = build_oci_config(t)
            ident = oci.identity.IdentityClient(cfg)
            try:
                t_obj = ident.get_tenancy(cfg["tenancy"]).data
                t_label = str(getattr(t_obj, "name", "") or t_label)
            except Exception:
                pass
            subs = ident.list_region_subscriptions(cfg["tenancy"]).data
            home_reg = next((r.region_name for r in subs if r.is_home_region), cfg["region"])
            cfg_home = dict(cfg, region=home_reg)
            client = oci.usage_api.UsageapiClient(cfg_home)
            tenancy_infos.append({"name": t_label, "ocid": cfg["tenancy"], "home_region": home_reg})
            t_items = _query_oci_usage_items(client, cfg["tenancy"], t_label, start_30d_utc, end_utc, "DAILY", name_idx)
            all_30d_items.extend(t_items)
            t_used_cost = sum(float(x.get("cost") or 0.0) for x in t_items)

            cred = _fetch_real_credits(cfg_home, client, cfg["tenancy"], fx_rate, fallback_used_cost=t_used_cost)
            credits_agg["currency"] = cred["currency"]
            credits_agg["total"] = round(credits_agg["total"] + cred["total"], 2)
            credits_agg["used"] = round(credits_agg["used"] + cred["used"], 2)
            credits_agg["free"] = round(credits_agg["free"] + cred["free"], 2)
            credits_agg["note"] = cred["note"]
            if cred.get("subscription"):
                credits_agg["subscription"] = cred["subscription"]
        except Exception as exc:
            msg = getattr(exc, "message", None) or str(exc)
            errors.append(f"{t_label}: {msg}")

    if fx_rate:
        credits_agg["total_inr"] = round(credits_agg["total"] * fx_rate, 2)
        credits_agg["used_inr"] = round(credits_agg["used"] * fx_rate, 2)
        credits_agg["free_inr"] = round(credits_agg["free"] * fx_rate, 2)

    oci_keys = [str(t.get("tenancy_ocid") or "") for t in enabled if t.get("tenancy_ocid")] + [ti["name"] for ti in tenancy_infos]
    credits_agg = _apply_user_credit_grants(credits_agg, "oci", oci_keys, fx_rate)

    now_ist_dt = datetime.now(IST_TZ)
    today_str = now_ist_dt.strftime("%Y-%m-%d")
    yesterday_str = (now_ist_dt - timedelta(days=1)).strftime("%Y-%m-%d")
    avail_days = sorted({it["date_ist"][:10] for it in all_30d_items})
    latest_day = today_str if today_str in avail_days else (avail_days[-1] if avail_days else yesterday_str)
    week_cutoff = (now_ist_dt - timedelta(days=6)).strftime("%Y-%m-%d")
    mtd_prefix = now_ist_dt.strftime("%Y-%m")

    daily_items = [it for it in all_30d_items if it["date_ist"][:10] == latest_day]
    weekly_items = [it for it in all_30d_items if it["date_ist"][:10] >= week_cutoff]
    mtd_items = [it for it in all_30d_items if it["date_ist"][:7] == mtd_prefix]
    mtd_days = max(1, now_ist_dt.day)

    # Persist & merge into lifetime ledger (never pruned)
    lifetime_map: Dict[str, Dict[str, Any]] = _load_json_safe(COSTING_LIFETIME_FILE, {})
    if not isinstance(lifetime_map, dict):
        lifetime_map = {}
    for it in all_30d_items:
        lk = f"{it.get('tenancy_name')}|{it.get('date_ist')}|{it.get('service')}|{it.get('resource_id')}|{it.get('sku_name')}"
        lifetime_map[lk] = it
    try:
        tmp_lt = f"{COSTING_LIFETIME_FILE}.tmp"
        with open(tmp_lt, "w", encoding="utf-8") as f:
            json.dump(lifetime_map, f)
        os.replace(tmp_lt, COSTING_LIFETIME_FILE)
    except Exception:
        pass
    lifetime_items = list(lifetime_map.values())
    lt_days = sorted({str(x.get("date_ist") or "")[:10] for x in lifetime_items if x.get("date_ist")})
    lt_start = lt_days[0] if lt_days else today_str
    lt_span = max(1, len(lt_days))

    windows = {
        "daily": _aggregate_items(daily_items, fx_rate, 1, latest_day, latest_day),
        "weekly": _aggregate_items(weekly_items, fx_rate, 7, week_cutoff, today_str),
        "mtd": _aggregate_items(mtd_items, fx_rate, mtd_days, f"{mtd_prefix}-01", today_str),
        "30d": _aggregate_items(all_30d_items, fx_rate, 30, (now_ist_dt - timedelta(days=29)).strftime("%Y-%m-%d"), today_str),
        "lifetime": _aggregate_items(lifetime_items, fx_rate, lt_span, lt_start, today_str),
    }

    payload = {
        "manual_sync_timestamps": limit_meta["manual_sync_timestamps"],
        "sync_info": {
            "last_sync_at": now_ist,
            "last_sync_ts": now_ts,
            "next_sync_at": next_ist,
            "interval_hours": 1,
            "interval_minutes": 60,
            "fx_sgd_to_inr": fx_rate,
            "fx_source": fx_src,
            "tenancies": tenancy_infos,
            "credits": credits_agg,
            "manual_sync_limit": MANUAL_SYNC_LIMIT_PER_HOUR,
            "manual_sync_remaining": limit_meta["manual_sync_remaining"],
            "manual_sync_next_ist": limit_meta["manual_sync_next_ist"],
            "status": "error" if errors and not all_30d_items else ("partial" if errors else "ok"),
            "last_error": "; ".join(errors),
        },
        "windows": windows,
        "aws": prev_cache.get("aws") or {},
    }
    _save_costing_cache(payload)
    return payload


def _query_custom_range_blocking(start_ist_str: str, end_ist_str: str) -> Dict[str, Any]:
    try:
        s_ist = datetime.fromisoformat(start_ist_str.replace(" ", "T")).replace(tzinfo=IST_TZ)
        e_ist = datetime.fromisoformat(end_ist_str.replace(" ", "T")).replace(tzinfo=IST_TZ)
    except Exception:
        raise HTTPException(status_code=400, detail="Invalid start/end date-time format. Expected YYYY-MM-DDTHH:MM.")
    if e_ist <= s_ist:
        raise HTTPException(status_code=400, detail="End date/time must be after Start date/time.")

    span_hours = (e_ist - s_ist).total_seconds() / 3600.0
    granularity = "HOURLY" if span_hours <= 48 else "DAILY"
    s_utc = s_ist.astimezone(timezone.utc).replace(minute=0, second=0, microsecond=0)
    e_utc = e_ist.astimezone(timezone.utc).replace(minute=0, second=0, microsecond=0) + timedelta(hours=1 if granularity == "HOURLY" else 24)
    if granularity == "DAILY":
        s_utc = s_utc.replace(hour=0)
        e_utc = e_utc.replace(hour=0)

    prev_cache = _load_json_safe(COSTING_CACHE_FILE, {})
    prev_si = prev_cache.get("sync_info") or {}
    fx_rate = prev_si.get("fx_sgd_to_inr")
    fx_src = prev_si.get("fx_source") or "cached"
    if not fx_rate:
        fx_rate, fx_src = _fetch_sgd_to_inr_rate()

    tenancies = [t for t in _load_decrypted_tenancies() if isinstance(t, dict) and t.get("enabled", True)]
    if not tenancies:
        raise HTTPException(status_code=400, detail="No enabled OCI tenancy configured.")

    name_idx = _build_resource_name_index()
    items: List[Dict[str, Any]] = []
    errors: List[str] = []
    for t in tenancies:
        t_label = str(t.get("name") or t.get("tenancy_ocid") or "Tenancy")
        try:
            cfg = build_oci_config(t)
            ident = oci.identity.IdentityClient(cfg)
            subs = ident.list_region_subscriptions(cfg["tenancy"]).data
            home_reg = next((r.region_name for r in subs if r.is_home_region), cfg["region"])
            client = oci.usage_api.UsageapiClient(dict(cfg, region=home_reg))
            items.extend(_query_oci_usage_items(client, cfg["tenancy"], t_label, s_utc, e_utc, granularity, name_idx))
        except Exception as exc:
            errors.append(getattr(exc, "message", None) or str(exc))

    days_cnt = max(1, int((e_ist - s_ist).total_seconds() // 86400) or 1)
    agg = _aggregate_items(items, fx_rate, days_cnt, s_ist.strftime("%Y-%m-%d %H:%M IST"), e_ist.strftime("%Y-%m-%d %H:%M IST"))
    return {
        "sync_info": {
            **prev_si,
            "fx_sgd_to_inr": fx_rate,
            "fx_source": fx_src,
            "granularity": granularity,
            "last_error": "; ".join(errors),
        },
        "window": "custom",
        **agg,
    }


async def sync_oci_costing(manual: bool = False) -> Dict[str, Any]:
    return await asyncio.to_thread(_run_costing_sync_blocking, manual)


async def _costing_loop() -> None:
    from secrets_crypto import is_tenant_dek_locked
    while True:
        try:
            for acct_id in list_active_account_ids():
                if is_tenant_dek_locked(acct_id):
                    continue
                ctx_tok = set_current_account_id(acct_id)
                try:
                    cache = _load_json_safe(COSTING_CACHE_FILE, {})
                    last_ts = int((cache.get("sync_info") or {}).get("last_sync_ts") or 0)
                    has_oci = bool([t for t in _load_decrypted_tenancies() if isinstance(t, dict) and t.get("enabled", True)])
                    oci_daily_accts = ((cache.get("windows") or {}).get("daily") or {}).get("accounts") or []
                    if (time.time() - last_ts) >= COSTING_INTERVAL_SECONDS or not (cache.get("windows") or {}).get("daily") or (has_oci and not oci_daily_accts):
                        await sync_oci_costing(manual=False)

                    aws_c = cache.get("aws") or {}
                    aws_ts = int((aws_c.get("sync_info") or {}).get("last_sync_ts") or 0)
                    has_aws = bool([a for a in _load_decrypted_aws_accounts() if isinstance(a, dict) and a.get("enabled", True)])
                    aws_mtd_accts = ((aws_c.get("windows") or {}).get("mtd") or {}).get("accounts") or []
                    if (time.time() - aws_ts) >= COSTING_INTERVAL_SECONDS or not (aws_c.get("windows") or {}).get("mtd") or (has_aws and not aws_mtd_accts):
                        await asyncio.to_thread(_run_aws_costing_sync_blocking)
                except Exception:
                    pass
                finally:
                    reset_current_account_id(ctx_tok)
        except Exception:
            pass
        await asyncio.sleep(300)


def start_costing_scheduler() -> None:
    global _costing_task
    if _costing_task is None or _costing_task.done():
        _costing_task = asyncio.create_task(_costing_loop())


async def stop_costing_scheduler() -> None:
    global _costing_task
    if _costing_task and not _costing_task.done():
        _costing_task.cancel()
        try:
            await _costing_task
        except asyncio.CancelledError:
            pass
    _costing_task = None


def _query_aws_cost_items(
    acct: Dict[str, Any],
    start_ymd: str,
    end_ymd: str,
) -> List[Dict[str, Any]]:
    """Query real AWS Cost Explorer (GetCostAndUsage) grouped by SERVICE and RECORD_TYPE."""
    acct_id = str(acct.get("account_id") or "")
    acct_label = str(acct.get("account_label") or acct.get("account_name") or acct_id or "AWS Account")
    sess = _build_boto_session(acct, "us-east-1")
    ce = sess.client("ce", region_name="us-east-1")
    items_out: List[Dict[str, Any]] = []
    next_token = None
    while True:
        kwargs: Dict[str, Any] = {
            "TimePeriod": {"Start": start_ymd, "End": end_ymd},
            "Granularity": "DAILY",
            "Metrics": ["UnblendedCost", "NetUnblendedCost", "UsageQuantity"],
            "GroupBy": [
                {"Type": "DIMENSION", "Key": "SERVICE"},
                {"Type": "DIMENSION", "Key": "RECORD_TYPE"},
            ],
        }
        if next_token:
            kwargs["NextPageToken"] = next_token
        resp = ce.get_cost_and_usage(**kwargs)
        for rbt in resp.get("ResultsByTime") or []:
            day_str = str((rbt.get("TimePeriod") or {}).get("Start") or "")[:10]
            for grp in rbt.get("Groups") or []:
                keys = grp.get("Keys") or []
                svc = str(keys[0]) if len(keys) > 0 else "Other"
                rec_type = str(keys[1]) if len(keys) > 1 else "Usage"
                metrics = grp.get("Metrics") or {}
                unblended = float(((metrics.get("UnblendedCost") or {}).get("Amount")) or 0.0)
                net_unblended = float(((metrics.get("NetUnblendedCost") or {}).get("Amount")) or 0.0)
                qty = float(((metrics.get("UsageQuantity") or {}).get("Amount")) or 0.0)
                cur = str(((metrics.get("UnblendedCost") or {}).get("Unit")) or "USD")
                gross_amt = unblended if rec_type != "Credit" else 0.0
                credit_amt = abs(unblended) if rec_type == "Credit" else 0.0
                items_out.append({
                    "tenancy_name": acct_label,
                    "account_id": acct_id,
                    "service": svc,
                    "resource_id": acct_id or "-",
                    "resource_name": f"{svc} ({rec_type})",
                    "compartment": rec_type,
                    "sku_name": rec_type,
                    "record_type": rec_type,
                    "quantity": qty,
                    "cost": unblended,
                    "gross_cost": gross_amt,
                    "credit_cost": credit_amt,
                    "net_cost": net_unblended,
                    "currency": cur,
                    "date_ist": day_str,
                })
        next_token = resp.get("NextPageToken")
        if not next_token:
            break
    return items_out


def _aggregate_aws_items(
    raw_items: List[Dict[str, Any]],
    fx_rate: Optional[float],
    days_count: int,
    time_start_ist: str,
    time_end_ist: str,
) -> Dict[str, Any]:
    currency = "USD"
    svc_map: Dict[str, Dict[str, Any]] = {}
    res_map: Dict[Tuple[str, str, str], Dict[str, Any]] = {}

    for it in raw_items:
        svc = it["service"]
        acct_name = it.get("tenancy_name") or "-"
        acct_id = it.get("account_id") or "-"
        rec_type = it.get("record_type") or it.get("sku_name") or "Usage"
        gross = float(it.get("gross_cost") or 0.0)
        cred = float(it.get("credit_cost") or 0.0)
        net = float(it.get("cost") or 0.0)
        qty = float(it.get("quantity") or 0.0)
        cur = it.get("currency") or "USD"
        day_str = it["date_ist"]
        currency = cur

        if svc not in svc_map:
            svc_map[svc] = {"service": svc, "gross_cost": 0.0, "credit_cost": 0.0, "cost": 0.0, "currency": cur, "accounts": set(), "sku_count": 0}
        svc_map[svc]["gross_cost"] += gross
        svc_map[svc]["credit_cost"] += cred
        svc_map[svc]["cost"] += net
        svc_map[svc]["accounts"].add(acct_name)
        svc_map[svc]["sku_count"] += 1

        rkey = (acct_name, svc, rec_type)
        if rkey not in res_map:
            res_map[rkey] = {
                "tenancy_name": acct_name,
                "account_id": acct_id,
                "service": svc,
                "resource_id": acct_id,
                "resource_name": f"{svc} ({rec_type})",
                "compartment": rec_type,
                "sku_name": rec_type,
                "record_type": rec_type,
                "quantity": 0.0,
                "gross_cost": 0.0,
                "credit_cost": 0.0,
                "cost": 0.0,
                "currency": cur,
                "days": {},
            }
        res_map[rkey]["quantity"] += qty
        res_map[rkey]["gross_cost"] += gross
        res_map[rkey]["credit_cost"] += cred
        res_map[rkey]["cost"] += net
        res_map[rkey]["days"][day_str] = round(res_map[rkey]["days"].get(day_str, 0.0) + net, 4)

    eff_days = max(1, days_count)
    services = []
    for v in svc_map.values():
        c = round(v["cost"], 4)
        g = round(v["gross_cost"], 4)
        cr = round(v["credit_cost"], 4)
        per_day = round(c / eff_days, 4)
        services.append({
            "service": v["service"],
            "gross_cost": g,
            "gross_cost_inr": round(g * fx_rate, 2) if fx_rate else None,
            "credit_cost": cr,
            "credit_cost_inr": round(cr * fx_rate, 2) if fx_rate else None,
            "cost": c,
            "cost_inr": round(c * fx_rate, 2) if fx_rate else None,
            "daily_rate": per_day,
            "daily_rate_inr": round(per_day * fx_rate, 2) if fx_rate else None,
            "weekly_rate": round(per_day * 7, 4),
            "weekly_rate_inr": round(per_day * 7 * fx_rate, 2) if fx_rate else None,
            "currency": v["currency"],
            "resource_count": len(v["accounts"]),
            "sku_count": v["sku_count"],
        })
    services.sort(key=lambda x: (-x["gross_cost"], -abs(x["cost"]), x["service"]))

    resources = []
    for r in res_map.values():
        c = round(r["cost"], 4)
        active_days = max(1, len(r["days"]))
        per_day = round(c / active_days, 4)
        resources.append({
            "tenancy_name": r["tenancy_name"],
            "account_id": r["account_id"],
            "service": r["service"],
            "resource_id": r["resource_id"],
            "resource_name": r["resource_name"],
            "compartment": r["compartment"],
            "sku_name": r["sku_name"],
            "record_type": r["record_type"],
            "quantity": round(r["quantity"], 4),
            "gross_cost": round(r["gross_cost"], 4),
            "credit_cost": round(r["credit_cost"], 4),
            "cost": c,
            "cost_inr": round(c * fx_rate, 2) if fx_rate else None,
            "daily_rate": per_day,
            "daily_rate_inr": round(per_day * fx_rate, 2) if fx_rate else None,
            "weekly_rate": round(per_day * 7, 4),
            "weekly_rate_inr": round(per_day * 7 * fx_rate, 2) if fx_rate else None,
            "currency": r["currency"],
            "active_days": active_days,
        })
    resources.sort(key=lambda x: (-abs(x["cost"]), x["service"], x["tenancy_name"]))

    gross_total = round(sum(s["gross_cost"] for s in services), 4)
    credit_total = round(sum(s["credit_cost"] for s in services), 4)
    total_cost = round(sum(s["cost"] for s in services), 4)
    return {
        "currency": currency,
        "gross_cost": gross_total,
        "gross_cost_inr": round(gross_total * fx_rate, 2) if fx_rate else None,
        "credit_cost": credit_total,
        "credit_cost_inr": round(credit_total * fx_rate, 2) if fx_rate else None,
        "total_cost": total_cost,
        "total_cost_inr": round(total_cost * fx_rate, 2) if fx_rate else None,
        "daily_avg_cost": round(total_cost / eff_days, 4),
        "daily_avg_inr": round((total_cost / eff_days) * fx_rate, 2) if fx_rate else None,
        "weekly_est_cost": round((total_cost / eff_days) * 7, 4),
        "weekly_est_inr": round((total_cost / eff_days) * 7 * fx_rate, 2) if fx_rate else None,
        "services": services,
        "resources": resources,
        "time_start": time_start_ist,
        "time_end": time_end_ist,
    }


def _run_aws_costing_sync_blocking() -> Dict[str, Any]:
    now_ts = int(time.time())
    now_ist = _ist_iso(now_ts)
    next_ist = _ist_iso(now_ts + COSTING_INTERVAL_SECONDS)
    fx_usd, fx_src = _fetch_fx_to_inr("USD")
    accts = [a for a in _load_decrypted_aws_accounts() if isinstance(a, dict) and a.get("enabled", True)]

    if not accts:
        aws_payload = {
            "sync_info": {
                "last_sync_at": now_ist,
                "last_sync_ts": now_ts,
                "next_sync_at": next_ist,
                "fx_usd_to_inr": fx_usd,
                "fx_source": fx_src,
                "accounts": [],
                "credits": {"currency": "USD", "total": 0.0, "used": 0.0, "free": 0.0, "note": "No AWS account configured"},
                "status": "no_account",
                "last_error": "No enabled AWS account configured in Settings.",
            },
            "windows": {},
        }
        cache = _load_json_safe(COSTING_CACHE_FILE, {})
        if not isinstance(cache, dict):
            cache = {}
        cache["aws"] = aws_payload
        _save_costing_cache(cache)
        return aws_payload

    end_ymd = (datetime.now(timezone.utc) + timedelta(days=1)).strftime("%Y-%m-%d")
    start_30d_ymd = (datetime.now(timezone.utc) - timedelta(days=30)).strftime("%Y-%m-%d")

    all_30d_items: List[Dict[str, Any]] = []
    acct_infos: List[Dict[str, Any]] = []
    errors: List[str] = []

    for a in accts:
        acct_id = str(a.get("account_id") or "")
        acct_label = str(a.get("account_label") or a.get("account_name") or acct_id or "AWS Account")
        try:
            a_items = _query_aws_cost_items(a, start_30d_ymd, end_ymd)
            all_30d_items.extend(a_items)
            acct_infos.append({"name": acct_label, "account_id": acct_id, "status": "ok", "error": ""})
        except Exception as exc:
            msg = getattr(exc, "message", None) or str(exc)
            acct_infos.append({"name": acct_label, "account_id": acct_id, "status": "error", "error": msg})
            errors.append(f"{acct_label} ({acct_id}): {msg}")

    now_ist_dt = datetime.now(IST_TZ)
    today_str = now_ist_dt.strftime("%Y-%m-%d")
    yesterday_str = (now_ist_dt - timedelta(days=1)).strftime("%Y-%m-%d")
    avail_days = sorted({it["date_ist"][:10] for it in all_30d_items})
    latest_day = today_str if today_str in avail_days else (avail_days[-1] if avail_days else yesterday_str)
    week_cutoff = (now_ist_dt - timedelta(days=6)).strftime("%Y-%m-%d")
    mtd_prefix = now_ist_dt.strftime("%Y-%m")

    daily_items = [it for it in all_30d_items if it["date_ist"][:10] == latest_day]
    weekly_items = [it for it in all_30d_items if it["date_ist"][:10] >= week_cutoff]
    mtd_items = [it for it in all_30d_items if it["date_ist"][:7] == mtd_prefix]
    mtd_days = max(1, now_ist_dt.day)

    lifetime_map: Dict[str, Dict[str, Any]] = _load_json_safe(AWS_COSTING_LIFETIME_FILE, {})
    if not isinstance(lifetime_map, dict):
        lifetime_map = {}
    for it in all_30d_items:
        lk = f"{it.get('account_id')}|{it.get('date_ist')}|{it.get('service')}|{it.get('record_type')}"
        lifetime_map[lk] = it
    try:
        tmp_lt = f"{AWS_COSTING_LIFETIME_FILE}.tmp"
        with open(tmp_lt, "w", encoding="utf-8") as f:
            json.dump(lifetime_map, f)
        os.replace(tmp_lt, AWS_COSTING_LIFETIME_FILE)
    except Exception:
        pass
    lifetime_items = list(lifetime_map.values())
    lt_days = sorted({str(x.get("date_ist") or "")[:10] for x in lifetime_items if x.get("date_ist")})
    lt_start = lt_days[0] if lt_days else today_str
    lt_span = max(1, len(lt_days))

    windows = {
        "daily": _aggregate_aws_items(daily_items, fx_usd, 1, latest_day, latest_day),
        "weekly": _aggregate_aws_items(weekly_items, fx_usd, 7, week_cutoff, today_str),
        "mtd": _aggregate_aws_items(mtd_items, fx_usd, mtd_days, f"{mtd_prefix}-01", today_str),
        "30d": _aggregate_aws_items(all_30d_items, fx_usd, 30, (now_ist_dt - timedelta(days=29)).strftime("%Y-%m-%d"), today_str),
        "lifetime": _aggregate_aws_items(lifetime_items, fx_usd, lt_span, lt_start, today_str),
    }

    applied_credits_lt = round(sum(float(x.get("credit_cost") or 0.0) for x in lifetime_items), 2)
    aws_credits = {
        "currency": "USD",
        "total": 0.0,
        "total_inr": 0.0 if fx_usd else None,
        "used": applied_credits_lt,
        "used_inr": round(applied_credits_lt * fx_usd, 2) if fx_usd else None,
        "free": 0.0,
        "free_inr": 0.0 if fx_usd else None,
        "note": "AWS Cost Explorer (RECORD_TYPE = Credit)" if applied_credits_lt > 0 else "No AWS Credits Applied",
    }
    aws_keys = [str(a.get("account_id") or "") for a in accts if a.get("account_id")] + [ai["name"] for ai in acct_infos]
    aws_credits = _apply_user_credit_grants(aws_credits, "aws", aws_keys, fx_usd)

    aws_payload = {
        "sync_info": {
            "last_sync_at": now_ist,
            "last_sync_ts": now_ts,
            "next_sync_at": next_ist,
            "interval_hours": 1,
            "interval_minutes": 60,
            "fx_usd_to_inr": fx_usd,
            "fx_source": fx_src,
            "accounts": acct_infos,
            "credits": aws_credits,
            "status": "error" if errors and not all_30d_items else ("partial" if errors else "ok"),
            "last_error": "; ".join(errors),
        },
        "windows": windows,
    }
    cache = _load_json_safe(COSTING_CACHE_FILE, {})
    if not isinstance(cache, dict):
        cache = {}
    cache["aws"] = aws_payload
    _save_costing_cache(cache)
    return aws_payload


def _query_aws_custom_range_blocking(start_ist_str: str, end_ist_str: str) -> Dict[str, Any]:
    try:
        s_ist = datetime.fromisoformat(start_ist_str.replace(" ", "T")).replace(tzinfo=IST_TZ)
        e_ist = datetime.fromisoformat(end_ist_str.replace(" ", "T")).replace(tzinfo=IST_TZ)
    except Exception:
        raise HTTPException(status_code=400, detail="Invalid start/end date-time format. Expected YYYY-MM-DDTHH:MM.")
    if e_ist <= s_ist:
        raise HTTPException(status_code=400, detail="End date/time must be after Start date/time.")

    s_ymd = s_ist.strftime("%Y-%m-%d")
    e_ymd = (e_ist + timedelta(days=1)).strftime("%Y-%m-%d")
    prev_cache = _load_json_safe(COSTING_CACHE_FILE, {})
    prev_aws_si = ((prev_cache.get("aws") or {}).get("sync_info")) or {}
    fx_usd = prev_aws_si.get("fx_usd_to_inr")
    fx_src = prev_aws_si.get("fx_source") or "cached"
    if not fx_usd:
        fx_usd, fx_src = _fetch_fx_to_inr("USD")

    accts = [a for a in _load_decrypted_aws_accounts() if isinstance(a, dict) and a.get("enabled", True)]
    if not accts:
        raise HTTPException(status_code=400, detail="No enabled AWS account configured.")

    items: List[Dict[str, Any]] = []
    errors: List[str] = []
    for a in accts:
        acct_id = str(a.get("account_id") or "")
        acct_label = str(a.get("account_label") or a.get("account_name") or acct_id or "AWS Account")
        if not (a.get("secret_access_key") or "").strip():
            errors.append(f"{acct_label} ({acct_id}): Workspace encryption key locked — sign in again to unlock AWS credentials.")
            continue
        try:
            items.extend(_query_aws_cost_items(a, s_ymd, e_ymd))
        except Exception as exc:
            errors.append(f"{acct_label}: {getattr(exc, 'message', None) or str(exc)}")

    days_cnt = max(1, int((e_ist - s_ist).total_seconds() // 86400) or 1)
    agg = _aggregate_aws_items(items, fx_usd, days_cnt, s_ymd, e_ist.strftime("%Y-%m-%d"))
    return {
        "sync_info": {
            **prev_aws_si,
            "fx_usd_to_inr": fx_usd,
            "fx_source": fx_src,
            "last_error": "; ".join(errors),
        },
        "window": "custom",
        **agg,
    }


@costing_router.get("/api/costing/credits-config")
def api_get_credits_config():
    cfg = _load_credits_config()
    tenancies = [
        {"cloud": "oci", "account_key": str(t.get("tenancy_ocid") or t.get("tenancy_name") or ""), "account_name": str(t.get("tenancy_name") or t.get("tenancy_ocid") or "OCI Tenancy"), "currency": "SGD"}
        for t in _load_json_safe(TENANCIES_FILE, []) if isinstance(t, dict) and t.get("enabled", True)
    ]
    aws_accts = [
        {"cloud": "aws", "account_key": str(a.get("account_id") or ""), "account_name": str(a.get("account_label") or a.get("account_name") or a.get("account_id") or "AWS Account"), "currency": "USD"}
        for a in _load_json_safe(AWS_ACCOUNTS_FILE, []) if isinstance(a, dict) and a.get("enabled", True)
    ]
    return {"grants": cfg, "accounts": tenancies + aws_accts}


@costing_router.post("/api/costing/credits-config")
def api_save_credits_config(payload: Dict[str, Any] = Body(...)):
    cloud = str(payload.get("cloud") or "oci").strip().lower()
    account_key = str(payload.get("account_key") or "").strip()
    account_name = str(payload.get("account_name") or account_key).strip()
    total_credits = float(payload.get("total_credits") or 0.0)
    currency = str(payload.get("currency") or ("USD" if cloud == "aws" else "SGD")).strip().upper()
    note = str(payload.get("note") or "").strip()
    if cloud not in ("oci", "aws") or not account_key:
        raise HTTPException(status_code=400, detail="Valid cloud ('oci'|'aws') and account_key are required.")

    cfg = _load_credits_config()
    gkey = f"{cloud}:{account_key}"
    if total_credits <= 0:
        cfg.pop(gkey, None)
    else:
        cfg[gkey] = {
            "cloud": cloud,
            "account_key": account_key,
            "account_name": account_name,
            "total_credits": round(total_credits, 2),
            "currency": currency,
            "note": note,
            "updated_at": _ist_iso(),
        }
    _save_credits_config(cfg)

    # Refresh cached credits immediately without waiting for 60m sync
    cache = _load_json_safe(COSTING_CACHE_FILE, {})
    if isinstance(cache, dict):
        if cloud == "oci" and isinstance(cache.get("sync_info"), dict):
            si = cache["sync_info"]
            fx = si.get("fx_sgd_to_inr")
            base_cred = dict(si.get("credits") or {"currency": "SGD", "total": 0.0, "used": 0.0, "free": 0.0})
            if total_credits <= 0 and base_cred.get("user_configured_total"):
                base_cred["total"] = 0.0
                base_cred["free"] = 0.0
                base_cred.pop("user_configured_total", None)
                base_cred.pop("grant_note", None)
            elif total_credits > 0:
                base_cred["total"] = 0.0  # allow _apply_user_credit_grants to sum all configured grants
            keys = [str(t.get("ocid") or "") for t in (si.get("tenancies") or [])] + [str(t.get("name") or "") for t in (si.get("tenancies") or [])]
            si["credits"] = _apply_user_credit_grants(base_cred, "oci", keys or [account_key], fx)
            _save_costing_cache(cache)
        elif cloud == "aws" and isinstance(cache.get("aws"), dict):
            aws_si = cache["aws"].get("sync_info") or {}
            fx = aws_si.get("fx_usd_to_inr")
            base_cred = dict(aws_si.get("credits") or {"currency": "USD", "total": 0.0, "used": 0.0, "free": 0.0})
            if total_credits <= 0 and base_cred.get("user_configured_total"):
                base_cred["total"] = 0.0
                base_cred["free"] = 0.0
                base_cred.pop("user_configured_total", None)
                base_cred.pop("grant_note", None)
            elif total_credits > 0:
                base_cred["total"] = 0.0
            keys = [str(a.get("account_id") or "") for a in (aws_si.get("accounts") or [])] + [str(a.get("name") or "") for a in (aws_si.get("accounts") or [])]
            aws_si["credits"] = _apply_user_credit_grants(base_cred, "aws", keys or [account_key], fx)
            cache["aws"]["sync_info"] = aws_si
            _save_costing_cache(cache)

    return {"status": "ok", "grants": cfg}


@costing_router.get("/api/costing")
def api_get_costing(window: str = Query("daily"), cloud: str = Query("oci")):
    cache = _load_json_safe(COSTING_CACHE_FILE, {})
    if cloud == "aws":
        aws_c = cache.get("aws") or {}
        si = dict(aws_c.get("sync_info") or {})
        windows = aws_c.get("windows") or {}
        wk = window if window in windows else "mtd"
        wdata = dict(windows.get(wk) or {"currency": "USD", "gross_cost": 0.0, "credit_cost": 0.0, "total_cost": 0.0, "total_cost_inr": None, "services": [], "resources": []})
        live_aws = [a for a in _load_decrypted_aws_accounts() if isinstance(a, dict) and a.get("enabled", True)]
        if live_aws:
            if not wdata.get("accounts"):
                wdata["accounts"] = [
                    {"name": a.get("account_label") or a.get("account_name") or a.get("account_id") or "AWS Account", "account_id": a.get("account_id") or "", "status": "pending"}
                    for a in live_aws
                ]
            if "No enabled AWS account" in str(si.get("last_error") or ""):
                si["last_error"] = ""
        return {"cloud": "aws", "sync_info": si, "window": wk, "windows": windows, **wdata}

    limit_meta = _manual_limit_info(cache)
    si = dict(cache.get("sync_info") or {})
    si["manual_sync_limit"] = limit_meta["manual_sync_limit"]
    si["manual_sync_remaining"] = limit_meta["manual_sync_remaining"]
    si["manual_sync_next_ist"] = limit_meta["manual_sync_next_ist"]

    windows = cache.get("windows") or {}
    wk = window if window in windows else "daily"
    wdata = dict(windows.get(wk) or {"currency": "SGD", "total_cost": 0.0, "total_cost_inr": None, "services": [], "resources": []})
    live_oci = [t for t in _load_decrypted_tenancies() if isinstance(t, dict) and t.get("enabled", True)]
    if live_oci:
        if not wdata.get("accounts"):
            wdata["accounts"] = [
                {"name": t.get("tenancy_name") or t.get("tenancy_ocid") or "OCI Tenancy", "home_region": t.get("region") or "", "tenancy_ocid": t.get("tenancy_ocid") or ""}
                for t in live_oci
            ]
        if "No enabled Oracle Cloud tenancy" in str(si.get("last_error") or ""):
            si["last_error"] = ""
    return {
        "cloud": "oci",
        "sync_info": si,
        "window": wk,
        "windows": windows,
        **wdata,
    }


@costing_router.post("/api/costing/sync")
async def api_sync_costing(window: str = Query("daily"), cloud: str = Query("oci")):
    if cloud == "aws":
        aws_c = await asyncio.to_thread(_run_aws_costing_sync_blocking)
        windows = aws_c.get("windows") or {}
        wk = window if window in windows else "mtd"
        wdata = windows.get(wk) or {}
        return {"cloud": "aws", "sync_info": aws_c.get("sync_info") or {}, "window": wk, "windows": windows, **wdata}
    if cloud == "all":
        cache = await sync_oci_costing(manual=False)
        aws_c = await asyncio.to_thread(_run_aws_costing_sync_blocking)
        return {"status": "ok", "oci": cache.get("sync_info") or {}, "aws": aws_c.get("sync_info") or {}}

    cache = await sync_oci_costing(manual=False)
    windows = cache.get("windows") or {}
    wk = window if window in windows else "daily"
    wdata = windows.get(wk) or {}
    return {
        "cloud": "oci",
        "sync_info": cache.get("sync_info") or {},
        "window": wk,
        "windows": windows,
        **wdata,
    }


@costing_router.get("/api/costing/custom")
async def api_custom_costing(start_ist: str = Query(...), end_ist: str = Query(...), cloud: str = Query("oci")):
    if cloud == "aws":
        return await asyncio.to_thread(_query_aws_custom_range_blocking, start_ist, end_ist)
    return await asyncio.to_thread(_query_custom_range_blocking, start_ist, end_ist)
