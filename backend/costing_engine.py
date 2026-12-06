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

from fastapi import APIRouter, HTTPException, Query
import oci

from oci_collector import build_oci_config

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
TENANCIES_FILE = os.path.join(BASE_DIR, "tenancies.json")
COSTING_CACHE_FILE = os.path.join(BASE_DIR, "costing_cache.json")
COSTING_INTERVAL_SECONDS = 6 * 3600  # 6 hours
MANUAL_SYNC_LIMIT_PER_HOUR = 2
IST_TZ = timezone(timedelta(hours=5, minutes=30))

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


def _fetch_sgd_to_inr_rate() -> Tuple[Optional[float], str]:
    for url, src in (
        ("https://open.er-api.com/v6/latest/SGD", "open.er-api.com"),
        ("https://api.frankfurter.app/latest?from=SGD&to=INR", "frankfurter.app"),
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
        data = _load_json_safe(os.path.join(BASE_DIR, fname), {})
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


def _fetch_real_credits(cfg_home: Any, usage_client: Any, tenancy_id: str, fx_rate: Optional[float]) -> Dict[str, Any]:
    """Query real OCI Credits (SubscribedService / ALLCREDIT). Zero mock values."""
    total_val = 0.0
    used_val = 0.0
    free_val = 0.0
    currency = "SGD"
    source_note = "PAYG / No Active Universal Credits"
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
                free_val += float(getattr(sv, "available_amount", 0) or 0)
        if found_sub:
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

    return {
        "currency": currency,
        "total": round(total_val, 2),
        "total_inr": round(total_val * fx_rate, 2) if fx_rate else None,
        "used": round(used_val, 2),
        "used_inr": round(used_val * fx_rate, 2) if fx_rate else None,
        "free": round(free_val, 2),
        "free_inr": round(free_val * fx_rate, 2) if fx_rate else None,
        "note": source_note,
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
    tenancies = _load_json_safe(TENANCIES_FILE, [])
    enabled = [t for t in tenancies if isinstance(t, dict) and t.get("enabled", True)]

    if not enabled:
        payload = {
            "manual_sync_timestamps": limit_meta["manual_sync_timestamps"],
            "sync_info": {
                "last_sync_at": now_ist,
                "last_sync_ts": now_ts,
                "next_sync_at": next_ist,
                "interval_hours": 6,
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
            all_30d_items.extend(_query_oci_usage_items(client, cfg["tenancy"], t_label, start_30d_utc, end_utc, "DAILY", name_idx))

            cred = _fetch_real_credits(cfg_home, client, cfg["tenancy"], fx_rate)
            credits_agg["currency"] = cred["currency"]
            credits_agg["total"] = round(credits_agg["total"] + cred["total"], 2)
            credits_agg["used"] = round(credits_agg["used"] + cred["used"], 2)
            credits_agg["free"] = round(credits_agg["free"] + cred["free"], 2)
            credits_agg["note"] = cred["note"]
        except Exception as exc:
            msg = getattr(exc, "message", None) or str(exc)
            errors.append(f"{t_label}: {msg}")

    if fx_rate:
        credits_agg["total_inr"] = round(credits_agg["total"] * fx_rate, 2)
        credits_agg["used_inr"] = round(credits_agg["used"] * fx_rate, 2)
        credits_agg["free_inr"] = round(credits_agg["free"] * fx_rate, 2)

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

    windows = {
        "daily": _aggregate_items(daily_items, fx_rate, 1, latest_day, latest_day),
        "weekly": _aggregate_items(weekly_items, fx_rate, 7, week_cutoff, today_str),
        "mtd": _aggregate_items(mtd_items, fx_rate, mtd_days, f"{mtd_prefix}-01", today_str),
        "30d": _aggregate_items(all_30d_items, fx_rate, 30, (now_ist_dt - timedelta(days=29)).strftime("%Y-%m-%d"), today_str),
    }

    payload = {
        "manual_sync_timestamps": limit_meta["manual_sync_timestamps"],
        "sync_info": {
            "last_sync_at": now_ist,
            "last_sync_ts": now_ts,
            "next_sync_at": next_ist,
            "interval_hours": 6,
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

    tenancies = [t for t in _load_json_safe(TENANCIES_FILE, []) if isinstance(t, dict) and t.get("enabled", True)]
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
    while True:
        try:
            cache = _load_json_safe(COSTING_CACHE_FILE, {})
            last_ts = int((cache.get("sync_info") or {}).get("last_sync_ts") or 0)
            if (time.time() - last_ts) >= COSTING_INTERVAL_SECONDS or not (cache.get("windows") or {}).get("daily"):
                await sync_oci_costing(manual=False)
        except Exception:
            pass
        await asyncio.sleep(COSTING_INTERVAL_SECONDS)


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


@costing_router.get("/api/costing")
def api_get_costing(window: str = Query("daily")):
    cache = _load_json_safe(COSTING_CACHE_FILE, {})
    limit_meta = _manual_limit_info(cache)
    si = dict(cache.get("sync_info") or {})
    si["manual_sync_limit"] = limit_meta["manual_sync_limit"]
    si["manual_sync_remaining"] = limit_meta["manual_sync_remaining"]
    si["manual_sync_next_ist"] = limit_meta["manual_sync_next_ist"]

    windows = cache.get("windows") or {}
    wk = window if window in windows else "daily"
    wdata = windows.get(wk) or {"currency": "SGD", "total_cost": 0.0, "total_cost_inr": None, "services": [], "resources": []}
    return {
        "sync_info": si,
        "window": wk,
        "windows": windows,
        **wdata,
    }


@costing_router.post("/api/costing/sync")
async def api_sync_costing(window: str = Query("daily")):
    cache = await sync_oci_costing(manual=False)
    windows = cache.get("windows") or {}
    wk = window if window in windows else "daily"
    wdata = windows.get(wk) or {}
    return {
        "sync_info": cache.get("sync_info") or {},
        "window": wk,
        "windows": windows,
        **wdata,
    }


@costing_router.get("/api/costing/custom")
async def api_custom_costing(start_ist: str = Query(...), end_ist: str = Query(...)):
    return await asyncio.to_thread(_query_custom_range_blocking, start_ist, end_ist)
