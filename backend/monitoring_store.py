"""Dedicated local SQLite event store & resource diff engine for N-Monitor.

Tracks every real resource lifecycle change (CREATED, RECREATED, MODIFIED,
DELETED, TERMINATED) across OCI Networking, Compute, Storage, Load Balancers,
Connectivity, plus SNMP Host/Service/Port events (STARTED, STOPPED, RESTARTED,
HUNG, HIGH_SESSION, HIGH_CPU, HIGH_MEM, UP, DOWN) and Firewall events.
"""

from __future__ import annotations

import json
import os
import sqlite3
import time
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional, Tuple

from fastapi import APIRouter, Query

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
MONITORING_DB = os.path.join(BASE_DIR, "monitoring_events.db")
RETENTION_30D_SECONDS = 30 * 86400

monitoring_router = APIRouter()


def _utc_iso(ts: Optional[int] = None) -> str:
    t = int(ts if ts is not None else time.time())
    return datetime.fromtimestamp(t, tz=timezone.utc).strftime("%Y-%m-%d %H:%M:%S")


def _init_monitoring_db() -> None:
    conn = sqlite3.connect(MONITORING_DB)
    try:
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS monitoring_events (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                ts INTEGER NOT NULL,
                time_iso TEXT NOT NULL,
                category TEXT NOT NULL,
                resource_type TEXT NOT NULL,
                resource_id TEXT NOT NULL,
                resource_name TEXT NOT NULL,
                action TEXT NOT NULL,
                severity TEXT NOT NULL,
                summary TEXT NOT NULL,
                details TEXT NOT NULL,
                source TEXT NOT NULL,
                repeat_count INTEGER NOT NULL DEFAULT 1,
                last_seen_iso TEXT NOT NULL DEFAULT '',
                environment TEXT NOT NULL DEFAULT 'Production'
            )
            """
        )
        cols = {r[1] for r in conn.execute("PRAGMA table_info(monitoring_events)").fetchall()}
        if "repeat_count" not in cols:
            conn.execute("ALTER TABLE monitoring_events ADD COLUMN repeat_count INTEGER NOT NULL DEFAULT 1")
        if "last_seen_iso" not in cols:
            conn.execute("ALTER TABLE monitoring_events ADD COLUMN last_seen_iso TEXT NOT NULL DEFAULT ''")
        if "environment" not in cols:
            conn.execute("ALTER TABLE monitoring_events ADD COLUMN environment TEXT NOT NULL DEFAULT 'Production'")
        conn.execute("CREATE INDEX IF NOT EXISTS idx_mon_ev_ts ON monitoring_events(ts DESC)")
        conn.execute("CREATE INDEX IF NOT EXISTS idx_mon_ev_cat ON monitoring_events(category, action)")
        conn.execute("CREATE INDEX IF NOT EXISTS idx_mon_ev_res ON monitoring_events(category, resource_type, resource_id, ts DESC)")
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS resource_baseline (
                category TEXT NOT NULL,
                resource_type TEXT NOT NULL,
                resource_id TEXT NOT NULL,
                resource_name TEXT NOT NULL,
                fingerprint TEXT NOT NULL,
                snapshot_json TEXT NOT NULL,
                status TEXT NOT NULL,
                updated_ts INTEGER NOT NULL,
                PRIMARY KEY (category, resource_type, resource_id)
            )
            """
        )
        conn.commit()
    finally:
        conn.close()


_REPEATABLE_ALERT_ACTIONS = {"DOWN", "UNREACHABLE", "STOPPED", "HUNG", "HIGH_CPU", "HIGH_MEM", "HIGH_SESSION"}


def _cooldown_seconds_for_env(environment: str) -> int:
    env_l = str(environment or "Production").lower()
    if any(k in env_l for k in ("non", "dev", "test", "stag", "qa", "uat", "sandbox")):
        return 3600  # 60 minutes for Non-Prod
    return 900  # 15 minutes for Production


def record_monitoring_event(
    category: str,
    resource_type: str,
    resource_id: str,
    resource_name: str,
    action: str,
    severity: str,
    summary: str,
    details: str = "",
    source: str = "system",
    ts: Optional[int] = None,
    environment: str = "Production",
) -> None:
    """Persist a real monitoring event with Prod (15m) / Non-Prod (60m) alert deduplication."""
    try:
        _init_monitoring_db()
        now_ts = int(ts if ts is not None else time.time())
        now_iso = _utc_iso(now_ts)
        cutoff = now_ts - RETENTION_30D_SECONDS
        act_u = str(action).upper()
        env_str = str(environment or "Production")
        conn = sqlite3.connect(MONITORING_DB)
        try:
            if act_u in _REPEATABLE_ALERT_ACTIONS:
                prev_row = conn.execute(
                    """
                    SELECT id, ts, action, repeat_count
                    FROM monitoring_events
                    WHERE category = ? AND resource_type = ? AND resource_id = ?
                    ORDER BY ts DESC, id DESC
                    LIMIT 1
                    """,
                    (str(category), str(resource_type), str(resource_id)),
                ).fetchone()
                if prev_row and prev_row[2] == act_u:
                    cooldown = _cooldown_seconds_for_env(env_str)
                    if (now_ts - int(prev_row[1])) < cooldown:
                        conn.execute(
                            """
                            UPDATE monitoring_events
                            SET repeat_count = ?, last_seen_iso = ?, details = ?
                            WHERE id = ?
                            """,
                            (int(prev_row[3] or 1) + 1, now_iso, str(details), prev_row[0]),
                        )
                        conn.execute("DELETE FROM monitoring_events WHERE ts < ?", (cutoff,))
                        conn.commit()
                        return

            conn.execute(
                """
                INSERT INTO monitoring_events
                (ts, time_iso, category, resource_type, resource_id, resource_name, action, severity, summary, details, source, repeat_count, last_seen_iso, environment)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 1, ?, ?)
                """,
                (
                    now_ts,
                    now_iso,
                    str(category),
                    str(resource_type),
                    str(resource_id),
                    str(resource_name),
                    act_u,
                    str(severity).lower(),
                    str(summary),
                    str(details),
                    str(source),
                    now_iso,
                    env_str,
                ),
            )
            conn.execute("DELETE FROM monitoring_events WHERE ts < ?", (cutoff,))
            conn.commit()
        finally:
            conn.close()
    except Exception:
        pass


def _fmt_sec_rule(r: Dict[str, Any], direction: str = "") -> str:
    d = direction or str(r.get("direction") or "").upper()
    proto = str(r.get("protocol_name") or r.get("protocol") or "All Protocols")
    peer = str(r.get("source") or r.get("destination") or r.get("cidr_block") or "").strip()
    if peer in ("-", "None", "null"):
        peer = ""
    ports = str(r.get("port_range") or r.get("ports") or "").strip()
    if ports in ("-", "None", "null", "All"):
        ports = ""
    if not ports:
        tcp = r.get("tcp_options") or {}
        udp = r.get("udp_options") or {}
        dst = (tcp.get("destination_port_range") or udp.get("destination_port_range") or {})
        if isinstance(dst, dict) and dst.get("min"):
            ports = f"{dst.get('min')}-{dst.get('max')}" if dst.get("max") and dst.get("max") != dst.get("min") else str(dst.get("min"))
    parts = [p for p in (d, proto, peer) if p]
    if ports:
        parts.append(f"(ports {ports})")
    return " ".join(parts)


def _fmt_vnic(v: Any) -> str:
    if not isinstance(v, dict):
        return str(v)
    label = str(v.get("instance_name") or v.get("hostname_label") or v.get("display_name") or "").strip()
    if not label or label.startswith("ocid1.vnic."):
        vid = str(v.get("vnic_id") or v.get("id") or "")
        label = f"VNIC ...{vid[-6:]}" if len(vid) > 6 else (vid or "VNIC")
    ip = str(v.get("private_ip") or "").strip()
    return f"{label} ({ip})" if ip and ip != "-" else label


def _extract_snapshot(item: Dict[str, Any], resource_type: str) -> Dict[str, Any]:
    """Extract stable comparable fields for an OCI resource."""
    name = str(item.get("display_name") or item.get("name") or item.get("id") or "-")
    state = str(item.get("lifecycle_state") or item.get("state") or item.get("status") or "ACTIVE")
    snap: Dict[str, Any] = {
        "name": name,
        "state": state,
        "region": str(item.get("region") or ""),
        "compartment": str(item.get("compartment_name") or ""),
    }
    if resource_type == "VCN":
        snap["cidr"] = ",".join(item.get("cidr_blocks") or ([item.get("cidr_block")] if item.get("cidr_block") else []))
        snap["dns_label"] = str(item.get("dns_label") or "")
    elif resource_type == "Subnet":
        snap["cidr"] = str(item.get("cidr_block") or "")
        snap["vcn"] = str(item.get("vcn_name") or "")
        snap["access"] = str(item.get("subnet_access") or ("Private" if item.get("prohibit_public_ip_on_vnic") else "Public"))
        snap["route_table_id"] = str(item.get("route_table_id") or "")
    elif resource_type == "Route Table":
        snap["vcn"] = str(item.get("vcn_name") or "")
        rr = item.get("route_rules") or []
        snap["rules_count"] = len(rr)
        snap["route_items"] = sorted(
            f"{r.get('destination') or r.get('cidr_block') or '-'} -> {r.get('network_entity_name') or r.get('network_entity_id') or '-'}"
            for r in rr if isinstance(r, dict)
        )
    elif resource_type == "Security List":
        snap["vcn"] = str(item.get("vcn_name") or "")
        ing = item.get("ingress_rules") or item.get("ingress_security_rules") or []
        egr = item.get("egress_rules") or item.get("egress_security_rules") or []
        snap["ingress_count"] = len(ing)
        snap["egress_count"] = len(egr)
        snap["ingress_items"] = sorted(_fmt_sec_rule(r, "INGRESS") for r in ing if isinstance(r, dict))
        snap["egress_items"] = sorted(_fmt_sec_rule(r, "EGRESS") for r in egr if isinstance(r, dict))
    elif resource_type == "NSG":
        snap["vcn"] = str(item.get("vcn_name") or "")
        rules = item.get("rules") or []
        vnics = item.get("attached_vnics") or []
        snap["rules_count"] = len(rules)
        snap["vnics_count"] = len(vnics)
        snap["rules_items"] = sorted(_fmt_sec_rule(r) for r in rules if isinstance(r, dict))
        snap["vnics_items"] = sorted(_fmt_vnic(v) for v in vnics)
    elif resource_type == "Gateway":
        snap["vcn"] = str(item.get("vcn_name") or "")
        snap["gateway_type"] = str(item.get("gateway_type") or item.get("type") or "")
        snap["is_enabled"] = item.get("is_enabled")
        snap["block_traffic"] = item.get("block_traffic")
    elif resource_type == "Instance":
        snap["shape"] = str(item.get("shape") or "")
        snap["ocpus"] = item.get("ocpus")
        snap["memory_in_gbs"] = item.get("memory_in_gbs")
        snap["private_ip"] = str(item.get("private_ip") or "")
        snap["public_ip"] = str(item.get("public_ip") or "")
    elif resource_type in ("Block Volume", "Boot Volume"):
        snap["size_in_gbs"] = item.get("size_in_gbs")
        snap["vpus_per_gb"] = item.get("vpus_per_gb")
        snap["attached_instance"] = str(item.get("attached_instance") or "")
    elif resource_type in ("Application LB", "Network LB"):
        snap["shape_name"] = str(item.get("shape_name") or "")
        snap["ips"] = ",".join(item.get("ip_addresses") or [])
        snap["listeners_count"] = len(item.get("listeners") or [])
        snap["backends_count"] = len(item.get("backend_sets") or [])
    elif resource_type == "IPSec":
        snap["tunnels_count"] = len(item.get("tunnels") or [])
        snap["tunnel_states"] = ",".join(
            f"{t.get('display_name') or 'tunnel'}:{t.get('status') or '-'}" for t in (item.get("tunnels") or [])
        )
    elif resource_type == "CPE":
        snap["ip_address"] = str(item.get("ip_address") or "")
    return snap


_ITEM_LABELS = {
    "rules_items": "Rule",
    "vnics_items": "VNIC",
    "ingress_items": "Ingress Rule",
    "egress_items": "Egress Rule",
    "route_items": "Route",
}


def _describe_diff(old_snap: Dict[str, Any], new_snap: Dict[str, Any]) -> Tuple[str, str]:
    """Return (action, human_readable_details) for two snapshots."""
    changes: List[str] = []
    old_state = str(old_snap.get("state") or "")
    new_state = str(new_snap.get("state") or "")
    action = "MODIFIED"
    if new_state.upper() in ("TERMINATED", "TERMINATING") and old_state.upper() not in ("TERMINATED", "TERMINATING"):
        action = "TERMINATED"
    for key in sorted(set(old_snap.keys()) | set(new_snap.keys())):
        if key == "rules_hash":
            continue
        ov = old_snap.get(key)
        nv = new_snap.get(key)
        if key in _ITEM_LABELS and (isinstance(ov, list) or isinstance(nv, list)):
            if key not in old_snap:
                continue  # Ignore newly added snapshot schema keys on first upgrade pass
            old_set = set(ov or [])
            new_set = set(nv or [])
            lbl = _ITEM_LABELS[key]
            for added in sorted(new_set - old_set)[:5]:
                changes.append(f"+ Added {lbl}: {added}")
            for removed in sorted(old_set - new_set)[:5]:
                changes.append(f"- Removed {lbl}: {removed}")
            continue
        if ov != nv:
            changes.append(f"{key}: {ov} -> {nv}")
    return action, "; ".join(changes) if changes else "Configuration updated"


_OCI_DOMAIN_MAP: Dict[str, Tuple[str, List[Tuple[str, str]]]] = {
    "network": (
        "OCI Network",
        [
            ("vcns", "VCN"),
            ("subnets", "Subnet"),
            ("route_tables", "Route Table"),
            ("security_lists", "Security List"),
            ("nsgs", "NSG"),
            ("gateways", "Gateway"),
        ],
    ),
    "compute": (
        "OCI Compute",
        [
            ("instances", "Instance"),
            ("dedicated_hosts", "Dedicated Host"),
            ("instance_pools", "Instance Pool"),
            ("autoscaling_configs", "Autoscaling Config"),
            ("custom_images", "Custom Image"),
        ],
    ),
    "storage": (
        "OCI Storage",
        [
            ("block_volumes", "Block Volume"),
            ("block_volume_backups", "Block Volume Backup"),
            ("block_volume_replicas", "Block Volume Replica"),
            ("boot_volumes", "Boot Volume"),
            ("boot_volume_backups", "Boot Volume Backup"),
            ("boot_volume_replicas", "Boot Volume Replica"),
            ("volume_groups", "Volume Group"),
            ("volume_group_backups", "Volume Group Backup"),
            ("volume_group_replicas", "Volume Group Replica"),
            ("backup_policies", "Backup Policy"),
            ("file_systems", "File System"),
            ("mount_targets", "Mount Target"),
            ("outbound_connectors", "Outbound Connector"),
            ("snapshot_policies", "Snapshot Policy"),
            ("buckets", "Bucket"),
            ("private_endpoints", "Private Endpoint"),
        ],
    ),
    "lb": (
        "OCI Load Balancer",
        [
            ("application_lbs", "Application LB"),
            ("network_lbs", "Network LB"),
        ],
    ),
    "connectivity": (
        "OCI Connectivity",
        [
            ("ipsec_connections", "IPSec"),
            ("cpes", "CPE"),
            ("drgs", "DRG"),
        ],
    ),
}


def record_oci_cache_diff(domain: str, cache: Dict[str, Any]) -> None:
    """Compare incoming OCI cache against resource_baseline and log any changes."""
    spec = _OCI_DOMAIN_MAP.get(domain)
    if not spec or not isinstance(cache, dict):
        return
    category, collections = spec
    try:
        _init_monitoring_db()
        now_ts = int(time.time())
        now_iso = _utc_iso(now_ts)
        conn = sqlite3.connect(MONITORING_DB)
        try:
            existing_rows = conn.execute(
                """
                SELECT resource_type, resource_id, resource_name, fingerprint, snapshot_json, status
                FROM resource_baseline WHERE category = ?
                """,
                (category,),
            ).fetchall()
            is_first_seed = len(existing_rows) == 0
            baseline_by_key: Dict[Tuple[str, str], Dict[str, Any]] = {}
            deleted_names: Dict[Tuple[str, str], str] = {}
            for rtype, rid, rname, fp, sjson, status in existing_rows:
                baseline_by_key[(rtype, rid)] = {
                    "name": rname,
                    "fp": fp,
                    "snap": json.loads(sjson or "{}"),
                    "status": status,
                }
                if status == "DELETED":
                    deleted_names[(rtype, rname)] = rid

            seen_keys = set()
            events_to_insert: List[Tuple[Any, ...]] = []

            for list_key, rtype in collections:
                items = cache.get(list_key) or []
                if not isinstance(items, list):
                    continue
                for item in items:
                    if not isinstance(item, dict):
                        continue
                    rid = str(item.get("id") or item.get("name") or item.get("display_name") or "")
                    if not rid:
                        continue
                    rname = str(item.get("display_name") or item.get("name") or rid)
                    snap = _extract_snapshot(item, rtype)
                    fp = json.dumps(snap, sort_keys=True)
                    key = (rtype, rid)
                    seen_keys.add(key)

                    prev = baseline_by_key.get(key)
                    if prev is None:
                        if not is_first_seed:
                            recreated = (rtype, rname) in deleted_names
                            action = "RECREATED" if recreated else "CREATED"
                            summary = f"{rtype} '{rname}' {action.lower()}"
                            details = ", ".join(f"{k}={v}" for k, v in snap.items() if k not in ("rules_hash",) and v not in ("", None))
                            events_to_insert.append((
                                now_ts, now_iso, category, rtype, rid, rname,
                                action, "info", summary, details, "oci_sync",
                            ))
                    else:
                        if prev["status"] == "DELETED":
                            summary = f"{rtype} '{rname}' recreated"
                            events_to_insert.append((
                                now_ts, now_iso, category, rtype, rid, rname,
                                "RECREATED", "info", summary, f"state={snap.get('state')}", "oci_sync",
                            ))
                        elif prev["fp"] != fp:
                            action, details = _describe_diff(prev["snap"], snap)
                            sev = "warning" if action == "TERMINATED" else "info"
                            summary = f"{rtype} '{rname}' {action.lower()}"
                            events_to_insert.append((
                                now_ts, now_iso, category, rtype, rid, rname,
                                action, sev, summary, details, "oci_sync",
                            ))

                    conn.execute(
                        """
                        INSERT INTO resource_baseline
                        (category, resource_type, resource_id, resource_name, fingerprint, snapshot_json, status, updated_ts)
                        VALUES (?, ?, ?, ?, ?, ?, 'ACTIVE', ?)
                        ON CONFLICT(category, resource_type, resource_id) DO UPDATE SET
                          resource_name=excluded.resource_name,
                          fingerprint=excluded.fingerprint,
                          snapshot_json=excluded.snapshot_json,
                          status='ACTIVE',
                          updated_ts=excluded.updated_ts
                        """,
                        (category, rtype, rid, rname, fp, json.dumps(snap), now_ts),
                    )

            if not is_first_seed:
                for (rtype, rid), prev in baseline_by_key.items():
                    if (rtype, rid) not in seen_keys and prev["status"] == "ACTIVE":
                        rname = prev["name"]
                        events_to_insert.append((
                            now_ts, now_iso, category, rtype, rid, rname,
                            "DELETED", "warning",
                            f"{rtype} '{rname}' deleted or removed",
                            f"Previous state: {prev['snap'].get('state', '-')}",
                            "oci_sync",
                        ))
                        conn.execute(
                            """
                            UPDATE resource_baseline SET status='DELETED', updated_ts=?
                            WHERE category=? AND resource_type=? AND resource_id=?
                            """,
                            (now_ts, category, rtype, rid),
                        )

            if events_to_insert:
                conn.executemany(
                    """
                    INSERT INTO monitoring_events
                    (ts, time_iso, category, resource_type, resource_id, resource_name, action, severity, summary, details, source)
                    VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    events_to_insert,
                )
            conn.commit()
        finally:
            conn.close()
    except Exception:
        pass


_init_monitoring_db()


@monitoring_router.get("/api/monitoring/events")
def get_monitoring_events(
    category: str = Query("ALL"),
    action: str = Query("ALL"),
    severity: str = Query("ALL"),
    search: str = Query(""),
    window_seconds: int = Query(2592000),
    limit: int = Query(300),
) -> Dict[str, Any]:
    _init_monitoring_db()
    win = max(300, min(RETENTION_30D_SECONDS, int(window_seconds or RETENTION_30D_SECONDS)))
    since_ts = int(time.time()) - win
    lim = max(1, min(1000, int(limit or 300)))

    conn = sqlite3.connect(MONITORING_DB)
    try:
        all_rows = conn.execute(
            """
            SELECT id, ts, time_iso, category, resource_type, resource_id, resource_name,
                   action, severity, summary, details, source, repeat_count, last_seen_iso, environment
            FROM monitoring_events
            WHERE ts >= ?
            ORDER BY ts DESC, id DESC
            LIMIT 2000
            """,
            (since_ts,),
        ).fetchall()
    finally:
        conn.close()

    by_category: Dict[str, int] = {}
    by_action: Dict[str, int] = {}
    sev_counts = {"critical": 0, "warning": 0, "info": 0}
    q = search.strip().lower()
    filtered: List[Dict[str, Any]] = []

    for r in all_rows:
        ev = {
            "id": r[0],
            "ts": r[1],
            "time_iso": r[2],
            "category": r[3],
            "resource_type": r[4],
            "resource_id": r[5],
            "resource_name": r[6],
            "action": r[7],
            "severity": r[8],
            "summary": r[9],
            "details": r[10],
            "source": r[11],
            "repeat_count": r[12] or 1,
            "last_seen_iso": r[13] or r[2],
            "environment": r[14] or "Production",
        }
        by_category[ev["category"]] = by_category.get(ev["category"], 0) + 1
        by_action[ev["action"]] = by_action.get(ev["action"], 0) + 1
        if ev["severity"] in sev_counts:
            sev_counts[ev["severity"]] += 1

        if category != "ALL" and ev["category"] != category:
            continue
        if action != "ALL" and ev["action"] != action:
            continue
        if severity != "ALL" and ev["severity"] != severity:
            continue
        if q:
            hay = f"{ev['category']} {ev['resource_type']} {ev['resource_name']} {ev['action']} {ev['summary']} {ev['details']}".lower()
            if q not in hay:
                continue
        if len(filtered) < lim:
            filtered.append(ev)

    return {
        "events": filtered,
        "total_in_window": len(all_rows),
        "counts": {
            "total": len(all_rows),
            "critical": sev_counts["critical"],
            "warning": sev_counts["warning"],
            "info": sev_counts["info"],
            "by_category": by_category,
            "by_action": by_action,
        },
        "last_updated_iso": _utc_iso(),
    }
