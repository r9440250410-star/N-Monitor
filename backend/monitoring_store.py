"""Dedicated local SQLite event store & resource diff engine for N-Monitor.

Tracks every real resource lifecycle change (CREATED, RECREATED, MODIFIED,
DELETED, TERMINATED) across OCI Networking, Compute, Storage, Load Balancers,
Connectivity, plus SNMP Host/Service/Port events (STARTED, STOPPED, RESTARTED,
HUNG, HIGH_SESSION, HIGH_CPU, HIGH_MEM, UP, DOWN) and Firewall events.
"""

from __future__ import annotations

from contextlib import contextmanager
import json
import os
import sqlite3
import threading
import time
from datetime import datetime, timezone
from typing import Any, Dict, Iterator, List, Optional, Tuple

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
        if "cloud" not in cols:
            conn.execute("ALTER TABLE monitoring_events ADD COLUMN cloud TEXT NOT NULL DEFAULT ''")
        if "account_name" not in cols:
            conn.execute("ALTER TABLE monitoring_events ADD COLUMN account_name TEXT NOT NULL DEFAULT ''")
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


_REPEATABLE_ALERT_ACTIONS = {"DOWN", "UNREACHABLE", "STOPPED", "HUNG", "HIGH_CPU", "HIGH_MEM", "HIGH_SESSION", "IF_DOWN", "ADMIN_DOWN", "HA_SPLIT"}


def _cooldown_seconds_for_env(environment: str) -> int:
    env_l = str(environment or "Production").lower()
    if any(k in env_l for k in ("non", "dev", "test", "stag", "qa", "uat", "sandbox")):
        return 3600  # 60 minutes for Non-Prod
    return 900  # 15 minutes for Production


def _derive_cloud_label(category: str) -> str:
    cat = str(category or "").strip()
    if cat.startswith("OCI"):
        return "OCI"
    if cat.startswith("AWS"):
        return "AWS"
    if cat.startswith("Firewall"):
        return "Firewalls"
    if cat == "SNMP":
        return "SNMP"
    return cat or "-"


def _derive_account_name(category: str, details: str, meta: Optional[Dict[str, Any]] = None) -> str:
    if isinstance(meta, dict):
        aname = str(meta.get("account_name") or meta.get("tenancy_name") or "").strip()
        if aname:
            return aname
        aid = str(meta.get("account_id") or "").strip()
        if aid and not str(category or "").startswith("OCI"):
            lbl = _aws_account_label_map().get(aid)
            return f"{lbl} ({aid})" if lbl else f"AWS-{aid}"
    det = str(details or "")
    import re as _re
    m_ten = _re.search(r"tenancy_name=([^,;]+)", det)
    if m_ten and m_ten.group(1).strip() not in ("", "-", "None"):
        return m_ten.group(1).strip()
    m_aws = _re.search(r"account_id=([0-9]{12})", det)
    if m_aws:
        aid = m_aws.group(1)
        lbl = _aws_account_label_map().get(aid)
        return f"{lbl} ({aid})" if lbl else f"AWS-{aid}"
    m_cmp = _re.search(r"compartment=([^,;]+)", det)
    if m_cmp and m_cmp.group(1).strip() not in ("", "-", "None"):
        return m_cmp.group(1).strip()
    return "-"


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
    meta: Optional[Dict[str, Any]] = None,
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

            ev_cloud = _derive_cloud_label(category)
            ev_acct = _derive_account_name(category, details, meta)
            conn.execute(
                """
                INSERT INTO monitoring_events
                (ts, time_iso, category, resource_type, resource_id, resource_name, action, severity, summary, details, source, repeat_count, last_seen_iso, environment, cloud, account_name)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 1, ?, ?, ?, ?)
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
                    ev_cloud,
                    ev_acct,
                ),
            )
            conn.execute("DELETE FROM monitoring_events WHERE ts < ?", (cutoff,))
            conn.commit()
            try:
                from notifications_engine import dispatch_monitoring_events_email
                ev_payload = {
                    "category": str(category),
                    "resource_type": str(resource_type),
                    "resource_id": str(resource_id),
                    "resource_name": str(resource_name),
                    "action": act_u,
                    "severity": str(severity).lower(),
                    "summary": str(summary),
                    "details": str(details),
                    "source": str(source),
                }
                if isinstance(meta, dict):
                    ev_payload.update({k: v for k, v in meta.items() if v is not None})
                dispatch_monitoring_events_email([ev_payload])
            except Exception:
                pass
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
        "tenancy_id": str(item.get("tenancy_id") or ""),
        "tenancy_name": str(item.get("tenancy_name") or ""),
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
    elif resource_type == "DRG":
        snap["attachments_count"] = len(item.get("attachments") or [])
        snap["route_tables_count"] = len(item.get("route_tables") or [])
        snap["route_distributions_count"] = len(item.get("route_distributions") or [])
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
        if key in ("rules_hash", "tenancy_id", "tenancy_name", "account_id"):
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


_AWS_DOMAIN_MAP: Dict[str, Tuple[str, List[Tuple[str, str]]]] = {
    "vpc": (
        "AWS VPC",
        [
            ("vpcs", "VPC"),
            ("subnets", "Subnet"),
            ("route_tables", "Route Table"),
            ("security_groups", "Security Group"),
            ("network_acls", "Network ACL"),
            ("gateways", "Gateway"),
            ("endpoints", "VPC Endpoint"),
        ],
    ),
    "compute": (
        "AWS Compute",
        [
            ("instances", "EC2 Instance"),
            ("reserved_instances", "Reserved Instance"),
            ("amis", "AMI"),
            ("elastic_ips", "Elastic IP"),
            ("network_interfaces", "Network Interface"),
            ("launch_configurations", "Launch Configuration"),
            ("auto_scaling_groups", "Auto Scaling Group"),
            ("dedicated_hosts", "Dedicated Host"),
            ("placement_groups", "Placement Group"),
            ("capacity_reservations", "Capacity Reservation"),
        ],
    ),
    "storage": (
        "AWS Storage",
        [
            ("volumes", "EBS Volume"),
            ("snapshots", "EBS Snapshot"),
            ("lifecycle_policies", "Lifecycle Policy"),
        ],
    ),
    "lb": (
        "AWS Load Balancing",
        [
            ("load_balancers", "Load Balancer"),
            ("target_groups", "Target Group"),
            ("trust_stores", "Trust Store"),
        ],
    ),
    "db": (
        "AWS RDS",
        [
            ("db_clusters", "Aurora Cluster"),
            ("db_instances", "RDS / Aurora DB"),
            ("db_cluster_snapshots", "DB Cluster Snapshot"),
            ("db_snapshots", "DB Snapshot"),
        ],
    ),
    "connectivity": (
        "AWS Connectivity",
        [
            ("customer_gateways", "Customer Gateway"),
            ("vpn_gateways", "Virtual Private Gateway"),
            ("vpn_concentrators", "VPN Concentrator"),
            ("vpn_connections", "Site-to-Site VPN"),
            ("client_vpn_endpoints", "Client VPN Endpoint"),
            ("transit_gateways", "Transit Gateway"),
            ("tgw_attachments", "TGW Attachment"),
            ("tgw_policy_tables", "TGW Policy Table"),
            ("tgw_route_tables", "TGW Route Table"),
            ("tgw_multicast_domains", "TGW Multicast Domain"),
            ("tgw_metering_policies", "TGW Metering Policy"),
        ],
    ),
}


def _extract_aws_snapshot(item: Dict[str, Any], resource_type: str) -> Dict[str, Any]:
    """Extract stable comparable fields for an AWS resource."""
    name = str(item.get("display_name") or item.get("id") or "-")
    state = str(item.get("state") or item.get("status") or "available")
    snap: Dict[str, Any] = {
        "name": name,
        "state": state,
        "region": str(item.get("region") or ""),
        "account_id": str(item.get("account_id") or ""),
    }
    if resource_type == "VPC":
        snap["cidr"] = ",".join(item.get("cidr_blocks") or ([item.get("cidr_block")] if item.get("cidr_block") else []))
        snap["is_default"] = bool(item.get("is_default", False))
    elif resource_type == "Subnet":
        snap["cidr"] = str(item.get("cidr_block") or "")
        snap["vpc"] = str(item.get("vpc_name") or item.get("vpc_id") or "")
        snap["access"] = str(item.get("subnet_access") or "")
        snap["route_table"] = str(item.get("route_table_id") or "")
    elif resource_type == "Route Table":
        snap["vpc"] = str(item.get("vpc_name") or item.get("vpc_id") or "")
        routes = item.get("routes") or []
        snap["rules_count"] = len(routes)
        snap["route_items"] = sorted(
            f"{r.get('destination', '-')} -> {r.get('target', '-')} ({r.get('state', '-')})"
            for r in routes if isinstance(r, dict)
        )
    elif resource_type == "Security Group":
        snap["vpc"] = str(item.get("vpc_name") or item.get("vpc_id") or "")
        ing = item.get("inbound_rules") or []
        egr = item.get("outbound_rules") or []
        snap["ingress_items"] = sorted(
            f"{r.get('protocol', '-')} {r.get('port_range', '-')} {r.get('target', '-')}"
            for r in ing if isinstance(r, dict)
        )
        snap["egress_items"] = sorted(
            f"{r.get('protocol', '-')} {r.get('port_range', '-')} {r.get('target', '-')}"
            for r in egr if isinstance(r, dict)
        )
    elif resource_type == "Network ACL":
        snap["vpc"] = str(item.get("vpc_name") or item.get("vpc_id") or "")
        ing = item.get("inbound_rules") or []
        egr = item.get("outbound_rules") or []
        snap["ingress_items"] = sorted(
            f"#{r.get('rule_number')} {r.get('rule_action')} {r.get('protocol')} {r.get('port_range')} {r.get('cidr')}"
            for r in ing if isinstance(r, dict)
        )
        snap["egress_items"] = sorted(
            f"#{r.get('rule_number')} {r.get('rule_action')} {r.get('protocol')} {r.get('port_range')} {r.get('cidr')}"
            for r in egr if isinstance(r, dict)
        )
    elif resource_type == "Gateway":
        snap["vpc"] = str(item.get("vpc_name") or item.get("vpc_id") or "")
        snap["gateway_type"] = str(item.get("gateway_type") or "")
        snap["details"] = str(item.get("details") or "")
    elif resource_type == "VPC Endpoint":
        snap["vpc"] = str(item.get("vpc_name") or item.get("vpc_id") or "")
        snap["service_name"] = str(item.get("service_name") or "")
        snap["endpoint_type"] = str(item.get("endpoint_type") or "")
    elif resource_type == "EC2 Instance":
        snap["instance_type"] = str(item.get("instance_type") or "")
        snap["private_ip"] = str(item.get("private_ip") or "")
        snap["public_ip"] = str(item.get("public_ip") or "")
        snap["vpc_id"] = str(item.get("vpc_id") or "")
    elif resource_type == "Auto Scaling Group":
        snap["desired_capacity"] = item.get("desired_capacity")
        snap["min_size"] = item.get("min_size")
        snap["max_size"] = item.get("max_size")
    elif resource_type == "Elastic IP":
        snap["public_ip"] = str(item.get("public_ip") or "")
        snap["instance_id"] = str(item.get("instance_id") or "")
        snap["network_interface_id"] = str(item.get("network_interface_id") or "")
    elif resource_type == "Network Interface":
        snap["private_ip"] = str(item.get("private_ip") or "")
        snap["public_ip"] = str(item.get("public_ip") or "")
        snap["instance_id"] = str(item.get("instance_id") or "")
    elif resource_type == "EBS Volume":
        snap["size_gb"] = item.get("size_gb")
        snap["volume_type"] = str(item.get("volume_type") or "")
        snap["encrypted"] = bool(item.get("encrypted", False))
        snap["attachments"] = sorted(
            f"{a.get('instance_id', '-')}:{a.get('device', '-')}"
            for a in (item.get("attachments") or []) if isinstance(a, dict)
        )
    elif resource_type == "Load Balancer":
        snap["dns_name"] = str(item.get("dns_name") or "")
        snap["scheme"] = str(item.get("scheme") or "")
        snap["listeners_count"] = len(item.get("listeners") or [])
    elif resource_type == "Target Group":
        snap["port"] = item.get("port")
        snap["protocol"] = str(item.get("protocol") or "")
        snap["total_targets"] = item.get("total_targets")
        snap["healthy_targets"] = item.get("healthy_targets")
        snap["unhealthy_targets"] = item.get("unhealthy_targets")
        snap["attached_lbs"] = sorted(item.get("load_balancer_names") or [])
    elif resource_type == "Trust Store":
        snap["ca_certs"] = item.get("number_of_ca_certificates")
        snap["revoked"] = item.get("total_revoked_entries")
    elif resource_type in ("Aurora Cluster", "RDS / Aurora DB"):
        snap["engine"] = str(item.get("engine") or "")
        snap["engine_version"] = str(item.get("engine_version") or "")
        snap["role"] = str(item.get("role") or "")
        snap["instance_class"] = str(item.get("db_instance_class") or "")
        snap["multi_az"] = bool(item.get("multi_az", False))
        snap["vpc_id"] = str(item.get("vpc_id") or "")
    elif resource_type == "Site-to-Site VPN":
        snap["tunnel_states"] = ",".join(
            f"{t.get('outside_ip') or t.get('tunnel_index')}:{t.get('status') or '-'}"
            for t in (item.get("tunnels") or [])
        )
        snap["customer_gateway_id"] = str(item.get("customer_gateway_id") or "")
        snap["transit_gateway_id"] = str(item.get("transit_gateway_id") or "")
        snap["vpn_gateway_id"] = str(item.get("vpn_gateway_id") or "")
    elif resource_type == "TGW Route Table":
        snap["routes_count"] = int(item.get("routes_count") or 0)
    elif resource_type == "TGW Attachment":
        snap["resource_id"] = str(item.get("resource_id") or "")
        snap["associated_rt_id"] = str(item.get("associated_rt_id") or "")
    return snap


def _aws_account_label_map() -> Dict[str, str]:
    """Read configured AWS account_id -> account_label/display_name mapping."""
    out: Dict[str, str] = {}
    cfg_path = os.path.join(BASE_DIR, "aws_accounts.json")
    try:
        if os.path.exists(cfg_path):
            with open(cfg_path, "r", encoding="utf-8") as f:
                accs = json.load(f) or []
            for a in accs:
                aid = str(a.get("account_id") or "").strip()
                lbl = str(a.get("account_label") or a.get("display_name") or "").strip()
                if aid and lbl:
                    out[aid] = lbl
    except Exception:
        pass
    return out


def _record_domain_cache_diff(
    category: str,
    collections: List[Tuple[str, str]],
    cache: Dict[str, Any],
    extractor_fn: Any,
    source_tag: str,
) -> None:
    """Compare incoming cloud cache against resource_baseline, persist events, and notify."""
    if not isinstance(cache, dict):
        return
    try:
        _init_monitoring_db()
        now_ts = int(time.time())
        now_iso = _utc_iso(now_ts)
        conn = sqlite3.connect(MONITORING_DB)
        dispatched: List[Dict[str, Any]] = []
        try:
            existing_rows = conn.execute(
                """
                SELECT resource_type, resource_id, resource_name, fingerprint, snapshot_json, status
                FROM resource_baseline WHERE category = ?
                """,
                (category,),
            ).fetchall()
            is_first_seed = len(existing_rows) == 0
            seeded_types = {row[0] for row in existing_rows}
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
            event_meta_list: List[Dict[str, Any]] = []
            aws_acct_labels = _aws_account_label_map()

            for list_key, rtype in collections:
                items = cache.get(list_key) or []
                if not isinstance(items, list):
                    continue
                for item in items:
                    if not isinstance(item, dict):
                        continue
                    raw_rid = str(item.get("id") or item.get("name") or item.get("display_name") or "")
                    if not raw_rid:
                        continue
                    rid = raw_rid
                    if item.get("account_id") and item.get("region") and not raw_rid.startswith("ocid1."):
                        rid = f"{item['account_id']}:{item['region']}:{raw_rid}"
                    rname = str(item.get("display_name") or item.get("name") or raw_rid)
                    snap = extractor_fn(item, rtype)
                    fp = json.dumps(snap, sort_keys=True)
                    key = (rtype, rid)
                    seen_keys.add(key)

                    acct_id = str(item.get("account_id") or "").strip()
                    acct_name = str(
                        item.get("account_label")
                        or item.get("account_name")
                        or item.get("tenancy_name")
                        or (aws_acct_labels.get(acct_id) if acct_id else "")
                        or (f"AWS-{acct_id}" if acct_id else "")
                    ).strip()
                    reg_val = str(item.get("region") or snap.get("region") or "").strip()
                    scope_val = str(
                        item.get("vpc_name")
                        or item.get("vcn_name")
                        or item.get("compartment_name")
                        or item.get("vpc_id")
                        or ""
                    ).strip()
                    ev_meta = {
                        "raw_resource_id": raw_rid,
                        "account_id": acct_id,
                        "account_name": acct_name,
                        "region": reg_val,
                        "scope": scope_val,
                        "_oci_ctx": _extract_oci_event_context(item, rtype) if source_tag == "oci_sync" else {},
                    }

                    prev = baseline_by_key.get(key)
                    if prev is None:
                        if not is_first_seed and rtype in seeded_types:
                            recreated = (rtype, rname) in deleted_names
                            action = "RECREATED" if recreated else "CREATED"
                            summary = f"{rtype} '{rname}' {action.lower()}"
                            details = ", ".join(f"{k}={v}" for k, v in snap.items() if k not in ("rules_hash", "tenancy_id") and v not in ("", None))
                            events_to_insert.append((
                                now_ts, now_iso, category, rtype, rid, rname,
                                action, "info", summary, details, source_tag,
                            ))
                            event_meta_list.append(ev_meta)
                    else:
                        if prev["status"] == "DELETED":
                            summary = f"{rtype} '{rname}' recreated"
                            events_to_insert.append((
                                now_ts, now_iso, category, rtype, rid, rname,
                                "RECREATED", "info", summary, f"state={snap.get('state')}", source_tag,
                            ))
                            event_meta_list.append(ev_meta)
                        elif prev["fp"] != fp:
                            action, details = _describe_diff(prev["snap"], snap)
                            sev = "warning" if action == "TERMINATED" else "info"
                            summary = f"{rtype} '{rname}' {action.lower()}"
                            events_to_insert.append((
                                now_ts, now_iso, category, rtype, rid, rname,
                                action, sev, summary, details, source_tag,
                            ))
                            event_meta_list.append(ev_meta)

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
                sync_info = cache.get("sync_info") or {}
                has_sync_errors = bool(str(sync_info.get("last_error") or "").strip())
                failed_accts = set()
                failed_regions_by_acct: Dict[str, set] = {}
                for ar in (sync_info.get("account_results") or []):
                    if not isinstance(ar, dict):
                        continue
                    st = str(ar.get("status") or "").lower()
                    aid = str(ar.get("account_id") or "").strip()
                    if st in ("error", "partial"):
                        if aid:
                            failed_accts.add(aid)
                            if st == "partial":
                                regs = failed_regions_by_acct.setdefault(aid, set())
                                for part in str(ar.get("error") or "").split(";"):
                                    if ":" in part:
                                        reg = part.split(":", 1)[0].strip()
                                        if reg:
                                            regs.add(reg)
                for (rtype, rid), prev in baseline_by_key.items():
                    if (rtype, rid) not in seen_keys and prev["status"] == "ACTIVE":
                        rname = prev["name"]
                        psnap = prev.get("snap") or {}
                        p_acct_id = str(psnap.get("account_id") or "").strip()
                        p_reg = str(psnap.get("region") or "").strip()
                        raw_del_id = rid
                        parts = rid.split(":", 2)
                        if len(parts) == 3 and parts[0].isdigit() and len(parts[0]) == 12:
                            p_acct_id = p_acct_id or parts[0]
                            p_reg = p_reg or parts[1]
                            raw_del_id = parts[2]
                        # Never emit false DELETED alerts when a sync had errors or failed in this account/region
                        if p_acct_id and p_acct_id in failed_accts:
                            f_regs = failed_regions_by_acct.get(p_acct_id)
                            if not f_regs or not p_reg or p_reg in f_regs:
                                continue
                        elif has_sync_errors and (not p_acct_id or len(seen_keys) == 0):
                            continue
                        p_acct_name = (aws_acct_labels.get(p_acct_id) if p_acct_id else "") or (f"AWS-{p_acct_id}" if p_acct_id else str(psnap.get("tenancy_name") or psnap.get("compartment") or ""))
                        del_oci_ctx: Dict[str, Any] = {}
                        if source_tag == "oci_sync":
                            del_oci_ctx = {
                                "tenancy_id": str(psnap.get("tenancy_id") or ""),
                                "tenancy_name": str(psnap.get("tenancy_name") or ""),
                                "vcn_name": str(psnap.get("vcn") or ""),
                                "cidr": str(psnap.get("cidr") or ""),
                                "attached_instance": str(psnap.get("attached_instance") or ""),
                                "size_in_gbs": psnap.get("size_in_gbs"),
                                "vpus_per_gb": psnap.get("vpus_per_gb"),
                                "shape": str(psnap.get("shape") or ""),
                                "ocpus": psnap.get("ocpus"),
                                "memory_in_gbs": psnap.get("memory_in_gbs"),
                                "private_ip": str(psnap.get("private_ip") or ""),
                                "public_ip": str(psnap.get("public_ip") or ""),
                            }
                        events_to_insert.append((
                            now_ts, now_iso, category, rtype, rid, rname,
                            "DELETED", "warning",
                            f"{rtype} '{rname}' deleted or removed",
                            f"Previous state: {psnap.get('state', '-')}",
                            source_tag,
                        ))
                        event_meta_list.append({
                            "raw_resource_id": raw_del_id,
                            "account_id": p_acct_id,
                            "account_name": p_acct_name,
                            "region": p_reg,
                            "scope": str(psnap.get("vpc") or psnap.get("vcn") or psnap.get("compartment") or ""),
                            "_oci_ctx": del_oci_ctx,
                        })
                        conn.execute(
                            """
                            UPDATE resource_baseline SET status='DELETED', updated_ts=?
                            WHERE category=? AND resource_type=? AND resource_id=?
                            """,
                            (now_ts, category, rtype, rid),
                        )

            if events_to_insert:
                rows_with_meta = []
                for idx, row in enumerate(events_to_insert):
                    m = event_meta_list[idx] if idx < len(event_meta_list) else {}
                    c_lbl = _derive_cloud_label(row[2])
                    a_lbl = _derive_account_name(row[2], row[9], m)
                    rows_with_meta.append(row + (c_lbl, a_lbl))
                conn.executemany(
                    """
                    INSERT INTO monitoring_events
                    (ts, time_iso, category, resource_type, resource_id, resource_name, action, severity, summary, details, source, cloud, account_name)
                    VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    rows_with_meta,
                )
                for idx, row in enumerate(events_to_insert):
                    ev_dict = {
                        "category": row[2],
                        "resource_type": row[3],
                        "resource_id": row[4],
                        "resource_name": row[5],
                        "action": row[6],
                        "severity": row[7],
                        "summary": row[8],
                        "details": row[9],
                        "source": row[10],
                    }
                    if idx < len(event_meta_list):
                        ev_dict.update(event_meta_list[idx])
                    dispatched.append(ev_dict)
            conn.commit()
        finally:
            conn.close()

        if dispatched:
            if source_tag == "oci_sync" and _is_oci_batch_active():
                _enqueue_oci_batch_events(dispatched)
            else:
                try:
                    out_events = correlate_oci_events(dispatched) if source_tag == "oci_sync" else dispatched
                    from notifications_engine import dispatch_monitoring_events_email
                    dispatch_monitoring_events_email(out_events)
                except Exception:
                    pass
    except Exception:
        pass


_oci_batch_tls = threading.local()


def _is_oci_batch_active() -> bool:
    return int(getattr(_oci_batch_tls, "depth", 0) or 0) > 0


def _enqueue_oci_batch_events(events: List[Dict[str, Any]]) -> None:
    buf = getattr(_oci_batch_tls, "events", None)
    if isinstance(buf, list):
        buf.extend(events)


@contextmanager
def oci_sync_notification_batch() -> Iterator[None]:
    """Buffer OCI domain diff events across Network/Compute/Storage/LB/Connectivity and dispatch once correlated."""
    depth = int(getattr(_oci_batch_tls, "depth", 0) or 0)
    if depth == 0:
        _oci_batch_tls.events = []
    _oci_batch_tls.depth = depth + 1
    try:
        yield
    finally:
        cur_depth = max(0, int(getattr(_oci_batch_tls, "depth", 1) or 1) - 1)
        _oci_batch_tls.depth = cur_depth
        if cur_depth == 0:
            buffered = list(getattr(_oci_batch_tls, "events", []) or [])
            _oci_batch_tls.events = []
            if buffered:
                try:
                    correlated = correlate_oci_events(buffered)
                    from notifications_engine import dispatch_monitoring_events_email
                    dispatch_monitoring_events_email(correlated)
                except Exception:
                    pass


def _extract_oci_event_context(item: Dict[str, Any], resource_type: str) -> Dict[str, Any]:
    """Capture real OCI linking and sub-component metadata without altering resource_baseline comparison keys."""
    ctx: Dict[str, Any] = {
        "tenancy_id": str(item.get("tenancy_id") or "").strip(),
        "tenancy_name": str(item.get("tenancy_name") or "").strip(),
        "compartment_name": str(item.get("compartment_name") or "").strip(),
        "vcn_id": str(item.get("vcn_id") or "").strip(),
        "vcn_name": str(item.get("vcn_name") or "").strip(),
    }
    if resource_type == "VCN":
        ctx["cidr"] = ", ".join(item.get("cidr_blocks") or ([item.get("cidr_block")] if item.get("cidr_block") else []))
        ctx["default_route_table_id"] = str(item.get("default_route_table_id") or "").strip()
        ctx["default_security_list_id"] = str(item.get("default_security_list_id") or "").strip()
        ctx["default_dhcp_options_id"] = str(item.get("default_dhcp_options_id") or "").strip()
        ctx["dns_label"] = str(item.get("dns_label") or "").strip()
        ctx["vcn_domain_name"] = str(item.get("vcn_domain_name") or "").strip()
    elif resource_type == "Instance":
        ctx["availability_domain"] = str(item.get("availability_domain") or "").strip()
        ctx["fault_domain"] = str(item.get("fault_domain") or "").strip()
        ctx["shape"] = str(item.get("shape") or "").strip()
        ctx["ocpus"] = item.get("ocpus")
        ctx["memory_in_gbs"] = item.get("memory_in_gbs")
        ctx["operating_system"] = str(item.get("operating_system") or "").strip()
        ctx["image_name"] = str(item.get("image_name") or "").strip()
        ctx["subnet_name"] = str(item.get("subnet_name") or "").strip()
        ctx["vcn_name"] = str(item.get("vcn_name") or "").strip()
        ctx["instance_configuration_name"] = str(item.get("instance_configuration_name") or "").strip()
        ctx["boot_volume_size_in_gbs"] = item.get("boot_volume_size_in_gbs")
        ctx["boot_volume_type"] = str(item.get("boot_volume_type") or "").strip()
        ctx["boot_volume_vpus_per_gb"] = item.get("boot_volume_vpus_per_gb")
        ctx["all_plugins_disabled"] = item.get("all_plugins_disabled")
        ctx["management_disabled"] = item.get("management_disabled")
        ctx["monitoring_disabled"] = item.get("monitoring_disabled")
        ctx["metadata_items"] = [
            {"key": str(m.get("key") or ""), "value": str(m.get("value") or "")}
            for m in (item.get("metadata_items") or []) if isinstance(m, dict)
        ]
        ctx["agent_plugins"] = [
            {"name": str(a.get("name") or ""), "desired_state": str(a.get("desired_state") or "")}
            for a in (item.get("agent_plugins") or []) if isinstance(a, dict)
        ]
        ctx["vnics"] = [
            {
                "display_name": str(v.get("display_name") or ""),
                "is_primary": bool(v.get("is_primary", False)),
                "private_ip": str(v.get("private_ip") or "").strip(),
                "public_ip": str(v.get("public_ip") or "").strip(),
                "subnet_name": str(v.get("subnet_name") or "").strip(),
                "subnet_cidr": str(v.get("subnet_cidr") or "").strip(),
                "vcn_name": str(v.get("vcn_name") or "").strip(),
                "mac_address": str(v.get("mac_address") or "").strip(),
                "hostname": str(v.get("hostname") or "").strip(),
                "lifecycle_state": str(v.get("lifecycle_state") or "").strip(),
            }
            for v in (item.get("vnics") or []) if isinstance(v, dict)
        ]
        ctx["volumes"] = [
            {
                "id": str(vol.get("id") or "").strip(),
                "display_name": str(vol.get("display_name") or "").strip(),
                "attachment_name": str(vol.get("attachment_name") or "").strip(),
                "kind": str(vol.get("kind") or "").strip(),
                "size_in_gbs": vol.get("size_in_gbs"),
                "vpus_per_gb": vol.get("vpus_per_gb"),
                "attachment_type": str(vol.get("attachment_type") or "").strip(),
                "device": str(vol.get("device") or "").strip(),
            }
            for vol in (item.get("volumes") or []) if isinstance(vol, dict)
        ]
    elif resource_type in ("Boot Volume", "Block Volume"):
        ctx["attached_instance"] = str(item.get("attached_instance") or "").strip()
        ctx["size_in_gbs"] = item.get("size_in_gbs")
        ctx["vpus_per_gb"] = item.get("vpus_per_gb")
        ctx["availability_domain"] = str(item.get("availability_domain") or "").strip()
    return ctx


def _act_family(action: str) -> str:
    au = str(action or "").upper()
    if au in ("CREATED", "RECREATED"):
        return "CREATE"
    if au in ("DELETED", "TERMINATED", "REMOVED"):
        return "DELETE"
    return au


def _tenancy_key(ev: Dict[str, Any], ctx: Dict[str, Any]) -> str:
    return (
        str(ctx.get("tenancy_id") or "").strip()
        or str(ctx.get("tenancy_name") or "").strip()
        or str(ev.get("account_name") or "").strip()
    )


def _is_default_vcn_child_rt(child_ev: Dict[str, Any], child_ctx: Dict[str, Any], vcn_id: str, vcn_name: str, def_rt_id: str) -> bool:
    cid = str(child_ev.get("raw_resource_id") or child_ev.get("resource_id") or "")
    cname = str(child_ev.get("resource_name") or "")
    cvcn_id = str(child_ctx.get("vcn_id") or "")
    cvcn_name = str(child_ctx.get("vcn_name") or child_ev.get("scope") or "")
    if def_rt_id and cid == def_rt_id:
        return True
    same_vcn = (vcn_id and cvcn_id == vcn_id) or (vcn_name and cvcn_name == vcn_name)
    return bool(same_vcn and cname.startswith("Default Route Table"))


def _is_default_vcn_child_sl(child_ev: Dict[str, Any], child_ctx: Dict[str, Any], vcn_id: str, vcn_name: str, def_sl_id: str) -> bool:
    cid = str(child_ev.get("raw_resource_id") or child_ev.get("resource_id") or "")
    cname = str(child_ev.get("resource_name") or "")
    cvcn_id = str(child_ctx.get("vcn_id") or "")
    cvcn_name = str(child_ctx.get("vcn_name") or child_ev.get("scope") or "")
    if def_sl_id and cid == def_sl_id:
        return True
    same_vcn = (vcn_id and cvcn_id == vcn_id) or (vcn_name and cvcn_name == vcn_name)
    return bool(same_vcn and cname.startswith("Default Security List"))


def correlate_oci_events(events: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
    """
    Correlate OCI lifecycle events (VCN + default auto-created components; Compute Instance +
    VNICs/IPs/Boot & Block Volumes/Metadata/Agent) into unified notification events with zero mock data.
    """
    if not events:
        return events

    consumed_indices = set()

    # 1. Group VCN CREATED / DELETED with auto-created Default Route Table & Security List + real VCN defaults
    vcn_entries: List[Tuple[int, Dict[str, Any], Dict[str, Any]]] = []
    for i, ev in enumerate(events):
        if str(ev.get("category") or "") == "OCI Network" and str(ev.get("resource_type") or "") == "VCN":
            if _act_family(ev.get("action", "")) in ("CREATE", "DELETE"):
                vcn_entries.append((i, ev, ev.get("_oci_ctx") or {}))

    for vcn_idx, vcn_ev, vcn_ctx in vcn_entries:
        vcn_id = str(vcn_ev.get("raw_resource_id") or vcn_ev.get("resource_id") or "")
        vcn_name = str(vcn_ev.get("resource_name") or "")
        vcn_reg = str(vcn_ev.get("region") or "")
        vcn_ten = _tenancy_key(vcn_ev, vcn_ctx)
        vcn_fam = _act_family(vcn_ev.get("action", ""))
        def_rt_id = str(vcn_ctx.get("default_route_table_id") or "")
        def_sl_id = str(vcn_ctx.get("default_security_list_id") or "")
        def_dhcp_id = str(vcn_ctx.get("default_dhcp_options_id") or "")
        vcn_domain = str(vcn_ctx.get("vcn_domain_name") or "")
        dns_lbl = str(vcn_ctx.get("dns_label") or "")

        components: List[Dict[str, Any]] = []
        rule_keys = ["oci_vcn"]
        rt_matched = False
        sl_matched = False

        for j, chev in enumerate(events):
            if j == vcn_idx or j in consumed_indices:
                continue
            if str(chev.get("category") or "") != "OCI Network":
                continue
            if _act_family(chev.get("action", "")) != vcn_fam:
                continue
            if str(chev.get("region") or "") != vcn_reg:
                continue
            ch_ctx = chev.get("_oci_ctx") or {}
            if vcn_ten and _tenancy_key(chev, ch_ctx) and _tenancy_key(chev, ch_ctx) != vcn_ten:
                continue
            crtype = str(chev.get("resource_type") or "")
            if crtype == "Route Table" and _is_default_vcn_child_rt(chev, ch_ctx, vcn_id, vcn_name, def_rt_id):
                consumed_indices.add(j)
                rt_matched = True
                if "oci_route_table" not in rule_keys:
                    rule_keys.append("oci_route_table")
                components.append({
                    "group": "Default Component",
                    "component": "Default Route Table",
                    "name": str(chev.get("resource_name") or f"Default Route Table for {vcn_name}"),
                    "resource_id": str(chev.get("raw_resource_id") or chev.get("resource_id") or "-"),
                    "detail": f"VCN auto-provisioned default route table ({chev.get('action')})",
                    "optional": False,
                })
            elif crtype == "Security List" and _is_default_vcn_child_sl(chev, ch_ctx, vcn_id, vcn_name, def_sl_id):
                consumed_indices.add(j)
                sl_matched = True
                if "oci_security_list" not in rule_keys:
                    rule_keys.append("oci_security_list")
                components.append({
                    "group": "Default Component",
                    "component": "Default Security List",
                    "name": str(chev.get("resource_name") or f"Default Security List for {vcn_name}"),
                    "resource_id": str(chev.get("raw_resource_id") or chev.get("resource_id") or "-"),
                    "detail": f"VCN auto-provisioned default security list ({chev.get('action')})",
                    "optional": False,
                })

        if not rt_matched and def_rt_id:
            components.append({
                "group": "Default Component",
                "component": "Default Route Table",
                "name": f"Default Route Table for {vcn_name}",
                "resource_id": def_rt_id,
                "detail": "VCN default route table OCID",
                "optional": False,
            })
        if not sl_matched and def_sl_id:
            components.append({
                "group": "Default Component",
                "component": "Default Security List",
                "name": f"Default Security List for {vcn_name}",
                "resource_id": def_sl_id,
                "detail": "VCN default security list OCID",
                "optional": False,
            })
        if def_dhcp_id:
            components.append({
                "group": "Default Component",
                "component": "Default DHCP Options",
                "name": f"Default Options for {vcn_name}",
                "resource_id": def_dhcp_id,
                "detail": "OCI default VCN DHCP options",
                "optional": False,
            })
        if vcn_domain or dns_lbl:
            components.append({
                "group": "Default Component",
                "component": "DNS Resolver (VCN Resolver)",
                "name": vcn_domain or dns_lbl,
                "resource_id": dns_lbl or "-",
                "detail": "OCI VCN private DNS resolver view",
                "optional": False,
            })

        if components:
            vcn_ev["grouped_components"] = components
            vcn_ev["grouped_rule_keys"] = rule_keys
            comp_names = ", ".join(c["component"] for c in components)
            act_word = "created" if vcn_fam == "CREATE" else "deleted"
            cidr_txt = f" ({vcn_ctx.get('cidr')})" if vcn_ctx.get("cidr") else ""
            vcn_ev["summary"] = f"VCN '{vcn_name}'{cidr_txt} {act_word} with {len(components)} default component(s)"
            vcn_ev["audit_brief"] = f"VCN '{vcn_name}' {act_word} · Bundled: {comp_names}"
            vcn_ev["details"] = f"{vcn_ev.get('details') or ''}; Bundled OCI Defaults: {comp_names}".strip("; ")

    # 2. Group Compute Instance CREATED / DELETED / TERMINATED with real VNICs, IPs, Boot/Block Volumes, Metadata & Agent
    inst_entries: List[Tuple[int, Dict[str, Any], Dict[str, Any]]] = []
    for i, ev in enumerate(events):
        if str(ev.get("category") or "") == "OCI Compute" and str(ev.get("resource_type") or "") == "Instance":
            if _act_family(ev.get("action", "")) in ("CREATE", "DELETE"):
                inst_entries.append((i, ev, ev.get("_oci_ctx") or {}))

    for inst_idx, inst_ev, ictx in inst_entries:
        inst_name = str(inst_ev.get("resource_name") or "").strip()
        inst_reg = str(inst_ev.get("region") or "").strip()
        inst_ten = _tenancy_key(inst_ev, ictx)
        inst_fam = _act_family(inst_ev.get("action", ""))

        components = []
        rule_keys = ["oci_instance_changes"]

        # Correlated OCI Storage Boot Volume / Block Volume events in this same sync
        matched_boot_evs: List[Dict[str, Any]] = []
        matched_block_evs: List[Dict[str, Any]] = []
        for j, chev in enumerate(events):
            if j == inst_idx or j in consumed_indices:
                continue
            if str(chev.get("category") or "") != "OCI Storage":
                continue
            if _act_family(chev.get("action", "")) != inst_fam:
                continue
            if str(chev.get("region") or "") != inst_reg:
                continue
            ch_ctx = chev.get("_oci_ctx") or {}
            if inst_ten and _tenancy_key(chev, ch_ctx) and _tenancy_key(chev, ch_ctx) != inst_ten:
                continue
            crtype = str(chev.get("resource_type") or "")
            if crtype not in ("Boot Volume", "Block Volume"):
                continue
            att_inst = str(ch_ctx.get("attached_instance") or "").strip()
            vol_name = str(chev.get("resource_name") or "").strip()
            matches_inst = bool(
                inst_name
                and (
                    att_inst == inst_name
                    or (crtype == "Boot Volume" and vol_name == f"{inst_name} (Boot Volume)")
                )
            )
            if matches_inst:
                consumed_indices.add(j)
                if crtype == "Boot Volume":
                    matched_boot_evs.append(chev)
                    if "oci_boot_volume" not in rule_keys:
                        rule_keys.append("oci_boot_volume")
                else:
                    matched_block_evs.append(chev)
                    if "oci_block_volume" not in rule_keys:
                        rule_keys.append("oci_block_volume")

        # Build real component rows exclusively from collected OCI telemetry
        vnics = ictx.get("vnics") or []
        vols = ictx.get("volumes") or []
        meta_items = ictx.get("metadata_items") or []
        agent_plugins = ictx.get("agent_plugins") or []

        primary_vnic = next((v for v in vnics if v.get("is_primary")), vnics[0] if vnics else None)
        secondary_vnics = [v for v in vnics if v is not primary_vnic]

        if primary_vnic:
            vname = primary_vnic.get("display_name") or inst_name
            sub_lbl = primary_vnic.get("subnet_name") or ictx.get("subnet_name") or "-"
            vcn_lbl = primary_vnic.get("vcn_name") or ictx.get("vcn_name") or "-"
            mac = primary_vnic.get("mac_address") or "-"
            components.append({
                "group": "Core Provisioning",
                "component": "Primary VNIC & VNIC Attachment",
                "name": vname,
                "resource_id": f"MAC {mac}" if mac != "-" else "-",
                "detail": f"VCN: {vcn_lbl} · Subnet: {sub_lbl} · State: {primary_vnic.get('lifecycle_state') or 'ATTACHED'}",
                "optional": False,
            })
            priv_ip = primary_vnic.get("private_ip") or ictx.get("private_ip")
            if priv_ip and priv_ip != "-":
                components.append({
                    "group": "Core Provisioning",
                    "component": "Primary Private IP",
                    "name": priv_ip,
                    "resource_id": primary_vnic.get("hostname") or "-",
                    "detail": f"Subnet CIDR: {primary_vnic.get('subnet_cidr') or '-'}",
                    "optional": False,
                })
            pub_ip = primary_vnic.get("public_ip") or ictx.get("public_ip")
            if pub_ip and pub_ip != "-":
                components.append({
                    "group": "Optional Component",
                    "component": "Public IP",
                    "name": pub_ip,
                    "resource_id": "-",
                    "detail": f"Attached to VNIC '{vname}'",
                    "optional": True,
                })
        else:
            if ictx.get("private_ip"):
                components.append({
                    "group": "Core Provisioning",
                    "component": "Primary Private IP",
                    "name": ictx["private_ip"],
                    "resource_id": "-",
                    "detail": f"Previous instance private IP",
                    "optional": False,
                })
            if ictx.get("public_ip"):
                components.append({
                    "group": "Optional Component",
                    "component": "Public IP",
                    "name": ictx["public_ip"],
                    "resource_id": "-",
                    "detail": "Previous instance public IP",
                    "optional": True,
                })

        for sec_vnic in secondary_vnics:
            sec_ip = sec_vnic.get("private_ip") or "-"
            sec_pub = sec_vnic.get("public_ip") or ""
            sec_det = f"Subnet: {sec_vnic.get('subnet_name') or '-'} · Private IP: {sec_ip}"
            if sec_pub and sec_pub != "-":
                sec_det += f" · Public IP: {sec_pub}"
            components.append({
                "group": "Optional Component",
                "component": "Secondary VNIC & Attachment",
                "name": sec_vnic.get("display_name") or sec_ip,
                "resource_id": f"MAC {sec_vnic.get('mac_address') or '-'}",
                "detail": sec_det,
                "optional": True,
            })

        # Boot Volume + Boot Volume Attachment (prefer correlated Storage event ID + Instance attachment fields)
        boot_vols_from_inst = [v for v in vols if str(v.get("attachment_type") or "").lower() == "boot" or "boot" in str(v.get("kind") or "").lower()]
        if matched_boot_evs:
            for bve in matched_boot_evs:
                bctx = bve.get("_oci_ctx") or {}
                inst_bv = boot_vols_from_inst[0] if boot_vols_from_inst else {}
                size_gb = bctx.get("size_in_gbs") or inst_bv.get("size_in_gbs") or ictx.get("boot_volume_size_in_gbs")
                vpu = bctx.get("vpus_per_gb") or inst_bv.get("vpus_per_gb") or ictx.get("boot_volume_vpus_per_gb")
                att_type = inst_bv.get("attachment_type") or ictx.get("boot_volume_type") or "boot"
                size_txt = f"{size_gb} GB" if size_gb else "-"
                vpu_txt = f" · {vpu} VPUs/GB" if vpu else ""
                components.append({
                    "group": "Core Provisioning",
                    "component": "Boot Volume & Boot Volume Attachment",
                    "name": str(bve.get("resource_name") or inst_bv.get("display_name") or f"{inst_name} (Boot Volume)"),
                    "resource_id": str(bve.get("raw_resource_id") or inst_bv.get("id") or "-"),
                    "detail": f"Size: {size_txt}{vpu_txt} · Attachment: {att_type}",
                    "optional": False,
                })
        elif boot_vols_from_inst:
            for bv in boot_vols_from_inst:
                size_txt = f"{bv.get('size_in_gbs')} GB" if bv.get("size_in_gbs") else "-"
                components.append({
                    "group": "Core Provisioning",
                    "component": "Boot Volume & Boot Volume Attachment",
                    "name": bv.get("display_name") or f"{inst_name} (Boot Volume)",
                    "resource_id": bv.get("id") or "-",
                    "detail": f"Size: {size_txt} · Device: {bv.get('device') or 'Boot Device'} · Type: {bv.get('attachment_type') or 'boot'}",
                    "optional": False,
                })
        elif ictx.get("boot_volume_size_in_gbs"):
            components.append({
                "group": "Core Provisioning",
                "component": "Boot Volume & Boot Volume Attachment",
                "name": f"{inst_name} (Boot Volume)",
                "resource_id": "-",
                "detail": f"Size: {ictx['boot_volume_size_in_gbs']} GB · Type: {ictx.get('boot_volume_type') or 'boot'}",
                "optional": False,
            })

        # Optional Block Volumes & Attachments
        block_vols_from_inst = [v for v in vols if v not in boot_vols_from_inst]
        seen_block_ids = set()
        for blk_ev in matched_block_evs:
            bid = str(blk_ev.get("raw_resource_id") or "")
            seen_block_ids.add(bid)
            bctx = blk_ev.get("_oci_ctx") or {}
            matching_att = next((v for v in block_vols_from_inst if v.get("id") == bid or v.get("display_name") == blk_ev.get("resource_name")), {})
            sz = bctx.get("size_in_gbs") or matching_att.get("size_in_gbs")
            components.append({
                "group": "Optional Component",
                "component": "Block Volume & Attachment",
                "name": str(blk_ev.get("resource_name") or "Block Volume"),
                "resource_id": bid or "-",
                "detail": f"Size: {sz} GB" if sz else "Attached block volume",
                "optional": True,
            })
        for blk in block_vols_from_inst:
            if blk.get("id") and blk["id"] in seen_block_ids:
                continue
            sz = f"{blk.get('size_in_gbs')} GB" if blk.get("size_in_gbs") else "-"
            components.append({
                "group": "Optional Component",
                "component": "Block Volume & Attachment",
                "name": blk.get("display_name") or "Block Volume",
                "resource_id": blk.get("id") or "-",
                "detail": f"Size: {sz} · Device: {blk.get('device') or '-'} · Type: {blk.get('attachment_type') or '-'}",
                "optional": True,
            })

        if ictx.get("instance_configuration_name") or meta_items:
            meta_keys = ", ".join(m["key"] for m in meta_items if m.get("key"))
            cfg_name = ictx.get("instance_configuration_name") or "Instance Metadata"
            components.append({
                "group": "Core Provisioning",
                "component": "Instance Configuration Metadata",
                "name": cfg_name,
                "resource_id": "-",
                "detail": f"Metadata keys: {meta_keys}" if meta_keys else "Instance configuration profile attached",
                "optional": False,
            })

        if agent_plugins:
            enabled_plugins = [a["name"] for a in agent_plugins if str(a.get("desired_state") or "").upper() == "ENABLED"]
            agent_detail = (
                f"{len(enabled_plugins)}/{len(agent_plugins)} plugins enabled ({', '.join(enabled_plugins[:4])}{'...' if len(enabled_plugins) > 4 else ''})"
                if enabled_plugins
                else f"{len(agent_plugins)} Oracle Cloud Agent plugins tracked (All disabled)"
            )
            components.append({
                "group": "Core Provisioning",
                "component": "Instance Agent",
                "name": "Oracle Cloud Agent",
                "resource_id": "-",
                "detail": agent_detail,
                "optional": False,
            })

        if components:
            inst_ev["grouped_components"] = components
            inst_ev["grouped_rule_keys"] = rule_keys
            comp_names = ", ".join(c["component"] for c in components)
            act_word = "created" if inst_fam == "CREATE" else ("terminated" if str(inst_ev.get("action") or "").upper() == "TERMINATED" else "deleted")
            inst_ev["summary"] = f"Instance '{inst_name}' {act_word} with {len(components)} linked component(s)"
            inst_ev["audit_brief"] = f"Instance '{inst_name}' {act_word} · Included: {comp_names}"
            inst_ev["details"] = f"{inst_ev.get('details') or ''}; Linked OCI Components: {comp_names}".strip("; ")

    return [ev for idx, ev in enumerate(events) if idx not in consumed_indices]


def purge_cloud_baseline(
    provider: str,
    account_id: str = "",
    tenancy_id: str = "",
    tenancy_name: str = "",
    clear_all: bool = False,
) -> int:
    """Remove resource_baseline rows for a deleted cloud account/tenancy so it doesn't stay sticky or fire false DELETED alerts."""
    prov = (provider or "").strip().upper()
    prefix = "AWS %" if prov == "AWS" else ("OCI %" if prov == "OCI" else "")
    if not prefix:
        return 0
    _init_monitoring_db()
    conn = sqlite3.connect(MONITORING_DB)
    try:
        if clear_all:
            cur = conn.execute("DELETE FROM resource_baseline WHERE category LIKE ?", (prefix,))
            conn.commit()
            return cur.rowcount
        rows = conn.execute(
            "SELECT category, resource_type, resource_id, snapshot_json FROM resource_baseline WHERE category LIKE ?",
            (prefix,),
        ).fetchall()
        to_delete: List[Tuple[str, str, str]] = []
        for cat, rtype, rid, sjson in rows:
            try:
                snap = json.loads(sjson or "{}")
            except Exception:
                snap = {}
            if prov == "AWS" and account_id:
                if rid.startswith(f"{account_id}:") or str(snap.get("account_id") or "") == account_id:
                    to_delete.append((cat, rtype, rid))
            elif prov == "OCI":
                tid = str(snap.get("tenancy_id") or "")
                tname = str(snap.get("tenancy_name") or "")
                if (tenancy_id and tid == tenancy_id) or (tenancy_name and tname == tenancy_name):
                    to_delete.append((cat, rtype, rid))
        if to_delete:
            conn.executemany(
                "DELETE FROM resource_baseline WHERE category = ? AND resource_type = ? AND resource_id = ?",
                to_delete,
            )
            conn.commit()
        return len(to_delete)
    finally:
        conn.close()


def record_oci_cache_diff(domain: str, cache: Dict[str, Any]) -> None:
    """Compare incoming OCI cache against resource_baseline and log any changes."""
    spec = _OCI_DOMAIN_MAP.get(domain)
    if not spec:
        return
    category, collections = spec
    _record_domain_cache_diff(category, collections, cache, _extract_snapshot, "oci_sync")


def record_aws_cache_diff(domain: str, cache: Dict[str, Any]) -> None:
    """Compare incoming AWS cache against resource_baseline and log any changes."""
    spec = _AWS_DOMAIN_MAP.get(domain)
    if not spec:
        return
    category, collections = spec
    _record_domain_cache_diff(category, collections, cache, _extract_aws_snapshot, "aws_sync")


def check_cloud_instance_thresholds(provider: str, instances: List[Dict[str, Any]]) -> None:
    """Check OCI/AWS instance CPU & Memory metrics against notification thresholds."""
    if not instances:
        return
    try:
        from notifications_engine import get_effective_thresholds
        cpu_thresh, mem_thresh = get_effective_thresholds()
    except Exception:
        cpu_thresh = 85.0
        mem_thresh = 85.0

    cat = "AWS Compute" if provider.upper() == "AWS" else "OCI Compute"
    rtype = "EC2 Instance" if provider.upper() == "AWS" else "Instance"
    src = "aws_cloudwatch" if provider.upper() == "AWS" else "oci_monitoring"

    for inst in instances:
        state_u = str(inst.get("state") or inst.get("lifecycle_state") or "").upper()
        if state_u != "RUNNING":
            continue
        iid = str(inst.get("instance_id") or inst.get("id") or "")
        iname = str(inst.get("display_name") or iid)
        acct_id = str(inst.get("account_id") or "")
        acct_name = str(inst.get("account_label") or inst.get("tenancy_name") or (f"AWS-{acct_id}" if acct_id else ""))
        inst_meta = {
            "raw_resource_id": iid,
            "account_id": acct_id,
            "account_name": acct_name,
            "region": str(inst.get("region") or ""),
            "scope": str(inst.get("vpc_name") or inst.get("compartment_name") or inst.get("vpc_id") or ""),
        }
        cpu = inst.get("cpu_percent")
        mem = inst.get("memory_percent")
        if cpu is not None and float(cpu) >= cpu_thresh:
            record_monitoring_event(
                category=cat,
                resource_type=rtype,
                resource_id=iid,
                resource_name=iname,
                action="HIGH_CPU",
                severity="critical",
                summary=f"{iname} CPU at {cpu}% (threshold {cpu_thresh}%)",
                details=f"Region: {inst.get('region', '-')} | CPUUtilization: {cpu}%",
                source=src,
                meta=inst_meta,
            )
        if mem is not None and float(mem) >= mem_thresh:
            record_monitoring_event(
                category=cat,
                resource_type=rtype,
                resource_id=iid,
                resource_name=iname,
                action="HIGH_MEM",
                severity="critical",
                summary=f"{iname} Memory at {mem}% (threshold {mem_thresh}%)",
                details=f"Region: {inst.get('region', '-')} | MemoryUtilization: {mem}%",
                source=src,
                meta=inst_meta,
            )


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
                   action, severity, summary, details, source, repeat_count, last_seen_iso, environment,
                   cloud, account_name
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
        ev_cloud = str(r[15] or "").strip() or _derive_cloud_label(r[3])
        ev_acct = str(r[16] or "").strip()
        if not ev_acct or ev_acct == "-":
            ev_acct = _derive_account_name(r[3], r[10], None)
        ev = {
            "id": r[0],
            "ts": r[1],
            "time_iso": r[2],
            "category": r[3],
            "cloud": ev_cloud,
            "account_name": ev_acct,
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
            hay = f"{ev['cloud']} {ev['account_name']} {ev['category']} {ev['resource_type']} {ev['resource_name']} {ev['action']} {ev['summary']} {ev['details']}".lower()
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
