"""
OCI Databases Collector for N-Monitor (Phase 1: Autonomous DB, Base DB, MySQL HeatWave, OCI PostgreSQL).
Strictly NO MOCK DATA: collects live resources, backups, Data Guard, patching, and OCI Monitoring metrics
directly via official Oracle Cloud Infrastructure Python SDK clients.
"""

from __future__ import annotations

from datetime import datetime, timedelta, timezone
from typing import Any, Dict, List, Optional

import oci

from oci_collector import (
    _list_compartments,
    _list_subscribed_regions,
    _safe_list_all,
    _serialize_dt,
    build_oci_config,
)


def _fetch_oci_metric_latest(
    mon_client: oci.monitoring.MonitoringClient,
    compartment_id: str,
    namespace: str,
    metric_name: str,
    dim_key: str,
    dim_val: str,
) -> Optional[float]:
    """Fetch the latest mean data point (last 15 mins) from OCI Monitoring."""
    if not mon_client or not compartment_id or not dim_val:
        return None
    try:
        end_dt = datetime.now(timezone.utc)
        start_dt = end_dt - timedelta(minutes=15)
        query = f'{metric_name}[5m]{{{dim_key} = "{dim_val}"}}.mean()'
        details = oci.monitoring.models.SummarizeMetricsDataDetails(
            namespace=namespace,
            query=query,
            start_time=start_dt,
            end_time=end_dt,
            resolution="5m",
        )
        resp = mon_client.summarize_metrics_data(
            compartment_id=compartment_id,
            summarize_metrics_data_details=details,
        )
        for item in (resp.data or []):
            pts = getattr(item, "aggregated_datapoints", None) or []
            if pts:
                val = getattr(pts[-1], "value", None)
                if val is not None:
                    return round(float(val), 2)
    except Exception:
        return None
    return None


def _build_net_lookups(vcn_client: oci.core.VirtualNetworkClient, compartments: Dict[str, str]) -> Dict[str, Dict[str, str]]:
    """Build lightweight VCN, Subnet, and NSG name lookups for resolving DB network references."""
    vcn_map: Dict[str, str] = {}
    sub_map: Dict[str, Dict[str, str]] = {}
    nsg_map: Dict[str, str] = {}

    for comp_id in compartments:
        try:
            for v in _safe_list_all(vcn_client.list_vcns, compartment_id=comp_id):
                vcn_map[v.id] = v.display_name or v.id
        except oci.exceptions.ServiceError:
            pass
        try:
            for s in _safe_list_all(vcn_client.list_subnets, compartment_id=comp_id):
                sub_map[s.id] = {
                    "name": s.display_name or s.id,
                    "cidr": getattr(s, "cidr_block", "") or "",
                    "vcn_id": getattr(s, "vcn_id", "") or "",
                }
        except oci.exceptions.ServiceError:
            pass
        try:
            for n in _safe_list_all(vcn_client.list_network_security_groups, compartment_id=comp_id):
                nsg_map[n.id] = n.display_name or n.id
        except oci.exceptions.ServiceError:
            pass

    return {"vcns": vcn_map, "subnets": sub_map, "nsgs": nsg_map}


def sync_tenancy_databases(tenancy: dict) -> Dict[str, Any]:
    """Collect live OCI Databases across all subscribed regions and active compartments."""
    base_config = build_oci_config(tenancy)
    oci.config.validate_config(base_config)

    identity_client = oci.identity.IdentityClient(base_config)
    compartments = _list_compartments(identity_client, tenancy)
    regions = _list_subscribed_regions(identity_client, tenancy)

    t_id = tenancy["id"]
    t_name = tenancy["tenancy_name"]

    databases: List[dict] = []
    backups: List[dict] = []

    for region in regions:
        reg_cfg = build_oci_config(tenancy, region_override=region)
        db_client = oci.database.DatabaseClient(reg_cfg)
        vcn_client = oci.core.VirtualNetworkClient(reg_cfg)
        mon_client = oci.monitoring.MonitoringClient(reg_cfg)
        mysql_client = oci.mysql.DbSystemClient(reg_cfg)
        mysql_bkp_client = oci.mysql.DbBackupsClient(reg_cfg)
        mysql_chan_client = oci.mysql.ChannelsClient(reg_cfg)
        mysql_rep_client = oci.mysql.ReplicasClient(reg_cfg)
        mysql_wr_client = oci.mysql.WorkRequestsClient(reg_cfg)
        psql_client = oci.psql.PostgresqlClient(reg_cfg)
        nosql_client = oci.nosql.NosqlClient(reg_cfg)

        lookups = _build_net_lookups(vcn_client, compartments)
        sub_map = lookups["subnets"]
        vcn_map = lookups["vcns"]
        nsg_map = lookups["nsgs"]

        # ------------------------------------------------------------------
        # 1. Autonomous Databases (ATP, ADW, AJD, APEX)
        # ------------------------------------------------------------------
        for comp_id, comp_name in compartments.items():
            try:
                adbs = _safe_list_all(db_client.list_autonomous_databases, compartment_id=comp_id)
            except oci.exceptions.ServiceError:
                adbs = []

            for adb in adbs:
                sub_id = getattr(adb, "subnet_id", "") or ""
                sub_info = sub_map.get(sub_id, {})
                vcn_id = sub_info.get("vcn_id", "")
                nsg_ids = list(getattr(adb, "nsg_ids", None) or [])
                conn_str = getattr(adb, "connection_strings", None)
                all_conns = {}
                if conn_str:
                    all_conns = dict(getattr(conn_str, "all_connection_strings", None) or {})
                    if not all_conns:
                        if getattr(conn_str, "high", None):
                            all_conns["high"] = conn_str.high
                        if getattr(conn_str, "medium", None):
                            all_conns["medium"] = conn_str.medium
                        if getattr(conn_str, "low", None):
                            all_conns["low"] = conn_str.low

                cpu_pct = _fetch_oci_metric_latest(mon_client, comp_id, "oci_autonomous_database", "CpuUtilization", "resourceId", adb.id)
                sto_pct = _fetch_oci_metric_latest(mon_client, comp_id, "oci_autonomous_database", "StorageUtilization", "resourceId", adb.id)
                sess_val = _fetch_oci_metric_latest(mon_client, comp_id, "oci_autonomous_database", "Sessions", "resourceId", adb.id)

                compute_model = getattr(adb, "compute_model", None) or "OCPU"
                compute_cnt = getattr(adb, "compute_count", None) or getattr(adb, "cpu_core_count", None)
                sto_tb = getattr(adb, "data_storage_size_in_tbs", None)
                sto_gb = getattr(adb, "data_storage_size_in_gbs", None) or (sto_tb * 1024 if sto_tb else None)
                workload = str(getattr(adb, "db_workload", None) or "OLTP").upper()
                workload_label = {"OLTP": "Autonomous ATP", "DW": "Autonomous ADW", "AJD": "Autonomous JSON", "APEX": "Autonomous APEX"}.get(workload, f"Autonomous ({workload})")

                # Autonomous Backups
                adb_bkps = []
                try:
                    for bk in _safe_list_all(db_client.list_autonomous_database_backups, autonomous_database_id=adb.id):
                        b_item = {
                            "id": bk.id,
                            "display_name": getattr(bk, "display_name", "") or "Backup",
                            "db_name": adb.display_name or adb.db_name,
                            "db_id": adb.id,
                            "engine": workload_label,
                            "backup_type": getattr(bk, "type", "") or ("AUTOMATIC" if getattr(bk, "is_automatic", False) else "MANUAL"),
                            "is_automatic": bool(getattr(bk, "is_automatic", False)),
                            "lifecycle_state": getattr(bk, "lifecycle_state", "") or "-",
                            "size_gb": getattr(bk, "database_size_in_tbs", None) and round(float(bk.database_size_in_tbs) * 1024, 1),
                            "retention_days": getattr(bk, "retention_period_in_days", None),
                            "time_started": _serialize_dt(getattr(bk, "time_started", None)),
                            "time_ended": _serialize_dt(getattr(bk, "time_ended", None)),
                            "compartment_name": comp_name,
                            "region": region,
                            "tenancy_id": t_id,
                            "tenancy_name": t_name,
                        }
                        adb_bkps.append(b_item)
                        backups.append(b_item)
                except oci.exceptions.ServiceError:
                    pass

                databases.append({
                    "id": adb.id,
                    "display_name": adb.display_name or adb.db_name or "-",
                    "db_name": getattr(adb, "db_name", "") or "-",
                    "service_family": "Autonomous Database",
                    "engine": workload_label,
                    "engine_version": getattr(adb, "db_version", "") or "-",
                    "role": str(getattr(adb, "role", None) or ("Dedicated" if getattr(adb, "is_dedicated", False) else "Serverless")).title(),
                    "lifecycle_state": getattr(adb, "lifecycle_state", "") or "UNKNOWN",
                    "size_display": f"{compute_cnt or '-'} {compute_model} · {sto_tb or '-'} TB" if sto_tb else f"{compute_cnt or '-'} {compute_model} · {sto_gb or '-'} GB",
                    "compute_count": compute_cnt,
                    "compute_model": compute_model,
                    "storage_gb": sto_gb,
                    "auto_scaling": bool(getattr(adb, "is_auto_scaling_enabled", False)),
                    "storage_auto_scaling": bool(getattr(adb, "is_auto_scaling_for_storage_enabled", False)),
                    "cpu_percent": cpu_pct,
                    "storage_percent": sto_pct,
                    "active_sessions": int(sess_val) if sess_val is not None else None,
                    "endpoint": getattr(adb, "private_endpoint_ip", None) or getattr(adb, "private_endpoint", None) or "-",
                    "port": 1522 if getattr(adb, "is_mtls_connection_required", False) else 1521,
                    "connection_strings": all_conns,
                    "mtls_required": bool(getattr(adb, "is_mtls_connection_required", False)),
                    "whitelisted_ips": list(getattr(adb, "whitelisted_ips", None) or []),
                    "vcn_name": vcn_map.get(vcn_id, "-"),
                    "subnet_name": sub_info.get("name", "-") if sub_id else "Public / Shared",
                    "nsg_names": [nsg_map.get(nid, nid) for nid in nsg_ids],
                    "license_model": getattr(adb, "license_model", "") or "-",
                    "data_guard_enabled": bool(getattr(adb, "is_data_guard_enabled", False) or getattr(adb, "is_local_data_guard_enabled", False)),
                    "dataguard_details": {
                        "role": getattr(adb, "role", "") or "PRIMARY",
                        "peer_db_ids": list(getattr(adb, "peer_db_ids", None) or []),
                        "failed_recovery_sec": getattr(adb, "failed_data_recovery_in_seconds", None),
                    },
                    "maintenance_display": getattr(adb, "autonomous_maintenance_schedule_type", "") or "REGULAR",
                    "backups_count": len(adb_bkps),
                    "freeform_tags": dict(getattr(adb, "freeform_tags", None) or {}),
                    "defined_tags": dict(getattr(adb, "defined_tags", None) or {}),
                    "time_created": _serialize_dt(getattr(adb, "time_created", None)),
                    "compartment_id": comp_id,
                    "compartment_name": comp_name,
                    "region": region,
                    "availability_domain": region,
                    "tenancy_id": t_id,
                    "tenancy_name": t_name,
                    "is_ha": bool(getattr(adb, "is_data_guard_enabled", False)),
                    "child_nodes": [],
                })

        # ------------------------------------------------------------------
        # 2. Base Database Service (VM / Bare Metal DB Systems + Nodes + PDBs)
        # ------------------------------------------------------------------
        for comp_id, comp_name in compartments.items():
            try:
                db_systems = _safe_list_all(db_client.list_db_systems, compartment_id=comp_id)
            except oci.exceptions.ServiceError:
                db_systems = []

            for dbs in db_systems:
                sub_id = getattr(dbs, "subnet_id", "") or ""
                sub_info = sub_map.get(sub_id, {})
                vcn_id = sub_info.get("vcn_id", "")
                nsg_ids = list(getattr(dbs, "nsg_ids", None) or [])

                # DB Nodes
                nodes_list = []
                try:
                    for nd in _safe_list_all(db_client.list_db_nodes, compartment_id=comp_id, db_system_id=dbs.id):
                        nodes_list.append({
                            "id": nd.id,
                            "hostname": getattr(nd, "hostname", "") or "-",
                            "lifecycle_state": getattr(nd, "lifecycle_state", "") or "-",
                            "fault_domain": getattr(nd, "fault_domain", "") or "-",
                            "software_storage_gb": getattr(nd, "software_storage_size_in_gb", None),
                        })
                except oci.exceptions.ServiceError:
                    pass

                # DB Homes -> Databases -> PDBs, Data Guard & Backups
                db_names = []
                pdb_list = []
                dg_list = []
                dbs_backups_count = 0
                try:
                    homes = _safe_list_all(db_client.list_db_homes, compartment_id=comp_id, db_system_id=dbs.id)
                except oci.exceptions.ServiceError:
                    homes = []

                for home in homes:
                    try:
                        h_dbs = _safe_list_all(db_client.list_databases, compartment_id=comp_id, db_home_id=home.id)
                    except oci.exceptions.ServiceError:
                        h_dbs = []
                    for db_obj in h_dbs:
                        db_names.append(getattr(db_obj, "db_name", "") or "-")
                        try:
                            for pdb in _safe_list_all(db_client.list_pluggable_databases, database_id=db_obj.id):
                                pdb_list.append({
                                    "name": getattr(pdb, "pdb_name", "") or "-",
                                    "open_mode": getattr(pdb, "open_mode", "") or "-",
                                    "state": getattr(pdb, "lifecycle_state", "") or "-",
                                })
                        except oci.exceptions.ServiceError:
                            pass
                        try:
                            for dg in _safe_list_all(db_client.list_data_guard_associations, database_id=db_obj.id):
                                dg_list.append({
                                    "role": getattr(dg, "role", "") or "-",
                                    "protection_mode": getattr(dg, "protection_mode", "") or "-",
                                    "transport_type": getattr(dg, "transport_type", "") or "-",
                                    "apply_lag": getattr(dg, "apply_lag", "") or "-",
                                    "peer_role": getattr(dg, "peer_role", "") or "-",
                                    "state": getattr(dg, "lifecycle_state", "") or "-",
                                })
                        except oci.exceptions.ServiceError:
                            pass
                        try:
                            for bk in _safe_list_all(db_client.list_backups, database_id=db_obj.id):
                                dbs_backups_count += 1
                                backups.append({
                                    "id": bk.id,
                                    "display_name": getattr(bk, "display_name", "") or "DB Backup",
                                    "db_name": f"{dbs.display_name} / {db_obj.db_name}",
                                    "db_id": dbs.id,
                                    "engine": f"Oracle Base DB ({getattr(dbs, 'database_edition', '') or 'EE'})",
                                    "backup_type": getattr(bk, "type", "") or "-",
                                    "is_automatic": str(getattr(bk, "type", "")).upper() != "MANUAL",
                                    "lifecycle_state": getattr(bk, "lifecycle_state", "") or "-",
                                    "size_gb": getattr(bk, "database_size_in_gbs", None),
                                    "retention_days": None,
                                    "time_started": _serialize_dt(getattr(bk, "time_started", None)),
                                    "time_ended": _serialize_dt(getattr(bk, "time_ended", None)),
                                    "compartment_name": comp_name,
                                    "region": region,
                                    "tenancy_id": t_id,
                                    "tenancy_name": t_name,
                                })
                        except oci.exceptions.ServiceError:
                            pass

                # Available patches count
                patches_cnt = 0
                try:
                    patches_cnt = len(_safe_list_all(db_client.list_db_system_patches, db_system_id=dbs.id))
                except oci.exceptions.ServiceError:
                    pass

                cpu_pct = _fetch_oci_metric_latest(mon_client, comp_id, "oci_database", "CpuUtilization", "resourceId", dbs.id)
                sto_used = _fetch_oci_metric_latest(mon_client, comp_id, "oci_database", "StorageUsed", "resourceId", dbs.id)

                ncnt = getattr(dbs, "node_count", 1) or 1
                edition = str(getattr(dbs, "database_edition", "") or "ENTERPRISE_EDITION").replace("_", " ").title()
                databases.append({
                    "id": dbs.id,
                    "display_name": dbs.display_name or "-",
                    "db_name": ", ".join(db_names) if db_names else "-",
                    "service_family": "Base Database Service",
                    "engine": "Oracle Base DB",
                    "engine_version": getattr(dbs, "version", "") or edition,
                    "role": f"{ncnt}-Node RAC" if ncnt > 1 else "Single Node",
                    "lifecycle_state": getattr(dbs, "lifecycle_state", "") or "UNKNOWN",
                    "size_display": f"{getattr(dbs, 'shape', '-')} · {getattr(dbs, 'cpu_core_count', '-')} OCPU · {getattr(dbs, 'data_storage_size_in_gbs', '-')} GB",
                    "compute_count": getattr(dbs, "cpu_core_count", None),
                    "compute_model": "OCPU",
                    "storage_gb": getattr(dbs, "data_storage_size_in_gbs", None),
                    "auto_scaling": False,
                    "storage_auto_scaling": False,
                    "cpu_percent": cpu_pct,
                    "storage_percent": round(sto_used, 1) if sto_used is not None else None,
                    "active_sessions": None,
                    "endpoint": getattr(dbs, "scan_dns_name", None) or getattr(dbs, "hostname", None) or "-",
                    "port": getattr(dbs, "listener_port", None) or 1521,
                    "connection_strings": {},
                    "mtls_required": False,
                    "whitelisted_ips": [],
                    "vcn_name": vcn_map.get(vcn_id, "-"),
                    "subnet_name": sub_info.get("name", "-") if sub_id else "-",
                    "nsg_names": [nsg_map.get(nid, nid) for nid in nsg_ids],
                    "license_model": getattr(dbs, "license_model", "") or "-",
                    "data_guard_enabled": len(dg_list) > 0,
                    "dataguard_details": dg_list[0] if dg_list else None,
                    "pluggable_databases": pdb_list,
                    "maintenance_display": f"{patches_cnt} Patch(es)" if patches_cnt else "Up to date",
                    "backups_count": dbs_backups_count,
                    "freeform_tags": dict(getattr(dbs, "freeform_tags", None) or {}),
                    "defined_tags": dict(getattr(dbs, "defined_tags", None) or {}),
                    "time_created": _serialize_dt(getattr(dbs, "time_created", None)),
                    "compartment_id": comp_id,
                    "compartment_name": comp_name,
                    "region": region,
                    "availability_domain": getattr(dbs, "availability_domain", "") or region,
                    "tenancy_id": t_id,
                    "tenancy_name": t_name,
                    "is_ha": ncnt > 1 or len(dg_list) > 0,
                    "child_nodes": nodes_list,
                })

        # ------------------------------------------------------------------
        # 3. MySQL HeatWave (DB Systems, Backups & Channels)
        # ------------------------------------------------------------------
        for comp_id, comp_name in compartments.items():
            try:
                m_systems = _safe_list_all(mysql_client.list_db_systems, compartment_id=comp_id)
            except oci.exceptions.ServiceError:
                m_systems = []

            m_bkps_by_id: Dict[str, int] = {}
            try:
                for mb in _safe_list_all(mysql_bkp_client.list_backups, compartment_id=comp_id):
                    did = getattr(mb, "db_system_id", "") or ""
                    if did:
                        m_bkps_by_id[did] = m_bkps_by_id.get(did, 0) + 1
                    backups.append({
                        "id": mb.id,
                        "display_name": getattr(mb, "display_name", "") or "MySQL Backup",
                        "db_name": getattr(mb, "db_system_id", "-")[-12:],
                        "db_id": did,
                        "engine": "MySQL HeatWave",
                        "backup_type": getattr(mb, "backup_type", "") or "-",
                        "is_automatic": str(getattr(mb, "creation_type", "")).upper() == "AUTOMATIC",
                        "lifecycle_state": getattr(mb, "lifecycle_state", "") or "-",
                        "size_gb": getattr(mb, "data_storage_size_in_gbs", None),
                        "retention_days": getattr(mb, "retention_in_days", None),
                        "time_started": _serialize_dt(getattr(mb, "time_created", None)),
                        "time_ended": _serialize_dt(getattr(mb, "time_updated", None)),
                        "compartment_name": comp_name,
                        "region": region,
                        "tenancy_id": t_id,
                        "tenancy_name": t_name,
                    })
            except oci.exceptions.ServiceError:
                pass

            # MySQL Work Requests (per compartment, indexed by affected resource id)
            mysql_wrs_by_id: Dict[str, List[dict]] = {}
            try:
                for wr in _safe_list_all(mysql_wr_client.list_work_requests, compartment_id=comp_id):
                    wr_item = {
                        "id": wr.id,
                        "operation_type": getattr(wr, "operation_type", "") or "-",
                        "status": getattr(wr, "status", "") or "-",
                        "percent_complete": getattr(wr, "percent_complete", None),
                        "time_started": _serialize_dt(getattr(wr, "time_started", None)),
                        "time_finished": _serialize_dt(getattr(wr, "time_finished", None)),
                    }
                    for res in (getattr(wr, "resources", None) or []):
                        eid = getattr(res, "identifier", "") or ""
                        if eid:
                            mysql_wrs_by_id.setdefault(eid, []).append(wr_item)
            except Exception:
                pass

            # MySQL Channels
            mysql_chans_by_id: Dict[str, List[dict]] = {}
            try:
                for ch in _safe_list_all(mysql_chan_client.list_channels, compartment_id=comp_id):
                    tgt = getattr(ch, "target", None)
                    did = getattr(tgt, "db_system_id", "") or "" if tgt else ""
                    if did:
                        mysql_chans_by_id.setdefault(did, []).append({
                            "id": ch.id,
                            "display_name": getattr(ch, "display_name", "") or "-",
                            "lifecycle_state": getattr(ch, "lifecycle_state", "") or "-",
                            "is_enabled": bool(getattr(ch, "is_enabled", False)),
                        })
            except Exception:
                pass

            # MySQL Read Replicas
            mysql_reps_by_id: Dict[str, List[dict]] = {}
            try:
                for rp in _safe_list_all(mysql_rep_client.list_replicas, compartment_id=comp_id):
                    did = getattr(rp, "db_system_id", "") or ""
                    if did:
                        mysql_reps_by_id.setdefault(did, []).append({
                            "id": rp.id,
                            "display_name": getattr(rp, "display_name", "") or "-",
                            "lifecycle_state": getattr(rp, "lifecycle_state", "") or "-",
                            "ip_address": getattr(rp, "ip_address", "") or "-",
                            "port": getattr(rp, "port", None),
                            "availability_domain": getattr(rp, "availability_domain", "") or "-",
                            "shape_name": getattr(rp, "shape_name", "") or "-",
                        })
            except Exception:
                pass

            for ms in m_systems:
                full_ms = ms
                try:
                    full_ms = mysql_client.get_db_system(db_system_id=ms.id).data
                except oci.exceptions.ServiceError:
                    pass
                sub_id = getattr(full_ms, "subnet_id", "") or ""
                sub_info = sub_map.get(sub_id, {})
                vcn_id = sub_info.get("vcn_id", "")
                nsg_ids = list(getattr(full_ms, "nsg_ids", None) or [])
                eps_raw = getattr(full_ms, "endpoints", None) or []
                endpoints_list = [
                    {
                        "ip_address": getattr(ep, "ip_address", "") or "-",
                        "modes": list(getattr(ep, "modes", None) or []),
                        "status": getattr(ep, "status", "") or "-",
                        "resource_type": getattr(ep, "resource_type", "") or "-",
                        "port": getattr(ep, "port", None) or getattr(full_ms, "port", 3306),
                    }
                    for ep in eps_raw
                ]
                ep_ip = (endpoints_list[0]["ip_address"] if endpoints_list else None) or getattr(full_ms, "ip_address", None) or "-"
                hw = getattr(full_ms, "heat_wave_cluster", None)
                is_hw = bool(getattr(full_ms, "is_heat_wave_cluster_attached", False) or hw)
                is_ha = bool(getattr(full_ms, "is_highly_available", False))
                maint_obj = getattr(full_ms, "maintenance", None)
                bkp_pol = getattr(full_ms, "backup_policy", None)
                sec_conn = getattr(full_ms, "secure_connections", None)
                enc_det = getattr(full_ms, "encrypt_data", None)
                del_pol = getattr(full_ms, "deletion_policy", None)

                cpu_pct = _fetch_oci_metric_latest(mon_client, comp_id, "oci_mysql_database", "CPUUtilization", "resourceId", ms.id)
                mem_pct = _fetch_oci_metric_latest(mon_client, comp_id, "oci_mysql_database", "MemoryUtilization", "resourceId", ms.id)
                conns = _fetch_oci_metric_latest(mon_client, comp_id, "oci_mysql_database", "ActiveConnections", "resourceId", ms.id)
                sto_used = _fetch_oci_metric_latest(mon_client, comp_id, "oci_mysql_database", "StorageUsed", "resourceId", ms.id)
                stmts = _fetch_oci_metric_latest(mon_client, comp_id, "oci_mysql_database", "Statements", "resourceId", ms.id)

                databases.append({
                    "id": ms.id,
                    "display_name": getattr(full_ms, "display_name", "") or "-",
                    "db_name": getattr(full_ms, "display_name", "") or "-",
                    "description": getattr(full_ms, "description", "") or "",
                    "service_family": "MySQL HeatWave",
                    "engine": "MySQL HeatWave" if is_hw else "MySQL",
                    "engine_version": getattr(full_ms, "mysql_version", "") or "-",
                    "role": "HA (3-Node)" if is_ha else ("HeatWave" if is_hw else "Standalone"),
                    "lifecycle_state": getattr(full_ms, "lifecycle_state", "") or "UNKNOWN",
                    "size_display": f"{getattr(full_ms, 'shape_name', '-')} · {getattr(full_ms, 'data_storage_size_in_gbs', '-')} GB",
                    "shape_name": getattr(full_ms, "shape_name", "") or "-",
                    "fault_domain": getattr(full_ms, "fault_domain", "") or "-",
                    "compute_count": getattr(hw, "cluster_size", None) if hw else None,
                    "compute_model": "HeatWave Nodes" if is_hw else "MySQL Shape",
                    "storage_gb": getattr(full_ms, "data_storage_size_in_gbs", None),
                    "auto_scaling": False,
                    "storage_auto_scaling": bool(getattr(getattr(full_ms, "data_storage", None), "is_auto_expand_storage_enabled", False)),
                    "crash_recovery": getattr(full_ms, "crash_recovery", "") or "-",
                    "delete_protected": bool(getattr(del_pol, "is_delete_protected", False)) if del_pol else False,
                    "cpu_percent": cpu_pct,
                    "memory_percent": mem_pct,
                    "storage_percent": round(sto_used, 2) if sto_used is not None else None,
                    "active_sessions": int(conns) if conns is not None else None,
                    "statements_rate": stmts,
                    "endpoint": ep_ip,
                    "hostname_label": getattr(full_ms, "hostname_label", "") or "-",
                    "port": getattr(full_ms, "port", None) or 3306,
                    "endpoints": endpoints_list,
                    "connection_strings": {"mysql_port": str(getattr(full_ms, "port", 3306)), "mysql_x_port": str(getattr(full_ms, "port_x", 33060))},
                    "mtls_required": bool(sec_conn and getattr(sec_conn, "certificate_generation_type", "") == "BYOC"),
                    "certificate_type": getattr(sec_conn, "certificate_generation_type", "") if sec_conn else "-",
                    "encryption_key_type": getattr(enc_det, "key_generation_type", "") if enc_det else "SYSTEM",
                    "kms_key_id": getattr(enc_det, "kms_key_id", "") if enc_det else "",
                    "whitelisted_ips": [],
                    "vcn_name": vcn_map.get(vcn_id, "-"),
                    "subnet_name": sub_info.get("name", "-") if sub_id else "-",
                    "subnet_cidr": sub_info.get("cidr", "") if sub_id else "",
                    "nsg_names": [nsg_map.get(nid, nid) for nid in nsg_ids],
                    "license_model": "OCI Managed",
                    "data_guard_enabled": False,
                    "dataguard_details": None,
                    "maintenance_display": getattr(maint_obj, "window_start_time", "") if maint_obj else "Managed",
                    "backup_policy": {
                        "is_enabled": bool(getattr(bkp_pol, "is_enabled", False)) if bkp_pol else False,
                        "retention_days": getattr(bkp_pol, "retention_in_days", None) if bkp_pol else None,
                        "window_start": getattr(bkp_pol, "window_start_time", "") if bkp_pol else "-",
                    },
                    "read_replicas": mysql_reps_by_id.get(ms.id, []),
                    "channels": mysql_chans_by_id.get(ms.id, []),
                    "work_requests": mysql_wrs_by_id.get(ms.id, [])[:15],
                    "freeform_tags": dict(getattr(full_ms, "freeform_tags", None) or {}),
                    "defined_tags": dict(getattr(full_ms, "defined_tags", None) or {}),
                    "backups_count": m_bkps_by_id.get(ms.id, 0),
                    "time_created": _serialize_dt(getattr(full_ms, "time_created", None)),
                    "compartment_id": comp_id,
                    "compartment_name": comp_name,
                    "region": region,
                    "availability_domain": getattr(full_ms, "availability_domain", "") or region,
                    "tenancy_id": t_id,
                    "tenancy_name": t_name,
                    "is_ha": is_ha,
                    "child_nodes": [],
                })

        # ------------------------------------------------------------------
        # 4. OCI Database with PostgreSQL
        # ------------------------------------------------------------------
        for comp_id, comp_name in compartments.items():
            try:
                p_systems = _safe_list_all(psql_client.list_db_systems, compartment_id=comp_id)
            except oci.exceptions.ServiceError:
                p_systems = []

            p_bkps_by_id: Dict[str, int] = {}
            try:
                for pb in _safe_list_all(psql_client.list_backups, compartment_id=comp_id):
                    did = getattr(pb, "db_system_id", "") or ""
                    if did:
                        p_bkps_by_id[did] = p_bkps_by_id.get(did, 0) + 1
                    backups.append({
                        "id": pb.id,
                        "display_name": getattr(pb, "display_name", "") or "PostgreSQL Backup",
                        "db_name": did[-12:] if did else "-",
                        "db_id": did,
                        "engine": "OCI PostgreSQL",
                        "backup_type": getattr(pb, "source_type", "") or "SCHEDULED",
                        "is_automatic": str(getattr(pb, "source_type", "")).upper() != "MANUAL",
                        "lifecycle_state": getattr(pb, "lifecycle_state", "") or "-",
                        "size_gb": getattr(pb, "backup_size", None),
                        "retention_days": getattr(pb, "retention_period", None),
                        "time_started": _serialize_dt(getattr(pb, "time_created", None)),
                        "time_ended": _serialize_dt(getattr(pb, "time_updated", None)),
                        "compartment_name": comp_name,
                        "region": region,
                        "tenancy_id": t_id,
                        "tenancy_name": t_name,
                    })
            except oci.exceptions.ServiceError:
                pass

            for ps in p_systems:
                full_ps = ps
                try:
                    full_ps = psql_client.get_db_system(db_system_id=ps.id).data
                except oci.exceptions.ServiceError:
                    pass
                net_det = getattr(full_ps, "network_details", None)
                sub_id = getattr(net_det, "subnet_id", "") or "" if net_det else ""
                sub_info = sub_map.get(sub_id, {})
                vcn_id = sub_info.get("vcn_id", "")
                nsg_ids = list(getattr(net_det, "nsg_ids", None) or []) if net_det else []
                primary_ip = getattr(net_det, "primary_db_endpoint_private_ip", None) or "-" if net_det else "-"
                sto_det = getattr(full_ps, "storage_details", None)
                iops_val = getattr(sto_det, "iops", None) if sto_det else None
                insts = [
                    {
                        "id": getattr(pi, "id", ""),
                        "hostname": getattr(pi, "display_name", "") or "-",
                        "lifecycle_state": getattr(pi, "lifecycle_state", "") or "-",
                        "availability_domain": getattr(pi, "availability_domain", "") or "-",
                    }
                    for pi in (getattr(full_ps, "instances", None) or [])
                ]

                cpu_pct = _fetch_oci_metric_latest(mon_client, comp_id, "oci_postgresql", "CpuUtilization", "resourceId", ps.id)
                conns = _fetch_oci_metric_latest(mon_client, comp_id, "oci_postgresql", "ActiveConnections", "resourceId", ps.id)

                databases.append({
                    "id": ps.id,
                    "display_name": getattr(full_ps, "display_name", "") or "-",
                    "db_name": getattr(full_ps, "display_name", "") or "-",
                    "service_family": "OCI PostgreSQL",
                    "engine": "PostgreSQL",
                    "engine_version": getattr(full_ps, "db_version", "") or "-",
                    "role": f"{len(insts)} Instance(s)" if len(insts) > 1 else "Primary",
                    "lifecycle_state": getattr(full_ps, "lifecycle_state", "") or "UNKNOWN",
                    "size_display": f"{getattr(full_ps, 'shape', '-')} · {getattr(full_ps, 'instance_ocpu_count', '-')} OCPU · {getattr(full_ps, 'instance_memory_size_in_gbs', '-')} GB RAM",
                    "compute_count": getattr(full_ps, "instance_ocpu_count", None),
                    "compute_model": "OCPU",
                    "storage_gb": None,
                    "auto_scaling": False,
                    "storage_auto_scaling": True,
                    "cpu_percent": cpu_pct,
                    "storage_percent": None,
                    "active_sessions": int(conns) if conns is not None else None,
                    "endpoint": primary_ip,
                    "port": 5432,
                    "connection_strings": {"optimized_storage_iops": str(iops_val or "-")},
                    "mtls_required": False,
                    "whitelisted_ips": [],
                    "vcn_name": vcn_map.get(vcn_id, "-"),
                    "subnet_name": sub_info.get("name", "-") if sub_id else "-",
                    "nsg_names": [nsg_map.get(nid, nid) for nid in nsg_ids],
                    "license_model": "Open Source",
                    "data_guard_enabled": False,
                    "dataguard_details": None,
                    "maintenance_display": "Managed",
                    "backups_count": p_bkps_by_id.get(ps.id, 0),
                    "freeform_tags": dict(getattr(full_ps, "freeform_tags", None) or {}),
                    "defined_tags": dict(getattr(full_ps, "defined_tags", None) or {}),
                    "time_created": _serialize_dt(getattr(full_ps, "time_created", None)),
                    "compartment_id": comp_id,
                    "compartment_name": comp_name,
                    "region": region,
                    "availability_domain": region,
                    "tenancy_id": t_id,
                    "tenancy_name": t_name,
                    "is_ha": len(insts) > 1,
                    "child_nodes": insts,
                })

        # ------------------------------------------------------------------
        # 5. Exadata Cloud Service (ExaCS / ExaCC)
        # ------------------------------------------------------------------
        for comp_id, comp_name in compartments.items():
            # 5a. ExaCS Cloud Exadata Infrastructures
            try:
                exacs_infras = _safe_list_all(db_client.list_cloud_exadata_infrastructures, compartment_id=comp_id)
            except Exception:
                exacs_infras = []
            for exa in exacs_infras:
                mw = getattr(exa, "maintenance_window", None)
                databases.append({
                    "id": exa.id,
                    "display_name": getattr(exa, "display_name", "") or exa.id,
                    "db_name": getattr(exa, "display_name", "") or "-",
                    "service_family": "Exadata Cloud Service",
                    "engine": "ExaCS Infrastructure",
                    "engine_version": getattr(exa, "shape", "-") or "-",
                    "lifecycle_state": getattr(exa, "lifecycle_state", "-") or "-",
                    "shape": getattr(exa, "shape", "-") or "-",
                    "size_display": f"{getattr(exa, 'compute_count', '-') or '-'} Compute · {getattr(exa, 'storage_count', '-') or '-'} Storage · {getattr(exa, 'total_storage_size_in_gbs', '-') or '-'} GB",
                    "compute_count": getattr(exa, "activated_storage_count", None) or getattr(exa, "compute_count", None),
                    "compute_model": "Compute Nodes",
                    "storage_gb": getattr(exa, "total_storage_size_in_gbs", None),
                    "auto_scaling": False,
                    "storage_auto_scaling": False,
                    "cpu_percent": None,
                    "memory_percent": None,
                    "storage_percent": None,
                    "active_sessions": None,
                    "endpoint": "-",
                    "port": None,
                    "connection_strings": {
                        "compute_nodes": str(getattr(exa, "compute_count", "-") or "-"),
                        "storage_servers": str(getattr(exa, "storage_count", "-") or "-"),
                        "cpu_count": str(getattr(exa, "cpu_count", "-") or "-"),
                        "memory_gbs": str(getattr(exa, "memory_size_in_gbs", "-") or "-"),
                    },
                    "mtls_required": False,
                    "whitelisted_ips": [],
                    "vcn_name": "-",
                    "subnet_name": "-",
                    "nsg_names": [],
                    "license_model": "-",
                    "data_guard_enabled": False,
                    "dataguard_details": None,
                    "maintenance_display": getattr(mw, "preference", "Managed") if mw else "Managed",
                    "backups_count": 0,
                    "freeform_tags": dict(getattr(exa, "freeform_tags", None) or {}),
                    "defined_tags": dict(getattr(exa, "defined_tags", None) or {}),
                    "time_created": _serialize_dt(getattr(exa, "time_created", None)),
                    "compartment_id": comp_id,
                    "compartment_name": comp_name,
                    "region": region,
                    "availability_domain": getattr(exa, "availability_domain", region) or region,
                    "tenancy_id": t_id,
                    "tenancy_name": t_name,
                    "is_ha": True,
                    "child_nodes": [],
                })

            # 5b. ExaCS Cloud VM Clusters
            try:
                exacs_vmcs = _safe_list_all(db_client.list_cloud_vm_clusters, compartment_id=comp_id)
            except Exception:
                exacs_vmcs = []
            for vmc in exacs_vmcs:
                sub_id = getattr(vmc, "subnet_id", "") or ""
                sub_info = sub_map.get(sub_id, {})
                vcn_id = sub_info.get("vcn_id", "")
                nsg_ids = list(getattr(vmc, "nsg_ids", None) or [])
                nodes = []
                try:
                    for dn in _safe_list_all(db_client.list_db_nodes, compartment_id=comp_id, vm_cluster_id=vmc.id):
                        nodes.append({
                            "id": dn.id,
                            "hostname": getattr(dn, "hostname", "") or dn.id,
                            "lifecycle_state": getattr(dn, "lifecycle_state", "-") or "-",
                            "fault_domain": getattr(dn, "fault_domain", "-") or "-",
                            "software_storage_size_in_gb": getattr(dn, "software_storage_size_in_gb", None),
                        })
                except Exception:
                    pass
                sto_tb = getattr(vmc, "data_storage_size_in_tbs", None)
                databases.append({
                    "id": vmc.id,
                    "display_name": getattr(vmc, "display_name", "") or vmc.id,
                    "db_name": getattr(vmc, "cluster_name", "") or getattr(vmc, "display_name", "") or "-",
                    "service_family": "Exadata Cloud Service",
                    "engine": "ExaCS VM Cluster",
                    "engine_version": getattr(vmc, "gi_version", "-") or "-",
                    "lifecycle_state": getattr(vmc, "lifecycle_state", "-") or "-",
                    "shape": getattr(vmc, "shape", "-") or "-",
                    "size_display": f"{getattr(vmc, 'cpu_core_count', '-') or '-'} OCPU · {getattr(vmc, 'memory_size_in_gbs', '-') or '-'} GB RAM · {sto_tb or '-'} TB",
                    "compute_count": getattr(vmc, "cpu_core_count", None),
                    "compute_model": "OCPU",
                    "storage_gb": (sto_tb * 1024) if sto_tb else None,
                    "auto_scaling": False,
                    "storage_auto_scaling": False,
                    "cpu_percent": None,
                    "memory_percent": None,
                    "storage_percent": None,
                    "active_sessions": None,
                    "endpoint": getattr(vmc, "scan_dns_name", "-") or "-",
                    "port": getattr(vmc, "listener_port", 1521),
                    "connection_strings": {
                        "scan_dns": getattr(vmc, "scan_dns_name", "-") or "-",
                        "domain": getattr(vmc, "domain", "-") or "-",
                        "gi_version": getattr(vmc, "gi_version", "-") or "-",
                    },
                    "mtls_required": False,
                    "whitelisted_ips": [],
                    "vcn_name": vcn_map.get(vcn_id, "-"),
                    "subnet_name": sub_info.get("name", "-") if sub_id else "-",
                    "nsg_names": [nsg_map.get(nid, nid) for nid in nsg_ids],
                    "license_model": getattr(vmc, "license_model", "-") or "-",
                    "data_guard_enabled": False,
                    "dataguard_details": None,
                    "maintenance_display": "Managed",
                    "backups_count": 0,
                    "freeform_tags": dict(getattr(vmc, "freeform_tags", None) or {}),
                    "defined_tags": dict(getattr(vmc, "defined_tags", None) or {}),
                    "time_created": _serialize_dt(getattr(vmc, "time_created", None)),
                    "compartment_id": comp_id,
                    "compartment_name": comp_name,
                    "region": region,
                    "availability_domain": region,
                    "tenancy_id": t_id,
                    "tenancy_name": t_name,
                    "is_ha": len(nodes) > 1,
                    "child_nodes": nodes,
                })

            # 5c. ExaCC Infrastructures & VM Clusters
            try:
                exacc_infras = _safe_list_all(db_client.list_exadata_infrastructures, compartment_id=comp_id)
            except Exception:
                exacc_infras = []
            for exa in exacc_infras:
                databases.append({
                    "id": exa.id,
                    "display_name": getattr(exa, "display_name", "") or exa.id,
                    "db_name": getattr(exa, "display_name", "") or "-",
                    "service_family": "Exadata Cloud Service",
                    "engine": "ExaCC Infrastructure",
                    "engine_version": getattr(exa, "shape", "-") or "-",
                    "lifecycle_state": getattr(exa, "lifecycle_state", "-") or "-",
                    "shape": getattr(exa, "shape", "-") or "-",
                    "size_display": f"{getattr(exa, 'compute_count', '-') or '-'} Compute · {getattr(exa, 'storage_count', '-') or '-'} Storage · {getattr(exa, 'data_storage_size_in_tbs', '-') or '-'} TB",
                    "compute_count": getattr(exa, "compute_count", None),
                    "compute_model": "Compute Nodes",
                    "storage_gb": (getattr(exa, "data_storage_size_in_tbs", 0) or 0) * 1024 or None,
                    "auto_scaling": False,
                    "storage_auto_scaling": False,
                    "cpu_percent": None,
                    "memory_percent": None,
                    "storage_percent": None,
                    "active_sessions": None,
                    "endpoint": getattr(exa, "cloud_control_plane_server1", "-") or "-",
                    "port": None,
                    "connection_strings": {
                        "cloud_cp_1": getattr(exa, "cloud_control_plane_server1", "-") or "-",
                        "cloud_cp_2": getattr(exa, "cloud_control_plane_server2", "-") or "-",
                    },
                    "mtls_required": False,
                    "whitelisted_ips": [],
                    "vcn_name": "-",
                    "subnet_name": "-",
                    "nsg_names": [],
                    "license_model": "-",
                    "data_guard_enabled": False,
                    "dataguard_details": None,
                    "maintenance_display": "Managed",
                    "backups_count": 0,
                    "freeform_tags": dict(getattr(exa, "freeform_tags", None) or {}),
                    "defined_tags": dict(getattr(exa, "defined_tags", None) or {}),
                    "time_created": _serialize_dt(getattr(exa, "time_created", None)),
                    "compartment_id": comp_id,
                    "compartment_name": comp_name,
                    "region": region,
                    "availability_domain": region,
                    "tenancy_id": t_id,
                    "tenancy_name": t_name,
                    "is_ha": True,
                    "child_nodes": [],
                })

            try:
                exacc_vmcs = _safe_list_all(db_client.list_vm_clusters, compartment_id=comp_id)
            except Exception:
                exacc_vmcs = []
            for vmc in exacc_vmcs:
                sto_tb = getattr(vmc, "data_storage_size_in_tbs", None)
                databases.append({
                    "id": vmc.id,
                    "display_name": getattr(vmc, "display_name", "") or vmc.id,
                    "db_name": getattr(vmc, "display_name", "") or "-",
                    "service_family": "Exadata Cloud Service",
                    "engine": "ExaCC VM Cluster",
                    "engine_version": getattr(vmc, "gi_version", "-") or "-",
                    "lifecycle_state": getattr(vmc, "lifecycle_state", "-") or "-",
                    "shape": getattr(vmc, "shape", "-") or "-",
                    "size_display": f"{getattr(vmc, 'cpus_enabled', '-') or '-'} OCPU · {getattr(vmc, 'memory_size_in_gbs', '-') or '-'} GB RAM · {sto_tb or '-'} TB",
                    "compute_count": getattr(vmc, "cpus_enabled", None),
                    "compute_model": "OCPU",
                    "storage_gb": (sto_tb * 1024) if sto_tb else None,
                    "auto_scaling": False,
                    "storage_auto_scaling": False,
                    "cpu_percent": None,
                    "memory_percent": None,
                    "storage_percent": None,
                    "active_sessions": None,
                    "endpoint": "-",
                    "port": None,
                    "connection_strings": {"gi_version": getattr(vmc, "gi_version", "-") or "-"},
                    "mtls_required": False,
                    "whitelisted_ips": [],
                    "vcn_name": "-",
                    "subnet_name": "-",
                    "nsg_names": [],
                    "license_model": getattr(vmc, "license_model", "-") or "-",
                    "data_guard_enabled": False,
                    "dataguard_details": None,
                    "maintenance_display": "Managed",
                    "backups_count": 0,
                    "freeform_tags": dict(getattr(vmc, "freeform_tags", None) or {}),
                    "defined_tags": dict(getattr(vmc, "defined_tags", None) or {}),
                    "time_created": _serialize_dt(getattr(vmc, "time_created", None)),
                    "compartment_id": comp_id,
                    "compartment_name": comp_name,
                    "region": region,
                    "availability_domain": region,
                    "tenancy_id": t_id,
                    "tenancy_name": t_name,
                    "is_ha": True,
                    "child_nodes": [],
                })

            # --------------------------------------------------------------
            # 6. OCI NoSQL Database
            # --------------------------------------------------------------
            try:
                ns_res = nosql_client.list_tables(compartment_id=comp_id).data
                ns_items = getattr(ns_res, "items", None) or []
            except Exception:
                ns_items = []
            for nt_sum in ns_items:
                try:
                    nt = nosql_client.get_table(table_name_or_id=nt_sum.id).data
                except Exception:
                    nt = nt_sum
                tl = getattr(nt, "table_limits", None)
                cap_mode = getattr(tl, "capacity_mode", "PROVISIONED") if tl else "-"
                max_ru = getattr(tl, "max_read_units", None) if tl else None
                max_wu = getattr(tl, "max_write_units", None) if tl else None
                max_gb = getattr(tl, "max_storage_in_gbs", None) if tl else None
                indexes = []
                try:
                    idx_res = nosql_client.list_indexes(table_name_or_id=nt.id).data
                    for ix in (getattr(idx_res, "items", None) or []):
                        indexes.append({
                            "name": getattr(ix, "name", "-") or "-",
                            "lifecycle_state": getattr(ix, "lifecycle_state", "-") or "-",
                            "keys": [getattr(k, "column_name", "") for k in (getattr(ix, "keys", None) or [])],
                        })
                except Exception:
                    pass
                databases.append({
                    "id": nt.id,
                    "display_name": getattr(nt, "name", "") or nt.id,
                    "db_name": getattr(nt, "name", "") or "-",
                    "service_family": "NoSQL Database",
                    "engine": "OCI NoSQL",
                    "engine_version": str(cap_mode or "-"),
                    "lifecycle_state": getattr(nt, "lifecycle_state", "-") or "-",
                    "shape": str(cap_mode or "-"),
                    "size_display": f"{cap_mode} · {max_ru or 0} RCU · {max_wu or 0} WCU · {max_gb or 0} GB",
                    "compute_count": max_ru,
                    "compute_model": "Read Units",
                    "storage_gb": max_gb,
                    "auto_scaling": bool(getattr(nt, "is_auto_reclaimable", False)),
                    "storage_auto_scaling": False,
                    "cpu_percent": None,
                    "memory_percent": None,
                    "storage_percent": None,
                    "active_sessions": None,
                    "endpoint": f"nosql.{region}.oci.oraclecloud.com",
                    "port": 443,
                    "connection_strings": {
                        "capacity_mode": str(cap_mode or "-"),
                        "read_units": str(max_ru or 0),
                        "write_units": str(max_wu or 0),
                        "storage_gb": str(max_gb or 0),
                        "ddl": getattr(nt, "ddl_statement", "-") or "-",
                    },
                    "mtls_required": False,
                    "whitelisted_ips": [],
                    "vcn_name": "-",
                    "subnet_name": "-",
                    "nsg_names": [],
                    "license_model": "OCI Managed",
                    "data_guard_enabled": bool(getattr(nt, "is_multi_region", False)),
                    "dataguard_details": None,
                    "maintenance_display": "Managed",
                    "backups_count": 0,
                    "freeform_tags": dict(getattr(nt, "freeform_tags", None) or {}),
                    "defined_tags": dict(getattr(nt, "defined_tags", None) or {}),
                    "time_created": _serialize_dt(getattr(nt, "time_created", None)),
                    "compartment_id": comp_id,
                    "compartment_name": comp_name,
                    "region": region,
                    "availability_domain": region,
                    "tenancy_id": t_id,
                    "tenancy_name": t_name,
                    "is_ha": bool(getattr(nt, "is_multi_region", False)),
                    "child_nodes": indexes,
                })

    return {
        "regions": regions,
        "databases": databases,
        "backups": backups,
    }
