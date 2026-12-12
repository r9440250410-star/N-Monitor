"""
AWS RDS & Aurora (including Aurora PostgreSQL) Collector.

Strictly NO MOCK DATA. All inventory and metrics come directly from AWS RDS, EC2, and CloudWatch APIs:
- rds: describe_db_clusters, describe_db_instances, describe_pending_maintenance_actions, describe_recommendations
- ec2: describe_vpcs (resolve VPC Name tags)
- cloudwatch: get_metric_data (AWS/RDS CPUUtilization, DatabaseConnections, FreeableMemory, ReadIOPS,
  WriteIOPS, FreeStorageSpace, plus Aurora PostgreSQL BufferCacheHitRatio, AuroraReplicaLag,
  CommitLatency, Deadlocks, ServerlessDatabaseCapacity)
"""

from datetime import datetime, timedelta, timezone
from typing import Any, Dict, List, Optional
import boto3
from botocore.exceptions import ClientError

from aws_collector import (
    BOTO_CONFIG,
    _build_boto_session,
    _extract_name_tag,
    _safe_paginate_ec2,
    normalize_aws_account_fields,
)


def _iso_or_empty(dt: Any) -> str:
    if dt is None:
        return ""
    if isinstance(dt, datetime):
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=timezone.utc)
        return dt.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    return str(dt)


def _rds_paginate(client: Any, op_name: str, result_key: str, warnings: List[str], **kwargs: Any) -> List[Dict[str, Any]]:
    try:
        out: List[Dict[str, Any]] = []
        paginator = client.get_paginator(op_name)
        for page in paginator.paginate(**kwargs):
            out.extend(page.get(result_key, []) or [])
        return out
    except ClientError as exc:
        code = (exc.response.get("Error") or {}).get("Code", "")
        if code not in ("InvalidParameterValue", "InvalidAction", "UnsupportedOperation", "AccessDenied", "AccessDeniedException", "UnauthorizedOperation"):
            warnings.append(f"{op_name}: {code or str(exc)}")
        elif code in ("AccessDenied", "AccessDeniedException", "UnauthorizedOperation"):
            warnings.append(f"{op_name}: {code}")
        return []
    except Exception:
        return []


def _fetch_rds_cloudwatch_metrics(
    session: boto3.Session,
    region: str,
    instance_ids: List[str],
    aurora_pg_ids: List[str],
) -> Dict[str, Dict[str, Any]]:
    """Query AWS/RDS CloudWatch metrics (Period 60s with 300s fallback; zero mock data)."""
    if not instance_ids:
        return {}
    metrics_by_id: Dict[str, Dict[str, Any]] = {}
    try:
        cw = session.client("cloudwatch", region_name=region, config=BOTO_CONFIG)
    except Exception:
        return {}

    end_time = datetime.now(timezone.utc)
    start_1m = end_time - timedelta(minutes=15)
    start_5m = end_time - timedelta(minutes=25)
    aurora_set = set(aurora_pg_ids)

    base_specs = [
        ("CPUUtilization", "Average", "cpu_percent"),
        ("DatabaseConnections", "Average", "db_connections"),
        ("FreeableMemory", "Average", "freeable_memory_bytes"),
        ("ReadIOPS", "Average", "read_iops"),
        ("WriteIOPS", "Average", "write_iops"),
        ("FreeStorageSpace", "Average", "free_storage_bytes"),
    ]
    aurora_specs = [
        ("BufferCacheHitRatio", "Average", "buffer_cache_hit_ratio"),
        ("AuroraReplicaLag", "Average", "aurora_replica_lag_ms"),
        ("CommitLatency", "Average", "commit_latency_ms"),
        ("Deadlocks", "Sum", "deadlocks"),
        ("ServerlessDatabaseCapacity", "Average", "serverless_acus"),
    ]

    def _run_batch(batch_ids: List[str], period_sec: int, st_time: datetime) -> None:
        queries: List[Dict[str, Any]] = []
        qmap: Dict[str, tuple] = {}
        for idx, db_id in enumerate(batch_ids):
            specs = list(base_specs) + (aurora_specs if db_id in aurora_set else [])
            for m_name, stat, fkey in specs:
                qid = f"rds_{period_sec}_{idx}_{fkey}"
                qmap[qid] = (db_id, fkey)
                queries.append({
                    "Id": qid,
                    "MetricStat": {
                        "Metric": {
                            "Namespace": "AWS/RDS",
                            "MetricName": m_name,
                            "Dimensions": [{"Name": "DBInstanceIdentifier", "Value": db_id}],
                        },
                        "Period": period_sec,
                        "Stat": stat,
                    },
                    "ReturnData": True,
                })
        for b_start in range(0, len(queries), 450):
            resp = cw.get_metric_data(
                MetricDataQueries=queries[b_start:b_start + 450],
                StartTime=st_time,
                EndTime=end_time,
                ScanBy="TimestampDescending",
            )
            now_iso = end_time.strftime("%Y-%m-%dT%H:%M:%SZ")
            for res in resp.get("MetricDataResults", []) or []:
                qid = res.get("Id", "")
                if qid not in qmap:
                    continue
                db_id, fkey = qmap[qid]
                vals = res.get("Values") or []
                if not vals:
                    continue
                entry = metrics_by_id.setdefault(db_id, {"metrics_updated_at": now_iso})
                if fkey not in entry:
                    val = float(vals[0])
                    if fkey == "freeable_memory_bytes":
                        entry["freeable_memory_mb"] = round(val / (1024 * 1024), 1)
                    elif fkey == "free_storage_bytes":
                        entry["free_storage_gb"] = round(val / (1024 * 1024 * 1024), 2)
                    elif fkey == "db_connections":
                        entry["db_connections"] = int(round(val))
                    else:
                        entry[fkey] = round(val, 2)

    try:
        _run_batch(instance_ids, 60, start_1m)
        missing = [db_id for db_id in instance_ids if "cpu_percent" not in metrics_by_id.get(db_id, {})]
        if missing:
            _run_batch(missing, 300, start_5m)
    except ClientError:
        pass
    except Exception:
        pass

    return metrics_by_id


def _collect_rds_region(
    session: boto3.Session,
    region: str,
    account_id: str,
    account_label: str,
) -> Dict[str, Any]:
    warnings: List[str] = []
    rds = session.client("rds", region_name=region, config=BOTO_CONFIG)
    ec2 = session.client("ec2", region_name=region, config=BOTO_CONFIG)

    vpcs = _safe_paginate_ec2(ec2, "describe_vpcs", "Vpcs", warnings)
    vpc_names: Dict[str, str] = {
        v.get("VpcId", ""): (_extract_name_tag(v.get("Tags")) or v.get("VpcId", ""))
        for v in vpcs if v.get("VpcId")
    }
    sgs_raw = _safe_paginate_ec2(ec2, "describe_security_groups", "SecurityGroups", warnings)
    sg_names: Dict[str, str] = {
        sg.get("GroupId", ""): (sg.get("GroupName") or sg.get("GroupId", ""))
        for sg in sgs_raw if sg.get("GroupId")
    }
    sg_vpcs: Dict[str, str] = {
        sg.get("GroupId", ""): str(sg.get("VpcId") or "")
        for sg in sgs_raw if sg.get("GroupId") and sg.get("VpcId")
    }

    raw_clusters = _rds_paginate(rds, "describe_db_clusters", "DBClusters", warnings)
    raw_instances = _rds_paginate(rds, "describe_db_instances", "DBInstances", warnings)
    raw_maint = _rds_paginate(rds, "describe_pending_maintenance_actions", "PendingMaintenanceActions", warnings)
    raw_sub_grps = _rds_paginate(rds, "describe_db_subnet_groups", "DBSubnetGroups", warnings)
    sub_grp_map: Dict[str, Dict[str, Any]] = {}
    for sg_obj in raw_sub_grps:
        sgn = str(sg_obj.get("DBSubnetGroupName") or "")
        if not sgn:
            continue
        vid = str(sg_obj.get("VpcId") or "")
        sub_grp_map[sgn] = {
            "vpc_id": vid,
            "vpc_name": vpc_names.get(vid, vid) if vid else "",
            "subnets": [
                {
                    "subnet_id": s.get("SubnetIdentifier", ""),
                    "az": (s.get("SubnetAvailabilityZone") or {}).get("Name", ""),
                    "status": s.get("SubnetStatus", ""),
                }
                for s in (sg_obj.get("Subnets") or [])
            ],
        }

    # AWS RDS Recommendations (best-effort if supported by region/IAM; never fabricated)
    recs_by_arn: Dict[str, List[Dict[str, Any]]] = {}
    if hasattr(rds, "describe_recommendations"):
        try:
            raw_recs = _rds_paginate(rds, "describe_recommendations", "Recommendations", warnings)
            for rec in raw_recs:
                rarn = str(rec.get("ResourceArn") or "")
                if rarn:
                    recs_by_arn.setdefault(rarn, []).append({
                        "recommendation_id": rec.get("RecommendationId", ""),
                        "type": rec.get("TypeName") or rec.get("TypeDetection") or "",
                        "severity": rec.get("Severity", ""),
                        "status": rec.get("Status", ""),
                        "description": rec.get("Description", ""),
                        "impact": rec.get("Impact", ""),
                    })
        except Exception:
            pass

    maint_by_arn: Dict[str, List[Dict[str, Any]]] = {}
    for m in raw_maint:
        rarn = str(m.get("ResourceIdentifier") or "")
        details = []
        for act in (m.get("PendingMaintenanceActionDetails") or []):
            details.append({
                "action": act.get("Action", ""),
                "description": act.get("Description", ""),
                "opt_in_status": act.get("OptInStatus", ""),
                "auto_applied_after": _iso_or_empty(act.get("AutoAppliedAfterDate")),
                "forced_apply_date": _iso_or_empty(act.get("ForcedApplyDate")),
                "current_apply_date": _iso_or_empty(act.get("CurrentApplyDate")),
            })
        if rarn and details:
            maint_by_arn[rarn] = details

    # Map Aurora cluster membership for Writer/Reader role detection
    cluster_by_id: Dict[str, Dict[str, Any]] = {}
    writer_map: Dict[str, bool] = {}
    tier_map: Dict[str, Optional[int]] = {}
    clusters_out: List[Dict[str, Any]] = []

    for c in raw_clusters:
        cid = str(c.get("DBClusterIdentifier") or "")
        if not cid:
            continue
        carn = str(c.get("DBClusterArn") or "")
        members = []
        for m in (c.get("DBClusterMembers") or []):
            mid = str(m.get("DBInstanceIdentifier") or "")
            is_w = bool(m.get("IsClusterWriter", False))
            tier = m.get("PromotionTier")
            if mid:
                writer_map[mid] = is_w
                tier_map[mid] = tier
            members.append({
                "db_identifier": mid,
                "role": "Writer" if is_w else "Reader",
                "is_writer": is_w,
                "promotion_tier": tier,
                "parameter_group_status": m.get("DBClusterParameterGroupStatus", ""),
            })
        sv2 = c.get("ServerlessV2ScalingConfiguration") or {}
        c_maint = maint_by_arn.get(carn, [])
        c_recs = recs_by_arn.get(carn, [])
        c_sg_name = str(c.get("DBSubnetGroup") or "")
        c_sg_info = sub_grp_map.get(c_sg_name, {})
        c_sg_vpc = next((sg_vpcs.get(sg.get("VpcSecurityGroupId", ""), "") for sg in (c.get("VpcSecurityGroups") or []) if sg_vpcs.get(sg.get("VpcSecurityGroupId", ""))), "")
        c_vpc_id = str(c_sg_info.get("vpc_id") or c_sg_vpc or "")
        c_vpc_name = vpc_names.get(c_vpc_id, c_vpc_id) if c_vpc_id else ""
        c_obj = {
            "id": cid,
            "db_cluster_identifier": cid,
            "display_name": cid,
            "arn": carn,
            "account_id": account_id,
            "account_label": account_label,
            "region": region,
            "status": str(c.get("Status") or "unknown"),
            "engine": str(c.get("Engine") or ""),
            "engine_version": str(c.get("EngineVersion") or ""),
            "engine_mode": str(c.get("EngineMode") or "provisioned"),
            "endpoint": str(c.get("Endpoint") or ""),
            "reader_endpoint": str(c.get("ReaderEndpoint") or ""),
            "port": c.get("Port"),
            "database_name": str(c.get("DatabaseName") or ""),
            "master_username": str(c.get("MasterUsername") or ""),
            "availability_zones": c.get("AvailabilityZones") or [],
            "multi_az": bool(c.get("MultiAZ", False)) or len(c.get("AvailabilityZones") or []) > 1,
            "db_subnet_group": c_sg_name,
            "vpc_id": c_vpc_id,
            "vpc_name": c_vpc_name,
            "subnets": c_sg_info.get("subnets", []),
            "security_groups": [
                {
                    "id": sg.get("VpcSecurityGroupId", ""),
                    "name": sg_names.get(sg.get("VpcSecurityGroupId", ""), sg.get("VpcSecurityGroupId", "")),
                    "status": sg.get("Status", ""),
                }
                for sg in (c.get("VpcSecurityGroups") or [])
            ],
            "cluster_members": members,
            "members_count": len(members),
            "storage_encrypted": bool(c.get("StorageEncrypted", False)),
            "kms_key_id": str(c.get("KmsKeyId") or ""),
            "backup_retention_period": c.get("BackupRetentionPeriod"),
            "preferred_backup_window": str(c.get("PreferredBackupWindow") or ""),
            "preferred_maintenance_window": str(c.get("PreferredMaintenanceWindow") or ""),
            "latest_restorable_time": _iso_or_empty(c.get("LatestRestorableTime")),
            "deletion_protection": bool(c.get("DeletionProtection", False)),
            "iam_auth_enabled": bool(c.get("IAMDatabaseAuthenticationEnabled", False)),
            "backtrack_window": c.get("BacktrackWindow"),
            "activity_stream_status": str(c.get("ActivityStreamStatus") or ""),
            "db_cluster_parameter_group": str(c.get("DBClusterParameterGroup") or ""),
            "serverless_v2_scaling": {
                "min_capacity": sv2.get("MinCapacity"),
                "max_capacity": sv2.get("MaxCapacity"),
            } if sv2 else None,
            "pending_maintenance": c_maint,
            "recommendations": c_recs,
            "cluster_create_time": _iso_or_empty(c.get("ClusterCreateTime")),
            "tags": {t.get("Key", ""): t.get("Value", "") for t in (c.get("TagList") or []) if t.get("Key")},
        }
        cluster_by_id[cid] = c_obj
        clusters_out.append(c_obj)

    all_db_ids = [str(i.get("DBInstanceIdentifier") or "") for i in raw_instances if i.get("DBInstanceIdentifier")]
    aurora_pg_ids = [
        str(i.get("DBInstanceIdentifier") or "")
        for i in raw_instances
        if i.get("DBInstanceIdentifier") and "aurora-postgresql" in str(i.get("Engine") or "").lower()
    ]
    cw_metrics = _fetch_rds_cloudwatch_metrics(session, region, all_db_ids, aurora_pg_ids)

    instances_out: List[Dict[str, Any]] = []
    for db in raw_instances:
        db_id = str(db.get("DBInstanceIdentifier") or "")
        if not db_id:
            continue
        arn = str(db.get("DBInstanceArn") or "")
        cluster_id = str(db.get("DBClusterIdentifier") or "")
        cl_obj = cluster_by_id.get(cluster_id)
        engine = str(db.get("Engine") or "")
        multi_az = bool(db.get("MultiAZ", False))
        replica_src = str(db.get("ReadReplicaSourceDBInstanceIdentifier") or "")

        if cluster_id:
            is_writer = writer_map.get(db_id)
            role = "Writer instance" if is_writer else ("Reader instance" if is_writer is False else "Cluster member")
        elif replica_src:
            role = "Read replica"
        elif multi_az:
            role = "Primary (Multi-AZ)"
        else:
            role = "Instance"

        sub_grp = db.get("DBSubnetGroup") or {}
        sub_grp_name = str(sub_grp.get("DBSubnetGroupName") or (cl_obj.get("db_subnet_group", "") if cl_obj else ""))
        sg_fallback = sub_grp_map.get(sub_grp_name, {})
        db_sg_vpc = next((sg_vpcs.get(sg.get("VpcSecurityGroupId", ""), "") for sg in (db.get("VpcSecurityGroups") or []) if sg_vpcs.get(sg.get("VpcSecurityGroupId", ""))), "")
        vpc_id = str(sub_grp.get("VpcId") or sg_fallback.get("vpc_id") or db_sg_vpc or (cl_obj.get("vpc_id", "") if cl_obj else ""))
        vpc_name = vpc_names.get(vpc_id, vpc_id) if vpc_id else ""
        if cl_obj and not cl_obj.get("vpc_id") and vpc_id:
            cl_obj["vpc_id"] = vpc_id
            cl_obj["vpc_name"] = vpc_name
        raw_db_subnets = [
            {
                "subnet_id": s.get("SubnetIdentifier", ""),
                "az": (s.get("SubnetAvailabilityZone") or {}).get("Name", ""),
                "status": s.get("SubnetStatus", ""),
            }
            for s in (sub_grp.get("Subnets") or [])
        ] or list(sg_fallback.get("subnets") or (cl_obj.get("subnets", []) if cl_obj else []))
        raw_db_sgs = [
            {
                "id": sg.get("VpcSecurityGroupId", ""),
                "name": sg_names.get(sg.get("VpcSecurityGroupId", ""), sg.get("VpcSecurityGroupId", "")),
                "status": sg.get("Status", ""),
            }
            for sg in (db.get("VpcSecurityGroups") or [])
        ] or list(cl_obj.get("security_groups", []) if cl_obj else [])

        ep = db.get("Endpoint") or {}
        az = str(db.get("AvailabilityZone") or "")
        sec_az = str(db.get("SecondaryAvailabilityZone") or "")
        region_az = f"{region} ({az})" if az else region
        if sec_az:
            region_az += f" / Standby: {sec_az}"

        db_class = str(db.get("DBInstanceClass") or "")
        alloc_gb = db.get("AllocatedStorage")
        storage_type = str(db.get("StorageType") or "")
        if "aurora" in engine.lower():
            if db_class == "db.serverless" and cl_obj and cl_obj.get("serverless_v2_scaling"):
                sv2 = cl_obj["serverless_v2_scaling"]
                size_display = f"Serverless v2 ({sv2.get('min_capacity', '-')}–{sv2.get('max_capacity', '-')} ACU)"
            else:
                size_display = f"{db_class} · Aurora Storage"
        else:
            size_display = f"{db_class} · {alloc_gb} GiB {storage_type}".strip()

        pend_vals = db.get("PendingModifiedValues") or {}
        maint_items = list(maint_by_arn.get(arn, []))
        if cl_obj and cl_obj.get("pending_maintenance"):
            for cm in cl_obj["pending_maintenance"]:
                if cm not in maint_items:
                    maint_items.append(cm)

        if maint_items:
            maint_display = ", ".join(m.get("action") or "Pending" for m in maint_items)
        elif pend_vals:
            maint_display = "Pending modified values"
        else:
            maint_display = "None"

        rec_items = list(recs_by_arn.get(arn, []))
        if cl_obj and cl_obj.get("recommendations"):
            for cr in cl_obj["recommendations"]:
                if cr not in rec_items:
                    rec_items.append(cr)

        cw = cw_metrics.get(db_id, {})
        cluster_multi_az = bool(multi_az or (cl_obj and cl_obj.get("multi_az")))

        instances_out.append({
            "id": db_id,
            "db_identifier": db_id,
            "display_name": db_id,
            "arn": arn,
            "account_id": account_id,
            "account_label": account_label,
            "region": region,
            "availability_zone": az,
            "secondary_availability_zone": sec_az,
            "region_az": region_az,
            "status": str(db.get("DBInstanceStatus") or "unknown"),
            "role": role,
            "promotion_tier": tier_map.get(db_id),
            "engine": engine,
            "engine_version": str(db.get("EngineVersion") or ""),
            "db_instance_class": db_class,
            "allocated_storage_gb": alloc_gb,
            "storage_type": storage_type,
            "iops": db.get("Iops"),
            "size_display": size_display,
            "recommendations": rec_items,
            "recommendations_count": len(rec_items),
            "cpu_percent": cw.get("cpu_percent"),
            "db_connections": cw.get("db_connections"),
            "current_activity": cw.get("db_connections"),
            "freeable_memory_mb": cw.get("freeable_memory_mb"),
            "read_iops": cw.get("read_iops"),
            "write_iops": cw.get("write_iops"),
            "free_storage_gb": cw.get("free_storage_gb"),
            "buffer_cache_hit_ratio": cw.get("buffer_cache_hit_ratio"),
            "aurora_replica_lag_ms": cw.get("aurora_replica_lag_ms"),
            "commit_latency_ms": cw.get("commit_latency_ms"),
            "deadlocks": cw.get("deadlocks"),
            "serverless_acus": cw.get("serverless_acus"),
            "metrics_updated_at": cw.get("metrics_updated_at"),
            "maintenance_display": maint_display,
            "pending_maintenance": maint_items,
            "pending_modified_values": pend_vals,
            "vpc_id": vpc_id,
            "vpc_name": vpc_name,
            "multi_az": cluster_multi_az,
            "endpoint": str(ep.get("Address") or ""),
            "port": ep.get("Port"),
            "reader_endpoint": cl_obj.get("reader_endpoint", "") if cl_obj else "",
            "writer_endpoint": cl_obj.get("endpoint", "") if cl_obj else "",
            "cluster_id": cluster_id,
            "cluster_status": cl_obj.get("status", "") if cl_obj else "",
            "cluster_members": cl_obj.get("cluster_members", []) if cl_obj else [],
            "serverless_v2_scaling": cl_obj.get("serverless_v2_scaling") if cl_obj else None,
            "db_subnet_group": sub_grp_name,
            "subnets": raw_db_subnets,
            "security_groups": raw_db_sgs,
            "publicly_accessible": bool(db.get("PubliclyAccessible", False)),
            "storage_encrypted": bool(db.get("StorageEncrypted", False)),
            "kms_key_id": str(db.get("KmsKeyId") or ""),
            "ca_certificate_id": str(db.get("CACertificateIdentifier") or ""),
            "backup_retention_period": db.get("BackupRetentionPeriod"),
            "preferred_backup_window": str(db.get("PreferredBackupWindow") or ""),
            "preferred_maintenance_window": str(db.get("PreferredMaintenanceWindow") or ""),
            "latest_restorable_time": _iso_or_empty(db.get("LatestRestorableTime")),
            "deletion_protection": bool(db.get("DeletionProtection", False)),
            "iam_auth_enabled": bool(db.get("IAMDatabaseAuthenticationEnabled", False)),
            "performance_insights_enabled": bool(db.get("PerformanceInsightsEnabled", False)),
            "monitoring_interval": db.get("MonitoringInterval"),
            "parameter_groups": [
                {"name": pg.get("DBParameterGroupName", ""), "status": pg.get("ParameterApplyStatus", "")}
                for pg in (db.get("DBParameterGroups") or [])
            ],
            "read_replica_source": replica_src,
            "read_replicas": db.get("ReadReplicaDBInstanceIdentifiers") or [],
            "instance_create_time": _iso_or_empty(db.get("InstanceCreateTime")),
            "tags": {t.get("Key", ""): t.get("Value", "") for t in (db.get("TagList") or []) if t.get("Key")},
        })

    # Collect real DB Cluster Snapshots (Aurora) and DB Instance Snapshots (RDS)
    raw_cl_snaps = _rds_paginate(
        rds, "describe_db_cluster_snapshots", "DBClusterSnapshots", warnings,
        IncludeShared=False, IncludePublic=False,
    )
    cluster_snaps_out: List[Dict[str, Any]] = []
    for cs in raw_cl_snaps:
        csid = str(cs.get("DBClusterSnapshotIdentifier") or "")
        if not csid:
            continue
        svpc = str(cs.get("VpcId") or "")
        azs = cs.get("AvailabilityZones") or []
        cluster_snaps_out.append({
            "id": csid,
            "snapshot_identifier": csid,
            "display_name": csid,
            "snapshot_kind": "Cluster Snapshot",
            "source_identifier": str(cs.get("DBClusterIdentifier") or ""),
            "arn": str(cs.get("DBClusterSnapshotArn") or ""),
            "account_id": account_id,
            "account_label": account_label,
            "region": region,
            "availability_zone": ", ".join(azs) if azs else region,
            "snapshot_type": str(cs.get("SnapshotType") or ""),
            "status": str(cs.get("Status") or ""),
            "percent_progress": cs.get("PercentProgress"),
            "engine": str(cs.get("Engine") or ""),
            "engine_version": str(cs.get("EngineVersion") or ""),
            "allocated_storage_gb": cs.get("AllocatedStorage"),
            "storage_type": str(cs.get("StorageType") or "aurora"),
            "encrypted": bool(cs.get("StorageEncrypted", False)),
            "kms_key_id": str(cs.get("KmsKeyId") or ""),
            "vpc_id": svpc,
            "vpc_name": vpc_names.get(svpc, svpc) if svpc else "",
            "port": cs.get("Port"),
            "master_username": str(cs.get("MasterUsername") or ""),
            "iam_auth_enabled": bool(cs.get("IAMDatabaseAuthenticationEnabled", False)),
            "source_snapshot_arn": str(cs.get("SourceDBClusterSnapshotArn") or ""),
            "snapshot_create_time": _iso_or_empty(cs.get("SnapshotCreateTime")),
            "cluster_create_time": _iso_or_empty(cs.get("ClusterCreateTime")),
            "tags": {t.get("Key", ""): t.get("Value", "") for t in (cs.get("TagList") or []) if t.get("Key")},
        })

    raw_db_snaps = _rds_paginate(
        rds, "describe_db_snapshots", "DBSnapshots", warnings,
        IncludeShared=False, IncludePublic=False,
    )
    db_snaps_out: List[Dict[str, Any]] = []
    for ds in raw_db_snaps:
        dsid = str(ds.get("DBSnapshotIdentifier") or "")
        if not dsid:
            continue
        svpc = str(ds.get("VpcId") or "")
        db_snaps_out.append({
            "id": dsid,
            "snapshot_identifier": dsid,
            "display_name": dsid,
            "snapshot_kind": "DB Instance Snapshot",
            "source_identifier": str(ds.get("DBInstanceIdentifier") or ""),
            "arn": str(ds.get("DBSnapshotArn") or ""),
            "account_id": account_id,
            "account_label": account_label,
            "region": region,
            "availability_zone": str(ds.get("AvailabilityZone") or region),
            "snapshot_type": str(ds.get("SnapshotType") or ""),
            "status": str(ds.get("Status") or ""),
            "percent_progress": ds.get("PercentProgress"),
            "engine": str(ds.get("Engine") or ""),
            "engine_version": str(ds.get("EngineVersion") or ""),
            "allocated_storage_gb": ds.get("AllocatedStorage"),
            "storage_type": str(ds.get("StorageType") or ""),
            "iops": ds.get("Iops"),
            "encrypted": bool(ds.get("Encrypted", False)),
            "kms_key_id": str(ds.get("KmsKeyId") or ""),
            "vpc_id": svpc,
            "vpc_name": vpc_names.get(svpc, svpc) if svpc else "",
            "port": ds.get("Port"),
            "master_username": str(ds.get("MasterUsername") or ""),
            "iam_auth_enabled": bool(ds.get("IAMDatabaseAuthenticationEnabled", False)),
            "source_snapshot_arn": str(ds.get("SourceDBSnapshotArn") or ""),
            "snapshot_create_time": _iso_or_empty(ds.get("SnapshotCreateTime")),
            "instance_create_time": _iso_or_empty(ds.get("InstanceCreateTime")),
            "tags": {t.get("Key", ""): t.get("Value", "") for t in (ds.get("TagList") or []) if t.get("Key")},
        })

    return {
        "db_clusters": clusters_out,
        "db_instances": instances_out,
        "db_cluster_snapshots": cluster_snaps_out,
        "db_snapshots": db_snaps_out,
        "warnings": warnings,
    }


def sync_aws_account_databases(account: Dict[str, Any]) -> Dict[str, Any]:
    """Sync RDS & Aurora databases across configured region(s) for one AWS account."""
    cfg = normalize_aws_account_fields(account)
    session = _build_boto_session(cfg)
    acct_id = cfg.get("account_id") or cfg["id"]
    acct_label = cfg["account_label"]

    regions = list(cfg["regions"]) or [cfg["region"]]
    if cfg["sync_all_regions"]:
        try:
            ec2 = session.client("ec2", region_name=cfg["region"], config=BOTO_CONFIG)
            reg_resp = ec2.describe_regions(AllRegions=False)
            regions = sorted({r["RegionName"] for r in (reg_resp.get("Regions") or []) if r.get("RegionName")}) or regions
        except Exception:
            pass

    all_clusters: List[Dict[str, Any]] = []
    all_instances: List[Dict[str, Any]] = []
    all_cl_snaps: List[Dict[str, Any]] = []
    all_db_snaps: List[Dict[str, Any]] = []
    warnings: List[str] = []
    scanned: List[str] = []

    for reg in regions:
        try:
            res = _collect_rds_region(session, reg, acct_id, acct_label)
            all_clusters.extend(res["db_clusters"])
            all_instances.extend(res["db_instances"])
            all_cl_snaps.extend(res.get("db_cluster_snapshots") or [])
            all_db_snaps.extend(res.get("db_snapshots") or [])
            warnings.extend(f"{reg}: {w}" for w in res["warnings"])
            scanned.append(reg)
        except Exception as exc:
            warnings.append(f"{reg}: {exc}")

    return {
        "account_id": acct_id,
        "account_name": acct_label,
        "regions_scanned": scanned,
        "db_clusters": all_clusters,
        "db_instances": all_instances,
        "db_cluster_snapshots": all_cl_snaps,
        "db_snapshots": all_db_snaps,
        "warnings": warnings,
    }
