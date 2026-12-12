"""
AWS EBS Storage & Data Lifecycle Manager (DLM) Live Collector.

Strictly NO MOCK DATA. All inventory comes directly from AWS EC2 (Volumes, Snapshots)
and AWS Data Lifecycle Manager (dlm:GetLifecyclePolicies / GetLifecyclePolicy).
"""

from datetime import datetime, timezone
from typing import Any, Dict, List
import boto3
from botocore.exceptions import ClientError

from aws_collector import (
    BOTO_CONFIG,
    _build_boto_session,
    _extract_name_tag,
    _safe_paginate_ec2,
    _tags_to_dict,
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


def _sync_aws_storage_region(
    session: boto3.Session,
    account_id: str,
    account_db_id: str,
    account_label: str,
    region: str,
) -> Dict[str, List[Dict[str, Any]]]:
    """Collect live EBS Volumes, EBS Snapshots, and DLM Lifecycle Policies in one region."""
    ec2 = session.client("ec2", region_name=region, config=BOTO_CONFIG)
    warnings: List[str] = []

    # Map InstanceId -> Instance Display Name for volume attachments
    inst_names: Dict[str, str] = {}
    for res in _safe_paginate_ec2(ec2, "describe_instances", "Reservations", warnings):
        for inst in res.get("Instances", []) or []:
            iid = inst.get("InstanceId", "")
            if iid:
                inst_names[iid] = _extract_name_tag(inst.get("Tags"), iid)

    # 1. EBS Volumes (ec2:DescribeVolumes)
    raw_vols = _safe_paginate_ec2(ec2, "describe_volumes", "Volumes", warnings)
    volumes_out: List[Dict[str, Any]] = []
    for v in raw_vols:
        vid = v.get("VolumeId", "")
        atts = []
        for a in v.get("Attachments", []) or []:
            att_iid = a.get("InstanceId", "")
            atts.append({
                "instance_id": att_iid,
                "instance_name": inst_names.get(att_iid, att_iid) if att_iid else "-",
                "device": a.get("Device", "-"),
                "state": a.get("State", "-"),
                "attach_time": _iso_or_empty(a.get("AttachTime")),
                "delete_on_termination": bool(a.get("DeleteOnTermination", False)),
            })
        volumes_out.append({
            "id": vid,
            "volume_id": vid,
            "display_name": _extract_name_tag(v.get("Tags"), vid),
            "size_gb": v.get("Size"),
            "volume_type": v.get("VolumeType", "-"),
            "iops": v.get("Iops"),
            "throughput": v.get("Throughput"),
            "state": v.get("State", "-"),
            "availability_zone": v.get("AvailabilityZone", "-"),
            "encrypted": bool(v.get("Encrypted", False)),
            "kms_key_id": v.get("KmsKeyId", ""),
            "snapshot_id": v.get("SnapshotId") or "-",
            "multi_attach_enabled": bool(v.get("MultiAttachEnabled", False)),
            "fast_restored": bool(v.get("FastRestored", False)),
            "create_time": _iso_or_empty(v.get("CreateTime")),
            "attachments": atts,
            "tags": _tags_to_dict(v.get("Tags")),
            "region": region,
            "account_db_id": account_db_id,
            "account_id": account_id,
            "account_label": account_label,
        })

    # 2. EBS Snapshots owned by this account (ec2:DescribeSnapshots)
    raw_snaps = _safe_paginate_ec2(ec2, "describe_snapshots", "Snapshots", warnings, OwnerIds=["self"])
    snapshots_out: List[Dict[str, Any]] = []
    for s in raw_snaps:
        sid = s.get("SnapshotId", "")
        full_b = s.get("FullSnapshotSizeInBytes")
        snapshots_out.append({
            "id": sid,
            "snapshot_id": sid,
            "display_name": _extract_name_tag(s.get("Tags"), sid),
            "volume_id": s.get("VolumeId") or "-",
            "volume_size_gb": s.get("VolumeSize"),
            "full_snapshot_size_bytes": full_b,
            "state": s.get("State", "-"),
            "state_message": s.get("StateMessage") or "-",
            "progress": s.get("Progress") or "-",
            "start_time": _iso_or_empty(s.get("StartTime")),
            "encrypted": bool(s.get("Encrypted", False)),
            "kms_key_id": s.get("KmsKeyId") or "",
            "storage_tier": s.get("StorageTier") or "standard",
            "description": s.get("Description") or "-",
            "tags": _tags_to_dict(s.get("Tags")),
            "region": region,
            "account_db_id": account_db_id,
            "account_id": account_id,
            "account_label": account_label,
        })

    # 3. Amazon Data Lifecycle Manager (DLM) Policies (dlm:GetLifecyclePolicies + GetLifecyclePolicy)
    policies_out: List[Dict[str, Any]] = []
    try:
        dlm = session.client("dlm", region_name=region, config=BOTO_CONFIG)
        resp = dlm.get_lifecycle_policies()
        for summ in resp.get("Policies", []) or []:
            pid = summ.get("PolicyId", "")
            detail_pol: Dict[str, Any] = {}
            try:
                detail_pol = (dlm.get_lifecycle_policy(PolicyId=pid).get("Policy")) or {}
            except Exception:
                detail_pol = {}

            pdetails = detail_pol.get("PolicyDetails") or {}
            res_types = pdetails.get("ResourceTypes") or []
            tgt_tags = [
                f"{t.get('Key')}={t.get('Value')}"
                for t in (pdetails.get("TargetTags") or [])
                if t.get("Key")
            ]
            schedules_summary = []
            for sch in pdetails.get("Schedules", []) or []:
                cr = sch.get("CreateRule") or {}
                ret = sch.get("RetainRule") or {}
                interval = f"Every {cr.get('Interval')} {cr.get('IntervalUnit', '')}".strip() if cr.get("Interval") else (cr.get("CronExpression") or "-")
                retain = f"{ret.get('Count')} snapshots" if ret.get("Count") else (f"{ret.get('Interval')} {ret.get('IntervalUnit', '')}" if ret.get("Interval") else "-")
                schedules_summary.append(f"{sch.get('Name', 'Schedule')}: {interval} · Retain {retain}")

            policies_out.append({
                "id": pid,
                "policy_id": pid,
                "display_name": detail_pol.get("Description") or summ.get("Description") or pid,
                "state": detail_pol.get("State") or summ.get("State") or "-",
                "status_message": detail_pol.get("StatusMessage") or "-",
                "policy_type": detail_pol.get("PolicyType") or summ.get("PolicyType") or "-",
                "default_policy": bool(detail_pol.get("DefaultPolicy", summ.get("DefaultPolicy", False))),
                "resource_types": res_types,
                "target_tags": tgt_tags,
                "schedules_summary": schedules_summary,
                "execution_role_arn": detail_pol.get("ExecutionRoleArn") or "-",
                "date_created": _iso_or_empty(detail_pol.get("DateCreated")),
                "date_modified": _iso_or_empty(detail_pol.get("DateModified")),
                "tags": detail_pol.get("Tags") or summ.get("Tags") or {},
                "region": region,
                "account_db_id": account_db_id,
                "account_id": account_id,
                "account_label": account_label,
            })
    except ClientError as exc:
        code = (exc.response.get("Error") or {}).get("Code", "")
        if code not in ("AccessDeniedException", "AccessDenied", "UnauthorizedOperation"):
            warnings.append(f"dlm: {code}")
    except Exception:
        pass

    return {
        "volumes": volumes_out,
        "snapshots": snapshots_out,
        "lifecycle_policies": policies_out,
    }


def sync_aws_account_storage(account_cfg: Dict[str, Any]) -> Dict[str, Any]:
    """Sync live AWS EBS Storage & DLM Lifecycle policies across enabled regions."""
    cfg = normalize_aws_account_fields(account_cfg)
    base_region = cfg["region"]
    session = _build_boto_session(cfg, region_name=base_region)
    sts = session.client("sts", region_name=base_region, config=BOTO_CONFIG)
    ident = sts.get_caller_identity()
    account_id = ident.get("Account", cfg.get("account_id", ""))
    account_label = cfg.get("account_label") or cfg.get("account_name") or f"AWS-{account_id}"

    if cfg["sync_all_regions"]:
        try:
            ec2_base = session.client("ec2", region_name=base_region, config=BOTO_CONFIG)
            reg_resp = ec2_base.describe_regions(AllRegions=False)
            target_regions = sorted([r["RegionName"] for r in reg_resp.get("Regions", []) if r.get("RegionName")]) or cfg["regions"]
        except Exception:
            target_regions = cfg["regions"]
    else:
        target_regions = cfg["regions"]

    combined: Dict[str, List[Dict[str, Any]]] = {
        "volumes": [],
        "snapshots": [],
        "lifecycle_policies": [],
    }
    region_errors: List[str] = []

    for region in target_regions:
        try:
            reg_session = _build_boto_session(cfg, region_name=region)
            res = _sync_aws_storage_region(
                session=reg_session,
                account_id=account_id,
                account_db_id=cfg.get("id", account_id),
                account_label=account_label,
                region=region,
            )
            for k in combined:
                combined[k].extend(res[k])
        except Exception as exc:
            region_errors.append(f"{region}: {exc}")

    return {
        "account_id": account_id,
        "account_label": account_label,
        "regions_scanned": target_regions,
        "region_errors": region_errors,
        **combined,
    }
