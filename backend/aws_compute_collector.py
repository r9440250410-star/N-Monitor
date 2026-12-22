"""
AWS Amazon EC2 & Compute Live Collector + CloudWatch AWS/EC2 Metrics.

Strictly NO MOCK DATA. All compute inventory, status checks, auto scaling groups,
and CloudWatch metrics come directly from AWS EC2, AutoScaling, and CloudWatch APIs.
"""

from datetime import datetime, timedelta, timezone
from typing import Any, Dict, List, Optional
import boto3
from botocore.exceptions import ClientError

from aws_collector import (
    BOTO_CONFIG,
    _build_boto_session,
    _extract_name_tag,
    _paginate_ec2,
    _safe_paginate_ec2,
    _tags_to_dict,
    normalize_aws_account_fields,
    utc_now_iso,
)


def _iso_or_empty(dt: Any) -> str:
    if dt is None:
        return ""
    if isinstance(dt, datetime):
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=timezone.utc)
        return dt.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    return str(dt)


def _fetch_cloudwatch_ec2_metrics(
    session: boto3.Session,
    region: str,
    instance_ids: List[str],
) -> Dict[str, Dict[str, Any]]:
    """Query AWS/EC2 CloudWatch metrics for running instances (zero mock data)."""
    if not instance_ids:
        return {}
    metrics_by_id: Dict[str, Dict[str, Any]] = {}
    try:
        cw = session.client("cloudwatch", region_name=region, config=BOTO_CONFIG)
    except Exception:
        return {}

    end_time = datetime.now(timezone.utc)
    start_time_1m = end_time - timedelta(hours=6)
    start_time_5m = end_time - timedelta(hours=6)
    metric_specs = [
        ("CPUUtilization", "Average", "cpu_percent"),
        ("NetworkIn", "Average", "network_in_bytes"),
        ("NetworkOut", "Average", "network_out_bytes"),
        ("NetworkPacketsIn", "Average", "network_packets_in"),
        ("NetworkPacketsOut", "Average", "network_packets_out"),
    ]

    def _run_cw_batch(batch_ids: List[str], period_sec: int, st_time: datetime) -> None:
        queries: List[Dict[str, Any]] = []
        qmap: Dict[str, tuple] = {}
        for idx, iid in enumerate(batch_ids):
            for m_name, stat, field_key in metric_specs:
                qid = f"q_{period_sec}_{idx}_{field_key}"
                qmap[qid] = (iid, field_key)
                queries.append({
                    "Id": qid,
                    "MetricStat": {
                        "Metric": {
                            "Namespace": "AWS/EC2",
                            "MetricName": m_name,
                            "Dimensions": [{"Name": "InstanceId", "Value": iid}],
                        },
                        "Period": period_sec,
                        "Stat": stat,
                    },
                    "ReturnData": True,
                })
        resp = cw.get_metric_data(
            MetricDataQueries=queries,
            StartTime=st_time,
            EndTime=end_time,
            ScanBy="TimestampDescending",
        )
        now_iso = utc_now_iso()
        for res in resp.get("MetricDataResults", []) or []:
            qid = res.get("Id", "")
            if qid not in qmap:
                continue
            iid, field_key = qmap[qid]
            vals = res.get("Values") or []
            tss = res.get("Timestamps") or []
            if not vals:
                continue
            entry = metrics_by_id.setdefault(iid, {"metrics_updated_at": now_iso, "metrics_history": {}})
            if field_key not in entry:
                val = float(vals[0])
                entry[field_key] = round(val, 2) if field_key == "cpu_percent" else round(val, 0)
            hist_map = entry.setdefault("metrics_history", {})
            if field_key not in hist_map:
                pts = []
                for ts_obj, v_raw in zip(reversed(tss), reversed(vals)):
                    ts_epoch = int(ts_obj.timestamp()) if hasattr(ts_obj, "timestamp") else 0
                    pts.append({
                        "ts": ts_epoch,
                        "time_str": ts_obj.strftime("%Y-%m-%d %H:%M:%S") if hasattr(ts_obj, "strftime") else "",
                        "time_short": ts_obj.strftime("%H:%M") if hasattr(ts_obj, "strftime") else "",
                        "val": round(float(v_raw), 2) if field_key == "cpu_percent" else round(float(v_raw), 0),
                    })
                hist_map[field_key] = pts

    # Query 1-minute granularity first (for Detailed Monitoring), then fall back to 5-minute (Basic Monitoring)
    for batch_start in range(0, len(instance_ids), 80):
        batch = instance_ids[batch_start: batch_start + 80]
        try:
            _run_cw_batch(batch, 60, start_time_1m)
            missing_cpu = [iid for iid in batch if "cpu_percent" not in metrics_by_id.get(iid, {})]
            if missing_cpu:
                _run_cw_batch(missing_cpu, 300, start_time_5m)
        except ClientError as exc:
            code = (exc.response.get("Error") or {}).get("Code", "")
            if code in ("UnauthorizedOperation", "AccessDenied", "AccessDeniedException"):
                return metrics_by_id
        except Exception:
            pass
    start_time = start_time_5m

    # Query CloudWatch Agent (CWAgent) mem_used_percent when installed on EC2 instances
    try:
        inst_set = set(instance_ids)
        mem_queries: List[Dict[str, Any]] = []
        mem_qmap: Dict[str, str] = {}
        seen_mem_iids = set()
        paginator = cw.get_paginator("list_metrics")
        for page in paginator.paginate(Namespace="CWAgent", MetricName="mem_used_percent"):
            for m in page.get("Metrics", []) or []:
                dims = m.get("Dimensions") or []
                iid_dim = next((d.get("Value") for d in dims if d.get("Name") == "InstanceId"), "")
                if iid_dim and iid_dim in inst_set and iid_dim not in seen_mem_iids:
                    seen_mem_iids.add(iid_dim)
                    qid = f"mem_{len(mem_queries)}"
                    mem_qmap[qid] = iid_dim
                    mem_queries.append({
                        "Id": qid,
                        "MetricStat": {
                            "Metric": {
                                "Namespace": "CWAgent",
                                "MetricName": "mem_used_percent",
                                "Dimensions": dims,
                            },
                            "Period": 300,
                            "Stat": "Average",
                        },
                        "ReturnData": True,
                    })
        for b_start in range(0, len(mem_queries), 500):
            m_batch = mem_queries[b_start: b_start + 500]
            resp = cw.get_metric_data(
                MetricDataQueries=m_batch,
                StartTime=start_time,
                EndTime=end_time,
                ScanBy="TimestampDescending",
            )
            now_iso = utc_now_iso()
            for res in resp.get("MetricDataResults", []) or []:
                qid = res.get("Id", "")
                iid_val = mem_qmap.get(qid)
                vals = res.get("Values") or []
                tss = res.get("Timestamps") or []
                if iid_val and vals:
                    entry = metrics_by_id.setdefault(iid_val, {"metrics_updated_at": now_iso, "metrics_history": {}})
                    entry["memory_percent"] = round(float(vals[0]), 2)
                    hist_map = entry.setdefault("metrics_history", {})
                    hist_map["memory_percent"] = [
                        {
                            "ts": int(ts_obj.timestamp()) if hasattr(ts_obj, "timestamp") else 0,
                            "time_str": ts_obj.strftime("%Y-%m-%d %H:%M:%S") if hasattr(ts_obj, "strftime") else "",
                            "time_short": ts_obj.strftime("%H:%M") if hasattr(ts_obj, "strftime") else "",
                            "val": round(float(v_raw), 2),
                        }
                        for ts_obj, v_raw in zip(reversed(tss), reversed(vals))
                    ]
    except ClientError:
        pass
    except Exception:
        pass

    return metrics_by_id


def _sync_aws_compute_region(
    session: boto3.Session,
    account_id: str,
    account_db_id: str,
    account_label: str,
    region: str,
) -> Dict[str, Any]:
    ec2 = session.client("ec2", region_name=region, config=BOTO_CONFIG)
    warnings: List[str] = []

    # 1. Instances (via Reservations)
    reservations = _safe_paginate_ec2(ec2, "describe_instances", "Reservations", warnings)
    raw_instances: List[Dict[str, Any]] = []
    for rsv in reservations:
        for inst in rsv.get("Instances", []) or []:
            raw_instances.append(inst)

    # 2. VPC names map (best-effort)
    vpc_names: Dict[str, str] = {}
    for v in _safe_paginate_ec2(ec2, "describe_vpcs", "Vpcs", warnings):
        vid = v.get("VpcId", "")
        if vid:
            vpc_names[vid] = _extract_name_tag(v.get("Tags"), vid)

    # 3. Subnet names map (best-effort)
    subnet_names: Dict[str, str] = {}
    for s in _safe_paginate_ec2(ec2, "describe_subnets", "Subnets", warnings):
        sid = s.get("SubnetId", "")
        if sid:
            subnet_names[sid] = _extract_name_tag(s.get("Tags"), sid)

    # 4. Instance Status Checks & Scheduled Events
    status_map: Dict[str, Dict[str, Any]] = {}
    events_out: List[Dict[str, Any]] = []
    try:
        statuses = _safe_paginate_ec2(
            ec2, "describe_instance_status", "InstanceStatuses", warnings, IncludeAllInstances=True
        )
    except Exception:
        statuses = []
    for st in statuses:
        iid = st.get("InstanceId", "")
        sys_st = (st.get("SystemStatus") or {}).get("Status", "-")
        inst_st = (st.get("InstanceStatus") or {}).get("Status", "-")
        ev_list = st.get("Events", []) or []
        status_map[iid] = {
            "system_status": sys_st,
            "instance_status": inst_st,
            "availability_zone": st.get("AvailabilityZone", "-"),
            "events": [
                {
                    "event_id": ev.get("InstanceEventId", ""),
                    "code": ev.get("Code", "-"),
                    "description": ev.get("Description", "-"),
                    "not_before": _iso_or_empty(ev.get("NotBefore")),
                    "not_after": _iso_or_empty(ev.get("NotAfter")),
                }
                for ev in ev_list
            ],
        }
        for ev in ev_list:
            events_out.append({
                "id": ev.get("InstanceEventId") or f"{iid}:{ev.get('Code', '')}",
                "instance_id": iid,
                "instance_name": iid,
                "code": ev.get("Code", "-"),
                "description": ev.get("Description", "-"),
                "not_before": _iso_or_empty(ev.get("NotBefore")),
                "not_after": _iso_or_empty(ev.get("NotAfter")),
                "region": region,
                "account_db_id": account_db_id,
                "account_id": account_id,
                "account_label": account_label,
            })

    # 5. Hardware specs for observed InstanceTypes
    inst_types = sorted({i.get("InstanceType") for i in raw_instances if i.get("InstanceType")})
    type_specs: Dict[str, Dict[str, Any]] = {}
    for batch_start in range(0, len(inst_types), 100):
        batch = inst_types[batch_start: batch_start + 100]
        try:
            resp = ec2.describe_instance_types(InstanceTypes=batch)
            for it in resp.get("InstanceTypes", []) or []:
                it_name = it.get("InstanceType", "")
                vcpu_info = it.get("VCpuInfo") or {}
                mem_info = it.get("MemoryInfo") or {}
                net_info = it.get("NetworkInfo") or {}
                stor_info = it.get("InstanceStorageInfo") or {}
                gpu_info = it.get("GpuInfo") or {}
                gpus = gpu_info.get("Gpus") or []
                gpu_count = sum(int(g.get("Count") or 0) for g in gpus)
                gpu_desc = ", ".join(
                    f"{g.get('Count', 1)}x {g.get('Manufacturer', '')} {g.get('Name', '')}".strip()
                    for g in gpus
                )
                type_specs[it_name] = {
                    "vcpus": vcpu_info.get("DefaultVCpus"),
                    "cores": vcpu_info.get("DefaultCores"),
                    "threads_per_core": vcpu_info.get("DefaultThreadsPerCore"),
                    "memory_gb": round(float(mem_info.get("SizeInMiB", 0)) / 1024.0, 2) if mem_info.get("SizeInMiB") else None,
                    "network_performance": net_info.get("NetworkPerformance", "-"),
                    "max_network_interfaces": net_info.get("MaximumNetworkInterfaces"),
                    "instance_storage_supported": bool(it.get("InstanceStorageSupported", False)),
                    "instance_storage_gb": stor_info.get("TotalSizeInGB"),
                    "gpu_count": gpu_count,
                    "gpu_description": gpu_desc,
                }
        except Exception:
            pass

    # 6. Volumes attached to instances
    vol_ids = sorted({
        bdm.get("Ebs", {}).get("VolumeId")
        for inst in raw_instances
        for bdm in (inst.get("BlockDeviceMappings") or [])
        if bdm.get("Ebs", {}).get("VolumeId")
    })
    vol_map: Dict[str, Dict[str, Any]] = {}
    for batch_start in range(0, len(vol_ids), 200):
        batch = vol_ids[batch_start: batch_start + 200]
        try:
            for v in ec2.describe_volumes(VolumeIds=batch).get("Volumes", []) or []:
                vid = v.get("VolumeId", "")
                vol_map[vid] = {
                    "volume_id": vid,
                    "volume_name": _extract_name_tag(v.get("Tags"), vid),
                    "size_gb": v.get("Size"),
                    "volume_type": v.get("VolumeType", "-"),
                    "iops": v.get("Iops"),
                    "throughput": v.get("Throughput"),
                    "encrypted": bool(v.get("Encrypted", False)),
                    "kms_key_id": v.get("KmsKeyId", ""),
                    "state": v.get("State", "-"),
                }
        except Exception:
            pass

    # 7. Referenced AMIs + Owned AMIs
    ref_ami_ids = sorted({i.get("ImageId") for i in raw_instances if i.get("ImageId")})
    ami_map: Dict[str, Dict[str, Any]] = {}
    for batch_start in range(0, len(ref_ami_ids), 100):
        batch = ref_ami_ids[batch_start: batch_start + 100]
        try:
            for img in ec2.describe_images(ImageIds=batch).get("Images", []) or []:
                ami_map[img.get("ImageId", "")] = img
        except Exception:
            pass

    owned_amis_raw = _safe_paginate_ec2(ec2, "describe_images", "Images", warnings, Owners=["self"])
    amis_out: List[Dict[str, Any]] = []
    for img in owned_amis_raw:
        img_id = img.get("ImageId", "")
        amis_out.append({
            "id": img_id,
            "image_id": img_id,
            "display_name": img.get("Name") or _extract_name_tag(img.get("Tags"), img_id),
            "description": img.get("Description", "-") or "-",
            "platform_details": img.get("PlatformDetails", "-"),
            "architecture": img.get("Architecture", "-"),
            "root_device_type": img.get("RootDeviceType", "-"),
            "virtualization_type": img.get("VirtualizationType", "-"),
            "state": img.get("State", "-"),
            "public": bool(img.get("Public", False)),
            "creation_date": img.get("CreationDate", ""),
            "deprecation_time": img.get("DeprecationTime", ""),
            "region": region,
            "account_db_id": account_db_id,
            "account_id": account_id,
            "account_label": account_label,
        })

    # 8. CloudWatch Metrics for running instances
    running_ids = [
        i.get("InstanceId")
        for i in raw_instances
        if (i.get("State") or {}).get("Name") == "running" and i.get("InstanceId")
    ]
    cw_metrics = _fetch_cloudwatch_ec2_metrics(session, region, running_ids)

    # 9. Build normalized EC2 Instances list
    instances_out: List[Dict[str, Any]] = []
    inst_name_by_id: Dict[str, str] = {}
    for inst in raw_instances:
        iid = inst.get("InstanceId", "")
        iname = _extract_name_tag(inst.get("Tags"), iid)
        inst_name_by_id[iid] = iname
        itype = inst.get("InstanceType", "-")
        spec = type_specs.get(itype, {})
        placement = inst.get("Placement") or {}
        state_obj = inst.get("State") or {}
        state_name = state_obj.get("Name", "unknown")
        img_id = inst.get("ImageId", "")
        img_meta = ami_map.get(img_id) or {}
        st_info = status_map.get(iid, {})
        cw_info = cw_metrics.get(iid, {})
        meta_opts = inst.get("MetadataOptions") or {}
        iam_prof = inst.get("IamInstanceProfile") or {}
        mon_state = (inst.get("Monitoring") or {}).get("State", "disabled")
        vid = inst.get("VpcId", "")
        sid = inst.get("SubnetId", "")

        enis_out: List[Dict[str, Any]] = []
        for eni in inst.get("NetworkInterfaces", []) or []:
            att = eni.get("Attachment") or {}
            assoc = eni.get("Association") or {}
            eni_vid = eni.get("VpcId") or vid
            eni_sid = eni.get("SubnetId") or sid
            enis_out.append({
                "eni_id": eni.get("NetworkInterfaceId", "-"),
                "device_index": att.get("DeviceIndex", 0),
                "is_primary": att.get("DeviceIndex") == 0,
                "vpc_id": eni_vid,
                "vpc_name": vpc_names.get(eni_vid, eni_vid or "-"),
                "subnet_id": eni_sid,
                "subnet_name": subnet_names.get(eni_sid, eni_sid or "-"),
                "private_ip": eni.get("PrivateIpAddress") or "-",
                "public_ip": assoc.get("PublicIp") or "",
                "mac_address": eni.get("MacAddress") or "-",
                "source_dest_check": bool(eni.get("SourceDestCheck", True)),
                "security_groups": [
                    {"group_id": g.get("GroupId", ""), "group_name": g.get("GroupName", "")}
                    for g in (eni.get("Groups") or [])
                ],
                "status": eni.get("Status", "-"),
            })

        ebs_vols_out: List[Dict[str, Any]] = []
        root_dev = inst.get("RootDeviceName", "")
        for bdm in inst.get("BlockDeviceMappings", []) or []:
            ebs = bdm.get("Ebs") or {}
            vol_id = ebs.get("VolumeId", "")
            vmeta = vol_map.get(vol_id, {})
            dev_name = bdm.get("DeviceName", "-")
            ebs_vols_out.append({
                "device_name": dev_name,
                "is_root": dev_name == root_dev,
                "volume_id": vol_id or "-",
                "volume_name": vmeta.get("volume_name") or vol_id or "-",
                "size_gb": vmeta.get("size_gb"),
                "volume_type": vmeta.get("volume_type", "-"),
                "iops": vmeta.get("iops"),
                "throughput": vmeta.get("throughput"),
                "encrypted": vmeta.get("encrypted", False),
                "delete_on_termination": bool(ebs.get("DeleteOnTermination", False)),
                "status": ebs.get("Status", vmeta.get("state", "-")),
            })

        instances_out.append({
            "id": iid,
            "instance_id": iid,
            "display_name": iname,
            "account_db_id": account_db_id,
            "account_id": account_id,
            "account_label": account_label,
            "region": region,
            "state": state_name,
            "state_reason": (inst.get("StateReason") or {}).get("Message", ""),
            "instance_type": itype,
            "lifecycle": inst.get("InstanceLifecycle") or "on-demand",
            "availability_zone": placement.get("AvailabilityZone", "-"),
            "tenancy": placement.get("Tenancy", "default"),
            "placement_group": placement.get("GroupName", ""),
            "host_id": placement.get("HostId", ""),
            "capacity_reservation_id": inst.get("CapacityReservationId", ""),
            "vpc_id": vid,
            "vpc_name": vpc_names.get(vid, vid or "-"),
            "subnet_id": sid,
            "subnet_name": subnet_names.get(sid, sid or "-"),
            "private_ip": inst.get("PrivateIpAddress") or "-",
            "public_ip": inst.get("PublicIpAddress") or "",
            "private_dns_name": inst.get("PrivateDnsName") or "-",
            "public_dns_name": inst.get("PublicDnsName") or "-",
            "image_id": img_id or "-",
            "image_name": img_meta.get("Name") or img_id or "-",
            "platform_details": inst.get("PlatformDetails") or img_meta.get("PlatformDetails") or "Linux/UNIX",
            "architecture": inst.get("Architecture", "-"),
            "virtualization_type": inst.get("VirtualizationType", "-"),
            "boot_mode": inst.get("BootMode", "-"),
            "root_device_type": inst.get("RootDeviceType", "-"),
            "root_device_name": root_dev or "-",
            "ebs_optimized": bool(inst.get("EbsOptimized", False)),
            "ena_support": bool(inst.get("EnaSupport", False)),
            "key_name": inst.get("KeyName") or "-",
            "iam_instance_profile_arn": iam_prof.get("Arn") or "",
            "monitoring_state": mon_state,
            "imdsv2_http_tokens": meta_opts.get("HttpTokens", "-"),
            "imds_http_endpoint": meta_opts.get("HttpEndpoint", "-"),
            "imds_hop_limit": meta_opts.get("HttpPutResponseHopLimit"),
            "launch_time": _iso_or_empty(inst.get("LaunchTime")),
            "vcpus": spec.get("vcpus") or (inst.get("CpuOptions") or {}).get("CoreCount"),
            "cores": spec.get("cores") or (inst.get("CpuOptions") or {}).get("CoreCount"),
            "threads_per_core": spec.get("threads_per_core") or (inst.get("CpuOptions") or {}).get("ThreadsPerCore"),
            "memory_gb": spec.get("memory_gb"),
            "network_performance": spec.get("network_performance", "-"),
            "max_network_interfaces": spec.get("max_network_interfaces"),
            "instance_storage_gb": spec.get("instance_storage_gb"),
            "gpu_count": spec.get("gpu_count", 0),
            "gpu_description": spec.get("gpu_description", ""),
            "system_status": st_info.get("system_status", "-"),
            "instance_status": st_info.get("instance_status", "-"),
            "scheduled_events": st_info.get("events", []),
            "security_groups": [
                {"group_id": g.get("GroupId", ""), "group_name": g.get("GroupName", "")}
                for g in (inst.get("SecurityGroups") or [])
            ],
            "enis": enis_out,
            "volumes": ebs_vols_out,
            "cpu_percent": cw_info.get("cpu_percent"),
            "memory_percent": cw_info.get("memory_percent"),
            "network_in_bytes": cw_info.get("network_in_bytes"),
            "network_out_bytes": cw_info.get("network_out_bytes"),
            "disk_read_bytes": cw_info.get("disk_read_bytes"),
            "disk_write_bytes": cw_info.get("disk_write_bytes"),
            "status_check_failed": cw_info.get("status_check_failed"),
            "metrics_updated_at": cw_info.get("metrics_updated_at"),
            "tags": _tags_to_dict(inst.get("Tags")),
        })

    for ev in events_out:
        ev["instance_name"] = inst_name_by_id.get(ev["instance_id"], ev["instance_id"])

    # 10. Dedicated Hosts
    raw_hosts = _safe_paginate_ec2(ec2, "describe_hosts", "Hosts", warnings)
    hosts_out: List[Dict[str, Any]] = []
    for h in raw_hosts:
        hid = h.get("HostId", "")
        hp = h.get("HostProperties") or {}
        cap = h.get("AvailableCapacity") or {}
        hosts_out.append({
            "id": hid,
            "host_id": hid,
            "display_name": _extract_name_tag(h.get("Tags"), hid),
            "instance_type": hp.get("InstanceType") or hp.get("InstanceFamily") or "-",
            "sockets": hp.get("Sockets"),
            "cores": hp.get("Cores"),
            "total_vcpus": hp.get("TotalVCpus"),
            "available_vcpus": cap.get("AvailableVCpus"),
            "allocated_instances": len(h.get("Instances") or []),
            "availability_zone": h.get("AvailabilityZone", "-"),
            "auto_placement": h.get("AutoPlacement", "-"),
            "host_recovery": h.get("HostRecovery", "-"),
            "state": h.get("State", "-"),
            "allocation_time": _iso_or_empty(h.get("AllocationTime")),
            "region": region,
            "account_db_id": account_db_id,
            "account_id": account_id,
            "account_label": account_label,
        })

    # 11. Launch Configurations (EC2 Launch Templates + Auto Scaling Launch Configurations)
    raw_lts = _safe_paginate_ec2(ec2, "describe_launch_templates", "LaunchTemplates", warnings)
    launch_configs_out: List[Dict[str, Any]] = []
    for lt in raw_lts:
        lt_id = lt.get("LaunchTemplateId", "")
        lt_name = lt.get("LaunchTemplateName", lt_id)
        lt_data: Dict[str, Any] = {}
        try:
            ver_resp = ec2.describe_launch_template_versions(LaunchTemplateId=lt_id, Versions=["$Latest"])
            vers = ver_resp.get("LaunchTemplateVersions") or []
            if vers:
                lt_data = vers[0].get("LaunchTemplateData") or {}
        except Exception:
            pass
        launch_configs_out.append({
            "id": lt_id,
            "config_id": lt_id,
            "launch_template_id": lt_id,
            "config_kind": "EC2 Launch Template",
            "display_name": lt_name,
            "version_info": f"v{lt.get('DefaultVersionNumber', '-')} / v{lt.get('LatestVersionNumber', '-')}",
            "default_version": lt.get("DefaultVersionNumber"),
            "latest_version": lt.get("LatestVersionNumber"),
            "instance_type": lt_data.get("InstanceType", "-"),
            "image_id": lt_data.get("ImageId", "-"),
            "key_name": lt_data.get("KeyName", "-"),
            "security_group_ids": lt_data.get("SecurityGroupIds") or [],
            "ebs_optimized": bool(lt_data.get("EbsOptimized", False)),
            "created_by": lt.get("CreatedBy", "-"),
            "create_time": _iso_or_empty(lt.get("CreateTime")),
            "region": region,
            "account_db_id": account_db_id,
            "account_id": account_id,
            "account_label": account_label,
        })

    # 12. Auto Scaling Groups + Classic Auto Scaling Launch Configurations
    asgs_out: List[Dict[str, Any]] = []
    try:
        asg_client = session.client("autoscaling", region_name=region, config=BOTO_CONFIG)
        try:
            lc_pag = asg_client.get_paginator("describe_launch_configurations")
            for page in lc_pag.paginate():
                for lc in page.get("LaunchConfigurations", []) or []:
                    lc_name = lc.get("LaunchConfigurationName", "")
                    lc_arn = lc.get("LaunchConfigurationARN") or lc_name
                    launch_configs_out.append({
                        "id": lc_arn,
                        "config_id": lc_name,
                        "launch_template_id": lc_name,
                        "config_kind": "Auto Scaling Launch Config",
                        "display_name": lc_name,
                        "version_info": "-",
                        "default_version": None,
                        "latest_version": None,
                        "instance_type": lc.get("InstanceType", "-"),
                        "image_id": lc.get("ImageId", "-"),
                        "key_name": lc.get("KeyName") or "-",
                        "security_group_ids": lc.get("SecurityGroups") or [],
                        "ebs_optimized": bool(lc.get("EbsOptimized", False)),
                        "created_by": lc.get("IamInstanceProfile") or "-",
                        "create_time": _iso_or_empty(lc.get("CreatedTime")),
                        "region": region,
                        "account_db_id": account_db_id,
                        "account_id": account_id,
                        "account_label": account_label,
                    })
        except Exception:
            pass

        asg_pag = asg_client.get_paginator("describe_auto_scaling_groups")
        for page in asg_pag.paginate():
            for grp in page.get("AutoScalingGroups", []) or []:
                lt_ref = grp.get("LaunchTemplate") or {}
                mip = grp.get("MixedInstancesPolicy") or {}
                if not lt_ref and mip:
                    lt_ref = ((mip.get("LaunchTemplate") or {}).get("LaunchTemplateSpecification")) or {}
                lt_label = lt_ref.get("LaunchTemplateName") or lt_ref.get("LaunchTemplateId") or grp.get("LaunchConfigurationName") or "-"
                asg_insts = grp.get("Instances", []) or []
                in_service = sum(1 for x in asg_insts if x.get("LifecycleState") == "InService")
                asgs_out.append({
                    "id": grp.get("AutoScalingGroupARN") or grp.get("AutoScalingGroupName", ""),
                    "display_name": grp.get("AutoScalingGroupName", "-"),
                    "min_size": grp.get("MinSize", 0),
                    "max_size": grp.get("MaxSize", 0),
                    "desired_capacity": grp.get("DesiredCapacity", 0),
                    "in_service_count": in_service,
                    "total_instances": len(asg_insts),
                    "health_check_type": grp.get("HealthCheckType", "EC2"),
                    "health_check_grace_period": grp.get("HealthCheckGracePeriod", 0),
                    "availability_zones": grp.get("AvailabilityZones") or [],
                    "vpc_zone_identifier": grp.get("VPCZoneIdentifier", ""),
                    "launch_template": lt_label,
                    "status": grp.get("Status") or "Active",
                    "created_time": _iso_or_empty(grp.get("CreatedTime")),
                    "region": region,
                    "account_db_id": account_db_id,
                    "account_id": account_id,
                    "account_label": account_label,
                })
    except ClientError as exc:
        code = (exc.response.get("Error") or {}).get("Code", "")
        if code not in ("UnauthorizedOperation", "AccessDenied", "AccessDeniedException"):
            warnings.append(f"autoscaling: {code}")
    except Exception:
        pass

    # 13. Placement Groups
    pgs_out: List[Dict[str, Any]] = []
    try:
        for pg in ec2.describe_placement_groups().get("PlacementGroups", []) or []:
            pgs_out.append({
                "id": pg.get("GroupId") or pg.get("GroupName", ""),
                "group_id": pg.get("GroupId", "-"),
                "display_name": pg.get("GroupName", "-"),
                "strategy": pg.get("Strategy", "-"),
                "partition_count": pg.get("PartitionCount"),
                "spread_level": pg.get("SpreadLevel", "-"),
                "state": pg.get("State", "-"),
                "region": region,
                "account_db_id": account_db_id,
                "account_id": account_id,
                "account_label": account_label,
            })
    except Exception:
        pass

    # 14. Capacity Reservations
    raw_crs = _safe_paginate_ec2(ec2, "describe_capacity_reservations", "CapacityReservations", warnings)
    crs_out: List[Dict[str, Any]] = []
    for cr in raw_crs:
        cr_id = cr.get("CapacityReservationId", "")
        crs_out.append({
            "id": cr_id,
            "capacity_reservation_id": cr_id,
            "display_name": _extract_name_tag(cr.get("Tags"), cr_id),
            "instance_type": cr.get("InstanceType", "-"),
            "instance_platform": cr.get("InstancePlatform", "-"),
            "availability_zone": cr.get("AvailabilityZone", "-"),
            "tenancy": cr.get("Tenancy", "default"),
            "total_count": cr.get("TotalInstanceCount", 0),
            "available_count": cr.get("AvailableInstanceCount", 0),
            "match_criteria": cr.get("InstanceMatchCriteria", "-"),
            "end_date_type": cr.get("EndDateType", "-"),
            "state": cr.get("State", "-"),
            "create_date": _iso_or_empty(cr.get("CreateDate")),
            "region": region,
            "account_db_id": account_db_id,
            "account_id": account_id,
            "account_label": account_label,
        })

    # 15. EC2 Key Pairs
    kps_out: List[Dict[str, Any]] = []
    try:
        for kp in ec2.describe_key_pairs().get("KeyPairs", []) or []:
            kps_out.append({
                "id": kp.get("KeyPairId") or kp.get("KeyName", ""),
                "key_pair_id": kp.get("KeyPairId", "-"),
                "display_name": kp.get("KeyName", "-"),
                "key_type": kp.get("KeyType", "-"),
                "fingerprint": kp.get("KeyFingerprint", "-"),
                "create_time": _iso_or_empty(kp.get("CreateTime")),
                "region": region,
                "account_db_id": account_db_id,
                "account_id": account_id,
                "account_label": account_label,
            })
    except Exception:
        pass

    # 16. Reserved Instances (ec2:DescribeReservedInstances)
    ris_out: List[Dict[str, Any]] = []
    try:
        for ri in (ec2.describe_reserved_instances().get("ReservedInstances") or []):
            ri_id = ri.get("ReservedInstancesId", "")
            dur_s = ri.get("Duration")
            dur_label = f"{int(dur_s) // 86400}d" if dur_s else "-"
            ris_out.append({
                "id": ri_id,
                "reserved_instances_id": ri_id,
                "display_name": _extract_name_tag(ri.get("Tags"), f"{ri.get('InstanceType', '-')} ({ri_id[:10]})"),
                "instance_type": ri.get("InstanceType", "-"),
                "instance_count": ri.get("InstanceCount", 0),
                "availability_zone": ri.get("AvailabilityZone") or "-",
                "scope": ri.get("Scope", "-"),
                "product_description": ri.get("ProductDescription", "-"),
                "offering_class": ri.get("OfferingClass", "-"),
                "offering_type": ri.get("OfferingType", "-"),
                "instance_tenancy": ri.get("InstanceTenancy", "default"),
                "duration": dur_label,
                "fixed_price": ri.get("FixedPrice"),
                "currency_code": ri.get("CurrencyCode", "USD"),
                "start_time": _iso_or_empty(ri.get("Start")),
                "end_time": _iso_or_empty(ri.get("End")),
                "state": ri.get("State", "-"),
                "region": region,
                "account_db_id": account_db_id,
                "account_id": account_id,
                "account_label": account_label,
            })
    except ClientError as exc:
        code = (exc.response.get("Error") or {}).get("Code", "")
        if code not in ("UnauthorizedOperation", "AccessDenied", "AccessDeniedException"):
            warnings.append(f"reserved_instances: {code}")
    except Exception:
        pass

    # 17. Elastic IPs (ec2:DescribeAddresses)
    eips_out: List[Dict[str, Any]] = []
    try:
        for addr in (ec2.describe_addresses().get("Addresses") or []):
            alloc_id = addr.get("AllocationId") or addr.get("PublicIp", "")
            inst_id = addr.get("InstanceId") or ""
            eips_out.append({
                "id": alloc_id,
                "allocation_id": addr.get("AllocationId") or "-",
                "association_id": addr.get("AssociationId") or "-",
                "display_name": _extract_name_tag(addr.get("Tags"), addr.get("PublicIp") or alloc_id),
                "public_ip": addr.get("PublicIp") or "-",
                "private_ip": addr.get("PrivateIpAddress") or "-",
                "domain": addr.get("Domain", "vpc"),
                "instance_id": inst_id,
                "instance_name": inst_name_by_id.get(inst_id, inst_id) if inst_id else "-",
                "network_interface_id": addr.get("NetworkInterfaceId") or "-",
                "network_border_group": addr.get("NetworkBorderGroup") or region,
                "public_ipv4_pool": addr.get("PublicIpv4Pool") or "amazon",
                "tags": _tags_to_dict(addr.get("Tags")),
                "region": region,
                "account_db_id": account_db_id,
                "account_id": account_id,
                "account_label": account_label,
            })
    except ClientError as exc:
        code = (exc.response.get("Error") or {}).get("Code", "")
        if code not in ("UnauthorizedOperation", "AccessDenied", "AccessDeniedException"):
            warnings.append(f"addresses: {code}")
    except Exception:
        pass

    # 18. Network Interfaces (ENIs) across the region
    raw_enis = _safe_paginate_ec2(ec2, "describe_network_interfaces", "NetworkInterfaces", warnings)
    enis_region_out: List[Dict[str, Any]] = []
    for eni in (raw_enis or []):
        eni_id = eni.get("NetworkInterfaceId", "")
        att = eni.get("Attachment") or {}
        assoc = eni.get("Association") or {}
        eni_vid = eni.get("VpcId") or ""
        eni_sid = eni.get("SubnetId") or ""
        att_inst = att.get("InstanceId") or ""
        enis_region_out.append({
            "id": eni_id,
            "eni_id": eni_id,
            "display_name": _extract_name_tag(eni.get("TagSet"), eni_id),
            "description": eni.get("Description") or "-",
            "interface_type": eni.get("InterfaceType") or "interface",
            "status": eni.get("Status") or "-",
            "vpc_id": eni_vid or "-",
            "vpc_name": vpc_names.get(eni_vid, eni_vid or "-"),
            "subnet_id": eni_sid or "-",
            "subnet_name": subnet_names.get(eni_sid, eni_sid or "-"),
            "availability_zone": eni.get("AvailabilityZone") or "-",
            "private_ip": eni.get("PrivateIpAddress") or "-",
            "private_dns_name": eni.get("PrivateDnsName") or "-",
            "public_ip": assoc.get("PublicIp") or "",
            "mac_address": eni.get("MacAddress") or "-",
            "source_dest_check": bool(eni.get("SourceDestCheck", True)),
            "instance_id": att_inst,
            "instance_name": inst_name_by_id.get(att_inst, att_inst) if att_inst else "-",
            "device_index": att.get("DeviceIndex"),
            "attachment_status": att.get("Status") or ("detached" if not att_inst else "-"),
            "security_groups": [
                {"group_id": g.get("GroupId", ""), "group_name": g.get("GroupName", "")}
                for g in (eni.get("Groups") or [])
            ],
            "ipv6_addresses": [x.get("Ipv6Address") for x in (eni.get("Ipv6Addresses") or []) if x.get("Ipv6Address")],
            "region": region,
            "account_db_id": account_db_id,
            "account_id": account_id,
            "account_label": account_label,
        })

    return {
        "instances": instances_out,
        "reserved_instances": ris_out,
        "amis": amis_out,
        "elastic_ips": eips_out,
        "network_interfaces": enis_region_out,
        "launch_configurations": launch_configs_out,
        "launch_templates": launch_configs_out,
        "auto_scaling_groups": asgs_out,
        "maintenance_events": events_out,
        "dedicated_hosts": hosts_out,
        "placement_groups": pgs_out,
        "capacity_reservations": crs_out,
        "key_pairs": kps_out,
    }


def sync_aws_account_compute(account_cfg: Dict[str, Any]) -> Dict[str, Any]:
    """Sync live Amazon EC2 Compute resources for one authenticated AWS account."""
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
    region_errors: List[str] = []

    for region in target_regions:
        try:
            reg_session = _build_boto_session(cfg, region_name=region)
            res = _sync_aws_compute_region(
                session=reg_session,
                account_id=account_id,
                account_db_id=cfg.get("id", account_id),
                account_label=account_label,
                region=region,
            )
            for key in combined:
                combined[key].extend(res[key])
        except Exception as exc:
            region_errors.append(f"{region}: {exc}")

    return {
        "account_id": account_id,
        "account_label": account_label,
        "regions_scanned": target_regions,
        "region_errors": region_errors,
        **combined,
    }


def collect_aws_ec2_metrics_for_account(
    account_cfg: Dict[str, Any],
    cached_instances: List[Dict[str, Any]],
) -> Dict[str, Dict[str, Any]]:
    """Refresh 60s live CloudWatch metrics for running EC2 instances belonging to this account."""
    cfg = normalize_aws_account_fields(account_cfg)
    acct_db_id = cfg.get("id", "")
    by_region: Dict[str, List[str]] = {}
    for inst in cached_instances:
        if inst.get("account_db_id") == acct_db_id and inst.get("state") == "running" and inst.get("instance_id"):
            by_region.setdefault(inst.get("region", cfg["region"]), []).append(inst["instance_id"])

    out: Dict[str, Dict[str, Any]] = {}
    for region, iids in by_region.items():
        try:
            sess = _build_boto_session(cfg, region_name=region)
            out.update(_fetch_cloudwatch_ec2_metrics(sess, region, iids))
        except Exception:
            pass
    return out
