"""
AWS Elastic Load Balancing (ELBv2: Load Balancers, Target Groups, Trust Stores) Collector.

Strictly NO MOCK DATA. All inventory comes directly from AWS ELBv2 & EC2 APIs:
- describe_load_balancers, describe_listeners, describe_load_balancer_attributes
- describe_target_groups, describe_target_health
- describe_trust_stores, describe_trust_store_revocations, describe_trust_store_associations
"""

from datetime import datetime, timezone
from typing import Any, Dict, List
import boto3
from botocore.exceptions import ClientError

from aws_collector import (
    BOTO_CONFIG,
    _build_boto_session,
    _extract_name_tag,
    _format_ports,
    _format_protocol,
    _format_sg_rules,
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


def _elbv2_paginate(client: Any, op_name: str, result_key: str, warnings: List[str], **kwargs: Any) -> List[Dict[str, Any]]:
    try:
        out: List[Dict[str, Any]] = []
        paginator = client.get_paginator(op_name)
        for page in paginator.paginate(**kwargs):
            out.extend(page.get(result_key, []) or [])
        return out
    except ClientError as exc:
        code = (exc.response.get("Error") or {}).get("Code", "")
        if code not in ("AccessDenied", "AccessDeniedException", "UnauthorizedOperation", "InvalidAction"):
            warnings.append(f"{op_name}: {code}")
        return []
    except Exception:
        return []


def _sync_aws_lb_region(
    session: boto3.Session,
    account_id: str,
    account_db_id: str,
    account_label: str,
    region: str,
) -> Dict[str, List[Dict[str, Any]]]:
    """Collect live ELBv2 Load Balancers, Target Groups (with Target Health), and Trust Stores."""
    elbv2 = session.client("elbv2", region_name=region, config=BOTO_CONFIG)
    ec2 = session.client("ec2", region_name=region, config=BOTO_CONFIG)
    warnings: List[str] = []

    # Map VPC, Subnets & SG details cleanly
    vpc_names: Dict[str, str] = {}
    for v in _safe_paginate_ec2(ec2, "describe_vpcs", "Vpcs", warnings):
        vid = v.get("VpcId", "")
        if vid:
            vpc_names[vid] = _extract_name_tag(v.get("Tags"), vid)

    subnet_info_map: Dict[str, Dict[str, str]] = {}
    for sn in _safe_paginate_ec2(ec2, "describe_subnets", "Subnets", warnings):
        sid = sn.get("SubnetId", "")
        if sid:
            subnet_info_map[sid] = {
                "subnet_name": _extract_name_tag(sn.get("Tags"), sid),
                "cidr_block": sn.get("CidrBlock") or "-",
                "availability_zone": sn.get("AvailabilityZone") or "-",
            }

    sg_info_map: Dict[str, Dict[str, Any]] = {}
    for g in _safe_paginate_ec2(ec2, "describe_security_groups", "SecurityGroups", warnings):
        gid = g.get("GroupId", "")
        if gid:
            sg_info_map[gid] = {
                "group_id": gid,
                "group_name": g.get("GroupName") or _extract_name_tag(g.get("Tags"), gid),
                "inbound_rules": _format_sg_rules(g.get("IpPermissions") or [], "Inbound"),
                "outbound_rules": _format_sg_rules(g.get("IpPermissionsEgress") or [], "Outbound"),
            }

    # Map Network ACLs by SubnetId & default VPC NACL
    nacl_by_id: Dict[str, Dict[str, Any]] = {}
    nacl_by_subnet: Dict[str, str] = {}
    default_nacl_by_vpc: Dict[str, str] = {}
    for acl in _safe_paginate_ec2(ec2, "describe_network_acls", "NetworkAcls", warnings):
        nid = acl.get("NetworkAclId", "")
        if not nid:
            continue
        vid = acl.get("VpcId") or ""
        nname = _extract_name_tag(acl.get("Tags"), nid)
        in_rules: List[Dict[str, Any]] = []
        out_rules: List[Dict[str, Any]] = []
        for ent in sorted(acl.get("Entries") or [], key=lambda e: int(e.get("RuleNumber") or 0)):
            rnum = ent.get("RuleNumber")
            rnum_str = "*" if rnum == 32767 else str(rnum)
            proto = _format_protocol(ent.get("Protocol"))
            pr = ent.get("PortRange") or {}
            ports = _format_ports(pr.get("From"), pr.get("To"), proto)
            rule_row = {
                "rule_number": rnum_str,
                "protocol": proto,
                "port_range": ports,
                "cidr": ent.get("CidrBlock") or ent.get("Ipv6CidrBlock") or "-",
                "rule_action": str(ent.get("RuleAction") or "-").upper(),
            }
            if ent.get("Egress"):
                out_rules.append(rule_row)
            else:
                in_rules.append(rule_row)
        nacl_by_id[nid] = {
            "network_acl_id": nid,
            "display_name": nname,
            "vpc_id": vid,
            "is_default": bool(acl.get("IsDefault", False)),
            "inbound_rules": in_rules,
            "outbound_rules": out_rules,
        }
        if acl.get("IsDefault") and vid:
            default_nacl_by_vpc[vid] = nid
        for assoc in (acl.get("Associations") or []):
            sid = assoc.get("SubnetId")
            if sid:
                nacl_by_subnet[sid] = nid

    # Map EC2 instances & ENIs for live LB IPs and Target Group backend names/IPs
    inst_lookup: Dict[str, Dict[str, Any]] = {}
    for res in _safe_paginate_ec2(ec2, "describe_instances", "Reservations", warnings):
        for inst in res.get("Instances", []) or []:
            iid = inst.get("InstanceId", "")
            if iid:
                inst_lookup[iid] = {
                    "display_name": _extract_name_tag(inst.get("Tags"), iid),
                    "private_ip": inst.get("PrivateIpAddress") or "-",
                    "public_ip": inst.get("PublicIpAddress") or "",
                    "instance_type": inst.get("InstanceType") or "-",
                    "state": (inst.get("State") or {}).get("Name", "-"),
                }

    raw_enis = _safe_paginate_ec2(ec2, "describe_network_interfaces", "NetworkInterfaces", warnings)
    ip_to_backend: Dict[str, Dict[str, str]] = {}
    elb_enis_by_suffix: Dict[str, List[Dict[str, Any]]] = {}
    for eni in raw_enis:
        assoc = eni.get("Association") or {}
        priv_ip = eni.get("PrivateIpAddress") or ""
        pub_ip = assoc.get("PublicIp") or ""
        att_iid = (eni.get("Attachment") or {}).get("InstanceId") or ""
        desc = eni.get("Description") or ""
        b_name = ""
        if att_iid and att_iid in inst_lookup:
            b_name = inst_lookup[att_iid]["display_name"]
        else:
            b_name = _extract_name_tag(eni.get("TagSet"), desc or eni.get("NetworkInterfaceId", ""))
        backend_info = {
            "backend_name": b_name or "-",
            "instance_id": att_iid,
            "private_ip": priv_ip or "-",
            "public_ip": pub_ip,
        }
        if priv_ip:
            ip_to_backend[priv_ip] = backend_info
        for pip in (eni.get("PrivateIpAddresses") or []):
            p_addr = pip.get("PrivateIpAddress") or ""
            p_pub = ((pip.get("Association") or {}).get("PublicIp")) or pub_ip
            if p_addr:
                ip_to_backend.setdefault(p_addr, {
                    "backend_name": b_name or "-",
                    "instance_id": att_iid,
                    "private_ip": p_addr,
                    "public_ip": p_pub,
                })
        if pub_ip:
            ip_to_backend[pub_ip] = backend_info

        if desc.startswith("ELB "):
            lb_suffix = desc[4:].strip()
            elb_enis_by_suffix.setdefault(lb_suffix, []).append({
                "eni_id": eni.get("NetworkInterfaceId", "-"),
                "subnet_id": eni.get("SubnetId") or "-",
                "availability_zone": eni.get("AvailabilityZone") or "-",
                "private_ip": priv_ip or "-",
                "public_ip": pub_ip,
                "status": eni.get("Status") or "-",
            })

    # 1. Load Balancers (Application / Network / Gateway)
    raw_lbs = _elbv2_paginate(elbv2, "describe_load_balancers", "LoadBalancers", warnings)
    lb_name_by_arn: Dict[str, str] = {}
    lbs_out: List[Dict[str, Any]] = []

    for lb in raw_lbs:
        lb_arn = lb.get("LoadBalancerArn", "")
        lb_name = lb.get("LoadBalancerName", lb_arn)
        lb_name_by_arn[lb_arn] = lb_name
        vid = lb.get("VpcId") or ""

        lb_suffix = lb_arn.split(":loadbalancer/", 1)[1] if ":loadbalancer/" in lb_arn else lb_name
        lb_enis = elb_enis_by_suffix.get(lb_suffix, [])
        eni_by_subnet: Dict[str, List[Dict[str, Any]]] = {}
        for e in lb_enis:
            eni_by_subnet.setdefault(e["subnet_id"], []).append(e)

        raw_listeners = _elbv2_paginate(elbv2, "describe_listeners", "Listeners", warnings, LoadBalancerArn=lb_arn)
        lst_tag_names: Dict[str, str] = {}
        lst_arns = [lst.get("ListenerArn", "") for lst in raw_listeners if lst.get("ListenerArn")]
        for i in range(0, len(lst_arns), 20):
            batch = lst_arns[i:i + 20]
            try:
                t_resp = elbv2.describe_tags(ResourceArns=batch)
                for td in t_resp.get("TagDescriptions", []) or []:
                    r_arn = td.get("ResourceArn", "")
                    t_name = _extract_name_tag(td.get("Tags"), "")
                    if r_arn and t_name:
                        lst_tag_names[r_arn] = t_name
            except Exception:
                pass

        listeners_out: List[Dict[str, Any]] = []
        for lst in raw_listeners:
            lst_arn = lst.get("ListenerArn", "")
            lst_id = lst_arn.split("/")[-1] if "/" in lst_arn else lst_arn
            proto = lst.get("Protocol", "-")
            port = lst.get("Port")
            mtls = lst.get("MutualAuthentication") or {}
            def_acts = [
                f"{a.get('Type', '-')}" + (f" -> {str(a.get('TargetGroupArn') or '').split('/')[-2]}" if a.get("TargetGroupArn") and "/" in str(a.get("TargetGroupArn")) else "")
                for a in (lst.get("DefaultActions") or [])
            ]
            listeners_out.append({
                "listener_arn": lst_arn,
                "listener_id": lst_id,
                "listener_name": lst_tag_names.get(lst_arn) or f"{lb_name} ({proto}:{port if port is not None else '-'})",
                "protocol": proto,
                "port": port,
                "ssl_policy": lst.get("SslPolicy") or "-",
                "certificates_count": len(lst.get("Certificates") or []),
                "mtls_mode": mtls.get("Mode") or "off",
                "trust_store_arn": mtls.get("TrustStoreArn") or "",
                "default_actions": def_acts,
            })

        attrs_map: Dict[str, str] = {}
        try:
            for attr in (elbv2.describe_load_balancer_attributes(LoadBalancerArn=lb_arn).get("Attributes") or []):
                if attr.get("Key"):
                    attrs_map[attr["Key"]] = str(attr.get("Value", ""))
        except Exception:
            pass

        azs_out = []
        lb_subnets_out = []
        priv_ips_set: List[str] = []
        pub_ips_set: List[str] = []
        lb_nacl_subnets: Dict[str, List[str]] = {}
        for az in (lb.get("AvailabilityZones") or []):
            sid = az.get("SubnetId", "-")
            sn_meta = subnet_info_map.get(sid) or {}
            nid = nacl_by_subnet.get(sid) or default_nacl_by_vpc.get(vid, "")
            if nid:
                lb_nacl_subnets.setdefault(nid, []).append(sid)
            static_addrs = [
                ad.get("IpAddress") or ad.get("PrivateIPv4Address") or ad.get("AllocationId")
                for ad in (az.get("LoadBalancerAddresses") or [])
                if ad.get("IpAddress") or ad.get("PrivateIPv4Address") or ad.get("AllocationId")
            ]
            sub_enis = eni_by_subnet.get(sid, [])
            priv_ips = [e["private_ip"] for e in sub_enis if e.get("private_ip") and e["private_ip"] != "-"]
            pub_ips = [e["public_ip"] for e in sub_enis if e.get("public_ip")]
            for ip in priv_ips:
                if ip not in priv_ips_set:
                    priv_ips_set.append(ip)
            for ip in pub_ips + static_addrs:
                if ip and ip not in pub_ips_set:
                    pub_ips_set.append(ip)
            sn_name = sn_meta.get("subnet_name") or sid
            sn_cidr = sn_meta.get("cidr_block") or "-"
            z_name = az.get("ZoneName") or sn_meta.get("availability_zone") or "-"
            lb_subnets_out.append({
                "subnet_id": sid,
                "subnet_name": sn_name,
                "cidr_block": sn_cidr,
                "availability_zone": z_name,
            })
            azs_out.append({
                "zone_name": z_name,
                "subnet_id": sid,
                "subnet_name": sn_name,
                "subnet_cidr": sn_cidr,
                "network_acl_id": nid or "-",
                "network_acl_name": (nacl_by_id.get(nid) or {}).get("display_name", nid or "-"),
                "eni_ids": [e["eni_id"] for e in sub_enis if e.get("eni_id")],
                "private_ips": priv_ips,
                "public_ips": pub_ips,
                "addresses": sorted(set(priv_ips + pub_ips + static_addrs)),
            })

        lb_nacls_out = []
        for nid, bound_subs in lb_nacl_subnets.items():
            ninfo = nacl_by_id.get(nid)
            if ninfo:
                lb_nacls_out.append({
                    **ninfo,
                    "bound_subnets": bound_subs,
                })

        lbs_out.append({
            "id": lb_arn,
            "load_balancer_arn": lb_arn,
            "display_name": lb_name,
            "lb_type": lb.get("Type", "-"),
            "scheme": lb.get("Scheme", "-"),
            "dns_name": lb.get("DNSName", "-"),
            "ip_address_type": lb.get("IpAddressType", "-"),
            "private_ips": priv_ips_set,
            "public_ips": pub_ips_set,
            "vpc_id": vid or "-",
            "vpc_name": vpc_names.get(vid, vid or "-"),
            "state": (lb.get("State") or {}).get("Code", "-"),
            "state_reason": (lb.get("State") or {}).get("Reason", ""),
            "canonical_hosted_zone_id": lb.get("CanonicalHostedZoneId") or "-",
            "subnets": lb_subnets_out,
            "availability_zones": azs_out,
            "security_groups": [
                sg_info_map.get(gid, {"group_id": gid, "group_name": gid, "inbound_rules": [], "outbound_rules": []})
                for gid in (lb.get("SecurityGroups") or [])
            ],
            "network_acls": lb_nacls_out,
            "listeners": listeners_out,
            "idle_timeout_sec": attrs_map.get("idle_timeout.timeout_seconds", "-"),
            "deletion_protection": attrs_map.get("deletion_protection.enabled", "false") == "true",
            "cross_zone_enabled": attrs_map.get("load_balancing.cross_zone.enabled", "-") == "true",
            "access_logs_enabled": attrs_map.get("access_logs.s3.enabled", "false") == "true",
            "access_logs_bucket": attrs_map.get("access_logs.s3.bucket", "-"),
            "created_time": _iso_or_empty(lb.get("CreatedTime")),
            "region": region,
            "account_db_id": account_db_id,
            "account_id": account_id,
            "account_label": account_label,
        })

    # 2. Target Groups & Live Target Health
    raw_tgs = _elbv2_paginate(elbv2, "describe_target_groups", "TargetGroups", warnings)
    tgs_out: List[Dict[str, Any]] = []
    for tg in raw_tgs:
        tg_arn = tg.get("TargetGroupArn", "")
        tg_name = tg.get("TargetGroupName", tg_arn)
        vid = tg.get("VpcId") or ""
        lb_arns = tg.get("LoadBalancerArns") or []
        tg_type = tg.get("TargetType") or "-"

        targets_health: List[Dict[str, Any]] = []
        try:
            th_resp = elbv2.describe_target_health(TargetGroupArn=tg_arn)
            for thd in th_resp.get("TargetHealthDescriptions", []) or []:
                t_obj = thd.get("Target") or {}
                th = thd.get("TargetHealth") or {}
                tid = t_obj.get("Id", "-")
                t_name = tid
                t_priv_ip = "-"
                t_pub_ip = ""
                t_itype = ""
                if tg_type == "instance" and tid in inst_lookup:
                    inst_m = inst_lookup[tid]
                    t_name = inst_m["display_name"]
                    t_priv_ip = inst_m["private_ip"]
                    t_pub_ip = inst_m["public_ip"]
                    t_itype = inst_m["instance_type"]
                elif tg_type == "ip":
                    b_m = ip_to_backend.get(tid) or {}
                    t_name = b_m.get("backend_name") or tid
                    t_priv_ip = b_m.get("private_ip") or tid
                    t_pub_ip = b_m.get("public_ip") or ""
                elif tg_type == "alb":
                    t_name = lb_name_by_arn.get(tid, tid.split("/")[-2] if "/" in tid else tid)
                elif tg_type == "lambda":
                    t_name = tid.split(":function:")[-1] if ":function:" in tid else tid

                targets_health.append({
                    "target_id": tid,
                    "target_name": t_name,
                    "private_ip": t_priv_ip,
                    "public_ip": t_pub_ip,
                    "instance_type": t_itype,
                    "port": t_obj.get("Port"),
                    "availability_zone": t_obj.get("AvailabilityZone") or "-",
                    "health_check_port": thd.get("HealthCheckPort") or "-",
                    "state": th.get("State", "-"),
                    "reason": th.get("Reason") or "",
                    "description": th.get("Description") or "",
                })
        except Exception:
            pass

        healthy_cnt = sum(1 for x in targets_health if x["state"] == "healthy")
        unhealthy_cnt = sum(1 for x in targets_health if x["state"] == "unhealthy")

        tgs_out.append({
            "id": tg_arn,
            "target_group_arn": tg_arn,
            "display_name": tg_name,
            "protocol": tg.get("Protocol") or "-",
            "protocol_version": tg.get("ProtocolVersion") or "-",
            "port": tg.get("Port"),
            "vpc_id": vid or "-",
            "vpc_name": vpc_names.get(vid, vid or "-"),
            "target_type": tg.get("TargetType") or "-",
            "ip_address_type": tg.get("IpAddressType") or "-",
            "load_balancer_arns": lb_arns,
            "load_balancer_names": [lb_name_by_arn.get(a, a.split("/")[-2] if "/" in a else a) for a in lb_arns],
            "health_check": {
                "enabled": bool(tg.get("HealthCheckEnabled", True)),
                "protocol": tg.get("HealthCheckProtocol") or "-",
                "port": tg.get("HealthCheckPort") or "traffic-port",
                "path": tg.get("HealthCheckPath") or "-",
                "interval_seconds": tg.get("HealthCheckIntervalSeconds"),
                "timeout_seconds": tg.get("HealthCheckTimeoutSeconds"),
                "healthy_threshold": tg.get("HealthyThresholdCount"),
                "unhealthy_threshold": tg.get("UnhealthyThresholdCount"),
                "matcher": (tg.get("Matcher") or {}).get("HttpCode") or (tg.get("Matcher") or {}).get("GrpcCode") or "-",
            },
            "targets": targets_health,
            "total_targets": len(targets_health),
            "healthy_targets": healthy_cnt,
            "unhealthy_targets": unhealthy_cnt,
            "region": region,
            "account_db_id": account_db_id,
            "account_id": account_id,
            "account_label": account_label,
        })

    # 3. Trust Stores (mTLS Trust Stores for ALB)
    trust_stores_out: List[Dict[str, Any]] = []
    if hasattr(elbv2, "describe_trust_stores"):
        try:
            raw_tss = _elbv2_paginate(elbv2, "describe_trust_stores", "TrustStores", warnings)
            for ts in raw_tss:
                ts_arn = ts.get("TrustStoreArn", "")
                ts_name = ts.get("Name", ts_arn)
                revs: List[Dict[str, Any]] = []
                assocs: List[Dict[str, Any]] = []
                if hasattr(elbv2, "describe_trust_store_revocations"):
                    try:
                        r_resp = elbv2.describe_trust_store_revocations(TrustStoreArn=ts_arn)
                        for rv in r_resp.get("TrustStoreRevocations", []) or []:
                            revs.append({
                                "revocation_id": rv.get("RevocationId"),
                                "revocation_type": rv.get("RevocationType", "-"),
                                "revoked_entries": rv.get("NumberOfRevokedEntries", 0),
                            })
                    except Exception:
                        pass
                if hasattr(elbv2, "describe_trust_store_associations"):
                    try:
                        a_resp = elbv2.describe_trust_store_associations(TrustStoreArn=ts_arn)
                        for assc in a_resp.get("TrustStoreAssociations", []) or []:
                            res_arn = assc.get("ResourceArn", "")
                            assocs.append({"resource_arn": res_arn})
                    except Exception:
                        pass

                trust_stores_out.append({
                    "id": ts_arn,
                    "trust_store_arn": ts_arn,
                    "display_name": ts_name,
                    "status": ts.get("Status", "-"),
                    "number_of_ca_certificates": ts.get("NumberOfCaCertificates", 0),
                    "total_revoked_entries": ts.get("TotalRevokedEntries", 0),
                    "revocations": revs,
                    "associations": assocs,
                    "region": region,
                    "account_db_id": account_db_id,
                    "account_id": account_id,
                    "account_label": account_label,
                })
        except Exception:
            pass

    return {
        "load_balancers": lbs_out,
        "target_groups": tgs_out,
        "trust_stores": trust_stores_out,
    }


def sync_aws_account_lb(account_cfg: Dict[str, Any]) -> Dict[str, Any]:
    """Sync live AWS ELBv2 Load Balancers, Target Groups, and Trust Stores."""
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
        "load_balancers": [],
        "target_groups": [],
        "trust_stores": [],
    }
    region_errors: List[str] = []

    for region in target_regions:
        try:
            reg_session = _build_boto_session(cfg, region_name=region)
            res = _sync_aws_lb_region(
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
