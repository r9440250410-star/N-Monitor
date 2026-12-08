"""
AWS STS Authentication & Amazon VPC Live Collector.

Strictly NO MOCK DATA. All identity validation and VPC inventory come directly
from AWS STS, IAM (optional alias lookup), and EC2 VPC APIs via boto3.
"""

from datetime import datetime, timezone
from typing import Any, Dict, List, Optional, Tuple
import boto3
from botocore.config import Config
from botocore.exceptions import BotoCoreError, ClientError, NoCredentialsError

BOTO_CONFIG = Config(
    connect_timeout=10,
    read_timeout=25,
    retries={"max_attempts": 3, "mode": "standard"},
)

AWS_STANDARD_REGIONS = [
    "us-east-1",
    "us-east-2",
    "us-west-1",
    "us-west-2",
    "ap-south-1",
    "ap-south-2",
    "ap-southeast-1",
    "ap-southeast-2",
    "ap-southeast-3",
    "ap-northeast-1",
    "ap-northeast-2",
    "ap-northeast-3",
    "ca-central-1",
    "eu-central-1",
    "eu-central-2",
    "eu-west-1",
    "eu-west-2",
    "eu-west-3",
    "eu-north-1",
    "eu-south-1",
    "me-south-1",
    "me-central-1",
    "sa-east-1",
    "af-south-1",
]

IP_PROTOCOL_NAMES = {
    "-1": "All Traffic",
    "1": "ICMP",
    "6": "TCP",
    "17": "UDP",
    "47": "GRE",
    "50": "ESP",
    "51": "AH",
    "58": "ICMPv6",
}


def utc_now_iso() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _extract_name_tag(tags: Optional[List[Dict[str, Any]]], fallback: str = "") -> str:
    for tag in tags or []:
        if tag.get("Key") == "Name" and tag.get("Value"):
            return str(tag["Value"]).strip()
    return fallback


def _tags_to_dict(tags: Optional[List[Dict[str, Any]]]) -> Dict[str, str]:
    out: Dict[str, str] = {}
    for tag in tags or []:
        k = tag.get("Key")
        if k:
            out[str(k)] = str(tag.get("Value") or "")
    return out


def normalize_aws_account_fields(item: Dict[str, Any]) -> Dict[str, Any]:
    out = dict(item)
    out["provider"] = "AWS"
    out["auth_mode"] = (out.get("auth_mode") or "access_key").strip().lower()
    if out["auth_mode"] not in ("access_key", "assume_role", "instance_profile"):
        out["auth_mode"] = "access_key"
    out["account_label"] = (out.get("account_label") or "").strip()
    out["access_key_id"] = (out.get("access_key_id") or "").strip()
    out["secret_access_key"] = (out.get("secret_access_key") or "").strip()
    out["session_token"] = (out.get("session_token") or "").strip()
    out["role_arn"] = (out.get("role_arn") or "").strip()
    out["external_id"] = (out.get("external_id") or "").strip()
    out["role_session_name"] = (out.get("role_session_name") or "n-monitor-session").strip() or "n-monitor-session"
    out["region"] = (out.get("region") or "us-east-1").strip() or "us-east-1"
    out["sync_all_regions"] = bool(out.get("sync_all_regions", False))
    regions = out.get("regions") or [out["region"]]
    if isinstance(regions, str):
        regions = [r.strip() for r in regions.split(",") if r.strip()]
    out["regions"] = sorted(set([str(r).strip() for r in regions if str(r).strip()])) or [out["region"]]
    out["enabled"] = bool(out.get("enabled", True))
    return out


def _build_boto_session(account_cfg: Dict[str, Any], region_name: Optional[str] = None) -> boto3.Session:
    """
    Build a boto3 Session using IAM Access Keys, AssumeRole, or Default Credential Chain (Instance Profile).
    """
    cfg = normalize_aws_account_fields(account_cfg)
    region = region_name or cfg["region"]
    auth_mode = cfg["auth_mode"]

    if auth_mode == "access_key":
        kwargs: Dict[str, Any] = {
            "aws_access_key_id": cfg["access_key_id"],
            "aws_secret_access_key": cfg["secret_access_key"],
            "region_name": region,
        }
        if cfg["session_token"]:
            kwargs["aws_session_token"] = cfg["session_token"]
        return boto3.Session(**kwargs)

    # Base session for assume_role or instance_profile
    if cfg["access_key_id"] and cfg["secret_access_key"]:
        base_kwargs: Dict[str, Any] = {
            "aws_access_key_id": cfg["access_key_id"],
            "aws_secret_access_key": cfg["secret_access_key"],
            "region_name": region,
        }
        if cfg["session_token"]:
            base_kwargs["aws_session_token"] = cfg["session_token"]
        base_session = boto3.Session(**base_kwargs)
    else:
        base_session = boto3.Session(region_name=region)

    if auth_mode == "assume_role" or (auth_mode == "instance_profile" and cfg["role_arn"]):
        if not cfg["role_arn"]:
            raise ValueError("Role ARN is required for STS AssumeRole authentication.")
        sts_client = base_session.client("sts", region_name=region, config=BOTO_CONFIG)
        assume_kwargs: Dict[str, Any] = {
            "RoleArn": cfg["role_arn"],
            "RoleSessionName": cfg["role_session_name"],
            "DurationSeconds": 3600,
        }
        if cfg["external_id"]:
            assume_kwargs["ExternalId"] = cfg["external_id"]
        creds = sts_client.assume_role(**assume_kwargs)["Credentials"]
        return boto3.Session(
            aws_access_key_id=creds["AccessKeyId"],
            aws_secret_access_key=creds["SecretAccessKey"],
            aws_session_token=creds["SessionToken"],
            region_name=region,
        )

    return base_session


def validate_aws_credentials(account_cfg: Dict[str, Any]) -> Tuple[bool, Dict[str, Any]]:
    """
    Validate AWS credentials via sts:GetCallerIdentity and ec2:DescribeRegions / ec2:DescribeVpcs.
    Returns (is_valid, info_dict).
    """
    cfg = normalize_aws_account_fields(account_cfg)
    region = cfg["region"]
    try:
        session = _build_boto_session(cfg, region_name=region)
        sts = session.client("sts", region_name=region, config=BOTO_CONFIG)
        ident = sts.get_caller_identity()
        account_id = ident.get("Account", "")
        caller_arn = ident.get("Arn", "")
        user_id = ident.get("UserId", "")

        account_alias = ""
        try:
            iam = session.client("iam", region_name=region, config=BOTO_CONFIG)
            aliases = iam.list_account_aliases().get("AccountAliases", [])
            if aliases:
                account_alias = aliases[0]
        except Exception:
            # iam:ListAccountAliases is optional; minimal VPC ReadOnly roles may omit it
            pass

        ec2 = session.client("ec2", region_name=region, config=BOTO_CONFIG)
        # Verify VPC read access in the selected Primary Region
        ec2.describe_vpcs(MaxResults=5)

        enabled_regions = [region]
        try:
            reg_resp = ec2.describe_regions(AllRegions=False)
            discovered = sorted(
                [r["RegionName"] for r in reg_resp.get("Regions", []) if r.get("RegionName")]
            )
            if discovered:
                enabled_regions = discovered
        except Exception:
            # ec2:DescribeRegions is optional when Primary Region is explicitly selected
            pass

        display_name = cfg["account_label"] or account_alias or f"AWS-{account_id}"
        return True, {
            "account_id": account_id,
            "account_alias": account_alias,
            "account_name": display_name,
            "caller_arn": caller_arn,
            "user_id": user_id,
            "region": region,
            "enabled_regions": enabled_regions,
            "message": f"Authenticated to AWS Account {account_id} ({caller_arn}) in {region}.",
        }
    except NoCredentialsError:
        return False, {
            "message": "No AWS credentials found. Provide Access Key/Secret Key, Role ARN, or attach an EC2 IAM Instance Profile."
        }
    except ClientError as exc:
        err = exc.response.get("Error", {})
        code = err.get("Code", "ClientError")
        msg = err.get("Message", str(exc))
        return False, {"message": f"AWS Error ({code}): {msg}"}
    except (BotoCoreError, ValueError) as exc:
        return False, {"message": f"AWS authentication error: {exc}"}
    except Exception as exc:
        return False, {"message": f"Unexpected AWS validation error: {exc}"}


def _paginate_ec2(ec2_client: Any, op_name: str, result_key: str, **kwargs: Any) -> List[Dict[str, Any]]:
    items: List[Dict[str, Any]] = []
    if ec2_client.can_paginate(op_name):
        paginator = ec2_client.get_paginator(op_name)
        for page in paginator.paginate(**kwargs):
            items.extend(page.get(result_key, []) or [])
    else:
        resp = getattr(ec2_client, op_name)(**kwargs)
        items.extend(resp.get(result_key, []) or [])
    return items


def _format_protocol(proto: Any) -> str:
    p = str(proto if proto is not None else "-1").strip()
    if p in IP_PROTOCOL_NAMES:
        return IP_PROTOCOL_NAMES[p]
    upper = p.upper()
    if upper in ("TCP", "UDP", "ICMP", "ICMPV6"):
        return upper
    return f"Proto {p}"


def _format_ports(from_port: Optional[int], to_port: Optional[int], proto: str) -> str:
    if str(proto) == "-1":
        return "All"
    if from_port is None and to_port is None:
        return "All"
    if from_port == -1 and to_port == -1:
        return "All"
    if str(proto) in ("1", "58"):
        return f"Type {from_port if from_port is not None else 'All'} / Code {to_port if to_port is not None else 'All'}"
    if from_port == to_port:
        return str(from_port)
    return f"{from_port}-{to_port}"


def _format_sg_rules(permissions: List[Dict[str, Any]], direction: str) -> List[Dict[str, Any]]:
    rules: List[Dict[str, Any]] = []
    for perm in permissions or []:
        proto_raw = str(perm.get("IpProtocol", "-1"))
        proto_name = _format_protocol(proto_raw)
        port_range = _format_ports(perm.get("FromPort"), perm.get("ToPort"), proto_raw)

        for ip_range in perm.get("IpRanges", []) or []:
            rules.append({
                "direction": direction,
                "protocol": proto_name,
                "port_range": port_range,
                "target": ip_range.get("CidrIp", "-"),
                "target_type": "IPv4 CIDR",
                "description": ip_range.get("Description", "") or "-",
            })
        for ip6_range in perm.get("Ipv6Ranges", []) or []:
            rules.append({
                "direction": direction,
                "protocol": proto_name,
                "port_range": port_range,
                "target": ip6_range.get("CidrIpv6", "-"),
                "target_type": "IPv6 CIDR",
                "description": ip6_range.get("Description", "") or "-",
            })
        for grp in perm.get("UserIdGroupPairs", []) or []:
            gid = grp.get("GroupId") or grp.get("GroupName") or "-"
            owner = grp.get("UserId")
            target_str = f"{gid} (Account {owner})" if owner else gid
            rules.append({
                "direction": direction,
                "protocol": proto_name,
                "port_range": port_range,
                "target": target_str,
                "target_type": "Security Group",
                "description": grp.get("Description", "") or "-",
            })
        for pl in perm.get("PrefixListIds", []) or []:
            rules.append({
                "direction": direction,
                "protocol": proto_name,
                "port_range": port_range,
                "target": pl.get("PrefixListId", "-"),
                "target_type": "Prefix List",
                "description": pl.get("Description", "") or "-",
            })
    return rules


def _format_route_target(route: Dict[str, Any]) -> Tuple[str, str]:
    target_fields = [
        ("GatewayId", "Gateway"),
        ("NatGatewayId", "NAT Gateway"),
        ("TransitGatewayId", "Transit Gateway"),
        ("VpcPeeringConnectionId", "VPC Peering"),
        ("EgressOnlyInternetGatewayId", "Egress-Only IGW"),
        ("NetworkInterfaceId", "Network Interface"),
        ("InstanceId", "EC2 Instance"),
        ("LocalGatewayId", "Local Gateway"),
        ("CarrierGatewayId", "Carrier Gateway"),
        ("CoreNetworkArn", "Cloud WAN Core Network"),
    ]
    for key, label in target_fields:
        val = route.get(key)
        if val:
            if val == "local":
                return "local", "Local VPC"
            return str(val), label
    return "-", "Unknown"


def _safe_paginate_ec2(
    ec2_client: Any,
    op_name: str,
    result_key: str,
    warnings: Optional[List[str]] = None,
    **kwargs: Any,
) -> List[Dict[str, Any]]:
    try:
        return _paginate_ec2(ec2_client, op_name, result_key, **kwargs)
    except ClientError as exc:
        code = (exc.response.get("Error") or {}).get("Code", "")
        if code in ("UnauthorizedOperation", "AccessDenied", "AccessDeniedException"):
            if warnings is not None:
                warnings.append(f"ec2:{op_name} not permitted")
            return []
        raise
    except Exception:
        return []


def _sync_aws_region(
    session: boto3.Session,
    account_id: str,
    account_db_id: str,
    account_label: str,
    region: str,
) -> Dict[str, Any]:
    ec2 = session.client("ec2", region_name=region, config=BOTO_CONFIG)
    warnings: List[str] = []

    raw_vpcs = _paginate_ec2(ec2, "describe_vpcs", "Vpcs")
    raw_subnets = _safe_paginate_ec2(ec2, "describe_subnets", "Subnets", warnings)
    raw_rts = _safe_paginate_ec2(ec2, "describe_route_tables", "RouteTables", warnings)
    raw_sgs = _safe_paginate_ec2(ec2, "describe_security_groups", "SecurityGroups", warnings)
    raw_nacls = _safe_paginate_ec2(ec2, "describe_network_acls", "NetworkAcls", warnings)
    raw_igws = _safe_paginate_ec2(ec2, "describe_internet_gateways", "InternetGateways", warnings)
    raw_nats = _safe_paginate_ec2(ec2, "describe_nat_gateways", "NatGateways", warnings)
    raw_endpoints = _safe_paginate_ec2(ec2, "describe_vpc_endpoints", "VpcEndpoints", warnings)
    raw_peering = _safe_paginate_ec2(ec2, "describe_vpc_peering_connections", "VpcPeeringConnections", warnings)

    try:
        raw_eigws = _paginate_ec2(ec2, "describe_egress_only_internet_gateways", "EgressOnlyInternetGateways")
    except Exception:
        raw_eigws = []
    try:
        raw_vgws = ec2.describe_vpn_gateways().get("VpnGateways", []) or []
    except Exception:
        raw_vgws = []
    try:
        raw_tgws = _paginate_ec2(ec2, "describe_transit_gateways", "TransitGateways")
        raw_tgw_atts = _paginate_ec2(ec2, "describe_transit_gateway_attachments", "TransitGatewayAttachments")
    except Exception:
        raw_tgws = []
        raw_tgw_atts = []
    try:
        raw_dhcp = ec2.describe_dhcp_options().get("DhcpOptions", []) or []
    except Exception:
        raw_dhcp = []
    try:
        raw_enis = _paginate_ec2(ec2, "describe_network_interfaces", "NetworkInterfaces")
    except Exception:
        raw_enis = []

    dhcp_map: Dict[str, Dict[str, Any]] = {}
    for d in raw_dhcp:
        did = d.get("DhcpOptionsId", "")
        opts: Dict[str, List[str]] = {}
        for cfg in d.get("DhcpConfigurations", []) or []:
            key = cfg.get("Key", "")
            vals = [v.get("Value", "") for v in (cfg.get("Values") or []) if v.get("Value")]
            if key:
                opts[key] = vals
        dhcp_map[did] = opts

    # Map VPC ID -> Name & primary CIDR
    vpc_meta: Dict[str, Dict[str, Any]] = {}
    vpcs_out: List[Dict[str, Any]] = []
    for v in raw_vpcs:
        vid = v.get("VpcId", "")
        vname = _extract_name_tag(v.get("Tags"), vid)
        cidrs = [
            {
                "cidr": c.get("CidrBlock", ""),
                "state": (c.get("CidrBlockState") or {}).get("State", "associated"),
            }
            for c in (v.get("CidrBlockAssociationSet") or [])
            if c.get("CidrBlock")
        ]
        if not cidrs and v.get("CidrBlock"):
            cidrs = [{"cidr": v["CidrBlock"], "state": "associated"}]
        ipv6_cidrs = [
            {
                "cidr": c.get("Ipv6CidrBlock", ""),
                "state": (c.get("Ipv6CidrBlockState") or {}).get("State", "associated"),
            }
            for c in (v.get("Ipv6CidrBlockAssociationSet") or [])
            if c.get("Ipv6CidrBlock")
        ]

        dns_support = None
        dns_hostnames = None
        try:
            dns_support = ec2.describe_vpc_attribute(VpcId=vid, Attribute="enableDnsSupport").get("EnableDnsSupport", {}).get("Value")
            dns_hostnames = ec2.describe_vpc_attribute(VpcId=vid, Attribute="enableDnsHostnames").get("EnableDnsHostnames", {}).get("Value")
        except Exception:
            pass

        dhcp_id = v.get("DhcpOptionsId", "")
        vpc_obj = {
            "id": vid,
            "vpc_id": vid,
            "display_name": vname,
            "account_db_id": account_db_id,
            "account_id": account_id,
            "account_label": account_label,
            "owner_id": v.get("OwnerId", account_id),
            "region": region,
            "state": v.get("State", "available"),
            "cidr_block": v.get("CidrBlock", ""),
            "cidr_blocks": [c["cidr"] for c in cidrs],
            "cidr_associations": cidrs,
            "ipv6_cidr_blocks": [c["cidr"] for c in ipv6_cidrs],
            "is_default": bool(v.get("IsDefault", False)),
            "instance_tenancy": v.get("InstanceTenancy", "default"),
            "dhcp_options_id": dhcp_id,
            "dhcp_options": dhcp_map.get(dhcp_id, {}),
            "enable_dns_support": dns_support,
            "enable_dns_hostnames": dns_hostnames,
            "tags": _tags_to_dict(v.get("Tags")),
        }
        vpc_meta[vid] = vpc_obj
        vpcs_out.append(vpc_obj)

    # Index route tables & determine main route table + public route detection per RT
    rt_by_id: Dict[str, Dict[str, Any]] = {}
    main_rt_by_vpc: Dict[str, Dict[str, Any]] = {}
    subnet_to_rt: Dict[str, Dict[str, Any]] = {}
    rts_out: List[Dict[str, Any]] = []

    for rt in raw_rts:
        rt_id = rt.get("RouteTableId", "")
        vid = rt.get("VpcId", "")
        rt_name = _extract_name_tag(rt.get("Tags"), rt_id)
        is_main = False
        assoc_subnets: List[str] = []
        assoc_gateways: List[str] = []
        for assoc in rt.get("Associations", []) or []:
            if assoc.get("Main"):
                is_main = True
            if assoc.get("SubnetId"):
                assoc_subnets.append(assoc["SubnetId"])
            if assoc.get("GatewayId"):
                assoc_gateways.append(assoc["GatewayId"])

        routes_out: List[Dict[str, Any]] = []
        has_igw_default_route = False
        for r in rt.get("Routes", []) or []:
            dest = (
                r.get("DestinationCidrBlock")
                or r.get("DestinationIpv6CidrBlock")
                or r.get("DestinationPrefixListId")
                or "-"
            )
            target_id, target_type = _format_route_target(r)
            state = r.get("State", "active")
            if dest in ("0.0.0.0/0", "::/0") and target_id.startswith("igw-") and state == "active":
                has_igw_default_route = True
            routes_out.append({
                "destination": dest,
                "target": target_id,
                "target_type": target_type,
                "origin": r.get("Origin", "-"),
                "state": state,
            })

        rt_obj = {
            "id": rt_id,
            "route_table_id": rt_id,
            "display_name": rt_name,
            "vpc_id": vid,
            "vpc_name": (vpc_meta.get(vid) or {}).get("display_name", vid),
            "account_db_id": account_db_id,
            "account_id": account_id,
            "account_label": account_label,
            "region": region,
            "is_main": is_main,
            "associated_subnet_ids": assoc_subnets,
            "associated_gateway_ids": assoc_gateways,
            "propagating_vgws": [p.get("GatewayId") for p in (rt.get("PropagatingVgws") or []) if p.get("GatewayId")],
            "routes": routes_out,
            "has_igw_default_route": has_igw_default_route,
            "tags": _tags_to_dict(rt.get("Tags")),
        }
        rt_by_id[rt_id] = rt_obj
        if is_main and vid:
            main_rt_by_vpc[vid] = rt_obj
        for sid in assoc_subnets:
            subnet_to_rt[sid] = rt_obj
        rts_out.append(rt_obj)

    # Index NACL association by subnet
    subnet_to_nacl: Dict[str, Dict[str, str]] = {}
    nacls_out: List[Dict[str, Any]] = []
    for nacl in raw_nacls:
        nacl_id = nacl.get("NetworkAclId", "")
        vid = nacl.get("VpcId", "")
        nacl_name = _extract_name_tag(nacl.get("Tags"), nacl_id)
        assoc_subs = [a.get("SubnetId") for a in (nacl.get("Associations") or []) if a.get("SubnetId")]
        for sid in assoc_subs:
            subnet_to_nacl[sid] = {"id": nacl_id, "name": nacl_name}

        entries_in: List[Dict[str, Any]] = []
        entries_out: List[Dict[str, Any]] = []
        for entry in sorted(nacl.get("Entries", []) or [], key=lambda e: int(e.get("RuleNumber", 0))):
            rnum = int(entry.get("RuleNumber", 0))
            pr = entry.get("PortRange") or {}
            proto_raw = str(entry.get("Protocol", "-1"))
            icmp = entry.get("IcmpTypeCode") or {}
            icmp_str = ""
            if icmp:
                icmp_str = f"Type {icmp.get('Type', 'All')} / Code {icmp.get('Code', 'All')}"
            rec = {
                "rule_number": "*" if rnum == 32767 else str(rnum),
                "rule_action": str(entry.get("RuleAction", "")).upper(),
                "protocol": _format_protocol(proto_raw),
                "port_range": icmp_str or _format_ports(pr.get("From"), pr.get("To"), proto_raw),
                "cidr": entry.get("CidrBlock") or entry.get("Ipv6CidrBlock") or "-",
                "direction": "OUTBOUND" if entry.get("Egress") else "INBOUND",
            }
            if entry.get("Egress"):
                entries_out.append(rec)
            else:
                entries_in.append(rec)

        nacls_out.append({
            "id": nacl_id,
            "network_acl_id": nacl_id,
            "display_name": nacl_name,
            "vpc_id": vid,
            "vpc_name": (vpc_meta.get(vid) or {}).get("display_name", vid),
            "account_db_id": account_db_id,
            "account_id": account_id,
            "account_label": account_label,
            "region": region,
            "is_default": bool(nacl.get("IsDefault", False)),
            "associated_subnet_ids": assoc_subs,
            "inbound_rules": entries_in,
            "outbound_rules": entries_out,
            "tags": _tags_to_dict(nacl.get("Tags")),
        })

    # Subnets
    subnet_name_map: Dict[str, str] = {}
    subnets_out: List[Dict[str, Any]] = []
    for s in raw_subnets:
        sid = s.get("SubnetId", "")
        vid = s.get("VpcId", "")
        sname = _extract_name_tag(s.get("Tags"), sid)
        subnet_name_map[sid] = sname
        eff_rt = subnet_to_rt.get(sid) or main_rt_by_vpc.get(vid)
        is_public = bool(eff_rt and eff_rt.get("has_igw_default_route"))
        nacl_ref = subnet_to_nacl.get(sid) or {}
        ipv6_list = [
            c.get("Ipv6CidrBlock")
            for c in (s.get("Ipv6CidrBlockAssociationSet") or [])
            if c.get("Ipv6CidrBlock")
        ]
        subnets_out.append({
            "id": sid,
            "subnet_id": sid,
            "display_name": sname,
            "vpc_id": vid,
            "vpc_name": (vpc_meta.get(vid) or {}).get("display_name", vid),
            "account_db_id": account_db_id,
            "account_id": account_id,
            "account_label": account_label,
            "region": region,
            "availability_zone": s.get("AvailabilityZone", "-"),
            "availability_zone_id": s.get("AvailabilityZoneId", "-"),
            "cidr_block": s.get("CidrBlock", "-"),
            "ipv6_cidr_blocks": ipv6_list,
            "available_ip_count": s.get("AvailableIpAddressCount", 0),
            "map_public_ip_on_launch": bool(s.get("MapPublicIpOnLaunch", False)),
            "default_for_az": bool(s.get("DefaultForAz", False)),
            "subnet_access": "Public" if is_public else "Private",
            "route_table_id": eff_rt["id"] if eff_rt else "-",
            "route_table_name": eff_rt["display_name"] if eff_rt else "-",
            "route_table_is_main": bool(eff_rt and eff_rt.get("is_main") and sid not in subnet_to_rt),
            "network_acl_id": nacl_ref.get("id", "-"),
            "network_acl_name": nacl_ref.get("name", "-"),
            "state": s.get("State", "available"),
            "tags": _tags_to_dict(s.get("Tags")),
        })

    # Attach subnet display names onto route tables and NACLs
    for rt in rts_out:
        rt["associated_subnet_names"] = [subnet_name_map.get(sid, sid) for sid in rt["associated_subnet_ids"]]
    for nacl in nacls_out:
        nacl["associated_subnet_names"] = [subnet_name_map.get(sid, sid) for sid in nacl["associated_subnet_ids"]]

    # Index ENIs per Security Group
    sg_enis: Dict[str, List[Dict[str, Any]]] = {}
    for eni in raw_enis:
        eni_id = eni.get("NetworkInterfaceId", "")
        att = eni.get("Attachment") or {}
        assoc = eni.get("Association") or {}
        eni_rec = {
            "eni_id": eni_id,
            "interface_type": eni.get("InterfaceType", "interface"),
            "instance_id": att.get("InstanceId") or "-",
            "description": eni.get("Description") or "-",
            "private_ip": eni.get("PrivateIpAddress") or "-",
            "public_ip": assoc.get("PublicIp") or "",
            "subnet_id": eni.get("SubnetId") or "-",
            "subnet_name": subnet_name_map.get(eni.get("SubnetId", ""), eni.get("SubnetId", "-")),
            "status": eni.get("Status", "-"),
        }
        for grp in eni.get("Groups", []) or []:
            gid = grp.get("GroupId")
            if gid:
                sg_enis.setdefault(gid, []).append(eni_rec)

    # Security Groups
    sgs_out: List[Dict[str, Any]] = []
    for sg in raw_sgs:
        gid = sg.get("GroupId", "")
        vid = sg.get("VpcId", "")
        gname = sg.get("GroupName", gid)
        tag_name = _extract_name_tag(sg.get("Tags"), "")
        inbound = _format_sg_rules(sg.get("IpPermissions", []), "INBOUND")
        outbound = _format_sg_rules(sg.get("IpPermissionsEgress", []), "OUTBOUND")
        sgs_out.append({
            "id": gid,
            "group_id": gid,
            "display_name": tag_name or gname,
            "group_name": gname,
            "description": sg.get("Description", "") or "-",
            "vpc_id": vid,
            "vpc_name": (vpc_meta.get(vid) or {}).get("display_name", vid),
            "account_db_id": account_db_id,
            "account_id": account_id,
            "account_label": account_label,
            "region": region,
            "inbound_rules": inbound,
            "outbound_rules": outbound,
            "attached_enis": sg_enis.get(gid, []),
            "tags": _tags_to_dict(sg.get("Tags")),
        })

    # Gateways & Peering
    gateways_out: List[Dict[str, Any]] = []

    for igw in raw_igws:
        igw_id = igw.get("InternetGatewayId", "")
        name = _extract_name_tag(igw.get("Tags"), igw_id)
        atts = igw.get("Attachments", []) or []
        if not atts:
            gateways_out.append({
                "id": igw_id,
                "display_name": name,
                "gateway_type": "Internet Gateway",
                "vpc_id": "",
                "vpc_name": "Detached",
                "account_db_id": account_db_id,
                "account_id": account_id,
                "account_label": account_label,
                "region": region,
                "state": "detached",
                "details": "Not attached to any VPC",
            })
        else:
            for a in atts:
                vid = a.get("VpcId", "")
                gateways_out.append({
                    "id": igw_id,
                    "display_name": name,
                    "gateway_type": "Internet Gateway",
                    "vpc_id": vid,
                    "vpc_name": (vpc_meta.get(vid) or {}).get("display_name", vid),
                    "account_db_id": account_db_id,
                    "account_id": account_id,
                    "account_label": account_label,
                    "region": region,
                    "state": a.get("State", "available"),
                    "details": f"Attached to {vid} ({a.get('State', 'available')})",
                })

    for nat in raw_nats:
        nat_id = nat.get("NatGatewayId", "")
        vid = nat.get("VpcId", "")
        sid = nat.get("SubnetId", "")
        name = _extract_name_tag(nat.get("Tags"), nat_id)
        addrs = nat.get("NatGatewayAddresses", []) or []
        pub_ips = [a.get("PublicIp") for a in addrs if a.get("PublicIp")]
        priv_ips = [a.get("PrivateIp") for a in addrs if a.get("PrivateIp")]
        conn_type = nat.get("ConnectivityType", "public")
        detail_parts = [f"Connectivity: {conn_type}", f"Subnet: {subnet_name_map.get(sid, sid)}"]
        if pub_ips:
            detail_parts.append(f"Public IP: {', '.join(pub_ips)}")
        if priv_ips:
            detail_parts.append(f"Private IP: {', '.join(priv_ips)}")
        gateways_out.append({
            "id": nat_id,
            "display_name": name,
            "gateway_type": "NAT Gateway",
            "vpc_id": vid,
            "vpc_name": (vpc_meta.get(vid) or {}).get("display_name", vid),
            "account_db_id": account_db_id,
            "account_id": account_id,
            "account_label": account_label,
            "region": region,
            "state": nat.get("State", "available"),
            "connectivity_type": conn_type,
            "subnet_id": sid,
            "public_ips": pub_ips,
            "private_ips": priv_ips,
            "details": " | ".join(detail_parts),
        })

    for eigw in raw_eigws:
        eid = eigw.get("EgressOnlyInternetGatewayId", "")
        name = _extract_name_tag(eigw.get("Tags"), eid)
        atts = eigw.get("Attachments", []) or []
        vid = atts[0].get("VpcId", "") if atts else ""
        gateways_out.append({
            "id": eid,
            "display_name": name,
            "gateway_type": "Egress-Only IGW",
            "vpc_id": vid,
            "vpc_name": (vpc_meta.get(vid) or {}).get("display_name", vid or "Detached"),
            "account_db_id": account_db_id,
            "account_id": account_id,
            "account_label": account_label,
            "region": region,
            "state": atts[0].get("State", "attached") if atts else "detached",
            "details": "IPv6 outbound-only internet gateway",
        })

    for vgw in raw_vgws:
        vgw_id = vgw.get("VpnGatewayId", "")
        name = _extract_name_tag(vgw.get("Tags"), vgw_id)
        atts = vgw.get("VpcAttachments", []) or []
        vid = atts[0].get("VpcId", "") if atts else ""
        asn = vgw.get("AmazonSideAsn")
        gateways_out.append({
            "id": vgw_id,
            "display_name": name,
            "gateway_type": "Virtual Private Gateway",
            "vpc_id": vid,
            "vpc_name": (vpc_meta.get(vid) or {}).get("display_name", vid or "Detached"),
            "account_db_id": account_db_id,
            "account_id": account_id,
            "account_label": account_label,
            "region": region,
            "state": vgw.get("State", "available"),
            "details": f"Type: {vgw.get('Type', 'ipsec.1')}" + (f" | Amazon ASN: {asn}" if asn else ""),
        })

    # Transit Gateways & Attachments
    tgw_atts_by_id: Dict[str, List[Dict[str, Any]]] = {}
    for att in raw_tgw_atts:
        tgw_id = att.get("TransitGatewayId", "")
        tgw_atts_by_id.setdefault(tgw_id, []).append(att)

    for tgw in raw_tgws:
        tgw_id = tgw.get("TransitGatewayId", "")
        name = _extract_name_tag(tgw.get("Tags"), tgw_id)
        atts = tgw_atts_by_id.get(tgw_id, [])
        vpc_atts = [a for a in atts if a.get("ResourceType") == "vpc"]
        opts = tgw.get("Options") or {}
        asn = opts.get("AmazonSideAsn", "-")
        if vpc_atts:
            for a in vpc_atts:
                vid = a.get("ResourceId", "")
                gateways_out.append({
                    "id": f"{tgw_id}:{a.get('TransitGatewayAttachmentId', vid)}",
                    "display_name": name,
                    "gateway_type": "Transit Gateway",
                    "vpc_id": vid,
                    "vpc_name": (vpc_meta.get(vid) or {}).get("display_name", vid),
                    "account_db_id": account_db_id,
                    "account_id": account_id,
                    "account_label": account_label,
                    "region": region,
                    "state": a.get("State", tgw.get("State", "available")),
                    "details": f"Attachment: {a.get('TransitGatewayAttachmentId', '-')} | ASN: {asn} | Total Attachments: {len(atts)}",
                })
        else:
            gateways_out.append({
                "id": tgw_id,
                "display_name": name,
                "gateway_type": "Transit Gateway",
                "vpc_id": "",
                "vpc_name": "Region / Account Level",
                "account_db_id": account_db_id,
                "account_id": account_id,
                "account_label": account_label,
                "region": region,
                "state": tgw.get("State", "available"),
                "details": f"ASN: {asn} | Attachments: {len(atts)}",
            })

    # VPC Peering Connections
    for pcx in raw_peering:
        pcx_id = pcx.get("VpcPeeringConnectionId", "")
        name = _extract_name_tag(pcx.get("Tags"), pcx_id)
        req = pcx.get("RequesterVpcInfo") or {}
        acc = pcx.get("AccepterVpcInfo") or {}
        st = (pcx.get("Status") or {}).get("Code", "unknown")
        req_vpc = req.get("VpcId", "-")
        acc_vpc = acc.get("VpcId", "-")
        vid = req_vpc if req_vpc in vpc_meta else (acc_vpc if acc_vpc in vpc_meta else req_vpc)
        gateways_out.append({
            "id": pcx_id,
            "display_name": name,
            "gateway_type": "VPC Peering",
            "vpc_id": vid,
            "vpc_name": (vpc_meta.get(vid) or {}).get("display_name", vid),
            "account_db_id": account_db_id,
            "account_id": account_id,
            "account_label": account_label,
            "region": region,
            "state": st,
            "details": f"{req_vpc} ({req.get('CidrBlock', '-')}) <-> {acc_vpc} ({acc.get('CidrBlock', '-')})",
        })

    # VPC Endpoints (AWS PrivateLink / Gateway Endpoints)
    endpoints_out: List[Dict[str, Any]] = []
    for ep in raw_endpoints:
        ep_id = ep.get("VpcEndpointId", "")
        vid = ep.get("VpcId", "")
        name = _extract_name_tag(ep.get("Tags"), ep_id)
        dns_names = [d.get("DnsName") for d in (ep.get("DnsEntries") or []) if d.get("DnsName")]
        endpoints_out.append({
            "id": ep_id,
            "vpc_endpoint_id": ep_id,
            "display_name": name,
            "vpc_id": vid,
            "vpc_name": (vpc_meta.get(vid) or {}).get("display_name", vid),
            "account_db_id": account_db_id,
            "account_id": account_id,
            "account_label": account_label,
            "region": region,
            "service_name": ep.get("ServiceName", "-"),
            "endpoint_type": ep.get("VpcEndpointType", "-"),
            "state": ep.get("State", "-"),
            "private_dns_enabled": bool(ep.get("PrivateDnsEnabled", False)),
            "subnet_ids": ep.get("SubnetIds", []) or [],
            "subnet_names": [subnet_name_map.get(sid, sid) for sid in (ep.get("SubnetIds") or [])],
            "route_table_ids": ep.get("RouteTableIds", []) or [],
            "security_group_ids": [g.get("GroupId") for g in (ep.get("Groups") or []) if g.get("GroupId")],
            "dns_names": dns_names[:3],
            "tags": _tags_to_dict(ep.get("Tags")),
        })

    return {
        "vpcs": vpcs_out,
        "subnets": subnets_out,
        "route_tables": rts_out,
        "security_groups": sgs_out,
        "network_acls": nacls_out,
        "gateways": gateways_out,
        "endpoints": endpoints_out,
    }


def sync_aws_account_vpc(account_cfg: Dict[str, Any]) -> Dict[str, Any]:
    """
    Sync live Amazon VPC resources for one authenticated AWS account across its selected regions.
    """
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
        "vpcs": [],
        "subnets": [],
        "route_tables": [],
        "security_groups": [],
        "network_acls": [],
        "gateways": [],
        "endpoints": [],
    }
    region_errors: List[str] = []

    for region in target_regions:
        try:
            reg_session = _build_boto_session(cfg, region_name=region)
            res = _sync_aws_region(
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
