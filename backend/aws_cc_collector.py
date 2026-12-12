"""
AWS Customer Connectivity Collector (Virtual Private Network & Transit Gateways).

Strictly NO MOCK DATA. All inventory comes directly from AWS EC2 VPN & Transit Gateway APIs:
- Virtual Private Network:
  - describe_customer_gateways
  - describe_vpn_gateways
  - describe_vpn_concentrators (when supported by botocore/region)
  - describe_vpn_connections (including VgwTelemetry tunnel UP/DOWN status & routes)
  - describe_client_vpn_endpoints, describe_client_vpn_target_networks
- Transit Gateways:
  - describe_transit_gateways
  - describe_transit_gateway_attachments
  - describe_transit_gateway_policy_tables
  - describe_transit_gateway_route_tables, search_transit_gateway_routes
  - describe_transit_gateway_multicast_domains
  - describe_transit_gateway_metering_policies (when supported by botocore/region)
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


def _safe_ec2_call(client: Any, op_name: str, result_key: str, warnings: List[str], **kwargs: Any) -> List[Dict[str, Any]]:
    """Call EC2 paginator or direct operation gracefully (handles older botocore / unsupported regional APIs)."""
    if not hasattr(client, op_name):
        return []
    try:
        if client.can_paginate(op_name):
            return _safe_paginate_ec2(client, op_name, result_key, warnings, **kwargs)
        resp = getattr(client, op_name)(**kwargs)
        return list(resp.get(result_key, []) or [])
    except ClientError as exc:
        code = (exc.response.get("Error") or {}).get("Code", "")
        if code not in ("InvalidAction", "UnsupportedOperation", "OptInRequired"):
            if code in ("UnauthorizedOperation", "AccessDenied", "AccessDeniedException"):
                warnings.append(f"{op_name}: {code}")
        return []
    except Exception:
        return []


def _collect_connectivity_region(
    session: boto3.Session,
    region: str,
    account_id: str,
    account_label: str,
) -> Dict[str, Any]:
    warnings: List[str] = []
    ec2 = session.client("ec2", region_name=region, config=BOTO_CONFIG)

    vpcs = _safe_paginate_ec2(ec2, "describe_vpcs", "Vpcs", warnings)
    vpc_names: Dict[str, str] = {
        v.get("VpcId", ""): (_extract_name_tag(v.get("Tags")) or v.get("VpcId", ""))
        for v in vpcs if v.get("VpcId")
    }

    # 1. Customer Gateways
    raw_cgws = _safe_ec2_call(ec2, "describe_customer_gateways", "CustomerGateways", warnings)
    cgws_out: List[Dict[str, Any]] = []
    for c in raw_cgws:
        cid = str(c.get("CustomerGatewayId") or "")
        if not cid:
            continue
        tags = c.get("Tags") or []
        cgws_out.append({
            "id": cid,
            "customer_gateway_id": cid,
            "display_name": _extract_name_tag(tags) or cid,
            "account_id": account_id,
            "account_label": account_label,
            "region": region,
            "state": str(c.get("State") or ""),
            "type": str(c.get("Type") or "ipsec.1"),
            "ip_address": str(c.get("IpAddress") or ""),
            "bgp_asn": str(c.get("BgpAsnExtended") or c.get("BgpAsn") or ""),
            "device_name": str(c.get("DeviceName") or ""),
            "certificate_arn": str(c.get("CertificateArn") or ""),
            "tags": {t.get("Key", ""): t.get("Value", "") for t in tags if t.get("Key")},
        })

    # 2. Virtual Private Gateways
    raw_vgws = _safe_ec2_call(ec2, "describe_vpn_gateways", "VpnGateways", warnings)
    vgws_out: List[Dict[str, Any]] = []
    vgw_vpc_map: Dict[str, str] = {}
    for v in raw_vgws:
        vid = str(v.get("VpnGatewayId") or "")
        if not vid:
            continue
        tags = v.get("Tags") or []
        atts = []
        for a in (v.get("VpcAttachments") or []):
            avpc = str(a.get("VpcId") or "")
            if avpc and a.get("State") == "attached":
                vgw_vpc_map[vid] = avpc
            atts.append({
                "vpc_id": avpc,
                "vpc_name": vpc_names.get(avpc, avpc),
                "state": str(a.get("State") or ""),
            })
        vgws_out.append({
            "id": vid,
            "vpn_gateway_id": vid,
            "display_name": _extract_name_tag(tags) or vid,
            "account_id": account_id,
            "account_label": account_label,
            "region": region,
            "state": str(v.get("State") or ""),
            "type": str(v.get("Type") or "ipsec.1"),
            "amazon_side_asn": v.get("AmazonSideAsn"),
            "availability_zone": str(v.get("AvailabilityZone") or ""),
            "vpc_attachments": atts,
            "tags": {t.get("Key", ""): t.get("Value", "") for t in tags if t.get("Key")},
        })

    # 3. Site-to-Site VPN Concentrators
    raw_concs = _safe_ec2_call(ec2, "describe_vpn_concentrators", "VpnConcentrators", warnings)
    concs_out: List[Dict[str, Any]] = []
    for vc in raw_concs:
        vcid = str(vc.get("VpnConcentratorId") or "")
        if not vcid:
            continue
        tags = vc.get("Tags") or []
        concs_out.append({
            "id": vcid,
            "vpn_concentrator_id": vcid,
            "display_name": _extract_name_tag(tags) or vcid,
            "account_id": account_id,
            "account_label": account_label,
            "region": region,
            "state": str(vc.get("State") or ""),
            "type": str(vc.get("Type") or ""),
            "transit_gateway_id": str(vc.get("TransitGatewayId") or ""),
            "tags": {t.get("Key", ""): t.get("Value", "") for t in tags if t.get("Key")},
        })

    # 4. Site-to-Site VPN Connections (including VgwTelemetry tunnels)
    raw_vpns = _safe_ec2_call(ec2, "describe_vpn_connections", "VpnConnections", warnings)
    vpns_out: List[Dict[str, Any]] = []
    for vpn in raw_vpns:
        vpn_id = str(vpn.get("VpnConnectionId") or "")
        if not vpn_id:
            continue
        tags = vpn.get("Tags") or []
        vgw_id = str(vpn.get("VpnGatewayId") or "")
        tgw_id = str(vpn.get("TransitGatewayId") or "")
        vpc_id = vgw_vpc_map.get(vgw_id, "")
        opts = vpn.get("Options") or {}
        tunnels = []
        for idx, t in enumerate(vpn.get("VgwTelemetry") or [], start=1):
            tunnels.append({
                "tunnel_index": idx,
                "outside_ip": str(t.get("OutsideIpAddress") or ""),
                "status": str(t.get("Status") or "DOWN"),
                "status_message": str(t.get("StatusMessage") or ""),
                "accepted_route_count": int(t.get("AcceptedRouteCount") or 0),
                "last_status_change": _iso_or_empty(t.get("LastStatusChange")),
                "certificate_arn": str(t.get("CertificateArn") or ""),
            })
        routes = [
            {
                "destination_cidr": str(r.get("DestinationCidrBlock") or ""),
                "source": str(r.get("Source") or ""),
                "state": str(r.get("State") or ""),
            }
            for r in (vpn.get("Routes") or [])
        ]
        vpns_out.append({
            "id": vpn_id,
            "vpn_connection_id": vpn_id,
            "display_name": _extract_name_tag(tags) or vpn_id,
            "account_id": account_id,
            "account_label": account_label,
            "region": region,
            "state": str(vpn.get("State") or ""),
            "type": str(vpn.get("Type") or "ipsec.1"),
            "category": str(vpn.get("Category") or "VPN"),
            "customer_gateway_id": str(vpn.get("CustomerGatewayId") or ""),
            "vpn_gateway_id": vgw_id,
            "transit_gateway_id": tgw_id,
            "vpn_concentrator_id": str(vpn.get("VpnConcentratorId") or ""),
            "vpc_id": vpc_id,
            "vpc_name": vpc_names.get(vpc_id, vpc_id) if vpc_id else "",
            "static_routes_only": bool(opts.get("StaticRoutesOnly", False)),
            "tunnel_inside_ip_version": str(opts.get("TunnelInsideIpVersion") or "ipv4"),
            "enable_acceleration": bool(opts.get("EnableAcceleration", False)),
            "local_ipv4_cidr": str(opts.get("LocalIpv4NetworkCidr") or ""),
            "remote_ipv4_cidr": str(opts.get("RemoteIpv4NetworkCidr") or ""),
            "tunnels": tunnels,
            "tunnels_up": sum(1 for t in tunnels if t["status"].upper() == "UP"),
            "tunnels_total": len(tunnels),
            "routes": routes,
            "tags": {t.get("Key", ""): t.get("Value", "") for t in tags if t.get("Key")},
        })

    # 5. Client VPN Endpoints
    raw_cvpns = _safe_ec2_call(ec2, "describe_client_vpn_endpoints", "ClientVpnEndpoints", warnings)
    cvpns_out: List[Dict[str, Any]] = []
    for cv in raw_cvpns:
        cvid = str(cv.get("ClientVpnEndpointId") or "")
        if not cvid:
            continue
        tags = cv.get("Tags") or []
        vpc_id = str(cv.get("VpcId") or "")
        target_nets = _safe_ec2_call(
            ec2, "describe_client_vpn_target_networks", "ClientVpnTargetNetworks", warnings,
            ClientVpnEndpointId=cvid,
        )
        auth_types = [str(a.get("Type") or "") for a in (cv.get("AuthenticationOptions") or []) if a.get("Type")]
        cvpns_out.append({
            "id": cvid,
            "client_vpn_endpoint_id": cvid,
            "display_name": _extract_name_tag(tags) or cvid,
            "account_id": account_id,
            "account_label": account_label,
            "region": region,
            "state": str((cv.get("Status") or {}).get("Code") or ""),
            "status_message": str((cv.get("Status") or {}).get("Message") or ""),
            "description": str(cv.get("Description") or ""),
            "client_cidr_block": str(cv.get("ClientCidrBlock") or ""),
            "dns_name": str(cv.get("DnsName") or ""),
            "vpc_id": vpc_id,
            "vpc_name": vpc_names.get(vpc_id, vpc_id) if vpc_id else "",
            "transport_protocol": str(cv.get("TransportProtocol") or ""),
            "vpn_port": cv.get("VpnPort"),
            "split_tunnel": bool(cv.get("SplitTunnel", False)),
            "server_certificate_arn": str(cv.get("ServerCertificateArn") or ""),
            "authentication_types": auth_types,
            "security_group_ids": cv.get("SecurityGroupIds") or [],
            "dns_servers": cv.get("DnsServers") or [],
            "associated_target_networks": [
                {
                    "association_id": tn.get("AssociationId", ""),
                    "vpc_id": tn.get("VpcId", ""),
                    "target_network_id": tn.get("TargetNetworkId", ""),
                    "status": (tn.get("Status") or {}).get("Code", ""),
                }
                for tn in target_nets
            ],
            "creation_time": str(cv.get("CreationTime") or ""),
            "tags": {t.get("Key", ""): t.get("Value", "") for t in tags if t.get("Key")},
        })

    # 6. Transit Gateways
    raw_tgws = _safe_ec2_call(ec2, "describe_transit_gateways", "TransitGateways", warnings)
    tgws_out: List[Dict[str, Any]] = []
    tgw_names: Dict[str, str] = {}
    for tg in raw_tgws:
        tid = str(tg.get("TransitGatewayId") or "")
        if not tid:
            continue
        tags = tg.get("Tags") or []
        tname = _extract_name_tag(tags) or tid
        tgw_names[tid] = tname
        opts = tg.get("Options") or {}
        tgws_out.append({
            "id": tid,
            "transit_gateway_id": tid,
            "display_name": tname,
            "account_id": account_id,
            "account_label": account_label,
            "region": region,
            "owner_id": str(tg.get("OwnerId") or ""),
            "arn": str(tg.get("TransitGatewayArn") or ""),
            "state": str(tg.get("State") or ""),
            "description": str(tg.get("Description") or ""),
            "amazon_side_asn": opts.get("AmazonSideAsn"),
            "auto_accept_shared_attachments": str(opts.get("AutoAcceptSharedAttachments") or ""),
            "default_route_table_association": str(opts.get("DefaultRouteTableAssociation") or ""),
            "default_route_table_propagation": str(opts.get("DefaultRouteTablePropagation") or ""),
            "dns_support": str(opts.get("DnsSupport") or ""),
            "vpn_ecmp_support": str(opts.get("VpnEcmpSupport") or ""),
            "multicast_support": str(opts.get("MulticastSupport") or ""),
            "sg_referencing_support": str(opts.get("SecurityGroupReferencingSupport") or ""),
            "cidr_blocks": opts.get("TransitGatewayCidrBlocks") or [],
            "creation_time": _iso_or_empty(tg.get("CreationTime")),
            "tags": {t.get("Key", ""): t.get("Value", "") for t in tags if t.get("Key")},
        })

    # 7. Transit Gateway Attachments
    raw_atts = _safe_ec2_call(ec2, "describe_transit_gateway_attachments", "TransitGatewayAttachments", warnings)
    atts_out: List[Dict[str, Any]] = []
    for att in raw_atts:
        aid = str(att.get("TransitGatewayAttachmentId") or "")
        if not aid:
            continue
        tags = att.get("Tags") or []
        tid = str(att.get("TransitGatewayId") or "")
        res_id = str(att.get("ResourceId") or "")
        res_type = str(att.get("ResourceType") or "")
        assoc = att.get("Association") or {}
        atts_out.append({
            "id": aid,
            "transit_gateway_attachment_id": aid,
            "display_name": _extract_name_tag(tags) or aid,
            "account_id": account_id,
            "account_label": account_label,
            "region": region,
            "transit_gateway_id": tid,
            "transit_gateway_name": tgw_names.get(tid, tid),
            "resource_type": res_type,
            "resource_id": res_id,
            "resource_name": vpc_names.get(res_id, res_id) if res_type == "vpc" else res_id,
            "resource_owner_id": str(att.get("ResourceOwnerId") or ""),
            "transit_gateway_owner_id": str(att.get("TransitGatewayOwnerId") or ""),
            "state": str(att.get("State") or ""),
            "associated_rt_id": str(assoc.get("TransitGatewayRouteTableId") or ""),
            "association_state": str(assoc.get("State") or ""),
            "creation_time": _iso_or_empty(att.get("CreationTime")),
            "tags": {t.get("Key", ""): t.get("Value", "") for t in tags if t.get("Key")},
        })

    # 8. Transit Gateway Policy Tables
    raw_pts = _safe_ec2_call(ec2, "describe_transit_gateway_policy_tables", "TransitGatewayPolicyTables", warnings)
    pts_out: List[Dict[str, Any]] = []
    for pt in raw_pts:
        ptid = str(pt.get("TransitGatewayPolicyTableId") or "")
        if not ptid:
            continue
        tags = pt.get("Tags") or []
        tid = str(pt.get("TransitGatewayId") or "")
        pts_out.append({
            "id": ptid,
            "policy_table_id": ptid,
            "display_name": _extract_name_tag(tags) or ptid,
            "account_id": account_id,
            "account_label": account_label,
            "region": region,
            "transit_gateway_id": tid,
            "transit_gateway_name": tgw_names.get(tid, tid),
            "state": str(pt.get("State") or ""),
            "creation_time": _iso_or_empty(pt.get("CreationTime")),
            "tags": {t.get("Key", ""): t.get("Value", "") for t in tags if t.get("Key")},
        })

    # 9. Transit Gateway Route Tables (+ Routes via search_transit_gateway_routes)
    raw_rts = _safe_ec2_call(ec2, "describe_transit_gateway_route_tables", "TransitGatewayRouteTables", warnings)
    rts_out: List[Dict[str, Any]] = []
    for rt in raw_rts:
        rtid = str(rt.get("TransitGatewayRouteTableId") or "")
        if not rtid:
            continue
        tags = rt.get("Tags") or []
        tid = str(rt.get("TransitGatewayId") or "")
        routes_list: List[Dict[str, Any]] = []
        try:
            s_resp = ec2.search_transit_gateway_routes(
                TransitGatewayRouteTableId=rtid,
                Filters=[{"Name": "state", "Values": ["active", "blackhole"]}],
                MaxResults=200,
            )
            for rr in (s_resp.get("Routes") or []):
                atts = [
                    {
                        "attachment_id": a.get("TransitGatewayAttachmentId", ""),
                        "resource_id": a.get("ResourceId", ""),
                        "resource_type": a.get("ResourceType", ""),
                    }
                    for a in (rr.get("TransitGatewayAttachments") or [])
                ]
                routes_list.append({
                    "destination_cidr": str(rr.get("DestinationCidrBlock") or ""),
                    "type": str(rr.get("Type") or ""),
                    "state": str(rr.get("State") or ""),
                    "attachments": atts,
                })
        except Exception:
            pass
        rts_out.append({
            "id": rtid,
            "route_table_id": rtid,
            "display_name": _extract_name_tag(tags) or rtid,
            "account_id": account_id,
            "account_label": account_label,
            "region": region,
            "transit_gateway_id": tid,
            "transit_gateway_name": tgw_names.get(tid, tid),
            "state": str(rt.get("State") or ""),
            "default_association": bool(rt.get("DefaultAssociationRouteTable", False)),
            "default_propagation": bool(rt.get("DefaultPropagationRouteTable", False)),
            "routes": routes_list,
            "routes_count": len(routes_list),
            "creation_time": _iso_or_empty(rt.get("CreationTime")),
            "tags": {t.get("Key", ""): t.get("Value", "") for t in tags if t.get("Key")},
        })

    # 10. Transit Gateway Multicast Domains
    raw_mc = _safe_ec2_call(ec2, "describe_transit_gateway_multicast_domains", "TransitGatewayMulticastDomains", warnings)
    mc_out: List[Dict[str, Any]] = []
    for mc in raw_mc:
        mcid = str(mc.get("TransitGatewayMulticastDomainId") or "")
        if not mcid:
            continue
        tags = mc.get("Tags") or []
        tid = str(mc.get("TransitGatewayId") or "")
        opts = mc.get("Options") or {}
        mc_out.append({
            "id": mcid,
            "multicast_domain_id": mcid,
            "display_name": _extract_name_tag(tags) or mcid,
            "account_id": account_id,
            "account_label": account_label,
            "region": region,
            "transit_gateway_id": tid,
            "transit_gateway_name": tgw_names.get(tid, tid),
            "owner_id": str(mc.get("OwnerId") or ""),
            "state": str(mc.get("State") or ""),
            "igmpv2_support": str(opts.get("Igmpv2Support") or ""),
            "static_sources_support": str(opts.get("StaticSourcesSupport") or ""),
            "auto_accept_shared_associations": str(opts.get("AutoAcceptSharedAssociations") or ""),
            "creation_time": _iso_or_empty(mc.get("CreationTime")),
            "tags": {t.get("Key", ""): t.get("Value", "") for t in tags if t.get("Key")},
        })

    # 11. Transit Gateway Metering Policies
    raw_mp = _safe_ec2_call(ec2, "describe_transit_gateway_metering_policies", "TransitGatewayMeteringPolicies", warnings)
    mp_out: List[Dict[str, Any]] = []
    for mp in raw_mp:
        mpid = str(mp.get("TransitGatewayMeteringPolicyId") or "")
        if not mpid:
            continue
        tags = mp.get("Tags") or []
        tid = str(mp.get("TransitGatewayId") or "")
        mp_out.append({
            "id": mpid,
            "metering_policy_id": mpid,
            "display_name": _extract_name_tag(tags) or mpid,
            "account_id": account_id,
            "account_label": account_label,
            "region": region,
            "transit_gateway_id": tid,
            "transit_gateway_name": tgw_names.get(tid, tid),
            "state": str(mp.get("State") or ""),
            "middlebox_attachment_ids": mp.get("MiddleboxAttachmentIds") or [],
            "update_effective_at": _iso_or_empty(mp.get("UpdateEffectiveAt")),
            "tags": {t.get("Key", ""): t.get("Value", "") for t in tags if t.get("Key")},
        })

    return {
        "customer_gateways": cgws_out,
        "vpn_gateways": vgws_out,
        "vpn_concentrators": concs_out,
        "vpn_connections": vpns_out,
        "client_vpn_endpoints": cvpns_out,
        "transit_gateways": tgws_out,
        "tgw_attachments": atts_out,
        "tgw_policy_tables": pts_out,
        "tgw_route_tables": rts_out,
        "tgw_multicast_domains": mc_out,
        "tgw_metering_policies": mp_out,
        "warnings": warnings,
    }


def sync_aws_account_connectivity(account: Dict[str, Any]) -> Dict[str, Any]:
    """Sync AWS VPN & Transit Gateway connectivity across configured region(s)."""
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

    out_keys = (
        "customer_gateways", "vpn_gateways", "vpn_concentrators",
        "vpn_connections", "client_vpn_endpoints",
        "transit_gateways", "tgw_attachments", "tgw_policy_tables",
        "tgw_route_tables", "tgw_multicast_domains", "tgw_metering_policies",
    )
    combined: Dict[str, List[Dict[str, Any]]] = {k: [] for k in out_keys}
    warnings: List[str] = []
    scanned: List[str] = []

    for reg in regions:
        try:
            res = _collect_connectivity_region(session, reg, acct_id, acct_label)
            for k in out_keys:
                combined[k].extend(res.get(k) or [])
            warnings.extend(f"{reg}: {w}" for w in res.get("warnings") or [])
            scanned.append(reg)
        except Exception as exc:
            warnings.append(f"{reg}: {exc}")

    return {
        "account_id": acct_id,
        "account_name": acct_label,
        "regions_scanned": scanned,
        **combined,
        "warnings": warnings,
    }
