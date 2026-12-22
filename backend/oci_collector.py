import base64
from concurrent.futures import ThreadPoolExecutor, as_completed
from datetime import datetime, timedelta, timezone
import hashlib
import re
from typing import Any, Dict, List, Optional, Tuple
from urllib.parse import quote
from cryptography.hazmat.primitives import serialization
import oci
import oci.psa
import requests

# Global OCI SDK retry strategy for transient 429 throttling, 5xx errors, and network timeouts
oci.retry.GLOBAL_RETRY_STRATEGY = oci.retry.RetryStrategyBuilder(
    max_attempts_check=True,
    max_attempts=4,
    total_elapsed_time_check=True,
    total_elapsed_time_seconds=30,
    retry_max_wait_between_calls_seconds=8,
    retry_base_sleep_time_seconds=1,
    service_error_check=True,
    service_error_retry_on_any_5xx=True,
    service_error_retry_config={429: [], 408: []},
    backoff_type=oci.retry.BACKOFF_FULL_JITTER_EQUAL_ON_THROTTLE_VALUE,
).get_retry_strategy()


PROTOCOL_MAP = {
    "all": "All Protocols",
    "1": "ICMP",
    "6": "TCP",
    "17": "UDP",
    "58": "ICMPv6",
}


def utc_now_iso() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def normalize_pem(pem_text: str) -> str:
    """Normalize PEM private key text pasted from browsers, terminals, or files."""
    raw = (pem_text or "").replace("\r\n", "\n").replace("\r", "\n").strip()
    lines = [line.strip() for line in raw.splitlines() if line.strip() and line.strip() != "OCI_API_KEY"]
    text = "\n".join(lines)

    # Handle single-line flattened PEM paste (e.g. spaces instead of newlines)
    m = re.match(r"^(-----BEGIN [A-Z0-9 ]+-----)\s+(.+?)\s+(-----END [A-Z0-9 ]+-----)$", text)
    if m:
        header, body, footer = m.group(1), re.sub(r"\s+", "", m.group(2)), m.group(3)
        wrapped = "\n".join(body[i:i + 64] for i in range(0, len(body), 64))
        text = f"{header}\n{wrapped}\n{footer}"

    return text + ("\n" if text and not text.endswith("\n") else "")


def normalize_tenancy_fields(tenancy: dict) -> dict:
    """Return a copy of tenancy fields trimmed and normalized for OCI SDK."""
    normalized = dict(tenancy)
    if normalized.get("user_ocid"):
        normalized["user_ocid"] = re.sub(r"\s+", "", normalized["user_ocid"])
    if normalized.get("tenancy_ocid"):
        normalized["tenancy_ocid"] = re.sub(r"\s+", "", normalized["tenancy_ocid"])
    if normalized.get("region"):
        normalized["region"] = normalized["region"].strip().lower()
    if normalized.get("fingerprint"):
        normalized["fingerprint"] = re.sub(r"\s+", "", normalized["fingerprint"]).lower()
    if normalized.get("private_key_pem"):
        normalized["private_key_pem"] = normalize_pem(normalized["private_key_pem"])
    return normalized


def compute_pem_md5_fingerprint(pem_text: str) -> str:
    """Load an unencrypted private key and return its OCI MD5 colon-hex fingerprint."""
    private_key = oci.signer.load_private_key(pem_text, None)
    pub_der = private_key.public_key().public_bytes(
        encoding=serialization.Encoding.DER,
        format=serialization.PublicFormat.SubjectPublicKeyInfo,
    )
    digest = hashlib.md5(pub_der).hexdigest()
    return ":".join(digest[i:i + 2] for i in range(0, len(digest), 2))


def build_oci_config(tenancy: dict, region_override: Optional[str] = None) -> dict:
    """Build an OCI SDK config dict from a stored tenancy record."""
    norm = normalize_tenancy_fields(tenancy)
    return {
        "user": norm["user_ocid"],
        "fingerprint": norm["fingerprint"],
        "tenancy": norm["tenancy_ocid"],
        "region": (region_override or norm["region"]).strip().lower(),
        "key_content": norm["private_key_pem"],
    }


def validate_oci_credentials(tenancy: dict) -> Tuple[bool, Dict[str, str]]:
    """
    Validate OCI config format, verify key-to-fingerprint match locally,
    and verify authentication against OCI Identity API.
    Returns (is_valid, details_dict) with resolved tenancy_name and user_name.
    """
    norm = normalize_tenancy_fields(tenancy)

    if not norm.get("user_ocid", "").startswith("ocid1.user."):
        return False, {"message": "Invalid User OCID: must start with 'ocid1.user.'."}
    if not norm.get("tenancy_ocid", "").startswith("ocid1.tenancy."):
        return False, {"message": "Invalid Tenancy OCID: must start with 'ocid1.tenancy.'."}

    try:
        computed_fp = compute_pem_md5_fingerprint(norm["private_key_pem"])
    except oci.exceptions.MissingPrivateKeyPassphrase:
        return False, {
            "message": "The provided private key is encrypted with a passphrase. Please provide an unencrypted PEM private key."
        }
    except oci.exceptions.InvalidPrivateKey as exc:
        return False, {"message": f"Invalid private key: {exc}"}
    except Exception as exc:
        return False, {"message": f"Could not parse private key (.pem): {exc}"}

    if computed_fp != norm["fingerprint"]:
        return False, {
            "message": (
                f"Fingerprint mismatch: the Private Key corresponds to '{computed_fp}', "
                f"which does not match entered Fingerprint '{norm['fingerprint']}'."
            )
        }

    try:
        config = build_oci_config(norm)
        oci.config.validate_config(config)
        identity_client = oci.identity.IdentityClient(config)

        tenancy_resp = identity_client.get_tenancy(tenancy_id=config["tenancy"])
        tenancy_obj = tenancy_resp.data
        resolved_tenancy_name = getattr(tenancy_obj, "name", "") or norm.get("tenancy_name") or config["tenancy"]

        resolved_user_name = norm.get("user_name") or ""
        try:
            user_resp = identity_client.get_user(user_id=config["user"])
            user_obj = user_resp.data
            resolved_user_name = getattr(user_obj, "name", "") or resolved_user_name
        except oci.exceptions.ServiceError:
            if not resolved_user_name:
                resolved_user_name = config["user"]

        return True, {
            "tenancy_name": resolved_tenancy_name,
            "user_name": resolved_user_name,
            "region": config["region"],
            "message": f"Authenticated ({resolved_tenancy_name} / {resolved_user_name})",
        }
    except oci.exceptions.InvalidConfig as exc:
        return False, {"message": f"Invalid OCI config: {exc}"}
    except oci.exceptions.ServiceError as exc:
        if exc.status == 401:
            return False, {
                "message": (
                    f"OCI authentication failed (401 {exc.code}): {exc.message} "
                    "Your Private Key and Fingerprint match locally, so check in OCI Console that: "
                    "(1) the matching public key is added under this exact User OCID's API Keys, "
                    "(2) User OCID belongs to this Tenancy OCID, and "
                    "(3) Region is your Tenancy Home Region or a subscribed/replicated region."
                )
            }
        return False, {"message": f"OCI authentication failed ({exc.status} {exc.code}): {exc.message}"}
    except Exception as exc:
        return False, {"message": f"OCI validation error: {exc}"}


def _format_port_range(port_range: Any) -> str:
    if not port_range:
        return "All"
    p_min = getattr(port_range, "min", None)
    p_max = getattr(port_range, "max", None)
    if p_min is None and p_max is None:
        return "All"
    if p_min == p_max:
        return str(p_min)
    return f"{p_min}-{p_max}"


def _extract_rule_ports(rule: Any) -> Dict[str, str]:
    proto = str(getattr(rule, "protocol", "") or "").lower()
    tcp = getattr(rule, "tcp_options", None)
    udp = getattr(rule, "udp_options", None)
    icmp = getattr(rule, "icmp_options", None)

    src_port = "All"
    dst_port = "All"
    icmp_info = ""

    if tcp:
        src_port = _format_port_range(getattr(tcp, "source_port_range", None))
        dst_port = _format_port_range(getattr(tcp, "destination_port_range", None))
    elif udp:
        src_port = _format_port_range(getattr(udp, "source_port_range", None))
        dst_port = _format_port_range(getattr(udp, "destination_port_range", None))
    elif icmp:
        i_type = getattr(icmp, "type", None)
        i_code = getattr(icmp, "code", None)
        if i_type is not None:
            icmp_info = f"Type {i_type}" + (f" / Code {i_code}" if i_code is not None else "")

    return {
        "protocol_code": proto,
        "protocol_name": PROTOCOL_MAP.get(proto, f"Protocol {proto}" if proto else "Unknown"),
        "source_port_range": src_port,
        "destination_port_range": dst_port,
        "icmp_info": icmp_info,
    }


def _safe_list_all(fn, **kwargs) -> list:
    return oci.pagination.list_call_get_all_results(fn, **kwargs).data


def _parallel_map(items: List[Any], fn: Any, max_workers: int = 6) -> List[Any]:
    """Execute fn(item) concurrently across a bounded ThreadPoolExecutor, preserving order."""
    if not items:
        return []
    if len(items) == 1:
        return [fn(items[0])]
    workers = max(1, min(int(max_workers or 6), len(items)))
    results: List[Any] = [None] * len(items)
    with ThreadPoolExecutor(max_workers=workers) as pool:
        futs = {pool.submit(fn, item): idx for idx, item in enumerate(items)}
        for fut in as_completed(futs):
            idx = futs[fut]
            try:
                results[idx] = fut.result()
            except Exception:
                results[idx] = None
    return results


def _list_compartments(identity_client: oci.identity.IdentityClient, tenancy: dict) -> Dict[str, str]:
    """Return {compartment_ocid: compartment_name} including root tenancy."""
    compartments: Dict[str, str] = {
        tenancy["tenancy_ocid"]: f"{tenancy['tenancy_name']} (root)"
    }
    try:
        items = _safe_list_all(
            identity_client.list_compartments,
            compartment_id=tenancy["tenancy_ocid"],
            compartment_id_in_subtree=True,
            access_level="ANY",
            lifecycle_state="ACTIVE",
        )
        for comp in items:
            compartments[comp.id] = comp.name
    except oci.exceptions.ServiceError:
        # Fallback to root compartment if subtree listing is restricted by IAM policy
        pass
    return compartments


def _list_subscribed_regions(identity_client: oci.identity.IdentityClient, tenancy: dict) -> List[str]:
    """Return active subscribed OCI region names for the tenancy (or a single filtered region)."""
    rf = tenancy.get("_region_filter")
    if rf and rf != "ALL":
        return [str(rf)]
    try:
        subs = identity_client.list_region_subscriptions(tenancy_id=tenancy["tenancy_ocid"]).data
        active = [
            s.region_name
            for s in subs
            if getattr(s, "status", "") == "READY" and getattr(s, "region_name", None)
        ]
        if active:
            return active
    except oci.exceptions.ServiceError:
        pass
    return [tenancy["region"]]


def sync_tenancy_networking(tenancy: dict) -> Dict[str, Any]:
    """
    Collect live OCI networking resources for one enabled tenancy using official OCI SDK clients.
    """
    base_config = build_oci_config(tenancy)
    oci.config.validate_config(base_config)

    identity_client = oci.identity.IdentityClient(base_config)
    compartments = _list_compartments(identity_client, tenancy)
    regions = _list_subscribed_regions(identity_client, tenancy)

    vcns: List[dict] = []
    subnets: List[dict] = []
    route_tables: List[dict] = []
    security_lists: List[dict] = []
    nsgs: List[dict] = []
    gateways: List[dict] = []
    private_service_accesses: List[dict] = []

    t_id = tenancy["id"]
    t_name = tenancy["tenancy_name"]

    for region in regions:
        reg_config = build_oci_config(tenancy, region_override=region)
        vnet = oci.core.VirtualNetworkClient(reg_config)

        vcn_name_map: Dict[str, str] = {}
        subnet_name_map: Dict[str, str] = {}
        rt_name_map: Dict[str, str] = {}
        sl_name_map: Dict[str, str] = {}
        entity_name_map: Dict[str, str] = {}

        region_route_tables: List[Tuple[str, str, Any]] = []
        region_subnets: List[Tuple[str, str, Any]] = []
        region_sec_lists: List[Tuple[str, str, Any]] = []
        region_nsgs: List[Tuple[str, str, Any]] = []
        region_drgs: List[Tuple[str, str, Any]] = []
        region_drg_attachments: Dict[str, List[dict]] = {}

        def _collect_net_comp(pair: Tuple[str, str]) -> dict:
            comp_id, comp_name = pair
            out: Dict[str, Any] = {
                "vcns": [], "vcn_names": {}, "subnets": [], "subnet_names": {},
                "rts": [], "rt_names": {}, "sls": [], "sl_names": {},
                "nsgs": [], "gws": [], "entity_names": {}, "drgs": [], "drg_atts": {},
            }
            c_vnet = oci.core.VirtualNetworkClient(reg_config)
            try:
                comp_vcns = _safe_list_all(c_vnet.list_vcns, compartment_id=comp_id)
            except oci.exceptions.ServiceError:
                return out

            for vcn in comp_vcns:
                out["vcn_names"][vcn.id] = vcn.display_name or vcn.id
                out["vcns"].append({
                    "id": vcn.id,
                    "display_name": vcn.display_name or vcn.id,
                    "cidr_block": vcn.cidr_block,
                    "cidr_blocks": list(vcn.cidr_blocks or []),
                    "ipv6_cidr_blocks": list(vcn.ipv6_cidr_blocks or []),
                    "dns_label": vcn.dns_label or "",
                    "vcn_domain_name": vcn.vcn_domain_name or "",
                    "default_route_table_id": vcn.default_route_table_id or "",
                    "default_security_list_id": vcn.default_security_list_id or "",
                    "default_dhcp_options_id": vcn.default_dhcp_options_id or "",
                    "lifecycle_state": vcn.lifecycle_state,
                    "time_created": str(vcn.time_created) if vcn.time_created else "",
                    "compartment_id": comp_id,
                    "compartment_name": comp_name,
                    "region": region,
                    "tenancy_id": t_id,
                    "tenancy_name": t_name,
                })

            def _q_subnets():
                try:
                    for sub in _safe_list_all(c_vnet.list_subnets, compartment_id=comp_id):
                        out["subnet_names"][sub.id] = sub.display_name or sub.id
                        out["subnets"].append((comp_id, comp_name, sub))
                except oci.exceptions.ServiceError:
                    pass

            def _q_rts():
                try:
                    for rt in _safe_list_all(c_vnet.list_route_tables, compartment_id=comp_id):
                        out["rt_names"][rt.id] = rt.display_name or rt.id
                        out["rts"].append((comp_id, comp_name, rt))
                except oci.exceptions.ServiceError:
                    pass

            def _q_sls():
                try:
                    for sl in _safe_list_all(c_vnet.list_security_lists, compartment_id=comp_id):
                        out["sl_names"][sl.id] = sl.display_name or sl.id
                        out["sls"].append((comp_id, comp_name, sl))
                except oci.exceptions.ServiceError:
                    pass

            def _q_nsgs():
                try:
                    for nsg in _safe_list_all(c_vnet.list_network_security_groups, compartment_id=comp_id):
                        out["nsgs"].append((comp_id, comp_name, nsg))
                except oci.exceptions.ServiceError:
                    pass

            def _q_igws():
                try:
                    for igw in _safe_list_all(c_vnet.list_internet_gateways, compartment_id=comp_id):
                        out["entity_names"][igw.id] = igw.display_name or "Internet Gateway"
                        out["gws"].append({
                            "id": igw.id, "display_name": igw.display_name or igw.id,
                            "gateway_type": "Internet Gateway", "vcn_id": igw.vcn_id,
                            "vcn_name": out["vcn_names"].get(igw.vcn_id, igw.vcn_id),
                            "route_table_id": getattr(igw, "route_table_id", None) or "",
                            "is_enabled": getattr(igw, "is_enabled", None), "block_traffic": None,
                            "nat_ip": "", "services": [], "peering_status": "", "peer_advertised_cidr": "",
                            "attachments": [], "lifecycle_state": igw.lifecycle_state,
                            "compartment_id": comp_id, "compartment_name": comp_name,
                            "region": region, "tenancy_id": t_id, "tenancy_name": t_name,
                        })
                except oci.exceptions.ServiceError:
                    pass

            def _q_nats():
                try:
                    for nat in _safe_list_all(c_vnet.list_nat_gateways, compartment_id=comp_id):
                        out["entity_names"][nat.id] = nat.display_name or "NAT Gateway"
                        out["gws"].append({
                            "id": nat.id, "display_name": nat.display_name or nat.id,
                            "gateway_type": "NAT Gateway", "vcn_id": nat.vcn_id,
                            "vcn_name": out["vcn_names"].get(nat.vcn_id, nat.vcn_id),
                            "route_table_id": getattr(nat, "route_table_id", None) or "",
                            "is_enabled": not bool(getattr(nat, "block_traffic", False)),
                            "block_traffic": getattr(nat, "block_traffic", False),
                            "nat_ip": getattr(nat, "nat_ip", "") or "", "services": [],
                            "peering_status": "", "peer_advertised_cidr": "", "attachments": [],
                            "lifecycle_state": nat.lifecycle_state,
                            "compartment_id": comp_id, "compartment_name": comp_name,
                            "region": region, "tenancy_id": t_id, "tenancy_name": t_name,
                        })
                except oci.exceptions.ServiceError:
                    pass

            def _q_sgws():
                try:
                    for sgw in _safe_list_all(c_vnet.list_service_gateways, compartment_id=comp_id):
                        out["entity_names"][sgw.id] = sgw.display_name or "Service Gateway"
                        svc_names = [getattr(s, "service_name", "") or getattr(s, "service_id", "") for s in (getattr(sgw, "services", None) or [])]
                        out["gws"].append({
                            "id": sgw.id, "display_name": sgw.display_name or sgw.id,
                            "gateway_type": "Service Gateway", "vcn_id": sgw.vcn_id,
                            "vcn_name": out["vcn_names"].get(sgw.vcn_id, sgw.vcn_id),
                            "route_table_id": getattr(sgw, "route_table_id", None) or "",
                            "is_enabled": not bool(getattr(sgw, "block_traffic", False)),
                            "block_traffic": getattr(sgw, "block_traffic", False),
                            "nat_ip": "", "services": svc_names, "peering_status": "", "peer_advertised_cidr": "",
                            "attachments": [], "lifecycle_state": sgw.lifecycle_state,
                            "compartment_id": comp_id, "compartment_name": comp_name,
                            "region": region, "tenancy_id": t_id, "tenancy_name": t_name,
                        })
                except oci.exceptions.ServiceError:
                    pass

            def _q_drgs():
                try:
                    for drg in _safe_list_all(c_vnet.list_drgs, compartment_id=comp_id):
                        out["entity_names"][drg.id] = drg.display_name or "DRG"
                        out["drgs"].append((comp_id, comp_name, drg))
                    for att in _safe_list_all(c_vnet.list_drg_attachments, compartment_id=comp_id):
                        net_details = getattr(att, "network_details", None)
                        net_type = getattr(net_details, "type", "") if net_details else ""
                        att_vcn = getattr(att, "vcn_id", None) or (getattr(net_details, "id", None) if net_details and net_type == "VCN" else "")
                        out["drg_atts"].setdefault(att.drg_id, []).append({
                            "id": att.id, "display_name": att.display_name or att.id,
                            "network_type": net_type or ("VCN" if att_vcn else "OTHER"),
                            "vcn_id": att_vcn or "", "vcn_name": out["vcn_names"].get(att_vcn, att_vcn) if att_vcn else "",
                            "lifecycle_state": att.lifecycle_state,
                        })
                except oci.exceptions.ServiceError:
                    pass

            def _q_lpgs():
                for vcn in comp_vcns:
                    try:
                        for lpg in _safe_list_all(c_vnet.list_local_peering_gateways, compartment_id=comp_id, vcn_id=vcn.id):
                            out["entity_names"][lpg.id] = lpg.display_name or "Local Peering Gateway"
                            out["gws"].append({
                                "id": lpg.id, "display_name": lpg.display_name or lpg.id,
                                "gateway_type": "Local Peering Gateway", "vcn_id": lpg.vcn_id,
                                "vcn_name": out["vcn_names"].get(lpg.vcn_id, lpg.vcn_id),
                                "route_table_id": getattr(lpg, "route_table_id", None) or "",
                                "is_enabled": None, "block_traffic": None, "nat_ip": "", "services": [],
                                "peering_status": getattr(lpg, "peering_status", "") or "",
                                "peer_advertised_cidr": getattr(lpg, "peer_advertised_cidr", "") or "",
                                "attachments": [], "lifecycle_state": lpg.lifecycle_state,
                                "compartment_id": comp_id, "compartment_name": comp_name,
                                "region": region, "tenancy_id": t_id, "tenancy_name": t_name,
                            })
                    except oci.exceptions.ServiceError:
                        pass

            _parallel_map([_q_subnets, _q_rts, _q_sls, _q_nsgs, _q_igws, _q_nats, _q_sgws, _q_drgs, _q_lpgs], lambda fn: fn(), max_workers=6)
            return out

        for res_c in _parallel_map(list(compartments.items()), _collect_net_comp, max_workers=6):
            if not res_c:
                continue
            vcns.extend(res_c["vcns"])
            vcn_name_map.update(res_c["vcn_names"])
            subnet_name_map.update(res_c["subnet_names"])
            region_subnets.extend(res_c["subnets"])
            rt_name_map.update(res_c["rt_names"])
            region_route_tables.extend(res_c["rts"])
            sl_name_map.update(res_c["sl_names"])
            region_sec_lists.extend(res_c["sls"])
            region_nsgs.extend(res_c["nsgs"])
            gateways.extend(res_c["gws"])
            entity_name_map.update(res_c["entity_names"])
            region_drgs.extend(res_c["drgs"])
            for did, atts in res_c["drg_atts"].items():
                region_drg_attachments.setdefault(did, []).extend(atts)

        # Finalize DRGs with resolved attachments and VCN names across all compartments
        for comp_id, comp_name, drg in region_drgs:
            atts = region_drg_attachments.get(drg.id, [])
            for att in atts:
                if att.get("vcn_id"):
                    att["vcn_name"] = vcn_name_map.get(att["vcn_id"], att["vcn_id"])
            gateways.append({
                "id": drg.id,
                "display_name": drg.display_name or drg.id,
                "gateway_type": "DRG",
                "vcn_id": atts[0]["vcn_id"] if atts else "",
                "vcn_name": ", ".join(a["vcn_name"] or a["display_name"] for a in atts) if atts else "Unattached",
                "route_table_id": "",
                "is_enabled": None,
                "block_traffic": None,
                "nat_ip": "",
                "services": [],
                "peering_status": "",
                "peer_advertised_cidr": "",
                "attachments": atts,
                "lifecycle_state": drg.lifecycle_state,
                "compartment_id": comp_id,
                "compartment_name": comp_name,
                "region": region,
                "tenancy_id": t_id,
                "tenancy_name": t_name,
            })

        # Ensure all gateways in this region have resolved VCN names even across compartments
        for gw in gateways:
            if gw["region"] == region and gw.get("vcn_id") and gw["gateway_type"] != "DRG":
                gw["vcn_name"] = vcn_name_map.get(gw["vcn_id"], gw["vcn_id"])

        # Finalize Subnets with resolved VCN, Route Table, Security List names
        for comp_id, comp_name, sub in region_subnets:
            sl_ids = list(sub.security_list_ids or [])
            subnets.append({
                "id": sub.id,
                "display_name": sub.display_name or sub.id,
                "vcn_id": sub.vcn_id,
                "vcn_name": vcn_name_map.get(sub.vcn_id, sub.vcn_id),
                "cidr_block": sub.cidr_block,
                "ipv4_cidr_blocks": list(getattr(sub, "ipv4_cidr_blocks", None) or []),
                "ipv6_cidr_block": getattr(sub, "ipv6_cidr_block", None) or "",
                "availability_domain": sub.availability_domain or "Regional",
                "subnet_access": "Private" if sub.prohibit_public_ip_on_vnic else "Public",
                "prohibit_public_ip_on_vnic": bool(sub.prohibit_public_ip_on_vnic),
                "prohibit_internet_ingress": bool(getattr(sub, "prohibit_internet_ingress", False)),
                "dns_label": sub.dns_label or "",
                "subnet_domain_name": sub.subnet_domain_name or "",
                "virtual_router_ip": sub.virtual_router_ip or "",
                "route_table_id": sub.route_table_id or "",
                "route_table_name": rt_name_map.get(sub.route_table_id, sub.route_table_id or ""),
                "security_list_ids": sl_ids,
                "security_list_names": [sl_name_map.get(sid, sid) for sid in sl_ids],
                "lifecycle_state": sub.lifecycle_state,
                "compartment_id": comp_id,
                "compartment_name": comp_name,
                "region": region,
                "tenancy_id": t_id,
                "tenancy_name": t_name,
            })

        # Finalize Route Tables with resolved gateway entity names
        for comp_id, comp_name, rt in region_route_tables:
            parsed_rules = []
            for rr in (rt.route_rules or []):
                ent_id = getattr(rr, "network_entity_id", "") or ""
                parsed_rules.append({
                    "destination": getattr(rr, "destination", None) or getattr(rr, "cidr_block", "") or "",
                    "destination_type": getattr(rr, "destination_type", "") or "CIDR_BLOCK",
                    "network_entity_id": ent_id,
                    "network_entity_name": entity_name_map.get(ent_id, ent_id),
                    "route_type": getattr(rr, "route_type", "") or "STATIC",
                    "description": getattr(rr, "description", "") or "",
                })
            route_tables.append({
                "id": rt.id,
                "display_name": rt.display_name or rt.id,
                "vcn_id": rt.vcn_id,
                "vcn_name": vcn_name_map.get(rt.vcn_id, rt.vcn_id),
                "route_rules": parsed_rules,
                "lifecycle_state": rt.lifecycle_state,
                "compartment_id": comp_id,
                "compartment_name": comp_name,
                "region": region,
                "tenancy_id": t_id,
                "tenancy_name": t_name,
            })

        # Finalize Security Lists & rules
        for comp_id, comp_name, sl in region_sec_lists:
            ingress = []
            for rule in (sl.ingress_security_rules or []):
                ports = _extract_rule_ports(rule)
                ingress.append({
                    "direction": "INGRESS",
                    "source_or_dest": getattr(rule, "source", "") or "",
                    "source_or_dest_type": getattr(rule, "source_type", "") or "",
                    "is_stateless": bool(getattr(rule, "is_stateless", False)),
                    "description": getattr(rule, "description", "") or "",
                    **ports,
                })
            egress = []
            for rule in (sl.egress_security_rules or []):
                ports = _extract_rule_ports(rule)
                egress.append({
                    "direction": "EGRESS",
                    "source_or_dest": getattr(rule, "destination", "") or "",
                    "source_or_dest_type": getattr(rule, "destination_type", "") or "",
                    "is_stateless": bool(getattr(rule, "is_stateless", False)),
                    "description": getattr(rule, "description", "") or "",
                    **ports,
                })
            security_lists.append({
                "id": sl.id,
                "display_name": sl.display_name or sl.id,
                "vcn_id": sl.vcn_id,
                "vcn_name": vcn_name_map.get(sl.vcn_id, sl.vcn_id),
                "ingress_rules": ingress,
                "egress_rules": egress,
                "lifecycle_state": sl.lifecycle_state,
                "compartment_id": comp_id,
                "compartment_name": comp_name,
                "region": region,
                "tenancy_id": t_id,
                "tenancy_name": t_name,
            })

        # Finalize NSGs, NSG security rules, and attached VNICs/IPs
        vnic_info_cache: Dict[str, dict] = {}
        res_name_cache: Dict[str, str] = {}
        compute_client = None
        lb_client = None

        for comp_id, comp_name, nsg in region_nsgs:
            nsg_rules = []
            try:
                raw_rules = _safe_list_all(
                    vnet.list_network_security_group_security_rules,
                    network_security_group_id=nsg.id,
                )
                for rule in raw_rules:
                    ports = _extract_rule_ports(rule)
                    direction = getattr(rule, "direction", "") or ""
                    target = (
                        getattr(rule, "source", "")
                        if direction == "INGRESS"
                        else getattr(rule, "destination", "")
                    ) or ""
                    target_type = (
                        getattr(rule, "source_type", "")
                        if direction == "INGRESS"
                        else getattr(rule, "destination_type", "")
                    ) or ""
                    nsg_rules.append({
                        "id": getattr(rule, "id", "") or "",
                        "direction": direction,
                        "source_or_dest": target,
                        "source_or_dest_type": target_type,
                        "is_stateless": bool(getattr(rule, "is_stateless", False)),
                        "is_valid": getattr(rule, "is_valid", True),
                        "description": getattr(rule, "description", "") or "",
                        **ports,
                    })
            except oci.exceptions.ServiceError:
                pass

            attached_vnics = []
            try:
                nsg_vnics = _safe_list_all(
                    vnet.list_network_security_group_vnics,
                    network_security_group_id=nsg.id,
                )
                for nv in nsg_vnics:
                    vid = getattr(nv, "vnic_id", None) or ""
                    rid = getattr(nv, "resource_id", None) or ""
                    time_assoc = str(getattr(nv, "time_associated", "") or "")
                    if not vid:
                        continue
                    if vid not in vnic_info_cache:
                        try:
                            v_obj = vnet.get_vnic(vnic_id=vid).data
                            vnic_info_cache[vid] = {
                                "vnic_id": vid,
                                "vnic_name": getattr(v_obj, "display_name", None) or vid,
                                "private_ip": getattr(v_obj, "private_ip", None) or "-",
                                "public_ip": getattr(v_obj, "public_ip", None) or "",
                                "hostname_label": getattr(v_obj, "hostname_label", None) or "",
                                "subnet_id": getattr(v_obj, "subnet_id", None) or "",
                                "subnet_name": subnet_name_map.get(getattr(v_obj, "subnet_id", ""), getattr(v_obj, "subnet_id", "") or "-"),
                                "is_primary": bool(getattr(v_obj, "is_primary", False)),
                            }
                        except Exception:
                            vnic_info_cache[vid] = {
                                "vnic_id": vid,
                                "vnic_name": vid,
                                "private_ip": "-",
                                "public_ip": "",
                                "hostname_label": "",
                                "subnet_id": "",
                                "subnet_name": "-",
                                "is_primary": False,
                            }

                    res_type = "Resource"
                    if "loadbalancer." in rid:
                        res_type = "Load Balancer"
                    elif "networkloadbalancer." in rid:
                        res_type = "Network LB"
                    elif "instance." in rid:
                        res_type = "Instance"
                    elif "mounttarget." in rid:
                        res_type = "Mount Target"

                    res_name = ""
                    if rid:
                        if rid in res_name_cache:
                            res_name = res_name_cache[rid]
                        else:
                            try:
                                if "instance." in rid:
                                    if compute_client is None:
                                        compute_client = oci.core.ComputeClient(reg_config)
                                    res_name = compute_client.get_instance(instance_id=rid).data.display_name or rid
                                elif "loadbalancer." in rid:
                                    if lb_client is None:
                                        lb_client = oci.load_balancer.LoadBalancerClient(reg_config)
                                    res_name = lb_client.get_load_balancer(load_balancer_id=rid).data.display_name or rid
                            except Exception:
                                res_name = ""
                            res_name_cache[rid] = res_name

                    vdata = dict(vnic_info_cache[vid])
                    vdata["resource_id"] = rid
                    vdata["resource_type"] = res_type
                    vdata["resource_name"] = res_name or vdata["vnic_name"]
                    vdata["time_associated"] = time_assoc
                    attached_vnics.append(vdata)
            except oci.exceptions.ServiceError:
                pass

            nsgs.append({
                "id": nsg.id,
                "display_name": nsg.display_name or nsg.id,
                "vcn_id": nsg.vcn_id,
                "vcn_name": vcn_name_map.get(nsg.vcn_id, nsg.vcn_id),
                "rules": nsg_rules,
                "attached_vnics": attached_vnics,
                "lifecycle_state": nsg.lifecycle_state,
                "compartment_id": comp_id,
                "compartment_name": comp_name,
                "region": region,
                "tenancy_id": t_id,
                "tenancy_name": t_name,
            })

        # VCN DNS Resolvers (Details, Rules, Associated Private Views, Resolver Endpoints, Tags)
        dns_resolver_by_vcn: Dict[str, dict] = {}
        try:
            dns_client = oci.dns.DnsClient(reg_config)
            nsg_name_lookup = {n["id"]: n["display_name"] for n in nsgs}
            view_cache: Dict[str, dict] = {}

            def _fetch_private_view(view_id: str, fallback_comp_id: str, is_default: bool = False) -> Optional[dict]:
                if not view_id:
                    return None
                if view_id in view_cache:
                    cached_v = dict(view_cache[view_id])
                    if is_default:
                        cached_v["is_default"] = True
                    return cached_v
                try:
                    vw = dns_client.get_view(view_id=view_id, scope="PRIVATE").data
                    v_comp = getattr(vw, "compartment_id", None) or fallback_comp_id
                    zones_list = []
                    try:
                        for zn in _safe_list_all(dns_client.list_zones, compartment_id=v_comp, scope="PRIVATE", view_id=view_id):
                            zone_records: List[dict] = []
                            try:
                                zr_resp = dns_client.get_zone_records(
                                    zone_name_or_id=zn.id,
                                    scope="PRIVATE",
                                    view_id=view_id,
                                    limit=100,
                                ).data
                                for rec in (getattr(zr_resp, "items", None) or []):
                                    zone_records.append({
                                        "domain": getattr(rec, "domain", "") or "-",
                                        "rtype": getattr(rec, "rtype", "") or "-",
                                        "ttl": getattr(rec, "ttl", None),
                                        "rdata": getattr(rec, "rdata", "") or "-",
                                        "is_protected": bool(getattr(rec, "is_protected", False)),
                                    })
                            except oci.exceptions.ServiceError:
                                pass
                            zones_list.append({
                                "id": getattr(zn, "id", "") or "",
                                "name": getattr(zn, "name", "") or "-",
                                "zone_type": getattr(zn, "zone_type", "") or "-",
                                "resolution_mode": getattr(zn, "resolution_mode", "") or "-",
                                "lifecycle_state": getattr(zn, "lifecycle_state", "") or "-",
                                "is_protected": bool(getattr(zn, "is_protected", False)),
                                "time_created": _serialize_dt(getattr(zn, "time_created", None)),
                                "records": zone_records,
                            })
                    except oci.exceptions.ServiceError:
                        pass
                    v_obj = {
                        "id": getattr(vw, "id", "") or view_id,
                        "display_name": getattr(vw, "display_name", "") or view_id,
                        "compartment_id": v_comp,
                        "compartment_name": compartments.get(v_comp, v_comp),
                        "is_protected": bool(getattr(vw, "is_protected", False)),
                        "is_default": is_default,
                        "lifecycle_state": getattr(vw, "lifecycle_state", "") or "-",
                        "time_created": _serialize_dt(getattr(vw, "time_created", None)),
                        "time_updated": _serialize_dt(getattr(vw, "time_updated", None)),
                        "zones": zones_list,
                        "freeform_tags": getattr(vw, "freeform_tags", None) or {},
                        "defined_tags": getattr(vw, "defined_tags", None) or {},
                    }
                    view_cache[view_id] = v_obj
                    return dict(v_obj)
                except oci.exceptions.ServiceError:
                    return {
                        "id": view_id,
                        "display_name": view_id,
                        "compartment_id": fallback_comp_id,
                        "compartment_name": compartments.get(fallback_comp_id, fallback_comp_id),
                        "is_protected": False,
                        "is_default": is_default,
                        "lifecycle_state": "-",
                        "time_created": "",
                        "time_updated": "",
                        "zones": [],
                        "freeform_tags": {},
                        "defined_tags": {},
                    }

            for comp_id, comp_name in compartments.items():
                try:
                    comp_resolvers = _safe_list_all(dns_client.list_resolvers, compartment_id=comp_id, scope="PRIVATE")
                except oci.exceptions.ServiceError:
                    continue
                for r_sum in comp_resolvers:
                    try:
                        full_r = dns_client.get_resolver(resolver_id=r_sum.id, scope="PRIVATE").data
                    except oci.exceptions.ServiceError:
                        continue
                    attached_vcn_id = getattr(full_r, "attached_vcn_id", "") or ""
                    if not attached_vcn_id:
                        continue

                    # Default View + Attached Private Views
                    default_view_id = getattr(full_r, "default_view_id", "") or ""
                    assoc_views: List[dict] = []
                    seen_view_ids = set()
                    if default_view_id:
                        dv_obj = _fetch_private_view(default_view_id, comp_id, is_default=True)
                        if dv_obj:
                            assoc_views.append(dv_obj)
                            seen_view_ids.add(default_view_id)
                    for av in (getattr(full_r, "attached_views", None) or []):
                        avid = getattr(av, "view_id", "") or ""
                        if avid and avid not in seen_view_ids:
                            av_obj = _fetch_private_view(avid, comp_id, is_default=False)
                            if av_obj:
                                assoc_views.append(av_obj)
                                seen_view_ids.add(avid)

                    # Resolver Endpoints
                    ep_list: List[dict] = []
                    for ep in (getattr(full_r, "endpoints", None) or []):
                        ep_name = getattr(ep, "name", "") or "-"
                        sub_id = getattr(ep, "subnet_id", "") or ""
                        nsg_ids = list(getattr(ep, "nsg_ids", None) or [])
                        ep_time_created = _serialize_dt(getattr(ep, "time_created", None))
                        ep_time_updated = _serialize_dt(getattr(ep, "time_updated", None))
                        ep_vnic_id = getattr(ep, "vnic_id", "") or ""
                        ep_pe_id = getattr(ep, "pe_id", "") or ""
                        if not nsg_ids or not ep_vnic_id:
                            try:
                                full_ep = dns_client.get_resolver_endpoint(
                                    resolver_id=full_r.id,
                                    resolver_endpoint_name=ep_name,
                                    scope="PRIVATE",
                                ).data
                                nsg_ids = list(getattr(full_ep, "nsg_ids", None) or nsg_ids)
                                ep_vnic_id = ep_vnic_id or (getattr(full_ep, "vnic_id", "") or "")
                                ep_pe_id = ep_pe_id or (getattr(full_ep, "pe_id", "") or "")
                                if not ep_time_created:
                                    ep_time_created = _serialize_dt(getattr(full_ep, "time_created", None))
                                if not ep_time_updated:
                                    ep_time_updated = _serialize_dt(getattr(full_ep, "time_updated", None))
                            except oci.exceptions.ServiceError:
                                pass
                        ep_list.append({
                            "name": ep_name,
                            "endpoint_type": getattr(ep, "endpoint_type", "") or "VNIC",
                            "is_listening": bool(getattr(ep, "is_listening", False)),
                            "is_forwarding": bool(getattr(ep, "is_forwarding", False)),
                            "listening_address": getattr(ep, "listening_address", "") or "-",
                            "forwarding_address": getattr(ep, "forwarding_address", "") or "-",
                            "subnet_id": sub_id,
                            "subnet_name": subnet_name_map.get(sub_id, sub_id or "-"),
                            "nsg_ids": nsg_ids,
                            "nsg_names": [nsg_name_lookup.get(nid, nid) for nid in nsg_ids],
                            "vnic_id": ep_vnic_id,
                            "pe_id": ep_pe_id,
                            "compartment_id": getattr(ep, "compartment_id", "") or comp_id,
                            "compartment_name": compartments.get(getattr(ep, "compartment_id", "") or comp_id, comp_name),
                            "lifecycle_state": getattr(ep, "lifecycle_state", "") or "-",
                            "time_created": ep_time_created,
                            "time_updated": ep_time_updated,
                        })

                    # Resolver Rules
                    rules_list: List[dict] = []
                    for idx, rule in enumerate(getattr(full_r, "rules", None) or [], 1):
                        rules_list.append({
                            "index": idx,
                            "action": getattr(rule, "action", "") or "-",
                            "client_address_conditions": list(getattr(rule, "client_address_conditions", None) or []),
                            "qname_cover_conditions": list(getattr(rule, "qname_cover_conditions", None) or []),
                            "destination_addresses": list(getattr(rule, "destination_addresses", None) or []),
                            "source_endpoint_name": getattr(rule, "source_endpoint_name", "") or "-",
                        })

                    dns_resolver_by_vcn[attached_vcn_id] = {
                        "id": full_r.id,
                        "display_name": getattr(full_r, "display_name", "") or full_r.id,
                        "attached_vcn_id": attached_vcn_id,
                        "default_view_id": default_view_id,
                        "default_view_name": (assoc_views[0]["display_name"] if default_view_id and assoc_views and assoc_views[0]["id"] == default_view_id else "-"),
                        "scope": getattr(full_r, "scope", "") or "PRIVATE",
                        "is_protected": bool(getattr(full_r, "is_protected", False)),
                        "lifecycle_state": getattr(full_r, "lifecycle_state", "") or "-",
                        "time_created": _serialize_dt(getattr(full_r, "time_created", None)),
                        "time_updated": _serialize_dt(getattr(full_r, "time_updated", None)),
                        "compartment_id": comp_id,
                        "compartment_name": comp_name,
                        "rules": rules_list,
                        "associated_private_views": assoc_views,
                        "endpoints": ep_list,
                        "freeform_tags": getattr(full_r, "freeform_tags", None) or {},
                        "defined_tags": getattr(full_r, "defined_tags", None) or {},
                    }
        except Exception:
            pass

        for v_item in vcns:
            if v_item.get("region") == region and "dns_resolver" not in v_item:
                v_item["dns_resolver"] = dns_resolver_by_vcn.get(v_item["id"])

        # 8. Private Service Access (PSA) endpoints in this region
        try:
            psa_client = oci.psa.PrivateServiceAccessClient(reg_config)
            psa_service_map: Dict[str, dict] = {}
            try:
                svc_resp = psa_client.list_psa_services()
                svc_items = getattr(svc_resp.data, "items", svc_resp.data) or []
                for svc in svc_items:
                    sid = getattr(svc, "id", "") or ""
                    if sid:
                        psa_service_map[sid] = {
                            "display_name": getattr(svc, "display_name", "") or sid,
                            "description": getattr(svc, "description", "") or "",
                            "fqdns": list(getattr(svc, "fqdns", None) or []),
                            "is_v6_enabled": bool(getattr(svc, "is_v6_enabled", False)),
                        }
            except Exception:
                pass

            subnet_name_map = {s["id"]: s["display_name"] for s in subnets if s.get("region") == region}
            nsg_obj_map = {n["id"]: n for n in nsgs if n.get("region") == region}

            for comp_id, comp_name in compartments.items():
                try:
                    psa_resp = psa_client.list_private_service_accesses(compartment_id=comp_id)
                    psa_items = getattr(psa_resp.data, "items", psa_resp.data) or []
                except Exception:
                    psa_items = []
                for psa_sum in psa_items:
                    psa_id = getattr(psa_sum, "id", "") or ""
                    if not psa_id:
                        continue
                    psa = psa_sum
                    try:
                        psa = psa_client.get_private_service_access(private_service_access_id=psa_id).data
                    except Exception:
                        pass

                    svc_id = getattr(psa, "service_id", "") or ""
                    svc_info = psa_service_map.get(svc_id, {})
                    vcn_id = getattr(psa, "vcn_id", "") or ""
                    subnet_id = getattr(psa, "subnet_id", "") or ""
                    vnic_id = getattr(psa, "vnic_id", "") or ""
                    nsg_ids = list(getattr(psa, "nsg_ids", None) or [])

                    vnic_info: Dict[str, Any] = {}
                    if vnic_id:
                        try:
                            vnic_obj = vnet.get_vnic(vnic_id=vnic_id).data
                            vnic_info = {
                                "id": vnic_id,
                                "display_name": getattr(vnic_obj, "display_name", "") or vnic_id,
                                "private_ip": getattr(vnic_obj, "private_ip", "") or "",
                                "mac_address": getattr(vnic_obj, "mac_address", "") or "",
                                "hostname_label": getattr(vnic_obj, "hostname_label", "") or "",
                                "skip_source_dest_check": bool(getattr(vnic_obj, "skip_source_dest_check", False)),
                                "lifecycle_state": getattr(vnic_obj, "lifecycle_state", "") or "-",
                            }
                        except Exception:
                            pass

                    sec_attrs = getattr(psa, "security_attributes", None) or {}
                    sec_attr_rows: List[dict] = []
                    if isinstance(sec_attrs, dict):
                        for ns_key, ns_vals in sec_attrs.items():
                            if isinstance(ns_vals, dict):
                                for attr_k, attr_v in ns_vals.items():
                                    val_str = attr_v.get("value") if isinstance(attr_v, dict) else attr_v
                                    sec_attr_rows.append({"namespace": ns_key, "attribute": attr_k, "value": str(val_str)})

                    nsg_details = [
                        {
                            "id": nid,
                            "display_name": (nsg_obj_map[nid]["display_name"] if nid in nsg_obj_map else nid),
                            "rules": (nsg_obj_map[nid].get("rules", []) if nid in nsg_obj_map else []),
                        }
                        for nid in nsg_ids
                    ]

                    private_service_accesses.append({
                        "id": psa_id,
                        "display_name": getattr(psa, "display_name", "") or psa_id,
                        "description": getattr(psa, "description", "") or "",
                        "lifecycle_state": getattr(psa, "lifecycle_state", "") or "-",
                        "service_id": svc_id,
                        "service_name": svc_info.get("display_name") or svc_id or "-",
                        "service_description": svc_info.get("description") or "",
                        "service_fqdns": svc_info.get("fqdns") or [],
                        "is_v6_enabled": svc_info.get("is_v6_enabled", False),
                        "vcn_id": vcn_id,
                        "vcn_name": vcn_name_map.get(vcn_id, vcn_id or "-"),
                        "subnet_id": subnet_id,
                        "subnet_name": subnet_name_map.get(subnet_id, subnet_id or "-"),
                        "ipv4_ip": getattr(psa, "ipv4_ip", "") or vnic_info.get("private_ip") or "-",
                        "fqdns": list(getattr(psa, "fqdns", None) or []),
                        "vnic_id": vnic_id,
                        "vnic": vnic_info,
                        "nsg_ids": nsg_ids,
                        "nsg_names": [n["display_name"] for n in nsg_details],
                        "nsgs": nsg_details,
                        "security_attributes": sec_attr_rows,
                        "time_created": _serialize_dt(getattr(psa, "time_created", None)),
                        "time_updated": _serialize_dt(getattr(psa, "time_updated", None)),
                        "freeform_tags": getattr(psa, "freeform_tags", None) or {},
                        "defined_tags": getattr(psa, "defined_tags", None) or {},
                        "compartment_id": comp_id,
                        "compartment_name": comp_name,
                        "region": region,
                        "tenancy_id": t_id,
                        "tenancy_name": t_name,
                    })
        except Exception:
            pass

    return {
        "regions": regions,
        "compartments_count": len(compartments),
        "vcns": vcns,
        "subnets": subnets,
        "route_tables": route_tables,
        "security_lists": security_lists,
        "nsgs": nsgs,
        "gateways": gateways,
        "private_service_accesses": private_service_accesses,
    }


def _serialize_dt(val: Any) -> str:
    return str(val) if val else ""


def _cert_status_and_days(not_after_dt: Optional[datetime]) -> Tuple[Optional[int], str]:
    if not not_after_dt:
        return None, "Unknown"
    if not_after_dt.tzinfo is None:
        not_after_dt = not_after_dt.replace(tzinfo=timezone.utc)
    days_left = int((not_after_dt - datetime.now(timezone.utc)).total_seconds() // 86400)
    if days_left < 0:
        return days_left, "Expired"
    if days_left <= 30:
        return days_left, "Expiring Soon"
    return days_left, "Valid"


def _parse_pem_cert_dates(pem_text: str) -> Dict[str, Any]:
    """Parse X.509 PEM public certificate to extract Valid From, Expires At, Days Remaining, Subject."""
    raw = (pem_text or "").strip()
    if not raw or "BEGIN CERTIFICATE" not in raw:
        return {}
    try:
        from cryptography import x509
        cert = x509.load_pem_x509_certificate(raw.encode("utf-8"))
        nb = getattr(cert, "not_valid_before_utc", None) or cert.not_valid_before.replace(tzinfo=timezone.utc)
        na = getattr(cert, "not_valid_after_utc", None) or cert.not_valid_after.replace(tzinfo=timezone.utc)
        days_left, status = _cert_status_and_days(na)
        subj = cert.subject.rfc4514_string() if cert.subject else ""
        iss = cert.issuer.rfc4514_string() if cert.issuer else ""
        return {
            "valid_from": nb.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
            "valid_to": na.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
            "days_remaining": days_left,
            "status": status,
            "subject": subj,
            "issuer": iss,
        }
    except Exception:
        return {}


def _fetch_oci_cert_details(cert_mgmt_client: Any, cert_id: str, cache: Dict[str, dict]) -> Dict[str, Any]:
    """Fetch OCI Certificates service certificate metadata & validity dates."""
    cid = str(cert_id or "").strip()
    if not cid:
        return {}
    if cid in cache:
        return cache[cid]
    out: Dict[str, Any] = {"certificate_id": cid, "name": cid, "valid_from": "", "valid_to": "", "days_remaining": None, "status": "Unknown", "subject": ""}
    if cert_mgmt_client is None:
        cache[cid] = out
        return out
    try:
        c_obj = cert_mgmt_client.get_certificate(certificate_id=cid).data
        out["name"] = getattr(c_obj, "name", "") or cid
        out["subject"] = str(getattr(getattr(c_obj, "subject", None), "common_name", "") or "")
        cv = getattr(c_obj, "current_version", None)
        val = getattr(cv, "validity", None) if cv else None
        nb = getattr(val, "time_of_validity_not_before", None) if val else None
        na = getattr(val, "time_of_validity_not_after", None) if val else None
        if nb:
            if nb.tzinfo is None:
                nb = nb.replace(tzinfo=timezone.utc)
            out["valid_from"] = nb.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
        if na:
            if na.tzinfo is None:
                na = na.replace(tzinfo=timezone.utc)
            out["valid_to"] = na.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
            days_left, status = _cert_status_and_days(na)
            out["days_remaining"] = days_left
            out["status"] = status
    except Exception:
        pass
    cache[cid] = out
    return out


def _resolve_image_info(compute_client: oci.core.ComputeClient, image_cache: Dict[str, dict], image_id: Optional[str]) -> dict:
    if not image_id:
        return {"name": "-", "os": "-", "os_version": ""}
    if image_id in image_cache:
        return image_cache[image_id]
    try:
        img = compute_client.get_image(image_id=image_id).data
        info = {
            "name": getattr(img, "display_name", "") or "Image",
            "os": getattr(img, "operating_system", "") or "-",
            "os_version": getattr(img, "operating_system_version", "") or "",
        }
    except oci.exceptions.ServiceError:
        info = {"name": "Platform / Unavailable Image", "os": "-", "os_version": ""}
    image_cache[image_id] = info
    return info


def sync_tenancy_compute(tenancy: dict) -> Dict[str, Any]:
    """
    Collect live OCI Compute & Instances components for one enabled tenancy:
    instances, instance maintenance events, dedicated VM hosts, instance configurations,
    instance pools, autoscaling configurations, capacity reservations, and custom images.
    """
    base_config = build_oci_config(tenancy)
    oci.config.validate_config(base_config)

    identity_client = oci.identity.IdentityClient(base_config)
    compartments = _list_compartments(identity_client, tenancy)
    regions = _list_subscribed_regions(identity_client, tenancy)

    instances: List[dict] = []
    maintenance_events: List[dict] = []
    dedicated_hosts: List[dict] = []
    instance_configs: List[dict] = []
    instance_pools: List[dict] = []
    autoscaling_configs: List[dict] = []
    capacity_reservations: List[dict] = []
    custom_images: List[dict] = []
    reserved_public_ips: List[dict] = []

    t_id = tenancy["id"]
    t_name = tenancy["tenancy_name"]

    for region in regions:
        reg_config = build_oci_config(tenancy, region_override=region)
        compute = oci.core.ComputeClient(reg_config)
        compute_mgmt = oci.core.ComputeManagementClient(reg_config)
        autoscaling = oci.autoscaling.AutoScalingClient(reg_config)
        vnet_compute = oci.core.VirtualNetworkClient(reg_config)
        vnet = oci.core.VirtualNetworkClient(reg_config)
        bs = oci.core.BlockstorageClient(reg_config)
        wr_client = oci.work_requests.WorkRequestClient(reg_config)
        osmh_client = oci.os_management_hub.ManagedInstanceClient(reg_config) if hasattr(oci, "os_management_hub") else None
        vol_meta_cache: Dict[str, dict] = {}

        def _get_volume_meta(vol_id: Optional[str]) -> dict:
            if not vol_id:
                return {}
            if vol_id in vol_meta_cache:
                return vol_meta_cache[vol_id]
            meta: dict = {}
            try:
                if ".bootvolume." in vol_id:
                    vobj = bs.get_boot_volume(boot_volume_id=vol_id).data
                else:
                    vobj = bs.get_volume(volume_id=vol_id).data
                meta = {
                    "display_name": getattr(vobj, "display_name", "") or "",
                    "size_in_gbs": getattr(vobj, "size_in_gbs", None),
                    "vpus_per_gb": getattr(vobj, "vpus_per_gb", None),
                    "is_auto_tune_enabled": bool(getattr(vobj, "is_auto_tune_enabled", False)),
                }
            except Exception:
                meta = {}
            vol_meta_cache[vol_id] = meta
            return meta

        image_cache: Dict[str, dict] = {}
        vcn_name_map: Dict[str, str] = {}
        rt_name_map: Dict[str, str] = {}
        sl_name_map: Dict[str, str] = {}
        subnet_name_map: Dict[str, str] = {}
        subnet_meta_map: Dict[str, dict] = {}
        subnet_vcn_map: Dict[str, str] = {}
        nsg_name_map: Dict[str, str] = {}
        instance_name_map: Dict[str, str] = {}
        dedicated_host_name_map: Dict[str, str] = {}
        cap_res_name_map: Dict[str, str] = {}
        inst_cfg_name_map: Dict[str, str] = {}
        inst_pool_name_map: Dict[str, str] = {}

        # Pre-resolve VCN, Route Table, Security List, Subnet & NSG names in this region
        raw_subnets_region: List[Any] = []
        def _pre_comp_names(comp_id: str) -> dict:
            c_vnet = oci.core.VirtualNetworkClient(reg_config)
            res = {"vcn": {}, "rt": {}, "sl": {}, "sub": {}, "sub_vcn": {}, "raw_subs": [], "nsg": {}}
            def _q1():
                try:
                    for vcn in _safe_list_all(c_vnet.list_vcns, compartment_id=comp_id):
                        res["vcn"][vcn.id] = vcn.display_name or "VCN"
                except oci.exceptions.ServiceError:
                    pass
            def _q2():
                try:
                    for rt in _safe_list_all(c_vnet.list_route_tables, compartment_id=comp_id):
                        res["rt"][rt.id] = rt.display_name or "Route Table"
                except oci.exceptions.ServiceError:
                    pass
            def _q3():
                try:
                    for sl in _safe_list_all(c_vnet.list_security_lists, compartment_id=comp_id):
                        res["sl"][sl.id] = sl.display_name or "Security List"
                except oci.exceptions.ServiceError:
                    pass
            def _q4():
                try:
                    for sub in _safe_list_all(c_vnet.list_subnets, compartment_id=comp_id):
                        res["sub"][sub.id] = sub.display_name or "Subnet"
                        res["sub_vcn"][sub.id] = sub.vcn_id
                        res["raw_subs"].append(sub)
                except oci.exceptions.ServiceError:
                    pass
            def _q5():
                try:
                    for nsg in _safe_list_all(c_vnet.list_network_security_groups, compartment_id=comp_id):
                        res["nsg"][nsg.id] = nsg.display_name or "NSG"
                except oci.exceptions.ServiceError:
                    pass
            _parallel_map([_q1, _q2, _q3, _q4, _q5], lambda f: f(), max_workers=5)
            return res

        for res_n in _parallel_map(list(compartments.keys()), _pre_comp_names, max_workers=6):
            if not res_n:
                continue
            vcn_name_map.update(res_n["vcn"])
            rt_name_map.update(res_n["rt"])
            sl_name_map.update(res_n["sl"])
            subnet_name_map.update(res_n["sub"])
            subnet_vcn_map.update(res_n["sub_vcn"])
            raw_subnets_region.extend(res_n["raw_subs"])
            nsg_name_map.update(res_n["nsg"])

        for sub in raw_subnets_region:
            rt_id = getattr(sub, "route_table_id", "") or ""
            sl_ids = list(getattr(sub, "security_list_ids", None) or [])
            subnet_meta_map[sub.id] = {
                "cidr": getattr(sub, "cidr_block", "") or "",
                "access": "Private" if getattr(sub, "prohibit_public_ip_on_vnic", False) else "Public",
                "route_table_name": rt_name_map.get(rt_id, "-") if rt_id else "-",
                "security_list_names": [sl_name_map.get(sid, "Security List") for sid in sl_ids],
            }

        # Collect Dedicated Hosts, Capacity Reservations, Instance Configs first for cross-references
        raw_hosts: List[Tuple[str, str, Any]] = []
        raw_resvs: List[Tuple[str, str, Any]] = []
        raw_inst_cfgs: List[Tuple[str, str, Any]] = []
        raw_pools: List[Tuple[str, str, Any]] = []
        raw_instances: List[Tuple[str, str, Any]] = []
        raw_maint: List[Tuple[str, str, Any]] = []
        raw_autoscale: List[Tuple[str, str, Any]] = []

        for comp_id, comp_name in compartments.items():
            # Dedicated VM Hosts
            try:
                for host in _safe_list_all(compute.list_dedicated_vm_hosts, compartment_id=comp_id):
                    dedicated_host_name_map[host.id] = host.display_name or "Dedicated Host"
                    raw_hosts.append((comp_id, comp_name, host))
            except oci.exceptions.ServiceError:
                pass

            # Capacity Reservations
            try:
                for cr in _safe_list_all(compute.list_compute_capacity_reservations, compartment_id=comp_id):
                    cap_res_name_map[cr.id] = cr.display_name or "Capacity Reservation"
                    raw_resvs.append((comp_id, comp_name, cr))
            except oci.exceptions.ServiceError:
                pass

            # Instance Configurations
            try:
                for ic in _safe_list_all(compute_mgmt.list_instance_configurations, compartment_id=comp_id):
                    inst_cfg_name_map[ic.id] = ic.display_name or "Instance Configuration"
                    raw_inst_cfgs.append((comp_id, comp_name, ic))
            except oci.exceptions.ServiceError:
                pass

            # Instance Pools
            try:
                for ipool in _safe_list_all(compute_mgmt.list_instance_pools, compartment_id=comp_id):
                    inst_pool_name_map[ipool.id] = ipool.display_name or "Instance Pool"
                    raw_pools.append((comp_id, comp_name, ipool))
            except oci.exceptions.ServiceError:
                pass

            # Instances
            try:
                for inst in _safe_list_all(compute.list_instances, compartment_id=comp_id):
                    if inst.lifecycle_state == "TERMINATED":
                        continue
                    instance_name_map[inst.id] = inst.display_name or "Instance"
                    raw_instances.append((comp_id, comp_name, inst))
            except oci.exceptions.ServiceError:
                pass

            # Instance Maintenance Events
            try:
                for ev in _safe_list_all(compute.list_instance_maintenance_events, compartment_id=comp_id):
                    raw_maint.append((comp_id, comp_name, ev))
            except oci.exceptions.ServiceError:
                pass

            # Autoscaling Configurations
            try:
                for acfg in _safe_list_all(autoscaling.list_auto_scaling_configurations, compartment_id=comp_id):
                    raw_autoscale.append((comp_id, comp_name, acfg))
            except oci.exceptions.ServiceError:
                pass

            # Custom Images (strictly user compartment images, excluding Oracle platform images)
            try:
                for img in _safe_list_all(compute.list_images, compartment_id=comp_id):
                    if img.compartment_id == comp_id:
                        image_cache[img.id] = {
                            "name": img.display_name or "Custom Image",
                            "os": getattr(img, "operating_system", "") or "-",
                            "os_version": getattr(img, "operating_system_version", "") or "",
                        }
                        launch_opts = getattr(img, "launch_options", None)
                        custom_images.append({
                            "id": img.id,
                            "display_name": img.display_name or "Custom Image",
                            "operating_system": getattr(img, "operating_system", "") or "-",
                            "operating_system_version": getattr(img, "operating_system_version", "") or "",
                            "size_in_mbs": getattr(img, "size_in_mbs", None),
                            "billable_size_in_gbs": getattr(img, "billable_size_in_gbs", None),
                            "launch_mode": getattr(img, "launch_mode", "") or "-",
                            "network_type": getattr(launch_opts, "network_type", "") if launch_opts else "",
                            "boot_volume_type": getattr(launch_opts, "boot_volume_type", "") if launch_opts else "",
                            "create_image_allowed": bool(getattr(img, "create_image_allowed", False)),
                            "lifecycle_state": img.lifecycle_state,
                            "time_created": _serialize_dt(img.time_created),
                            "compartment_id": comp_id,
                            "compartment_name": comp_name,
                            "region": region,
                            "tenancy_id": t_id,
                            "tenancy_name": t_name,
                        })
            except oci.exceptions.ServiceError:
                pass

        # Index VNIC attachments, Volume attachments & Console Connections per compartment
        vnic_by_instance: Dict[str, List[dict]] = {}
        vols_by_instance: Dict[str, List[dict]] = {}
        console_by_instance: Dict[str, List[dict]] = {}
        ads_seen = set(inst.availability_domain for _, _, inst in raw_instances if getattr(inst, "availability_domain", None))

        for comp_id in compartments:
            # Instance Console Connections
            try:
                for cc in _safe_list_all(compute.list_instance_console_connections, compartment_id=comp_id):
                    if getattr(cc, "lifecycle_state", "") == "DELETED":
                        continue
                    console_by_instance.setdefault(cc.instance_id, []).append({
                        "id": cc.id,
                        "fingerprint": getattr(cc, "fingerprint", "") or "-",
                        "service_host_key_fingerprint": getattr(cc, "service_host_key_fingerprint", "") or "-",
                        "lifecycle_state": getattr(cc, "lifecycle_state", "") or "-",
                    })
            except Exception:
                pass

            # VNIC attachments -> resolve VNIC details
            try:
                for va in _safe_list_all(compute.list_vnic_attachments, compartment_id=comp_id):
                    if va.lifecycle_state == "DETACHED":
                        continue
                    sub_vcn_id = subnet_vcn_map.get(va.subnet_id, "")
                    sub_meta = subnet_meta_map.get(va.subnet_id, {})
                    vnic_info = {
                        "display_name": va.display_name or "VNIC",
                        "vcn_name": vcn_name_map.get(sub_vcn_id, "-") if sub_vcn_id else "-",
                        "subnet_name": subnet_name_map.get(va.subnet_id, "Subnet"),
                        "subnet_cidr": sub_meta.get("cidr", ""),
                        "subnet_access": sub_meta.get("access", ""),
                        "route_table_name": sub_meta.get("route_table_name", "-"),
                        "security_list_names": list(sub_meta.get("security_list_names", [])),
                        "private_ip": "",
                        "public_ip": "",
                        "ipv6_addresses": [],
                        "hostname": "",
                        "mac_address": "",
                        "is_primary": False,
                        "skip_source_dest_check": False,
                        "nsg_names": [],
                        "lifecycle_state": va.lifecycle_state,
                    }
                    if getattr(va, "vnic_id", None):
                        try:
                            vobj = vnet.get_vnic(vnic_id=va.vnic_id).data
                            vsub_id = getattr(vobj, "subnet_id", None) or va.subnet_id
                            v_vcn_id = subnet_vcn_map.get(vsub_id, "")
                            v_meta = subnet_meta_map.get(vsub_id, sub_meta)
                            vnic_info["display_name"] = getattr(vobj, "display_name", "") or vnic_info["display_name"]
                            vnic_info["vcn_name"] = vcn_name_map.get(v_vcn_id, vnic_info["vcn_name"]) if v_vcn_id else vnic_info["vcn_name"]
                            vnic_info["subnet_name"] = subnet_name_map.get(vsub_id, vnic_info["subnet_name"])
                            vnic_info["subnet_cidr"] = v_meta.get("cidr", "")
                            vnic_info["subnet_access"] = v_meta.get("access", "")
                            vnic_info["route_table_name"] = v_meta.get("route_table_name", "-")
                            vnic_info["security_list_names"] = list(v_meta.get("security_list_names", []))
                            vnic_info["private_ip"] = getattr(vobj, "private_ip", "") or ""
                            vnic_info["public_ip"] = getattr(vobj, "public_ip", "") or ""
                            vnic_info["ipv6_addresses"] = list(getattr(vobj, "ipv6_addresses", None) or [])
                            vnic_info["hostname"] = getattr(vobj, "hostname_label", "") or ""
                            vnic_info["mac_address"] = getattr(vobj, "mac_address", "") or ""
                            vnic_info["is_primary"] = bool(getattr(vobj, "is_primary", False))
                            vnic_info["skip_source_dest_check"] = bool(getattr(vobj, "skip_source_dest_check", False))
                            vnic_info["nsg_names"] = [
                                nsg_name_map.get(nid, "NSG") for nid in (getattr(vobj, "nsg_ids", None) or [])
                            ]
                        except oci.exceptions.ServiceError:
                            pass
                    vnic_by_instance.setdefault(va.instance_id, []).append(vnic_info)
            except oci.exceptions.ServiceError:
                pass

            # Block Volume attachments
            try:
                for vol in _safe_list_all(compute.list_volume_attachments, compartment_id=comp_id):
                    if vol.lifecycle_state == "DETACHED":
                        continue
                    vol_id = getattr(vol, "volume_id", None)
                    vmeta = _get_volume_meta(vol_id)
                    is_secondary_boot = bool(vol_id and ".bootvolume." in vol_id)
                    vols_by_instance.setdefault(vol.instance_id, []).append({
                        "id": vol_id or vol.id,
                        "display_name": vmeta.get("display_name") or vol.display_name or "Block Volume",
                        "attachment_name": vol.display_name or "-",
                        "kind": "Block Volume (Boot Image)" if is_secondary_boot else "Block Volume",
                        "size_in_gbs": vmeta.get("size_in_gbs"),
                        "vpus_per_gb": vmeta.get("vpus_per_gb"),
                        "is_auto_tune_enabled": vmeta.get("is_auto_tune_enabled", False),
                        "attachment_type": getattr(vol, "attachment_type", "") or "-",
                        "device": getattr(vol, "device", "") or "-",
                        "is_read_only": bool(getattr(vol, "is_read_only", False)),
                        "is_shareable": bool(getattr(vol, "is_shareable", False)),
                        "is_multipath": bool(getattr(vol, "is_multipath", False)),
                        "iscsi_login_state": getattr(vol, "iscsi_login_state", "") or "-",
                        "in_transit_encryption": bool(getattr(vol, "is_pv_encryption_in_transit_enabled", False) or getattr(vol, "is_encryption_in_transit_enabled", False)),
                        "lifecycle_state": vol.lifecycle_state,
                    })
            except oci.exceptions.ServiceError:
                pass

            # Boot Volume attachments (per AD)
            for ad in ads_seen:
                try:
                    for bvol in _safe_list_all(compute.list_boot_volume_attachments, availability_domain=ad, compartment_id=comp_id):
                        if bvol.lifecycle_state == "DETACHED":
                            continue
                        bvid = getattr(bvol, "boot_volume_id", None)
                        bvmeta = _get_volume_meta(bvid)
                        vols_by_instance.setdefault(bvol.instance_id, []).append({
                            "id": bvid or bvol.id,
                            "display_name": bvmeta.get("display_name") or bvol.display_name or "Boot Volume",
                            "attachment_name": bvol.display_name or "-",
                            "kind": "Boot Volume",
                            "size_in_gbs": bvmeta.get("size_in_gbs"),
                            "vpus_per_gb": bvmeta.get("vpus_per_gb"),
                            "is_auto_tune_enabled": bvmeta.get("is_auto_tune_enabled", False),
                            "attachment_type": "boot",
                            "device": "Boot Device",
                            "is_read_only": False,
                            "is_shareable": False,
                            "is_multipath": False,
                            "iscsi_login_state": "-",
                            "in_transit_encryption": bool(getattr(bvol, "is_pv_encryption_in_transit_enabled", False) or getattr(bvol, "is_encryption_in_transit_enabled", False)),
                            "lifecycle_state": bvol.lifecycle_state,
                        })
                except oci.exceptions.ServiceError:
                    pass

        # 1. Finalize Instances (all Oracle Docs fields resolved cleanly without raw OCIDs)
        for comp_id, comp_name, inst in raw_instances:
            sc = getattr(inst, "shape_config", None)
            img_info = _resolve_image_info(compute, image_cache, getattr(inst, "image_id", None))
            agent_cfg = getattr(inst, "agent_config", None)
            launch_opts = getattr(inst, "launch_options", None)
            src_det = getattr(inst, "source_details", None)
            avail_cfg = getattr(inst, "availability_config", None)
            inst_opts = getattr(inst, "instance_options", None)
            plat_cfg = getattr(inst, "platform_config", None)
            preempt_cfg = getattr(inst, "preemptible_instance_config", None)

            dvh_id = getattr(inst, "dedicated_vm_host_id", None) or ""
            cr_id = getattr(inst, "capacity_reservation_id", None) or ""
            ic_id = getattr(inst, "instance_configuration_id", None) or ""

            inst_vnics = vnic_by_instance.get(inst.id, [])
            primary_vnic = next((v for v in inst_vnics if v.get("is_primary")), inst_vnics[0] if inst_vnics else None)
            inst_vols = vols_by_instance.get(inst.id, [])
            boot_vol = next((v for v in inst_vols if v.get("kind") == "Boot Volume"), None)

            # Work Requests for this instance
            inst_work_requests: List[dict] = []
            try:
                for wr in _safe_list_all(wr_client.list_work_requests, compartment_id=comp_id, resource_id=inst.id):
                    inst_work_requests.append({
                        "id": getattr(wr, "id", "") or "",
                        "operation_type": getattr(wr, "operation_type", "") or "-",
                        "status": getattr(wr, "status", "") or "-",
                        "percent_complete": getattr(wr, "percent_complete", None),
                        "time_accepted": _serialize_dt(getattr(wr, "time_accepted", None)),
                        "time_started": _serialize_dt(getattr(wr, "time_started", None)),
                        "time_finished": _serialize_dt(getattr(wr, "time_finished", None)),
                    })
            except Exception:
                pass

            # OS Management Hub (if registered & enabled on this instance)
            osmh_info: dict = {"registered": False, "status": "Not Registered", "updates_available": None}
            if osmh_client is not None:
                try:
                    mi = osmh_client.get_managed_instance(managed_instance_id=inst.id).data
                    osmh_info = {
                        "registered": True,
                        "status": getattr(mi, "status", "") or "ACTIVE",
                        "os_family": getattr(mi, "os_family", "") or "-",
                        "os_name": getattr(mi, "os_name", "") or "-",
                        "os_kernel_version": getattr(mi, "os_kernel_version", "") or "-",
                        "architecture": getattr(mi, "architecture", "") or "-",
                        "installed_packages": getattr(mi, "installed_packages", None),
                        "updates_available": getattr(mi, "updates_available", None),
                        "security_updates_available": getattr(mi, "security_updates_available", None),
                        "bug_updates_available": getattr(mi, "bug_updates_available", None),
                        "other_updates_available": getattr(mi, "other_updates_available", None),
                        "is_reboot_required": bool(getattr(mi, "is_reboot_required", False)),
                        "agent_version": getattr(mi, "agent_version", "") or "-",
                        "time_last_checkin": _serialize_dt(getattr(mi, "time_last_checkin", None)),
                    }
                except Exception:
                    pass

            # Sanitized metadata summary & tags
            raw_meta = dict(getattr(inst, "metadata", None) or {})
            meta_items = []
            for mk, mv in raw_meta.items():
                if mk in ("ssh_authorized_keys", "user_data"):
                    line_cnt = len([ln for ln in str(mv).splitlines() if ln.strip()])
                    summary_val = f"Configured ({line_cnt} entry, {len(str(mv))} chars)" if mk == "ssh_authorized_keys" else f"Configured ({len(str(mv))} chars)"
                else:
                    sv = str(mv)
                    summary_val = sv if len(sv) <= 180 else sv[:177] + "..."
                meta_items.append({"key": mk, "value": summary_val})

            plugins = []
            if agent_cfg and getattr(agent_cfg, "plugins_config", None):
                for pl in agent_cfg.plugins_config:
                    plugins.append({
                        "name": getattr(pl, "name", "") or "-",
                        "desired_state": getattr(pl, "desired_state", "") or "-",
                    })

            instances.append({
                "id": inst.id,
                "display_name": inst.display_name or "Instance",
                "vcn_name": primary_vnic.get("vcn_name", "-") if primary_vnic else "-",
                "subnet_name": primary_vnic.get("subnet_name", "-") if primary_vnic else "-",
                "shape": inst.shape or "-",
                "ocpus": getattr(sc, "ocpus", None) if sc else None,
                "vcpus": getattr(sc, "vcpus", None) if sc else None,
                "memory_in_gbs": getattr(sc, "memory_in_gbs", None) if sc else None,
                "baseline_ocpu_utilization": getattr(sc, "baseline_ocpu_utilization", "") if sc else "",
                "processor_description": getattr(sc, "processor_description", "") if sc else "",
                "networking_bandwidth_in_gbps": getattr(sc, "networking_bandwidth_in_gbps", None) if sc else None,
                "max_vnic_attachments": getattr(sc, "max_vnic_attachments", None) if sc else None,
                "gpus": getattr(sc, "gpus", 0) if sc else 0,
                "gpu_description": getattr(sc, "gpu_description", "") if sc else "",
                "local_disks": getattr(sc, "local_disks", 0) if sc else 0,
                "local_disks_total_size_in_gbs": getattr(sc, "local_disks_total_size_in_gbs", None) if sc else None,
                "local_disk_description": getattr(sc, "local_disk_description", "") if sc else "",
                "image_name": img_info["name"],
                "operating_system": f"{img_info['os']} {img_info['os_version']}".strip(),
                "source_type": getattr(src_det, "source_type", "") if src_det else "-",
                "boot_volume_size_in_gbs": (getattr(src_det, "boot_volume_size_in_gbs", None) if src_det else None) or (boot_vol.get("size_in_gbs") if boot_vol else None),
                "boot_volume_vpus_per_gb": (getattr(src_det, "boot_volume_vpus_per_gb", None) if src_det else None) or (boot_vol.get("vpus_per_gb") if boot_vol else None),
                "availability_domain": inst.availability_domain or "-",
                "fault_domain": inst.fault_domain or "-",
                "launch_mode": getattr(inst, "launch_mode", "") or "-",
                "boot_volume_type": getattr(launch_opts, "boot_volume_type", "") if launch_opts else "-",
                "firmware": getattr(launch_opts, "firmware", "") if launch_opts else "-",
                "network_type": getattr(launch_opts, "network_type", "") if launch_opts else "-",
                "remote_data_volume_type": getattr(launch_opts, "remote_data_volume_type", "") if launch_opts else "-",
                "pv_encryption_in_transit": bool(getattr(launch_opts, "is_pv_encryption_in_transit_enabled", False)) if launch_opts else False,
                "consistent_volume_naming": bool(getattr(launch_opts, "is_consistent_volume_naming_enabled", False)) if launch_opts else False,
                "recovery_action": getattr(avail_cfg, "recovery_action", "") if avail_cfg else "-",
                "live_migration_preferred": getattr(avail_cfg, "is_live_migration_preferred", None) if avail_cfg else None,
                "legacy_imds_disabled": bool(getattr(inst_opts, "are_legacy_imds_endpoints_disabled", False)) if inst_opts else False,
                "platform_type": getattr(plat_cfg, "type", "") if plat_cfg else "",
                "secure_boot_enabled": bool(getattr(plat_cfg, "is_secure_boot_enabled", False)) if plat_cfg else False,
                "tpm_enabled": bool(getattr(plat_cfg, "is_trusted_platform_module_enabled", False)) if plat_cfg else False,
                "measured_boot_enabled": bool(getattr(plat_cfg, "is_measured_boot_enabled", False)) if plat_cfg else False,
                "memory_encryption_enabled": bool(getattr(plat_cfg, "is_memory_encryption_enabled", False)) if plat_cfg else False,
                "is_preemptible": bool(preempt_cfg),
                "dedicated_host_name": dedicated_host_name_map.get(dvh_id, "") if dvh_id else "",
                "capacity_reservation_name": cap_res_name_map.get(cr_id, "") if cr_id else "",
                "instance_configuration_name": inst_cfg_name_map.get(ic_id, "") if ic_id else "",
                "monitoring_disabled": bool(getattr(agent_cfg, "is_monitoring_disabled", False)) if agent_cfg else False,
                "management_disabled": bool(getattr(agent_cfg, "is_management_disabled", False)) if agent_cfg else False,
                "all_plugins_disabled": bool(getattr(agent_cfg, "are_all_plugins_disabled", False)) if agent_cfg else False,
                "agent_plugins": plugins,
                "console_connections": console_by_instance.get(inst.id, []),
                "work_requests": inst_work_requests,
                "os_management": osmh_info,
                "metadata_items": meta_items,
                "freeform_tags": dict(getattr(inst, "freeform_tags", None) or {}),
                "defined_tags": dict(getattr(inst, "defined_tags", None) or {}),
                "system_tags": dict(getattr(inst, "system_tags", None) or {}),
                "time_maintenance_reboot_due": _serialize_dt(getattr(inst, "time_maintenance_reboot_due", None)),
                "vnics": inst_vnics,
                "volumes": inst_vols,
                "lifecycle_state": inst.lifecycle_state,
                "time_created": _serialize_dt(inst.time_created),
                "compartment_id": comp_id,
                "compartment_name": comp_name,
                "region": region,
                "tenancy_id": t_id,
                "tenancy_name": t_name,
            })

        # 2. Finalize Instance Maintenance Events
        for comp_id, comp_name, ev in raw_maint:
            maintenance_events.append({
                "id": ev.id,
                "display_name": ev.display_name or "Maintenance Event",
                "instance_name": instance_name_map.get(ev.instance_id, "Instance"),
                "maintenance_category": getattr(ev, "maintenance_category", "") or "-",
                "maintenance_reason": getattr(ev, "maintenance_reason", "") or "-",
                "instance_action": getattr(ev, "instance_action", "") or "-",
                "alternative_resolution_actions": list(getattr(ev, "alternative_resolution_actions", None) or []),
                "time_window_start": _serialize_dt(getattr(ev, "time_window_start", None)),
                "estimated_duration": getattr(ev, "estimated_duration", "") or "-",
                "time_started": _serialize_dt(getattr(ev, "time_started", None)),
                "time_finished": _serialize_dt(getattr(ev, "time_finished", None)),
                "time_hard_due_date": _serialize_dt(getattr(ev, "time_hard_due_date", None)),
                "can_reschedule": bool(getattr(ev, "can_reschedule", False)),
                "description": getattr(ev, "description", "") or "",
                "lifecycle_state": ev.lifecycle_state,
                "lifecycle_details": getattr(ev, "lifecycle_details", "") or "",
                "compartment_id": comp_id,
                "compartment_name": comp_name,
                "region": region,
                "tenancy_id": t_id,
                "tenancy_name": t_name,
            })

        # 3. Finalize Dedicated VM Hosts & Hosted Instances
        for comp_id, comp_name, host in raw_hosts:
            hosted = []
            try:
                for hi in _safe_list_all(compute.list_dedicated_vm_host_instances, compartment_id=comp_id, dedicated_vm_host_id=host.id):
                    hosted.append({
                        "instance_name": instance_name_map.get(hi.instance_id, "Instance"),
                        "shape": getattr(hi, "shape", "") or "-",
                        "availability_domain": getattr(hi, "availability_domain", "") or "-",
                        "is_memory_encryption_enabled": bool(getattr(hi, "is_memory_encryption_enabled", False)),
                        "is_burstable": bool(getattr(hi, "is_burstable", False)),
                        "time_created": _serialize_dt(getattr(hi, "time_created", None)),
                    })
            except oci.exceptions.ServiceError:
                pass

            dedicated_hosts.append({
                "id": host.id,
                "display_name": host.display_name or "Dedicated Host",
                "dedicated_vm_host_shape": getattr(host, "dedicated_vm_host_shape", "") or "-",
                "availability_domain": getattr(host, "availability_domain", "") or "-",
                "fault_domain": getattr(host, "fault_domain", "") or "-",
                "total_ocpus": getattr(host, "total_ocpus", None),
                "remaining_ocpus": getattr(host, "remaining_ocpus", None),
                "total_memory_in_gbs": getattr(host, "total_memory_in_gbs", None),
                "remaining_memory_in_gbs": getattr(host, "remaining_memory_in_gbs", None),
                "total_local_volume_in_gbs": getattr(host, "total_local_volume_in_gbs", None),
                "remaining_local_volume_in_gbs": getattr(host, "remaining_local_volume_in_gbs", None),
                "is_memory_encryption_enabled": bool(getattr(host, "is_memory_encryption_enabled", False)),
                "is_burstable": bool(getattr(host, "is_burstable", False)),
                "hosted_instances": hosted,
                "lifecycle_state": host.lifecycle_state,
                "time_created": _serialize_dt(host.time_created),
                "compartment_id": comp_id,
                "compartment_name": comp_name,
                "region": region,
                "tenancy_id": t_id,
                "tenancy_name": t_name,
            })

        # 4. Finalize Instance Configurations (fetch details)
        for comp_id, comp_name, ic in raw_inst_cfgs:
            shape = "-"
            ocpus = None
            mem_gb = None
            image_name = "-"
            subnet_name = "-"
            assign_public_ip = False
            nsg_names: List[str] = []
            block_vols_count = 0
            source_type = "-"
            try:
                full_ic = compute_mgmt.get_instance_configuration(instance_configuration_id=ic.id).data
                source_type = getattr(full_ic, "source", "") or "NONE"
                details = getattr(full_ic, "instance_details", None)
                launch_det = getattr(details, "launch_details", None) if details else None
                if launch_det:
                    shape = getattr(launch_det, "shape", "") or "-"
                    sc = getattr(launch_det, "shape_config", None)
                    if sc:
                        ocpus = getattr(sc, "ocpus", None)
                        mem_gb = getattr(sc, "memory_in_gbs", None)
                    src_det = getattr(launch_det, "source_details", None)
                    if src_det and getattr(src_det, "image_id", None):
                        image_name = _resolve_image_info(compute, image_cache, src_det.image_id)["name"]
                    vnic_det = getattr(launch_det, "create_vnic_details", None)
                    if vnic_det:
                        sub_id = getattr(vnic_det, "subnet_id", None)
                        if sub_id:
                            subnet_name = subnet_name_map.get(sub_id, "Subnet")
                        assign_public_ip = bool(getattr(vnic_det, "assign_public_ip", False))
                        nsg_names = [nsg_name_map.get(nid, "NSG") for nid in (getattr(vnic_det, "nsg_ids", None) or [])]
                block_vols = getattr(details, "block_volumes", None) if details else None
                block_vols_count = len(block_vols or [])
            except oci.exceptions.ServiceError:
                pass

            instance_configs.append({
                "id": ic.id,
                "display_name": ic.display_name or "Instance Configuration",
                "source": source_type,
                "shape": shape,
                "ocpus": ocpus,
                "memory_in_gbs": mem_gb,
                "image_name": image_name,
                "subnet_name": subnet_name,
                "assign_public_ip": assign_public_ip,
                "nsg_names": nsg_names,
                "block_volumes_count": block_vols_count,
                "time_created": _serialize_dt(ic.time_created),
                "compartment_id": comp_id,
                "compartment_name": comp_name,
                "region": region,
                "tenancy_id": t_id,
                "tenancy_name": t_name,
            })

        # 5. Finalize Instance Pools
        for comp_id, comp_name, ipool in raw_pools:
            placements = []
            load_balancers = []
            pool_members = []
            ic_id = getattr(ipool, "instance_configuration_id", "") or ""
            try:
                full_pool = compute_mgmt.get_instance_pool(instance_pool_id=ipool.id).data
                ic_id = getattr(full_pool, "instance_configuration_id", "") or ic_id
                for pc in (getattr(full_pool, "placement_configurations", None) or []):
                    placements.append({
                        "availability_domain": getattr(pc, "availability_domain", "") or "-",
                        "primary_subnet_name": subnet_name_map.get(getattr(pc, "primary_subnet_id", ""), "-"),
                        "fault_domains": list(getattr(pc, "fault_domains", None) or []),
                    })
                for lb in (getattr(full_pool, "load_balancers", None) or []):
                    load_balancers.append({
                        "backend_set_name": getattr(lb, "backend_set_name", "") or "-",
                        "port": getattr(lb, "port", None),
                        "vnic_selection": getattr(lb, "vnic_selection", "") or "-",
                        "lifecycle_state": getattr(lb, "lifecycle_state", "") or "-",
                    })
            except oci.exceptions.ServiceError:
                pass

            try:
                for pm in _safe_list_all(compute_mgmt.list_instance_pool_instances, compartment_id=comp_id, instance_pool_id=ipool.id):
                    pool_members.append({
                        "display_name": getattr(pm, "display_name", "") or instance_name_map.get(getattr(pm, "id", ""), "Instance"),
                        "shape": getattr(pm, "shape", "") or "-",
                        "availability_domain": getattr(pm, "availability_domain", "") or "-",
                        "fault_domain": getattr(pm, "fault_domain", "") or "-",
                        "state": getattr(pm, "state", "") or "-",
                    })
            except oci.exceptions.ServiceError:
                pass

            instance_pools.append({
                "id": ipool.id,
                "display_name": ipool.display_name or "Instance Pool",
                "instance_configuration_name": inst_cfg_name_map.get(ic_id, "-") if ic_id else "-",
                "pool_type": getattr(ipool, "pool_type", "") or "INSTANCE_POOL",
                "size": getattr(ipool, "size", 0),
                "current_size": getattr(ipool, "current_size", 0),
                "availability_domains": list(getattr(ipool, "availability_domains", None) or []),
                "placements": placements,
                "load_balancers": load_balancers,
                "pool_members": pool_members,
                "lifecycle_state": ipool.lifecycle_state,
                "time_created": _serialize_dt(ipool.time_created),
                "compartment_id": comp_id,
                "compartment_name": comp_name,
                "region": region,
                "tenancy_id": t_id,
                "tenancy_name": t_name,
            })

        # 6. Finalize Autoscaling Configurations
        for comp_id, comp_name, acfg in raw_autoscale:
            min_cnt = None
            max_cnt = None
            policies = []
            res_obj = getattr(acfg, "resource", None)
            res_type = getattr(res_obj, "type", "") if res_obj else "-"
            res_id = getattr(res_obj, "id", "") if res_obj else ""
            res_name = inst_pool_name_map.get(res_id, res_type) if res_id else res_type

            try:
                full_ac = autoscaling.get_auto_scaling_configuration(auto_scaling_configuration_id=acfg.id).data
                min_cnt = getattr(full_ac, "min_resource_count", None)
                max_cnt = getattr(full_ac, "max_resource_count", None)
                for p in (getattr(full_ac, "policies", None) or []):
                    cap = getattr(p, "capacity", None)
                    policies.append({
                        "display_name": getattr(p, "display_name", "") or "Policy",
                        "policy_type": getattr(p, "policy_type", "") or "-",
                        "is_enabled": bool(getattr(p, "is_enabled", True)),
                        "initial": getattr(cap, "initial", None) if cap else None,
                        "min": getattr(cap, "min", None) if cap else None,
                        "max": getattr(cap, "max", None) if cap else None,
                        "rules_count": len(getattr(p, "rules", None) or []) if hasattr(p, "rules") else 0,
                    })
            except oci.exceptions.ServiceError:
                pass

            autoscaling_configs.append({
                "id": acfg.id,
                "display_name": acfg.display_name or "Autoscaling Configuration",
                "is_enabled": bool(getattr(acfg, "is_enabled", True)),
                "cool_down_in_seconds": getattr(acfg, "cool_down_in_seconds", None),
                "resource_type": res_type,
                "resource_name": res_name,
                "min_resource_count": min_cnt,
                "max_resource_count": max_cnt,
                "policies": policies,
                "time_created": _serialize_dt(acfg.time_created),
                "compartment_id": comp_id,
                "compartment_name": comp_name,
                "region": region,
                "tenancy_id": t_id,
                "tenancy_name": t_name,
            })

        # 7. Finalize Capacity Reservations
        for comp_id, comp_name, cr in raw_resvs:
            configs = []
            reserved_instances = []
            try:
                full_cr = compute.get_compute_capacity_reservation(capacity_reservation_id=cr.id).data
                for cfg in (getattr(full_cr, "instance_reservation_configs", None) or []):
                    sc = getattr(cfg, "instance_shape_config", None)
                    configs.append({
                        "instance_shape": getattr(cfg, "instance_shape", "") or "-",
                        "reserved_count": getattr(cfg, "reserved_count", 0),
                        "used_count": getattr(cfg, "used_count", 0),
                        "fault_domain": getattr(cfg, "fault_domain", "") or "Any",
                        "ocpus": getattr(sc, "ocpus", None) if sc else None,
                        "memory_in_gbs": getattr(sc, "memory_in_gbs", None) if sc else None,
                    })
            except oci.exceptions.ServiceError:
                pass

            try:
                for cri in _safe_list_all(compute.list_compute_capacity_reservation_instances, capacity_reservation_id=cr.id):
                    reserved_instances.append({
                        "instance_name": instance_name_map.get(cri.id, "Instance"),
                        "shape": getattr(cri, "shape", "") or "-",
                        "fault_domain": getattr(cri, "fault_domain", "") or "-",
                        "availability_domain": getattr(cri, "availability_domain", "") or "-",
                    })
            except oci.exceptions.ServiceError:
                pass

            capacity_reservations.append({
                "id": cr.id,
                "display_name": cr.display_name or "Capacity Reservation",
                "availability_domain": getattr(cr, "availability_domain", "") or "-",
                "reserved_instance_count": getattr(cr, "reserved_instance_count", 0),
                "used_instance_count": getattr(cr, "used_instance_count", 0),
                "is_default_reservation": bool(getattr(cr, "is_default_reservation", False)),
                "configs": configs,
                "reserved_instances": reserved_instances,
                "lifecycle_state": cr.lifecycle_state,
                "time_created": _serialize_dt(cr.time_created),
                "compartment_id": comp_id,
                "compartment_name": comp_name,
                "region": region,
                "tenancy_id": t_id,
                "tenancy_name": t_name,
            })

    # Populate live CPU / Memory utilization for synced instances immediately
    try:
        m_map = collect_tenancy_instance_metrics(tenancy, instances)
        for inst in instances:
            met = m_map.get(inst.get("id"))
            if met:
                inst["cpu_percent"] = met.get("cpu_percent")
                inst["memory_percent"] = met.get("memory_percent")
                inst["metrics_updated_at"] = met.get("metrics_updated_at")
    except Exception:
        pass

    # Collect Reserved Public IPv4 Addresses across regions & compartments
    for region in regions:
        reg_vnet = oci.core.VirtualNetworkClient(build_oci_config(tenancy, region_override=region))
        for cid, cname in compartments.items():
            try:
                pips = _safe_list_all(reg_vnet.list_public_ips, scope="REGION", compartment_id=cid, lifetime="RESERVED")
            except Exception:
                pips = []
            for pip in pips:
                ent_type = getattr(pip, "assigned_entity_type", None) or ""
                ent_id = getattr(pip, "assigned_entity_id", None) or ""
                priv_ip_addr = ""
                priv_ip_name = ""
                if ent_type == "PRIVATE_IP" and ent_id:
                    try:
                        pr = reg_vnet.get_private_ip(private_ip_id=ent_id).data
                        priv_ip_addr = getattr(pr, "ip_address", "") or ""
                        priv_ip_name = getattr(pr, "display_name", "") or ""
                    except Exception:
                        pass
                reserved_public_ips.append({
                    "id": pip.id,
                    "display_name": getattr(pip, "display_name", "") or getattr(pip, "ip_address", "") or pip.id,
                    "ip_address": getattr(pip, "ip_address", "") or "-",
                    "lifetime": getattr(pip, "lifetime", "RESERVED") or "RESERVED",
                    "scope": getattr(pip, "scope", "REGION") or "REGION",
                    "lifecycle_state": getattr(pip, "lifecycle_state", "-") or "-",
                    "assigned_entity_type": ent_type or "Unassigned",
                    "assigned_entity_id": ent_id,
                    "assigned_private_ip": priv_ip_addr or "-",
                    "assigned_private_ip_name": priv_ip_name or "-",
                    "public_ip_pool_id": getattr(pip, "public_ip_pool_id", None) or "",
                    "freeform_tags": dict(getattr(pip, "freeform_tags", None) or {}),
                    "defined_tags": dict(getattr(pip, "defined_tags", None) or {}),
                    "time_created": _serialize_dt(getattr(pip, "time_created", None)),
                    "compartment_id": cid,
                    "compartment_name": cname,
                    "region": region,
                    "tenancy_id": t_id,
                    "tenancy_name": t_name,
                })

    return {
        "regions": regions,
        "compartments_count": len(compartments),
        "instances": instances,
        "maintenance_events": maintenance_events,
        "dedicated_hosts": dedicated_hosts,
        "instance_configs": instance_configs,
        "instance_pools": instance_pools,
        "autoscaling_configs": autoscaling_configs,
        "capacity_reservations": capacity_reservations,
        "custom_images": custom_images,
        "reserved_public_ips": reserved_public_ips,
    }


def collect_tenancy_instance_metrics(tenancy: dict, cached_instances: List[dict]) -> Dict[str, dict]:
    """
    Query OCI Monitoring (oci_computeagent: CpuUtilization, MemoryUtilization) and
    Compute lifecycle state for each cached instance belonging to this tenancy.
    Returns mapping: instance_ocid -> {cpu_percent, memory_percent, lifecycle_state, metrics_updated_at}.
    """
    t_id = tenancy.get("id")
    mine = [i for i in (cached_instances or []) if i.get("tenancy_id") == t_id and i.get("id")]
    if not mine:
        return {}

    now_dt = datetime.now(timezone.utc)
    start_dt = now_dt - timedelta(minutes=10)
    updated_iso = utc_now_iso()
    results: Dict[str, dict] = {}

    by_region: Dict[str, List[dict]] = {}
    for inst in mine:
        reg = inst.get("region") or tenancy.get("region")
        if reg:
            by_region.setdefault(reg, []).append(inst)

    for region, reg_insts in by_region.items():
        try:
            reg_config = build_oci_config(tenancy, region_override=region)
            compute = oci.core.ComputeClient(reg_config)
            mon = oci.monitoring.MonitoringClient(reg_config)
        except Exception:
            continue

        by_comp: Dict[str, List[dict]] = {}
        for inst in reg_insts:
            cid = inst.get("compartment_id")
            if cid:
                by_comp.setdefault(cid, []).append(inst)

        for comp_id, comp_insts in by_comp.items():
            # Refresh current lifecycle_state for instances in this compartment
            state_by_id: Dict[str, str] = {}
            try:
                for live_inst in _safe_list_all(compute.list_instances, compartment_id=comp_id):
                    state_by_id[live_inst.id] = live_inst.lifecycle_state
            except Exception:
                pass

            cpu_by_id: Dict[str, Optional[float]] = {}
            mem_by_id: Dict[str, Optional[float]] = {}
            disk_read_by_id: Dict[str, Optional[float]] = {}
            disk_write_by_id: Dict[str, Optional[float]] = {}
            disk_iops_r_by_id: Dict[str, Optional[float]] = {}
            disk_iops_w_by_id: Dict[str, Optional[float]] = {}
            net_in_by_id: Dict[str, Optional[float]] = {}
            net_out_by_id: Dict[str, Optional[float]] = {}
            load_by_id: Dict[str, Optional[float]] = {}

            for metric_name, target_map in [
                ("CpuUtilization", cpu_by_id),
                ("MemoryUtilization", mem_by_id),
                ("DiskBytesRead", disk_read_by_id),
                ("DiskBytesWritten", disk_write_by_id),
                ("DiskIopsRead", disk_iops_r_by_id),
                ("DiskIopsWritten", disk_iops_w_by_id),
                ("NetworksBytesIn", net_in_by_id),
                ("NetworksBytesOut", net_out_by_id),
                ("LoadAverage", load_by_id),
            ]:
                # Query per instance OCID (exact resourceId filter) cleanly; fast fallback
                for inst in comp_insts:
                    iid = inst["id"]
                    st = state_by_id.get(iid, inst.get("lifecycle_state", "UNKNOWN"))
                    if st != "RUNNING":
                        target_map[iid] = None
                        continue
                    try:
                        details = oci.monitoring.models.SummarizeMetricsDataDetails(
                            namespace="oci_computeagent",
                            query=f'{metric_name}[1m]{{resourceId = "{iid}"}}.mean()',
                            start_time=start_dt,
                            end_time=now_dt,
                            resolution="1m",
                        )
                        series = mon.summarize_metrics_data(
                            compartment_id=comp_id,
                            summarize_metrics_data_details=details,
                        ).data or []
                        val = None
                        for s in series:
                            pts = getattr(s, "aggregated_datapoints", None) or []
                            if pts:
                                raw_v = getattr(pts[-1], "value", None)
                                if raw_v is not None:
                                    val = round(float(raw_v), 2)
                                    break
                        target_map[iid] = val
                    except Exception:
                        target_map[iid] = None

            for inst in comp_insts:
                iid = inst["id"]
                st = state_by_id.get(iid, inst.get("lifecycle_state", "UNKNOWN"))
                results[iid] = {
                    "cpu_percent": round(cpu_by_id[iid], 1) if (st == "RUNNING" and cpu_by_id.get(iid) is not None) else None,
                    "memory_percent": round(mem_by_id[iid], 1) if (st == "RUNNING" and mem_by_id.get(iid) is not None) else None,
                    "monitoring_metrics": {
                        "cpu_percent": cpu_by_id.get(iid) if st == "RUNNING" else None,
                        "memory_percent": mem_by_id.get(iid) if st == "RUNNING" else None,
                        "disk_bytes_read": disk_read_by_id.get(iid) if st == "RUNNING" else None,
                        "disk_bytes_written": disk_write_by_id.get(iid) if st == "RUNNING" else None,
                        "disk_iops_read": disk_iops_r_by_id.get(iid) if st == "RUNNING" else None,
                        "disk_iops_written": disk_iops_w_by_id.get(iid) if st == "RUNNING" else None,
                        "networks_bytes_in": net_in_by_id.get(iid) if st == "RUNNING" else None,
                        "networks_bytes_out": net_out_by_id.get(iid) if st == "RUNNING" else None,
                        "load_average": load_by_id.get(iid) if st == "RUNNING" else None,
                    },
                    "lifecycle_state": st,
                    "metrics_updated_at": updated_iso,
                }

    return results


def _dedupe_by_id(items: List[dict]) -> List[dict]:
    seen = set()
    out = []
    for item in items:
        key = item.get("id") or f"{item.get('region')}::{item.get('compartment_id')}::{item.get('display_name')}"
        if key in seen:
            continue
        seen.add(key)
        out.append(item)
    return out


def sync_tenancy_storage(tenancy: dict) -> Dict[str, Any]:
    """
    Collect live OCI Block Storage, File Storage, and Object & Archive Storage resources
    for one enabled tenancy across all subscribed regions and compartments.
    """
    base_config = build_oci_config(tenancy)
    oci.config.validate_config(base_config)

    identity_client = oci.identity.IdentityClient(base_config)
    compartments = _list_compartments(identity_client, tenancy)
    regions = _list_subscribed_regions(identity_client, tenancy)

    block_volumes: List[dict] = []
    block_volume_backups: List[dict] = []
    block_volume_replicas: List[dict] = []
    boot_volumes: List[dict] = []
    boot_volume_backups: List[dict] = []
    boot_volume_replicas: List[dict] = []
    volume_groups: List[dict] = []
    volume_group_backups: List[dict] = []
    volume_group_replicas: List[dict] = []
    backup_policies: List[dict] = []

    file_systems: List[dict] = []
    mount_targets: List[dict] = []
    outbound_connectors: List[dict] = []
    snapshot_policies: List[dict] = []

    buckets: List[dict] = []
    private_endpoints: List[dict] = []

    t_id = tenancy["id"]
    t_name = tenancy["tenancy_name"]

    for region in regions:
        reg_config = build_oci_config(tenancy, region_override=region)
        reg_identity = oci.identity.IdentityClient(reg_config)
        bs = oci.core.BlockstorageClient(reg_config)
        fs = oci.file_storage.FileStorageClient(reg_config)
        obj_client = oci.object_storage.ObjectStorageClient(reg_config)
        mon_storage = oci.monitoring.MonitoringClient(reg_config)
        compute = oci.core.ComputeClient(reg_config)
        vnet = oci.core.VirtualNetworkClient(reg_config)

        # Availability Domains in this region
        ad_names: List[str] = []
        try:
            ads = reg_identity.list_availability_domains(compartment_id=tenancy["tenancy_ocid"]).data
            ad_names = [ad.name for ad in ads if getattr(ad, "name", None)]
        except oci.exceptions.ServiceError:
            pass

        # Pre-resolve names for friendly cross-references
        subnet_name_map: Dict[str, str] = {}
        nsg_name_map: Dict[str, str] = {}
        instance_name_map: Dict[str, str] = {}
        vol_attached_to: Dict[str, str] = {}
        boot_attached_to: Dict[str, str] = {}
        vol_name_map: Dict[str, str] = {}
        boot_name_map: Dict[str, str] = {}
        vg_name_map: Dict[str, str] = {}
        fs_name_map: Dict[str, str] = {}

        for comp_id in compartments:
            try:
                for sub in _safe_list_all(vnet.list_subnets, compartment_id=comp_id):
                    subnet_name_map[sub.id] = sub.display_name or "Subnet"
            except oci.exceptions.ServiceError:
                pass
            try:
                for nsg in _safe_list_all(vnet.list_network_security_groups, compartment_id=comp_id):
                    nsg_name_map[nsg.id] = nsg.display_name or "NSG"
            except oci.exceptions.ServiceError:
                pass
            try:
                for inst in _safe_list_all(compute.list_instances, compartment_id=comp_id):
                    instance_name_map[inst.id] = inst.display_name or "Instance"
            except oci.exceptions.ServiceError:
                pass
            try:
                for va in _safe_list_all(compute.list_volume_attachments, compartment_id=comp_id):
                    if va.lifecycle_state != "DETACHED":
                        vol_attached_to[va.volume_id] = instance_name_map.get(va.instance_id, "Instance")
            except oci.exceptions.ServiceError:
                pass
            for ad in ad_names:
                try:
                    for bva in _safe_list_all(compute.list_boot_volume_attachments, availability_domain=ad, compartment_id=comp_id):
                        if bva.lifecycle_state != "DETACHED":
                            boot_attached_to[bva.boot_volume_id] = instance_name_map.get(bva.instance_id, "Instance")
                except oci.exceptions.ServiceError:
                    pass

        # Oracle-defined Backup Policies (tenancy/global)
        try:
            for pol in _safe_list_all(bs.list_volume_backup_policies):
                schedules = []
                for sc in (getattr(pol, "schedules", None) or []):
                    schedules.append({
                        "backup_type": getattr(sc, "backup_type", "") or "-",
                        "period": getattr(sc, "period", "") or "-",
                        "retention_seconds": getattr(sc, "retention_seconds", None),
                        "hour_of_day": getattr(sc, "hour_of_day", None),
                        "day_of_week": getattr(sc, "day_of_week", "") or "",
                        "time_zone": getattr(sc, "time_zone", "") or "UTC",
                    })
                backup_policies.append({
                    "id": pol.id,
                    "display_name": pol.display_name or "Backup Policy",
                    "policy_scope": "Oracle Defined",
                    "destination_region": getattr(pol, "destination_region", "") or "-",
                    "schedules": schedules,
                    "time_created": _serialize_dt(getattr(pol, "time_created", None)),
                    "compartment_id": tenancy["tenancy_ocid"],
                    "compartment_name": "Oracle Defined",
                    "region": region,
                    "tenancy_id": t_id,
                    "tenancy_name": t_name,
                })
        except oci.exceptions.ServiceError:
            pass

        # Object Storage namespace
        os_namespace = ""
        try:
            os_namespace = obj_client.get_namespace(compartment_id=tenancy["tenancy_ocid"]).data or ""
        except oci.exceptions.ServiceError:
            pass

        for comp_id, comp_name in compartments.items():
            # 1. Block Volumes
            try:
                for vol in _safe_list_all(bs.list_volumes, compartment_id=comp_id):
                    if vol.lifecycle_state == "TERMINATED":
                        continue
                    vol_name_map[vol.id] = vol.display_name or "Block Volume"
                    block_volumes.append({
                        "id": vol.id,
                        "display_name": vol.display_name or "Block Volume",
                        "size_in_gbs": getattr(vol, "size_in_gbs", None),
                        "vpus_per_gb": getattr(vol, "vpus_per_gb", None),
                        "is_auto_tune_enabled": bool(getattr(vol, "is_auto_tune_enabled", False)),
                        "auto_tuned_vpus_per_gb": getattr(vol, "auto_tuned_vpus_per_gb", None),
                        "is_hydrated": bool(getattr(vol, "is_hydrated", True)),
                        "attached_instance": vol_attached_to.get(vol.id, "Unattached"),
                        "availability_domain": getattr(vol, "availability_domain", "") or "-",
                        "replicas_count": len(getattr(vol, "block_volume_replicas", None) or []),
                        "lifecycle_state": vol.lifecycle_state,
                        "time_created": _serialize_dt(vol.time_created),
                        "compartment_id": comp_id,
                        "compartment_name": comp_name,
                        "region": region,
                        "tenancy_id": t_id,
                        "tenancy_name": t_name,
                    })
            except oci.exceptions.ServiceError:
                pass

            # 2. Boot Volumes (per AD)
            for ad in ad_names:
                try:
                    for bv in _safe_list_all(bs.list_boot_volumes, availability_domain=ad, compartment_id=comp_id):
                        if bv.lifecycle_state == "TERMINATED":
                            continue
                        boot_name_map[bv.id] = bv.display_name or "Boot Volume"
                        boot_volumes.append({
                            "id": bv.id,
                            "display_name": bv.display_name or "Boot Volume",
                            "size_in_gbs": getattr(bv, "size_in_gbs", None),
                            "vpus_per_gb": getattr(bv, "vpus_per_gb", None),
                            "is_auto_tune_enabled": bool(getattr(bv, "is_auto_tune_enabled", False)),
                            "attached_instance": boot_attached_to.get(bv.id) or vol_attached_to.get(bv.id, "Unattached"),
                            "availability_domain": getattr(bv, "availability_domain", "") or ad,
                            "replicas_count": len(getattr(bv, "boot_volume_replicas", None) or []),
                            "lifecycle_state": bv.lifecycle_state,
                            "time_created": _serialize_dt(bv.time_created),
                            "compartment_id": comp_id,
                            "compartment_name": comp_name,
                            "region": region,
                            "tenancy_id": t_id,
                            "tenancy_name": t_name,
                        })
                except oci.exceptions.ServiceError:
                    pass

            # 3. Volume Groups
            try:
                for vg in _safe_list_all(bs.list_volume_groups, compartment_id=comp_id):
                    if vg.lifecycle_state == "TERMINATED":
                        continue
                    vg_name_map[vg.id] = vg.display_name or "Volume Group"
                    v_ids = list(getattr(vg, "volume_ids", None) or [])
                    member_names = [vol_name_map.get(vid) or boot_name_map.get(vid) or "Volume" for vid in v_ids]
                    volume_groups.append({
                        "id": vg.id,
                        "display_name": vg.display_name or "Volume Group",
                        "size_in_gbs": getattr(vg, "size_in_gbs", None),
                        "availability_domain": getattr(vg, "availability_domain", "") or "-",
                        "volume_count": len(v_ids),
                        "member_names": member_names,
                        "is_hydrated": bool(getattr(vg, "is_hydrated", True)),
                        "lifecycle_state": vg.lifecycle_state,
                        "time_created": _serialize_dt(vg.time_created),
                        "compartment_id": comp_id,
                        "compartment_name": comp_name,
                        "region": region,
                        "tenancy_id": t_id,
                        "tenancy_name": t_name,
                    })
            except oci.exceptions.ServiceError:
                pass

            # 4. Block Volume Backups
            try:
                for b in _safe_list_all(bs.list_volume_backups, compartment_id=comp_id):
                    if b.lifecycle_state == "TERMINATED":
                        continue
                    block_volume_backups.append({
                        "id": b.id,
                        "display_name": b.display_name or "Volume Backup",
                        "source_volume_name": vol_name_map.get(getattr(b, "volume_id", ""), "Volume"),
                        "type": getattr(b, "type", "") or "-",
                        "source_type": getattr(b, "source_type", "") or "-",
                        "size_in_gbs": getattr(b, "size_in_gbs", None),
                        "unique_size_in_gbs": getattr(b, "unique_size_in_gbs", None),
                        "expiration_time": _serialize_dt(getattr(b, "expiration_time", None)),
                        "lifecycle_state": b.lifecycle_state,
                        "time_created": _serialize_dt(b.time_created),
                        "compartment_id": comp_id,
                        "compartment_name": comp_name,
                        "region": region,
                        "tenancy_id": t_id,
                        "tenancy_name": t_name,
                    })
            except oci.exceptions.ServiceError:
                pass

            # 5. Boot Volume Backups
            try:
                for b in _safe_list_all(bs.list_boot_volume_backups, compartment_id=comp_id):
                    if b.lifecycle_state == "TERMINATED":
                        continue
                    boot_volume_backups.append({
                        "id": b.id,
                        "display_name": b.display_name or "Boot Volume Backup",
                        "source_volume_name": boot_name_map.get(getattr(b, "boot_volume_id", ""), "Boot Volume"),
                        "type": getattr(b, "type", "") or "-",
                        "source_type": getattr(b, "source_type", "") or "-",
                        "size_in_gbs": getattr(b, "size_in_gbs", None),
                        "unique_size_in_gbs": getattr(b, "unique_size_in_gbs", None),
                        "expiration_time": _serialize_dt(getattr(b, "expiration_time", None)),
                        "lifecycle_state": b.lifecycle_state,
                        "time_created": _serialize_dt(b.time_created),
                        "compartment_id": comp_id,
                        "compartment_name": comp_name,
                        "region": region,
                        "tenancy_id": t_id,
                        "tenancy_name": t_name,
                    })
            except oci.exceptions.ServiceError:
                pass

            # 6. Volume Group Backups
            try:
                for b in _safe_list_all(bs.list_volume_group_backups, compartment_id=comp_id):
                    if b.lifecycle_state == "TERMINATED":
                        continue
                    volume_group_backups.append({
                        "id": b.id,
                        "display_name": b.display_name or "Volume Group Backup",
                        "source_group_name": vg_name_map.get(getattr(b, "volume_group_id", ""), "Volume Group"),
                        "type": getattr(b, "type", "") or "-",
                        "source_type": getattr(b, "source_type", "") or "-",
                        "size_in_gbs": getattr(b, "size_in_gbs", None),
                        "unique_size_in_gbs": getattr(b, "unique_size_in_gbs", None),
                        "lifecycle_state": b.lifecycle_state,
                        "time_created": _serialize_dt(b.time_created),
                        "compartment_id": comp_id,
                        "compartment_name": comp_name,
                        "region": region,
                        "tenancy_id": t_id,
                        "tenancy_name": t_name,
                    })
            except oci.exceptions.ServiceError:
                pass

            # 7. Replicas (Block, Boot, Volume Group per AD)
            for ad in ad_names:
                try:
                    for r in _safe_list_all(bs.list_block_volume_replicas, availability_domain=ad, compartment_id=comp_id):
                        block_volume_replicas.append({
                            "id": r.id,
                            "display_name": r.display_name or "Block Volume Replica",
                            "source_volume_name": vol_name_map.get(getattr(r, "block_volume_id", ""), "Block Volume"),
                            "size_in_gbs": getattr(r, "size_in_gbs", None),
                            "total_data_transferred_in_gbs": getattr(r, "total_data_transferred_in_gbs", None),
                            "time_last_synced": _serialize_dt(getattr(r, "time_last_synced", None)),
                            "availability_domain": getattr(r, "availability_domain", "") or ad,
                            "lifecycle_state": r.lifecycle_state,
                            "compartment_id": comp_id,
                            "compartment_name": comp_name,
                            "region": region,
                            "tenancy_id": t_id,
                            "tenancy_name": t_name,
                        })
                except oci.exceptions.ServiceError:
                    pass
                try:
                    for r in _safe_list_all(bs.list_boot_volume_replicas, availability_domain=ad, compartment_id=comp_id):
                        boot_volume_replicas.append({
                            "id": r.id,
                            "display_name": r.display_name or "Boot Volume Replica",
                            "source_volume_name": boot_name_map.get(getattr(r, "boot_volume_id", ""), "Boot Volume"),
                            "size_in_gbs": getattr(r, "size_in_gbs", None),
                            "total_data_transferred_in_gbs": getattr(r, "total_data_transferred_in_gbs", None),
                            "time_last_synced": _serialize_dt(getattr(r, "time_last_synced", None)),
                            "availability_domain": getattr(r, "availability_domain", "") or ad,
                            "lifecycle_state": r.lifecycle_state,
                            "compartment_id": comp_id,
                            "compartment_name": comp_name,
                            "region": region,
                            "tenancy_id": t_id,
                            "tenancy_name": t_name,
                        })
                except oci.exceptions.ServiceError:
                    pass
                try:
                    for r in _safe_list_all(bs.list_volume_group_replicas, availability_domain=ad, compartment_id=comp_id):
                        volume_group_replicas.append({
                            "id": r.id,
                            "display_name": r.display_name or "Volume Group Replica",
                            "source_group_name": vg_name_map.get(getattr(r, "volume_group_id", ""), "Volume Group"),
                            "size_in_gbs": getattr(r, "size_in_gbs", None),
                            "member_count": len(getattr(r, "member_replicas", None) or []),
                            "time_last_synced": _serialize_dt(getattr(r, "time_last_synced", None)),
                            "availability_domain": getattr(r, "availability_domain", "") or ad,
                            "lifecycle_state": r.lifecycle_state,
                            "compartment_id": comp_id,
                            "compartment_name": comp_name,
                            "region": region,
                            "tenancy_id": t_id,
                            "tenancy_name": t_name,
                        })
                except oci.exceptions.ServiceError:
                    pass

            # 8. Custom User-Defined Backup Policies
            try:
                for pol in _safe_list_all(bs.list_volume_backup_policies, compartment_id=comp_id):
                    schedules = []
                    for sc in (getattr(pol, "schedules", None) or []):
                        schedules.append({
                            "backup_type": getattr(sc, "backup_type", "") or "-",
                            "period": getattr(sc, "period", "") or "-",
                            "retention_seconds": getattr(sc, "retention_seconds", None),
                            "hour_of_day": getattr(sc, "hour_of_day", None),
                            "day_of_week": getattr(sc, "day_of_week", "") or "",
                            "time_zone": getattr(sc, "time_zone", "") or "UTC",
                        })
                    backup_policies.append({
                        "id": pol.id,
                        "display_name": pol.display_name or "Backup Policy",
                        "policy_scope": "User Defined",
                        "destination_region": getattr(pol, "destination_region", "") or "-",
                        "schedules": schedules,
                        "time_created": _serialize_dt(getattr(pol, "time_created", None)),
                        "compartment_id": comp_id,
                        "compartment_name": comp_name,
                        "region": region,
                        "tenancy_id": t_id,
                        "tenancy_name": t_name,
                    })
            except oci.exceptions.ServiceError:
                pass

            # 9. File Storage (per AD)
            for ad in ad_names:
                # File Systems
                try:
                    for item in _safe_list_all(fs.list_file_systems, compartment_id=comp_id, availability_domain=ad):
                        if item.lifecycle_state == "DELETED":
                            continue
                        fs_name_map[item.id] = item.display_name or "File System"
                        m_bytes = getattr(item, "metered_bytes", 0) or 0
                        file_systems.append({
                            "id": item.id,
                            "display_name": item.display_name or "File System",
                            "availability_domain": getattr(item, "availability_domain", "") or ad,
                            "metered_bytes": m_bytes,
                            "metered_gb": round(m_bytes / (1024 ** 3), 3),
                            "is_clone_parent": bool(getattr(item, "is_clone_parent", False)),
                            "is_hydrated": bool(getattr(item, "is_hydrated", True)),
                            "quota_enforcement_state": getattr(item, "quota_enforcement_state", "") or "-",
                            "lifecycle_state": item.lifecycle_state,
                            "time_created": _serialize_dt(item.time_created),
                            "compartment_id": comp_id,
                            "compartment_name": comp_name,
                            "region": region,
                            "tenancy_id": t_id,
                            "tenancy_name": t_name,
                        })
                except oci.exceptions.ServiceError:
                    pass

                # Mount Targets (+ Exports)
                try:
                    for mt in _safe_list_all(fs.list_mount_targets, compartment_id=comp_id, availability_domain=ad):
                        if mt.lifecycle_state == "DELETED":
                            continue
                        private_ips = []
                        for pip_id in (getattr(mt, "private_ip_ids", None) or []):
                            try:
                                pip_obj = vnet.get_private_ip(private_ip_id=pip_id).data
                                if getattr(pip_obj, "ip_address", None):
                                    private_ips.append(pip_obj.ip_address)
                            except oci.exceptions.ServiceError:
                                pass
                        exports_list = []
                        if getattr(mt, "export_set_id", None):
                            try:
                                for ex in _safe_list_all(fs.list_exports, export_set_id=mt.export_set_id):
                                    exports_list.append({
                                        "path": getattr(ex, "path", "") or "-",
                                        "file_system_name": fs_name_map.get(getattr(ex, "file_system_id", ""), "File System"),
                                        "lifecycle_state": ex.lifecycle_state,
                                    })
                            except oci.exceptions.ServiceError:
                                pass
                        mount_targets.append({
                            "id": mt.id,
                            "display_name": mt.display_name or "Mount Target",
                            "availability_domain": getattr(mt, "availability_domain", "") or ad,
                            "subnet_name": subnet_name_map.get(getattr(mt, "subnet_id", ""), "-"),
                            "private_ips": private_ips,
                            "nsg_names": [nsg_name_map.get(nid, "NSG") for nid in (getattr(mt, "nsg_ids", None) or [])],
                            "observed_throughput": getattr(mt, "observed_throughput", None),
                            "requested_throughput": getattr(mt, "requested_throughput", None),
                            "exports": exports_list,
                            "lifecycle_state": mt.lifecycle_state,
                            "time_created": _serialize_dt(mt.time_created),
                            "compartment_id": comp_id,
                            "compartment_name": comp_name,
                            "region": region,
                            "tenancy_id": t_id,
                            "tenancy_name": t_name,
                        })
                except oci.exceptions.ServiceError:
                    pass

                # Outbound Connectors
                try:
                    for oc in _safe_list_all(fs.list_outbound_connectors, compartment_id=comp_id, availability_domain=ad):
                        if oc.lifecycle_state == "DELETED":
                            continue
                        outbound_connectors.append({
                            "id": oc.id,
                            "display_name": oc.display_name or "Outbound Connector",
                            "connector_type": getattr(oc, "connector_type", "") or "-",
                            "availability_domain": getattr(oc, "availability_domain", "") or ad,
                            "lifecycle_state": oc.lifecycle_state,
                            "time_created": _serialize_dt(oc.time_created),
                            "compartment_id": comp_id,
                            "compartment_name": comp_name,
                            "region": region,
                            "tenancy_id": t_id,
                            "tenancy_name": t_name,
                        })
                except oci.exceptions.ServiceError:
                    pass

                # Snapshot Policies
                try:
                    for sp in _safe_list_all(fs.list_filesystem_snapshot_policies, compartment_id=comp_id, availability_domain=ad):
                        if sp.lifecycle_state == "DELETED":
                            continue
                        schedules = []
                        try:
                            full_sp = fs.get_filesystem_snapshot_policy(filesystem_snapshot_policy_id=sp.id).data
                            for sc in (getattr(full_sp, "schedules", None) or []):
                                schedules.append({
                                    "period": getattr(sc, "period", "") or "-",
                                    "time_zone": getattr(sc, "time_zone", "") or "UTC",
                                    "retention_duration_in_seconds": getattr(sc, "retention_duration_in_seconds", None),
                                })
                        except oci.exceptions.ServiceError:
                            pass
                        snapshot_policies.append({
                            "id": sp.id,
                            "display_name": sp.display_name or "Snapshot Policy",
                            "policy_prefix": getattr(sp, "policy_prefix", "") or "-",
                            "availability_domain": getattr(sp, "availability_domain", "") or ad,
                            "schedules": schedules,
                            "lifecycle_state": sp.lifecycle_state,
                            "time_created": _serialize_dt(sp.time_created),
                            "compartment_id": comp_id,
                            "compartment_name": comp_name,
                            "region": region,
                            "tenancy_id": t_id,
                            "tenancy_name": t_name,
                        })
                except oci.exceptions.ServiceError:
                    pass

            # 10. Object Storage & Archive Storage
            if os_namespace:
                # Buckets (Standard & Archive tiers)
                try:
                    now_os = datetime.now(timezone.utc)
                    start_os = now_os - timedelta(hours=1)
                    start_os_cap = now_os - timedelta(hours=24)
                    for bsum in _safe_list_all(obj_client.list_buckets, namespace_name=os_namespace, compartment_id=comp_id):
                        storage_tier = "Standard"
                        public_access = "NoPublicAccess"
                        versioning = "Disabled"
                        auto_tiering = "Disabled"
                        approx_count = None
                        approx_size = None
                        repl_enabled = False
                        is_ro = False
                        obj_events = False
                        bucket_ocid = ""
                        etag = ""
                        created_by = ""
                        kms_key_id = ""
                        is_bucket_key_enabled = False
                        bucket_scope = ""
                        bucket_metadata: Dict[str, str] = {}
                        time_created = _serialize_dt(getattr(bsum, "time_created", None))
                        freeform_tags: Dict[str, str] = getattr(bsum, "freeform_tags", None) or {}
                        defined_tags: Dict[str, dict] = getattr(bsum, "defined_tags", None) or {}
                        try:
                            full_b = obj_client.get_bucket(
                                namespace_name=os_namespace,
                                bucket_name=bsum.name,
                                fields=["approximateCount", "approximateSize", "autoTiering"],
                            ).data
                            bucket_ocid = getattr(full_b, "id", "") or ""
                            etag = getattr(full_b, "etag", "") or ""
                            created_by = getattr(full_b, "created_by", "") or ""
                            kms_key_id = getattr(full_b, "kms_key_id", "") or ""
                            is_bucket_key_enabled = bool(getattr(full_b, "is_bucket_key_enabled", False))
                            bucket_scope = getattr(full_b, "bucket_scope", "") or ""
                            bucket_metadata = getattr(full_b, "metadata", None) or {}
                            if getattr(full_b, "time_created", None):
                                time_created = _serialize_dt(full_b.time_created)
                            storage_tier = getattr(full_b, "storage_tier", "") or "Standard"
                            public_access = getattr(full_b, "public_access_type", "") or "NoPublicAccess"
                            versioning = getattr(full_b, "versioning", "") or "Disabled"
                            auto_tiering = getattr(full_b, "auto_tiering", "") or "Disabled"
                            approx_count = getattr(full_b, "approximate_count", None)
                            approx_size = getattr(full_b, "approximate_size", None)
                            repl_enabled = bool(getattr(full_b, "replication_enabled", False))
                            is_ro = bool(getattr(full_b, "is_read_only", False))
                            obj_events = bool(getattr(full_b, "object_events_enabled", False))
                            freeform_tags = getattr(full_b, "freeform_tags", None) or freeform_tags
                            defined_tags = getattr(full_b, "defined_tags", None) or defined_tags
                        except oci.exceptions.ServiceError:
                            pass

                        # Objects (up to 500 objects for fast, accurate live inspection)
                        bucket_objects: List[dict] = []
                        try:
                            lo_resp = obj_client.list_objects(
                                namespace_name=os_namespace,
                                bucket_name=bsum.name,
                                limit=500,
                                fields="name,size,storageTier,timeCreated,timeModified,etag,md5,archivalState",
                            ).data
                            for obj in (getattr(lo_resp, "objects", None) or []):
                                bucket_objects.append({
                                    "name": getattr(obj, "name", "") or "",
                                    "size": getattr(obj, "size", None),
                                    "tier": getattr(obj, "storage_tier", "") or "Standard",
                                    "archival_state": getattr(obj, "archival_state", "") or "-",
                                    "time_created": _serialize_dt(getattr(obj, "time_created", None)),
                                    "time_modified": _serialize_dt(getattr(obj, "time_modified", None)),
                                    "etag": getattr(obj, "etag", "") or "",
                                    "md5": getattr(obj, "md5", "") or "",
                                })
                        except oci.exceptions.ServiceError:
                            pass

                        # Lifecycle Policy Rules (404 when none configured)
                        lifecycle_rules: List[dict] = []
                        try:
                            lp = obj_client.get_object_lifecycle_policy(
                                namespace_name=os_namespace,
                                bucket_name=bsum.name,
                            ).data
                            for rule in (getattr(lp, "items", None) or []):
                                lifecycle_rules.append({
                                    "name": getattr(rule, "name", "") or "-",
                                    "action": getattr(rule, "action", "") or "-",
                                    "target": getattr(rule, "target", "") or "objects",
                                    "time_amount": getattr(rule, "time_amount", None),
                                    "time_unit": getattr(rule, "time_unit", "") or "",
                                    "is_enabled": bool(getattr(rule, "is_enabled", True)),
                                    "inclusion_prefixes": list(getattr(getattr(rule, "object_name_filter", None), "inclusion_prefixes", None) or []),
                                    "exclusion_prefixes": list(getattr(getattr(rule, "object_name_filter", None), "exclusion_prefixes", None) or []),
                                })
                        except oci.exceptions.ServiceError as e:
                            if getattr(e, "status", None) != 404:
                                pass

                        # Replication Policies
                        replication_policies: List[dict] = []
                        try:
                            for rp in _safe_list_all(
                                obj_client.list_replication_policies,
                                namespace_name=os_namespace,
                                bucket_name=bsum.name,
                            ):
                                replication_policies.append({
                                    "id": getattr(rp, "id", "") or "",
                                    "name": getattr(rp, "name", "") or "-",
                                    "destination_region": getattr(rp, "destination_region_name", "") or "-",
                                    "destination_bucket": getattr(rp, "destination_bucket_name", "") or "-",
                                    "status": getattr(rp, "status", "") or "-",
                                    "status_message": getattr(rp, "status_message", "") or "",
                                    "time_created": _serialize_dt(getattr(rp, "time_created", None)),
                                    "time_last_sync": _serialize_dt(getattr(rp, "time_last_sync", None)),
                                })
                        except oci.exceptions.ServiceError:
                            pass

                        # Pre-Authenticated Requests (PARs)
                        par_list: List[dict] = []
                        try:
                            for par in _safe_list_all(
                                obj_client.list_preauthenticated_requests,
                                namespace_name=os_namespace,
                                bucket_name=bsum.name,
                            ):
                                par_list.append({
                                    "id": getattr(par, "id", "") or "",
                                    "name": getattr(par, "name", "") or "-",
                                    "access_type": getattr(par, "access_type", "") or "-",
                                    "object_name": getattr(par, "object_name", "") or "(Bucket-level)",
                                    "bucket_listing_action": getattr(par, "bucket_listing_action", "") or "-",
                                    "time_created": _serialize_dt(getattr(par, "time_created", None)),
                                    "time_expires": _serialize_dt(getattr(par, "time_expires", None)),
                                })
                        except oci.exceptions.ServiceError:
                            pass

                        # Retention Rules (WORM / Time-Bound Locks)
                        retention_rules: List[dict] = []
                        try:
                            rr_resp = obj_client.list_retention_rules(
                                namespace_name=os_namespace,
                                bucket_name=bsum.name,
                            ).data
                            for rr in (getattr(rr_resp, "items", None) or []):
                                dur = getattr(rr, "duration", None)
                                retention_rules.append({
                                    "id": getattr(rr, "id", "") or "",
                                    "display_name": getattr(rr, "display_name", "") or "-",
                                    "time_amount": getattr(dur, "time_amount", None) if dur else None,
                                    "time_unit": getattr(dur, "time_unit", "") if dur else "",
                                    "time_rule_locked": _serialize_dt(getattr(rr, "time_rule_locked", None)),
                                    "time_created": _serialize_dt(getattr(rr, "time_created", None)),
                                    "time_modified": _serialize_dt(getattr(rr, "time_modified", None)),
                                })
                        except oci.exceptions.ServiceError:
                            pass

                        # Real OCI Object Storage Metrics (oci_objectstorage namespace)
                        bucket_metrics: Dict[str, Optional[float]] = {
                            "stored_bytes": None,
                            "object_count": None,
                            "all_requests": None,
                            "get_requests": None,
                            "put_requests": None,
                            "list_requests": None,
                            "client_errors": None,
                            "server_errors": None,
                        }
                        for m_name, m_agg, m_key in [
                            ("StoredBytes", "mean()", "stored_bytes"),
                            ("ObjectCount", "mean()", "object_count"),
                            ("AllRequests", "sum()", "all_requests"),
                            ("GetRequests", "sum()", "get_requests"),
                            ("PutRequests", "sum()", "put_requests"),
                            ("ListRequests", "sum()", "list_requests"),
                            ("ClientErrors", "sum()", "client_errors"),
                            ("ServerErrors", "sum()", "server_errors"),
                        ]:
                            try:
                                is_cap = m_name in ("StoredBytes", "ObjectCount")
                                m_details = oci.monitoring.models.SummarizeMetricsDataDetails(
                                    namespace="oci_objectstorage",
                                    query=f'{m_name}[1m]{{resourceDisplayName = "{bsum.name}"}}.{m_agg}',
                                    start_time=start_os_cap if is_cap else start_os,
                                    end_time=now_os,
                                    resolution="1h" if is_cap else "5m",
                                )
                                m_series = mon_storage.summarize_metrics_data(
                                    compartment_id=comp_id,
                                    summarize_metrics_data_details=m_details,
                                ).data or []
                                m_val = None
                                for s in m_series:
                                    pts = getattr(s, "aggregated_datapoints", None) or []
                                    if pts:
                                        if m_agg == "sum()":
                                            vals = [float(p.value) for p in pts if getattr(p, "value", None) is not None]
                                            if vals:
                                                m_val = round(sum(vals), 2)
                                                break
                                        else:
                                            raw_v = getattr(pts[-1], "value", None)
                                            if raw_v is not None:
                                                m_val = round(float(raw_v), 2)
                                                break
                                bucket_metrics[m_key] = m_val
                            except Exception:
                                pass

                        buckets.append({
                            "id": f"{region}::{os_namespace}::{bsum.name}",
                            "ocid": bucket_ocid,
                            "display_name": bsum.name,
                            "namespace": os_namespace,
                            "etag": etag,
                            "created_by": created_by,
                            "kms_key_id": kms_key_id,
                            "is_bucket_key_enabled": is_bucket_key_enabled,
                            "bucket_scope": bucket_scope,
                            "metadata": bucket_metadata,
                            "storage_tier": storage_tier,
                            "public_access_type": public_access,
                            "versioning": versioning,
                            "auto_tiering": auto_tiering,
                            "approximate_count": approx_count,
                            "approximate_size": approx_size,
                            "replication_enabled": repl_enabled,
                            "is_read_only": is_ro,
                            "object_events_enabled": obj_events,
                            "time_created": time_created,
                            "objects": bucket_objects,
                            "lifecycle_rules": lifecycle_rules,
                            "replication_policies": replication_policies,
                            "preauthenticated_requests": par_list,
                            "retention_rules": retention_rules,
                            "metrics": bucket_metrics,
                            "freeform_tags": freeform_tags,
                            "defined_tags": defined_tags,
                            "compartment_id": comp_id,
                            "compartment_name": comp_name,
                            "region": region,
                            "tenancy_id": t_id,
                            "tenancy_name": t_name,
                        })
                except oci.exceptions.ServiceError:
                    pass

                # Private Endpoints
                try:
                    for pe_sum in _safe_list_all(obj_client.list_private_endpoints, namespace_name=os_namespace, compartment_id=comp_id):
                        subnet_name = "-"
                        pe_ip = "-"
                        nsg_names: List[str] = []
                        targets = []
                        try:
                            full_pe = obj_client.get_private_endpoint(namespace_name=os_namespace, pe_name=pe_sum.name).data
                            subnet_name = subnet_name_map.get(getattr(full_pe, "subnet_id", ""), "-")
                            pe_ip = getattr(full_pe, "private_endpoint_ip", "") or "-"
                            nsg_names = [nsg_name_map.get(nid, "NSG") for nid in (getattr(full_pe, "nsg_ids", None) or [])]
                            for tgt in (getattr(full_pe, "access_targets", None) or []):
                                targets.append(
                                    f"{getattr(tgt, 'namespace', '*')}/{getattr(tgt, 'bucket', '*')}"
                                )
                        except oci.exceptions.ServiceError:
                            pass

                        fqdns_obj = getattr(pe_sum, "fqdns", None)
                        fqdn_prefix = ""
                        if fqdns_obj and getattr(fqdns_obj, "prefix_fqdns", None):
                            fqdn_prefix = getattr(fqdns_obj.prefix_fqdns, "object_storage_api_fqdn", "") or ""

                        private_endpoints.append({
                            "id": f"{region}::{os_namespace}::{pe_sum.name}",
                            "display_name": pe_sum.name,
                            "namespace": os_namespace,
                            "prefix": getattr(pe_sum, "prefix", "") or "-",
                            "subnet_name": subnet_name,
                            "private_endpoint_ip": pe_ip,
                            "nsg_names": nsg_names,
                            "access_targets": targets,
                            "fqdn": fqdn_prefix,
                            "lifecycle_state": getattr(pe_sum, "lifecycle_state", "") or "-",
                            "time_created": _serialize_dt(getattr(pe_sum, "time_created", None)),
                            "compartment_id": comp_id,
                            "compartment_name": comp_name,
                            "region": region,
                            "tenancy_id": t_id,
                            "tenancy_name": t_name,
                        })
                except oci.exceptions.ServiceError:
                    pass

    return {
        "regions": regions,
        "compartments_count": len(compartments),
        "block_volumes": _dedupe_by_id(block_volumes),
        "block_volume_backups": _dedupe_by_id(block_volume_backups),
        "block_volume_replicas": _dedupe_by_id(block_volume_replicas),
        "boot_volumes": _dedupe_by_id(boot_volumes),
        "boot_volume_backups": _dedupe_by_id(boot_volume_backups),
        "boot_volume_replicas": _dedupe_by_id(boot_volume_replicas),
        "volume_groups": _dedupe_by_id(volume_groups),
        "volume_group_backups": _dedupe_by_id(volume_group_backups),
        "volume_group_replicas": _dedupe_by_id(volume_group_replicas),
        "backup_policies": _dedupe_by_id(backup_policies),
        "file_systems": _dedupe_by_id(file_systems),
        "mount_targets": _dedupe_by_id(mount_targets),
        "outbound_connectors": _dedupe_by_id(outbound_connectors),
        "snapshot_policies": _dedupe_by_id(snapshot_policies),
        "buckets": _dedupe_by_id(buckets),
        "private_endpoints": _dedupe_by_id(private_endpoints),
    }


def sync_tenancy_load_balancers(tenancy: dict) -> Dict[str, Any]:
    """
    Collect live OCI Application Load Balancers (L7) and Network Load Balancers (L4)
    including listeners, backend sets, backends, health status, certificates, hostnames,
    path route sets, rule sets, routing policies, subnets, VCNs, and NSGs.
    """
    base_config = build_oci_config(tenancy)
    oci.config.validate_config(base_config)

    identity_client = oci.identity.IdentityClient(base_config)
    compartments = _list_compartments(identity_client, tenancy)
    regions = _list_subscribed_regions(identity_client, tenancy)

    application_lbs: List[dict] = []
    network_lbs: List[dict] = []

    t_id = tenancy["id"]
    t_name = tenancy["tenancy_name"]

    for region in regions:
        reg_config = build_oci_config(tenancy, region_override=region)
        lb_client = oci.load_balancer.LoadBalancerClient(reg_config)
        nlb_client = oci.network_load_balancer.NetworkLoadBalancerClient(reg_config)
        cert_mgmt_client = oci.certificates_management.CertificatesManagementClient(reg_config) if hasattr(oci, "certificates_management") else None
        cert_cache: Dict[str, dict] = {}
        vnet = oci.core.VirtualNetworkClient(reg_config)
        compute = oci.core.ComputeClient(reg_config)
        waf_client = oci.waf.WafClient(reg_config)

        vcn_name_map: Dict[str, str] = {}
        subnet_name_map: Dict[str, str] = {}
        subnet_vcn_map: Dict[str, str] = {}
        nsg_name_map: Dict[str, str] = {}
        instance_name_map: Dict[str, str] = {}
        waf_by_lb_id: Dict[str, dict] = {}
        waf_policy_cache: Dict[str, dict] = {}

        for comp_id in compartments:
            try:
                for vcn in _safe_list_all(vnet.list_vcns, compartment_id=comp_id):
                    vcn_name_map[vcn.id] = vcn.display_name or "VCN"
            except oci.exceptions.ServiceError:
                pass
            try:
                for sub in _safe_list_all(vnet.list_subnets, compartment_id=comp_id):
                    subnet_name_map[sub.id] = sub.display_name or "Subnet"
                    subnet_vcn_map[sub.id] = sub.vcn_id
            except oci.exceptions.ServiceError:
                pass
            try:
                for nsg in _safe_list_all(vnet.list_network_security_groups, compartment_id=comp_id):
                    nsg_name_map[nsg.id] = nsg.display_name or "NSG"
            except oci.exceptions.ServiceError:
                pass
            try:
                for inst in _safe_list_all(compute.list_instances, compartment_id=comp_id):
                    instance_name_map[inst.id] = inst.display_name or "Instance"
            except oci.exceptions.ServiceError:
                pass
            try:
                for wf in _safe_list_all(waf_client.list_web_app_firewalls, compartment_id=comp_id):
                    if getattr(wf, "lifecycle_state", "") in ("DELETED", "DELETING"):
                        continue
                    lb_target_id = getattr(wf, "load_balancer_id", None)
                    if not lb_target_id or getattr(wf, "backend_type", "") != "LOAD_BALANCER":
                        continue
                    pol_id = getattr(wf, "web_app_firewall_policy_id", None)
                    pol_info = {"name": "-", "state": "-", "protections": []}
                    if pol_id:
                        if pol_id in waf_policy_cache:
                            pol_info = waf_policy_cache[pol_id]
                        else:
                            try:
                                pol = waf_client.get_web_app_firewall_policy(web_app_firewall_policy_id=pol_id).data
                                prots = []
                                rp = getattr(pol, "request_protection", None)
                                if rp and getattr(rp, "rules", None):
                                    prots.append(f"Request Protection ({len(rp.rules)})")
                                rac = getattr(pol, "request_access_control", None)
                                if rac and getattr(rac, "rules", None):
                                    prots.append(f"Access Control ({len(rac.rules)})")
                                rrl = getattr(pol, "request_rate_limiting", None)
                                if rrl and getattr(rrl, "rules", None):
                                    prots.append(f"Rate Limiting ({len(rrl.rules)})")
                                resp_ac = getattr(pol, "response_access_control", None)
                                if resp_ac and getattr(resp_ac, "rules", None):
                                    prots.append(f"Response AC ({len(resp_ac.rules)})")
                                resp_p = getattr(pol, "response_protection", None)
                                if resp_p and getattr(resp_p, "rules", None):
                                    prots.append(f"Response Protection ({len(resp_p.rules)})")
                                pol_info = {
                                    "name": getattr(pol, "display_name", None) or "WAF Policy",
                                    "state": getattr(pol, "lifecycle_state", None) or "-",
                                    "protections": prots,
                                }
                            except Exception:
                                pol_info = {"name": format_entity_name(pol_id) if "format_entity_name" in globals() else "WAF Policy", "state": "-", "protections": []}
                            waf_policy_cache[pol_id] = pol_info
                    waf_by_lb_id[lb_target_id] = {
                        "enabled": True,
                        "firewall_id": wf.id,
                        "firewall_name": getattr(wf, "display_name", None) or "Web Application Firewall",
                        "lifecycle_state": getattr(wf, "lifecycle_state", None) or "ACTIVE",
                        "lifecycle_details": getattr(wf, "lifecycle_details", None) or "",
                        "policy_id": pol_id or "",
                        "policy_name": pol_info["name"],
                        "policy_state": pol_info["state"],
                        "protections_configured": pol_info["protections"],
                    }
            except Exception:
                pass

        for comp_id, comp_name in compartments.items():
            # 1. Application Load Balancers
            try:
                for lb in _safe_list_all(lb_client.list_load_balancers, compartment_id=comp_id):
                    if lb.lifecycle_state in ("DELETED", "DELETING"):
                        continue

                    lb_health_status = "UNKNOWN"
                    try:
                        lh = lb_client.get_load_balancer_health(load_balancer_id=lb.id).data
                        lb_health_status = getattr(lh, "status", "") or "UNKNOWN"
                    except oci.exceptions.ServiceError:
                        pass

                    subnet_ids = list(getattr(lb, "subnet_ids", None) or [])
                    subnet_names = [subnet_name_map.get(sid, "Subnet") for sid in subnet_ids]
                    vcn_names = sorted({
                        vcn_name_map.get(subnet_vcn_map.get(sid, ""), "-")
                        for sid in subnet_ids if subnet_vcn_map.get(sid)
                    })
                    nsg_names = [
                        nsg_name_map.get(nid, "NSG")
                        for nid in (getattr(lb, "network_security_group_ids", None) or [])
                    ]

                    ips = [
                        {
                            "ip_address": getattr(ip, "ip_address", "") or "-",
                            "is_public": bool(getattr(ip, "is_public", False)),
                            "is_reserved": bool(getattr(ip, "reserved_ip", None)),
                        }
                        for ip in (getattr(lb, "ip_addresses", None) or [])
                    ]

                    sd = getattr(lb, "shape_details", None)
                    min_bw = getattr(sd, "minimum_bandwidth_in_mbps", None) if sd else None
                    max_bw = getattr(sd, "maximum_bandwidth_in_mbps", None) if sd else None

                    certs_by_name: Dict[str, dict] = {}
                    certs_list: List[dict] = []
                    for k, c in (getattr(lb, "certificates", None) or {}).items():
                        cname = getattr(c, "certificate_name", None) or k
                        parsed = _parse_pem_cert_dates(getattr(c, "public_certificate", "") or "")
                        c_entry = {
                            "name": cname,
                            "certificate_id": "",
                            "source": "LB Managed Certificate",
                            "valid_from": parsed.get("valid_from", ""),
                            "valid_to": parsed.get("valid_to", ""),
                            "days_remaining": parsed.get("days_remaining"),
                            "status": parsed.get("status", "Unknown"),
                            "subject": parsed.get("subject", ""),
                        }
                        certs_by_name[cname] = c_entry
                        certs_list.append(c_entry)

                    def _resolve_ssl_certs(ssl_obj: Any) -> List[dict]:
                        if not ssl_obj:
                            return []
                        out_c: List[dict] = []
                        cn = getattr(ssl_obj, "certificate_name", "") or ""
                        if cn:
                            out_c.append(certs_by_name.get(cn, {"name": cn, "source": "LB Certificate", "valid_from": "", "valid_to": "", "days_remaining": None, "status": "Unknown"}))
                        for ocid_c in (getattr(ssl_obj, "certificate_ids", None) or []):
                            cd = _fetch_oci_cert_details(cert_mgmt_client, ocid_c, cert_cache)
                            if cd:
                                cd_copy = dict(cd)
                                cd_copy["source"] = "OCI Certificates"
                                out_c.append(cd_copy)
                                if not any(x.get("certificate_id") == ocid_c for x in certs_list):
                                    certs_list.append(cd_copy)
                        return out_c

                    listeners_list = []
                    for l_name, l_obj in (getattr(lb, "listeners", None) or {}).items():
                        ssl_cfg = getattr(l_obj, "ssl_configuration", None)
                        conn_cfg = getattr(l_obj, "connection_configuration", None)
                        l_certs = _resolve_ssl_certs(ssl_cfg)
                        listeners_list.append({
                            "name": getattr(l_obj, "name", None) or l_name,
                            "protocol": getattr(l_obj, "protocol", "") or "-",
                            "port": getattr(l_obj, "port", None),
                            "default_backend_set_name": getattr(l_obj, "default_backend_set_name", "") or "-",
                            "hostname_names": list(getattr(l_obj, "hostname_names", None) or []),
                            "path_route_set_name": getattr(l_obj, "path_route_set_name", "") or "",
                            "routing_policy_name": getattr(l_obj, "routing_policy_name", "") or "",
                            "rule_set_names": list(getattr(l_obj, "rule_set_names", None) or []),
                            "ssl_certificate_name": (getattr(ssl_cfg, "certificate_name", "") if ssl_cfg else "") or (l_certs[0]["name"] if l_certs else ""),
                            "ssl_certificates": l_certs,
                            "ssl_cipher_suite": getattr(ssl_cfg, "cipher_suite_name", "") if ssl_cfg else "",
                            "idle_timeout": getattr(conn_cfg, "idle_timeout", None) if conn_cfg else None,
                        })

                    backend_sets_list = []
                    for bs_name, bs_obj in (getattr(lb, "backend_sets", None) or {}).items():
                        bs_health = "UNKNOWN"
                        crit_backends: List[str] = []
                        warn_backends: List[str] = []
                        try:
                            bsh = lb_client.get_backend_set_health(load_balancer_id=lb.id, backend_set_name=bs_name).data
                            bs_health = getattr(bsh, "status", "") or "UNKNOWN"
                            crit_backends = list(getattr(bsh, "critical_state_backend_names", None) or [])
                            warn_backends = list(getattr(bsh, "warning_state_backend_names", None) or [])
                        except oci.exceptions.ServiceError:
                            pass

                        hc = getattr(bs_obj, "health_checker", None)
                        backends = []
                        for be in (getattr(bs_obj, "backends", None) or []):
                            be_name = getattr(be, "name", "") or f"{getattr(be, 'ip_address', '')}:{getattr(be, 'port', '')}"
                            be_status = "OK"
                            if be_name in crit_backends:
                                be_status = "CRITICAL"
                            elif be_name in warn_backends:
                                be_status = "WARNING"
                            backends.append({
                                "name": be_name,
                                "ip_address": getattr(be, "ip_address", "") or "-",
                                "port": getattr(be, "port", None),
                                "weight": getattr(be, "weight", 1),
                                "backup": bool(getattr(be, "backup", False)),
                                "drain": bool(getattr(be, "drain", False)),
                                "offline": bool(getattr(be, "offline", False)),
                                "health_status": be_status,
                            })

                        bs_ssl_cfg = getattr(bs_obj, "ssl_configuration", None)
                        bs_certs = _resolve_ssl_certs(bs_ssl_cfg)
                        backend_sets_list.append({
                            "name": getattr(bs_obj, "name", None) or bs_name,
                            "policy": getattr(bs_obj, "policy", "") or "-",
                            "health_status": bs_health,
                            "ssl_enabled": bool(bs_ssl_cfg),
                            "ssl_certificates": bs_certs,
                            "session_persistence": bool(
                                getattr(bs_obj, "session_persistence_configuration", None)
                                or getattr(bs_obj, "lb_cookie_session_persistence_configuration", None)
                            ),
                            "health_checker": {
                                "protocol": getattr(hc, "protocol", "") if hc else "-",
                                "port": getattr(hc, "port", None) if hc else None,
                                "url_path": getattr(hc, "url_path", "") if hc else "",
                                "return_code": getattr(hc, "return_code", None) if hc else None,
                                "interval_in_millis": getattr(hc, "interval_in_millis", None) if hc else None,
                                "timeout_in_millis": getattr(hc, "timeout_in_millis", None) if hc else None,
                                "retries": getattr(hc, "retries", None) if hc else None,
                            },
                            "backends": backends,
                        })
                    hostnames_list = [
                        {"name": getattr(h, "name", None) or k, "hostname": getattr(h, "hostname", "")}
                        for k, h in (getattr(lb, "hostnames", None) or {}).items()
                    ]
                    routing_policies_list = []
                    for k, rp in (getattr(lb, "routing_policies", None) or {}).items():
                        rules_detail = []
                        for r in (getattr(rp, "rules", None) or []):
                            acts = []
                            for a in (getattr(r, "actions", None) or []):
                                acts.append({
                                    "action": getattr(a, "name", "") or "FORWARD_TO_BACKENDSET",
                                    "backend_set_name": getattr(a, "backend_set_name", "") or "",
                                })
                            rules_detail.append({
                                "name": getattr(r, "name", "") or "-",
                                "condition": getattr(r, "condition", "") or "-",
                                "actions": acts,
                            })
                        routing_policies_list.append({
                            "name": getattr(rp, "name", None) or k,
                            "condition_language_version": getattr(rp, "condition_language_version", "") or "V1",
                            "rules_count": len(rules_detail),
                            "rules": rules_detail,
                        })

                    path_route_sets_list = []
                    for k, prs in (getattr(lb, "path_route_sets", None) or {}).items():
                        prs_routes = []
                        for pr in (getattr(prs, "path_routes", None) or []):
                            pm = getattr(pr, "path_match_type", None)
                            prs_routes.append({
                                "path": getattr(pr, "path", "") or "/",
                                "match_type": getattr(pm, "match_type", "") if pm else "-",
                                "backend_set_name": getattr(pr, "backend_set_name", "") or "-",
                            })
                        path_route_sets_list.append({
                            "name": getattr(prs, "name", None) or k,
                            "routes_count": len(prs_routes),
                            "path_routes": prs_routes,
                        })

                    rule_sets_list = []
                    for k, rs in (getattr(lb, "rule_sets", None) or {}).items():
                        rs_items = []
                        for it in (getattr(rs, "items", None) or []):
                            rs_items.append({
                                "action": getattr(it, "action", "") or "-",
                                "header": getattr(it, "header", "") or "",
                                "value": getattr(it, "value", "") or "",
                                "prefix": getattr(it, "prefix", "") or "",
                                "suffix": getattr(it, "suffix", "") or "",
                                "response_code": getattr(it, "response_code", None),
                                "redirect_uri": str(getattr(it, "redirect_uri", "")) if getattr(it, "redirect_uri", None) else "",
                            })
                        rule_sets_list.append({
                            "name": getattr(rs, "name", None) or k,
                            "items_count": len(rs_items),
                            "items": rs_items,
                        })

                    application_lbs.append({
                        "id": lb.id,
                        "display_name": lb.display_name or "Application LB",
                        "lb_type": "Application Load Balancer",
                        "access_type": "Private" if getattr(lb, "is_private", False) else "Public",
                        "is_private": bool(getattr(lb, "is_private", False)),
                        "shape_name": getattr(lb, "shape_name", "") or "-",
                        "min_bandwidth_mbps": min_bw,
                        "max_bandwidth_mbps": max_bw,
                        "ip_mode": getattr(lb, "ip_mode", "") or "IPV4",
                        "ip_addresses": ips,
                        "vcn_names": vcn_names,
                        "subnet_names": subnet_names,
                        "nsg_names": nsg_names,
                        "is_delete_protection_enabled": bool(getattr(lb, "is_delete_protection_enabled", False)),
                        "is_request_id_enabled": bool(getattr(lb, "is_request_id_enabled", False)),
                        "health_status": lb_health_status,
                        "waf": waf_by_lb_id.get(lb.id, {"enabled": False, "lifecycle_state": "NOT_ATTACHED", "firewall_name": "", "policy_name": "", "protections_configured": []}),
                        "listeners": listeners_list,
                        "backend_sets": backend_sets_list,
                        "certificates": certs_list,
                        "hostnames": hostnames_list,
                        "routing_policies": routing_policies_list,
                        "path_route_sets": path_route_sets_list,
                        "rule_sets": rule_sets_list,
                        "lifecycle_state": lb.lifecycle_state,
                        "time_created": _serialize_dt(getattr(lb, "time_created", None)),
                        "compartment_id": comp_id,
                        "compartment_name": comp_name,
                        "region": region,
                        "tenancy_id": t_id,
                        "tenancy_name": t_name,
                    })
            except oci.exceptions.ServiceError:
                pass

            # 2. Network Load Balancers
            try:
                for nlb in _safe_list_all(nlb_client.list_network_load_balancers, compartment_id=comp_id):
                    if nlb.lifecycle_state in ("DELETED", "DELETING"):
                        continue

                    nlb_health_status = "UNKNOWN"
                    try:
                        nh = nlb_client.get_network_load_balancer_health(network_load_balancer_id=nlb.id).data
                        nlb_health_status = getattr(nh, "status", "") or "UNKNOWN"
                    except oci.exceptions.ServiceError:
                        pass

                    sub_id = getattr(nlb, "subnet_id", "") or ""
                    sub_name = subnet_name_map.get(sub_id, "-") if sub_id else "-"
                    vcn_id = subnet_vcn_map.get(sub_id, "")
                    vcn_name = vcn_name_map.get(vcn_id, "-") if vcn_id else "-"
                    nsg_names = [
                        nsg_name_map.get(nid, "NSG")
                        for nid in (getattr(nlb, "network_security_group_ids", None) or [])
                    ]

                    ips = [
                        {
                            "ip_address": getattr(ip, "ip_address", "") or "-",
                            "is_public": bool(getattr(ip, "is_public", False)),
                            "ip_version": getattr(ip, "ip_version", "") or "IPV4",
                            "is_reserved": bool(getattr(ip, "reserved_ip", None)),
                        }
                        for ip in (getattr(nlb, "ip_addresses", None) or [])
                    ]

                    listeners_list = []
                    for l_name, l_obj in (getattr(nlb, "listeners", None) or {}).items():
                        listeners_list.append({
                            "name": getattr(l_obj, "name", None) or l_name,
                            "protocol": getattr(l_obj, "protocol", "") or "-",
                            "port": getattr(l_obj, "port", None),
                            "default_backend_set_name": getattr(l_obj, "default_backend_set_name", "") or "-",
                            "ip_version": getattr(l_obj, "ip_version", "") or "IPV4",
                            "is_ppv2_enabled": bool(getattr(l_obj, "is_ppv2_enabled", False)),
                            "tcp_idle_timeout": getattr(l_obj, "tcp_idle_timeout", None),
                            "udp_idle_timeout": getattr(l_obj, "udp_idle_timeout", None),
                        })

                    backend_sets_list = []
                    for bs_name, bs_obj in (getattr(nlb, "backend_sets", None) or {}).items():
                        bs_health = "UNKNOWN"
                        crit_backends: List[str] = []
                        warn_backends: List[str] = []
                        try:
                            bsh = nlb_client.get_backend_set_health(network_load_balancer_id=nlb.id, backend_set_name=bs_name).data
                            bs_health = getattr(bsh, "status", "") or "UNKNOWN"
                            crit_backends = list(getattr(bsh, "critical_state_backend_names", None) or [])
                            warn_backends = list(getattr(bsh, "warning_state_backend_names", None) or [])
                        except oci.exceptions.ServiceError:
                            pass

                        hc = getattr(bs_obj, "health_checker", None)
                        backends = []
                        for be in (getattr(bs_obj, "backends", None) or []):
                            be_name = getattr(be, "name", "") or f"{getattr(be, 'ip_address', '')}:{getattr(be, 'port', '')}"
                            tgt_id = getattr(be, "target_id", "") or ""
                            tgt_label = instance_name_map.get(tgt_id, "") if tgt_id else ""
                            be_status = "OK"
                            if be_name in crit_backends:
                                be_status = "CRITICAL"
                            elif be_name in warn_backends:
                                be_status = "WARNING"
                            backends.append({
                                "name": be_name,
                                "target_name": tgt_label,
                                "ip_address": getattr(be, "ip_address", "") or "-",
                                "port": getattr(be, "port", None),
                                "weight": getattr(be, "weight", 1),
                                "is_backup": bool(getattr(be, "is_backup", False)),
                                "is_drain": bool(getattr(be, "is_drain", False)),
                                "is_offline": bool(getattr(be, "is_offline", False)),
                                "health_status": be_status,
                            })

                        backend_sets_list.append({
                            "name": getattr(bs_obj, "name", None) or bs_name,
                            "policy": getattr(bs_obj, "policy", "") or "-",
                            "health_status": bs_health,
                            "is_preserve_source": bool(getattr(bs_obj, "is_preserve_source", False)),
                            "is_fail_open": bool(getattr(bs_obj, "is_fail_open", False)),
                            "is_instant_failover_enabled": bool(getattr(bs_obj, "is_instant_failover_enabled", False)),
                            "ip_version": getattr(bs_obj, "ip_version", "") or "IPV4",
                            "health_checker": {
                                "protocol": getattr(hc, "protocol", "") if hc else "-",
                                "port": getattr(hc, "port", None) if hc else None,
                                "url_path": getattr(hc, "url_path", "") if hc else "",
                                "return_code": getattr(hc, "return_code", None) if hc else None,
                                "interval_in_millis": getattr(hc, "interval_in_millis", None) if hc else None,
                                "timeout_in_millis": getattr(hc, "timeout_in_millis", None) if hc else None,
                                "retries": getattr(hc, "retries", None) if hc else None,
                            },
                            "backends": backends,
                        })

                    network_lbs.append({
                        "id": nlb.id,
                        "display_name": nlb.display_name or "Network LB",
                        "lb_type": "Network Load Balancer",
                        "access_type": "Private" if getattr(nlb, "is_private", False) else "Public",
                        "is_private": bool(getattr(nlb, "is_private", False)),
                        "nlb_ip_version": getattr(nlb, "nlb_ip_version", "") or "IPV4",
                        "is_preserve_source_destination": bool(getattr(nlb, "is_preserve_source_destination", False)),
                        "is_symmetric_hash_enabled": bool(getattr(nlb, "is_symmetric_hash_enabled", False)),
                        "ip_addresses": ips,
                        "vcn_name": vcn_name,
                        "subnet_name": sub_name,
                        "nsg_names": nsg_names,
                        "health_status": nlb_health_status,
                        "listeners": listeners_list,
                        "backend_sets": backend_sets_list,
                        "lifecycle_state": nlb.lifecycle_state,
                        "time_created": _serialize_dt(getattr(nlb, "time_created", None)),
                        "compartment_id": comp_id,
                        "compartment_name": comp_name,
                        "region": region,
                        "tenancy_id": t_id,
                        "tenancy_name": t_name,
                    })
            except oci.exceptions.ServiceError:
                pass

    return {
        "regions": regions,
        "compartments_count": len(compartments),
        "application_lbs": _dedupe_by_id(application_lbs),
        "network_lbs": _dedupe_by_id(network_lbs),
    }


def sync_tenancy_connectivity(tenancy: dict) -> Dict[str, Any]:
    """
    Collect live OCI Customer Connectivity resources:
    - Site-to-Site IPsec Connections, attached CPE devices & device shapes,
      DRG and DRG Attachments (VCNs / RPCs / Virtual Circuits),
      per-tunnel status, IKE Phase 1/2 cryptographic details,
      BGP session parameters, Encryption Domain selectors,
      Static Routes and per-tunnel BGP/advertised/learned routes.
    """
    base_config = build_oci_config(tenancy)
    oci.config.validate_config(base_config)

    identity_client = oci.identity.IdentityClient(base_config)
    compartments = _list_compartments(identity_client, tenancy)
    regions = _list_subscribed_regions(identity_client, tenancy)

    ipsec_connections: List[dict] = []
    cpes_list: List[dict] = []
    drgs_list: List[dict] = []
    api_gateways_list: List[dict] = []
    kubernetes_clusters_list: List[dict] = []
    apis_list: List[dict] = []
    virtual_circuits_list: List[dict] = []
    cross_connect_groups_list: List[dict] = []
    cross_connects_list: List[dict] = []

    t_id = tenancy["id"]
    t_name = tenancy["tenancy_name"]

    for region in regions:
        reg_config = build_oci_config(tenancy, region_override=region)
        vnet = oci.core.VirtualNetworkClient(reg_config)

        cpe_shape_map: Dict[str, str] = {}
        try:
            for sh in _safe_list_all(vnet.list_cpe_device_shapes):
                dis = getattr(sh, "cpe_device_info", None)
                vendor = getattr(dis, "vendor", "") if dis else ""
                plat = getattr(dis, "platform_software_version", "") if dis else ""
                label = " ".join(p for p in [vendor, plat] if p).strip() or sh.id
                cpe_shape_map[sh.id] = label
        except Exception:
            pass

        vcn_map: Dict[str, str] = {}
        rt_name_map: Dict[str, str] = {}
        rpc_name_map: Dict[str, str] = {}
        rpc_info_map: Dict[str, dict] = {}
        vc_name_map: Dict[str, str] = {}
        vc_info_map: Dict[str, dict] = {}
        ipsec_name_map: Dict[str, str] = {}
        ipsec_tun_name_map: Dict[str, str] = {}
        for comp_id in compartments:
            try:
                for vcn in _safe_list_all(vnet.list_vcns, compartment_id=comp_id):
                    vcn_map[vcn.id] = vcn.display_name or "VCN"
            except oci.exceptions.ServiceError:
                pass
            try:
                for v_rt in _safe_list_all(vnet.list_route_tables, compartment_id=comp_id):
                    rt_name_map[v_rt.id] = v_rt.display_name or v_rt.id
            except oci.exceptions.ServiceError:
                pass
            try:
                for rpc in _safe_list_all(vnet.list_remote_peering_connections, compartment_id=comp_id):
                    rpc_name_map[rpc.id] = rpc.display_name or "RPC"
                    rpc_info_map[rpc.id] = {
                        "peering_status": getattr(rpc, "peering_status", None) or "",
                        "peer_region_name": getattr(rpc, "peer_region_name", None) or "",
                        "is_cross_tenancy_peering": bool(getattr(rpc, "is_cross_tenancy_peering", False)),
                    }
            except oci.exceptions.ServiceError:
                pass
            try:
                for vc in _safe_list_all(vnet.list_virtual_circuits, compartment_id=comp_id):
                    vc_name_map[vc.id] = vc.display_name or "Virtual Circuit"
                    vc_info_map[vc.id] = {
                        "bandwidth_shape_name": getattr(vc, "bandwidth_shape_name", None) or "",
                        "type": getattr(vc, "type", None) or "",
                    }
            except oci.exceptions.ServiceError:
                pass

        def _parse_drg_attachment(att: Any) -> dict:
            nd = getattr(att, "network_details", None)
            net_type = getattr(nd, "type", None) or ("VCN" if getattr(att, "vcn_id", None) else "-")
            net_id = getattr(nd, "id", None) or getattr(att, "vcn_id", None) or ""
            ipsec_conn_id = getattr(nd, "ipsec_connection_id", None) or ""
            transport_att_id = getattr(nd, "transport_attachment_id", None) or ""
            loopback_ids = list(getattr(nd, "ids", None) or [])
            vcn_rt_id = (getattr(nd, "route_table_id", None) if nd else None) or getattr(att, "route_table_id", None) or ""
            vcn_route_type = getattr(nd, "vcn_route_type", None) or ""
            transport_only_mode = getattr(nd, "transport_only_mode", None)
            net_name = (
                vcn_map.get(net_id)
                or rpc_name_map.get(net_id)
                or vc_name_map.get(net_id)
                or ipsec_tun_name_map.get(net_id)
                or ipsec_name_map.get(ipsec_conn_id)
                or net_id
                or "-"
            )
            rpc_meta = rpc_info_map.get(net_id, {})
            vc_meta = vc_info_map.get(net_id, {})
            return {
                "id": att.id,
                "display_name": att.display_name or "DRG Attachment",
                "network_type": net_type,
                "network_id": net_id,
                "network_name": net_name,
                "vcn_route_type": vcn_route_type,
                "ipsec_connection_id": ipsec_conn_id,
                "ipsec_connection_name": ipsec_name_map.get(ipsec_conn_id, "") if ipsec_conn_id else "",
                "transport_attachment_id": transport_att_id,
                "transport_only_mode": transport_only_mode,
                "loopback_ids": loopback_ids,
                "peering_status": rpc_meta.get("peering_status", ""),
                "peer_region_name": rpc_meta.get("peer_region_name", ""),
                "bandwidth_shape_name": vc_meta.get("bandwidth_shape_name", ""),
                "drg_route_table_id": getattr(att, "drg_route_table_id", None) or "",
                "drg_route_table_name": "",
                "export_drg_route_distribution_id": getattr(att, "export_drg_route_distribution_id", None) or "",
                "export_drg_route_distribution_name": "",
                "route_table_id": vcn_rt_id,
                "route_table_name": rt_name_map.get(vcn_rt_id, "") if vcn_rt_id else "",
                "is_cross_tenancy": bool(getattr(att, "is_cross_tenancy", False) or rpc_meta.get("is_cross_tenancy_peering")),
                "lifecycle_state": att.lifecycle_state,
                "time_created": _serialize_dt(getattr(att, "time_created", None)),
            }

        cpe_map: Dict[str, dict] = {}
        for comp_id, comp_name in compartments.items():
            try:
                for cpe in _safe_list_all(vnet.list_cpes, compartment_id=comp_id):
                    shape_id = getattr(cpe, "cpe_device_shape_id", None) or ""
                    cpe_obj = {
                        "id": cpe.id,
                        "display_name": cpe.display_name or "CPE",
                        "ip_address": getattr(cpe, "ip_address", None) or "-",
                        "is_private": bool(getattr(cpe, "is_private", False)),
                        "cpe_device_shape_id": shape_id,
                        "cpe_device_shape_name": cpe_shape_map.get(shape_id, shape_id or "-"),
                        "time_created": _serialize_dt(getattr(cpe, "time_created", None)),
                        "compartment_id": comp_id,
                        "compartment_name": comp_name,
                        "region": region,
                    }
                    cpe_map[cpe.id] = cpe_obj
                    cpes_list.append(cpe_obj)
            except oci.exceptions.ServiceError:
                pass

        drg_map: Dict[str, dict] = {}
        drg_att_by_drg: Dict[str, List[dict]] = {}
        for comp_id, comp_name in compartments.items():
            try:
                for drg in _safe_list_all(vnet.list_drgs, compartment_id=comp_id):
                    if drg.lifecycle_state in ("TERMINATED", "TERMINATING"):
                        continue
                    def_rts_obj = getattr(drg, "default_drg_route_tables", None)
                    def_rts = {
                        "vcn": getattr(def_rts_obj, "vcn", None) or "",
                        "ipsec_tunnel": getattr(def_rts_obj, "ipsec_tunnel", None) or "",
                        "virtual_circuit": getattr(def_rts_obj, "virtual_circuit", None) or "",
                        "remote_peering_connection": getattr(def_rts_obj, "remote_peering_connection", None) or "",
                    } if def_rts_obj else {}
                    drg_obj = {
                        "id": drg.id,
                        "display_name": drg.display_name or "DRG",
                        "lifecycle_state": drg.lifecycle_state,
                        "time_created": _serialize_dt(getattr(drg, "time_created", None)),
                        "default_drg_route_tables": def_rts,
                        "default_export_drg_route_distribution_id": getattr(drg, "default_export_drg_route_distribution_id", None) or "",
                        "compartment_id": comp_id,
                        "compartment_name": comp_name,
                        "region": region,
                        "tenancy_id": t_id,
                        "tenancy_name": t_name,
                        "attachments": [],
                        "route_tables": [],
                        "route_distributions": [],
                    }
                    drg_map[drg.id] = drg_obj
                    drgs_list.append(drg_obj)
            except oci.exceptions.ServiceError:
                pass
            try:
                for att in _safe_list_all(vnet.list_drg_attachments, compartment_id=comp_id, attachment_type="ALL"):
                    if att.lifecycle_state in ("DETACHED", "DETACHING"):
                        continue
                    drg_att_by_drg.setdefault(att.drg_id, []).append(_parse_drg_attachment(att))
            except oci.exceptions.ServiceError:
                pass

        for comp_id, comp_name in compartments.items():
            try:
                for ipsc in _safe_list_all(vnet.list_ip_sec_connections, compartment_id=comp_id):
                    if ipsc.lifecycle_state in ("TERMINATED", "TERMINATING"):
                        continue
                    ipsec_name_map[ipsc.id] = ipsc.display_name or "IPSec Connection"

                    cpe_info = cpe_map.get(ipsc.cpe_id)
                    if not cpe_info and ipsc.cpe_id:
                        try:
                            cpe = vnet.get_cpe(cpe_id=ipsc.cpe_id).data
                            shape_id = getattr(cpe, "cpe_device_shape_id", None) or ""
                            cpe_info = {
                                "id": cpe.id,
                                "display_name": cpe.display_name or "CPE",
                                "ip_address": getattr(cpe, "ip_address", None) or "-",
                                "is_private": bool(getattr(cpe, "is_private", False)),
                                "cpe_device_shape_id": shape_id,
                                "cpe_device_shape_name": cpe_shape_map.get(shape_id, shape_id or "-"),
                                "time_created": _serialize_dt(getattr(cpe, "time_created", None)),
                            }
                        except Exception:
                            cpe_info = {"id": ipsc.cpe_id, "display_name": ipsc.cpe_id, "ip_address": "-", "cpe_device_shape_name": "-"}

                    drg_info = drg_map.get(ipsc.drg_id)
                    if not drg_info and ipsc.drg_id:
                        try:
                            d = vnet.get_drg(drg_id=ipsc.drg_id).data
                            drg_info = {"id": d.id, "display_name": d.display_name or "DRG", "lifecycle_state": d.lifecycle_state}
                        except Exception:
                            drg_info = {"id": ipsc.drg_id, "display_name": ipsc.drg_id, "lifecycle_state": "-"}

                    drg_attachments = drg_att_by_drg.get(ipsc.drg_id, [])

                    tunnels_list: List[dict] = []
                    try:
                        tunnels_raw = _safe_list_all(vnet.list_ip_sec_connection_tunnels, ipsc_id=ipsc.id)
                        tunnels_raw.sort(key=lambda tx: (str(getattr(tx, "time_created", "") or ""), str(getattr(tx, "display_name", "") or "")))
                    except oci.exceptions.ServiceError:
                        tunnels_raw = []

                    for tun in tunnels_raw:
                        if getattr(tun, "id", None):
                            ipsec_tun_name_map[tun.id] = f"{ipsc.display_name or 'IPSec'} / {tun.display_name or 'Tunnel'}"
                        p1 = getattr(tun, "phase_one_details", None)
                        p2 = getattr(tun, "phase_two_details", None)
                        bgp = getattr(tun, "bgp_session_info", None)
                        enc = getattr(tun, "encryption_domain_config", None)

                        routes_list: List[dict] = []
                        try:
                            for rt in _safe_list_all(vnet.list_ip_sec_connection_tunnel_routes, ipsc_id=ipsc.id, tunnel_id=tun.id):
                                routes_list.append({
                                    "prefix": getattr(rt, "prefix", "") or "-",
                                    "advertiser": getattr(rt, "advertiser", "") or "-",
                                    "as_path": list(getattr(rt, "as_path", None) or []),
                                    "is_best_path": getattr(rt, "is_best_path", None),
                                    "age": getattr(rt, "age", None),
                                })
                        except oci.exceptions.ServiceError:
                            pass

                        tunnels_list.append({
                            "id": tun.id,
                            "display_name": tun.display_name or "Tunnel",
                            "status": getattr(tun, "status", None) or "UNKNOWN",
                            "lifecycle_state": getattr(tun, "lifecycle_state", None) or "-",
                            "vpn_ip": getattr(tun, "vpn_ip", None) or "-",
                            "cpe_ip": getattr(tun, "cpe_ip", None) or "-",
                            "routing": getattr(tun, "routing", None) or "-",
                            "ike_version": getattr(tun, "ike_version", None) or "-",
                            "dpd_mode": getattr(tun, "dpd_mode", None) or "-",
                            "dpd_timeout_in_sec": getattr(tun, "dpd_timeout_in_sec", None),
                            "nat_translation_enabled": getattr(tun, "nat_translation_enabled", None) or "-",
                            "oracle_can_initiate": getattr(tun, "oracle_can_initiate", None) or "-",
                            "associated_virtual_circuits": list(getattr(tun, "associated_virtual_circuits", None) or []),
                            "time_created": _serialize_dt(getattr(tun, "time_created", None)),
                            "time_status_updated": _serialize_dt(getattr(tun, "time_status_updated", None)),
                            "phase_one": {
                                "is_ike_established": getattr(p1, "is_ike_established", None) if p1 else None,
                                "is_custom": bool(getattr(p1, "is_custom_phase_one_config", False)) if p1 else False,
                                "encryption": (getattr(p1, "negotiated_encryption_algorithm", None) or getattr(p1, "custom_encryption_algorithm", None) or "-") if p1 else "-",
                                "authentication": (getattr(p1, "negotiated_authentication_algorithm", None) or getattr(p1, "custom_authentication_algorithm", None) or "-") if p1 else "-",
                                "dh_group": (getattr(p1, "negotiated_dh_group", None) or getattr(p1, "custom_dh_group", None) or "-") if p1 else "-",
                                "lifetime": getattr(p1, "lifetime", None) if p1 else None,
                                "remaining_lifetime": getattr(p1, "remaining_lifetime", None) if p1 else None,
                            },
                            "phase_two": {
                                "is_esp_established": getattr(p2, "is_esp_established", None) if p2 else None,
                                "is_custom": bool(getattr(p2, "is_custom_phase_two_config", False)) if p2 else False,
                                "is_pfs_enabled": bool(getattr(p2, "is_pfs_enabled", False)) if p2 else False,
                                "encryption": (getattr(p2, "negotiated_encryption_algorithm", None) or getattr(p2, "custom_encryption_algorithm", None) or "-") if p2 else "-",
                                "authentication": (getattr(p2, "negotiated_authentication_algorithm", None) or getattr(p2, "custom_authentication_algorithm", None) or "-") if p2 else "-",
                                "dh_group": (getattr(p2, "negotiated_dh_group", None) or getattr(p2, "dh_group", None) or "-") if p2 else "-",
                                "lifetime": getattr(p2, "lifetime", None) if p2 else None,
                                "remaining_lifetime": getattr(p2, "remaining_lifetime", None) if p2 else None,
                            },
                            "bgp": {
                                "bgp_state": getattr(bgp, "bgp_state", None) if bgp else None,
                                "bgp_ipv6_state": getattr(bgp, "bgp_ipv6_state", None) if bgp else None,
                                "oracle_bgp_asn": getattr(bgp, "oracle_bgp_asn", None) if bgp else None,
                                "customer_bgp_asn": getattr(bgp, "customer_bgp_asn", None) if bgp else None,
                                "oracle_interface_ip": getattr(bgp, "oracle_interface_ip", None) if bgp else None,
                                "customer_interface_ip": getattr(bgp, "customer_interface_ip", None) if bgp else None,
                            },
                            "encryption_domain": {
                                "oracle_traffic_selector": list(getattr(enc, "oracle_traffic_selector", None) or []) if enc else [],
                                "cpe_traffic_selector": list(getattr(enc, "cpe_traffic_selector", None) or []) if enc else [],
                            },
                            "routes": routes_list,
                        })

                    ipsec_connections.append({
                        "id": ipsc.id,
                        "display_name": ipsc.display_name or "IPsec Connection",
                        "lifecycle_state": ipsc.lifecycle_state,
                        "transport_type": getattr(ipsc, "transport_type", None) or "INTERNET",
                        "cpe_local_identifier": getattr(ipsc, "cpe_local_identifier", None) or "",
                        "cpe_local_identifier_type": getattr(ipsc, "cpe_local_identifier_type", None) or "",
                        "static_routes": list(getattr(ipsc, "static_routes", None) or []),
                        "cpe": cpe_info or {"id": ipsc.cpe_id, "display_name": "-", "ip_address": "-", "cpe_device_shape_name": "-"},
                        "drg": drg_info or {"id": ipsc.drg_id, "display_name": "-", "lifecycle_state": "-"},
                        "drg_attachments": drg_attachments,
                        "tunnels": tunnels_list,
                        "time_created": _serialize_dt(getattr(ipsc, "time_created", None)),
                        "compartment_id": comp_id,
                        "compartment_name": comp_name,
                        "region": region,
                        "tenancy_id": t_id,
                        "tenancy_name": t_name,
                    })
            except oci.exceptions.ServiceError:
                pass

        # Enrich each DRG in this region with full Attachments, DRG Route Tables + Rules, Route Distributions + Statements, and Redundancy
        for drg_id, drg_obj in drg_map.items():
            try:
                red_resp = vnet.get_drg_redundancy_status(drg_id=drg_id).data
                drg_obj["redundancy_status"] = getattr(red_resp, "status", None) or ""
            except Exception:
                drg_obj["redundancy_status"] = ""

            # 1. All DRG attachments (including cross-compartment & IPSec/VC/RPC/VCN/Loopback) via get_all_drg_attachments
            atts_final = list(drg_att_by_drg.get(drg_id, []))
            try:
                all_att_infos = _safe_list_all(vnet.get_all_drg_attachments, drg_id=drg_id)
                seen_att_ids = {a["id"] for a in atts_final}
                for ainfo in all_att_infos:
                    aid = getattr(ainfo, "id", None)
                    if not aid or aid in seen_att_ids:
                        continue
                    try:
                        att = vnet.get_drg_attachment(drg_attachment_id=aid).data
                        if att.lifecycle_state in ("DETACHED", "DETACHING"):
                            continue
                        atts_final.append(_parse_drg_attachment(att))
                        seen_att_ids.add(aid)
                    except oci.exceptions.ServiceError:
                        pass
            except oci.exceptions.ServiceError:
                pass

            # Re-resolve tunnel/IPSec/VC/RPC/transport names now that all maps are populated
            att_name_map: Dict[str, str] = {}
            for a in atts_final:
                nid = a.get("network_id") or ""
                if nid and (not a.get("network_name") or a["network_name"] == nid):
                    a["network_name"] = (
                        vcn_map.get(nid)
                        or rpc_name_map.get(nid)
                        or vc_name_map.get(nid)
                        or ipsec_tun_name_map.get(nid)
                        or nid
                    )
                if a.get("ipsec_connection_id") and not a.get("ipsec_connection_name"):
                    a["ipsec_connection_name"] = ipsec_name_map.get(a["ipsec_connection_id"], "")
                att_name_map[a["id"]] = a.get("display_name") or a.get("network_name") or a["id"]
            for a in atts_final:
                if a.get("transport_attachment_id"):
                    a["transport_attachment_name"] = att_name_map.get(a["transport_attachment_id"], "")
                if a.get("loopback_ids"):
                    a["loopback_names"] = [att_name_map.get(lid, "") for lid in a["loopback_ids"] if att_name_map.get(lid, "")]

            # 2. DRG Route Distributions (IMPORT / EXPORT) + Statements
            dist_list: List[dict] = []
            dist_name_map: Dict[str, str] = {}
            def_export_id = drg_obj.get("default_export_drg_route_distribution_id") or ""
            try:
                for dist in _safe_list_all(vnet.list_drg_route_distributions, drg_id=drg_id):
                    if dist.lifecycle_state in ("TERMINATED", "TERMINATING"):
                        continue
                    dist_name = dist.display_name or "Route Distribution"
                    dist_name_map[dist.id] = dist_name
                    stmts_list: List[dict] = []
                    try:
                        for st in _safe_list_all(vnet.list_drg_route_distribution_statements, drg_route_distribution_id=dist.id):
                            criteria_out: List[dict] = []
                            for mc in (getattr(st, "match_criteria", None) or []):
                                mtype = getattr(mc, "match_type", None) or "-"
                                att_t = getattr(mc, "attachment_type", None) or ""
                                mc_att_id = getattr(mc, "drg_attachment_id", None) or ""
                                criteria_out.append({
                                    "match_type": mtype,
                                    "attachment_type": att_t,
                                    "drg_attachment_id": mc_att_id,
                                    "drg_attachment_name": att_name_map.get(mc_att_id, mc_att_id) if mc_att_id else "",
                                })
                            stmts_list.append({
                                "id": getattr(st, "id", None) or "",
                                "priority": getattr(st, "priority", None),
                                "action": getattr(st, "action", None) or "ACCEPT",
                                "match_criteria": criteria_out,
                            })
                        stmts_list.sort(key=lambda x: (x["priority"] is None, x["priority"] or 0))
                    except oci.exceptions.ServiceError:
                        pass
                    dist_list.append({
                        "id": dist.id,
                        "display_name": dist_name,
                        "distribution_type": getattr(dist, "distribution_type", None) or "IMPORT",
                        "lifecycle_state": dist.lifecycle_state,
                        "is_default_export": dist.id == def_export_id,
                        "time_created": _serialize_dt(getattr(dist, "time_created", None)),
                        "statements": stmts_list,
                    })
            except oci.exceptions.ServiceError:
                pass

            # 3. DRG Route Tables + Route Rules (Static & Dynamically Learned)
            rt_list: List[dict] = []
            drg_rt_name_map: Dict[str, str] = {}
            def_rts = drg_obj.get("default_drg_route_tables") or {}
            try:
                for rt in _safe_list_all(vnet.list_drg_route_tables, drg_id=drg_id):
                    if rt.lifecycle_state in ("TERMINATED", "TERMINATING"):
                        continue
                    rt_name = rt.display_name or "DRG Route Table"
                    drg_rt_name_map[rt.id] = rt_name
                    imp_dist_id = getattr(rt, "import_drg_route_distribution_id", None) or ""
                    default_for = [k.upper() for k, v in def_rts.items() if v == rt.id]
                    rules_list: List[dict] = []
                    try:
                        for rr in _safe_list_all(vnet.list_drg_route_rules, drg_route_table_id=rt.id):
                            nh_id = getattr(rr, "next_hop_drg_attachment_id", None) or ""
                            rules_list.append({
                                "id": getattr(rr, "id", None) or "",
                                "destination": getattr(rr, "destination", None) or "-",
                                "destination_type": getattr(rr, "destination_type", None) or "CIDR_BLOCK",
                                "route_type": getattr(rr, "route_type", None) or "-",
                                "route_provenance": getattr(rr, "route_provenance", None) or "-",
                                "next_hop_drg_attachment_id": nh_id,
                                "next_hop_attachment_name": att_name_map.get(nh_id, nh_id) if nh_id else "-",
                                "is_conflict": bool(getattr(rr, "is_conflict", False)),
                                "is_blackhole": bool(getattr(rr, "is_blackhole", False)),
                            })
                    except oci.exceptions.ServiceError:
                        pass
                    rt_list.append({
                        "id": rt.id,
                        "display_name": rt_name,
                        "lifecycle_state": rt.lifecycle_state,
                        "is_ecmp_enabled": bool(getattr(rt, "is_ecmp_enabled", False)),
                        "import_drg_route_distribution_id": imp_dist_id,
                        "import_drg_route_distribution_name": dist_name_map.get(imp_dist_id, imp_dist_id) if imp_dist_id else "",
                        "is_default_for": default_for,
                        "time_created": _serialize_dt(getattr(rt, "time_created", None)),
                        "route_rules": rules_list,
                    })
            except oci.exceptions.ServiceError:
                pass

            # Link route table & export distribution names back onto attachments + map usage
            rt_used_by: Dict[str, List[str]] = {}
            dist_used_by_rt: Dict[str, List[str]] = {}
            dist_used_by_att: Dict[str, List[str]] = {}
            for a in atts_final:
                aname = a.get("display_name") or a.get("network_name") or "-"
                drt_id = a.get("drg_route_table_id") or ""
                if drt_id:
                    a["drg_route_table_name"] = drg_rt_name_map.get(drt_id, "")
                    rt_used_by.setdefault(drt_id, []).append(aname)
                exp_id = a.get("export_drg_route_distribution_id") or ""
                if exp_id:
                    a["export_drg_route_distribution_name"] = dist_name_map.get(exp_id, "")
                    dist_used_by_att.setdefault(exp_id, []).append(aname)

            for r in rt_list:
                r["assigned_attachments"] = rt_used_by.get(r["id"], [])
                r["is_autogenerated"] = bool(r.get("is_default_for")) or str(r.get("display_name", "")).startswith("Autogenerated")
                imp_id = r.get("import_drg_route_distribution_id") or ""
                if imp_id:
                    dist_used_by_rt.setdefault(imp_id, []).append(r["display_name"])

            for ds in dist_list:
                ds["is_autogenerated"] = bool(ds.get("is_default_export")) or str(ds.get("display_name", "")).startswith("Autogenerated")
                ds["used_by_route_tables"] = dist_used_by_rt.get(ds["id"], [])
                ds["used_by_attachments"] = dist_used_by_att.get(ds["id"], [])

            drg_att_by_drg[drg_id] = atts_final
            drg_obj["attachments"] = atts_final
            drg_obj["route_tables"] = rt_list
            drg_obj["route_distributions"] = dist_list
            drg_obj["default_drg_route_tables_named"] = {
                k: drg_rt_name_map.get(v, v) for k, v in def_rts.items() if v
            }
            drg_obj["attachments_count"] = len(atts_final)
            drg_obj["route_tables_count"] = len(rt_list)
            drg_obj["route_distributions_count"] = len(dist_list)
            drg_obj["total_route_rules_count"] = sum(len(r["route_rules"]) for r in rt_list)

    for d_item in drgs_list:
        if "attachments" not in d_item or not d_item["attachments"]:
            d_item["attachments"] = drg_att_by_drg.get(d_item["id"], [])

    # Collect OCI API Gateways, Deployments, APIs & Monitoring Metrics per region/compartment
    for region in regions:
        reg_config = build_oci_config(tenancy, region_override=region)
        try:
            gw_client = oci.apigateway.GatewayClient(reg_config)
            api_client = oci.apigateway.ApiGatewayClient(reg_config)
            dep_client = oci.apigateway.DeploymentClient(reg_config)
            vnet_apigw = oci.core.VirtualNetworkClient(reg_config)
            mon_apigw = oci.monitoring.MonitoringClient(reg_config)
            cert_apigw = oci.certificates_management.CertificatesManagementClient(reg_config) if hasattr(oci, "certificates_management") else None
            apigw_cert_cache: Dict[str, dict] = {}
        except Exception:
            continue

        sub_name_map: Dict[str, str] = {}
        nsg_name_map: Dict[str, str] = {}
        for comp_id in compartments:
            try:
                for s in _safe_list_all(vnet_apigw.list_subnets, compartment_id=comp_id):
                    sub_name_map[s.id] = s.display_name or s.id
            except Exception:
                pass
            try:
                for n in _safe_list_all(vnet_apigw.list_network_security_groups, compartment_id=comp_id):
                    nsg_name_map[n.id] = n.display_name or n.id
            except Exception:
                pass

        for comp_id, comp_name in compartments.items():
            comp_gws = []
            try:
                comp_gws = _safe_list_all(gw_client.list_gateways, compartment_id=comp_id)
            except Exception:
                comp_gws = []

            comp_deps = []
            try:
                comp_deps = _safe_list_all(dep_client.list_deployments, compartment_id=comp_id)
            except Exception:
                comp_deps = []

            gw_by_id: Dict[str, dict] = {}
            deps_by_gw: Dict[str, List[dict]] = {}
            for dep in comp_deps:
                gid = getattr(dep, "gateway_id", "") or ""
                dep_item = {
                    "id": dep.id,
                    "display_name": getattr(dep, "display_name", "") or "-",
                    "path_prefix": getattr(dep, "path_prefix", "") or "/",
                    "endpoint": getattr(dep, "endpoint", "") or "-",
                    "gateway_id": gid,
                    "lifecycle_state": getattr(dep, "lifecycle_state", "") or "-",
                    "time_created": _serialize_dt(getattr(dep, "time_created", None)),
                }
                deps_by_gw.setdefault(gid, []).append(dep_item)

            for gw in comp_gws:
                ca_list = []
                for ca in (getattr(gw, "ca_bundles", None) or []):
                    ca_list.append({
                        "type": getattr(ca, "type", "") or "CA_BUNDLE",
                        "ca_bundle_id": getattr(ca, "ca_bundle_id", "") or "",
                        "certificate_authority_id": getattr(ca, "certificate_authority_id", "") or "",
                    })
                ips = [getattr(ip, "ip_address", "") for ip in (getattr(gw, "ip_addresses", None) or []) if getattr(ip, "ip_address", None)]
                sub_id = getattr(gw, "subnet_id", "") or ""
                nsg_ids = list(getattr(gw, "network_security_group_ids", None) or [])

                # Live OCI Monitoring metrics for API Gateway
                gw_metrics = {"http_requests": None, "http_responses": None, "latency_ms": None, "internal_errors": None}
                for mname, mkey in [("HttpRequests", "http_requests"), ("HttpResponses", "http_responses"), ("Latency", "latency_ms"), ("InternalErrors", "internal_errors")]:
                    try:
                        end_dt = datetime.now(timezone.utc)
                        start_dt = end_dt - timedelta(minutes=15)
                        det = oci.monitoring.models.SummarizeMetricsDataDetails(
                            namespace="oci_apigateway",
                            query=f'{mname}[5m]{{resourceId = "{gw.id}"}}.sum()' if "Latency" not in mname else f'{mname}[5m]{{resourceId = "{gw.id}"}}.mean()',
                            start_time=start_dt,
                            end_time=end_dt,
                            resolution="5m",
                        )
                        mresp = mon_apigw.summarize_metrics_data(compartment_id=comp_id, summarize_metrics_data_details=det)
                        for mi in (mresp.data or []):
                            pts = getattr(mi, "aggregated_datapoints", None) or []
                            if pts and getattr(pts[-1], "value", None) is not None:
                                gw_metrics[mkey] = round(float(pts[-1].value), 2)
                    except Exception:
                        pass

                gw_cert_id = getattr(gw, "certificate_id", "") or ""
                gw_cert_info = _fetch_oci_cert_details(cert_apigw, gw_cert_id, apigw_cert_cache) if gw_cert_id else {}
                gw_obj = {
                    "id": gw.id,
                    "display_name": getattr(gw, "display_name", "") or "-",
                    "endpoint_type": getattr(gw, "endpoint_type", "") or "PUBLIC",
                    "hostname": getattr(gw, "hostname", "") or "-",
                    "ip_addresses": ips,
                    "subnet_id": sub_id,
                    "subnet_name": sub_name_map.get(sub_id, sub_id or "-"),
                    "nsg_names": [nsg_name_map.get(nid, nid) for nid in nsg_ids],
                    "certificate_id": gw_cert_id,
                    "certificate_info": gw_cert_info,
                    "ca_bundles": ca_list,
                    "deployments": deps_by_gw.get(gw.id, []),
                    "deployments_count": len(deps_by_gw.get(gw.id, [])),
                    "metrics": gw_metrics,
                    "lifecycle_state": getattr(gw, "lifecycle_state", "") or "-",
                    "time_created": _serialize_dt(getattr(gw, "time_created", None)),
                    "compartment_id": comp_id,
                    "compartment_name": comp_name,
                    "region": region,
                    "tenancy_id": t_id,
                    "tenancy_name": t_name,
                }
                gw_by_id[gw.id] = gw_obj
                api_gateways_list.append(gw_obj)

            comp_apis = []
            try:
                comp_apis = _safe_list_all(api_client.list_apis, compartment_id=comp_id)
            except Exception:
                comp_apis = []

            for api in comp_apis:
                # Match deployments & CAs in the same compartment/gateway
                api_deps = []
                for dep in comp_deps:
                    gobj = gw_by_id.get(getattr(dep, "gateway_id", "") or "", {})
                    api_deps.append({
                        "id": dep.id,
                        "display_name": getattr(dep, "display_name", "") or "-",
                        "path_prefix": getattr(dep, "path_prefix", "") or "/",
                        "endpoint": getattr(dep, "endpoint", "") or "-",
                        "gateway_name": gobj.get("display_name") or getattr(dep, "gateway_id", "-"),
                        "lifecycle_state": getattr(dep, "lifecycle_state", "") or "-",
                        "time_created": _serialize_dt(getattr(dep, "time_created", None)),
                    })
                ca_entries = []
                for gobj in gw_by_id.values():
                    if gobj.get("certificate_id") or gobj.get("ca_bundles"):
                        ca_entries.append({
                            "gateway_name": gobj["display_name"],
                            "certificate_id": gobj.get("certificate_id") or "",
                            "ca_bundles": gobj.get("ca_bundles") or [],
                        })
                # Aggregate monitoring across compartment gateways
                agg_mon = {"http_requests": None, "http_responses": None, "latency_ms": None, "internal_errors": None}
                for gobj in gw_by_id.values():
                    gm = gobj.get("metrics") or {}
                    for k in agg_mon:
                        if gm.get(k) is not None:
                            agg_mon[k] = round((agg_mon[k] or 0) + gm[k], 2)

                apis_list.append({
                    "id": api.id,
                    "display_name": getattr(api, "display_name", "") or "-",
                    "specification_type": getattr(api, "specification_type", "") or "OpenAPI",
                    "lifecycle_state": getattr(api, "lifecycle_state", "") or "-",
                    "time_created": _serialize_dt(getattr(api, "time_created", None)),
                    "deployments": api_deps,
                    "certificate_authorities": ca_entries,
                    "monitoring": agg_mon,
                    "compartment_id": comp_id,
                    "compartment_name": comp_name,
                    "region": region,
                    "tenancy_id": t_id,
                    "tenancy_name": t_name,
                })

        # Container Engine for Kubernetes (OKE) Clusters, Node Pools, Virtual Node Pools, Addons & Work Requests
        try:
            oke_client = oci.container_engine.ContainerEngineClient(reg_config)
            mon_oke = oci.monitoring.MonitoringClient(reg_config)

            def _oke_metric(comp_ocid: str, ns: str, m_name: str, d_key: str, d_val: str, stat: str = "mean") -> Optional[float]:
                try:
                    end_t = datetime.now(timezone.utc)
                    start_t = end_t - timedelta(minutes=60)
                    q = f'{m_name}[5m]{{{d_key} = "{d_val}"}}.{stat}()'
                    det = oci.monitoring.models.SummarizeMetricsDataDetails(
                        namespace=ns, query=q, start_time=start_t, end_time=end_t, resolution="5m"
                    )
                    res = mon_oke.summarize_metrics_data(compartment_id=comp_ocid, summarize_metrics_data_details=det).data
                    if not res:
                        return None
                    pts = getattr(res[0], "aggregated_datapoints", None) or []
                    if not pts:
                        return None
                    val = getattr(pts[-1], "value", None)
                    return round(float(val), 2) if val is not None else None
                except Exception:
                    return None
            vcn_name_oke: Dict[str, str] = {}
            for comp_id in compartments:
                try:
                    for v_oke in _safe_list_all(vnet_apigw.list_vcns, compartment_id=comp_id):
                        vcn_name_oke[v_oke.id] = v_oke.display_name or v_oke.id
                except Exception:
                    pass

            for comp_id, comp_name in compartments.items():
                try:
                    c_summaries = _safe_list_all(oke_client.list_clusters, compartment_id=comp_id)
                except Exception:
                    c_summaries = []
                for c_sum in c_summaries:
                    if str(getattr(c_sum, "lifecycle_state", "")).upper() == "DELETED":
                        continue
                    c_obj = c_sum
                    try:
                        c_obj = oke_client.get_cluster(cluster_id=c_sum.id).data
                    except Exception:
                        pass

                    eps = getattr(c_obj, "endpoints", None)
                    ep_cfg = getattr(c_obj, "endpoint_config", None)
                    opts = getattr(c_obj, "options", None)
                    k8s_net = getattr(opts, "kubernetes_network_config", None) if opts else None
                    c_meta = getattr(c_obj, "metadata", None)
                    ep_sub_id = getattr(ep_cfg, "subnet_id", "") if ep_cfg else ""
                    ep_nsg_ids = list(getattr(ep_cfg, "nsg_ids", None) or []) if ep_cfg else []
                    lb_sub_ids = list(getattr(opts, "service_lb_subnet_ids", None) or []) if opts else []
                    vcn_id = getattr(c_obj, "vcn_id", "") or ""

                    # Node Pools
                    node_pools_data: List[dict] = []
                    try:
                        np_sums = _safe_list_all(oke_client.list_node_pools, compartment_id=comp_id, cluster_id=c_sum.id)
                    except Exception:
                        np_sums = []
                    for np_sum in np_sums:
                        np_obj = np_sum
                        try:
                            np_obj = oke_client.get_node_pool(node_pool_id=np_sum.id).data
                        except Exception:
                            pass
                        nsc = getattr(np_obj, "node_shape_config", None)
                        nsd = getattr(np_obj, "node_source_details", None)
                        np_cfg = getattr(np_obj, "node_config_details", None)
                        np_subs = list(getattr(np_obj, "subnet_ids", None) or [])
                        if not np_subs and np_cfg:
                            np_subs = [getattr(pc, "subnet_id", "") for pc in (getattr(np_cfg, "placement_configs", None) or []) if getattr(pc, "subnet_id", None)]
                        np_nsgs = list(getattr(np_cfg, "nsg_ids", None) or []) if np_cfg else []
                        nodes_list: List[dict] = []
                        for nd in (getattr(np_obj, "nodes", None) or []):
                            nd_id = getattr(nd, "id", "") or ""
                            nd_cpu = _oke_metric(comp_id, "oci_computeagent", "CpuUtilization", "resourceId", nd_id, "mean") if nd_id else None
                            nd_mem = _oke_metric(comp_id, "oci_computeagent", "MemoryUtilization", "resourceId", nd_id, "mean") if nd_id else None
                            nd_load = _oke_metric(comp_id, "oci_computeagent", "LoadAverage", "resourceId", nd_id, "mean") if nd_id else None
                            nd_riops = _oke_metric(comp_id, "oci_computeagent", "DiskIopsRead", "resourceId", nd_id, "mean") if nd_id else None
                            nd_wiops = _oke_metric(comp_id, "oci_computeagent", "DiskIopsWritten", "resourceId", nd_id, "mean") if nd_id else None
                            nd_nin = _oke_metric(comp_id, "oci_computeagent", "NetworksBytesIn", "resourceId", nd_id, "mean") if nd_id else None
                            nd_nout = _oke_metric(comp_id, "oci_computeagent", "NetworksBytesOut", "resourceId", nd_id, "mean") if nd_id else None
                            nodes_list.append({
                                "id": nd_id,
                                "name": getattr(nd, "name", "") or "-",
                                "private_ip": getattr(nd, "private_ip", "") or "-",
                                "public_ip": getattr(nd, "public_ip", "") or "-",
                                "availability_domain": getattr(nd, "availability_domain", "") or "-",
                                "fault_domain": getattr(nd, "fault_domain", "") or "-",
                                "kubernetes_version": getattr(nd, "kubernetes_version", "") or "-",
                                "lifecycle_state": getattr(nd, "lifecycle_state", "") or "-",
                                "lifecycle_details": getattr(nd, "lifecycle_details", "") or "",
                                "subnet_id": getattr(nd, "subnet_id", "") or "",
                                "subnet_name": sub_name_map.get(getattr(nd, "subnet_id", "") or "", getattr(nd, "subnet_id", "") or "-"),
                                "cpu_percent": nd_cpu,
                                "memory_percent": nd_mem,
                                "load_average": nd_load,
                                "disk_read_iops": nd_riops,
                                "disk_write_iops": nd_wiops,
                                "net_in_kbps": round(nd_nin / 1024.0, 2) if nd_nin is not None else None,
                                "net_out_kbps": round(nd_nout / 1024.0, 2) if nd_nout is not None else None,
                            })
                        node_pools_data.append({
                            "id": getattr(np_obj, "id", "") or "",
                            "name": getattr(np_obj, "name", "") or "-",
                            "kubernetes_version": getattr(np_obj, "kubernetes_version", "") or "-",
                            "node_shape": getattr(np_obj, "node_shape", "") or "-",
                            "ocpus": getattr(nsc, "ocpus", None) if nsc else None,
                            "memory_in_gbs": getattr(nsc, "memory_in_gbs", None) if nsc else None,
                            "boot_volume_size_in_gbs": getattr(nsd, "boot_volume_size_in_gbs", None) if nsd else None,
                            "node_count": getattr(np_cfg, "size", None) if np_cfg else len(nodes_list),
                            "quantity_per_subnet": getattr(np_obj, "quantity_per_subnet", None),
                            "subnet_names": [sub_name_map.get(sid, sid) for sid in np_subs],
                            "nsg_names": [nsg_name_map.get(nid, nid) for nid in np_nsgs],
                            "nodes": nodes_list,
                            "lifecycle_state": getattr(np_obj, "lifecycle_state", "") or "-",
                            "lifecycle_details": getattr(np_obj, "lifecycle_details", "") or "",
                            "freeform_tags": getattr(np_obj, "freeform_tags", None) or {},
                            "defined_tags": getattr(np_obj, "defined_tags", None) or {},
                        })

                    # Virtual Node Pools
                    vnp_data: List[dict] = []
                    try:
                        for vnp in _safe_list_all(oke_client.list_virtual_node_pools, compartment_id=comp_id, cluster_id=c_sum.id):
                            pod_cfg = getattr(vnp, "pod_configuration", None)
                            vnp_data.append({
                                "id": getattr(vnp, "id", "") or "",
                                "display_name": getattr(vnp, "display_name", "") or "-",
                                "size": getattr(vnp, "size", None),
                                "pod_shape": getattr(pod_cfg, "shape", "") if pod_cfg else "-",
                                "pod_subnet": sub_name_map.get(getattr(pod_cfg, "subnet_id", "") or "", "-") if pod_cfg else "-",
                                "lifecycle_state": getattr(vnp, "lifecycle_state", "") or "-",
                                "time_created": _serialize_dt(getattr(vnp, "time_created", None)),
                            })
                    except Exception:
                        pass

                    # Addons
                    addons_data: List[dict] = []
                    try:
                        for ad in _safe_list_all(oke_client.list_addons, cluster_id=c_sum.id):
                            ad_err = getattr(ad, "addon_error", None)
                            addons_data.append({
                                "name": getattr(ad, "name", "") or "-",
                                "current_installed_version": getattr(ad, "current_installed_version", "") or "-",
                                "lifecycle_state": getattr(ad, "lifecycle_state", "") or "-",
                                "error_message": getattr(ad_err, "message", "") if ad_err else "",
                            })
                    except Exception:
                        pass

                    # Work Requests
                    wr_data: List[dict] = []
                    try:
                        for wr in _safe_list_all(oke_client.list_work_requests, compartment_id=comp_id, resource_id=c_sum.id)[:25]:
                            wr_data.append({
                                "id": getattr(wr, "id", "") or "",
                                "operation_type": getattr(wr, "operation_type", "") or "-",
                                "status": getattr(wr, "status", "") or "-",
                                "time_accepted": _serialize_dt(getattr(wr, "time_accepted", None)),
                                "time_started": _serialize_dt(getattr(wr, "time_started", None)),
                                "time_finished": _serialize_dt(getattr(wr, "time_finished", None)),
                            })
                    except Exception:
                        pass

                    ipc = getattr(c_obj, "image_policy_config", None)
                    ipc_enabled = bool(getattr(ipc, "is_policy_enabled", False)) if ipc else False
                    ipc_keys = [getattr(k, "kms_key_id", "") for k in (getattr(ipc, "key_details", None) or []) if getattr(k, "kms_key_id", "")] if ipc else []
                    oke_metrics_data = {
                        "api_server_requests": _oke_metric(comp_id, "oci_oke", "APIServerRequestCount", "resourceId", c_sum.id, "sum"),
                        "api_server_latency_ms": _oke_metric(comp_id, "oci_oke", "APIServerRequestDuration", "resourceId", c_sum.id, "mean"),
                        "api_server_responses": _oke_metric(comp_id, "oci_oke", "APIServerResponseCount", "resourceId", c_sum.id, "sum"),
                        "unschedulable_pods": _oke_metric(comp_id, "oci_oke", "UnschedulablePods", "resourceId", c_sum.id, "mean"),
                        "node_state": _oke_metric(comp_id, "oci_oke", "NodeState", "resourceId", c_sum.id, "mean"),
                        "node_condition": _oke_metric(comp_id, "oci_oke", "KubernetesNodeCondition", "resourceId", c_sum.id, "mean"),
                    }

                    # In-cluster Kubernetes Pods & Deployments (read-only via OKE presigned token)
                    k8s_pods: List[dict] = []
                    k8s_deployments: List[dict] = []
                    try:
                        ep_host = (getattr(eps, "public_endpoint", None) or getattr(eps, "private_endpoint", None) or "").strip()
                        if ep_host and ep_host != "-":
                            oke_signer = oci.signer.Signer(
                                tenancy=reg_config["tenancy"],
                                user=reg_config["user"],
                                fingerprint=reg_config["fingerprint"],
                                private_key_file_location=None,
                                private_key_content=reg_config["key_content"],
                                pass_phrase=reg_config.get("pass_phrase"),
                            )
                            tok_url = f"https://containerengine.{region}.oci.oraclecloud.com/cluster_request/{c_sum.id}"
                            tok_req = requests.Request("GET", tok_url).prepare()
                            oke_signer(tok_req)
                            presigned = f"{tok_url}?authorization={quote(tok_req.headers['authorization'])}&date={quote(tok_req.headers['date'])}"
                            k8s_tok = base64.b64encode(presigned.encode("utf-8")).decode("utf-8")
                            k8s_hdrs = {"Authorization": f"Bearer {k8s_tok}"}
                            pr = requests.get(f"https://{ep_host}/api/v1/pods", headers=k8s_hdrs, verify=False, timeout=6)
                            if pr.status_code == 200:
                                for pod in (pr.json().get("items") or []):
                                    pmeta = pod.get("metadata") or {}
                                    pspec = pod.get("spec") or {}
                                    pst = pod.get("status") or {}
                                    cs = pst.get("containerStatuses") or []
                                    total_c = len(cs) or len(pspec.get("containers") or [])
                                    ready_c = sum(1 for x in cs if x.get("ready"))
                                    restarts = sum(int(x.get("restartCount") or 0) for x in cs)
                                    wait_reasons = [
                                        ((x.get("state") or {}).get("waiting") or {}).get("reason")
                                        for x in cs
                                        if ((x.get("state") or {}).get("waiting") or {}).get("reason")
                                    ]
                                    phase_disp = wait_reasons[0] if wait_reasons else (pst.get("phase") or "-")
                                    k8s_pods.append({
                                        "namespace": pmeta.get("namespace") or "default",
                                        "name": pmeta.get("name") or "-",
                                        "status": phase_disp,
                                        "ready": f"{ready_c}/{total_c}",
                                        "restarts": restarts,
                                        "node_name": pspec.get("nodeName") or "-",
                                        "pod_ip": pst.get("podIP") or "-",
                                        "created": pmeta.get("creationTimestamp") or "",
                                    })
                            dr = requests.get(f"https://{ep_host}/apis/apps/v1/deployments", headers=k8s_hdrs, verify=False, timeout=6)
                            if dr.status_code == 200:
                                for dep in (dr.json().get("items") or []):
                                    dmeta = dep.get("metadata") or {}
                                    dspec = dep.get("spec") or {}
                                    dst = dep.get("status") or {}
                                    k8s_deployments.append({
                                        "namespace": dmeta.get("namespace") or "default",
                                        "name": dmeta.get("name") or "-",
                                        "desired": int(dspec.get("replicas") or 0),
                                        "ready": int(dst.get("readyReplicas") or 0),
                                        "available": int(dst.get("availableReplicas") or 0),
                                        "updated": int(dst.get("updatedReplicas") or 0),
                                        "created": dmeta.get("creationTimestamp") or "",
                                    })
                    except Exception:
                        pass

                    kubernetes_clusters_list.append({
                        "id": c_sum.id,
                        "display_name": getattr(c_obj, "name", "") or c_sum.id,
                        "cluster_type": getattr(c_obj, "type", "") or "BASIC_CLUSTER",
                        "kubernetes_version": getattr(c_obj, "kubernetes_version", "") or "-",
                        "available_kubernetes_upgrades": list(getattr(c_obj, "available_kubernetes_upgrades", None) or []),
                        "kms_key_id": getattr(c_obj, "kms_key_id", None) or "Oracle-managed",
                        "image_policy_enabled": ipc_enabled,
                        "image_policy_keys": ipc_keys,
                        "oke_metrics": oke_metrics_data,
                        "k8s_pods": k8s_pods,
                        "k8s_deployments": k8s_deployments,
                        "vcn_id": vcn_id,
                        "vcn_name": vcn_name_oke.get(vcn_id, vcn_id or "-"),
                        "lifecycle_state": getattr(c_obj, "lifecycle_state", "") or "-",
                        "lifecycle_details": getattr(c_obj, "lifecycle_details", "") or "",
                        "time_created": _serialize_dt(getattr(c_meta, "time_created", None)) if c_meta else "",
                        "created_by": getattr(c_meta, "created_by_user", "") if c_meta else "",
                        "endpoints": {
                            "kubernetes": getattr(eps, "kubernetes", "") if eps else "-",
                            "private_endpoint": getattr(eps, "private_endpoint", "") if eps else "-",
                            "public_endpoint": getattr(eps, "public_endpoint", "") if eps else "-",
                            "vcn_hostname_endpoint": getattr(eps, "vcn_hostname_endpoint", "") if eps else "-",
                        },
                        "endpoint_subnet_name": sub_name_map.get(ep_sub_id, ep_sub_id or "-"),
                        "endpoint_public_ip_enabled": bool(getattr(ep_cfg, "is_public_ip_enabled", False)) if ep_cfg else False,
                        "endpoint_nsg_names": [nsg_name_map.get(nid, nid) for nid in ep_nsg_ids],
                        "service_lb_subnet_names": [sub_name_map.get(sid, sid) for sid in lb_sub_ids],
                        "pods_cidr": getattr(k8s_net, "pods_cidr", "") if k8s_net else "-",
                        "services_cidr": getattr(k8s_net, "services_cidr", "") if k8s_net else "-",
                        "cni_type": getattr(getattr(c_obj, "cluster_pod_network_options", [None])[0] if getattr(c_obj, "cluster_pod_network_options", None) else None, "cni_type", "") or "FLANNEL_OVERLAY",
                        "node_pools": node_pools_data,
                        "virtual_node_pools": vnp_data,
                        "addons": addons_data,
                        "work_requests": wr_data,
                        "freeform_tags": getattr(c_obj, "freeform_tags", None) or {},
                        "defined_tags": getattr(c_obj, "defined_tags", None) or {},
                        "compartment_id": comp_id,
                        "compartment_name": comp_name,
                        "region": region,
                        "tenancy_id": t_id,
                        "tenancy_name": t_name,
                    })
        except Exception:
            pass

        # FastConnect: Virtual Circuits, Cross-Connect Groups, Cross-Connects
        drg_name_lookup = {d["id"]: d["display_name"] for d in drgs_list if d.get("region") == region}
        ccg_name_lookup: Dict[str, str] = {}
        for comp_id, comp_name in compartments.items():
            try:
                for ccg in _safe_list_all(vnet.list_cross_connect_groups, compartment_id=comp_id):
                    ccg_name_lookup[ccg.id] = getattr(ccg, "display_name", "") or ccg.id
                    macsec = getattr(ccg, "macsec_properties", None)
                    cross_connect_groups_list.append({
                        "id": ccg.id,
                        "display_name": getattr(ccg, "display_name", "") or ccg.id,
                        "lifecycle_state": getattr(ccg, "lifecycle_state", "") or "-",
                        "customer_reference_name": getattr(ccg, "customer_reference_name", "") or "-",
                        "oci_physical_device_name": getattr(ccg, "oci_physical_device_name", "") or "-",
                        "oci_logical_device_name": getattr(ccg, "oci_logical_device_name", "") or "-",
                        "minimum_links": getattr(ccg, "minimum_links", None),
                        "macsec_state": getattr(macsec, "state", "") if macsec else "DISABLED",
                        "is_qos_enabled": bool(getattr(ccg, "is_qos_enabled", False)),
                        "time_created": _serialize_dt(getattr(ccg, "time_created", None)),
                        "freeform_tags": getattr(ccg, "freeform_tags", None) or {},
                        "defined_tags": getattr(ccg, "defined_tags", None) or {},
                        "compartment_id": comp_id,
                        "compartment_name": comp_name,
                        "region": region,
                        "tenancy_id": t_id,
                        "tenancy_name": t_name,
                    })
                try:
                    wpol_col = waf_client.list_web_app_firewall_policies(compartment_id=comp_id).data
                    for wp_sum in (getattr(wpol_col, "items", None) or []):
                        pid = getattr(wp_sum, "id", "") or ""
                        if not pid:
                            continue
                        wpol = waf_policy_cache.get(pid)
                        if not wpol:
                            try:
                                wp = waf_client.get_web_app_firewall_policy(web_app_firewall_policy_id=pid).data
                                actions = [
                                    {"name": getattr(a, "name", "") or "-", "type": getattr(a, "type", "") or "-", "code": getattr(a, "code", None)}
                                    for a in (getattr(wp, "actions", None) or [])
                                ]
                                rac = getattr(wp, "request_access_control", None)
                                rac_rules = [
                                    {"name": getattr(r, "name", "") or "-", "type": getattr(r, "type", "") or "-", "action_name": getattr(r, "action_name", "") or "-", "condition": getattr(r, "condition", "") or "", "condition_language": getattr(r, "condition_language", "") or ""}
                                    for r in (getattr(rac, "rules", None) or [])
                                ] if rac else []
                                rrl = getattr(wp, "request_rate_limiting", None)
                                rrl_rules = [
                                    {"name": getattr(r, "name", "") or "-", "action_name": getattr(r, "action_name", "") or "-", "condition": getattr(r, "condition", "") or "", "configurations": [f"{getattr(c, 'requests_limit', '-')} req / {getattr(c, 'period_in_seconds', '-')}s" for c in (getattr(r, "configurations", None) or [])]}
                                    for r in (getattr(rrl, "rules", None) or [])
                                ] if rrl else []
                                rprot = getattr(wp, "request_protection", None)
                                rprot_rules = [
                                    {"name": getattr(r, "name", "") or "-", "action_name": getattr(r, "action_name", "") or "-", "is_body_inspection_enabled": bool(getattr(r, "is_body_inspection_enabled", False)), "protection_capabilities_count": len(getattr(r, "protection_capabilities", None) or [])}
                                    for r in (getattr(rprot, "rules", None) or [])
                                ] if rprot else []
                                resp_ac = getattr(wp, "response_access_control", None)
                                resp_ac_rules = [
                                    {"name": getattr(r, "name", "") or "-", "type": getattr(r, "type", "") or "-", "action_name": getattr(r, "action_name", "") or "-", "condition": getattr(r, "condition", "") or ""}
                                    for r in (getattr(resp_ac, "rules", None) or [])
                                ] if resp_ac else []
                                resp_prot = getattr(wp, "response_protection", None)
                                resp_prot_rules = [
                                    {"name": getattr(r, "name", "") or "-", "action_name": getattr(r, "action_name", "") or "-", "is_body_inspection_enabled": bool(getattr(r, "is_body_inspection_enabled", False)), "protection_capabilities_count": len(getattr(r, "protection_capabilities", None) or [])}
                                    for r in (getattr(resp_prot, "rules", None) or [])
                                ] if resp_prot else []
                                wpol = {
                                    "id": pid,
                                    "display_name": getattr(wp, "display_name", "") or pid,
                                    "lifecycle_state": getattr(wp, "lifecycle_state", "") or "-",
                                    "actions": actions,
                                    "default_access_action": getattr(rac, "default_action_name", "") if rac else "-",
                                    "access_control_rules": rac_rules,
                                    "rate_limiting_rules": rrl_rules,
                                    "protection_rules": rprot_rules,
                                    "response_access_control_rules": resp_ac_rules,
                                    "response_protection_rules": resp_prot_rules,
                                }
                                waf_policy_cache[pid] = wpol
                            except Exception:
                                wpol = {"id": pid, "display_name": getattr(wp_sum, "display_name", "") or pid, "lifecycle_state": getattr(wp_sum, "lifecycle_state", "") or "-"}
                        att_fws = [
                            {
                                "firewall_id": fw["id"],
                                "firewall_name": fw["display_name"],
                                "load_balancer_id": fw["load_balancer_id"],
                                "load_balancer_name": fw["load_balancer_name"],
                            }
                            for fw in waf_firewalls
                            if (fw.get("policy") or {}).get("id") == pid
                        ]
                        waf_policies.append({
                            "id": pid,
                            "display_name": wpol.get("display_name") or pid,
                            "lifecycle_state": wpol.get("lifecycle_state") or getattr(wp_sum, "lifecycle_state", "") or "-",
                            "attached_firewalls": att_fws,
                            "policy": wpol,
                            "compartment_id": comp_id,
                            "compartment_name": comp_name,
                            "region": region,
                            "tenancy_id": t_id,
                            "tenancy_name": t_name,
                        })
                except Exception:
                    pass
            except Exception:
                pass
            try:
                for cc in _safe_list_all(vnet.list_cross_connects, compartment_id=comp_id):
                    cc_status = {}
                    try:
                        st_obj = vnet.get_cross_connect_status(cross_connect_id=cc.id).data
                        cc_status = {
                            "interface_state": getattr(st_obj, "interface_state", "") or "-",
                            "light_level_ind_bm": getattr(st_obj, "light_level_ind_bm", None),
                            "light_level_indicator": getattr(st_obj, "light_level_indicator", "") or "-",
                            "encryption_status": getattr(st_obj, "encryption_status", "") or "-",
                        }
                    except Exception:
                        pass
                    ccg_id = getattr(cc, "cross_connect_group_id", "") or ""
                    cross_connects_list.append({
                        "id": cc.id,
                        "display_name": getattr(cc, "display_name", "") or cc.id,
                        "lifecycle_state": getattr(cc, "lifecycle_state", "") or "-",
                        "location_name": getattr(cc, "location_name", "") or "-",
                        "port_name": getattr(cc, "port_name", "") or "-",
                        "port_speed_shape_name": getattr(cc, "port_speed_shape_name", "") or "-",
                        "cross_connect_group_id": ccg_id,
                        "cross_connect_group_name": ccg_name_lookup.get(ccg_id, ccg_id or "Standalone"),
                        "oci_physical_device_name": getattr(cc, "oci_physical_device_name", "") or "-",
                        "oci_logical_device_name": getattr(cc, "oci_logical_device_name", "") or "-",
                        "interface_name": getattr(cc, "interface_name", "") or "-",
                        "customer_reference_name": getattr(cc, "customer_reference_name", "") or "-",
                        "status_info": cc_status,
                        "time_created": _serialize_dt(getattr(cc, "time_created", None)),
                        "freeform_tags": getattr(cc, "freeform_tags", None) or {},
                        "defined_tags": getattr(cc, "defined_tags", None) or {},
                        "compartment_id": comp_id,
                        "compartment_name": comp_name,
                        "region": region,
                        "tenancy_id": t_id,
                        "tenancy_name": t_name,
                    })
                try:
                    wpol_col = waf_client.list_web_app_firewall_policies(compartment_id=comp_id).data
                    for wp_sum in (getattr(wpol_col, "items", None) or []):
                        pid = getattr(wp_sum, "id", "") or ""
                        if not pid:
                            continue
                        wpol = waf_policy_cache.get(pid)
                        if not wpol:
                            try:
                                wp = waf_client.get_web_app_firewall_policy(web_app_firewall_policy_id=pid).data
                                actions = [
                                    {"name": getattr(a, "name", "") or "-", "type": getattr(a, "type", "") or "-", "code": getattr(a, "code", None)}
                                    for a in (getattr(wp, "actions", None) or [])
                                ]
                                rac = getattr(wp, "request_access_control", None)
                                rac_rules = [
                                    {"name": getattr(r, "name", "") or "-", "type": getattr(r, "type", "") or "-", "action_name": getattr(r, "action_name", "") or "-", "condition": getattr(r, "condition", "") or "", "condition_language": getattr(r, "condition_language", "") or ""}
                                    for r in (getattr(rac, "rules", None) or [])
                                ] if rac else []
                                rrl = getattr(wp, "request_rate_limiting", None)
                                rrl_rules = [
                                    {"name": getattr(r, "name", "") or "-", "action_name": getattr(r, "action_name", "") or "-", "condition": getattr(r, "condition", "") or "", "configurations": [f"{getattr(c, 'requests_limit', '-')} req / {getattr(c, 'period_in_seconds', '-')}s" for c in (getattr(r, "configurations", None) or [])]}
                                    for r in (getattr(rrl, "rules", None) or [])
                                ] if rrl else []
                                rprot = getattr(wp, "request_protection", None)
                                rprot_rules = [
                                    {"name": getattr(r, "name", "") or "-", "action_name": getattr(r, "action_name", "") or "-", "is_body_inspection_enabled": bool(getattr(r, "is_body_inspection_enabled", False)), "protection_capabilities_count": len(getattr(r, "protection_capabilities", None) or [])}
                                    for r in (getattr(rprot, "rules", None) or [])
                                ] if rprot else []
                                resp_ac = getattr(wp, "response_access_control", None)
                                resp_ac_rules = [
                                    {"name": getattr(r, "name", "") or "-", "type": getattr(r, "type", "") or "-", "action_name": getattr(r, "action_name", "") or "-", "condition": getattr(r, "condition", "") or ""}
                                    for r in (getattr(resp_ac, "rules", None) or [])
                                ] if resp_ac else []
                                resp_prot = getattr(wp, "response_protection", None)
                                resp_prot_rules = [
                                    {"name": getattr(r, "name", "") or "-", "action_name": getattr(r, "action_name", "") or "-", "is_body_inspection_enabled": bool(getattr(r, "is_body_inspection_enabled", False)), "protection_capabilities_count": len(getattr(r, "protection_capabilities", None) or [])}
                                    for r in (getattr(resp_prot, "rules", None) or [])
                                ] if resp_prot else []
                                wpol = {
                                    "id": pid,
                                    "display_name": getattr(wp, "display_name", "") or pid,
                                    "lifecycle_state": getattr(wp, "lifecycle_state", "") or "-",
                                    "actions": actions,
                                    "default_access_action": getattr(rac, "default_action_name", "") if rac else "-",
                                    "access_control_rules": rac_rules,
                                    "rate_limiting_rules": rrl_rules,
                                    "protection_rules": rprot_rules,
                                    "response_access_control_rules": resp_ac_rules,
                                    "response_protection_rules": resp_prot_rules,
                                }
                                waf_policy_cache[pid] = wpol
                            except Exception:
                                wpol = {"id": pid, "display_name": getattr(wp_sum, "display_name", "") or pid, "lifecycle_state": getattr(wp_sum, "lifecycle_state", "") or "-"}
                        att_fws = [
                            {
                                "firewall_id": fw["id"],
                                "firewall_name": fw["display_name"],
                                "load_balancer_id": fw["load_balancer_id"],
                                "load_balancer_name": fw["load_balancer_name"],
                            }
                            for fw in waf_firewalls
                            if (fw.get("policy") or {}).get("id") == pid
                        ]
                        waf_policies.append({
                            "id": pid,
                            "display_name": wpol.get("display_name") or pid,
                            "lifecycle_state": wpol.get("lifecycle_state") or getattr(wp_sum, "lifecycle_state", "") or "-",
                            "attached_firewalls": att_fws,
                            "policy": wpol,
                            "compartment_id": comp_id,
                            "compartment_name": comp_name,
                            "region": region,
                            "tenancy_id": t_id,
                            "tenancy_name": t_name,
                        })
                except Exception:
                    pass
            except Exception:
                pass
            try:
                for vc in _safe_list_all(vnet.list_virtual_circuits, compartment_id=comp_id):
                    gw_id = getattr(vc, "gateway_id", "") or ""
                    mappings = []
                    for mp in (getattr(vc, "cross_connect_mappings", None) or []):
                        mappings.append({
                            "cross_connect_or_group_id": getattr(mp, "cross_connect_or_cross_connect_group_id", "") or "-",
                            "vlan": getattr(mp, "vlan", None),
                            "customer_bgp_peering_ip": getattr(mp, "customer_bgp_peering_ip", "") or "-",
                            "oracle_bgp_peering_ip": getattr(mp, "oracle_bgp_peering_ip", "") or "-",
                            "customer_bgp_peering_ipv6": getattr(mp, "customer_bgp_peering_ipv6", "") or "-",
                            "oracle_bgp_peering_ipv6": getattr(mp, "oracle_bgp_peering_ipv6", "") or "-",
                        })
                    pub_prefixes = []
                    for pf in (getattr(vc, "public_prefixes", None) or []):
                        pub_prefixes.append({
                            "cidr_block": getattr(pf, "cidr_block", "") or "-",
                            "verification_state": getattr(pf, "verification_state", "") or "-",
                        })
                    if not pub_prefixes and str(getattr(vc, "type", "")).upper() == "PUBLIC":
                        try:
                            for pf in _safe_list_all(vnet.list_virtual_circuit_public_prefixes, virtual_circuit_id=vc.id):
                                pub_prefixes.append({
                                    "cidr_block": getattr(pf, "cidr_block", "") or "-",
                                    "verification_state": getattr(pf, "verification_state", "") or "-",
                                })
                        except Exception:
                            pass
                    virtual_circuits_list.append({
                        "id": vc.id,
                        "display_name": getattr(vc, "display_name", "") or vc.id,
                        "type": getattr(vc, "type", "") or "PRIVATE",
                        "service_type": getattr(vc, "service_type", "") or "-",
                        "lifecycle_state": getattr(vc, "lifecycle_state", "") or "-",
                        "bgp_management": getattr(vc, "bgp_management", "") or "-",
                        "bgp_session_state": getattr(vc, "bgp_session_state", "") or "-",
                        "bgp_ipv6_session_state": getattr(vc, "bgp_ipv6_session_state", "") or "-",
                        "bgp_admin_state": getattr(vc, "bgp_admin_state", "") or "-",
                        "bandwidth_shape_name": getattr(vc, "bandwidth_shape_name", "") or "-",
                        "gateway_id": gw_id,
                        "gateway_name": drg_name_lookup.get(gw_id, gw_id or "-"),
                        "provider_name": getattr(vc, "provider_name", "") or "Colocated / Direct",
                        "provider_service_name": getattr(vc, "provider_service_name", "") or "-",
                        "provider_state": getattr(vc, "provider_state", "") or "-",
                        "customer_asn": getattr(vc, "customer_asn", None) or getattr(vc, "customer_bgp_asn", None),
                        "oracle_bgp_asn": getattr(vc, "oracle_bgp_asn", None),
                        "routing_policy": list(getattr(vc, "routing_policy", None) or []),
                        "ip_mtu": getattr(vc, "ip_mtu", "") or "-",
                        "is_bfd_enabled": bool(getattr(vc, "is_bfd_enabled", False)),
                        "cross_connect_mappings": mappings,
                        "public_prefixes": pub_prefixes,
                        "time_created": _serialize_dt(getattr(vc, "time_created", None)),
                        "freeform_tags": getattr(vc, "freeform_tags", None) or {},
                        "defined_tags": getattr(vc, "defined_tags", None) or {},
                        "compartment_id": comp_id,
                        "compartment_name": comp_name,
                        "region": region,
                        "tenancy_id": t_id,
                        "tenancy_name": t_name,
                    })
                try:
                    wpol_col = waf_client.list_web_app_firewall_policies(compartment_id=comp_id).data
                    for wp_sum in (getattr(wpol_col, "items", None) or []):
                        pid = getattr(wp_sum, "id", "") or ""
                        if not pid:
                            continue
                        wpol = waf_policy_cache.get(pid)
                        if not wpol:
                            try:
                                wp = waf_client.get_web_app_firewall_policy(web_app_firewall_policy_id=pid).data
                                actions = [
                                    {"name": getattr(a, "name", "") or "-", "type": getattr(a, "type", "") or "-", "code": getattr(a, "code", None)}
                                    for a in (getattr(wp, "actions", None) or [])
                                ]
                                rac = getattr(wp, "request_access_control", None)
                                rac_rules = [
                                    {"name": getattr(r, "name", "") or "-", "type": getattr(r, "type", "") or "-", "action_name": getattr(r, "action_name", "") or "-", "condition": getattr(r, "condition", "") or "", "condition_language": getattr(r, "condition_language", "") or ""}
                                    for r in (getattr(rac, "rules", None) or [])
                                ] if rac else []
                                rrl = getattr(wp, "request_rate_limiting", None)
                                rrl_rules = [
                                    {"name": getattr(r, "name", "") or "-", "action_name": getattr(r, "action_name", "") or "-", "condition": getattr(r, "condition", "") or "", "configurations": [f"{getattr(c, 'requests_limit', '-')} req / {getattr(c, 'period_in_seconds', '-')}s" for c in (getattr(r, "configurations", None) or [])]}
                                    for r in (getattr(rrl, "rules", None) or [])
                                ] if rrl else []
                                rprot = getattr(wp, "request_protection", None)
                                rprot_rules = [
                                    {"name": getattr(r, "name", "") or "-", "action_name": getattr(r, "action_name", "") or "-", "is_body_inspection_enabled": bool(getattr(r, "is_body_inspection_enabled", False)), "protection_capabilities_count": len(getattr(r, "protection_capabilities", None) or [])}
                                    for r in (getattr(rprot, "rules", None) or [])
                                ] if rprot else []
                                resp_ac = getattr(wp, "response_access_control", None)
                                resp_ac_rules = [
                                    {"name": getattr(r, "name", "") or "-", "type": getattr(r, "type", "") or "-", "action_name": getattr(r, "action_name", "") or "-", "condition": getattr(r, "condition", "") or ""}
                                    for r in (getattr(resp_ac, "rules", None) or [])
                                ] if resp_ac else []
                                resp_prot = getattr(wp, "response_protection", None)
                                resp_prot_rules = [
                                    {"name": getattr(r, "name", "") or "-", "action_name": getattr(r, "action_name", "") or "-", "is_body_inspection_enabled": bool(getattr(r, "is_body_inspection_enabled", False)), "protection_capabilities_count": len(getattr(r, "protection_capabilities", None) or [])}
                                    for r in (getattr(resp_prot, "rules", None) or [])
                                ] if resp_prot else []
                                wpol = {
                                    "id": pid,
                                    "display_name": getattr(wp, "display_name", "") or pid,
                                    "lifecycle_state": getattr(wp, "lifecycle_state", "") or "-",
                                    "actions": actions,
                                    "default_access_action": getattr(rac, "default_action_name", "") if rac else "-",
                                    "access_control_rules": rac_rules,
                                    "rate_limiting_rules": rrl_rules,
                                    "protection_rules": rprot_rules,
                                    "response_access_control_rules": resp_ac_rules,
                                    "response_protection_rules": resp_prot_rules,
                                }
                                waf_policy_cache[pid] = wpol
                            except Exception:
                                wpol = {"id": pid, "display_name": getattr(wp_sum, "display_name", "") or pid, "lifecycle_state": getattr(wp_sum, "lifecycle_state", "") or "-"}
                        att_fws = [
                            {
                                "firewall_id": fw["id"],
                                "firewall_name": fw["display_name"],
                                "load_balancer_id": fw["load_balancer_id"],
                                "load_balancer_name": fw["load_balancer_name"],
                            }
                            for fw in waf_firewalls
                            if (fw.get("policy") or {}).get("id") == pid
                        ]
                        waf_policies.append({
                            "id": pid,
                            "display_name": wpol.get("display_name") or pid,
                            "lifecycle_state": wpol.get("lifecycle_state") or getattr(wp_sum, "lifecycle_state", "") or "-",
                            "attached_firewalls": att_fws,
                            "policy": wpol,
                            "compartment_id": comp_id,
                            "compartment_name": comp_name,
                            "region": region,
                            "tenancy_id": t_id,
                            "tenancy_name": t_name,
                        })
                except Exception:
                    pass
            except Exception:
                pass

    return {
        "regions": regions,
        "compartments_count": len(compartments),
        "ipsec_connections": _dedupe_by_id(ipsec_connections),
        "cpes": _dedupe_by_id(cpes_list),
        "drgs": _dedupe_by_id(drgs_list),
        "api_gateways": _dedupe_by_id(api_gateways_list),
        "apis": _dedupe_by_id(apis_list),
        "kubernetes_clusters": _dedupe_by_id(kubernetes_clusters_list),
        "virtual_circuits": _dedupe_by_id(virtual_circuits_list),
        "cross_connect_groups": _dedupe_by_id(cross_connect_groups_list),
        "cross_connects": _dedupe_by_id(cross_connects_list),
    }


def sync_tenancy_security(tenancy: dict) -> Dict[str, Any]:
    """
    Collect live OCI Security resources (strictly read-only):
    - OCI Network Firewalls (Firewall, Policy, Security Rules, NAT Rules, Decryption Rules,
      Address Lists, Service Lists, URL Lists, Mapped Secrets)
    - OCI Web Application Firewall / WAF (WAF instances, Attached Load Balancers,
      WAF Policies: Actions, Request Access Control, Rate Limiting, Protection Rules)
    """
    base_config = build_oci_config(tenancy)
    oci.config.validate_config(base_config)
    identity_client = oci.identity.IdentityClient(base_config)
    compartments = _list_compartments(identity_client, tenancy)
    regions = _list_subscribed_regions(identity_client, tenancy)

    t_id = tenancy["id"]
    t_name = tenancy["tenancy_name"]
    network_firewalls: List[dict] = []
    waf_firewalls: List[dict] = []
    waf_policies: List[dict] = []

    for region in regions:
        reg_config = build_oci_config(tenancy, region_override=region)
        vnet = oci.core.VirtualNetworkClient(reg_config)
        nfw_client = oci.network_firewall.NetworkFirewallClient(reg_config)
        waf_client = oci.waf.WafClient(reg_config)
        lb_client = oci.load_balancer.LoadBalancerClient(reg_config)

        sub_name_map: Dict[str, str] = {}
        nsg_name_map: Dict[str, str] = {}
        lb_name_map: Dict[str, str] = {}
        for comp_id in compartments:
            try:
                for s in _safe_list_all(vnet.list_subnets, compartment_id=comp_id):
                    sub_name_map[s.id] = getattr(s, "display_name", "") or s.id
            except Exception:
                pass
            try:
                for n in _safe_list_all(vnet.list_network_security_groups, compartment_id=comp_id):
                    nsg_name_map[n.id] = getattr(n, "display_name", "") or n.id
            except Exception:
                pass
            try:
                for lb in _safe_list_all(lb_client.list_load_balancers, compartment_id=comp_id):
                    lb_name_map[lb.id] = getattr(lb, "display_name", "") or lb.id
            except Exception:
                pass

        nfw_policy_cache: Dict[str, dict] = {}
        waf_policy_cache: Dict[str, dict] = {}

        for comp_id, comp_name in compartments.items():
            # 1. OCI Network Firewalls
            try:
                fw_col = nfw_client.list_network_firewalls(compartment_id=comp_id).data
                for fw_sum in (getattr(fw_col, "items", None) or []):
                    try:
                        fw = nfw_client.get_network_firewall(network_firewall_id=fw_sum.id).data
                    except Exception:
                        fw = fw_sum
                    pol_id = getattr(fw, "network_firewall_policy_id", "") or ""
                    pol_obj = {}
                    if pol_id:
                        if pol_id in nfw_policy_cache:
                            pol_obj = nfw_policy_cache[pol_id]
                        else:
                            try:
                                p_meta = nfw_client.get_network_firewall_policy(network_firewall_policy_id=pol_id).data
                                sec_rules = [
                                    {
                                        "name": getattr(r, "name", "") or "-",
                                        "action": getattr(r, "action", "") or "-",
                                        "inspection": getattr(r, "inspection", "") or "-",
                                        "source_addresses": list(getattr(getattr(r, "condition", None), "source_address", None) or []),
                                        "destination_addresses": list(getattr(getattr(r, "condition", None), "destination_address", None) or []),
                                        "applications": list(getattr(getattr(r, "condition", None), "application", None) or []),
                                        "services": list(getattr(getattr(r, "condition", None), "service", None) or []),
                                        "urls": list(getattr(getattr(r, "condition", None), "url", None) or []),
                                    }
                                    for r in (getattr(nfw_client.list_security_rules(network_firewall_policy_id=pol_id).data, "items", None) or [])
                                ]
                                nat_rules = [
                                    {
                                        "name": getattr(r, "name", "") or "-",
                                        "type": getattr(r, "type", "") or "-",
                                        "action": getattr(r, "action", "") or "-",
                                        "description": getattr(r, "description", "") or "",
                                    }
                                    for r in (getattr(nfw_client.list_nat_rules(network_firewall_policy_id=pol_id).data, "items", None) or [])
                                ]
                                dec_rules = [
                                    {
                                        "name": getattr(r, "name", "") or "-",
                                        "action": getattr(r, "action", "") or "-",
                                        "decryption_profile": getattr(r, "decryption_profile", "") or "-",
                                        "secret": getattr(r, "secret", "") or "-",
                                    }
                                    for r in (getattr(nfw_client.list_decryption_rules(network_firewall_policy_id=pol_id).data, "items", None) or [])
                                ]
                                addr_lists = [
                                    {"name": getattr(a, "name", "") or "-", "type": getattr(a, "type", "") or "-", "total_addresses": getattr(a, "total_addresses", 0)}
                                    for a in (getattr(nfw_client.list_address_lists(network_firewall_policy_id=pol_id).data, "items", None) or [])
                                ]
                                svc_lists = [
                                    {"name": getattr(s, "name", "") or "-", "total_services": getattr(s, "total_services", 0)}
                                    for s in (getattr(nfw_client.list_service_lists(network_firewall_policy_id=pol_id).data, "items", None) or [])
                                ]
                                url_lists = [
                                    {"name": getattr(u, "name", "") or "-", "total_urls": getattr(u, "total_urls", 0)}
                                    for u in (getattr(nfw_client.list_url_lists(network_firewall_policy_id=pol_id).data, "items", None) or [])
                                ]
                                pol_obj = {
                                    "id": pol_id,
                                    "display_name": getattr(p_meta, "display_name", "") or pol_id,
                                    "lifecycle_state": getattr(p_meta, "lifecycle_state", "") or "-",
                                    "description": getattr(p_meta, "description", "") or "",
                                    "security_rules": sec_rules,
                                    "nat_rules": nat_rules,
                                    "decryption_rules": dec_rules,
                                    "address_lists": addr_lists,
                                    "service_lists": svc_lists,
                                    "url_lists": url_lists,
                                }
                                nfw_policy_cache[pol_id] = pol_obj
                            except Exception:
                                pol_obj = {"id": pol_id, "display_name": pol_id}
                    sub_id = getattr(fw, "subnet_id", "") or ""
                    nsg_ids = list(getattr(fw, "network_security_group_ids", None) or [])
                    nat_cfg = getattr(fw, "nat_configuration", None)
                    network_firewalls.append({
                        "id": fw.id,
                        "display_name": getattr(fw, "display_name", "") or fw.id,
                        "lifecycle_state": getattr(fw, "lifecycle_state", "") or "-",
                        "lifecycle_details": getattr(fw, "lifecycle_details", "") or "",
                        "subnet_id": sub_id,
                        "subnet_name": sub_name_map.get(sub_id, sub_id or "-"),
                        "ipv4_address": getattr(fw, "ipv4_address", "") or "-",
                        "ipv6_address": getattr(fw, "ipv6_address", "") or "-",
                        "availability_domain": getattr(fw, "availability_domain", "") or "-",
                        "shape": getattr(fw, "shape", "") or "-",
                        "must_enable_private_nat": bool(getattr(nat_cfg, "must_enable_private_nat", False)) if nat_cfg else False,
                        "nat_ip": getattr(nat_cfg, "nat_ip_address_list", None) if nat_cfg else [],
                        "nsg_names": [nsg_name_map.get(nid, nid) for nid in nsg_ids],
                        "policy": pol_obj,
                        "time_created": _serialize_dt(getattr(fw, "time_created", None)),
                        "time_updated": _serialize_dt(getattr(fw, "time_updated", None)),
                        "freeform_tags": getattr(fw, "freeform_tags", None) or {},
                        "defined_tags": getattr(fw, "defined_tags", None) or {},
                        "compartment_id": comp_id,
                        "compartment_name": comp_name,
                        "region": region,
                        "tenancy_id": t_id,
                        "tenancy_name": t_name,
                    })
                try:
                    wpol_col = waf_client.list_web_app_firewall_policies(compartment_id=comp_id).data
                    for wp_sum in (getattr(wpol_col, "items", None) or []):
                        pid = getattr(wp_sum, "id", "") or ""
                        if not pid:
                            continue
                        wpol = waf_policy_cache.get(pid)
                        if not wpol:
                            try:
                                wp = waf_client.get_web_app_firewall_policy(web_app_firewall_policy_id=pid).data
                                actions = [
                                    {"name": getattr(a, "name", "") or "-", "type": getattr(a, "type", "") or "-", "code": getattr(a, "code", None)}
                                    for a in (getattr(wp, "actions", None) or [])
                                ]
                                rac = getattr(wp, "request_access_control", None)
                                rac_rules = [
                                    {"name": getattr(r, "name", "") or "-", "type": getattr(r, "type", "") or "-", "action_name": getattr(r, "action_name", "") or "-", "condition": getattr(r, "condition", "") or "", "condition_language": getattr(r, "condition_language", "") or ""}
                                    for r in (getattr(rac, "rules", None) or [])
                                ] if rac else []
                                rrl = getattr(wp, "request_rate_limiting", None)
                                rrl_rules = [
                                    {"name": getattr(r, "name", "") or "-", "action_name": getattr(r, "action_name", "") or "-", "condition": getattr(r, "condition", "") or "", "configurations": [f"{getattr(c, 'requests_limit', '-')} req / {getattr(c, 'period_in_seconds', '-')}s" for c in (getattr(r, "configurations", None) or [])]}
                                    for r in (getattr(rrl, "rules", None) or [])
                                ] if rrl else []
                                rprot = getattr(wp, "request_protection", None)
                                rprot_rules = [
                                    {"name": getattr(r, "name", "") or "-", "action_name": getattr(r, "action_name", "") or "-", "is_body_inspection_enabled": bool(getattr(r, "is_body_inspection_enabled", False)), "protection_capabilities_count": len(getattr(r, "protection_capabilities", None) or [])}
                                    for r in (getattr(rprot, "rules", None) or [])
                                ] if rprot else []
                                resp_ac = getattr(wp, "response_access_control", None)
                                resp_ac_rules = [
                                    {"name": getattr(r, "name", "") or "-", "type": getattr(r, "type", "") or "-", "action_name": getattr(r, "action_name", "") or "-", "condition": getattr(r, "condition", "") or ""}
                                    for r in (getattr(resp_ac, "rules", None) or [])
                                ] if resp_ac else []
                                resp_prot = getattr(wp, "response_protection", None)
                                resp_prot_rules = [
                                    {"name": getattr(r, "name", "") or "-", "action_name": getattr(r, "action_name", "") or "-", "is_body_inspection_enabled": bool(getattr(r, "is_body_inspection_enabled", False)), "protection_capabilities_count": len(getattr(r, "protection_capabilities", None) or [])}
                                    for r in (getattr(resp_prot, "rules", None) or [])
                                ] if resp_prot else []
                                wpol = {
                                    "id": pid,
                                    "display_name": getattr(wp, "display_name", "") or pid,
                                    "lifecycle_state": getattr(wp, "lifecycle_state", "") or "-",
                                    "actions": actions,
                                    "default_access_action": getattr(rac, "default_action_name", "") if rac else "-",
                                    "access_control_rules": rac_rules,
                                    "rate_limiting_rules": rrl_rules,
                                    "protection_rules": rprot_rules,
                                    "response_access_control_rules": resp_ac_rules,
                                    "response_protection_rules": resp_prot_rules,
                                }
                                waf_policy_cache[pid] = wpol
                            except Exception:
                                wpol = {"id": pid, "display_name": getattr(wp_sum, "display_name", "") or pid, "lifecycle_state": getattr(wp_sum, "lifecycle_state", "") or "-"}
                        att_fws = [
                            {
                                "firewall_id": fw["id"],
                                "firewall_name": fw["display_name"],
                                "load_balancer_id": fw["load_balancer_id"],
                                "load_balancer_name": fw["load_balancer_name"],
                            }
                            for fw in waf_firewalls
                            if (fw.get("policy") or {}).get("id") == pid
                        ]
                        waf_policies.append({
                            "id": pid,
                            "display_name": wpol.get("display_name") or pid,
                            "lifecycle_state": wpol.get("lifecycle_state") or getattr(wp_sum, "lifecycle_state", "") or "-",
                            "attached_firewalls": att_fws,
                            "policy": wpol,
                            "compartment_id": comp_id,
                            "compartment_name": comp_name,
                            "region": region,
                            "tenancy_id": t_id,
                            "tenancy_name": t_name,
                        })
                except Exception:
                    pass
            except Exception:
                pass

            # 2. OCI Web Application Firewall (WAF)
            try:
                nal_list: List[dict] = []
                try:
                    nal_col = waf_client.list_network_address_lists(compartment_id=comp_id).data
                    for nal_s in (getattr(nal_col, "items", None) or []):
                        try:
                            nal_full = waf_client.get_network_address_list(network_address_list_id=nal_s.id).data
                        except Exception:
                            nal_full = nal_s
                        vcn_addrs = [
                            f"{getattr(va, 'vcn_id', '')}: {getattr(va, 'addresses', '')}"
                            for va in (getattr(nal_full, "vcn_addresses", None) or [])
                        ]
                        nal_list.append({
                            "id": getattr(nal_full, "id", ""),
                            "display_name": getattr(nal_full, "display_name", "") or "-",
                            "type": getattr(nal_full, "type", "") or "-",
                            "lifecycle_state": getattr(nal_full, "lifecycle_state", "") or "-",
                            "addresses": list(getattr(nal_full, "addresses", None) or []),
                            "vcn_addresses": vcn_addrs,
                        })
                except Exception:
                    nal_list = []

                cap_catalog: Dict[str, dict] = {}
                try:
                    for cap_item in _safe_list_all(waf_client.list_protection_capabilities, compartment_id=comp_id):
                        ck = str(getattr(cap_item, "key", "") or "")
                        if ck and ck not in cap_catalog:
                            cap_catalog[ck] = {
                                "display_name": getattr(cap_item, "display_name", "") or ck,
                                "type": getattr(cap_item, "type", "") or "",
                                "group_tags": list(getattr(cap_item, "group_tags", None) or []),
                            }
                except Exception:
                    cap_catalog = {}

                lb_logs_by_id: Dict[str, List[dict]] = {}
                try:
                    log_mgmt = oci.logging.LoggingManagementClient(reg_config)
                    for l_comp_id in compartments.keys():
                        try:
                            for lg in (log_mgmt.list_log_groups(compartment_id=l_comp_id).data or []):
                                lg_name = getattr(lg, "display_name", "") or lg.id
                                for lg_item in (log_mgmt.list_logs(log_group_id=lg.id).data or []):
                                    cfg_l = getattr(lg_item, "configuration", None)
                                    src_l = getattr(cfg_l, "source", None) if cfg_l else None
                                    res_l = str(getattr(src_l, "resource", "") or "")
                                    svc_l = str(getattr(src_l, "service", "") or "").lower()
                                    if res_l and ("loadbalancer" in res_l.lower() or "webappfirewall" in res_l.lower() or svc_l in ("waf", "loadbalancer")):
                                        lb_logs_by_id.setdefault(res_l, []).append({
                                            "status": "Enabled" if getattr(lg_item, "is_enabled", True) else "Disabled",
                                            "log_name": getattr(lg_item, "display_name", "") or lg_item.id,
                                            "log_group": lg_name,
                                        })
                        except Exception:
                            pass
                except Exception:
                    lb_logs_by_id = {}

                waf_col = waf_client.list_web_app_firewalls(compartment_id=comp_id).data
                for w_sum in (getattr(waf_col, "items", None) or []):
                    try:
                        w = waf_client.get_web_app_firewall(web_app_firewall_id=w_sum.id).data
                    except Exception:
                        w = w_sum
                    lb_id = getattr(w, "load_balancer_id", "") or ""
                    pol_id = getattr(w, "web_app_firewall_policy_id", "") or ""
                    wpol = {}
                    if pol_id:
                        if pol_id in waf_policy_cache:
                            wpol = waf_policy_cache[pol_id]
                        else:
                            try:
                                wp = waf_client.get_web_app_firewall_policy(web_app_firewall_policy_id=pol_id).data
                                actions = [
                                    {
                                        "name": getattr(a, "name", "") or "-",
                                        "type": getattr(a, "type", "") or "-",
                                        "code": getattr(a, "code", None),
                                    }
                                    for a in (getattr(wp, "actions", None) or [])
                                ]
                                rac = getattr(wp, "request_access_control", None)
                                rac_rules = [
                                    {
                                        "name": getattr(r, "name", "") or "-",
                                        "type": getattr(r, "type", "") or "-",
                                        "action_name": getattr(r, "action_name", "") or "-",
                                        "condition": getattr(r, "condition", "") or "",
                                        "condition_language": getattr(r, "condition_language", "") or "",
                                    }
                                    for r in (getattr(rac, "rules", None) or [])
                                ] if rac else []
                                rrl = getattr(wp, "request_rate_limiting", None)
                                rrl_rules = [
                                    {
                                        "name": getattr(r, "name", "") or "-",
                                        "action_name": getattr(r, "action_name", "") or "-",
                                        "condition": getattr(r, "condition", "") or "",
                                        "configurations": [
                                            f"{getattr(c, 'requests_limit', '-')} req / {getattr(c, 'period_in_seconds', '-')}s"
                                            for c in (getattr(r, "configurations", None) or [])
                                        ],
                                    }
                                    for r in (getattr(rrl, "rules", None) or [])
                                ] if rrl else []

                                def _fmt_cap_list(raw_caps):
                                    out_c = []
                                    for pc in (raw_caps or []):
                                        ck = str(getattr(pc, "key", "") or "-")
                                        cat_m = cap_catalog.get(ck) or {}
                                        excl = getattr(pc, "exclusions", None)
                                        excl_parts = []
                                        if excl:
                                            for ef in ("request_cookies", "request_headers", "args"):
                                                ev = getattr(excl, ef, None) or []
                                                if ev:
                                                    excl_parts.append(f"{ef}: {len(ev)}")
                                        out_c.append({
                                            "key": ck,
                                            "display_name": cat_m.get("display_name") or ck,
                                            "group_tags": (cat_m.get("group_tags") or [])[:4],
                                            "version": getattr(pc, "version", "") or "-",
                                            "action_name": getattr(pc, "action_name", "") or "",
                                            "collaborative_action_threshold": getattr(pc, "collaborative_action_threshold", None),
                                            "exclusions": ", ".join(excl_parts) if excl_parts else "-",
                                        })
                                    return out_c

                                rprot = getattr(wp, "request_protection", None)
                                rprot_rules = [
                                    {
                                        "name": getattr(r, "name", "") or "-",
                                        "action_name": getattr(r, "action_name", "") or "-",
                                        "condition": getattr(r, "condition", "") or "",
                                        "is_body_inspection_enabled": bool(getattr(r, "is_body_inspection_enabled", False)),
                                        "protection_capabilities_count": len(getattr(r, "protection_capabilities", None) or []),
                                        "protection_capabilities": _fmt_cap_list(getattr(r, "protection_capabilities", None)),
                                    }
                                    for r in (getattr(rprot, "rules", None) or [])
                                ] if rprot else []
                                resp_ac = getattr(wp, "response_access_control", None)
                                resp_ac_rules = [
                                    {
                                        "name": getattr(r, "name", "") or "-",
                                        "type": getattr(r, "type", "") or "-",
                                        "action_name": getattr(r, "action_name", "") or "-",
                                        "condition": getattr(r, "condition", "") or "",
                                    }
                                    for r in (getattr(resp_ac, "rules", None) or [])
                                ] if resp_ac else []
                                resp_prot = getattr(wp, "response_protection", None)
                                resp_prot_rules = [
                                    {
                                        "name": getattr(r, "name", "") or "-",
                                        "action_name": getattr(r, "action_name", "") or "-",
                                        "is_body_inspection_enabled": bool(getattr(r, "is_body_inspection_enabled", False)),
                                        "protection_capabilities_count": len(getattr(r, "protection_capabilities", None) or []),
                                        "protection_capabilities": _fmt_cap_list(getattr(r, "protection_capabilities", None)),
                                    }
                                    for r in (getattr(resp_prot, "rules", None) or [])
                                ] if resp_prot else []
                                wpol = {
                                    "id": pol_id,
                                    "display_name": getattr(wp, "display_name", "") or pol_id,
                                    "lifecycle_state": getattr(wp, "lifecycle_state", "") or "-",
                                    "actions": actions,
                                    "default_access_action": getattr(rac, "default_action_name", "") if rac else "-",
                                    "access_control_rules": rac_rules,
                                    "rate_limiting_rules": rrl_rules,
                                    "protection_rules": rprot_rules,
                                    "response_access_control_rules": resp_ac_rules,
                                    "response_protection_rules": resp_prot_rules,
                                }
                                waf_policy_cache[pol_id] = wpol
                            except Exception:
                                wpol = {"id": pol_id, "display_name": pol_id}
                    waf_firewalls.append({
                        "id": w.id,
                        "display_name": getattr(w, "display_name", "") or w.id,
                        "backend_type": getattr(w, "backend_type", "") or "LOAD_BALANCER",
                        "load_balancer_id": lb_id,
                        "load_balancer_name": lb_name_map.get(lb_id, lb_id or "-"),
                        "lifecycle_state": getattr(w, "lifecycle_state", "") or "-",
                        "lifecycle_details": getattr(w, "lifecycle_details", "") or "",
                        "policy": wpol,
                        "network_address_lists": nal_list,
                        "lb_logs": (lb_logs_by_id.get(w.id, []) + lb_logs_by_id.get(lb_id, [])),
                        "time_created": _serialize_dt(getattr(w, "time_created", None)),
                        "time_updated": _serialize_dt(getattr(w, "time_updated", None)),
                        "freeform_tags": getattr(w, "freeform_tags", None) or {},
                        "defined_tags": getattr(w, "defined_tags", None) or {},
                        "compartment_id": comp_id,
                        "compartment_name": comp_name,
                        "region": region,
                        "tenancy_id": t_id,
                        "tenancy_name": t_name,
                    })
                try:
                    wpol_col = waf_client.list_web_app_firewall_policies(compartment_id=comp_id).data
                    for wp_sum in (getattr(wpol_col, "items", None) or []):
                        pid = getattr(wp_sum, "id", "") or ""
                        if not pid:
                            continue
                        wpol = waf_policy_cache.get(pid)
                        if not wpol:
                            try:
                                wp = waf_client.get_web_app_firewall_policy(web_app_firewall_policy_id=pid).data
                                actions = [
                                    {"name": getattr(a, "name", "") or "-", "type": getattr(a, "type", "") or "-", "code": getattr(a, "code", None)}
                                    for a in (getattr(wp, "actions", None) or [])
                                ]
                                rac = getattr(wp, "request_access_control", None)
                                rac_rules = [
                                    {"name": getattr(r, "name", "") or "-", "type": getattr(r, "type", "") or "-", "action_name": getattr(r, "action_name", "") or "-", "condition": getattr(r, "condition", "") or "", "condition_language": getattr(r, "condition_language", "") or ""}
                                    for r in (getattr(rac, "rules", None) or [])
                                ] if rac else []
                                rrl = getattr(wp, "request_rate_limiting", None)
                                rrl_rules = [
                                    {"name": getattr(r, "name", "") or "-", "action_name": getattr(r, "action_name", "") or "-", "condition": getattr(r, "condition", "") or "", "configurations": [f"{getattr(c, 'requests_limit', '-')} req / {getattr(c, 'period_in_seconds', '-')}s" for c in (getattr(r, "configurations", None) or [])]}
                                    for r in (getattr(rrl, "rules", None) or [])
                                ] if rrl else []
                                rprot = getattr(wp, "request_protection", None)
                                rprot_rules = [
                                    {"name": getattr(r, "name", "") or "-", "action_name": getattr(r, "action_name", "") or "-", "is_body_inspection_enabled": bool(getattr(r, "is_body_inspection_enabled", False)), "protection_capabilities_count": len(getattr(r, "protection_capabilities", None) or [])}
                                    for r in (getattr(rprot, "rules", None) or [])
                                ] if rprot else []
                                resp_ac = getattr(wp, "response_access_control", None)
                                resp_ac_rules = [
                                    {"name": getattr(r, "name", "") or "-", "type": getattr(r, "type", "") or "-", "action_name": getattr(r, "action_name", "") or "-", "condition": getattr(r, "condition", "") or ""}
                                    for r in (getattr(resp_ac, "rules", None) or [])
                                ] if resp_ac else []
                                resp_prot = getattr(wp, "response_protection", None)
                                resp_prot_rules = [
                                    {"name": getattr(r, "name", "") or "-", "action_name": getattr(r, "action_name", "") or "-", "is_body_inspection_enabled": bool(getattr(r, "is_body_inspection_enabled", False)), "protection_capabilities_count": len(getattr(r, "protection_capabilities", None) or [])}
                                    for r in (getattr(resp_prot, "rules", None) or [])
                                ] if resp_prot else []
                                wpol = {
                                    "id": pid,
                                    "display_name": getattr(wp, "display_name", "") or pid,
                                    "lifecycle_state": getattr(wp, "lifecycle_state", "") or "-",
                                    "actions": actions,
                                    "default_access_action": getattr(rac, "default_action_name", "") if rac else "-",
                                    "access_control_rules": rac_rules,
                                    "rate_limiting_rules": rrl_rules,
                                    "protection_rules": rprot_rules,
                                    "response_access_control_rules": resp_ac_rules,
                                    "response_protection_rules": resp_prot_rules,
                                }
                                waf_policy_cache[pid] = wpol
                            except Exception:
                                wpol = {"id": pid, "display_name": getattr(wp_sum, "display_name", "") or pid, "lifecycle_state": getattr(wp_sum, "lifecycle_state", "") or "-"}
                        att_fws = [
                            {
                                "firewall_id": fw["id"],
                                "firewall_name": fw["display_name"],
                                "load_balancer_id": fw["load_balancer_id"],
                                "load_balancer_name": fw["load_balancer_name"],
                            }
                            for fw in waf_firewalls
                            if (fw.get("policy") or {}).get("id") == pid
                        ]
                        waf_policies.append({
                            "id": pid,
                            "display_name": wpol.get("display_name") or pid,
                            "lifecycle_state": wpol.get("lifecycle_state") or getattr(wp_sum, "lifecycle_state", "") or "-",
                            "attached_firewalls": att_fws,
                            "policy": wpol,
                            "compartment_id": comp_id,
                            "compartment_name": comp_name,
                            "region": region,
                            "tenancy_id": t_id,
                            "tenancy_name": t_name,
                        })
                except Exception:
                    pass
            except Exception:
                pass

    # 3. Identity & Security (Domains, Network Sources, Policies, Compartments)
    identity_domains: List[dict] = []
    network_sources: List[dict] = []
    iam_policies: List[dict] = []
    compartments_detail: List[dict] = []

    home_region = next((getattr(r, "region_name", None) for r in (identity_client.list_region_subscriptions(tenancy_id=tenancy["tenancy_ocid"]).data or []) if getattr(r, "is_home_region", False)), None) or base_config.get("region")
    iam_cfg = build_oci_config(tenancy, region_override=home_region) if home_region else base_config
    iam_client = oci.identity.IdentityClient(iam_cfg)
    iam_vnet = oci.core.VirtualNetworkClient(iam_cfg)

    vcn_name_iam: Dict[str, str] = {}
    for cid in compartments:
        try:
            for v in _safe_list_all(iam_vnet.list_vcns, compartment_id=cid):
                vcn_name_iam[v.id] = getattr(v, "display_name", "") or v.id
        except Exception:
            pass

    # Compartments (Root + All Sub-compartments)
    raw_comps = []
    try:
        ten_obj = iam_client.get_tenancy(tenancy_id=tenancy["tenancy_ocid"]).data
        raw_comps.append({
            "id": tenancy["tenancy_ocid"],
            "name": getattr(ten_obj, "name", "") or t_name,
            "description": getattr(ten_obj, "description", "") or "Root Tenancy Compartment",
            "parent_id": "",
            "lifecycle_state": "ACTIVE",
            "is_accessible": True,
            "time_created": "",
            "freeform_tags": getattr(ten_obj, "freeform_tags", None) or {},
            "defined_tags": getattr(ten_obj, "defined_tags", None) or {},
        })
    except Exception:
        pass
    try:
        for c in _safe_list_all(iam_client.list_compartments, compartment_id=tenancy["tenancy_ocid"], compartment_id_in_subtree=True, access_level="ANY"):
            raw_comps.append({
                "id": c.id,
                "name": getattr(c, "name", "") or c.id,
                "description": getattr(c, "description", "") or "",
                "parent_id": getattr(c, "compartment_id", "") or "",
                "lifecycle_state": getattr(c, "lifecycle_state", "") or "-",
                "is_accessible": bool(getattr(c, "is_accessible", True)),
                "time_created": _serialize_dt(getattr(c, "time_created", None)),
                "freeform_tags": getattr(c, "freeform_tags", None) or {},
                "defined_tags": getattr(c, "defined_tags", None) or {},
            })
    except Exception:
        pass
    comp_lookup = {c["id"]: c["name"] for c in raw_comps}

    # Policies & Network Sources & Domains across all compartments
    pol_count_by_comp: Dict[str, int] = {}
    for cid, cname in compartments.items():
        # Policies
        try:
            for p in _safe_list_all(iam_client.list_policies, compartment_id=cid):
                stmts = list(getattr(p, "statements", None) or [])
                pol_count_by_comp[cid] = pol_count_by_comp.get(cid, 0) + 1
                iam_policies.append({
                    "id": p.id,
                    "display_name": getattr(p, "name", "") or p.id,
                    "description": getattr(p, "description", "") or "",
                    "statements": stmts,
                    "statements_count": len(stmts),
                    "version_date": _serialize_dt(getattr(p, "version_date", None)),
                    "lifecycle_state": getattr(p, "lifecycle_state", "") or "-",
                    "time_created": _serialize_dt(getattr(p, "time_created", None)),
                    "freeform_tags": getattr(p, "freeform_tags", None) or {},
                    "defined_tags": getattr(p, "defined_tags", None) or {},
                    "compartment_id": cid,
                    "compartment_name": cname,
                    "region": home_region,
                    "tenancy_id": t_id,
                    "tenancy_name": t_name,
                })
        except Exception:
            pass

        # Network Sources
        try:
            for ns_sum in _safe_list_all(iam_client.list_network_sources, compartment_id=cid):
                try:
                    ns = iam_client.get_network_source(network_source_id=ns_sum.id).data
                except Exception:
                    ns = ns_sum
                pub_srcs = list(getattr(ns, "public_source_list", None) or [])
                virt_srcs = []
                for vs in (getattr(ns, "virtual_source_list", None) or []):
                    vid = getattr(vs, "vcn_id", "") or ""
                    virt_srcs.append({
                        "vcn_id": vid,
                        "vcn_name": vcn_name_iam.get(vid, vid or "-"),
                        "ip_ranges": list(getattr(vs, "ip_ranges", None) or []),
                    })
                network_sources.append({
                    "id": ns.id,
                    "display_name": getattr(ns, "name", "") or ns.id,
                    "description": getattr(ns, "description", "") or "",
                    "public_source_list": pub_srcs,
                    "virtual_source_list": virt_srcs,
                    "services": list(getattr(ns, "services", None) or []),
                    "lifecycle_state": getattr(ns, "lifecycle_state", "") or "-",
                    "time_created": _serialize_dt(getattr(ns, "time_created", None)),
                    "freeform_tags": getattr(ns, "freeform_tags", None) or {},
                    "defined_tags": getattr(ns, "defined_tags", None) or {},
                    "compartment_id": cid,
                    "compartment_name": cname,
                    "region": home_region,
                    "tenancy_id": t_id,
                    "tenancy_name": t_name,
                })
        except Exception:
            pass

        # Identity Domains
        try:
            for dom in _safe_list_all(iam_client.list_domains, compartment_id=cid):
                dom_url = getattr(dom, "url", "") or ""
                dom_home = getattr(dom, "home_region", "") or home_region
                dom_users: List[dict] = []
                dom_groups: List[dict] = []
                dom_admins: List[dict] = []
                dom_dyn_groups: List[dict] = []
                dom_dir_integrations: List[dict] = []
                dom_apps: List[dict] = []
                dom_integrated_apps: List[dict] = []
                dom_oci_services: List[dict] = []
                dom_federation: List[dict] = []
                dom_signon_policies: List[dict] = []
                dom_password_policies: List[dict] = []
                dom_network_perimeters: List[dict] = []
                dom_security_cfg: dict = {}
                dom_auth_cfg: dict = {}
                dom_branding_cfg: dict = {}
                dom_settings_cfg: dict = {}
                dom_schemas: List[dict] = []
                dom_app_gateways: List[dict] = []
                dom_notifications_cfg: dict = {}
                dom_reporting: List[dict] = []
                if dom_url:
                    try:
                        d_cfg = build_oci_config(tenancy, region_override=dom_home) if dom_home else iam_cfg
                        id_dom = oci.identity_domains.IdentityDomainsClient(d_cfg, service_endpoint=dom_url)
                        users_by_id: Dict[str, dict] = {}
                        groups_by_id: Dict[str, dict] = {}
                        apps_by_id: Dict[str, dict] = {}
                        try:
                            u_res = id_dom.list_users(count=100).data
                            for u in (getattr(u_res, "resources", None) or []):
                                emails = [getattr(e, "value", "") for e in (getattr(u, "emails", None) or []) if getattr(e, "value", "")]
                                meta = getattr(u, "meta", None)
                                ext_u = getattr(u, "urn_ietf_params_scim_schemas_oracle_idcs_extension_user_user", None)
                                u_obj = {
                                    "id": getattr(u, "id", "") or "",
                                    "ocid": getattr(u, "ocid", "") or "",
                                    "user_name": getattr(u, "user_name", "") or "-",
                                    "display_name": getattr(u, "display_name", "") or "-",
                                    "email": emails[0] if emails else "-",
                                    "user_type": getattr(u, "user_type", "") or "-",
                                    "active": bool(getattr(u, "active", True)),
                                    "is_federated": bool(getattr(ext_u, "is_federated_user", False)),
                                    "created": _serialize_dt(getattr(meta, "created", None)) if meta else "",
                                }
                                dom_users.append(u_obj)
                                if u_obj["id"]:
                                    users_by_id[u_obj["id"]] = u_obj
                        except Exception:
                            pass
                        try:
                            g_res = id_dom.list_groups(count=100).data
                            for g in (getattr(g_res, "resources", None) or []):
                                meta = getattr(g, "meta", None)
                                ext_g = getattr(g, "urn_ietf_params_scim_schemas_oracle_idcs_extension_group_group", None)
                                raw_members = getattr(g, "members", None) or []
                                members_list = []
                                for m in raw_members:
                                    m_val = getattr(m, "value", "") or ""
                                    m_type = getattr(m, "type", "") or ""
                                    m_disp = getattr(m, "display", "") or (users_by_id.get(m_val, {}).get("display_name") if m_type == "User" else "") or m_val or "-"
                                    members_list.append({"display": m_disp, "value": m_val, "type": m_type or "-"})
                                g_obj = {
                                    "id": getattr(g, "id", "") or "",
                                    "display_name": getattr(g, "display_name", "") or "-",
                                    "description": getattr(ext_g, "description", "") or "",
                                    "members": members_list,
                                    "members_count": len(members_list),
                                    "created": _serialize_dt(getattr(meta, "created", None)) if meta else "",
                                }
                                dom_groups.append(g_obj)
                                if g_obj["id"]:
                                    groups_by_id[g_obj["id"]] = g_obj
                        except Exception:
                            pass
                        try:
                            dg_res = id_dom.list_dynamic_resource_groups(count=100).data
                            for dg in (getattr(dg_res, "resources", None) or []):
                                meta = getattr(dg, "meta", None)
                                dom_dyn_groups.append({
                                    "id": getattr(dg, "id", "") or "",
                                    "ocid": getattr(dg, "ocid", "") or "",
                                    "display_name": getattr(dg, "display_name", "") or "-",
                                    "description": getattr(dg, "description", "") or "",
                                    "matching_rule": getattr(dg, "matching_rule", "") or "-",
                                    "created": _serialize_dt(getattr(meta, "created", None)) if meta else "",
                                })
                        except Exception:
                            pass
                        try:
                            a_res = id_dom.list_apps(count=100).data
                            for ap in (getattr(a_res, "resources", None) or []):
                                is_opc = bool(getattr(ap, "is_opc_service", False))
                                ap_obj = {
                                    "id": getattr(ap, "id", "") or "",
                                    "display_name": getattr(ap, "display_name", "") or "-",
                                    "description": getattr(ap, "description", "") or "",
                                    "active": bool(getattr(ap, "active", True)),
                                    "show_in_my_apps": bool(getattr(ap, "show_in_my_apps", False)),
                                    "is_oauth_client": bool(getattr(ap, "is_o_auth_client", False)),
                                    "is_saml_service_provider": bool(getattr(ap, "is_saml_service_provider", False)),
                                    "is_opc_service": is_opc,
                                }
                                dom_apps.append(ap_obj)
                                if is_opc:
                                    dom_oci_services.append(ap_obj)
                                else:
                                    dom_integrated_apps.append(ap_obj)
                                if ap_obj["id"]:
                                    apps_by_id[ap_obj["id"]] = ap_obj
                        except Exception:
                            pass
                        # Administrators (7 standard admin roles + grants)
                        try:
                            TARGET_ADMIN_ROLES = [
                                "Identity Domain Administrator",
                                "Security Administrator",
                                "Application Administrator",
                                "User Administrator",
                                "User Manager",
                                "Help Desk Administrator",
                                "Audit Administrator",
                            ]
                            roles_res = id_dom.list_app_roles(count=100).data
                            grants_res = id_dom.list_grants(count=100).data
                            grants_by_role: Dict[str, List[dict]] = {}
                            for gr in (getattr(grants_res, "resources", None) or []):
                                ent = getattr(gr, "entitlement", None)
                                role_id = getattr(ent, "attribute_value", "") if ent else ""
                                grantee = getattr(gr, "grantee", None)
                                if not role_id or not grantee:
                                    continue
                                g_val = getattr(grantee, "value", "") or ""
                                g_type = getattr(grantee, "type", "") or "-"
                                g_disp = getattr(grantee, "display", "") or ""
                                g_email = "-"
                                if g_type == "User" and g_val in users_by_id:
                                    g_disp = g_disp or users_by_id[g_val]["display_name"]
                                    g_email = users_by_id[g_val]["email"]
                                elif g_type == "Group" and g_val in groups_by_id:
                                    g_disp = g_disp or groups_by_id[g_val]["display_name"]
                                elif g_type == "App" and g_val in apps_by_id:
                                    g_disp = g_disp or apps_by_id[g_val]["display_name"]
                                grants_by_role.setdefault(role_id, []).append({
                                    "display": g_disp or g_val or "-",
                                    "type": g_type,
                                    "email": g_email,
                                })
                            roles_by_name = {getattr(r, "display_name", ""): r for r in (getattr(roles_res, "resources", None) or [])}
                            for r_name in TARGET_ADMIN_ROLES:
                                r_obj = roles_by_name.get(r_name)
                                r_id = getattr(r_obj, "id", "") if r_obj else ""
                                r_desc = getattr(r_obj, "description", "") if r_obj else ""
                                r_members = grants_by_role.get(r_id, [])
                                dom_admins.append({
                                    "id": r_id or r_name,
                                    "display_name": r_name,
                                    "description": r_desc or "-",
                                    "grantees": r_members,
                                    "grantees_count": len(r_members),
                                })
                        except Exception:
                            pass
                        # Directory Integrations
                        try:
                            di_res = id_dom.list_identity_propagation_trusts(count=50).data
                            for di in (getattr(di_res, "resources", None) or []):
                                dom_dir_integrations.append({
                                    "id": getattr(di, "id", "") or "",
                                    "name": getattr(di, "name", "") or "-",
                                    "type": getattr(di, "type", "") or "-",
                                    "issuer": getattr(di, "issuer", "") or "-",
                                    "active": bool(getattr(di, "active", False)),
                                    "description": getattr(di, "description", "") or "",
                                })
                        except Exception:
                            pass
                        # Federation (SAML/OIDC & Social IdPs)
                        try:
                            idp_res = id_dom.list_identity_providers(count=50).data
                            for ip in (getattr(idp_res, "resources", None) or []):
                                dom_federation.append({
                                    "id": getattr(ip, "id", "") or "",
                                    "partner_name": getattr(ip, "partner_name", "") or "-",
                                    "category": "Identity Provider",
                                    "type": getattr(ip, "type", "") or "-",
                                    "enabled": bool(getattr(ip, "enabled", False)),
                                    "description": getattr(ip, "description", "") or "",
                                })
                        except Exception:
                            pass
                        try:
                            sidp_res = id_dom.list_social_identity_providers(count=50).data
                            for sip in (getattr(sidp_res, "resources", None) or []):
                                dom_federation.append({
                                    "id": getattr(sip, "id", "") or "",
                                    "partner_name": getattr(sip, "name", "") or "-",
                                    "category": "Social Provider",
                                    "type": getattr(sip, "account_linking_enabled", False) and "Social (Linked)" or "Social",
                                    "enabled": bool(getattr(sip, "enabled", False)),
                                    "description": getattr(sip, "description", "") or "",
                                })
                        except Exception:
                            pass
                        # Domain Policies (Sign-On Policies & Password Policies)
                        try:
                            pol_res = id_dom.list_policies(count=50).data
                            for dp in (getattr(pol_res, "resources", None) or []):
                                pt = getattr(dp, "policy_type", None)
                                dom_signon_policies.append({
                                    "id": getattr(dp, "id", "") or "",
                                    "name": getattr(dp, "name", "") or "-",
                                    "policy_type": getattr(pt, "value", "") if pt else "-",
                                    "active": bool(getattr(dp, "active", False)),
                                    "rules_count": len(getattr(dp, "rules", None) or []),
                                    "description": getattr(dp, "description", "") or "",
                                })
                        except Exception:
                            pass
                        try:
                            pp_res = id_dom.list_password_policies(count=50).data
                            for pp in (getattr(pp_res, "resources", None) or []):
                                dom_password_policies.append({
                                    "id": getattr(pp, "id", "") or "",
                                    "name": getattr(pp, "name", "") or "-",
                                    "min_length": getattr(pp, "min_length", None),
                                    "max_length": getattr(pp, "max_length", None),
                                    "password_expires_after": getattr(pp, "password_expires_after", None),
                                    "max_incorrect_attempts": getattr(pp, "max_incorrect_attempts", None),
                                    "lockout_duration": getattr(pp, "lockout_duration", None),
                                    "priority": getattr(pp, "priority", None),
                                })
                        except Exception:
                            pass
                        # Security (Network Perimeters, Account Recovery, Security Questions)
                        try:
                            np_res = id_dom.list_network_perimeters(count=50).data
                            for np in (getattr(np_res, "resources", None) or []):
                                dom_network_perimeters.append({
                                    "id": getattr(np, "id", "") or "",
                                    "name": getattr(np, "name", "") or "-",
                                    "description": getattr(np, "description", "") or "",
                                    "ip_addresses": [getattr(ip, "value", "") for ip in (getattr(np, "ip_addresses", None) or [])],
                                })
                        except Exception:
                            pass
                        try:
                            ar_res = (id_dom.list_account_recovery_settings().data.resources or [])
                            sq_res = (id_dom.list_security_question_settings().data.resources or [])
                            ar = ar_res[0] if ar_res else None
                            sq = sq_res[0] if sq_res else None
                            dom_security_cfg = {
                                "recovery_factors": list(getattr(ar, "factors", None) or []) if ar else [],
                                "lockout_duration": getattr(ar, "lockout_duration", None) if ar else None,
                                "max_attempts": getattr(ar, "max_incorrect_attempts", None) if ar else None,
                                "sec_questions_required": getattr(sq, "num_questions_to_setup", None) if sq else None,
                                "sec_questions_min_answer_len": getattr(sq, "min_answer_length", None) if sq else None,
                            }
                        except Exception:
                            pass
                        # Authentication (Auth Factors, KMSI)
                        try:
                            af_res = (id_dom.list_authentication_factor_settings().data.resources or [])
                            km_res = (id_dom.list_kmsi_settings().data.resources or [])
                            af = af_res[0] if af_res else None
                            km = km_res[0] if km_res else None
                            dom_auth_cfg = {
                                "email_enabled": bool(getattr(af, "email_enabled", False)) if af else False,
                                "sms_enabled": bool(getattr(af, "sms_enabled", False)) if af else False,
                                "totp_enabled": bool(getattr(af, "totp_enabled", False)) if af else False,
                                "push_enabled": bool(getattr(af, "push_enabled", False)) if af else False,
                                "fido_enabled": bool(getattr(af, "fido_authenticator_enabled", False)) if af else False,
                                "bypass_code_enabled": bool(getattr(af, "bypass_code_enabled", False)) if af else False,
                                "mfa_enrollment_type": getattr(af, "mfa_enrollment_type", "-") if af else "-",
                                "kmsi_enabled": bool(getattr(km, "kmsi_feature_enabled", False)) if km else False,
                                "kmsi_token_validity_days": getattr(km, "token_validity_in_days", None) if km else None,
                            }
                        except Exception:
                            pass
                        # Branding
                        try:
                            br_res = (id_dom.list_branding_settings().data.resources or [])
                            br = br_res[0] if br_res else None
                            if br:
                                cnames = [getattr(x, "value", "") for x in (getattr(br, "company_names", None) or []) if getattr(x, "value", "")]
                                ltexts = [getattr(x, "value", "") for x in (getattr(br, "login_texts", None) or []) if getattr(x, "value", "")]
                                dom_branding_cfg = {
                                    "custom_branding": bool(getattr(br, "custom_branding", False)),
                                    "company_names": ", ".join(cnames) or "-",
                                    "login_texts": ", ".join(ltexts) or "-",
                                    "enable_terms_of_use": bool(getattr(br, "enable_terms_of_use", False)),
                                }
                        except Exception:
                            pass
                        # Settings
                        try:
                            st_res = (id_dom.list_settings().data.resources or [])
                            is_res = (id_dom.list_identity_settings().data.resources or [])
                            st = st_res[0] if st_res else None
                            ist = is_res[0] if is_res else None
                            dom_settings_cfg = {
                                "diagnostic_level": getattr(st, "diagnostic_level", "-") if st else "-",
                                "enable_terms_of_use": bool(getattr(st, "enable_terms_of_use", False)) if st else False,
                                "signing_cert_public_access": bool(getattr(st, "signing_cert_public_access", False)) if st else False,
                                "primary_email_required": bool(getattr(ist, "primary_email_required", False)) if ist else False,
                                "user_allowed_to_set_recovery_email": bool(getattr(ist, "user_allowed_to_set_recovery_email", False)) if ist else False,
                                "emit_locked_message": bool(getattr(ist, "emit_locked_message_when_user_is_locked", False)) if ist else False,
                            }
                        except Exception:
                            pass
                        # Schema management
                        try:
                            sc_res = id_dom.list_schemas(count=50).data
                            for sc in (getattr(sc_res, "resources", None) or []):
                                dom_schemas.append({
                                    "id": getattr(sc, "id", "") or "",
                                    "name": getattr(sc, "name", "") or getattr(sc, "id", "") or "-",
                                    "description": getattr(sc, "description", "") or "",
                                    "attributes_count": len(getattr(sc, "attributes", None) or []),
                                })
                        except Exception:
                            pass
                        # App Gateways (Cloud Gates)
                        try:
                            cg_res = id_dom.list_cloud_gates(count=50).data
                            for cg in (getattr(cg_res, "resources", None) or []):
                                dom_app_gateways.append({
                                    "id": getattr(cg, "id", "") or "",
                                    "display_name": getattr(cg, "display_name", "") or "-",
                                    "type": getattr(cg, "type", "") or "-",
                                    "active": bool(getattr(cg, "active", False)),
                                    "description": getattr(cg, "description", "") or "",
                                })
                        except Exception:
                            pass
                        # Notifications
                        try:
                            nf_res = (id_dom.list_notification_settings().data.resources or [])
                            nf = nf_res[0] if nf_res else None
                            if nf:
                                fe = getattr(nf, "from_email_address", None)
                                dom_notifications_cfg = {
                                    "notification_enabled": bool(getattr(nf, "notification_enabled", False)),
                                    "send_to_secondary_email": bool(getattr(nf, "send_notifications_to_secondary_email", False)),
                                    "from_email": getattr(fe, "value", "-") if fe else "-",
                                    "event_settings_count": len(getattr(nf, "event_settings", None) or []),
                                }
                        except Exception:
                            pass
                        # Reporting (Approval Workflows & Self-Registration Profiles)
                        try:
                            aw_res = id_dom.list_approval_workflows(count=50).data
                            for aw in (getattr(aw_res, "resources", None) or []):
                                dom_reporting.append({
                                    "name": getattr(aw, "name", "") or "-",
                                    "category": "Approval Workflow",
                                    "status": "Active",
                                    "description": getattr(aw, "description", "") or "",
                                })
                        except Exception:
                            pass
                        try:
                            sr_res = id_dom.list_self_registration_profiles(count=50).data
                            for sr in (getattr(sr_res, "resources", None) or []):
                                dom_reporting.append({
                                    "name": getattr(sr, "name", "") or "-",
                                    "category": "Self-Registration Profile",
                                    "status": "Active" if getattr(sr, "active", False) else "Inactive",
                                    "description": getattr(sr, "footer_text", "") or "",
                                })
                        except Exception:
                            pass
                    except Exception:
                        pass
                identity_domains.append({
                    "id": dom.id,
                    "display_name": getattr(dom, "display_name", "") or dom.id,
                    "description": getattr(dom, "description", "") or "",
                    "url": dom_url,
                    "home_region": dom_home,
                    "type": getattr(dom, "type", "") or "-",
                    "license_type": getattr(dom, "license_type", "") or "-",
                    "is_hidden_on_login": bool(getattr(dom, "is_hidden_on_login", False)),
                    "is_primary_email_required": bool(getattr(dom, "is_primary_email_required", False)),
                    "lifecycle_state": getattr(dom, "lifecycle_state", "") or "-",
                    "time_created": _serialize_dt(getattr(dom, "time_created", None)),
                    "users": dom_users,
                    "groups": dom_groups,
                    "administrators": dom_admins,
                    "dynamic_groups": dom_dyn_groups,
                    "directory_integrations": dom_dir_integrations,
                    "apps": dom_apps,
                    "integrated_apps": dom_integrated_apps,
                    "oracle_cloud_services": dom_oci_services,
                    "federation": dom_federation,
                    "sign_on_policies": dom_signon_policies,
                    "password_policies": dom_password_policies,
                    "network_perimeters": dom_network_perimeters,
                    "security_cfg": dom_security_cfg,
                    "auth_cfg": dom_auth_cfg,
                    "branding_cfg": dom_branding_cfg,
                    "settings_cfg": dom_settings_cfg,
                    "schemas": dom_schemas,
                    "app_gateways": dom_app_gateways,
                    "notifications_cfg": dom_notifications_cfg,
                    "reporting": dom_reporting,
                    "freeform_tags": getattr(dom, "freeform_tags", None) or {},
                    "defined_tags": getattr(dom, "defined_tags", None) or {},
                    "compartment_id": cid,
                    "compartment_name": cname,
                    "region": dom_home,
                    "tenancy_id": t_id,
                    "tenancy_name": t_name,
                })
        except Exception:
            pass

    for c in raw_comps:
        child_cnt = sum(1 for x in raw_comps if x["parent_id"] == c["id"])
        compartments_detail.append({
            **c,
            "display_name": c["name"],
            "compartment_name": comp_lookup.get(c["parent_id"], "Root (Tenancy)") if c["parent_id"] else "Root (Tenancy)",
            "parent_compartment_name": comp_lookup.get(c["parent_id"], "Root (Tenancy)") if c["parent_id"] else "None (Tenancy Root)",
            "child_compartments_count": child_cnt,
            "policies_count": pol_count_by_comp.get(c["id"], 0),
            "region": home_region,
            "tenancy_id": t_id,
            "tenancy_name": t_name,
        })

    return {
        "regions": regions,
        "compartments_count": len(compartments),
        "network_firewalls": _dedupe_by_id(network_firewalls),
        "waf_firewalls": _dedupe_by_id(waf_firewalls),
        "waf_policies": _dedupe_by_id(waf_policies),
        "identity_domains": _dedupe_by_id(identity_domains),
        "network_sources": _dedupe_by_id(network_sources),
        "iam_policies": _dedupe_by_id(iam_policies),
        "compartments": _dedupe_by_id(compartments_detail),
    }
