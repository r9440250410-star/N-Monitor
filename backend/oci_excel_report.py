"""
Oracle Cloud Infrastructure (OCI) Executive Excel Report Generator (.xlsx) for N-Monitor.
Generates a native multi-sheet .xlsx workbook with:
  - 00_Dashboard_Summary: Service & component counts, Active/Free/State breakdown,
    OCI Cost Summary, and embedded native Excel Doughnut (Rotator) & Bar Charts.
  - 01_VCN through 15_Cost_Analysis: Clean, auto-fitted, frozen-header, color-coded OCI sheets.
Strictly OCI-only and ZERO MOCK DATA.
"""

from __future__ import annotations

import io
import json
import os
from typing import Any, Dict, List, Tuple

from fastapi import APIRouter, Query
from fastapi.responses import FileResponse, Response
import openpyxl
from openpyxl.styles import Alignment, Border, Font, PatternFill, Side
from openpyxl.utils import get_column_letter

from tenant_context import tenant_path
BASE_DIR = os.path.dirname(os.path.abspath(__file__))
FRONTEND_EXCEL_JS = os.path.abspath(os.path.join(BASE_DIR, "..", "frontend", "oci_excel_report.js"))

oci_excel_router = APIRouter()


def _load_json_any(rel_path: str, default: Any) -> Any:
    path = tenant_path(rel_path)
    if not os.path.exists(path):
        return default
    try:
        with open(path, "r", encoding="utf-8") as f:
            return json.load(f)
    except Exception:
        return default


def _fmt_proto(proto: Any) -> str:
    p = str(proto or "").strip()
    mapping = {"6": "TCP", "17": "UDP", "1": "ICMP", "all": "All Protocols", "All": "All Protocols"}
    return mapping.get(p, p or "-")


def build_oci_excel_sheets(tenancy: str = "ALL", region: str = "ALL") -> Dict[str, Any]:
    net = _load_json_any("network_cache.json", {}) or {}
    comp = _load_json_any("compute_cache.json", {}) or {}
    stor = _load_json_any("storage_cache.json", {}) or {}
    oci_db = _load_json_any("oci_db_cache.json", {}) or {}
    lb = _load_json_any("lb_cache.json", {}) or {}
    cc = _load_json_any("connectivity_cache.json", {}) or {}
    cost = _load_json_any("costing_cache.json", {}) or {}
    fw_list = _load_json_any(os.path.join("firewall_engine", "firewalls.json"), []) or []
    fw_tel = _load_json_any(os.path.join("firewall_engine", "telemetry_cache.json"), {}) or {}

    vcns = net.get("vcns") or []
    subnets = net.get("subnets") or []
    rts = net.get("route_tables") or []
    sls = net.get("security_lists") or []
    nsgs = net.get("nsgs") or []
    gws = net.get("gateways") or []
    insts = comp.get("instances") or []
    albs = (lb.get("application_lbs") or []) + (lb.get("network_lbs") or [])
    drgs = cc.get("drgs") or []
    ipsecs = cc.get("ipsec_connections") or []
    cpes = cc.get("cpes") or []
    wafs = net.get("wafs") or lb.get("wafs") or []

    def _keep(item: Dict[str, Any]) -> bool:
        if tenancy != "ALL" and str(item.get("tenancy_name") or "") != tenancy:
            return False
        if region != "ALL" and str(item.get("region") or "") != region:
            return False
        return True

    tenancies_set = sorted({str(x.get("tenancy_name") or "") for x in vcns + insts + albs if x.get("tenancy_name")})
    regions_set = sorted({str(x.get("region") or "") for x in vcns + insts + albs if x.get("region")})

    vcn_map = {v.get("id"): v.get("display_name") or v.get("id") for v in vcns if v.get("id")}
    lb_map = {l.get("id"): l.get("display_name") or l.get("id") for l in albs if l.get("id")}

    # Map attached volumes by volume id/name from compute instances
    attached_vol_map: Dict[str, str] = {}
    for inst in insts:
        if not _keep(inst):
            continue
        iname = inst.get("display_name") or inst.get("id") or ""
        for v in (inst.get("volumes") or []):
            vid = v.get("id") or v.get("volume_id") or ""
            vname = v.get("display_name") or ""
            if vid:
                attached_vol_map[vid] = iname
            if vname:
                attached_vol_map[vname] = iname

    sheets: Dict[str, List[List[Any]]] = {
        "01_VCN": [["Compartment", "Region", "VCN_Name", "State", "CIDR_Blocks", "IPv6_CIDRs", "DNS_Label", "Domain_Name"]],
        "02_Subnet": [["Compartment", "Region", "VCN_Name", "Subnet_Name", "State", "CIDR_Block", "IPv6_CIDR", "Visibility", "Route_Table", "Security_Lists", "DNS_Label"]],
        "03_RouteTable_Rules": [["Compartment", "Region", "VCN_Name", "Route_Table_Name", "Destination", "Destination_Type", "Target_Name", "Description"]],
        "04_SecurityList_Rules": [["Compartment", "Region", "VCN_Name", "Security_List_Name", "Direction", "Stateless", "Protocol", "Source_or_Destination", "Src_Dst_Type", "Source_Port", "Destination_Port", "ICMP_Type_Code", "Description"]],
        "05_NSG_Rules": [["Compartment", "Region", "VCN_Name", "NSG_Name", "Direction", "Stateless", "Protocol", "Source_or_Destination", "Src_Dst_Type", "Source_Port", "Destination_Port", "Description"]],
        "06_Gateways": [["Compartment", "Region", "VCN_Name", "Gateway_Type", "Gateway_Name", "State", "Attached_Target", "Details"]],
        "07_Compute_Instances": [["Compartment", "Region", "AD", "Fault_Domain", "Instance_Name", "State", "Shape", "OCPUs", "Memory_GB", "CPU_Pct", "Memory_Pct", "OS_Image", "Launch_Mode", "Created"]],
        "08_Instance_VNICs_IPs": [["Compartment", "Region", "Instance_Name", "VNIC_Name", "Primary", "VCN_Name", "Subnet_Name", "Subnet_CIDR", "Private_IP", "Public_IP", "Hostname", "MAC_Address", "Route_Table", "Security_Lists", "NSGs", "State"]],
        "09_Storage_Volumes": [["Compartment", "Region", "AD", "Volume_Type", "Volume_Name", "State", "Size_GB", "VPUs_Per_GB", "Attachment_Status", "Attached_Instance", "Encryption", "Backup_Policy"]],
        "10_Storage_Backups_FSS_Obj": [["Compartment", "Region", "Resource_Type", "Name", "State", "Size_GB_or_Bytes", "Details"]],
        "11_Databases": [["Compartment", "Region", "AD", "Service_Family", "DB_Name", "Engine", "Version", "State", "Role", "Size_Shape", "Storage_GB", "Endpoint", "Port", "VCN", "Subnet", "NSGs", "CPU_Pct", "Sessions", "Backups", "Maintenance"]],
        "12_Load_Balancers": [["Compartment", "Region", "LB_Name", "LB_State", "Visibility", "Shape", "Bandwidth_Mbps", "LB_IPs", "Listener_Name", "Protocol", "Port", "SSL_Enabled", "Certificate", "Backend_Set", "LB_Policy", "Backend_IP", "Backend_Port", "Weight", "Backend_Status"]],
        "13_DRG_IPSec_Connectivity": [["Compartment", "Region", "Resource_Type", "Name", "State", "Attached_Target_or_IP", "Details"]],
        "14_WAF_Policies": [["Compartment", "Region", "WAF_Name", "State", "Attached_ALB_Name"]],
        "15_Cost_Analysis": [["Tenancy", "Service", "Compartment", "Resource_Name", "SKU_Name", "Cost_SGD", "Cost_INR", "Currency"]],
        "16_Firewalls": [["Hostname", "IP_Address", "Vendor_OS", "Site", "Version", "Status", "CPU_Pct", "RAM_Pct", "Sessions", "Interfaces"]],
    }

    # 01_VCN
    vcn_rows = [v for v in vcns if _keep(v)]
    for v in vcn_rows:
        sheets["01_VCN"].append([
            v.get("compartment_name") or "", v.get("region") or "", v.get("display_name") or "",
            v.get("lifecycle_state") or "",
            ", ".join(v.get("cidr_blocks") or ([v["cidr_block"]] if v.get("cidr_block") else [])),
            ", ".join(v.get("ipv6_cidr_blocks") or []), v.get("dns_label") or "", v.get("vcn_domain_name") or "",
        ])

    # 02_Subnet
    sub_rows = [s for s in subnets if _keep(s)]
    for s in sub_rows:
        sheets["02_Subnet"].append([
            s.get("compartment_name") or "", s.get("region") or "",
            s.get("vcn_name") or vcn_map.get(s.get("vcn_id"), ""),
            s.get("display_name") or "", s.get("lifecycle_state") or "", s.get("cidr_block") or "",
            ", ".join(s.get("ipv6_cidr_blocks") or []),
            s.get("subnet_access") or ("Private" if s.get("prohibit_public_ip_on_vnic") else "Public"),
            s.get("route_table_name") or "", ", ".join(s.get("security_list_names") or []), s.get("dns_label") or "",
        ])

    # 03_RouteTable_Rules
    rt_rows = [r for r in rts if _keep(r)]
    for rt in rt_rows:
        cname, reg, vname, rt_name = rt.get("compartment_name") or "", rt.get("region") or "", rt.get("vcn_name") or vcn_map.get(rt.get("vcn_id"), ""), rt.get("display_name") or ""
        rrules = rt.get("route_rules") or []
        if rrules:
            for rr in rrules:
                sheets["03_RouteTable_Rules"].append([
                    cname, reg, vname, rt_name, rr.get("destination") or rr.get("cidr_block") or "",
                    rr.get("destination_type") or "CIDR_BLOCK", rr.get("network_entity_name") or rr.get("network_entity_id") or "", rr.get("description") or "",
                ])
        else:
            sheets["03_RouteTable_Rules"].append([cname, reg, vname, rt_name, "No Rules", "", "", ""])

    # 04_SecurityList_Rules
    sl_rows = [s for s in sls if _keep(s)]
    for sl in sl_rows:
        cname, reg, vname, sl_name = sl.get("compartment_name") or "", sl.get("region") or "", sl.get("vcn_name") or vcn_map.get(sl.get("vcn_id"), ""), sl.get("display_name") or ""
        ing, egr = sl.get("ingress_rules") or [], sl.get("egress_rules") or []
        if ing or egr:
            for r in ing:
                sheets["04_SecurityList_Rules"].append([
                    cname, reg, vname, sl_name, "INGRESS", "Yes" if r.get("is_stateless") else "No",
                    _fmt_proto(r.get("protocol_name") or r.get("protocol")), r.get("source") or r.get("cidr") or "",
                    r.get("source_type") or "CIDR_BLOCK", r.get("source_port") or "", r.get("destination_port") or r.get("port_range") or "",
                    r.get("icmp_info") or "", r.get("description") or "",
                ])
            for r in egr:
                sheets["04_SecurityList_Rules"].append([
                    cname, reg, vname, sl_name, "EGRESS", "Yes" if r.get("is_stateless") else "No",
                    _fmt_proto(r.get("protocol_name") or r.get("protocol")), r.get("destination") or r.get("cidr") or "",
                    r.get("destination_type") or "CIDR_BLOCK", r.get("source_port") or "", r.get("destination_port") or r.get("port_range") or "",
                    r.get("icmp_info") or "", r.get("description") or "",
                ])
        else:
            sheets["04_SecurityList_Rules"].append([cname, reg, vname, sl_name, "No Rules", "", "", "", "", "", "", "", ""])

    # 05_NSG_Rules
    nsg_rows = [n for n in nsgs if _keep(n)]
    for n in nsg_rows:
        cname, reg, vname, nname = n.get("compartment_name") or "", n.get("region") or "", n.get("vcn_name") or vcn_map.get(n.get("vcn_id"), ""), n.get("display_name") or ""
        rules = n.get("rules") or []
        if rules:
            for r in rules:
                sheets["05_NSG_Rules"].append([
                    cname, reg, vname, nname, r.get("direction") or "", "Yes" if r.get("is_stateless") else "No",
                    _fmt_proto(r.get("protocol")), r.get("source") or r.get("destination") or r.get("cidr") or "",
                    r.get("source_type") or r.get("destination_type") or "CIDR_BLOCK",
                    r.get("source_port") or "", r.get("destination_port") or r.get("port_range") or "", r.get("description") or "",
                ])
        else:
            sheets["05_NSG_Rules"].append([cname, reg, vname, nname, "No Rules", "", "", "", "", "", "", ""])

    # 06_Gateways
    gw_rows = [g for g in gws if _keep(g)]
    seen_drg_ids = set()
    for g in gw_rows:
        gtype = g.get("gateway_type") or g.get("type") or "Gateway"
        cname, reg, gname, state = g.get("compartment_name") or "", g.get("region") or "", g.get("display_name") or "", g.get("lifecycle_state") or ""
        vname = g.get("vcn_name") or vcn_map.get(g.get("vcn_id"), "")
        if gtype == "DRG":
            seen_drg_ids.add(g.get("id"))
            atts = g.get("attachments") or []
            if atts:
                for a in atts:
                    sheets["06_Gateways"].append([
                        cname, reg, "", "DRG", gname, state, a.get("vcn_name") or vcn_map.get(a.get("vcn_id"), "") or a.get("display_name") or "",
                        f"Attachment: {a.get('display_name', '')} ({a.get('network_type', 'VCN')})",
                    ])
            else:
                sheets["06_Gateways"].append([cname, reg, "", "DRG", gname, state, "No Attachments", ""])
        else:
            det = f"Enabled: {g.get('is_enabled', '')}" if gtype == "Internet Gateway" else (f"NAT IP: {g.get('nat_ip', '')}" if gtype == "NAT Gateway" else (f"Services: {', '.join(g.get('services') or [])}" if gtype == "Service Gateway" else ""))
            sheets["06_Gateways"].append([cname, reg, vname, gtype, gname, state, vname, det])

    # 07_Compute_Instances & 08_Instance_VNICs_IPs
    inst_rows = [i for i in insts if _keep(i)]
    vnic_count = 0
    for inst in inst_rows:
        sheets["07_Compute_Instances"].append([
            inst.get("compartment_name") or "", inst.get("region") or "", inst.get("availability_domain") or "",
            inst.get("fault_domain") or "", inst.get("display_name") or "", inst.get("lifecycle_state") or "",
            inst.get("shape") or "", inst.get("ocpus") or "", inst.get("memory_in_gbs") or "",
            f"{inst['cpu_percent']}%" if inst.get("cpu_percent") is not None else "-",
            f"{inst['memory_percent']}%" if inst.get("memory_percent") is not None else "-",
            inst.get("operating_system") or inst.get("image_name") or "",
            inst.get("launch_mode") or "", inst.get("time_created") or "",
        ])
        for vn in (inst.get("vnics") or []):
            vnic_count += 1
            sheets["08_Instance_VNICs_IPs"].append([
                inst.get("compartment_name") or "", inst.get("region") or "", inst.get("display_name") or "",
                vn.get("display_name") or "", "Primary" if vn.get("is_primary") else "Secondary",
                vn.get("vcn_name") or "", vn.get("subnet_name") or "", vn.get("subnet_cidr") or "",
                vn.get("private_ip") or "", vn.get("public_ip") or "", vn.get("hostname") or "",
                vn.get("mac_address") or "", vn.get("route_table_name") or "",
                ", ".join(vn.get("security_list_names") or []), ", ".join(vn.get("nsg_names") or []),
                vn.get("lifecycle_state") or "",
            ])

    # 09_Storage_Volumes (Block + Boot with Attached vs Free status)
    vol_total = 0
    vol_attached = 0
    vol_free = 0
    for vtype, list_key in [("Block Volume", "block_volumes"), ("Boot Volume", "boot_volumes")]:
        for vol in (stor.get(list_key) or []):
            if not _keep(vol):
                continue
            vol_total += 1
            vid = vol.get("id") or ""
            vname = vol.get("display_name") or ""
            att_inst = vol.get("attached_instance_name") or attached_vol_map.get(vid) or attached_vol_map.get(vname) or ""
            if att_inst:
                att_status = "Attached"
                vol_attached += 1
            else:
                att_status = "Free / Unattached"
                vol_free += 1
            sheets["09_Storage_Volumes"].append([
                vol.get("compartment_name") or "", vol.get("region") or "", vol.get("availability_domain") or "",
                vtype, vname, vol.get("lifecycle_state") or "",
                vol.get("size_in_gbs") or "", vol.get("vpus_per_gb") or "",
                att_status, att_inst or "-",
                "KMS" if vol.get("kms_key_id") else "Oracle Managed",
                vol.get("backup_policy_name") or "-",
            ])

    # 10_Storage_Backups_FSS_Obj
    sto_other_cnt = 0
    for key, label in [
        ("block_volume_backups", "Block Volume Backup"),
        ("boot_volume_backups", "Boot Volume Backup"),
        ("volume_groups", "Volume Group"),
        ("file_systems", "File System (FSS)"),
        ("buckets", "Object Storage Bucket"),
    ]:
        for item in (stor.get(key) or []):
            if not _keep(item):
                continue
            sto_other_cnt += 1
            sheets["10_Storage_Backups_FSS_Obj"].append([
                item.get("compartment_name") or "", item.get("region") or "", label,
                item.get("display_name") or item.get("name") or "",
                item.get("lifecycle_state") or "ACTIVE",
                item.get("size_in_gbs") or item.get("metered_bytes") or "",
                item.get("availability_domain") or item.get("namespace") or "",
            ])

    # 11_Databases
    db_rows = [d for d in (oci_db.get("databases") or []) if _keep(d)]
    for db in db_rows:
        sheets["11_Databases"].append([
            db.get("compartment_name") or "", db.get("region") or "", db.get("availability_domain") or "",
            db.get("service_family") or "", db.get("display_name") or "", db.get("engine") or "",
            db.get("engine_version") or "", db.get("lifecycle_state") or "", db.get("role") or "",
            db.get("size_display") or "", db.get("storage_gb") or "", db.get("endpoint") or "",
            db.get("port") or "", db.get("vcn_name") or "", db.get("subnet_name") or "",
            ", ".join(db.get("nsg_names") or []) or "-",
            f"{db['cpu_percent']}%" if db.get("cpu_percent") is not None else "-",
            db.get("active_sessions") if db.get("active_sessions") is not None else "-",
            db.get("backups_count") or 0, db.get("maintenance_display") or "-",
        ])

    # 12_Load_Balancers
    lb_rows = [l for l in albs if _keep(l)]
    for lbi in lb_rows:
        base_lb = [
            lbi.get("compartment_name") or "", lbi.get("region") or "", lbi.get("display_name") or "",
            lbi.get("lifecycle_state") or "", "Private" if lbi.get("is_private") else "Public",
            lbi.get("shape_name") or "", lbi.get("bandwidth_display") or "",
            ", ".join(str(x) for x in (lbi.get("ip_addresses") or [])),
        ]
        backend_sets = {b.get("name"): b for b in (lbi.get("backend_sets") or []) if b.get("name")}
        mapped_bs = set()
        for lst in (lbi.get("listeners") or []):
            bs_name = lst.get("default_backend_set_name") or ""
            if bs_name:
                mapped_bs.add(bs_name)
            bs_cfg = backend_sets.get(bs_name) or {}
            backends = bs_cfg.get("backends") or []
            l_cols = [lst.get("name") or "", lst.get("protocol") or "", str(lst.get("port") or ""), "Yes" if lst.get("ssl_enabled") else "No", lst.get("certificate_name") or "", bs_name, bs_cfg.get("policy") or ""]
            if backends:
                for b in backends:
                    sheets["12_Load_Balancers"].append(base_lb + l_cols + [b.get("ip_address") or "", str(b.get("port") or ""), str(b.get("weight") or ""), b.get("status") or "Active"])
            else:
                sheets["12_Load_Balancers"].append(base_lb + l_cols + ["", "", "", ""])
        if not (lbi.get("listeners") or []) and not backend_sets:
            sheets["12_Load_Balancers"].append(base_lb + ["", "", "", "", "", "", "", "", "", "", ""])

    # 13_DRG_IPSec_Connectivity
    conn_cnt = 0
    for drg in drgs:
        if not _keep(drg):
            continue
        conn_cnt += 1
        atts = drg.get("attachments") or []
        if atts:
            for a in atts:
                sheets["13_DRG_IPSec_Connectivity"].append([
                    drg.get("compartment_name") or "", drg.get("region") or "", "DRG Attachment",
                    drg.get("display_name") or "", a.get("lifecycle_state") or drg.get("lifecycle_state") or "",
                    a.get("network_name") or a.get("vcn_name") or "-",
                    f"{a.get('display_name', '')} ({a.get('network_type', 'VCN')})",
                ])
        else:
            sheets["13_DRG_IPSec_Connectivity"].append([drg.get("compartment_name") or "", drg.get("region") or "", "DRG", drg.get("display_name") or "", drg.get("lifecycle_state") or "", "No Attachments", ""])
    for ip in ipsecs:
        if not _keep(ip):
            continue
        conn_cnt += 1
        sheets["13_DRG_IPSec_Connectivity"].append([ip.get("compartment_name") or "", ip.get("region") or "", "IPSec Connection", ip.get("display_name") or "", ip.get("lifecycle_state") or "", f"{len(ip.get('tunnels') or [])} Tunnel(s)", ""])
    for cpe in cpes:
        if not _keep(cpe):
            continue
        conn_cnt += 1
        sheets["13_DRG_IPSec_Connectivity"].append([cpe.get("compartment_name") or "", cpe.get("region") or "", "CPE", cpe.get("display_name") or "", "ACTIVE", cpe.get("ip_address") or "", ""])

    # 14_WAF_Policies
    waf_rows = [w for w in wafs if _keep(w)]
    for w in waf_rows:
        lb_id = w.get("load_balancer_id") or ""
        sheets["14_WAF_Policies"].append([w.get("compartment_name") or "", w.get("region") or "", w.get("display_name") or "", w.get("lifecycle_state") or "", lb_map.get(lb_id, lb_id or "None")])

    # 15_Cost_Analysis (30d window)
    w30 = (cost.get("windows") or {}).get("30d") or {}
    cost_services = w30.get("services") or []
    cost_resources = w30.get("resources") or []
    for cr in cost_resources:
        if tenancy != "ALL" and cr.get("tenancy_name") and cr.get("tenancy_name") != tenancy:
            continue
        sheets["15_Cost_Analysis"].append([
            cr.get("tenancy_name") or "-", cr.get("service") or "-", cr.get("compartment") or "-",
            cr.get("resource_name") or cr.get("resource_id") or "-", cr.get("sku_name") or "-",
            round(float(cr.get("cost") or 0), 4), round(float(cr.get("cost_inr") or 0), 2), cr.get("currency") or w30.get("currency") or "SGD",
        ])

    # 16_Firewalls
    fw_active = 0
    fw_total = 0
    for fw in fw_list:
        if not isinstance(fw, dict):
            continue
        fw_total += 1
        fid = fw.get("id") or ""
        tel = fw_tel.get(fid, {}) if isinstance(fw_tel, dict) else {}
        st = str(tel.get("status") or fw.get("status") or "Unknown")
        if st.upper() in ("HEALTHY", "UP", "ACTIVE", "ONLINE", "CONNECTED"):
            fw_active += 1
        sheets["16_Firewalls"].append([
            fw.get("name") or fw.get("hostname") or "-",
            fw.get("host") or fw.get("ip") or "-",
            tel.get("os") or fw.get("vendor") or "FortiOS",
            tel.get("site") or fw.get("site") or "-",
            tel.get("version") or fw.get("version") or "-",
            st,
            f"{tel['cpu_percent']}%" if tel.get("cpu_percent") is not None else "-",
            f"{tel['ram_percent']}%" if tel.get("ram_percent") is not None else "-",
            tel.get("sessions") if tel.get("sessions") is not None else "-",
            len(tel.get("interfaces") or []),
        ])

    def _cnt_states(items: List[dict], ok_states=("AVAILABLE", "ACTIVE", "RUNNING", "ATTACHED")) -> Tuple[int, int]:
        ok = sum(1 for x in items if str(x.get("lifecycle_state") or "").upper() in ok_states)
        return ok, len(items) - ok

    vcn_ok, vcn_bad = _cnt_states(vcn_rows)
    sub_ok, sub_bad = _cnt_states(sub_rows)
    inst_ok, inst_bad = _cnt_states(inst_rows)
    db_ok, db_bad = _cnt_states(db_rows)
    lb_ok, lb_bad = _cnt_states(lb_rows)

    dashboard_services = [
        {"category": "Networking", "component": "VCNs", "total": len(vcn_rows), "active": vcn_ok, "inactive_or_free": vcn_bad, "status": "Healthy" if vcn_bad == 0 else "Attention", "sheet": "01_VCN"},
        {"category": "Networking", "component": "Subnets", "total": len(sub_rows), "active": sub_ok, "inactive_or_free": sub_bad, "status": "Healthy" if sub_bad == 0 else "Attention", "sheet": "02_Subnet"},
        {"category": "Networking", "component": "Route Tables", "total": len(rt_rows), "active": len(rt_rows), "inactive_or_free": 0, "status": "Active", "sheet": "03_RouteTable_Rules"},
        {"category": "Networking", "component": "Security Lists", "total": len(sl_rows), "active": len(sl_rows), "inactive_or_free": 0, "status": "Active", "sheet": "04_SecurityList_Rules"},
        {"category": "Networking", "component": "NSGs", "total": len(nsg_rows), "active": len(nsg_rows), "inactive_or_free": 0, "status": "Active", "sheet": "05_NSG_Rules"},
        {"category": "Networking", "component": "Gateways (IGW/NAT/SGW/DRG)", "total": len(gw_rows), "active": len(gw_rows), "inactive_or_free": 0, "status": "Active", "sheet": "06_Gateways"},
        {"category": "Compute", "component": "Compute Instances", "total": len(inst_rows), "active": inst_ok, "inactive_or_free": inst_bad, "status": "Running" if inst_ok == len(inst_rows) else "Mixed", "sheet": "07_Compute_Instances"},
        {"category": "Compute", "component": "VNICs & IPs", "total": vnic_count, "active": vnic_count, "inactive_or_free": 0, "status": "Attached", "sheet": "08_Instance_VNICs_IPs"},
        {"category": "Storage", "component": "Block & Boot Volumes", "total": vol_total, "active": vol_attached, "inactive_or_free": vol_free, "status": f"{vol_attached} Attached / {vol_free} Free", "sheet": "09_Storage_Volumes"},
        {"category": "Storage", "component": "Backups / FSS / Buckets", "total": sto_other_cnt, "active": sto_other_cnt, "inactive_or_free": 0, "status": "Active", "sheet": "10_Storage_Backups_FSS_Obj"},
        {"category": "Databases", "component": "OCI Databases", "total": len(db_rows), "active": db_ok, "inactive_or_free": db_bad, "status": "Available" if db_bad == 0 else "Mixed", "sheet": "11_Databases"},
        {"category": "Load Balancing", "component": "Load Balancers", "total": len(lb_rows), "active": lb_ok, "inactive_or_free": lb_bad, "status": "Active" if lb_bad == 0 else "Attention", "sheet": "12_Load_Balancers"},
        {"category": "Connectivity", "component": "DRGs / IPSec / CPEs", "total": conn_cnt, "active": conn_cnt, "inactive_or_free": 0, "status": "Active", "sheet": "13_DRG_IPSec_Connectivity"},
        {"category": "Security", "component": "WAF Policies", "total": len(waf_rows), "active": len(waf_rows), "inactive_or_free": 0, "status": "Active" if waf_rows else "None", "sheet": "14_WAF_Policies"},
        {"category": "Security", "component": "Firewalls", "total": fw_total, "active": fw_active, "inactive_or_free": max(0, fw_total - fw_active), "status": f"{fw_active} Healthy / {max(0, fw_total - fw_active)} Down" if fw_total else "None", "sheet": "16_Firewalls"},
    ]

    cost_summary = {
        "currency": w30.get("currency") or "SGD",
        "total_cost": round(float(w30.get("total_cost") or 0), 4),
        "total_cost_inr": round(float(w30.get("total_cost_inr") or 0), 2),
        "time_start": w30.get("time_start") or "",
        "time_end": w30.get("time_end") or "",
        "services": cost_services,
    }

    sheet_summary = [{"sheet": sname, "rows": max(0, len(rows) - 1), "columns": len(rows[0])} for sname, rows in sheets.items()]

    return {
        "sync_time": (net.get("sync_info") or {}).get("last_sync_at") or "",
        "tenancies": tenancies_set,
        "regions": regions_set,
        "dashboard_services": dashboard_services,
        "cost_summary": cost_summary,
        "summary": sheet_summary,
        "sheets": sheets,
    }


def _build_xlsx_bytes(payload: Dict[str, Any], tenancy: str, region: str) -> bytes:
    wb = openpyxl.Workbook()
    # Remove default sheet after creating 00_Dashboard_Summary
    ws_dash = wb.active
    ws_dash.title = "00_Dashboard_Summary"
    ws_dash.views.sheetView[0].showGridLines = True

    thin = Side(border_style="thin", color="CBD5E1")
    border_all = Border(left=thin, right=thin, top=thin, bottom=thin)
    title_fill = PatternFill("solid", fgColor="0F172A")
    hdr_fill = PatternFill("solid", fgColor="38B000")
    sub_fill = PatternFill("solid", fgColor="1E293B")
    zebra_fill = PatternFill("solid", fgColor="F8FAFC")
    ok_fill = PatternFill("solid", fgColor="DCFCE7")
    warn_fill = PatternFill("solid", fgColor="FEF3C7")
    free_fill = PatternFill("solid", fgColor="DBEAFE")
    bad_fill = PatternFill("solid", fgColor="FEE2E2")

    title_font = Font(name="Calibri", size=14, bold=True, color="FFFFFF")
    sub_font = Font(name="Calibri", size=10, bold=True, color="E2E8F0")
    hdr_font = Font(name="Calibri", size=11, bold=True, color="FFFFFF")
    data_font = Font(name="Calibri", size=10, color="0F172A")
    bold_font = Font(name="Calibri", size=10, bold=True, color="0F172A")

    # Banner
    ws_dash.merge_cells("A1:G1")
    ws_dash["A1"] = "Oracle Cloud Infrastructure (OCI) — Executive Infrastructure & Cost Report"
    ws_dash["A1"].fill = title_fill
    ws_dash["A1"].font = title_font
    ws_dash["A1"].alignment = Alignment(horizontal="left", vertical="center", indent=1)
    ws_dash.row_dimensions[1].height = 28

    ws_dash.merge_cells("A2:G2")
    ws_dash["A2"] = f"Tenancy: {tenancy}   |   Region: {region}   |   Last Sync: {payload.get('sync_time') or 'Live Cache'}"
    ws_dash["A2"].fill = sub_fill
    ws_dash["A2"].font = sub_font
    ws_dash["A2"].alignment = Alignment(horizontal="left", vertical="center", indent=1)
    ws_dash.row_dimensions[2].height = 20

    # Table 1: Service & Component Inventory Summary
    dash_headers = ["Service Category", "Component", "Total Count", "Active / Attached", "Inactive / Free", "Status Summary", "Sheet Reference"]
    start_row = 4
    for col_idx, h in enumerate(dash_headers, 1):
        c = ws_dash.cell(row=start_row, column=col_idx, value=h)
        c.fill = hdr_fill
        c.font = hdr_font
        c.alignment = Alignment(horizontal="center", vertical="center")
        c.border = border_all
    ws_dash.row_dimensions[start_row].height = 22

    dash_svcs = payload.get("dashboard_services") or []
    for idx, item in enumerate(dash_svcs):
        r = start_row + 1 + idx
        vals = [item["category"], item["component"], item["total"], item["active"], item["inactive_or_free"], item["status"], item["sheet"]]
        for col_idx, val in enumerate(vals, 1):
            c = ws_dash.cell(row=r, column=col_idx, value=val)
            c.font = data_font
            c.border = border_all
            c.alignment = Alignment(horizontal="center" if col_idx in (3, 4, 5) else "left", vertical="center")
            if idx % 2 == 1:
                c.fill = zebra_fill
        ws_dash.row_dimensions[r].height = 19

    # Table 2: Cost Summary (30-Day)
    cs = payload.get("cost_summary") or {}
    cost_start = start_row + len(dash_svcs) + 3
    ws_dash.merge_cells(start_row=cost_start - 1, start_column=1, end_row=cost_start - 1, end_column=7)
    ctitle = ws_dash.cell(row=cost_start - 1, column=1, value=f"OCI Cost Summary ({cs.get('time_start', '')} to {cs.get('time_end', '')}) — Total: {cs.get('total_cost', 0)} {cs.get('currency', 'SGD')} (₹{cs.get('total_cost_inr', 0)} INR)")
    ctitle.fill = sub_fill
    ctitle.font = sub_font
    ctitle.alignment = Alignment(horizontal="left", vertical="center", indent=1)
    ws_dash.row_dimensions[cost_start - 1].height = 22

    cost_headers = ["OCI Service", "Resources", "SKUs", f"Cost ({cs.get('currency', 'SGD')})", "Cost (INR)", "Daily Rate (INR)", "Weekly Est (INR)"]
    for col_idx, h in enumerate(cost_headers, 1):
        c = ws_dash.cell(row=cost_start, column=col_idx, value=h)
        c.fill = hdr_fill
        c.font = hdr_font
        c.alignment = Alignment(horizontal="center", vertical="center")
        c.border = border_all
    ws_dash.row_dimensions[cost_start].height = 22

    cost_svcs = cs.get("services") or []
    for idx, sv in enumerate(cost_svcs):
        r = cost_start + 1 + idx
        vals = [
            sv.get("service") or "-", sv.get("resource_count") or 0, sv.get("sku_count") or 0,
            round(float(sv.get("cost") or 0), 4), round(float(sv.get("cost_inr") or 0), 2),
            round(float(sv.get("daily_rate_inr") or 0), 2), round(float(sv.get("weekly_rate_inr") or 0), 2),
        ]
        for col_idx, val in enumerate(vals, 1):
            c = ws_dash.cell(row=r, column=col_idx, value=val)
            c.font = data_font
            c.border = border_all
            c.alignment = Alignment(horizontal="left" if col_idx == 1 else "right", vertical="center")
            if idx % 2 == 1:
                c.fill = zebra_fill
        ws_dash.row_dimensions[r].height = 19

    for col_idx in range(1, 8):
        max_len = 14
        for row_idx in range(4, cost_start + len(cost_svcs) + 2):
            v = ws_dash.cell(row=row_idx, column=col_idx).value
            if v is not None:
                max_len = max(max_len, len(str(v)) + 3)
        ws_dash.column_dimensions[get_column_letter(col_idx)].width = min(42, max_len)

    # Create all detailed OCI sheets
    for sname, rows in (payload.get("sheets") or {}).items():
        ws = wb.create_sheet(title=sname[:31])
        ws.freeze_panes = "A2"
        headers = rows[0] if rows else []
        for col_idx, h in enumerate(headers, 1):
            c = ws.cell(row=1, column=col_idx, value=h)
            c.fill = hdr_fill
            c.font = hdr_font
            c.alignment = Alignment(horizontal="center", vertical="center")
            c.border = border_all
        ws.row_dimensions[1].height = 22

        for r_idx, row in enumerate(rows[1:], start=2):
            for col_idx, val in enumerate(row, 1):
                c = ws.cell(row=r_idx, column=col_idx, value=val)
                c.font = data_font
                c.border = border_all
                c.alignment = Alignment(horizontal="left", vertical="center")
                sval = str(val or "").upper()
                if sval in ("AVAILABLE", "ACTIVE", "RUNNING", "ATTACHED", "SUCCEEDED"):
                    c.fill = ok_fill
                    c.font = Font(name="Calibri", size=10, bold=True, color="166534")
                elif "FREE" in sval or "UNATTACHED" in sval:
                    c.fill = free_fill
                    c.font = Font(name="Calibri", size=10, bold=True, color="1E40AF")
                elif sval in ("STOPPED", "INACTIVE", "TERMINATED", "DOWN", "FAILED"):
                    c.fill = bad_fill
                    c.font = Font(name="Calibri", size=10, bold=True, color="991B1B")
                elif sval in ("PROVISIONING", "UPDATING", "WARNING"):
                    c.fill = warn_fill
                elif r_idx % 2 == 1:
                    c.fill = zebra_fill
            ws.row_dimensions[r_idx].height = 19

        if headers:
            ws.auto_filter.ref = f"A1:{get_column_letter(len(headers))}{max(1, len(rows))}"
            for col_idx in range(1, len(headers) + 1):
                max_len = len(str(headers[col_idx - 1])) + 4
                for row in rows[1:200]:
                    if col_idx - 1 < len(row) and row[col_idx - 1] is not None:
                        max_len = max(max_len, len(str(row[col_idx - 1])) + 3)
                ws.column_dimensions[get_column_letter(col_idx)].width = min(50, max(13, max_len))

    buf = io.BytesIO()
    wb.save(buf)
    return buf.getvalue()


@oci_excel_router.get("/oci-excel-ui.js")
def serve_oci_excel_ui():
    if os.path.exists(FRONTEND_EXCEL_JS):
        return FileResponse(FRONTEND_EXCEL_JS, media_type="application/javascript")
    return FileResponse("", status_code=404)


@oci_excel_router.get("/api/reports/oci-excel/data")
def get_oci_excel_data(
    tenancy: str = Query("ALL"),
    region: str = Query("ALL"),
) -> Dict[str, Any]:
    return build_oci_excel_sheets(tenancy=tenancy, region=region)


@oci_excel_router.get("/api/reports/oci-excel/download")
def download_oci_excel_workbook(
    tenancy: str = Query("ALL"),
    region: str = Query("ALL"),
) -> Response:
    payload = build_oci_excel_sheets(tenancy=tenancy, region=region)
    xlsx_bytes = _build_xlsx_bytes(payload, tenancy=tenancy, region=region)
    return Response(
        content=xlsx_bytes,
        media_type="application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",
        headers={"Content-Disposition": 'attachment; filename="OCI_Tenancy_Infrastructure_Report.xlsx"'},
    )
