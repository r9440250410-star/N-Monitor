"""
Global N-Monitor Email Notifications Engine (Gmail Active · Outlook Coming Soon).

Strictly NO MOCK DATA.
- Real SMTP authentication validation for Gmail (smtp.gmail.com STARTTLS :587 / SSL :465).
- Per-recipient-email notification subscriptions with granular OCI, AWS, and SNMP/Host alert rules.
- Cooldown deduplication and real email delivery audit log.
"""

from __future__ import annotations

import asyncio
from datetime import datetime, timezone
from email.header import Header
from email.mime.multipart import MIMEMultipart
from email.mime.text import MIMEText
from email.utils import formatdate, make_msgid
import html
import json
import os
import re
import smtplib
import ssl
import threading
import time
import uuid
from typing import Any, Dict, List, Optional

from fastapi import APIRouter, HTTPException
from fastapi.responses import FileResponse
from pydantic import BaseModel
from secrets_crypto import decrypt_secret, encrypt_secret
from tenant_context import TenantPath, tenant_path

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
NOTIF_CONFIG_FILE = TenantPath("notifications_config.json")
NOTIF_LOG_FILE = TenantPath("notifications_log.json")
NOTIF_COOLDOWN_FILE = TenantPath("notifications_cooldown_cache.json")
FRONTEND_NOTIF_JS = os.path.abspath(os.path.join(BASE_DIR, "..", "frontend", "notifications.js"))

notifications_router = APIRouter()
_io_lock = threading.Lock()

DEFAULT_RULES: Dict[str, Any] = {
    # Oracle Cloud (OCI)
    "oci_enabled": True,
    "oci_networking": True,
    "oci_vcn": True,
    "oci_subnet": True,
    "oci_route_table": True,
    "oci_security_list": True,
    "oci_nsg": True,
    "oci_gateway": True,
    "oci_psa": True,
    "oci_compute": True,
    "oci_instance_changes": True,
    "oci_instance_cpu": True,
    "oci_instance_mem": True,
    "oci_dedicated_host": True,
    "oci_instance_pool": True,
    "oci_custom_image": True,
    "oci_reserved_public_ip": True,
    "oci_storage": True,
    "oci_block_volume": True,
    "oci_boot_volume": True,
    "oci_volume_group": True,
    "oci_file_storage": True,
    "oci_object_storage": True,
    "oci_databases": True,
    "oci_db_instances": True,
    "oci_db_backups": True,
    "oci_services": True,
    "oci_oke": True,
    "oci_functions": True,
    "oci_container_instances": True,
    "oci_ocir": True,
    "oci_artifact_registry": True,
    "oci_streaming": True,
    "oci_queue": True,
    "oci_security": True,
    "oci_network_firewall": True,
    "oci_waf": True,
    "oci_identity_domain": True,
    "oci_network_source": True,
    "oci_iam_policy": True,
    "oci_compartment": True,
    "oci_lb": True,
    "oci_alb": True,
    "oci_nlb": True,
    "oci_lb_certs": True,
    "oci_lb_unhealthy": True,
    "oci_connectivity": True,
    "oci_ipsec": True,
    "oci_fastconnect": True,
    "oci_cpe": True,
    "oci_drg": True,
    "oci_api_gateway": True,
    # Amazon Web Services (AWS)
    "aws_enabled": True,
    "aws_vpc": True,
    "aws_vpc_core": True,
    "aws_subnet": True,
    "aws_route_table": True,
    "aws_security_group": True,
    "aws_network_acl": True,
    "aws_gateway": True,
    "aws_endpoint": True,
    "aws_compute": True,
    "aws_ec2_changes": True,
    "aws_ec2_cpu": True,
    "aws_launch_template": True,
    "aws_asg": True,
    "aws_dedicated_host": True,
    "aws_capacity_reservation": True,
    "aws_ami": True,
    "aws_storage": True,
    "aws_ebs_volume": True,
    "aws_ebs_snapshot": True,
    "aws_dlm_policy": True,
    "aws_lb": True,
    "aws_elbv2_lb": True,
    "aws_elbv2_tg": True,
    "aws_elbv2_ts": True,
    "aws_db": True,
    "aws_rds_cluster": True,
    "aws_rds_instance": True,
    "aws_rds_snapshot": True,
    "aws_connectivity": True,
    "aws_vpn_s2s": True,
    "aws_tgw": True,
    "aws_account_changes": True,
    # SNMP & Host / Tool Monitoring
    "snmp_enabled": True,
    "snmp_host_removed_down": True,
    "snmp_host_down": True,
    "snmp_host_reboot": True,
    "snmp_host_removed": True,
    "snmp_services_ports": True,
    "snmp_service_stopped": True,
    "snmp_port_hung": True,
    "snmp_cpu_memory": True,
    "snmp_high_cpu": True,
    "snmp_high_mem": True,
    "snmp_high_session": True,
    # Firewalls & Security Fleet
    "fw_enabled": True,
    "fw_threats_security": True,
    "fw_threat_hit": True,
    "fw_security_flag": True,
    "fw_lifecycle": True,
    "fw_onboarding_changes": True,
    "fw_health": True,
    "fw_down": True,
    "fw_interface_down": True,
    "fw_high_resources": True,
    # Thresholds
    "cpu_threshold_pct": 85,
    "memory_threshold_pct": 85,
    "cooldown_minutes": 15,
}

DEFAULT_NOTIF_CONFIG: Dict[str, Any] = {
    "provider": "gmail",
    "smtp_server": "smtp.gmail.com",
    "smtp_port": 587,
    "security_mode": "STARTTLS",
    "email": "",
    "password": "",
    "sender_name": "N-Monitor Alerts",
    "authenticated": False,
    "authenticated_at": "",
    "subscriptions": [],
}


def _utc_now_iso() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _atomic_write_json(path: str, data: Any) -> None:
    tmp = f"{path}.tmp"
    with open(tmp, "w", encoding="utf-8") as f:
        json.dump(data, f, indent=2)
        f.flush()
        os.fsync(f.fileno())
    os.replace(tmp, path)


def _normalize_scope(raw: Optional[Dict[str, Any]]) -> Dict[str, Dict[str, List[str]]]:
    """Normalize per-cloud dynamic account & specific-resource filters (empty list = all)."""
    out: Dict[str, Dict[str, List[str]]] = {}
    for slot in ("oci", "aws", "snmp", "firewalls"):
        src = (raw or {}).get(slot) if isinstance(raw, dict) else None
        accts: List[str] = []
        ress: List[str] = []
        if isinstance(src, dict):
            accts = [str(x).strip() for x in (src.get("accounts") or []) if str(x).strip()]
            ress = [str(x).strip() for x in (src.get("resources") or []) if str(x).strip()]
        out[slot] = {"accounts": list(dict.fromkeys(accts)), "resources": list(dict.fromkeys(ress))}
    return out


def _normalize_rules(raw: Optional[Dict[str, Any]]) -> Dict[str, Any]:
    out = dict(DEFAULT_RULES)
    if isinstance(raw, dict):
        for k in out:
            if k in raw:
                out[k] = raw[k]
    out["cpu_threshold_pct"] = max(1, min(100, int(out.get("cpu_threshold_pct") or 85)))
    out["memory_threshold_pct"] = max(1, min(100, int(out.get("memory_threshold_pct") or 85)))
    out["cooldown_minutes"] = max(0, min(1440, int(out.get("cooldown_minutes") if out.get("cooldown_minutes") is not None else 15)))
    return out


def load_notif_config() -> Dict[str, Any]:
    with _io_lock:
        if not os.path.exists(NOTIF_CONFIG_FILE):
            return json.loads(json.dumps(DEFAULT_NOTIF_CONFIG))
        try:
            with open(NOTIF_CONFIG_FILE, "r", encoding="utf-8") as f:
                raw = json.load(f)
            if not isinstance(raw, dict):
                return json.loads(json.dumps(DEFAULT_NOTIF_CONFIG))
            if raw.get("password"):
                raw["password"] = decrypt_secret(raw["password"])
            merged = json.loads(json.dumps(DEFAULT_NOTIF_CONFIG))
            for k in ("provider", "smtp_server", "smtp_port", "security_mode", "email", "password", "sender_name", "authenticated", "authenticated_at"):
                if k in raw:
                    merged[k] = raw[k]
            subs = raw.get("subscriptions")
            if isinstance(subs, list):
                clean_subs: List[Dict[str, Any]] = []
                for s in subs:
                    if isinstance(s, dict) and s.get("recipient_email"):
                        clean_subs.append({
                            "id": str(s.get("id") or uuid.uuid4()),
                            "recipient_email": str(s["recipient_email"]).strip(),
                            "rule_name": str(s.get("rule_name") or "").strip(),
                            "enabled": bool(s.get("enabled", True)),
                            "created_at": str(s.get("created_at") or ""),
                            "rules": _normalize_rules(s.get("rules")),
                            "scope": _normalize_scope(s.get("scope")),
                        })
                merged["subscriptions"] = clean_subs
            return merged
        except Exception:
            return json.loads(json.dumps(DEFAULT_NOTIF_CONFIG))


def save_notif_config(cfg: Dict[str, Any]) -> None:
    with _io_lock:
        to_save = json.loads(json.dumps(cfg))
        if to_save.get("password"):
            to_save["password"] = encrypt_secret(to_save["password"])
        _atomic_write_json(NOTIF_CONFIG_FILE, to_save)


def sanitize_notif_config(cfg: Dict[str, Any]) -> Dict[str, Any]:
    out = json.loads(json.dumps(cfg))
    out["has_password"] = bool(out.get("password"))
    out["password"] = "********" if out.get("password") else ""
    return out


def _append_notif_log(entry: Dict[str, Any]) -> None:
    with _io_lock:
        logs: List[Dict[str, Any]] = []
        if os.path.exists(NOTIF_LOG_FILE):
            try:
                with open(NOTIF_LOG_FILE, "r", encoding="utf-8") as f:
                    loaded = json.load(f)
                if isinstance(loaded, list):
                    logs = loaded
            except Exception:
                logs = []
        logs.insert(0, entry)
        logs = logs[:100]
        _atomic_write_json(NOTIF_LOG_FILE, logs)


def load_notif_logs() -> List[Dict[str, Any]]:
    with _io_lock:
        if not os.path.exists(NOTIF_LOG_FILE):
            return []
        try:
            with open(NOTIF_LOG_FILE, "r", encoding="utf-8") as f:
                loaded = json.load(f)
            if not isinstance(loaded, list):
                return []
            for row in loaded:
                if not isinstance(row, dict):
                    continue
                if not row.get("cloud"):
                    subj = str(row.get("subject") or "")
                    m_sub = re.search(r"\[N-Monitor\]\s*\[([^\]]+)\]", subj)
                    if m_sub:
                        row["cloud"] = m_sub.group(1).strip()
                    elif "Test Notification" in subj:
                        row["cloud"] = "Test Email"
                if not row.get("account_name"):
                    row["account_name"] = "-"
                if not row.get("change_summary"):
                    subj = str(row.get("subject") or "").strip()
                    clean_sub = re.sub(r"^\[N-Monitor\]\s*(?:\[[^\]]+\]\s*)?", "", subj).strip()
                    row["change_summary"] = clean_sub[:140] if clean_sub else "-"
                if not row.get("action_badge"):
                    cs_u = str(row.get("change_summary") or "").upper()
                    if any(w in cs_u for w in ("CREATED", "ADDED", "RECREATED")):
                        row["action_badge"] = "ADDED"
                    elif any(w in cs_u for w in ("DELETED", "REMOVED", "TERMINATED", "DOWN")):
                        row["action_badge"] = "REMOVED"
                    elif any(w in cs_u for w in ("MODIFIED", "UPDATED")):
                        row["action_badge"] = "MODIFIED"
                    else:
                        row["action_badge"] = "ALERT"
            return loaded
        except Exception:
            return []


def clear_notif_logs() -> None:
    """Clear stored notification delivery audit log history."""
    with _io_lock:
        _atomic_write_json(NOTIF_LOG_FILE, [])


def _resolve_gmail_params(security_mode: str, smtp_port: Optional[int]) -> tuple:
    sec = (security_mode or "STARTTLS").strip().upper()
    if sec not in ("STARTTLS", "SSL"):
        sec = "STARTTLS"
    port = int(smtp_port or (465 if sec == "SSL" else 587))
    if sec == "SSL" and port == 587:
        port = 465
    elif sec == "STARTTLS" and port == 465:
        port = 587
    return "gmail", "smtp.gmail.com", port, sec


def _friendly_gmail_error(exc: Exception) -> str:
    if isinstance(exc, smtplib.SMTPAuthenticationError):
        return (
            "Gmail Authentication Failed (535): Google requires a 16-character App Password "
            "with 2-Step Verification enabled (https://myaccount.google.com/apppasswords)."
        )
    if isinstance(exc, smtplib.SMTPConnectError):
        return "Cannot connect to smtp.gmail.com. Check outbound firewall/port connectivity."
    if isinstance(exc, smtplib.SMTPServerDisconnected):
        return "Gmail SMTP server closed the connection unexpectedly. Check TLS/SSL mode and App Password."
    return f"Gmail SMTP error ({type(exc).__name__}): {exc}"


def validate_gmail_auth(
    provider: str,
    email: str,
    password: str,
    security_mode: str = "STARTTLS",
    smtp_port: Optional[int] = None,
) -> tuple:
    """Perform live SMTP login against Gmail. Outlook is currently Coming Soon."""
    prov = (provider or "gmail").strip().lower()
    if prov != "gmail":
        return False, "Outlook / Microsoft 365 notifications are Coming Soon. Please use Gmail."

    _, server, port, sec = _resolve_gmail_params(security_mode, smtp_port)
    user = (email or "").strip()
    pwd = (password or "").strip()
    if not user or "@" not in user:
        return False, "Enter a valid Gmail / Google Workspace email address."
    if not pwd:
        return False, "16-character Google App Password is required."

    try:
        context = ssl.create_default_context()
        if sec == "SSL":
            with smtplib.SMTP_SSL(server, port, context=context, timeout=15.0) as smtp:
                smtp.ehlo()
                smtp.login(user, pwd)
        else:
            with smtplib.SMTP(server, port, timeout=15.0) as smtp:
                smtp.ehlo()
                smtp.starttls(context=context)
                smtp.ehlo()
                smtp.login(user, pwd)
        return True, f"Authenticated {user} via Gmail ({server}:{port} {sec})."
    except Exception as exc:
        return False, _friendly_gmail_error(exc)


def _send_email_blocking(
    cfg: Dict[str, Any],
    recipients: List[str],
    subject: str,
    html_body: str,
    text_body: str,
) -> tuple:
    _, server, port, sec = _resolve_gmail_params(
        cfg.get("security_mode", "STARTTLS"),
        cfg.get("smtp_port"),
    )
    sender = (cfg.get("email") or "").strip()
    pwd = (cfg.get("password") or "").strip()
    sender_name = (cfg.get("sender_name") or "N-Monitor Alerts").strip()
    clean_rcpts = [r.strip() for r in recipients if r and "@" in r]

    if not sender or not pwd:
        return False, "Gmail sender is not authenticated yet."
    if not clean_rcpts:
        return False, "At least one valid recipient email address is required."

    msg = MIMEMultipart("alternative")
    msg["Subject"] = Header(subject, "utf-8")
    msg["From"] = f"{sender_name} <{sender}>"
    msg["To"] = ", ".join(clean_rcpts)
    msg["Date"] = formatdate(localtime=True)
    msg["Reply-To"] = sender
    msg["X-Mailer"] = "N-Monitor/2.0"
    domain = sender.split("@")[-1] if "@" in sender else "n-monitor.local"
    msg["Message-ID"] = make_msgid(domain=domain)
    msg.attach(MIMEText(text_body, "plain", "utf-8"))
    msg.attach(MIMEText(html_body, "html", "utf-8"))

    try:
        context = ssl.create_default_context()
        if sec == "SSL":
            with smtplib.SMTP_SSL(server, port, context=context, timeout=15.0) as smtp:
                smtp.ehlo()
                smtp.login(sender, pwd)
                smtp.sendmail(sender, clean_rcpts, msg.as_string())
        else:
            with smtplib.SMTP(server, port, timeout=15.0) as smtp:
                smtp.ehlo()
                smtp.starttls(context=context)
                smtp.ehlo()
                smtp.login(sender, pwd)
                smtp.sendmail(sender, clean_rcpts, msg.as_string())
        return True, f"Delivered to {', '.join(clean_rcpts)}"
    except Exception as exc:
        return False, _friendly_gmail_error(exc)


def _rule_flag(rules: Dict[str, Any], specific_key: str, parent_key: str) -> bool:
    if not rules.get(parent_key, True):
        return False
    return bool(rules.get(specific_key, True))


def _event_allowed_by_rules(ev: Dict[str, Any], rules: Dict[str, Any]) -> bool:
    cat = str(ev.get("category") or "")
    act = str(ev.get("action") or "").upper()
    rtype = str(ev.get("resource_type") or "")

    try:
        from monitoring_store import is_in_maintenance_window
        if is_in_maintenance_window(cat, str(ev.get("account_name") or ""), str(ev.get("resource_id") or "")):
            return False
    except Exception:
        pass

    if cat.startswith("OCI"):
        if not rules.get("oci_enabled", True):
            return False
        try:
            from monitoring_store import is_oci_resource_monitored
            if not is_oci_resource_monitored(str(ev.get("resource_id") or ""), ev.get("meta") if isinstance(ev.get("meta"), dict) else None):
                return False
        except Exception:
            pass
        gkeys = [str(k) for k in (ev.get("grouped_rule_keys") or []) if k]
        if cat == "OCI Network":
            net_map = {
                "VCN": "oci_vcn",
                "Subnet": "oci_subnet",
                "Route Table": "oci_route_table",
                "Security List": "oci_security_list",
                "NSG": "oci_nsg",
                "Gateway": "oci_gateway",
                "Private Service Access": "oci_psa",
            }
            sk = net_map.get(rtype)
            if sk and _rule_flag(rules, sk, "oci_networking"):
                return True
            if gkeys and any(_rule_flag(rules, gk, "oci_networking") for gk in gkeys):
                return True
            return False if (sk or gkeys) else bool(rules.get("oci_networking", True))
        if cat == "OCI Compute":
            if act == "HIGH_CPU":
                return bool(rules.get("oci_compute", True)) and bool(rules.get("oci_instance_cpu", True))
            if act == "HIGH_MEM":
                return bool(rules.get("oci_compute", True)) and bool(rules.get("oci_instance_mem", True))
            comp_map = {
                "Instance": "oci_instance_changes",
                "Dedicated Host": "oci_dedicated_host",
                "Instance Pool": "oci_instance_pool",
                "Autoscaling Config": "oci_instance_pool",
                "Custom Image": "oci_custom_image",
                "Reserved Public IP": "oci_reserved_public_ip",
            }
            sk = comp_map.get(rtype)
            if sk and bool(rules.get("oci_compute", True)) and bool(rules.get(sk, True)):
                return True
            for gk in gkeys:
                if gk in ("oci_boot_volume", "oci_block_volume"):
                    if bool(rules.get("oci_storage", True)) and bool(rules.get(gk, True)):
                        return True
                elif bool(rules.get("oci_compute", True)) and bool(rules.get(gk, True)):
                    return True
            return False if (sk or gkeys) else bool(rules.get("oci_compute", True))
        if cat == "OCI Storage":
            if not rules.get("oci_storage", True):
                return False
            if "Block Volume" in rtype:
                return bool(rules.get("oci_block_volume", True))
            if "Boot Volume" in rtype:
                return bool(rules.get("oci_boot_volume", True))
            if "Volume Group" in rtype or "Backup Policy" in rtype:
                return bool(rules.get("oci_volume_group", True))
            if rtype in ("File System", "Mount Target", "Outbound Connector", "Snapshot Policy"):
                return bool(rules.get("oci_file_storage", True))
            if rtype in ("Bucket", "Private Endpoint"):
                return bool(rules.get("oci_object_storage", True))
            return True
        if cat == "OCI Load Balancer":
            if not rules.get("oci_lb", True):
                return False
            if rtype == "LB Certificate" or act in ("CERT_EXPIRED", "CERT_EXPIRING"):
                return bool(rules.get("oci_lb_certs", True))
            if act == "UNHEALTHY_BACKEND":
                return bool(rules.get("oci_lb_unhealthy", True))
            if rtype == "Application LB":
                return bool(rules.get("oci_alb", True))
            if rtype == "Network LB":
                return bool(rules.get("oci_nlb", True))
            return True
        if cat == "OCI Connectivity":
            if rtype == "OKE Cluster":
                return _rule_flag(rules, "oci_oke", "oci_services")
            conn_map = {
                "IPSec": "oci_ipsec",
                "FastConnect": "oci_fastconnect",
                "Cross Connect Group": "oci_fastconnect",
                "Cross Connect": "oci_fastconnect",
                "CPE": "oci_cpe",
                "DRG": "oci_drg",
                "API Gateway": "oci_api_gateway",
                "API Gateway Certificate": "oci_api_gateway",
            }
            sk = conn_map.get(rtype)
            return _rule_flag(rules, sk, "oci_connectivity") if sk else bool(rules.get("oci_connectivity", True))
        if cat in ("OCI Databases", "OCI Database"):
            db_map = {"Database": "oci_db_instances", "DB Backup": "oci_db_backups"}
            sk = db_map.get(rtype)
            return _rule_flag(rules, sk, "oci_databases") if sk else bool(rules.get("oci_databases", True))
        if cat == "OCI Oracle Services":
            os_map = {
                "OKE Cluster": "oci_oke",
                "Functions App": "oci_functions",
                "Container Instance": "oci_container_instances",
                "Container Registry": "oci_ocir",
                "Artifact Registry": "oci_artifact_registry",
                "Stream": "oci_streaming",
                "Stream Pool": "oci_streaming",
                "Kafka Connect": "oci_streaming",
                "Connector": "oci_streaming",
                "Queue": "oci_queue",
            }
            sk = os_map.get(rtype)
            return _rule_flag(rules, sk, "oci_services") if sk else bool(rules.get("oci_services", True))
        if cat == "OCI Security":
            sec_map = {
                "Network Firewall": "oci_network_firewall",
                "WAF Firewall": "oci_waf",
                "WAF Policy": "oci_waf",
                "Identity Domain": "oci_identity_domain",
                "Network Source": "oci_network_source",
                "IAM Policy": "oci_iam_policy",
                "Compartment": "oci_compartment",
            }
            sk = sec_map.get(rtype)
            return _rule_flag(rules, sk, "oci_security") if sk else bool(rules.get("oci_security", True))
        return True

    if cat.startswith("AWS"):
        if not rules.get("aws_enabled", True):
            return False
        if cat == "AWS VPC":
            vpc_map = {
                "VPC": "aws_vpc_core",
                "Subnet": "aws_subnet",
                "Route Table": "aws_route_table",
                "Security Group": "aws_security_group",
                "Network ACL": "aws_network_acl",
                "Gateway": "aws_gateway",
                "VPC Endpoint": "aws_endpoint",
            }
            sk = vpc_map.get(rtype)
            return _rule_flag(rules, sk, "aws_vpc") if sk else bool(rules.get("aws_vpc", True))
        if cat == "AWS Compute":
            if not rules.get("aws_compute", True):
                return False
            if act in ("HIGH_CPU", "HIGH_MEM"):
                return bool(rules.get("aws_ec2_cpu", True))
            ec2_map = {
                "EC2 Instance": "aws_ec2_changes",
                "Reserved Instance": "aws_ec2_changes",
                "Elastic IP": "aws_ec2_changes",
                "Network Interface": "aws_ec2_changes",
                "Launch Template": "aws_launch_template",
                "Launch Configuration": "aws_launch_template",
                "Auto Scaling Group": "aws_asg",
                "Dedicated Host": "aws_dedicated_host",
                "Capacity Reservation": "aws_capacity_reservation",
                "Placement Group": "aws_capacity_reservation",
                "AMI": "aws_ami",
            }
            sk = ec2_map.get(rtype)
            return bool(rules.get(sk, True)) if sk else True
        if cat == "AWS Storage":
            st_map = {
                "EBS Volume": "aws_ebs_volume",
                "EBS Snapshot": "aws_ebs_snapshot",
                "Lifecycle Policy": "aws_dlm_policy",
                "DLM Policy": "aws_dlm_policy",
            }
            sk = st_map.get(rtype)
            if st_map.get(rtype):
                return _rule_flag(rules, st_map[rtype], "aws_storage")
            return bool(rules.get("aws_storage", False))
        if cat == "AWS Load Balancing":
            lb_map = {
                "Load Balancer": "aws_elbv2_lb",
                "Target Group": "aws_elbv2_tg",
                "Trust Store": "aws_elbv2_ts",
            }
            sk = lb_map.get(rtype)
            return _rule_flag(rules, sk, "aws_lb") if sk else bool(rules.get("aws_lb", False))
        if cat == "AWS RDS":
            db_map = {
                "Aurora Cluster": "aws_rds_cluster",
                "RDS / Aurora DB": "aws_rds_instance",
                "DB Cluster Snapshot": "aws_rds_snapshot",
                "DB Snapshot": "aws_rds_snapshot",
            }
            sk = db_map.get(rtype)
            return _rule_flag(rules, sk, "aws_db") if sk else bool(rules.get("aws_db", True))
        if cat == "AWS Connectivity":
            cc_map = {
                "Customer Gateway": "aws_vpn_s2s",
                "Virtual Private Gateway": "aws_vpn_s2s",
                "VPN Concentrator": "aws_vpn_s2s",
                "Site-to-Site VPN": "aws_vpn_s2s",
                "Client VPN Endpoint": "aws_vpn_s2s",
                "Transit Gateway": "aws_tgw",
                "TGW Attachment": "aws_tgw",
                "TGW Policy Table": "aws_tgw",
                "TGW Route Table": "aws_tgw",
                "TGW Multicast Domain": "aws_tgw",
                "TGW Metering Policy": "aws_tgw",
            }
            sk = cc_map.get(rtype)
            return _rule_flag(rules, sk, "aws_connectivity") if sk else bool(rules.get("aws_connectivity", True))
        if cat == "AWS Account":
            return bool(rules.get("aws_account_changes", True))
        return False

    if cat == "SNMP":
        if not rules.get("snmp_enabled", True):
            return False
        try:
            from monitoring_store import is_oci_resource_monitored
            if not is_oci_resource_monitored(str(ev.get("resource_id") or ""), ev.get("meta") if isinstance(ev.get("meta"), dict) else None):
                return False
        except Exception:
            pass
        if act == "HIGH_CPU":
            return _rule_flag(rules, "snmp_high_cpu", "snmp_cpu_memory")
        if act == "HIGH_MEM":
            return _rule_flag(rules, "snmp_high_mem", "snmp_cpu_memory")
        if act == "HIGH_SESSION":
            return _rule_flag(rules, "snmp_high_session", "snmp_cpu_memory")
        if act in ("DOWN", "UNREACHABLE", "RECOVERED"):
            return _rule_flag(rules, "snmp_host_down", "snmp_host_removed_down")
        if act in ("RESTARTED", "REBOOTED") and rtype == "SNMP Host":
            return _rule_flag(rules, "snmp_host_reboot", "snmp_host_removed_down")
        if act in ("CREATED", "RECREATED", "MODIFIED", "NEW_FOUND") and rtype == "SNMP Host":
            return bool(rules.get("snmp_enabled", True))
        if act in ("REMOVED", "DELETED"):
            return _rule_flag(rules, "snmp_host_removed", "snmp_host_removed_down")
        if rtype == "SNMP Port" or act == "HUNG":
            return _rule_flag(rules, "snmp_port_hung", "snmp_services_ports")
        if act in ("STARTED", "STOPPED", "RESTARTED", "RECOVERED", "NEW_FOUND"):
            return _rule_flag(rules, "snmp_service_stopped", "snmp_services_ports")
        return _rule_flag(rules, "snmp_service_stopped", "snmp_services_ports")

    if cat.startswith("Firewall"):
        if not rules.get("fw_enabled", True):
            return False
        if act in ("THREAT_HIT", "THREAT_ALERT"):
            return _rule_flag(rules, "fw_threat_hit", "fw_threats_security")
        if act in ("SECURITY_FLAG", "UNTRUSTED_ADMIN", "SECURITY_AUDIT"):
            return _rule_flag(rules, "fw_security_flag", "fw_threats_security")
        if act in ("CREATED", "RECREATED", "MODIFIED", "DELETED", "REMOVED"):
            return _rule_flag(rules, "fw_onboarding_changes", "fw_lifecycle")
        if act in ("DOWN", "UNREACHABLE", "RECOVERED"):
            return _rule_flag(rules, "fw_down", "fw_health")
        if act in ("IF_DOWN", "ADMIN_DOWN", "LINK_DOWN"):
            return _rule_flag(rules, "fw_interface_down", "fw_health")
        if act in ("HIGH_CPU", "HIGH_MEM", "HIGH_SESSION", "HA_SPLIT", "WARNING", "CRITICAL", "FLAG"):
            return _rule_flag(rules, "fw_high_resources", "fw_health")
        return True

    return False


def _should_dispatch_with_cooldown(dedup_key: str, cooldown_minutes: int) -> bool:
    now_ts = int(time.time())
    cd_sec = max(0, int(cooldown_minutes or 0)) * 60
    with _io_lock:
        cache: Dict[str, int] = {}
        if os.path.exists(NOTIF_COOLDOWN_FILE):
            try:
                with open(NOTIF_COOLDOWN_FILE, "r", encoding="utf-8") as f:
                    loaded = json.load(f)
                if isinstance(loaded, dict):
                    cache = {str(k): int(v) for k, v in loaded.items()}
            except Exception:
                cache = {}
        last_ts = cache.get(dedup_key, 0)
        if cd_sec > 0 and (now_ts - last_ts) < cd_sec:
            return False
        cache[dedup_key] = now_ts
        cutoff = now_ts - 7 * 86400
        pruned = {k: v for k, v in cache.items() if v >= cutoff}
        _atomic_write_json(NOTIF_COOLDOWN_FILE, pruned)
        return True


def get_effective_thresholds() -> tuple:
    """Return minimum active CPU & Memory alert thresholds across enabled subscriptions."""
    cfg = load_notif_config()
    subs = [s for s in (cfg.get("subscriptions") or []) if s.get("enabled", True)]
    if not subs:
        return 85.0, 85.0
    cpu_vals = [float((s.get("rules") or {}).get("cpu_threshold_pct", 85)) for s in subs]
    mem_vals = [float((s.get("rules") or {}).get("memory_threshold_pct", 85)) for s in subs]
    return min(cpu_vals), min(mem_vals)


def _resolve_email_action_tag(action: str, details: str = "", summary: str = "") -> str:
    """Derive a precise lifecycle/operational tag for the alert email body."""
    act = str(action or "").strip().upper()
    det_u = str(details or "").upper()
    sum_u = str(summary or "").upper()
    if act in ("CREATED", "RECREATED", "ADDED", "ONBOARDED"):
        if "STATE=CREATING" in det_u or "STATE=PROVISIONING" in det_u:
            return "CREATING"
        return "CREATED" if act in ("CREATED", "RECREATED") else act
    if act in ("DELETED", "TERMINATED", "REMOVED"):
        if "STATE=DELETING" in det_u or "STATE=TERMINATING" in det_u:
            return "DELETING"
        return "DELETED"
    if act == "FAILED" or "STATE=FAILED" in det_u or "-> FAILED" in det_u or " FAILED" in sum_u:
        return "FAILED"
    if act in ("RESTARTED", "REBOOTED"):
        return "RESTARTED"
    if act in ("STARTED", "RECOVERED", "UP", "ONLINE"):
        return "STARTED" if act == "STARTED" else act
    if act in ("STOPPED", "DOWN", "UNREACHABLE"):
        return "STOPPED" if act == "STOPPED" else act
    if act == "MOVED" or ("COMPARTMENT:" in det_u and "->" in det_u):
        return "MOVED"
    if act == "MODIFIED":
        if "-> STOPPED" in det_u:
            return "STOPPED"
        if "STOPPED -> RUNNING" in det_u or "INACTIVE -> ACTIVE" in det_u:
            return "STARTED"
        if "-> FAILED" in det_u:
            return "FAILED"
        if "-> DELETING" in det_u or "-> TERMINATING" in det_u:
            return "DELETING"
        return "MODIFIED"
    return act or "ALERT"


def _action_badge_style(action: str) -> tuple:
    """Return (bg, border, text) colors for an event action pill."""
    act = str(action or "").strip().upper()
    if act in ("CREATING", "PROVISIONING"):
        return ("#e0f2fe", "#7dd3fc", "#0369a1")
    if act in ("CREATED", "ADDED", "ONBOARDED", "RECREATED", "RECOVERED", "ONLINE", "UP", "LIVE", "STARTED"):
        return ("#dcfce7", "#86efac", "#166534")
    if act in ("MOVED",):
        return ("#f3e8ff", "#d8b4fe", "#6b21a8")
    if act in ("DELETING", "TERMINATING"):
        return ("#ffedd5", "#fdba74", "#9a3412")
    if act in ("DELETED", "TERMINATED", "REMOVED", "FAILED", "DOWN", "CRITICAL", "UNREACHABLE", "STOPPED", "THREAT_HIT", "THREAT_ALERT", "SECURITY_FLAG", "UNTRUSTED_ADMIN", "IF_DOWN", "HA_SPLIT", "NODE_UNHEALTHY", "BGP_DOWN", "TUNNEL_DOWN", "UNHEALTHY_BACKEND", "CERT_EXPIRED", "HIGH_STORAGE", "HIGH_CPU", "HIGH_MEM"):
        return ("#fee2e2", "#fca5a5", "#991b1b")
    return ("#fef3c7", "#fcd34d", "#92400e")


def _cloud_badge_style(category: str) -> tuple:
    """Return (bg, border, text) colors for a cloud/source pill."""
    cat = str(category or "").strip().upper()
    if "AWS" in cat:
        return ("#fff7ed", "#fdba74", "#c2410c")
    if "OCI" in cat or "ORACLE" in cat:
        return ("#fef2f2", "#fca5a5", "#b91c1c")
    if "FIREWALL" in cat:
        return ("#fff1f2", "#fda4af", "#be123f")
    return ("#eff6ff", "#bfdbfe", "#1d4ed8")


def _lookup_aws_account_label(account_id: str) -> str:
    """Resolve human account label from local aws_accounts.json if present."""
    aid = str(account_id or "").strip()
    if not aid:
        return ""
    cfg_path = tenant_path("aws_accounts.json")
    try:
        if os.path.exists(cfg_path):
            with open(cfg_path, "r", encoding="utf-8") as f:
                for acc in (json.load(f) or []):
                    if str(acc.get("account_id") or "").strip() == aid:
                        return str(acc.get("account_label") or acc.get("display_name") or "").strip()
    except Exception:
        pass
    return ""


def _resolve_event_display_fields(e: Dict[str, Any]) -> Dict[str, str]:
    """Extract clean Account Name, Account ID, Region, Scope, and unprefixed Resource ID."""
    rid_raw = str(e.get("raw_resource_id") or e.get("resource_id") or "").strip()
    acct_id = str(e.get("account_id") or "").strip()
    region = str(e.get("region") or "").strip()
    az = str(e.get("availability_zone") or "").strip()
    host_ip = str(e.get("host") or "").strip()
    os_name = str(e.get("os_name") or "").strip()
    acct_name = str(e.get("account_name") or e.get("tenancy_name") or "").strip()
    scope = str(e.get("scope") or "").strip()
    details_str = str(e.get("details") or "")

    # Strip composite "<12-digit-account>:<region>:<resource_id>" or "snmp-<hex>:..." baseline key if present
    parts = rid_raw.split(":", 2)
    if len(parts) == 3 and parts[0].isdigit() and len(parts[0]) == 12:
        acct_id = acct_id or parts[0]
        region = region or parts[1]
        rid_clean = parts[2]
    elif rid_raw.startswith("snmp-") and ":" in rid_raw:
        rid_clean = rid_raw.split(":", 1)[1]
    else:
        rid_clean = rid_raw

    if not region:
        m_reg = re.search(r"(?:Region:\s*|region=)([A-Za-z0-9-]+)", details_str)
        if m_reg and m_reg.group(1) != "-":
            region = m_reg.group(1).strip()

    if not acct_id:
        m_aid = re.search(r"account_id=([0-9]{12})", details_str)
        if m_aid:
            acct_id = m_aid.group(1)

    if not acct_name and acct_id:
        acct_name = _lookup_aws_account_label(acct_id) or f"AWS-{acct_id}"

    cat_str = str(e.get("category") or "")
    account_display = acct_name
    if cat_str.startswith("OCI"):
        # For OCI, keep only the actual OCI tenancy name (do not append internal N-Monitor UUIDs)
        account_display = acct_name or acct_id
    elif acct_id and acct_name and acct_id not in acct_name:
        account_display = f"{acct_name} ({acct_id})"
    elif acct_id and not acct_name:
        account_display = acct_id

    region_display = region
    if az and az != "-" and az != region:
        region_display = f"{region} ({az})" if region else az

    return {
        "resource_id": rid_clean or "-",
        "account_id": acct_id,
        "account_display": account_display,
        "region": region,
        "region_display": region_display,
        "host": host_ip,
        "os_name": os_name,
        "scope": scope,
    }


def _summarize_impacted_change(act: str, rtype: str, parts: List[str], region: str) -> str:
    """Produce a crystal-clear Impact Changed headline explaining exact resource & component changes."""
    act_u = str(act or "").upper()
    if act_u in ("THREAT_HIT", "THREAT_ALERT"):
        return f"Threat Intelligence Intercept Detected ({rtype})"
    if act_u in ("SECURITY_FLAG", "UNTRUSTED_ADMIN"):
        return f"Firewall Security Audit Flag Triggered ({rtype})"
    if act_u == "HA_SPLIT":
        return f"HA Cluster Split-Brain / Out-of-Sync ({rtype})"
    if act_u in ("IF_DOWN", "LINK_DOWN"):
        return f"Firewall Interface Link Down ({rtype})"
    if act_u == "ADMIN_DOWN":
        return f"Firewall Interface Administratively Disabled ({rtype})"
    if act_u in ("HIGH_CPU", "HIGH_MEM", "HIGH_SESSION", "HIGH_STORAGE"):
        first_diff = parts[0].replace(" -> ", " → ") if parts else act_u
        return f"{rtype} Resource Threshold Breached — {first_diff}"
    if act_u == "NODE_UNHEALTHY":
        return f"{rtype} Worker Node Health Dropped ({parts[0].replace(' -> ', ' → ') if parts else 'NotReady'})"
    if act_u == "BGP_DOWN":
        return f"{rtype} BGP Session Down ({parts[0].replace(' -> ', ' → ') if parts else 'DOWN'})"
    if act_u == "TUNNEL_DOWN":
        return f"{rtype} Tunnel Down ({parts[0] if parts else 'DOWN'})"
    if act_u == "UNHEALTHY_BACKEND":
        return f"{rtype} Unhealthy Backend Target ({parts[0] if parts else 'CRITICAL'})"
    if act_u in ("CERT_EXPIRED", "CERT_EXPIRING"):
        return f"{rtype} Certificate {'Expired' if act_u == 'CERT_EXPIRED' else 'Expiring Soon'} ({parts[0] if parts else ''})"
    if act_u in ("STREAM_ERRORS", "DLQ_MESSAGES"):
        return f"{rtype} Messaging Alert — {parts[0].replace(' -> ', ' → ') if parts else act_u}"
    if act_u == "NEW_FOUND":
        return f"New {rtype} Discovered & Running"
    if act_u == "STARTED":
        return f"{rtype} Started (Stopped → Running)"
    if act_u == "RECOVERED":
        return f"{rtype} Recovered ({parts[0].replace(' -> ', ' → ') if parts else 'Healthy'})"
    if act_u == "RESTARTED":
        return f"{rtype} Restarted / Rebooted ({parts[0].replace(' -> ', ' → ') if parts else 'Restarted'})"
    if act_u in ("DOWN", "UNREACHABLE", "STOPPED", "HUNG"):
        return f"{rtype} Availability Impacted ({act_u}: {parts[0].replace(' -> ', ' → ') if parts else act_u})"

    add_items = [p[1:].strip() for p in parts if p.startswith("+")]
    rem_items = [p[1:].strip() for p in parts if p.startswith("-")]
    if add_items or rem_items:
        # Summarize specific item verb (e.g., Volume Attached, Object Removed, Route Added)
        verbs = []
        if add_items:
            tag = add_items[0].split(":", 1)[0].strip() if ":" in add_items[0] else "Item Added"
            verbs.append(f"{tag} (+{len(add_items)})")
        if rem_items:
            tag = rem_items[0].split(":", 1)[0].strip() if ":" in rem_items[0] else "Item Removed"
            verbs.append(f"{tag} (-{len(rem_items)})")
        return f"{rtype}: " + " & ".join(verbs)

    if act_u in ("CREATED", "RECREATED"):
        return f"New {rtype} Created" + (f" in {region}" if region else "")
    if act_u in ("DELETED", "TERMINATED", "REMOVED"):
        return f"{rtype} Deleted / Removed" + (f" ({act_u})" if act_u == "TERMINATED" else "")

    field_Summaries: List[str] = []
    for p in parts:
        if " -> " in p and ":" in p.split(" -> ", 1)[0]:
            left_s, new_v = p.split(" -> ", 1)
            fk, old_v = left_s.split(":", 1)
            fk_clean = fk.strip()
            ov_s = (old_v.strip() or "-")
            nv_s = (new_v.strip() or "-")
            if fk_clean == "attached_instance":
                if ov_s in ("", "-", "None"):
                    return f"{rtype} Attached to Instance '{nv_s}'"
                if nv_s in ("", "-", "None"):
                    return f"{rtype} Detached from Instance '{ov_s}'"
                return f"{rtype} Reattached ({ov_s} → {nv_s})"
            if fk_clean == "assigned_private_ip":
                if ov_s in ("", "-", "None"):
                    return f"{rtype} Assigned to Private IP {nv_s}"
                if nv_s in ("", "-", "None"):
                    return f"{rtype} Unassigned from Private IP {ov_s}"
                return f"{rtype} Reassigned ({ov_s} → {nv_s})"
            pretty_lbl = _human_field_label(fk_clean, rtype)
            field_Summaries.append(f"{pretty_lbl} ({ov_s} → {nv_s})")
    if field_Summaries:
        head = "; ".join(field_Summaries[:2])
        if len(field_Summaries) > 2:
            head += f" (+{len(field_Summaries) - 2} more)"
        return f"{rtype} Updated: {head}"
    if parts:
        return f"{rtype} Updated ({len(parts)} change{'s' if len(parts) != 1 else ''})"
    return f"{rtype} {act_u.title()} Impact"


def _format_grouped_components_html(components: List[Dict[str, Any]]) -> str:
    """Render bundled OCI default/attached components inside a single unified notification card."""
    if not components:
        return ""
    rows = []
    for c in components:
        is_opt = bool(c.get("optional"))
        grp = str(c.get("group") or ("Optional Component" if is_opt else "Bundled Component"))
        comp_name = str(c.get("component") or "-")
        name_val = str(c.get("name") or "-")
        det_val = str(c.get("detail") or "-")
        rid_val = str(c.get("resource_id") or "-")
        pill_bg = "#fef3c7" if is_opt else "#eff6ff"
        pill_bdr = "#fcd34d" if is_opt else "#bfdbfe"
        pill_txt = "#92400e" if is_opt else "#1d4ed8"
        rows.append(
            f"<tr>"
            f"  <td style='padding:7px 10px;border-top:1px solid #e2e8f0;vertical-align:top;width:24%;'>"
            f"    <span style='display:inline-block;padding:2px 7px;border-radius:999px;font-size:10px;font-weight:400;background:{pill_bg};border:1px solid {pill_bdr};color:{pill_txt};margin-bottom:3px;'>{html.escape(grp)}</span><br/>"
            f"    <span style='font-size:12px;font-weight:400;color:#0f172a;'>{html.escape(comp_name)}</span>"
            f"  </td>"
            f"  <td style='padding:7px 10px;border-top:1px solid #e2e8f0;border-left:1px solid #f1f5f9;vertical-align:top;width:24%;font-size:12.5px;font-weight:400;color:#0f172a;word-break:break-word;'>{html.escape(name_val)}</td>"
            f"  <td style='padding:7px 10px;border-top:1px solid #e2e8f0;border-left:1px solid #f1f5f9;vertical-align:top;width:28%;font-size:12px;color:#334155;word-break:break-word;'>{html.escape(det_val)}</td>"
            f"  <td style='padding:7px 10px;border-top:1px solid #e2e8f0;border-left:1px solid #f1f5f9;vertical-align:top;width:24%;font-family:Calibri,Arial,sans-serif;font-weight:400;font-size:11.5px;color:#475569;word-break:break-all;'>{html.escape(rid_val)}</td>"
            f"</tr>"
        )
    return (
        f"<tr>"
        f"  <td colspan='2' style='padding:10px 14px 12px 14px;border-top:1px solid #e2e8f0;background:#f8fafc;vertical-align:top;'>"
        f"    <div style='font-size:11.5px;font-weight:400;color:#1e40af;margin-bottom:7px;text-transform:uppercase;letter-spacing:0.4px;'>Provisioned / Linked OCI Components ({len(components)})</div>"
        f"    <table role='presentation' cellpadding='0' cellspacing='0' width='100%' style='border:1px solid #cbd5e1;border-radius:8px;background:#ffffff;border-collapse:separate;border-spacing:0;overflow:hidden;'>"
        f"      <tr style='background:#f1f5f9;'>"
        f"        <th align='left' style='padding:6px 10px;font-size:11px;font-weight:400;color:#475569;'>Component</th>"
        f"        <th align='left' style='padding:6px 10px;border-left:1px solid #e2e8f0;font-size:11px;font-weight:400;color:#475569;'>Resource / Value</th>"
        f"        <th align='left' style='padding:6px 10px;border-left:1px solid #e2e8f0;font-size:11px;font-weight:400;color:#475569;'>Details</th>"
        f"        <th align='left' style='padding:6px 10px;border-left:1px solid #e2e8f0;font-size:11px;font-weight:400;color:#475569;'>OCID / ID / Spec</th>"
        f"      </tr>"
        f"      {''.join(rows)}"
        f"    </table>"
        f"  </td>"
        f"</tr>"
    )


_FIELD_DISPLAY_LABELS = {
    "state": "Lifecycle State",
    "status": "Status",
    "tunnel_states": "VPN Tunnel Status",
    "tunnels_count": "Tunnel Count",
    "routes_count": "Route Count",
    "rules_count": "Security Rules Count",
    "ingress_count": "Ingress Rules Count",
    "egress_count": "Egress Rules Count",
    "vnics_count": "Attached VNICs Count",
    "volumes_count": "Attached Volumes Count",
    "role": "Database Role",
    "engine": "Database Engine",
    "engine_version": "Engine Version",
    "instance_class": "Instance Class / Size",
    "multi_az": "Multi-AZ",
    "vpc_id": "VPC",
    "cidr": "CIDR Block",
    "shape": "Compute Shape",
    "ocpus": "OCPUs",
    "memory_in_gbs": "Memory (GB)",
    "private_ip": "Private IP",
    "public_ip": "Public IP",
    "attached_instance": "Attached Instance",
    "size_in_gbs": "Size (GB)",
    "size_gb": "Size (GB)",
    "vpus_per_gb": "VPUs per GB",
    "objects_count": "Objects Count",
    "approximate_size": "Total Bucket Size (Bytes)",
    "public_access_type": "Public Access Type",
    "versioning": "Bucket Versioning",
    "is_read_only": "Read-Only Mode",
    "lifecycle_rules_count": "Lifecycle Rules Count",
    "retention_rules_count": "Retention Rules Count",
    "replication_enabled": "Replication Enabled",
    "service_name": "Target OCI Service",
    "ipv4_ip": "Private IPv4 Address",
    "vcn_name": "VCN",
    "subnet_name": "Subnet",
    "fqdns": "Private DNS FQDNs",
    "nsg_names": "Network Security Groups",
    "zpr_count": "ZPR Attributes Count",
    "ip_address": "Public IPv4 Address",
    "assigned_private_ip": "Assigned Private IP",
    "assigned_entity_type": "Assigned Entity Type",
    "metered_bytes": "Metered Size (Bytes)",
    "exports_count": "NFS Exports Count",
    "volumes_count": "Attached Volumes Count",
    "schedules_count": "Backup Schedules Count",
    "fqdn": "Private FQDN",
    "shape_name": "Shape",
    "compute_count": "Compute Count (OCPUs/ECPUs)",
    "storage_gb": "Allocated Storage (GB)",
    "is_ha": "High Availability (HA)",
    "data_guard_enabled": "Data Guard Enabled",
    "delete_protected": "Delete Protection",
    "endpoint": "DB Endpoint",
    "port": "DB Port",
    "db_name": "Database Name",
    "backup_type": "Backup Type",
    "kubernetes_version": "Kubernetes Version",
    "node_pools_count": "Node Pools Count",
    "nodes_total": "Total Worker Nodes",
    "nodes_ready": "Ready Worker Nodes",
    "api_endpoint": "Kubernetes API Endpoint",
    "functions_count": "Functions Count",
    "containers_count": "Containers Count",
    "is_public": "Public Access",
    "is_immutable": "Immutable Repository",
    "images_count": "Container Images Count",
    "repository_type": "Repository Type",
    "artifacts_count": "Artifacts Count",
    "partitions": "Stream Partitions",
    "retention_in_hours": "Retention (Hours)",
    "stream_pool_name": "Stream Pool",
    "is_private": "Private Endpoint",
    "kafka_num_partitions": "Kafka Default Partitions",
    "kafka_log_retention_hours": "Kafka Log Retention (Hours)",
    "lifecycle_details": "Lifecycle Details",
    "channels_count": "Queue Channels Count",
    "consumer_groups_count": "Consumer Groups Count",
    "retention_in_seconds": "Message Retention (Sec)",
    "visibility_in_seconds": "Visibility Timeout (Sec)",
    "dlq_delivery_count": "DLQ Delivery Threshold",
    "policy_name": "Security Policy",
    "attached_lbs_count": "Attached Load Balancers",
    "license_type": "Identity Domain License",
    "users_count": "Users Count",
    "groups_count": "Groups Count",
    "dynamic_groups_count": "Dynamic Groups Count",
    "integrated_apps_count": "Integrated Apps Count",
    "admin_assigned_count": "Assigned Admin Members",
    "public_cidrs": "Allowed Public CIDRs",
    "vcn_sources_count": "Allowed VCN Sources Count",
    "statements_count": "Policy Statements Count",
    "parent_compartment_name": "Parent Compartment",
    "policies_count": "Policies Count",
    "bandwidth_shape_name": "FastConnect Bandwidth",
    "bgp_session_state": "BGP Session State",
    "customer_bgp_ip": "Customer BGP IP",
    "oracle_bgp_ip": "Oracle BGP IP",
    "provider_name": "FastConnect Provider",
    "healthy_targets": "Healthy Targets",
    "unhealthy_targets": "Unhealthy Targets",
    "total_targets": "Total Targets",
    "attached_lbs": "Attached Load Balancers",
    "desired_capacity": "Desired Capacity",
    "min_size": "Min Size",
    "max_size": "Max Size",
    "associated_rt_id": "Associated Route Table",
    "resource_id": "Attached Resource",
    "attachments_count": "DRG Attachments",
    "cidr_block": "CIDR Block",
    "subnet_count": "Subnets Count",
    "listeners_count": "Listeners Count",
    "backends_count": "Backends Count",
    "targets_count": "Targets Count",
    "security_lists_count": "Security Lists Count",
    "route_tables_count": "Route Tables Count",
    "nsgs_count": "NSGs Count",
    "gateways_count": "Gateways Count",
}


def _human_field_label(raw_key: str, rtype: str = "") -> str:
    k = str(raw_key or "").strip()
    if k == "attachments_count":
        rt = str(rtype or "").lower()
        if "drg" in rt:
            return "DRG Attachments"
        if "transit" in rt or "tgw" in rt:
            return "Transit Gateway Attachments"
        if "volume" in rt:
            return "Volume Attachments"
        return "Attached Resources"
    return _FIELD_DISPLAY_LABELS.get(k) or k.replace("_", " ").title()


def _format_details_html(details: Any, act: str = "", rtype: str = "", region: str = "") -> str:
    """Render Impacted Change summary + structured Before/After or Config table across full card width."""
    raw = str(details or "").strip()
    if ";" in raw or "\n" in raw:
        parts = [p.strip() for p in re.split(r"\s*;\s*|\n+", raw) if p.strip()] if raw and raw != "-" else []
    elif ", " in raw and "=" in raw and " -> " not in raw:
        parts = [p.strip() for p in raw.split(", ") if p.strip()]
    else:
        parts = [raw] if raw and raw != "-" else []

    impact_title = _summarize_impacted_change(act, rtype, parts, region)
    impact_banner = (
        f"<div style='margin:0 0 8px 0;padding:6px 10px;border-radius:6px;background:#eff6ff;"
        f"border:1px solid #bfdbfe;color:#1e40af;font-size:12.5px;font-weight:400;'>"
        f"{html.escape(impact_title)}</div>"
    )

    if not parts:
        return impact_banner

    act_u = str(act or "").upper()
    kv_pairs: List[tuple] = []
    other_lines: List[str] = []

    for part in parts:
        if " -> " in part and ":" in part.split(" -> ", 1)[0]:
            left_side, new_val = part.split(" -> ", 1)
            field_lbl, old_val = left_side.split(":", 1)
            pretty_lbl = _human_field_label(field_lbl.strip(), rtype)
            other_lines.append(
                f"<table role='presentation' cellpadding='0' cellspacing='0' width='100%' "
                f"style='margin:0 0 6px 0;background:#f8fafc;border:1px solid #e2e8f0;border-radius:6px;'>"
                f"  <tr>"
                f"    <td style='padding:6px 10px;border-bottom:1px solid #e2e8f0;font-size:12px;font-weight:400;color:#334155;'>"
                f"      Field Changed: <span style='color:#0f172a;'>{html.escape(pretty_lbl)}</span>"
                f"    </td>"
                f"  </tr>"
                f"  <tr>"
                f"    <td style='padding:6px 10px;font-size:12px;line-height:1.45;'>"
                f"      <div style='margin-bottom:3px;'><span style='display:inline-block;min-width:64px;color:#991b1b;font-weight:400;'>Before:</span> "
                f"      <span style='font-family:Calibri,Arial,sans-serif;font-weight:400;color:#7f1d1d;word-break:break-all;'>{html.escape(old_val.strip() or '-')}</span></div>"
                f"      <div><span style='display:inline-block;min-width:64px;color:#166534;font-weight:400;'>After:</span> "
                f"      <span style='font-family:Calibri,Arial,sans-serif;font-weight:400;color:#14532d;word-break:break-all;'>{html.escape(new_val.strip() or '-')}</span></div>"
                f"    </td>"
                f"  </tr>"
                f"</table>"
            )
            continue

        if part.startswith("+") or part.startswith("-"):
            is_add = part.startswith("+")
            clean_p = part[1:].strip()
            if ":" in clean_p:
                item_lbl, item_val = clean_p.split(":", 1)
                item_lbl = item_lbl.strip()
                item_val = item_val.strip() or "-"
            else:
                item_lbl = "Added Item" if is_add else "Removed Item"
                item_val = clean_p
            prev_txt = "Not Present / Not Attached" if is_add else item_val
            now_txt = item_val if is_add else "Removed / Detached"
            hdr_bg = "#f0fdf4" if is_add else "#fef2f2"
            hdr_bdr = "#bbf7d0" if is_add else "#fecaca"
            hdr_col = "#166534" if is_add else "#991b1b"
            other_lines.append(
                f"<table role='presentation' cellpadding='0' cellspacing='0' width='100%' "
                f"style='margin:0 0 6px 0;background:#ffffff;border:1px solid {hdr_bdr};border-radius:6px;'>"
                f"  <tr>"
                f"    <td style='padding:5px 10px;background:{hdr_bg};border-bottom:1px solid {hdr_bdr};font-size:12px;font-weight:400;color:{hdr_col};'>"
                f"      {html.escape(item_lbl)}"
                f"    </td>"
                f"  </tr>"
                f"  <tr>"
                f"    <td style='padding:6px 10px;font-size:12px;line-height:1.45;'>"
                f"      <div style='margin-bottom:3px;'><span style='display:inline-block;min-width:64px;color:#991b1b;font-weight:400;'>Before:</span> "
                f"      <span style='font-family:Calibri,Arial,sans-serif;font-weight:400;color:#7f1d1d;word-break:break-word;'>{html.escape(prev_txt)}</span></div>"
                f"      <div><span style='display:inline-block;min-width:64px;color:#166534;font-weight:400;'>After:</span> "
                f"      <span style='font-family:Calibri,Arial,sans-serif;font-weight:400;color:#14532d;word-break:break-word;'>{html.escape(now_txt)}</span></div>"
                f"    </td>"
                f"  </tr>"
                f"</table>"
            )
            continue

        if "=" in part and not part.startswith("http"):
            k_raw, v_raw = part.split("=", 1)
            k_clean = k_raw.strip()
            if k_clean in ("name", "region", "compartment", "tenancy_name", "tenancy_id", "account_id"):
                continue
            kv_pairs.append((_human_field_label(k_clean, rtype), v_raw.strip() or "-"))
            continue

        other_lines.append(
            f"<div style='margin:0 0 5px 0;padding:6px 10px;border-radius:6px;"
            f"background:#f8fafc;border:1px solid #e2e8f0;color:#0f172a;font-size:12px;line-height:1.45;word-break:break-word;'>{html.escape(part)}</div>"
        )

    kv_table_html = ""
    if kv_pairs:
        tbl_title = "Last Known Resource Configuration (Before Deletion)" if act_u in ("DELETED", "TERMINATED", "REMOVED") else "Provisioned Resource Configuration"
        kv_rows = []
        for i in range(0, len(kv_pairs), 2):
            k1, v1 = kv_pairs[i]
            p2 = kv_pairs[i + 1] if i + 1 < len(kv_pairs) else None
            if p2:
                k2, v2 = p2
                kv_rows.append(
                    f"<tr>"
                    f"  <td width='50%' style='padding:6px 10px;border-top:1px solid #e2e8f0;vertical-align:top;'>"
                    f"    <div style='font-size:10.5px;color:#64748b;text-transform:uppercase;'>{html.escape(k1)}</div>"
                    f"    <div style='font-size:12.5px;color:#0f172a;font-weight:400;word-break:break-word;'>{html.escape(v1)}</div>"
                    f"  </td>"
                    f"  <td width='50%' style='padding:6px 10px;border-top:1px solid #e2e8f0;border-left:1px solid #e2e8f0;vertical-align:top;'>"
                    f"    <div style='font-size:10.5px;color:#64748b;text-transform:uppercase;'>{html.escape(k2)}</div>"
                    f"    <div style='font-size:12.5px;color:#0f172a;font-weight:400;word-break:break-word;'>{html.escape(v2)}</div>"
                    f"  </td>"
                    f"</tr>"
                )
            else:
                kv_rows.append(
                    f"<tr>"
                    f"  <td colspan='2' style='padding:6px 10px;border-top:1px solid #e2e8f0;vertical-align:top;'>"
                    f"    <div style='font-size:10.5px;color:#64748b;text-transform:uppercase;'>{html.escape(k1)}</div>"
                    f"    <div style='font-size:12.5px;color:#0f172a;font-weight:400;word-break:break-word;'>{html.escape(v1)}</div>"
                    f"  </td>"
                    f"</tr>"
                )
        kv_table_html = (
            f"<table role='presentation' cellpadding='0' cellspacing='0' width='100%' "
            f"style='margin:0 0 6px 0;background:#f8fafc;border:1px solid #cbd5e1;border-radius:6px;border-collapse:separate;border-spacing:0;overflow:hidden;'>"
            f"  <tr><td colspan='2' style='padding:6px 10px;background:#f1f5f9;font-size:11.5px;font-weight:400;color:#334155;'>{html.escape(tbl_title)}</td></tr>"
            f"  {''.join(kv_rows)}"
            f"</table>"
        )

    return impact_banner + kv_table_html + "".join(other_lines)


def _build_event_email_html(
    cfg: Dict[str, Any],
    recipient: str,
    matched: List[Dict[str, Any]],
    sent_ts: str,
) -> str:
    """Build a structured, wide, email-client-safe HTML notification layout."""
    sender_email = html.escape(str(cfg.get("email") or ""))
    sender_name = html.escape(str(cfg.get("sender_name") or "N-Monitor Alerts"))
    rcpt_esc = html.escape(recipient)
    ts_display = html.escape(sent_ts.replace("T", " ").replace("Z", " UTC"))
    count_label = f"{len(matched)} Event" if len(matched) == 1 else f"{len(matched)} Events"
    cats = sorted({str(e.get("category") or "-") for e in matched if e.get("category")})
    sources_esc = html.escape(", ".join(cats) if cats else "Monitoring")

    cards_html = []
    for idx, e in enumerate(matched[:40]):
        cat = str(e.get("category") or "-")
        rtype = str(e.get("resource_type") or "-")
        rname = str(e.get("resource_name") or "-")
        act = str(e.get("action") or "-").upper()
        summary = str(e.get("summary") or "-")
        resolved = _resolve_event_display_fields(e)
        rid = resolved["resource_id"]
        acct_disp = resolved["account_display"]
        region = resolved["region"]
        region_disp = resolved["region_display"]
        host_ip = resolved["host"]
        os_name = resolved["os_name"]
        scope = resolved["scope"]

        action_tag = _resolve_email_action_tag(act, e.get("details"), summary)
        abg, abdr, atxt = _action_badge_style(action_tag)
        cbg, cbdr, ctxt = _cloud_badge_style(cat)
        details_html = _format_details_html(e.get("details"), act=act, rtype=rtype, region=region)
        grouped_comps = e.get("grouped_components") or []
        grouped_html = _format_grouped_components_html(grouped_comps)

        meta_pairs: List[tuple] = []
        if acct_disp:
            meta_pairs.append(("Account / Tenancy", f"<span>{html.escape(acct_disp)}</span>"))
        if region_disp:
            meta_pairs.append((
                "Region / Zone",
                f"<span style='display:inline-block;padding:2px 9px;border-radius:6px;background:#f1f5f9;border:1px solid #cbd5e1;color:#0f172a;font-family:Calibri,Arial,sans-serif;font-weight:400;font-size:12.5px;font-weight:400;'>{html.escape(region_disp)}</span>",
            ))
        meta_pairs.append(("Resource Type", html.escape(rtype)))
        meta_pairs.append(("Resource Name", f"<span>{html.escape(rname)}</span>"))
        if scope:
            meta_pairs.append(("VPC / Scope", html.escape(scope)))
        if host_ip:
            meta_pairs.append(("Host / IP", f"<span style='font-family:Calibri,Arial,sans-serif;font-weight:400;font-size:12.5px;color:#0f172a;font-weight:400;'>{html.escape(host_ip)}</span>"))
        if os_name:
            meta_pairs.append(("Operating System", html.escape(os_name)))

        grid_rows_html = []
        for i in range(0, len(meta_pairs), 2):
            l1, v1 = meta_pairs[i]
            pair2 = meta_pairs[i + 1] if i + 1 < len(meta_pairs) else None
            if pair2:
                l2, v2 = pair2
                c1 = (
                    f"<td width='50%' style='padding:7px 12px;border-top:1px solid #f1f5f9;vertical-align:top;'>"
                    f"  <div style='font-size:11px;font-weight:400;color:#64748b;margin-bottom:2px;'>{html.escape(l1)}</div>"
                    f"  <div style='font-size:13px;color:#0f172a;'>{v1}</div>"
                    f"</td>"
                )
                c2 = (
                    f"<td width='50%' style='padding:7px 12px;border-top:1px solid #f1f5f9;border-left:1px solid #f1f5f9;vertical-align:top;'>"
                    f"  <div style='font-size:11px;font-weight:400;color:#64748b;margin-bottom:2px;'>{html.escape(l2)}</div>"
                    f"  <div style='font-size:13px;color:#0f172a;'>{v2}</div>"
                    f"</td>"
                )
                grid_rows_html.append(f"<tr>{c1}{c2}</tr>")
            else:
                grid_rows_html.append(
                    f"<tr><td colspan='2' style='padding:7px 12px;border-top:1px solid #f1f5f9;vertical-align:top;'>"
                    f"  <div style='font-size:11px;font-weight:400;color:#64748b;margin-bottom:2px;'>{html.escape(l1)}</div>"
                    f"  <div style='font-size:13px;color:#0f172a;'>{v1}</div>"
                    f"</td></tr>"
                )

        is_snmp_item = ("snmp" in cat.lower()) or ("snmp" in rtype.lower())
        rid_block = (
            f"<tr>"
            f"  <td colspan='2' style='padding:9px 14px;border-top:1px solid #f1f5f9;vertical-align:top;'>"
            f"    <div style='font-size:11.5px;font-weight:400;color:#64748b;margin-bottom:3px;'>Resource ID</div>"
            f"    <div style='font-family:Calibri,Arial,sans-serif;font-weight:400;font-size:12.5px;color:#1e293b;word-break:break-all;'>{html.escape(rid)}</div>"
            f"  </td>"
            f"</tr>"
        ) if (rid and rid != "-" and not is_snmp_item) else ""

        cards_html.append(
            f"<table role='presentation' cellpadding='0' cellspacing='0' width='100%' style='border-collapse:separate;border-spacing:0;background:#ffffff;border:1px solid #cbd5e1;border-radius:10px;overflow:hidden;margin-bottom:16px;'>"
            f"  <tr>"
            f"    <td colspan='2' style='padding:12px 16px;background:#f8fafc;border-bottom:1px solid #e2e8f0;'>"
            f"      <table role='presentation' cellpadding='0' cellspacing='0' width='100%'>"
            f"        <tr>"
            f"          <td style='vertical-align:middle;'>"
            f"            <span style='display:inline-block;padding:3px 10px;border-radius:999px;font-size:11px;font-weight:400;letter-spacing:0.3px;background:{abg};border:1px solid {abdr};color:{atxt};margin-right:8px;'>{html.escape(action_tag)}</span>"
            f"            <span style='font-size:15px;font-weight:400;color:#0f172a;vertical-align:middle;'>{html.escape(rtype)}: {html.escape(rname)}{f' ({html.escape(host_ip)})' if host_ip and host_ip not in rname else ''}</span>"
            f"          </td>"
            f"          <td style='text-align:right;vertical-align:middle;white-space:nowrap;'>"
            f"            <span style='display:inline-block;padding:3px 10px;border-radius:999px;font-size:11px;font-weight:400;background:{cbg};border:1px solid {cbdr};color:{ctxt};'>{html.escape(cat)}</span>"
            f"          </td>"
            f"        </tr>"
            f"      </table>"
            f"    </td>"
            f"  </tr>"
            f"  <tr>"
            f"    <td colspan='2' style='padding:10px 14px;vertical-align:top;'>"
            f"      <div style='font-size:11.5px;font-weight:400;color:#64748b;margin-bottom:3px;'>Summary</div>"
            f"      <div style='font-size:13.5px;font-weight:400;color:#0f172a;'>{html.escape(summary)}</div>"
            f"    </td>"
            f"  </tr>"
            f"  {''.join(grid_rows_html)}"
            f"  {rid_block}"
            f"  {grouped_html}"
            f"  <tr>"
            f"    <td colspan='2' style='padding:10px 14px 12px 14px;border-top:1px solid #f1f5f9;vertical-align:top;'>"
            f"      <div style='font-size:11.5px;font-weight:400;color:#64748b;margin-bottom:6px;'>Impacted Change</div>"
            f"      {details_html}"
            f"    </td>"
            f"  </tr>"
            f"</table>"
        )

    return f"""
    <div style="background:#f1f5f9;padding:12px;font-family:Calibri,Arial,sans-serif;font-weight:400;color:#0f172a;">
      <table role="presentation" cellpadding="0" cellspacing="0" width="100%" style="max-width:1160px;margin:0 auto;background:#ffffff;border:1px solid #cbd5e1;border-radius:12px;overflow:hidden;">
        <tr>
          <td style="background:#0f172a;padding:16px 22px;border-bottom:3px solid #2563eb;">
            <table role="presentation" cellpadding="0" cellspacing="0" width="100%">
              <tr>
                <td>
                  <div style="font-size:11px;text-transform:uppercase;letter-spacing:0.8px;color:#93c5fd;font-weight:400;">N-Monitor Live Monitoring</div>
                  <div style="font-size:18px;font-weight:400;color:#ffffff;margin-top:3px;">Live Change &amp; Alert Notification</div>
                </td>
                <td style="text-align:right;vertical-align:middle;">
                  <span style="display:inline-block;padding:5px 12px;border-radius:999px;background:#1e293b;border:1px solid #334155;color:#e2e8f0;font-size:12px;font-weight:400;">{html.escape(count_label)}</span>
                </td>
              </tr>
            </table>
          </td>
        </tr>
        <tr>
          <td style="padding:12px 22px;background:#f8fafc;border-bottom:1px solid #e2e8f0;">
            <table role="presentation" cellpadding="0" cellspacing="0" width="100%" style="font-size:12.5px;">
              <tr>
                <td style="padding:3px 12px 3px 0;color:#64748b;width:28%;">
                  <strong style="color:#334155;">Sender:</span> <span style="color:#0f172a;">{sender_email}</span> ({sender_name})
                </td>
                <td style="padding:3px 12px 3px 0;color:#64748b;width:26%;">
                  <strong style="color:#334155;">Recipient:</span> <span style="color:#0f172a;">{rcpt_esc}</span>
                </td>
                <td style="padding:3px 12px 3px 0;color:#64748b;width:23%;">
                  <strong style="color:#334155;">Cloud / Source:</span> <span style="color:#0f172a;">{sources_esc}</span>
                </td>
                <td style="padding:3px 0;color:#64748b;width:23%;text-align:right;">
                  <strong style="color:#334155;">Detected At:</span> <span style="color:#0f172a;">{ts_display}</span>
                </td>
              </tr>
            </table>
          </td>
        </tr>
        <tr>
          <td style="padding:18px 22px 6px 22px;">
            {"".join(cards_html)}
          </td>
        </tr>
        <tr>
          <td style="padding:12px 22px;background:#f8fafc;border-top:1px solid #e2e8f0;font-size:11.5px;color:#64748b;text-align:center;">
            Sent by N-Monitor Real-Time Notification Engine
          </td>
        </tr>
      </table>
    </div>
    """


def _event_cloud_slot(category: str) -> str:
    cat = str(category or "").strip()
    if cat.startswith("OCI"):
        return "oci"
    if cat.startswith("AWS"):
        return "aws"
    if cat == "SNMP":
        return "snmp"
    if cat.startswith("Firewall"):
        return "firewalls"
    return ""


def _extract_event_metric_pct(ev: Dict[str, Any]) -> Optional[float]:
    if ev.get("metric_pct") is not None:
        try:
            return float(ev["metric_pct"])
        except Exception:
            pass
    act = str(ev.get("action") or "").upper()
    txt = f"{ev.get('summary') or ''} {ev.get('details') or ''}"
    m_arrow = re.search(r"(?:->|→)\s*([0-9]+(?:\.[0-9]+)?)\s*%", txt)
    if m_arrow and act in ("HIGH_CPU", "HIGH_MEM"):
        return float(m_arrow.group(1))
    if act == "HIGH_CPU":
        m = re.search(r"CPU[^0-9]*([0-9]+(?:\.[0-9]+)?)\s*%", txt, re.I) or re.search(r"([0-9]+(?:\.[0-9]+)?)\s*%", txt)
        return float(m.group(1)) if m else None
    if act == "HIGH_MEM":
        m = re.search(r"(?:Mem(?:ory)?|RAM)[^0-9]*([0-9]+(?:\.[0-9]+)?)\s*%", txt, re.I) or re.search(r"([0-9]+(?:\.[0-9]+)?)\s*%", txt)
        return float(m.group(1)) if m else None
    return None


def _scope_matches_event(ev: Dict[str, Any], scope: Dict[str, Any]) -> bool:
    slot = _event_cloud_slot(str(ev.get("category") or ""))
    if not slot:
        return True
    slot_scope = (scope or {}).get(slot) or {}
    acct_filters = [str(x).strip().lower() for x in (slot_scope.get("accounts") or []) if str(x).strip()]
    res_filters = [str(x).strip().lower() for x in (slot_scope.get("resources") or []) if str(x).strip()]
    if not acct_filters and not res_filters:
        return True

    rf = _resolve_event_display_fields(ev)
    if acct_filters:
        acct_candidates = {
            str(rf.get("account_id") or "").strip().lower(),
            str(rf.get("account_display") or "").strip().lower(),
            str(ev.get("account_name") or "").strip().lower(),
            str(ev.get("tenancy_name") or "").strip().lower(),
            str(rf.get("region") or "").strip().lower(),
        }
        acct_candidates.discard("")
        acct_candidates.discard("-")
        if not any(af in acct_candidates or any(af in c for c in acct_candidates if len(af) >= 3) for af in acct_filters):
            return False

    if res_filters:
        rid_clean = str(rf.get("resource_id") or "").strip().lower()
        rid_base = rid_clean.split(":", 1)[0] if ":" in rid_clean else rid_clean
        res_candidates = {
            rid_clean,
            rid_base,
            str(ev.get("raw_resource_id") or "").strip().lower(),
            str(ev.get("resource_id") or "").strip().lower(),
            str(ev.get("resource_name") or "").strip().lower(),
            str(rf.get("host") or "").strip().lower(),
        }
        res_candidates.discard("")
        res_candidates.discard("-")
        matched_res = False
        for rf_pat in res_filters:
            if rf_pat.startswith("contains:") and rf_pat[9:]:
                sub_pat = rf_pat[9:]
                if any(sub_pat in cand for cand in res_candidates):
                    matched_res = True
                    break
            elif rf_pat in res_candidates:
                matched_res = True
                break
        if not matched_res:
            return False

    return True


def _subscription_matches_event(ev: Dict[str, Any], sub: Dict[str, Any]) -> bool:
    rules = _normalize_rules(sub.get("rules"))
    if not _event_allowed_by_rules(ev, rules):
        return False
    act = str(ev.get("action") or "").upper()
    if act == "HIGH_CPU":
        pct = _extract_event_metric_pct(ev)
        if pct is not None and pct < float(rules.get("cpu_threshold_pct", 85)):
            return False
    elif act == "HIGH_MEM":
        pct = _extract_event_metric_pct(ev)
        if pct is not None and pct < float(rules.get("memory_threshold_pct", 85)):
            return False
    return _scope_matches_event(ev, sub.get("scope") or {})


def dispatch_monitoring_events_email(events: List[Dict[str, Any]]) -> None:
    """
    Evaluate each subscription rule independently (strict cloud/account/service/resource isolation)
    and dispatch tailored email notifications in a background thread without mixing rules or
    sending duplicate copies to the same email for the same event.
    """
    if not events:
        return
    cfg = load_notif_config()
    if not cfg.get("authenticated") or not cfg.get("email") or not cfg.get("password"):
        return
    subs = [s for s in (cfg.get("subscriptions") or []) if s.get("enabled", True) and "@" in str(s.get("recipient_email", ""))]
    if not subs:
        return

    deliveries: List[tuple] = []
    seen_per_rcpt: Dict[str, set] = {}
    for sub in subs:
        rcpt = str(sub["recipient_email"]).strip()
        rcpt_l = rcpt.lower()
        sub_id = str(sub.get("id") or rcpt_l)
        sub_label = str(sub.get("rule_name") or "").strip()
        rules = _normalize_rules(sub.get("rules"))
        cd_mins = int(rules.get("cooldown_minutes", 15))
        seen_set = seen_per_rcpt.setdefault(rcpt_l, set())

        matched: List[Dict[str, Any]] = []
        for ev in events:
            if not _subscription_matches_event(ev, sub):
                continue
            ev_sig = (
                str(ev.get("category") or ""),
                str(ev.get("resource_type") or ""),
                str(ev.get("resource_id") or ""),
                str(ev.get("action") or "").upper(),
                str(ev.get("summary") or ""),
                str(ev.get("details") or ""),
            )
            if ev_sig in seen_set:
                continue
            act = ev_sig[3]
            if act in ("CREATED", "RECREATED", "MODIFIED", "DELETED", "TERMINATED", "REMOVED", "NEW_FOUND", "STARTED", "STOPPED", "RESTARTED", "REBOOTED", "RECOVERED"):
                import hashlib as _hl
                sum_h = _hl.sha1(f"{ev_sig[4]}|{ev_sig[5]}".encode("utf-8", errors="ignore")).hexdigest()[:12]
                lkey = f"lifecycle:{rcpt_l}:{ev_sig[0]}:{ev_sig[1]}:{ev_sig[2]}:{act}:{sum_h}"
                if _should_dispatch_with_cooldown(lkey, max(10, cd_mins)):
                    seen_set.add(ev_sig)
                    matched.append(ev)
            else:
                dkey = f"{sub_id}:{rcpt_l}:{ev.get('category')}:{ev.get('resource_type')}:{ev.get('resource_id')}:{act}"
                if _should_dispatch_with_cooldown(dkey, cd_mins):
                    seen_set.add(ev_sig)
                    matched.append(ev)
        if matched:
            deliveries.append((rcpt, sub_label, matched))

    if not deliveries:
        return

    def _worker() -> None:
        for rcpt, sub_label, matched in deliveries:
            try:
                rule_prefix = f"[{sub_label}] " if sub_label else ""
                if len(matched) == 1:
                    e0 = matched[0]
                    subject = f"[N-Monitor] {rule_prefix}[{e0.get('category')}] {e0.get('summary')}"
                else:
                    cats = sorted({str(e.get("category") or "") for e in matched})
                    subject = f"[N-Monitor] {rule_prefix}{len(matched)} Infrastructure / Monitoring Change(s) ({', '.join(cats)})"

                sent_ts = _utc_now_iso()
                html_body = _build_event_email_html(cfg, rcpt, matched, sent_ts)
                text_lines = []
                for e in matched[:40]:
                    res_f = _resolve_event_display_fields(e)
                    line = (
                        f"[{e.get('category')}] {e.get('action')} {e.get('resource_type')} '{e.get('resource_name')}' | "
                        f"Account: {res_f['account_display'] or '-'} | Region: {res_f['region'] or '-'} | "
                        f"Resource ID: {res_f['resource_id']} | Impacted Change: {e.get('details')}"
                    )
                    gcomps = e.get("grouped_components") or []
                    if gcomps:
                        sub_txts = [f"  - {c.get('component')}: {c.get('name')} ({c.get('detail')}) [{c.get('resource_id')}]" for c in gcomps]
                        line += "\n" + "\n".join(sub_txts)
                    text_lines.append(line)
                text_body = f"N-Monitor Notification\nSender: {cfg.get('email')}\nRecipient: {rcpt}\nDetected: {sent_ts}\n\n" + "\n".join(text_lines)

                clouds_seen = []
                accounts_seen = []
                regions_seen = []
                for e in matched:
                    c = str(e.get("category") or "").strip()
                    if c and c not in clouds_seen:
                        clouds_seen.append(c)
                    rf = _resolve_event_display_fields(e)
                    acct_disp = str(rf.get("account_display") or "").strip()
                    if acct_disp and acct_disp not in accounts_seen:
                        accounts_seen.append(acct_disp)
                    reg = str(rf.get("region") or "").strip()
                    if reg and reg not in regions_seen:
                        regions_seen.append(reg)

                grouped_log_details: List[str] = []
                if len(matched) == 1:
                    e0 = matched[0]
                    act0 = str(e0.get("action") or "ALERT").upper()
                    gcomps0 = e0.get("grouped_components") or []
                    if gcomps0:
                        grouped_log_details = [f"{c.get('component')}: {c.get('name')}" for c in gcomps0 if c.get("component")]
                        change_summary = str(e0.get("audit_brief") or e0.get("summary") or f"{e0.get('resource_type', '-')} '{e0.get('resource_name', '-')}'")
                    else:
                        det0 = str(e0.get("details") or "").strip()
                        det_parts = [p.strip() for p in re.split(r"\s*;\s*|\n+", det0) if p.strip() and p.strip() != "-"]
                        rf0 = _resolve_event_display_fields(e0)
                        impact_lbl = _summarize_impacted_change(act0, str(e0.get("resource_type") or "-"), det_parts, str(rf0.get("region") or ""))
                        det_pretty = [p.replace(" -> ", " → ") for p in det_parts[:2]]
                        snip = " | ".join(det_pretty) if det_pretty else ""
                        if len(det_parts) > 2:
                            snip = f"{snip} (+{len(det_parts) - 2} more)"
                        rname0 = str(e0.get("resource_name") or "-")
                        change_summary = f"{impact_lbl} [{rname0}]: {snip}" if snip else f"{impact_lbl} [{rname0}]"
                    action_badge = act0
                else:
                    acts = sorted({str(e.get("action") or "").upper() for e in matched if e.get("action")})
                    action_badge = acts[0] if len(acts) == 1 else f"{len(matched)} CHANGES"
                    brief_items = []
                    for e in matched[:3]:
                        d_txt = str(e.get("details") or "").strip().replace(" -> ", " → ")
                        d_first = d_txt.split(";")[0].strip() if d_txt and d_txt != "-" else ""
                        lbl = str(e.get("audit_brief") or f"{e.get('action')} {e.get('resource_type')} '{e.get('resource_name')}'")
                        brief_items.append(f"{lbl} ({d_first})" if d_first and d_first not in lbl else lbl)
                    if len(matched) > 3:
                        brief_items.append(f"+{len(matched) - 3} more")
                    change_summary = "; ".join(brief_items)

                ok, msg = _send_email_blocking(cfg, [rcpt], subject, html_body, text_body)
                _append_notif_log({
                    "timestamp": _utc_now_iso(),
                    "provider": "gmail",
                    "sender": cfg.get("email", ""),
                    "recipients": [rcpt],
                    "clouds": clouds_seen,
                    "cloud": ", ".join(clouds_seen) if clouds_seen else "-",
                    "account_names": accounts_seen,
                    "account_name": ", ".join(accounts_seen) if accounts_seen else "-",
                    "regions": regions_seen,
                    "action_badge": action_badge,
                    "change_summary": change_summary[:220],
                    "grouped_details": grouped_log_details[:16],
                    "subject": subject,
                    "rule_name": sub_label,
                    "events_count": len(matched),
                    "status": "Sent" if ok else "Failed",
                    "message": msg,
                })
            except Exception as exc:
                print(f"[Notifications] Worker dispatch error for {rcpt}: {exc}", flush=True)
                _append_notif_log({
                    "timestamp": _utc_now_iso(),
                    "provider": "gmail",
                    "sender": cfg.get("email", ""),
                    "recipients": [rcpt],
                    "cloud": str(matched[0].get("category") or "-") if matched else "-",
                    "account_name": "-",
                    "action_badge": "ERROR",
                    "change_summary": str(exc)[:140],
                    "subject": "[N-Monitor] Notification Dispatch Error",
                    "events_count": len(matched),
                    "status": "Failed",
                    "message": str(exc),
                })

    threading.Thread(target=_worker, daemon=True).start()


class SenderValidatePayload(BaseModel):
    provider: str = "gmail"
    email: str
    password: Optional[str] = ""
    security_mode: str = "STARTTLS"
    smtp_port: Optional[int] = None
    sender_name: Optional[str] = "N-Monitor Alerts"


class SubscriptionPayload(BaseModel):
    recipient_email: str
    rule_name: Optional[str] = ""
    enabled: bool = True
    rules: Dict[str, Any] = {}
    scope: Optional[Dict[str, Any]] = None


class TestMailPayload(BaseModel):
    recipient_email: str
    sub_id: Optional[str] = None


@notifications_router.get("/notifications-ui.js")
def serve_notifications_ui():
    if os.path.exists(FRONTEND_NOTIF_JS):
        return FileResponse(
            FRONTEND_NOTIF_JS,
            media_type="application/javascript",
            headers={"Cache-Control": "no-store, no-cache, must-revalidate"},
        )
    raise HTTPException(status_code=404, detail="Frontend notifications.js not found.")


def _read_json_safe(rel_path: str, default: Any) -> Any:
    p = tenant_path(rel_path)
    if not os.path.exists(p):
        return default
    try:
        with open(p, "r", encoding="utf-8") as f:
            return json.load(f)
    except Exception:
        return default


def _build_dynamic_notification_catalog() -> Dict[str, Any]:
    """Build real-time, non-hardcoded catalog of configured accounts and live resources per cloud/module."""
    # 1. OCI Tenancies & Live Resources
    oci_accounts = []
    oci_resources = []
    for t in (_read_json_safe("tenancies.json", []) or []):
        if isinstance(t, dict):
            name = str(t.get("tenancy_name") or t.get("name") or "").strip()
            ocid = str(t.get("tenancy_ocid") or t.get("id") or "").strip()
            if name or ocid:
                oci_accounts.append({"id": name or ocid, "label": name or ocid, "region": str(t.get("region") or "").strip()})

    def _add_res(target_list: List[Dict[str, Any]], seen: set, rid: str, name: str, rtype: str, acct: str, region: str, group: str) -> None:
        rid_s = str(rid or "").strip()
        name_s = str(name or rid_s).strip()
        key = (rid_s or name_s).lower()
        if not key or key in seen:
            return
        seen.add(key)
        target_list.append({
            "id": rid_s or name_s,
            "name": name_s or rid_s,
            "type": rtype,
            "account": str(acct or "").strip(),
            "region": str(region or "").strip(),
            "group": group,
        })

    oci_seen = set()
    oci_net = _read_json_safe("network_cache.json", {}) or {}
    for key, rtype in (("vcns", "VCN"), ("subnets", "Subnet"), ("route_tables", "Route Table"), ("security_lists", "Security List"), ("nsgs", "NSG"), ("gateways", "Gateway"), ("private_service_accesses", "Private Service Access")):
        for item in (oci_net.get(key) or []):
            _add_res(oci_resources, oci_seen, item.get("id"), item.get("display_name") or item.get("name"), rtype, item.get("tenancy_name") or item.get("account_name"), item.get("region"), "oci_networking")
    oci_cmp = _read_json_safe("compute_cache.json", {}) or {}
    for key, rtype in (("instances", "Instance"), ("dedicated_hosts", "Dedicated Host"), ("instance_pools", "Instance Pool"), ("autoscaling_configs", "Autoscaling Config"), ("custom_images", "Custom Image"), ("reserved_public_ips", "Reserved Public IP")):
        for item in (oci_cmp.get(key) or []):
            _add_res(oci_resources, oci_seen, item.get("id") or item.get("ip_address"), item.get("display_name") or item.get("name") or item.get("ip_address"), rtype, item.get("tenancy_name") or item.get("account_name"), item.get("region"), "oci_compute")
    oci_stg = _read_json_safe("storage_cache.json", {}) or {}
    for key, rtype in (("block_volumes", "Block Volume"), ("boot_volumes", "Boot Volume"), ("volume_groups", "Volume Group"), ("backup_policies", "Backup Policy"), ("file_systems", "File System"), ("buckets", "Bucket")):
        for item in (oci_stg.get(key) or []):
            _add_res(oci_resources, oci_seen, item.get("id") or item.get("name"), item.get("display_name") or item.get("name"), rtype, item.get("tenancy_name") or item.get("account_name"), item.get("region"), "oci_storage")
    oci_db = _read_json_safe("oci_db_cache.json", {}) or {}
    for key, rtype in (("databases", "Database"), ("backups", "DB Backup")):
        for item in (oci_db.get(key) or []):
            _add_res(oci_resources, oci_seen, item.get("id"), item.get("display_name") or item.get("db_name") or item.get("name"), rtype, item.get("tenancy_name") or item.get("account_name"), item.get("region"), "oci_databases")
    oci_lb = _read_json_safe("lb_cache.json", {}) or {}
    for key, rtype in (("application_lbs", "Application LB"), ("network_lbs", "Network LB")):
        for item in (oci_lb.get(key) or []):
            _add_res(oci_resources, oci_seen, item.get("id") or item.get("display_name"), item.get("display_name") or item.get("name"), rtype, item.get("tenancy_name") or item.get("account_name"), item.get("region"), "oci_lb")
    oci_cc = _read_json_safe("connectivity_cache.json", {}) or {}
    for key, rtype in (("ipsec_connections", "IPSec"), ("virtual_circuits", "FastConnect"), ("cpes", "CPE"), ("drgs", "DRG")):
        for item in (oci_cc.get(key) or []):
            _add_res(oci_resources, oci_seen, item.get("id"), item.get("display_name") or item.get("name"), rtype, item.get("tenancy_name") or item.get("account_name"), item.get("region"), "oci_connectivity")
    for item in (oci_cc.get("kubernetes_clusters") or []):
        _add_res(oci_resources, oci_seen, item.get("id"), item.get("name") or item.get("display_name"), "OKE Cluster", item.get("tenancy_name") or item.get("account_name"), item.get("region"), "oci_services")
    oci_os = _read_json_safe("oracle_services_cache.json", {}) or {}
    for key, rtype in (
        ("functions_apps", "Functions App"),
        ("container_instances", "Container Instance"),
        ("ocir_repos", "Container Registry"),
        ("artifact_repos", "Artifact Registry"),
        ("streams", "Stream"),
        ("stream_pools", "Stream Pool"),
        ("kafka_connect_configs", "Kafka Connect"),
        ("connectors", "Connector"),
        ("queues", "Queue"),
    ):
        for item in (oci_os.get(key) or []):
            _add_res(oci_resources, oci_seen, item.get("id") or item.get("name"), item.get("display_name") or item.get("name"), rtype, item.get("tenancy_name") or item.get("account_name"), item.get("region"), "oci_services")
    oci_sec = _read_json_safe("security_cache.json", {}) or {}
    for key, rtype in (
        ("network_firewalls", "Network Firewall"),
        ("waf_firewalls", "WAF Firewall"),
        ("identity_domains", "Identity Domain"),
        ("network_sources", "Network Source"),
        ("iam_policies", "IAM Policy"),
        ("compartments", "Compartment"),
    ):
        for item in (oci_sec.get(key) or []):
            _add_res(oci_resources, oci_seen, item.get("id"), item.get("display_name") or item.get("name"), rtype, item.get("tenancy_name") or item.get("account_name"), item.get("region"), "oci_security")

    # 2. AWS Accounts & Live Resources
    aws_accounts = []
    for a in (_read_json_safe("aws_accounts.json", []) or []):
        if isinstance(a, dict):
            aid = str(a.get("account_id") or "").strip()
            lbl = str(a.get("account_label") or a.get("display_name") or aid).strip()
            if aid or lbl:
                disp = f"{lbl} ({aid})" if (aid and lbl and aid not in lbl) else (lbl or aid)
                aws_accounts.append({"id": aid or lbl, "label": disp, "region": str(a.get("region") or "").strip()})

    aws_resources = []
    aws_seen = set()
    aws_vpc = _read_json_safe("aws_vpc_cache.json", {}) or {}
    for key, id_f, rtype in (
        ("vpcs", "vpc_id", "VPC"),
        ("subnets", "subnet_id", "Subnet"),
        ("route_tables", "route_table_id", "Route Table"),
        ("security_groups", "group_id", "Security Group"),
        ("network_acls", "network_acl_id", "Network ACL"),
        ("gateways", "gateway_id", "Gateway"),
        ("endpoints", "vpc_endpoint_id", "VPC Endpoint"),
    ):
        for item in (aws_vpc.get(key) or []):
            _add_res(aws_resources, aws_seen, item.get(id_f) or item.get("id"), item.get("display_name") or item.get("name") or item.get("group_name") or item.get(id_f), rtype, item.get("account_id") or item.get("account_label"), item.get("region"), "aws_vpc")
    aws_cmp = _read_json_safe("aws_compute_cache.json", {}) or {}
    for key, id_f, rtype in (
        ("instances", "instance_id", "EC2 Instance"),
        ("reserved_instances", "reserved_instances_id", "Reserved Instance"),
        ("elastic_ips", "allocation_id", "Elastic IP"),
        ("network_interfaces", "network_interface_id", "Network Interface"),
        ("launch_configurations", "launch_template_id", "Launch Configuration"),
        ("launch_templates", "launch_template_id", "Launch Configuration"),
        ("auto_scaling_groups", "auto_scaling_group_name", "Auto Scaling Group"),
        ("dedicated_hosts", "host_id", "Dedicated Host"),
        ("amis", "image_id", "AMI"),
    ):
        for item in (aws_cmp.get(key) or []):
            _add_res(aws_resources, aws_seen, item.get(id_f) or item.get("id") or item.get("public_ip"), item.get("display_name") or item.get("name") or item.get("public_ip") or item.get(id_f), rtype, item.get("account_id") or item.get("account_label"), item.get("region"), "aws_compute")
    aws_stg = _read_json_safe("aws_storage_cache.json", {}) or {}
    for key, id_f, rtype in (("volumes", "volume_id", "EBS Volume"), ("snapshots", "snapshot_id", "EBS Snapshot"), ("lifecycle_policies", "policy_id", "Lifecycle Policy")):
        for item in (aws_stg.get(key) or []):
            _add_res(aws_resources, aws_seen, item.get(id_f) or item.get("id"), item.get("display_name") or item.get("name") or item.get(id_f), rtype, item.get("account_id") or item.get("account_label"), item.get("region"), "aws_storage")
    aws_lb = _read_json_safe("aws_lb_cache.json", {}) or {}
    for key, id_f, rtype in (("load_balancers", "load_balancer_arn", "Load Balancer"), ("target_groups", "target_group_arn", "Target Group"), ("trust_stores", "trust_store_arn", "Trust Store")):
        for item in (aws_lb.get(key) or []):
            _add_res(aws_resources, aws_seen, item.get(id_f) or item.get("id") or item.get("name"), item.get("display_name") or item.get("load_balancer_name") or item.get("target_group_name") or item.get("name"), rtype, item.get("account_id") or item.get("account_label"), item.get("region"), "aws_lb")
    aws_db = _read_json_safe("aws_db_cache.json", {}) or {}
    for key, id_f, rtype in (
        ("db_clusters", "db_cluster_identifier", "Aurora Cluster"),
        ("db_instances", "db_identifier", "RDS / Aurora DB"),
        ("db_cluster_snapshots", "snapshot_identifier", "DB Cluster Snapshot"),
        ("db_snapshots", "snapshot_identifier", "DB Snapshot"),
    ):
        for item in (aws_db.get(key) or []):
            _add_res(aws_resources, aws_seen, item.get(id_f) or item.get("id"), item.get("display_name") or item.get(id_f), rtype, item.get("account_id") or item.get("account_label"), item.get("region"), "aws_db")
    aws_cc = _read_json_safe("aws_cc_cache.json", {}) or {}
    for key, rtype in (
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
    ):
        for item in (aws_cc.get(key) or []):
            _add_res(aws_resources, aws_seen, item.get("id"), item.get("display_name") or item.get("id"), rtype, item.get("account_id") or item.get("account_label"), item.get("region"), "aws_connectivity")

    # 3. SNMP Hosts
    snmp_accounts = []
    snmp_acct_seen = set()
    snmp_resources = []
    snmp_seen = set()
    for t in (_read_json_safe("snmp_targets.json", []) or []):
        if isinstance(t, dict):
            os_lbl = str(t.get("os_type") or "Host").strip()
            if os_lbl and os_lbl.lower() not in snmp_acct_seen:
                snmp_acct_seen.add(os_lbl.lower())
                snmp_accounts.append({"id": os_lbl, "label": os_lbl, "region": ""})
            _add_res(snmp_resources, snmp_seen, t.get("host") or t.get("id"), f"{t.get('name') or t.get('host')} ({t.get('host')})", "SNMP Host", os_lbl, str(t.get("region") or ""), "snmp_host_removed_down")

    # 4. Firewalls
    fw_accounts = []
    fw_acct_seen = set()
    fw_resources = []
    fw_seen = set()
    fw_list = _read_json_safe(os.path.join("firewall_engine", "firewalls.json"), []) or []
    for f in fw_list:
        if isinstance(f, dict):
            loc = str(f.get("location") or "").strip()
            if loc and loc.lower() not in fw_acct_seen:
                fw_acct_seen.add(loc.lower())
                fw_accounts.append({"id": loc, "label": loc, "region": loc})
            _add_res(fw_resources, fw_seen, f.get("id"), f"{f.get('name') or f.get('host')} ({f.get('host')})", f"{str(f.get('vendor') or 'fortinet').title()} Firewall", loc, loc, "fw_threats_security")

    fw_telem = _read_json_safe(os.path.join("firewall_engine", "telemetry_cache.json"), {}) or {}
    fw_count = len(fw_list)
    fw_iface_total = 0
    if isinstance(fw_telem, dict):
        for _fid, _fdata in fw_telem.items():
            if isinstance(_fdata, dict):
                fw_iface_total += len(_fdata.get("interfaces") or [])

    snmp_targets = _read_json_safe("snmp_targets.json", []) or []
    snmp_cache = _read_json_safe("snmp_cache.json", {}) or {}
    snmp_svc_total = 0
    snmp_port_total = 0
    if isinstance(snmp_cache, dict):
        for _sid, _sdata in snmp_cache.items():
            if isinstance(_sdata, dict):
                snmp_svc_total += len(_sdata.get("services") or [])
                snmp_port_total += len(_sdata.get("ports") or [])
    snmp_host_count = len(snmp_targets)

    # Compute exact live total counts per component itemKey and per service groupKey (zero UP/DOWN breakdown, total only)
    def _cnt(d: Dict[str, Any], k: str) -> int:
        v = d.get(k)
        return len(v) if isinstance(v, list) else 0

    item_counts: Dict[str, int] = {
        # OCI Networking
        "oci_vcn": _cnt(oci_net, "vcns"),
        "oci_subnet": _cnt(oci_net, "subnets"),
        "oci_route_table": _cnt(oci_net, "route_tables"),
        "oci_security_list": _cnt(oci_net, "security_lists"),
        "oci_nsg": _cnt(oci_net, "nsgs"),
        "oci_gateway": _cnt(oci_net, "gateways"),
        "oci_psa": _cnt(oci_net, "private_service_accesses"),
        # OCI Compute
        "oci_instance_changes": _cnt(oci_cmp, "instances"),
        "oci_instance_cpu": _cnt(oci_cmp, "instances"),
        "oci_instance_mem": _cnt(oci_cmp, "instances"),
        "oci_dedicated_host": _cnt(oci_cmp, "dedicated_hosts"),
        "oci_instance_pool": _cnt(oci_cmp, "instance_pools") + _cnt(oci_cmp, "autoscaling_configs"),
        "oci_custom_image": _cnt(oci_cmp, "custom_images"),
        "oci_reserved_public_ip": _cnt(oci_cmp, "reserved_public_ips"),
        # OCI Storage
        "oci_block_volume": _cnt(oci_stg, "block_volumes") + _cnt(oci_stg, "block_volume_backups") + _cnt(oci_stg, "block_volume_replicas"),
        "oci_boot_volume": _cnt(oci_stg, "boot_volumes") + _cnt(oci_stg, "boot_volume_backups") + _cnt(oci_stg, "boot_volume_replicas"),
        "oci_volume_group": _cnt(oci_stg, "volume_groups") + _cnt(oci_stg, "volume_group_backups") + _cnt(oci_stg, "volume_group_replicas") + _cnt(oci_stg, "backup_policies"),
        "oci_file_storage": _cnt(oci_stg, "file_systems") + _cnt(oci_stg, "mount_targets") + _cnt(oci_stg, "outbound_connectors") + _cnt(oci_stg, "snapshot_policies"),
        "oci_object_storage": _cnt(oci_stg, "buckets") + _cnt(oci_stg, "private_endpoints"),
        # OCI Databases
        "oci_db_instances": _cnt(oci_db, "databases"),
        "oci_db_backups": _cnt(oci_db, "backups"),
        # OCI Oracle Service's
        "oci_oke": _cnt(oci_cc, "kubernetes_clusters"),
        "oci_functions": _cnt(oci_os, "functions_apps"),
        "oci_container_instances": _cnt(oci_os, "container_instances"),
        "oci_ocir": _cnt(oci_os, "ocir_repos"),
        "oci_artifact_registry": _cnt(oci_os, "artifact_repos"),
        "oci_streaming": _cnt(oci_os, "streams") + _cnt(oci_os, "stream_pools") + _cnt(oci_os, "kafka_connect_configs") + _cnt(oci_os, "connectors"),
        "oci_queue": _cnt(oci_os, "queues"),
        # OCI Security & Identity
        "oci_network_firewall": _cnt(oci_sec, "network_firewalls"),
        "oci_waf": _cnt(oci_sec, "waf_firewalls"),
        "oci_identity_domain": _cnt(oci_sec, "identity_domains"),
        "oci_network_source": _cnt(oci_sec, "network_sources"),
        "oci_iam_policy": _cnt(oci_sec, "iam_policies"),
        "oci_compartment": _cnt(oci_sec, "compartments"),
        # OCI Load Balancing
        "oci_alb": _cnt(oci_lb, "application_lbs"),
        "oci_nlb": _cnt(oci_lb, "network_lbs"),
        # OCI Connectivity
        "oci_ipsec": _cnt(oci_cc, "ipsec_connections"),
        "oci_fastconnect": _cnt(oci_cc, "virtual_circuits") + _cnt(oci_cc, "cross_connect_groups") + _cnt(oci_cc, "cross_connects"),
        "oci_cpe": _cnt(oci_cc, "cpes"),
        "oci_drg": _cnt(oci_cc, "drgs"),
        # AWS VPC
        "aws_vpc_core": _cnt(aws_vpc, "vpcs"),
        "aws_subnet": _cnt(aws_vpc, "subnets"),
        "aws_route_table": _cnt(aws_vpc, "route_tables"),
        "aws_security_group": _cnt(aws_vpc, "security_groups"),
        "aws_network_acl": _cnt(aws_vpc, "network_acls"),
        "aws_gateway": _cnt(aws_vpc, "gateways"),
        "aws_endpoint": _cnt(aws_vpc, "endpoints"),
        # AWS Compute
        "aws_ec2_changes": _cnt(aws_cmp, "instances") + _cnt(aws_cmp, "reserved_instances") + _cnt(aws_cmp, "elastic_ips") + _cnt(aws_cmp, "network_interfaces"),
        "aws_ec2_cpu": _cnt(aws_cmp, "instances"),
        "aws_launch_template": _cnt(aws_cmp, "launch_configurations") + _cnt(aws_cmp, "launch_templates"),
        "aws_asg": _cnt(aws_cmp, "auto_scaling_groups"),
        "aws_dedicated_host": _cnt(aws_cmp, "dedicated_hosts"),
        "aws_capacity_reservation": _cnt(aws_cmp, "capacity_reservations") + _cnt(aws_cmp, "placement_groups"),
        "aws_ami": _cnt(aws_cmp, "amis"),
        # AWS Storage
        "aws_ebs_volume": _cnt(aws_stg, "volumes"),
        "aws_ebs_snapshot": _cnt(aws_stg, "snapshots"),
        "aws_dlm_policy": _cnt(aws_stg, "lifecycle_policies"),
        # AWS LB
        "aws_elbv2_lb": _cnt(aws_lb, "load_balancers"),
        "aws_elbv2_tg": _cnt(aws_lb, "target_groups"),
        "aws_elbv2_ts": _cnt(aws_lb, "trust_stores"),
        # AWS RDS & Aurora
        "aws_rds_cluster": _cnt(aws_db, "db_clusters"),
        "aws_rds_instance": _cnt(aws_db, "db_instances"),
        "aws_rds_snapshot": _cnt(aws_db, "db_cluster_snapshots") + _cnt(aws_db, "db_snapshots"),
        # AWS Connectivity
        "aws_vpn_s2s": _cnt(aws_cc, "customer_gateways") + _cnt(aws_cc, "vpn_gateways") + _cnt(aws_cc, "vpn_concentrators") + _cnt(aws_cc, "vpn_connections") + _cnt(aws_cc, "client_vpn_endpoints"),
        "aws_tgw": _cnt(aws_cc, "transit_gateways") + _cnt(aws_cc, "tgw_attachments") + _cnt(aws_cc, "tgw_policy_tables") + _cnt(aws_cc, "tgw_route_tables") + _cnt(aws_cc, "tgw_multicast_domains") + _cnt(aws_cc, "tgw_metering_policies"),
        # SNMP
        "snmp_host_down": snmp_host_count,
        "snmp_host_reboot": snmp_host_count,
        "snmp_host_removed": snmp_host_count,
        "snmp_service_stopped": snmp_svc_total,
        "snmp_port_hung": snmp_port_total,
        "snmp_high_cpu": snmp_host_count,
        "snmp_high_mem": snmp_host_count,
        "snmp_high_session": snmp_host_count,
        # Firewalls
        "fw_threat_hit": fw_count,
        "fw_security_flag": fw_count,
        "fw_onboarding_changes": fw_count,
        "fw_down": fw_count,
        "fw_interface_down": fw_iface_total,
        "fw_high_resources": fw_count,
    }

    group_counts: Dict[str, int] = {
        "oci_networking": item_counts["oci_vcn"] + item_counts["oci_subnet"] + item_counts["oci_route_table"] + item_counts["oci_security_list"] + item_counts["oci_nsg"] + item_counts["oci_gateway"] + item_counts["oci_psa"],
        "oci_compute": item_counts["oci_instance_changes"] + item_counts["oci_dedicated_host"] + item_counts["oci_instance_pool"] + item_counts["oci_custom_image"] + item_counts["oci_reserved_public_ip"],
        "oci_storage": item_counts["oci_block_volume"] + item_counts["oci_boot_volume"] + item_counts["oci_volume_group"] + item_counts["oci_file_storage"] + item_counts["oci_object_storage"],
        "oci_databases": item_counts["oci_db_instances"] + item_counts["oci_db_backups"],
        "oci_services": item_counts["oci_oke"] + item_counts["oci_functions"] + item_counts["oci_container_instances"] + item_counts["oci_ocir"] + item_counts["oci_artifact_registry"] + item_counts["oci_streaming"] + item_counts["oci_queue"],
        "oci_security": item_counts["oci_network_firewall"] + item_counts["oci_waf"] + item_counts["oci_identity_domain"] + item_counts["oci_network_source"] + item_counts["oci_iam_policy"] + item_counts["oci_compartment"],
        "oci_lb": item_counts["oci_alb"] + item_counts["oci_nlb"],
        "oci_connectivity": item_counts["oci_ipsec"] + item_counts["oci_fastconnect"] + item_counts["oci_cpe"] + item_counts["oci_drg"],
        "aws_vpc": item_counts["aws_vpc_core"] + item_counts["aws_subnet"] + item_counts["aws_route_table"] + item_counts["aws_security_group"] + item_counts["aws_network_acl"] + item_counts["aws_gateway"] + item_counts["aws_endpoint"],
        "aws_compute": item_counts["aws_ec2_changes"] + item_counts["aws_launch_template"] + item_counts["aws_asg"] + item_counts["aws_dedicated_host"] + item_counts["aws_capacity_reservation"] + item_counts["aws_ami"],
        "aws_storage": item_counts["aws_ebs_volume"] + item_counts["aws_ebs_snapshot"] + item_counts["aws_dlm_policy"],
        "aws_lb": item_counts["aws_elbv2_lb"] + item_counts["aws_elbv2_tg"] + item_counts["aws_elbv2_ts"],
        "aws_db": item_counts["aws_rds_cluster"] + item_counts["aws_rds_instance"] + item_counts["aws_rds_snapshot"],
        "aws_connectivity": item_counts["aws_vpn_s2s"] + item_counts["aws_tgw"],
        "snmp_host_removed_down": snmp_host_count,
        "snmp_services_ports": snmp_svc_total + snmp_port_total,
        "snmp_cpu_memory": snmp_host_count,
        "fw_threats_security": fw_count,
        "fw_lifecycle": fw_count,
        "fw_health": fw_count,
    }

    return {
        "oci": {"accounts": oci_accounts, "resources": oci_resources},
        "aws": {"accounts": aws_accounts, "resources": aws_resources},
        "snmp": {"accounts": snmp_accounts, "resources": snmp_resources},
        "firewalls": {"accounts": fw_accounts, "resources": fw_resources},
        "item_counts": item_counts,
        "group_counts": group_counts,
    }


@notifications_router.get("/api/notifications/catalog")
def get_notifications_catalog():
    return _build_dynamic_notification_catalog()


@notifications_router.get("/api/notifications/config")
def get_notifications_config():
    cfg = load_notif_config()
    return {
        "config": sanitize_notif_config(cfg),
        "logs": load_notif_logs()[:40],
    }


@notifications_router.delete("/api/notifications/logs")
def delete_notifications_logs():
    clear_notif_logs()
    return {"cleared": True, "logs": []}


@notifications_router.post("/api/notifications/validate")
async def validate_sender_auth(payload: SenderValidatePayload):
    existing = load_notif_config()
    pwd = (payload.password or "").strip()
    if (pwd == "********" or not pwd) and existing.get("email", "").strip().lower() == payload.email.strip().lower():
        pwd = existing.get("password", "")

    ok, msg = await asyncio.to_thread(
        validate_gmail_auth,
        payload.provider,
        payload.email,
        pwd,
        payload.security_mode,
        payload.smtp_port,
    )
    if not ok:
        raise HTTPException(status_code=400, detail=msg)

    prov, server, port, sec = _resolve_gmail_params(payload.security_mode, payload.smtp_port)
    return {
        "valid": True,
        "provider": prov,
        "smtp_server": server,
        "smtp_port": port,
        "security_mode": sec,
        "email": payload.email.strip(),
        "message": msg,
    }


@notifications_router.post("/api/notifications/sender")
async def save_sender_auth(payload: SenderValidatePayload):
    existing = load_notif_config()
    pwd = (payload.password or "").strip()
    if (pwd == "********" or not pwd) and existing.get("email", "").strip().lower() == payload.email.strip().lower():
        pwd = existing.get("password", "")

    ok, msg = await asyncio.to_thread(
        validate_gmail_auth,
        payload.provider,
        payload.email,
        pwd,
        payload.security_mode,
        payload.smtp_port,
    )
    if not ok:
        raise HTTPException(status_code=400, detail=msg)

    prov, server, port, sec = _resolve_gmail_params(payload.security_mode, payload.smtp_port)
    new_cfg = dict(existing)
    new_cfg.update({
        "provider": prov,
        "smtp_server": server,
        "smtp_port": port,
        "security_mode": sec,
        "email": payload.email.strip(),
        "password": pwd,
        "sender_name": (payload.sender_name or "N-Monitor Alerts").strip(),
        "authenticated": True,
        "authenticated_at": _utc_now_iso(),
    })
    save_notif_config(new_cfg)
    return {
        "saved": True,
        "message": msg,
        "config": sanitize_notif_config(new_cfg),
    }


@notifications_router.delete("/api/notifications/sender")
def reset_sender_auth():
    cfg = load_notif_config()
    cfg.update({
        "email": "",
        "password": "",
        "authenticated": False,
        "authenticated_at": "",
    })
    save_notif_config(cfg)
    return {"reset": True, "config": sanitize_notif_config(cfg)}


@notifications_router.post("/api/notifications/subscriptions")
def create_subscription(payload: SubscriptionPayload):
    cfg = load_notif_config()
    if not cfg.get("authenticated"):
        raise HTTPException(status_code=400, detail="Authenticate a Gmail sender first before adding notification emails.")
    rcpt = (payload.recipient_email or "").strip()
    if not rcpt or "@" not in rcpt:
        raise HTTPException(status_code=400, detail="Enter a valid recipient email address.")

    subs = cfg.get("subscriptions") or []

    new_sub = {
        "id": str(uuid.uuid4()),
        "recipient_email": rcpt,
        "rule_name": str(payload.rule_name or "").strip(),
        "enabled": bool(payload.enabled),
        "created_at": _utc_now_iso(),
        "rules": _normalize_rules(payload.rules),
        "scope": _normalize_scope(payload.scope),
    }
    subs.append(new_sub)
    cfg["subscriptions"] = subs
    save_notif_config(cfg)
    return {"subscription": new_sub, "config": sanitize_notif_config(cfg)}


@notifications_router.put("/api/notifications/subscriptions/{sub_id}")
def update_subscription(sub_id: str, payload: SubscriptionPayload):
    cfg = load_notif_config()
    rcpt = (payload.recipient_email or "").strip()
    if not rcpt or "@" not in rcpt:
        raise HTTPException(status_code=400, detail="Enter a valid recipient email address.")

    subs = cfg.get("subscriptions") or []
    for idx, s in enumerate(subs):
        if s.get("id") == sub_id:
            subs[idx] = {
                "id": sub_id,
                "recipient_email": rcpt,
                "rule_name": str(payload.rule_name or "").strip(),
                "enabled": bool(payload.enabled),
                "created_at": s.get("created_at") or _utc_now_iso(),
                "rules": _normalize_rules(payload.rules),
                "scope": _normalize_scope(payload.scope if payload.scope is not None else s.get("scope")),
            }
            cfg["subscriptions"] = subs
            save_notif_config(cfg)
            return {"subscription": subs[idx], "config": sanitize_notif_config(cfg)}
    raise HTTPException(status_code=404, detail="Notification rule not found.")


@notifications_router.patch("/api/notifications/subscriptions/{sub_id}/toggle")
def toggle_subscription(sub_id: str):
    cfg = load_notif_config()
    subs = cfg.get("subscriptions") or []
    for idx, s in enumerate(subs):
        if s.get("id") == sub_id:
            subs[idx]["enabled"] = not bool(s.get("enabled", True))
            cfg["subscriptions"] = subs
            save_notif_config(cfg)
            return {"subscription": subs[idx], "config": sanitize_notif_config(cfg)}
    raise HTTPException(status_code=404, detail="Notification rule not found.")


@notifications_router.delete("/api/notifications/subscriptions/{sub_id}")
def delete_subscription(sub_id: str):
    cfg = load_notif_config()
    subs = cfg.get("subscriptions") or []
    new_subs = [s for s in subs if s.get("id") != sub_id]
    if len(new_subs) == len(subs):
        raise HTTPException(status_code=404, detail="Notification rule not found.")
    cfg["subscriptions"] = new_subs
    save_notif_config(cfg)
    return {"deleted": True, "config": sanitize_notif_config(cfg)}


_TEST_MAIL_CLOUDS = [
    {
        "cloud_key": "oci_enabled",
        "slot": "oci",
        "title": "Oracle Cloud (OCI)",
        "short": "OCI",
        "accent": "#C74634",
        "groups": [
            ("oci_networking", "VCN & Networking", [
                ("oci_vcn", "VCN (Virtual Cloud Network)"),
                ("oci_subnet", "Subnets"),
                ("oci_route_table", "Route Tables & Rules"),
                ("oci_security_list", "Security Lists"),
                ("oci_nsg", "Network Security Groups (NSG)"),
                ("oci_gateway", "Gateways"),
            ]),
            ("oci_compute", "Compute & Performance", [
                ("oci_instance_changes", "Compute Instances"),
                ("oci_instance_cpu", "Instance High CPU"),
                ("oci_instance_mem", "Instance High Memory"),
                ("oci_dedicated_host", "Dedicated VM Hosts"),
                ("oci_instance_pool", "Instance Pools & Autoscaling"),
                ("oci_custom_image", "Custom Images"),
            ]),
            ("oci_storage", "Storage Services", [
                ("oci_block_volume", "Block Volumes, Backups & Replicas"),
                ("oci_boot_volume", "Boot Volumes, Backups & Replicas"),
                ("oci_volume_group", "Volume Groups & Backup Policies"),
                ("oci_file_storage", "File Systems & Mount Targets"),
                ("oci_object_storage", "Object Storage & Private Endpoints"),
            ]),
            ("oci_lb", "Load Balancing", [
                ("oci_alb", "Application Load Balancers (ALB)"),
                ("oci_nlb", "Network Load Balancers (NLB)"),
                ("oci_lb_certs", "SSL/TLS Certificates (Expiring / Expired)"),
                ("oci_lb_unhealthy", "Backend Set Health & Unhealthy Targets"),
            ]),
            ("oci_connectivity", "Customer Connectivity & VPN", [
                ("oci_ipsec", "IPsec VPN Connections & Tunnels"),
                ("oci_fastconnect", "FastConnect Virtual Circuits"),
                ("oci_cpe", "CPE Devices"),
                ("oci_drg", "Dynamic Routing Gateways (DRG)"),
                ("oci_api_gateway", "API Gateways & Certificates"),
            ]),
        ],
    },
    {
        "cloud_key": "aws_enabled",
        "slot": "aws",
        "title": "Amazon Web Services (AWS)",
        "short": "AWS",
        "accent": "#EA580C",
        "groups": [
            ("aws_vpc", "VPC & Networking", [
                ("aws_vpc_core", "Amazon VPC"),
                ("aws_subnet", "VPC Subnets"),
                ("aws_route_table", "Route Tables & Routes"),
                ("aws_security_group", "Security Groups"),
                ("aws_network_acl", "Network ACLs (NACLs)"),
                ("aws_gateway", "Gateways & VPC Peering"),
                ("aws_endpoint", "VPC Endpoints (PrivateLink)"),
            ]),
            ("aws_compute", "EC2 Compute & CloudWatch", [
                ("aws_ec2_changes", "EC2 Instances, RIs, EIPs & ENIs"),
                ("aws_ec2_cpu", "EC2 High CPU (CloudWatch)"),
                ("aws_launch_template", "Launch Configurations"),
                ("aws_asg", "Auto Scaling Groups (ASG)"),
                ("aws_dedicated_host", "Dedicated Hosts"),
                ("aws_capacity_reservation", "Capacity Reservations & Placement"),
                ("aws_ami", "Owned AMIs"),
            ]),
            ("aws_storage", "EBS Storage & Lifecycle Manager", [
                ("aws_ebs_volume", "EBS Volumes"),
                ("aws_ebs_snapshot", "EBS Snapshots"),
                ("aws_dlm_policy", "DLM Lifecycle Policies"),
            ]),
            ("aws_lb", "Load Balancing (ELBv2)", [
                ("aws_elbv2_lb", "Load Balancers (ALB / NLB / GWLB)"),
                ("aws_elbv2_tg", "Target Groups & Health"),
                ("aws_elbv2_ts", "Trust Stores (mTLS)"),
            ]),
            ("aws_db", "RDS & Aurora Databases", [
                ("aws_rds_cluster", "Aurora DB Clusters"),
                ("aws_rds_instance", "RDS & Aurora DB Instances"),
                ("aws_rds_snapshot", "RDS & Aurora Snapshots"),
            ]),
            ("aws_connectivity", "Customer Connectivity (VPN & TGW)", [
                ("aws_vpn_s2s", "Site-to-Site & Client VPN"),
                ("aws_tgw", "Transit Gateways, Attachments & Routes"),
            ]),
        ],
    },
    {
        "cloud_key": "fw_enabled",
        "slot": "firewalls",
        "title": "Firewalls & Threat Security",
        "short": "Firewalls",
        "accent": "#E11D48",
        "groups": [
            ("fw_threats_security", "Threat Intel & Security Flags", [
                ("fw_threat_hit", "Threat Intel Intercepts (THREAT_HIT)"),
                ("fw_security_flag", "Admin Security Audit Flags (SECURITY_FLAG)"),
            ]),
            ("fw_lifecycle", "Firewall Onboarding & Changes", [
                ("fw_onboarding_changes", "Onboarded, Modified & Removed Firewalls"),
            ]),
            ("fw_health", "Health, Interfaces & Resources", [
                ("fw_down", "Firewall Down / Unreachable"),
                ("fw_interface_down", "Interface Link Down / Admin Down"),
                ("fw_high_resources", "High CPU / Memory / Sessions / HA Split"),
            ]),
        ],
    },
    {
        "cloud_key": "snmp_enabled",
        "slot": "snmp",
        "title": "SNMP / Host & Monitoring",
        "short": "SNMP",
        "accent": "#0D9488",
        "groups": [
            ("snmp_host_removed_down", "Host Status & Tool Removals", [
                ("snmp_host_down", "Host Down / Unreachable"),
                ("snmp_host_reboot", "Host Reboot / Restarted"),
                ("snmp_host_removed", "Instance / Host Removed from Tool"),
            ]),
            ("snmp_services_ports", "Services & Ports (SMTP / Daemons)", [
                ("snmp_service_stopped", "Monitored Service Stopped / Restarted"),
                ("snmp_port_hung", "Port / Socket Hung or Down"),
            ]),
            ("snmp_cpu_memory", "CPU / Memory / Sessions", [
                ("snmp_high_cpu", "High CPU Utilization"),
                ("snmp_high_mem", "High Memory Utilization"),
                ("snmp_high_session", "High Active Sessions"),
            ]),
        ],
    },
]


def _scope_matches_catalog_resource(res: Dict[str, Any], slot_scope: Dict[str, Any]) -> bool:
    acct_filters = [str(x).strip().lower() for x in (slot_scope.get("accounts") or []) if str(x).strip()]
    res_filters = [str(x).strip().lower() for x in (slot_scope.get("resources") or []) if str(x).strip()]
    r_acct = str(res.get("account") or "").strip().lower()
    r_reg = str(res.get("region") or "").strip().lower()
    r_id = str(res.get("id") or "").strip().lower()
    r_name = str(res.get("name") or "").strip().lower()

    if acct_filters:
        cands = {c for c in (r_acct, r_reg) if c}
        if not any(af in cands or any(af in c for c in cands if len(af) >= 3) for af in acct_filters):
            return False

    if res_filters:
        cands = {c for c in (r_id, r_name) if c}
        matched = False
        for rf in res_filters:
            if rf.startswith("contains:") and rf[9:]:
                sub_p = rf[9:]
                if any(sub_p in c for c in cands):
                    matched = True
                    break
            elif rf in cands:
                matched = True
                break
        if not matched:
            return False
    return True


def _summarize_active_sub_for_test(sub: Dict[str, Any], catalog: Dict[str, Any]) -> List[Dict[str, Any]]:
    """Extract ONLY the active clouds, selected components, accounts, and live resources assigned to a subscription."""
    rules = _normalize_rules(sub.get("rules"))
    scope = sub.get("scope") or {}
    item_counts = catalog.get("item_counts") or {}
    blocks: List[Dict[str, Any]] = []

    for cmeta in _TEST_MAIL_CLOUDS:
        if not rules.get(cmeta["cloud_key"], False):
            continue
        slot = cmeta["slot"]
        slot_cat = catalog.get(slot) or {}
        slot_scope = scope.get(slot) or {}

        selected_groups: List[Dict[str, Any]] = []
        active_group_keys = set()
        total_selected_items = 0
        for gkey, glabel, items in cmeta["groups"]:
            if not rules.get(gkey, False):
                continue
            chosen_items = []
            for ikey, ilabel in items:
                if rules.get(ikey, False):
                    chosen_items.append({
                        "key": ikey,
                        "label": ilabel,
                        "live_count": int(item_counts.get(ikey, 0)),
                    })
                    total_selected_items += 1
            if chosen_items:
                active_group_keys.add(gkey)
                selected_groups.append({
                    "group_key": gkey,
                    "group_label": glabel,
                    "items": chosen_items,
                })

        if not selected_groups:
            continue

        all_accts = slot_cat.get("accounts") or []
        acct_filters = [str(x).strip() for x in (slot_scope.get("accounts") or []) if str(x).strip()]
        if acct_filters:
            acct_f_l = {a.lower() for a in acct_filters}
            matched_accts = [
                a.get("label") or a.get("id")
                for a in all_accts
                if str(a.get("id") or "").lower() in acct_f_l or str(a.get("label") or "").lower() in acct_f_l
            ] or acct_filters
        else:
            matched_accts = [a.get("label") or a.get("id") for a in all_accts if (a.get("label") or a.get("id"))]

        all_res = slot_cat.get("resources") or []
        matched_res = [
            r for r in all_res
            if str(r.get("group") or "") in active_group_keys and _scope_matches_catalog_resource(r, slot_scope)
        ]

        blocks.append({
            "sub_id": str(sub.get("id") or ""),
            "cloud_title": cmeta["title"],
            "cloud_short": cmeta["short"],
            "accent": cmeta["accent"],
            "status": "Active (Enabled)",
            "cpu_threshold_pct": int(rules.get("cpu_threshold_pct", 85)),
            "memory_threshold_pct": int(rules.get("memory_threshold_pct", 85)),
            "cooldown_minutes": int(rules.get("cooldown_minutes", 15)),
            "selected_groups": selected_groups,
            "selected_items_count": total_selected_items,
            "accounts": matched_accts,
            "resources": matched_res,
            "scoped_only": bool(acct_filters or (slot_scope.get("resources") or [])),
        })
    return blocks


def _build_test_email_html(
    cfg: Dict[str, Any],
    rcpt: str,
    blocks: List[Dict[str, Any]],
    sent_ts: str,
) -> str:
    """Build a structured test email strictly containing ONLY the recipient's active clouds, components & live resources."""
    sender_email = html.escape(str(cfg.get("email") or ""))
    sender_name = html.escape(str(cfg.get("sender_name") or "N-Monitor Alerts"))
    rcpt_esc = html.escape(rcpt)
    ts_display = html.escape(sent_ts.replace("T", " ").replace("Z", " UTC"))
    clouds_label = ", ".join(b["cloud_short"] for b in blocks)

    cards = []
    for b in blocks:
        acct_txt = ", ".join(b["accounts"]) if b["accounts"] else "All synced accounts"
        scope_badge = "Scoped Filter" if b["scoped_only"] else "All Live Cloud Resources"

        group_rows = []
        for g in b["selected_groups"]:
            comp_pills = "".join(
                f"<span style='display:inline-block;margin:2px 5px 2px 0;padding:3px 9px;border-radius:999px;"
                f"background:#f8fafc;border:1px solid #cbd5e1;color:#0f172a;font-size:12px;'>"
                f"{html.escape(it['label'])}</span>"
                for it in g["items"]
            )
            group_rows.append(
                f"<tr>"
                f"  <td style='padding:8px 12px;border-top:1px solid #e2e8f0;width:28%;vertical-align:top;font-size:12.5px;font-weight:400;color:#334155;'>{html.escape(g['group_label'])}</td>"
                f"  <td style='padding:8px 12px;border-top:1px solid #e2e8f0;border-left:1px solid #f1f5f9;vertical-align:top;'>{comp_pills}</td>"
                f"</tr>"
            )

        cards.append(
            f"<table role='presentation' cellpadding='0' cellspacing='0' width='100%' style='border:1px solid #cbd5e1;border-radius:10px;overflow:hidden;margin-bottom:16px;background:#ffffff;border-collapse:separate;border-spacing:0;'>"
            f"  <tr>"
            f"    <td style='padding:12px 16px;background:#f8fafc;border-bottom:1px solid #e2e8f0;'>"
            f"      <table role='presentation' cellpadding='0' cellspacing='0' width='100%'>"
            f"        <tr>"
            f"          <td>"
            f"            <span style='display:inline-block;padding:3px 10px;border-radius:999px;font-size:11px;font-weight:400;background:#dcfce7;border:1px solid #86efac;color:#166534;margin-right:8px;'>ACTIVE</span>"
            f"            <span style='font-size:15px;font-weight:400;color:#0f172a;'>{html.escape(b['cloud_title'])}</span>"
            f"          </td>"
            f"          <td style='text-align:right;font-size:12px;color:#475569;'>{html.escape(scope_badge)}</td>"
            f"        </tr>"
            f"      </table>"
            f"    </td>"
            f"  </tr>"
            f"  <tr>"
            f"    <td style='padding:12px 16px;'>"
            f"      <div style='font-size:12.5px;color:#334155;margin-bottom:10px;'>"
            f"        <span>Account / Tenancy:</span> {html.escape(acct_txt)} &nbsp;|&nbsp; "
            f"        <span>Thresholds:</span> CPU &ge; {b['cpu_threshold_pct']}% · Mem &ge; {b['memory_threshold_pct']}% · Cooldown {b['cooldown_minutes']}m"
            f"      </div>"
            f"      <table role='presentation' cellpadding='0' cellspacing='0' width='100%' style='border:1px solid #cbd5e1;border-radius:8px;overflow:hidden;border-collapse:separate;border-spacing:0;'>"
            f"        <tr style='background:#f1f5f9;'>"
            f"          <th align='left' style='font-weight:400;padding:6px 12px;font-size:11px;color:#475569;'>Selected Service</th>"
            f"          <th align='left' style='font-weight:400;padding:6px 12px;border-left:1px solid #e2e8f0;font-size:11px;color:#475569;'>Selected Components</th>"
            f"        </tr>"
            f"        {''.join(group_rows)}"
            f"      </table>"
            f"    </td>"
            f"  </tr>"
            f"</table>"
        )

    return f"""
    <div style="background:#f1f5f9;padding:14px;font-family:Calibri,Arial,sans-serif;font-weight:400;color:#0f172a;">
      <table role="presentation" cellpadding="0" cellspacing="0" width="100%" style="max-width:1160px;margin:0 auto;background:#ffffff;border:1px solid #cbd5e1;border-radius:12px;overflow:hidden;">
        <tr>
          <td style="background:#0f172a;padding:16px 22px;border-bottom:3px solid #16a34a;">
            <table role="presentation" cellpadding="0" cellspacing="0" width="100%">
              <tr>
                <td>
                  <div style="font-size:11px;text-transform:uppercase;letter-spacing:0.8px;color:#86efac;font-weight:400;">N-Monitor Active Alert Verification</div>
                  <div style="font-size:18px;font-weight:400;color:#ffffff;margin-top:3px;">Active Subscription Test — {html.escape(clouds_label)}</div>
                </td>
                <td style="text-align:right;vertical-align:middle;">
                  <span style="display:inline-block;padding:5px 12px;border-radius:999px;background:#1e293b;border:1px solid #334155;color:#86efac;font-size:12px;font-weight:400;">{len(blocks)} Active Rule(s)</span>
                </td>
              </tr>
            </table>
          </td>
        </tr>
        <tr>
          <td style="padding:12px 22px;background:#f8fafc;border-bottom:1px solid #e2e8f0;font-size:12.5px;color:#334155;">
            <span>Sender:</span> {sender_email} ({sender_name}) &nbsp;|&nbsp;
            <span>Recipient:</span> {rcpt_esc} &nbsp;|&nbsp;
            <span>Verified At:</span> {ts_display}
          </td>
        </tr>
        <tr>
          <td style="padding:18px 22px;">{''.join(cards)}</td>
        </tr>
      </table>
    </div>
    """


@notifications_router.post("/api/notifications/test")
async def send_notifications_test_email(payload: TestMailPayload):
    cfg = load_notif_config()
    if not cfg.get("authenticated") or not cfg.get("email") or not cfg.get("password"):
        raise HTTPException(status_code=400, detail="Authenticate and save Gmail sender credentials first.")
    rcpt = (payload.recipient_email or "").strip()
    if not rcpt or "@" not in rcpt:
        raise HTTPException(status_code=400, detail="Enter a valid recipient email address.")

    subs = cfg.get("subscriptions") or []
    sub_id = (payload.sub_id or "").strip()
    if sub_id:
        matched_subs = [s for s in subs if str(s.get("id") or "") == sub_id]
        if not matched_subs:
            raise HTTPException(status_code=404, detail="Selected notification rule was not found.")
        active_subs = [s for s in matched_subs if bool(s.get("enabled", True))]
        if not active_subs:
            raise HTTPException(status_code=400, detail="This notification rule is currently Paused. Enable it first to send a test mail.")
    else:
        rcpt_l = rcpt.lower()
        matched_subs = [s for s in subs if str(s.get("recipient_email") or "").strip().lower() == rcpt_l]
        if not matched_subs:
            raise HTTPException(status_code=404, detail=f"No notification rules configured for {rcpt}.")
        active_subs = [s for s in matched_subs if bool(s.get("enabled", True))]
        if not active_subs:
            raise HTTPException(status_code=400, detail=f"All notification rules for {rcpt} are currently Paused. Enable at least one rule first.")

    catalog = _build_dynamic_notification_catalog()
    active_blocks: List[Dict[str, Any]] = []
    for s in active_subs:
        active_blocks.extend(_summarize_active_sub_for_test(s, catalog))

    if not active_blocks:
        raise HTTPException(status_code=400, detail="Selected active rule(s) have no cloud/service triggers enabled.")

    clouds_list = []
    accounts_list = []
    grouped_details = []
    for b in active_blocks:
        if b["cloud_short"] not in clouds_list:
            clouds_list.append(b["cloud_short"])
        for a in b["accounts"]:
            if a and a not in accounts_list:
                accounts_list.append(a)
        grouped_details.append(
            f"{b['cloud_short']}: {', '.join(g['group_label'] for g in b['selected_groups'])}"
        )

    clouds_label = ", ".join(clouds_list)
    subject = f"[N-Monitor] Active Alert Verification — {clouds_label} ({rcpt})"
    sent_ts = _utc_now_iso()
    html_body = _build_test_email_html(cfg, rcpt, active_blocks, sent_ts)

    text_lines = [
        f"N-Monitor Active Alert Verification",
        f"Sender: {cfg.get('email')} | Recipient: {rcpt} | Verified: {sent_ts}",
    ]
    for b in active_blocks:
        comps = ", ".join(it["label"] for g in b["selected_groups"] for it in g["items"])
        text_lines.append(
            f"[{b['cloud_title']}] Status: ACTIVE | Accounts: {', '.join(b['accounts']) or 'All'} | "
            f"Selected Components: {comps}"
        )
    text_body = "\n".join(text_lines)

    ok, msg = await asyncio.to_thread(_send_email_blocking, cfg, [rcpt], subject, html_body, text_body)
    _append_notif_log({
        "timestamp": _utc_now_iso(),
        "provider": "gmail",
        "sender": cfg.get("email", ""),
        "recipients": [rcpt],
        "clouds": clouds_list,
        "cloud": clouds_label or "-",
        "account_names": accounts_list,
        "account_name": ", ".join(accounts_list) if accounts_list else "-",
        "regions": [],
        "action_badge": "TEST",
        "change_summary": f"Active subscription verification for {clouds_label}",
        "grouped_details": grouped_details,
        "subject": subject,
        "events_count": len(active_blocks),
        "status": "Sent" if ok else "Failed",
        "message": msg,
    })
    if not ok:
        raise HTTPException(status_code=400, detail=msg)
    return {"sent": True, "message": msg, "logs": load_notif_logs()[:40]}
