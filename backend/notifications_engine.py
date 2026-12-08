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

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
NOTIF_CONFIG_FILE = os.path.join(BASE_DIR, "notifications_config.json")
NOTIF_LOG_FILE = os.path.join(BASE_DIR, "notifications_log.json")
NOTIF_COOLDOWN_FILE = os.path.join(BASE_DIR, "notifications_cooldown_cache.json")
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
    "oci_compute": True,
    "oci_instance_changes": True,
    "oci_instance_cpu": True,
    "oci_instance_mem": True,
    "oci_dedicated_host": True,
    "oci_instance_pool": True,
    "oci_custom_image": True,
    "oci_storage": True,
    "oci_block_volume": True,
    "oci_boot_volume": True,
    "oci_volume_group": True,
    "oci_file_storage": True,
    "oci_object_storage": True,
    "oci_lb": True,
    "oci_alb": True,
    "oci_nlb": True,
    "oci_connectivity": True,
    "oci_ipsec": True,
    "oci_cpe": True,
    "oci_drg": True,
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
    os.replace(tmp, path)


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
                            "enabled": bool(s.get("enabled", True)),
                            "created_at": str(s.get("created_at") or ""),
                            "rules": _normalize_rules(s.get("rules")),
                        })
                merged["subscriptions"] = clean_subs
            return merged
        except Exception:
            return json.loads(json.dumps(DEFAULT_NOTIF_CONFIG))


def save_notif_config(cfg: Dict[str, Any]) -> None:
    with _io_lock:
        _atomic_write_json(NOTIF_CONFIG_FILE, cfg)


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
            return loaded
        except Exception:
            return []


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

    if cat.startswith("OCI"):
        if not rules.get("oci_enabled", True):
            return False
        if cat == "OCI Network":
            net_map = {
                "VCN": "oci_vcn",
                "Subnet": "oci_subnet",
                "Route Table": "oci_route_table",
                "Security List": "oci_security_list",
                "NSG": "oci_nsg",
                "Gateway": "oci_gateway",
            }
            sk = net_map.get(rtype)
            return _rule_flag(rules, sk, "oci_networking") if sk else bool(rules.get("oci_networking", True))
        if cat == "OCI Compute":
            if not rules.get("oci_compute", True):
                return False
            if act == "HIGH_CPU":
                return bool(rules.get("oci_instance_cpu", True))
            if act == "HIGH_MEM":
                return bool(rules.get("oci_instance_mem", True))
            comp_map = {
                "Instance": "oci_instance_changes",
                "Dedicated Host": "oci_dedicated_host",
                "Instance Pool": "oci_instance_pool",
                "Autoscaling Config": "oci_instance_pool",
                "Custom Image": "oci_custom_image",
            }
            sk = comp_map.get(rtype)
            return bool(rules.get(sk, True)) if sk else True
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
            if rtype == "Application LB":
                return bool(rules.get("oci_alb", True))
            if rtype == "Network LB":
                return bool(rules.get("oci_nlb", True))
            return True
        if cat == "OCI Connectivity":
            conn_map = {"IPSec": "oci_ipsec", "CPE": "oci_cpe", "DRG": "oci_drg"}
            sk = conn_map.get(rtype)
            return _rule_flag(rules, sk, "oci_connectivity") if sk else bool(rules.get("oci_connectivity", True))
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
            if act == "HIGH_CPU":
                return bool(rules.get("aws_ec2_cpu", True))
            ec2_map = {
                "EC2 Instance": "aws_ec2_changes",
                "Launch Template": "aws_launch_template",
                "Auto Scaling Group": "aws_asg",
                "Dedicated Host": "aws_dedicated_host",
                "Capacity Reservation": "aws_capacity_reservation",
                "Placement Group": "aws_capacity_reservation",
                "AMI": "aws_ami",
            }
            sk = ec2_map.get(rtype)
            return bool(rules.get(sk, True)) if sk else True
        return True

    if cat == "SNMP":
        if not rules.get("snmp_enabled", True):
            return False
        if act == "HIGH_CPU":
            return _rule_flag(rules, "snmp_high_cpu", "snmp_cpu_memory")
        if act == "HIGH_MEM":
            return _rule_flag(rules, "snmp_high_mem", "snmp_cpu_memory")
        if act == "HIGH_SESSION":
            return _rule_flag(rules, "snmp_high_session", "snmp_cpu_memory")
        if act in ("DOWN", "UNREACHABLE"):
            return _rule_flag(rules, "snmp_host_down", "snmp_host_removed_down")
        if act == "RESTARTED" and rtype == "SNMP Host":
            return _rule_flag(rules, "snmp_host_reboot", "snmp_host_removed_down")
        if act in ("REMOVED", "DELETED"):
            return _rule_flag(rules, "snmp_host_removed", "snmp_host_removed_down")
        if rtype == "SNMP Port" or act == "HUNG":
            return _rule_flag(rules, "snmp_port_hung", "snmp_services_ports")
        return _rule_flag(rules, "snmp_service_stopped", "snmp_services_ports")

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


def _action_badge_style(action: str) -> tuple:
    """Return (bg, border, text) colors for an event action pill."""
    act = str(action or "").strip().upper()
    if act in ("CREATED", "RECREATED", "RECOVERED", "ONLINE", "UP", "LIVE"):
        return ("#dcfce7", "#86efac", "#166534")
    if act in ("DELETED", "TERMINATED", "REMOVED", "DOWN", "CRITICAL", "UNREACHABLE", "STOPPED"):
        return ("#fee2e2", "#fca5a5", "#991b1b")
    return ("#fef3c7", "#fcd34d", "#92400e")


def _cloud_badge_style(category: str) -> tuple:
    """Return (bg, border, text) colors for a cloud/source pill."""
    cat = str(category or "").strip().upper()
    if "AWS" in cat:
        return ("#fff7ed", "#fdba74", "#c2410c")
    if "OCI" in cat or "ORACLE" in cat:
        return ("#fef2f2", "#fca5a5", "#b91c1c")
    return ("#eff6ff", "#bfdbfe", "#1d4ed8")


def _lookup_aws_account_label(account_id: str) -> str:
    """Resolve human account label from local aws_accounts.json if present."""
    aid = str(account_id or "").strip()
    if not aid:
        return ""
    cfg_path = os.path.join(BASE_DIR, "aws_accounts.json")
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
    acct_name = str(e.get("account_name") or e.get("tenancy_name") or "").strip()
    scope = str(e.get("scope") or "").strip()
    details_str = str(e.get("details") or "")

    # Strip composite "<12-digit-account>:<region>:<resource_id>" baseline key if present
    parts = rid_raw.split(":", 2)
    if len(parts) == 3 and parts[0].isdigit() and len(parts[0]) == 12:
        acct_id = acct_id or parts[0]
        region = region or parts[1]
        rid_clean = parts[2]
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

    account_display = acct_name
    if acct_id and acct_name and acct_id not in acct_name:
        account_display = f"{acct_name} ({acct_id})"
    elif acct_id and not acct_name:
        account_display = acct_id

    return {
        "resource_id": rid_clean or "-",
        "account_id": acct_id,
        "account_display": account_display,
        "region": region,
        "scope": scope,
    }


def _summarize_impacted_change(act: str, rtype: str, parts: List[str], region: str) -> str:
    """Produce a concise, explicit Impacted Change headline."""
    act_u = str(act or "").upper()
    added = sum(1 for p in parts if p.startswith("+"))
    removed = sum(1 for p in parts if p.startswith("-"))
    if added or removed:
        segs = []
        if added:
            segs.append(f"+{added} Added")
        if removed:
            segs.append(f"-{removed} Removed")
        return f"{rtype} Rules / Entries Impacted ({', '.join(segs)})"
    if act_u in ("CREATED", "RECREATED"):
        return f"New {rtype} Provisioned" + (f" in {region}" if region else "")
    if act_u in ("DELETED", "TERMINATED", "REMOVED"):
        return f"{rtype} Removed / Deleted" + (f" ({act_u})" if act_u == "TERMINATED" else "")
    if act_u in ("HIGH_CPU", "HIGH_MEM", "HIGH_SESSION"):
        return f"{rtype} Resource Threshold Breached ({act_u})"
    if act_u in ("DOWN", "UNREACHABLE", "STOPPED", "HUNG"):
        return f"{rtype} Availability / Service Impacted ({act_u})"
    if parts:
        return f"{rtype} Configuration Updated ({len(parts)} field{'s' if len(parts) != 1 else ''})"
    return f"{rtype} {act_u.title()} Impact"


def _format_details_html(details: Any, act: str = "", rtype: str = "", region: str = "") -> str:
    """Render Impacted Change summary + stacked change items."""
    raw = str(details or "").strip()
    parts = [p.strip() for p in re.split(r"\s*;\s*|\n+", raw) if p.strip()] if raw and raw != "-" else []
    impact_title = _summarize_impacted_change(act, rtype, parts, region)
    impact_banner = (
        f"<div style='margin:0 0 8px 0;padding:6px 10px;border-radius:6px;background:#eff6ff;"
        f"border:1px solid #bfdbfe;color:#1e40af;font-size:12.5px;font-weight:700;'>"
        f"{html.escape(impact_title)}</div>"
    )

    if not parts:
        return impact_banner

    lines = [impact_banner]
    for part in parts:
        esc = html.escape(part)
        if part.startswith("+"):
            lines.append(
                f"<div style='margin:0 0 5px 0;padding:6px 10px;border-radius:6px;"
                f"background:#f0fdf4;border:1px solid #bbf7d0;color:#166534;font-size:12.5px;line-height:1.45;'>{esc}</div>"
            )
        elif part.startswith("-"):
            lines.append(
                f"<div style='margin:0 0 5px 0;padding:6px 10px;border-radius:6px;"
                f"background:#fef2f2;border:1px solid #fecaca;color:#991b1b;font-size:12.5px;line-height:1.45;'>{esc}</div>"
            )
        else:
            lines.append(
                f"<div style='margin:0 0 5px 0;padding:6px 10px;border-radius:6px;"
                f"background:#f8fafc;border:1px solid #e2e8f0;color:#0f172a;font-size:12.5px;line-height:1.45;'>{esc}</div>"
            )
    return "".join(lines)


def _build_event_email_html(
    cfg: Dict[str, Any],
    recipient: str,
    matched: List[Dict[str, Any]],
    sent_ts: str,
) -> str:
    """Build a structured, email-client-safe HTML notification layout."""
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
        scope = resolved["scope"]

        abg, abdr, atxt = _action_badge_style(act)
        cbg, cbdr, ctxt = _cloud_badge_style(cat)
        details_html = _format_details_html(e.get("details"), act=act, rtype=rtype, region=region)

        def _kv_row(label: str, val_html: str, top_border: bool = True) -> str:
            b_css = "border-top:1px solid #f1f5f9;" if top_border else ""
            return (
                f"<tr>"
                f"<td style='padding:8px 12px;width:140px;color:#64748b;font-size:12.5px;font-weight:600;vertical-align:top;{b_css}'>{html.escape(label)}</td>"
                f"<td style='padding:8px 12px;color:#0f172a;font-size:13px;vertical-align:top;{b_css}'>{val_html}</td>"
                f"</tr>"
            )

        acct_row = _kv_row("Account / Tenancy", f"<strong>{html.escape(acct_disp)}</strong>") if acct_disp else ""
        region_row = _kv_row(
            "Region",
            f"<span style='display:inline-block;padding:2px 9px;border-radius:6px;background:#f1f5f9;border:1px solid #cbd5e1;color:#0f172a;font-family:Consolas,monospace;font-size:12.5px;font-weight:600;'>{html.escape(region)}</span>",
        ) if region else ""
        scope_row = _kv_row("VPC / Scope", html.escape(scope)) if scope else ""
        rid_row = _kv_row(
            "Resource ID",
            f"<span style='font-family:Consolas,monospace;font-size:12.5px;color:#1e293b;word-break:break-all;'>{html.escape(rid)}</span>",
        ) if rid and rid != "-" else ""

        cards_html.append(
            f"<table role='presentation' cellpadding='0' cellspacing='0' width='100%' style='border-collapse:separate;border-spacing:0;background:#ffffff;border:1px solid #cbd5e1;border-radius:10px;overflow:hidden;margin-bottom:14px;'>"
            f"  <tr>"
            f"    <td colspan='2' style='padding:11px 14px;background:#f8fafc;border-bottom:1px solid #e2e8f0;'>"
            f"      <table role='presentation' cellpadding='0' cellspacing='0' width='100%'>"
            f"        <tr>"
            f"          <td style='vertical-align:middle;'>"
            f"            <span style='display:inline-block;padding:3px 9px;border-radius:999px;font-size:11px;font-weight:700;letter-spacing:0.3px;background:{abg};border:1px solid {abdr};color:{atxt};margin-right:8px;'>{html.escape(act)}</span>"
            f"            <span style='font-size:14.5px;font-weight:700;color:#0f172a;vertical-align:middle;'>{html.escape(rtype)}: {html.escape(rname)}</span>"
            f"          </td>"
            f"          <td style='text-align:right;vertical-align:middle;white-space:nowrap;'>"
            f"            <span style='display:inline-block;padding:3px 9px;border-radius:999px;font-size:11px;font-weight:600;background:{cbg};border:1px solid {cbdr};color:{ctxt};'>{html.escape(cat)}</span>"
            f"          </td>"
            f"        </tr>"
            f"      </table>"
            f"    </td>"
            f"  </tr>"
            f"  {_kv_row('Summary', f'<strong>{html.escape(summary)}</strong>', top_border=False)}"
            f"  {acct_row}"
            f"  {region_row}"
            f"  {_kv_row('Resource Type', html.escape(rtype))}"
            f"  {_kv_row('Resource Name', f'<strong>{html.escape(rname)}</strong>')}"
            f"  {rid_row}"
            f"  {scope_row}"
            f"  {_kv_row('Impacted Change', details_html)}"
            f"</table>"
        )

    return f"""
    <div style="background:#f1f5f9;padding:20px 12px;font-family:-apple-system,BlinkMacSystemFont,'Segoe UI',Roboto,Arial,sans-serif;color:#0f172a;">
      <table role="presentation" cellpadding="0" cellspacing="0" width="100%" style="max-width:700px;margin:0 auto;background:#ffffff;border:1px solid #cbd5e1;border-radius:12px;overflow:hidden;">
        <tr>
          <td style="background:#0f172a;padding:16px 20px;border-bottom:3px solid #2563eb;">
            <table role="presentation" cellpadding="0" cellspacing="0" width="100%">
              <tr>
                <td>
                  <div style="font-size:11px;text-transform:uppercase;letter-spacing:0.8px;color:#93c5fd;font-weight:700;">N-Monitor Live Monitoring</div>
                  <div style="font-size:18px;font-weight:700;color:#ffffff;margin-top:3px;">Live Change &amp; Alert Notification</div>
                </td>
                <td style="text-align:right;vertical-align:middle;">
                  <span style="display:inline-block;padding:5px 11px;border-radius:999px;background:#1e293b;border:1px solid #334155;color:#e2e8f0;font-size:12px;font-weight:600;">{html.escape(count_label)}</span>
                </td>
              </tr>
            </table>
          </td>
        </tr>
        <tr>
          <td style="padding:14px 20px;background:#f8fafc;border-bottom:1px solid #e2e8f0;">
            <table role="presentation" cellpadding="0" cellspacing="0" width="100%" style="font-size:12.5px;">
              <tr>
                <td style="padding:3px 8px 3px 0;color:#64748b;width:50%;">
                  <strong style="color:#334155;">Sender:</strong> <span style="color:#0f172a;">{sender_email}</span> ({sender_name})
                </td>
                <td style="padding:3px 0;color:#64748b;width:50%;">
                  <strong style="color:#334155;">Recipient:</strong> <span style="color:#0f172a;">{rcpt_esc}</span>
                </td>
              </tr>
              <tr>
                <td style="padding:3px 8px 3px 0;color:#64748b;">
                  <strong style="color:#334155;">Cloud / Source:</strong> <span style="color:#0f172a;">{sources_esc}</span>
                </td>
                <td style="padding:3px 0;color:#64748b;">
                  <strong style="color:#334155;">Detected At:</strong> <span style="color:#0f172a;">{ts_display}</span>
                </td>
              </tr>
            </table>
          </td>
        </tr>
        <tr>
          <td style="padding:16px 20px 6px 20px;">
            {"".join(cards_html)}
          </td>
        </tr>
        <tr>
          <td style="padding:10px 20px 14px 20px;background:#f8fafc;border-top:1px solid #e2e8f0;font-size:11.5px;color:#64748b;text-align:center;">
            Sent by N-Monitor Real-Time Notification Engine · Zero Mock Data
          </td>
        </tr>
      </table>
    </div>
    """


def dispatch_monitoring_events_email(events: List[Dict[str, Any]]) -> None:
    """
    Match monitoring events per recipient subscription rules and dispatch
    tailored email notifications in a background thread.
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
    for sub in subs:
        rcpt = str(sub["recipient_email"]).strip()
        rules = _normalize_rules(sub.get("rules"))
        cd_mins = int(rules.get("cooldown_minutes", 15))
        matched: List[Dict[str, Any]] = []
        for ev in events:
            if not _event_allowed_by_rules(ev, rules):
                continue
            act = str(ev.get("action") or "").upper()
            if act in ("CREATED", "RECREATED", "MODIFIED", "DELETED", "TERMINATED", "REMOVED"):
                matched.append(ev)
            else:
                dkey = f"{rcpt}:{ev.get('category')}:{ev.get('resource_type')}:{ev.get('resource_id')}:{act}"
                if _should_dispatch_with_cooldown(dkey, cd_mins):
                    matched.append(ev)
        if matched:
            deliveries.append((rcpt, matched))

    if not deliveries:
        return

    def _worker() -> None:
        for rcpt, matched in deliveries:
            if len(matched) == 1:
                e0 = matched[0]
                subject = f"[N-Monitor] [{e0.get('category')}] {e0.get('summary')}"
            else:
                cats = sorted({str(e.get("category") or "") for e in matched})
                subject = f"[N-Monitor] {len(matched)} Infrastructure / Monitoring Change(s) ({', '.join(cats)})"

            sent_ts = _utc_now_iso()
            html_body = _build_event_email_html(cfg, rcpt, matched, sent_ts)
            text_lines = []
            for e in matched[:40]:
                res_f = _resolve_event_display_fields(e)
                text_lines.append(
                    f"[{e.get('category')}] {e.get('action')} {e.get('resource_type')} '{e.get('resource_name')}' | "
                    f"Account: {res_f['account_display'] or '-'} | Region: {res_f['region'] or '-'} | "
                    f"Resource ID: {res_f['resource_id']} | Impacted Change: {e.get('details')}"
                )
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
                "subject": subject,
                "events_count": len(matched),
                "status": "Sent" if ok else "Failed",
                "message": msg,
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
    enabled: bool = True
    rules: Dict[str, Any] = {}


class TestMailPayload(BaseModel):
    recipient_email: str


@notifications_router.get("/notifications-ui.js")
def serve_notifications_ui():
    if os.path.exists(FRONTEND_NOTIF_JS):
        return FileResponse(
            FRONTEND_NOTIF_JS,
            media_type="application/javascript",
            headers={"Cache-Control": "no-store, no-cache, must-revalidate"},
        )
    raise HTTPException(status_code=404, detail="Frontend notifications.js not found.")


@notifications_router.get("/api/notifications/config")
def get_notifications_config():
    cfg = load_notif_config()
    return {
        "config": sanitize_notif_config(cfg),
        "logs": load_notif_logs()[:40],
    }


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
    if any(s.get("recipient_email", "").lower() == rcpt.lower() for s in subs):
        raise HTTPException(status_code=400, detail=f"Notification rule for '{rcpt}' already exists. Click Edit to update its alerts.")

    new_sub = {
        "id": str(uuid.uuid4()),
        "recipient_email": rcpt,
        "enabled": bool(payload.enabled),
        "created_at": _utc_now_iso(),
        "rules": _normalize_rules(payload.rules),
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
            if any(o.get("id") != sub_id and o.get("recipient_email", "").lower() == rcpt.lower() for o in subs):
                raise HTTPException(status_code=400, detail=f"Another rule already exists for '{rcpt}'.")
            subs[idx] = {
                "id": sub_id,
                "recipient_email": rcpt,
                "enabled": bool(payload.enabled),
                "created_at": s.get("created_at") or _utc_now_iso(),
                "rules": _normalize_rules(payload.rules),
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


@notifications_router.post("/api/notifications/test")
async def send_notifications_test_email(payload: TestMailPayload):
    cfg = load_notif_config()
    if not cfg.get("authenticated") or not cfg.get("email") or not cfg.get("password"):
        raise HTTPException(status_code=400, detail="Authenticate and save Gmail sender credentials first.")
    rcpt = (payload.recipient_email or "").strip()
    if not rcpt or "@" not in rcpt:
        raise HTTPException(status_code=400, detail="Enter a valid recipient email address.")

    subject = f"[N-Monitor] Test Notification — Gmail Sender ({cfg.get('email')})"
    sent_ts = _utc_now_iso()
    html_body = f"""
    <div style="background:#f1f5f9;padding:20px 12px;font-family:-apple-system,BlinkMacSystemFont,'Segoe UI',Roboto,Arial,sans-serif;color:#0f172a;">
      <table role="presentation" cellpadding="0" cellspacing="0" width="100%" style="max-width:620px;margin:0 auto;background:#ffffff;border:1px solid #cbd5e1;border-radius:12px;overflow:hidden;">
        <tr>
          <td style="background:#0f172a;padding:16px 20px;border-bottom:3px solid #16a34a;">
            <div style="font-size:11px;text-transform:uppercase;letter-spacing:0.8px;color:#86efac;font-weight:700;">N-Monitor Notifications</div>
            <div style="font-size:17px;font-weight:700;color:#ffffff;margin-top:3px;">Gmail Sender Verified Successfully</div>
          </td>
        </tr>
        <tr>
          <td style="padding:18px 20px;">
            <table role="presentation" cellpadding="0" cellspacing="0" width="100%" style="font-size:13px;border:1px solid #e2e8f0;border-radius:8px;overflow:hidden;">
              <tr>
                <td style="padding:9px 12px;width:130px;background:#f8fafc;color:#64748b;font-weight:600;border-bottom:1px solid #e2e8f0;">Sender</td>
                <td style="padding:9px 12px;color:#0f172a;border-bottom:1px solid #e2e8f0;">{html.escape(str(cfg.get('email') or ''))} ({html.escape(str(cfg.get('sender_name') or 'N-Monitor Alerts'))})</td>
              </tr>
              <tr>
                <td style="padding:9px 12px;width:130px;background:#f8fafc;color:#64748b;font-weight:600;border-bottom:1px solid #e2e8f0;">Recipient</td>
                <td style="padding:9px 12px;color:#0f172a;border-bottom:1px solid #e2e8f0;">{html.escape(rcpt)}</td>
              </tr>
              <tr>
                <td style="padding:9px 12px;width:130px;background:#f8fafc;color:#64748b;font-weight:600;">Sent At</td>
                <td style="padding:9px 12px;color:#0f172a;">{html.escape(sent_ts.replace('T', ' ').replace('Z', ' UTC'))}</td>
              </tr>
            </table>
            <p style="margin:14px 0 0 0;font-size:13px;color:#334155;">Your configured OCI, AWS, and SNMP/Host alert subscriptions are ready to deliver structured change notifications.</p>
          </td>
        </tr>
      </table>
    </div>
    """
    text_body = f"N-Monitor Gmail Notification Verified. Sender={cfg.get('email')}, Recipient={rcpt}, Sent={_utc_now_iso()}."

    ok, msg = await asyncio.to_thread(_send_email_blocking, cfg, [rcpt], subject, html_body, text_body)
    _append_notif_log({
        "timestamp": _utc_now_iso(),
        "provider": "gmail",
        "sender": cfg.get("email", ""),
        "recipients": [rcpt],
        "clouds": ["Test Email"],
        "cloud": "Test Email",
        "account_names": [],
        "account_name": "-",
        "regions": [],
        "subject": subject,
        "events_count": 1,
        "status": "Sent" if ok else "Failed",
        "message": msg,
    })
    if not ok:
        raise HTTPException(status_code=400, detail=msg)
    return {"sent": True, "message": msg, "logs": load_notif_logs()[:40]}
