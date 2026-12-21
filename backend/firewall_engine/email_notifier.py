import os
import sys
import html as _html
import json
import time
import smtplib
import ssl
from email.mime.text import MIMEText
from email.mime.multipart import MIMEMultipart
from email.mime.application import MIMEApplication
from email.header import Header
from email.utils import make_msgid, formatdate
from datetime import datetime
from typing import Dict, List, Any, Optional
from .alert_db import (
    should_send_alert_persistent, clear_alert_persistent, clear_alert_prefix_persistent
)

from tenant_context import TenantPath

_FW_DIR = os.path.dirname(os.path.abspath(__file__))
CONFIG_FILE = TenantPath("email_config.json", subdir="firewall_engine", default_dir=_FW_DIR)

DEFAULT_CONFIG: Dict[str, Any] = {
    "enabled": False,
    "smtp_server": "",
    "smtp_port": 587,
    "use_tls": True,
    "use_ssl": False,
    "username": "",
    "password": "",
    "sender_email": "",
    "sender_name": "N-Monitor Firewall Alerts",
    "recipient_emails": [],
    "cooldown_minutes": 60,
    "notify_on_down": True,
    "notify_on_interface_down": True,
    "notify_on_admin_down": True,
    "notify_on_high_resources": True,
    "notify_on_config_change": True,
    "notify_on_threat_hit": True
}

ALERT_STATE_FILE = TenantPath("alert_state.json", subdir="firewall_engine", default_dir=_FW_DIR)

# Persistent alert state: tracks firing state, timestamps, and deduplication
def load_alert_state() -> Dict[str, Any]:
    if os.path.exists(ALERT_STATE_FILE):
        try:
            with open(ALERT_STATE_FILE, "r", encoding="utf-8") as f:
                return json.load(f)
        except Exception:
            pass
    return {}

def save_alert_state(state: Dict[str, Any]):
    try:
        with open(ALERT_STATE_FILE, "w", encoding="utf-8") as f:
            json.dump(state, f, indent=2)
    except Exception as e:
        print(f"[EmailNotifier] Error saving alert state: {e}")

def load_email_config() -> Dict[str, Any]:
    if os.path.exists(CONFIG_FILE):
        try:
            with open(CONFIG_FILE, "r", encoding="utf-8") as f:
                data = json.load(f)
                merged = {**DEFAULT_CONFIG, **data}
                return merged
        except Exception as e:
            print(f"[EmailNotifier] Error loading config: {e}")
    return dict(DEFAULT_CONFIG)

def save_email_config(cfg: Dict[str, Any]) -> bool:
    try:
        current = load_email_config()
        # If password is masked ("********"), keep existing password
        if cfg.get("password") == "********":
            cfg["password"] = current.get("password", "")
        with open(CONFIG_FILE, "w", encoding="utf-8") as f:
            json.dump(cfg, f, indent=2)
        return True
    except Exception as e:
        print(f"[EmailNotifier] Error saving config: {e}")
        return False

def get_masked_config() -> Dict[str, Any]:
    cfg = load_email_config()
    safe = dict(cfg)
    if safe.get("password"):
        safe["password"] = "********"
    return safe

def _send_smtp(cfg: Dict[str, Any], subject: str, html_body: str, text_body: str) -> Dict[str, Any]:
    server = cfg.get("smtp_server", "").strip()
    port = int(cfg.get("smtp_port") or 587)
    sender = cfg.get("sender_email", "").strip() or cfg.get("username", "").strip() or "alerts@firewallmonitor.local"
    sender_name = cfg.get("sender_name", "").strip() or "Firewall Fleet Monitor"
    recipients = [r.strip() for r in cfg.get("recipient_emails", []) if r.strip()]

    # Fallback to sender or username if recipients is empty (helpful during initial test setup)
    if not recipients:
        if "@" in sender and "firewallmonitor.local" not in sender:
            recipients = [sender]
        elif "@" in cfg.get("username", ""):
            recipients = [cfg.get("username", "").strip()]

    if not server:
        return {"success": False, "error": "SMTP server host is not configured. Please select Gmail, Outlook, or enter custom server details."}
    if not recipients:
        return {"success": False, "error": "No recipient email addresses configured. Please specify at least one Alerted Mail ID to receive notifications."}

    msg = MIMEMultipart("alternative")
    msg["Subject"] = Header(subject, "utf-8")
    msg["From"] = f"{sender_name} <{sender}>"
    msg["To"] = ", ".join(recipients)
    msg["Date"] = formatdate(localtime=True)
    msg["Reply-To"] = sender
    msg["X-Mailer"] = "FirewallFleetMonitor/2.0"
    
    # Generate valid Message-ID based on sender domain to avoid spam classification
    sender_domain = sender.split("@")[-1] if "@" in sender else "fleetmonitor.local"
    msg["Message-ID"] = make_msgid(domain=sender_domain)

    msg.attach(MIMEText(text_body, "plain", "utf-8"))
    msg.attach(MIMEText(html_body, "html", "utf-8"))

    username = cfg.get("username", "").strip()
    password = cfg.get("password", "").strip()

    try:
        if cfg.get("use_ssl", False):
            context = ssl.create_default_context()
            with smtplib.SMTP_SSL(server, port, context=context, timeout=12.0) as smtp:
                if username and password:
                    smtp.login(username, password)
                smtp.sendmail(sender, recipients, msg.as_string())
        else:
            with smtplib.SMTP(server, port, timeout=12.0) as smtp:
                if cfg.get("use_tls", True):
                    context = ssl.create_default_context()
                    smtp.starttls(context=context)
                if username and password:
                    smtp.login(username, password)
                smtp.sendmail(sender, recipients, msg.as_string())
        safe_subj = subject.encode('ascii', errors='replace').decode('ascii')
        print(f"[EmailNotifier] Dispatched alert email to {len(recipients)} recipient(s): {', '.join(recipients)} | Subject: {safe_subj}")
        return {"success": True, "message": f"Alert email delivered successfully to {len(recipients)} recipient(s): {', '.join(recipients)}."}
    except smtplib.SMTPAuthenticationError as e:
        server_lower = server.lower()
        if "gmail" in server_lower:
            err_msg = (
                "Gmail Authentication Failed (535): Google requires a 16-character App Password "
                "instead of your primary account password. Visit https://myaccount.google.com/apppasswords "
                "with 2-Step Verification enabled to generate a 16-character App Password for 'Mail'."
            )
        elif "office365" in server_lower or "outlook" in server_lower:
            err_msg = (
                "Microsoft Outlook/Office365 Authentication Failed (535): Ensure SMTP AUTH is enabled for your "
                "account in the Microsoft 365 Admin Center, or generate an App Password in your Microsoft security settings."
            )
        else:
            detail = e.smtp_error.decode("utf-8", errors="ignore") if hasattr(e, "smtp_error") and e.smtp_error else str(e)
            err_msg = f"SMTP Authentication Failed: {detail}. Verify username and password."
        print(f"[EmailNotifier] Auth Error: {err_msg}")
        return {"success": False, "error": err_msg}
    except smtplib.SMTPConnectError as e:
        err_msg = f"Failed to connect to SMTP server {server}:{port}. Verify host name, port, and outbound firewall connectivity."
        print(f"[EmailNotifier] Connect Error: {err_msg}")
        return {"success": False, "error": err_msg}
    except smtplib.SMTPServerDisconnected as e:
        server_lower = server.lower()
        if "gmail" in server_lower:
            err_msg = (
                "Gmail Connection Terminated (535/Closed): Google closed the SMTP session. "
                "Google requires a dedicated 16-character App Password instead of your regular password. "
                "Generate one at https://myaccount.google.com/apppasswords."
            )
        elif "office365" in server_lower or "outlook" in server_lower:
            err_msg = (
                "Microsoft Outlook Connection Terminated: Microsoft closed the session. "
                "Ensure SMTP AUTH is enabled in the Microsoft 365 admin center or generate an App Password."
            )
        else:
            err_msg = f"SMTP Server disconnected unexpectedly ({e}). Verify host, port, and TLS mode."
        print(f"[EmailNotifier] Disconnect Error: {err_msg}")
        return {"success": False, "error": err_msg}
    except Exception as e:
        err_msg = str(e)
        server_lower = server.lower()
        if "unexpectedly closed" in err_msg.lower() and "gmail" in server_lower:
            err_msg = (
                "Gmail Authentication / Connection Closed: Google requires a 16-character App Password "
                "generated at https://myaccount.google.com/apppasswords with 2-Step Verification enabled."
            )
        print(f"[EmailNotifier] SMTP Send Error: {err_msg}")
        return {"success": False, "error": err_msg}

def send_email_with_attachment(
    cfg: Dict[str, Any],
    subject: str,
    html_body: str,
    text_body: str,
    filename: str,
    file_bytes: bytes,
    recipients: Optional[List[str]] = None
) -> Dict[str, Any]:
    server = cfg.get("smtp_server", "").strip()
    port = int(cfg.get("smtp_port") or 587)
    sender = cfg.get("sender_email", "").strip() or cfg.get("username", "").strip() or "alerts@firewallmonitor.local"
    sender_name = cfg.get("sender_name", "").strip() or "Firewall Fleet Monitor"
    
    if recipients is None:
        recipients = [r.strip() for r in cfg.get("recipient_emails", []) if r.strip()]

    # Fallback to sender or username if recipients is empty
    if not recipients:
        if "@" in sender and "firewallmonitor.local" not in sender:
            recipients = [sender]
        elif "@" in cfg.get("username", ""):
            recipients = [cfg.get("username", "").strip()]

    if not server:
        return {"success": False, "error": "SMTP server host is not configured. Please configure email settings in Settings -> Notifications & Alerts."}
    if not recipients:
        return {"success": False, "error": "No recipient email addresses configured. Please specify at least one recipient email."}

    msg = MIMEMultipart("mixed")
    msg["Subject"] = Header(subject, "utf-8")
    msg["From"] = f"{sender_name} <{sender}>"
    msg["To"] = ", ".join(recipients)
    msg["Date"] = formatdate(localtime=True)
    msg["Reply-To"] = sender
    msg["X-Mailer"] = "FirewallFleetMonitor/2.0"
    
    sender_domain = sender.split("@")[-1] if "@" in sender else "fleetmonitor.local"
    msg["Message-ID"] = make_msgid(domain=sender_domain)

    # Alternative part for text & html
    alt_part = MIMEMultipart("alternative")
    alt_part.attach(MIMEText(text_body, "plain", "utf-8"))
    alt_part.attach(MIMEText(html_body, "html", "utf-8"))
    msg.attach(alt_part)

    # Attachment part
    att = MIMEApplication(file_bytes, _subtype="vnd.openxmlformats-officedocument.spreadsheetml.sheet")
    att.add_header("Content-Disposition", "attachment", filename=filename)
    msg.attach(att)

    username = cfg.get("username", "").strip()
    password = cfg.get("password", "").strip()

    try:
        if cfg.get("use_ssl", False):
            context = ssl.create_default_context()
            with smtplib.SMTP_SSL(server, port, context=context, timeout=15.0) as smtp:
                if username and password:
                    smtp.login(username, password)
                smtp.sendmail(sender, recipients, msg.as_string())
        else:
            with smtplib.SMTP(server, port, timeout=15.0) as smtp:
                if cfg.get("use_tls", True):
                    context = ssl.create_default_context()
                    smtp.starttls(context=context)
                if username and password:
                    smtp.login(username, password)
                smtp.sendmail(sender, recipients, msg.as_string())
        safe_subj = subject.encode('ascii', errors='replace').decode('ascii')
        print(f"[EmailNotifier] Dispatched attachment email '{filename}' to {len(recipients)} recipient(s): {', '.join(recipients)} | Subject: {safe_subj}")
        return {"success": True, "message": f"Daily checklist report sent to {len(recipients)} recipient(s): {', '.join(recipients)} with attachment {filename}."}
    except smtplib.SMTPAuthenticationError as e:
        server_lower = server.lower()
        if "gmail" in server_lower:
            err_msg = (
                "Gmail Authentication Failed (535): Google requires a 16-character App Password. "
                "Visit https://myaccount.google.com/apppasswords to generate one."
            )
        else:
            detail = e.smtp_error.decode("utf-8", errors="ignore") if hasattr(e, "smtp_error") and e.smtp_error else str(e)
            err_msg = f"SMTP Authentication Failed: {detail}."
        print(f"[EmailNotifier] Auth Error: {err_msg}")
        return {"success": False, "error": err_msg}
    except Exception as e:
        err_msg = str(e)
        print(f"[EmailNotifier] Send Error: {err_msg}")
        return {"success": False, "error": err_msg}

def build_alert_html(
    severity: str, # "CRITICAL", "WARNING", "SECURITY ALERT", "NOTICE"
    title: str,
    firewall_name: str,
    firewall_ip: str,
    incident_time: str,
    details: Dict[str, str],
    action_notes: Optional[str] = None,
    sender_label: str = "N-Monitor Firewall Alerts",
    recipient_label: str = "Subscribed Recipients",
) -> str:
    sev_u = str(severity or "NOTICE").upper()
    if "SECURITY" in sev_u or "CRITICAL" in sev_u or "DOWN" in sev_u:
        abg, abdr, atxt = ("#fee2e2", "#fca5a5", "#991b1b")
        banner_accent = "#dc2626"
    elif "WARNING" in sev_u:
        abg, abdr, atxt = ("#fef3c7", "#fcd34d", "#92400e")
        banner_accent = "#d97706"
    elif "ADDED" in sev_u or "CREATED" in sev_u or "RECOVERED" in sev_u:
        abg, abdr, atxt = ("#dcfce7", "#86efac", "#166534")
        banner_accent = "#16a34a"
    else:
        abg, abdr, atxt = ("#eff6ff", "#bfdbfe", "#1d4ed8")
        banner_accent = "#2563eb"

    meta_items = []
    for idx, (k, v) in enumerate(details.items()):
        k_esc = _html.escape(str(k))
        v_str = str(v if v is not None else "-")
        v_esc = _html.escape(v_str)
        if any(tok in str(k).lower() for tok in ("ip", "id", "endpoint", "target", "flow")):
            val_html = f"<span style='font-family:Consolas,monospace;font-size:12.5px;color:#0f172a;font-weight:600;word-break:break-all;'>{v_esc}</span>"
        elif any(tok in str(k).lower() for tok in ("location", "site", "region")):
            val_html = f"<span style='display:inline-block;padding:2px 9px;border-radius:6px;background:#f1f5f9;border:1px solid #cbd5e1;color:#0f172a;font-family:Consolas,monospace;font-size:12.5px;font-weight:600;'>{v_esc}</span>"
        else:
            val_html = f"<strong>{v_esc}</strong>" if idx == 0 else v_esc
        meta_items.append((k_esc, val_html))

    rows_html = ""
    for i in range(0, len(meta_items), 2):
        k1, v1 = meta_items[i]
        top_b = "border-top:1px solid #f1f5f9;" if i > 0 else ""
        c1 = (
            f"<td width='50%' style='padding:9px 14px;vertical-align:top;{top_b}'>"
            f"  <div style='font-size:11.5px;font-weight:600;color:#64748b;margin-bottom:3px;'>{k1}</div>"
            f"  <div style='font-size:13px;color:#0f172a;'>{v1}</div>"
            f"</td>"
        )
        if i + 1 < len(meta_items):
            k2, v2 = meta_items[i + 1]
            c2 = (
                f"<td width='50%' style='padding:9px 14px;border-left:1px solid #f1f5f9;vertical-align:top;{top_b}'>"
                f"  <div style='font-size:11.5px;font-weight:600;color:#64748b;margin-bottom:3px;'>{k2}</div>"
                f"  <div style='font-size:13px;color:#0f172a;'>{v2}</div>"
                f"</td>"
            )
        else:
            c2 = f"<td width='50%' style='padding:9px 14px;border-left:1px solid #f1f5f9;{top_b}'></td>"
        rows_html += f"<tr>{c1}{c2}</tr>"

    impact_parts = [p.strip() for p in str(action_notes or "").splitlines() if p.strip()]
    impact_boxes = [
        f"<div style='margin:0 0 8px 0;padding:7px 12px;border-radius:6px;background:#eff6ff;border:1px solid #bfdbfe;color:#1e40af;font-size:13px;font-weight:700;'>{_html.escape(title)}</div>"
    ]
    for pt in impact_parts:
        pt_esc = _html.escape(pt)
        if pt.startswith("+") or "onboarded" in pt.lower():
            bg, bdr, col = ("#f0fdf4", "#bbf7d0", "#166534")
        elif pt.startswith("-") or any(w in sev_u for w in ("CRITICAL", "SECURITY", "DOWN")):
            bg, bdr, col = ("#fef2f2", "#fecaca", "#991b1b")
        else:
            bg, bdr, col = ("#f8fafc", "#e2e8f0", "#0f172a")
        impact_boxes.append(
            f"<div style='margin:0 0 5px 0;padding:7px 12px;border-radius:6px;background:{bg};border:1px solid {bdr};color:{col};font-size:12.5px;line-height:1.5;word-break:break-word;'>{pt_esc}</div>"
        )
    impact_row = (
        f"<tr>"
        f"<td colspan='2' style='padding:10px 14px 12px 14px;color:#0f172a;font-size:13px;vertical-align:top;border-top:1px solid #f1f5f9;'>"
        f"  <div style='font-size:11.5px;font-weight:600;color:#64748b;margin-bottom:6px;'>Impacted Change</div>"
        f"  {''.join(impact_boxes)}"
        f"</td>"
        f"</tr>"
    )

    fw_esc = _html.escape(str(firewall_name or "Firewall"))
    ip_esc = _html.escape(str(firewall_ip or "-"))
    sev_esc = _html.escape(sev_u)
    title_esc = _html.escape(str(title or "Firewall Alert"))
    ts_esc = _html.escape(str(incident_time or ""))

    return f"""
    <div style="background:#f1f5f9;padding:12px;font-family:-apple-system,BlinkMacSystemFont,'Segoe UI',Roboto,Arial,sans-serif;color:#0f172a;">
      <table role="presentation" cellpadding="0" cellspacing="0" width="100%" style="max-width:1160px;margin:0 auto;background:#ffffff;border:1px solid #cbd5e1;border-radius:12px;overflow:hidden;">
        <tr>
          <td style="background:#0f172a;padding:16px 22px;border-bottom:3px solid {banner_accent};">
            <table role="presentation" cellpadding="0" cellspacing="0" width="100%">
              <tr>
                <td>
                  <div style="font-size:11px;text-transform:uppercase;letter-spacing:0.8px;color:#93c5fd;font-weight:700;">N-Monitor Live Monitoring</div>
                  <div style="font-size:18px;font-weight:700;color:#ffffff;margin-top:3px;">Live Change &amp; Alert Notification</div>
                </td>
                <td style="text-align:right;vertical-align:middle;">
                  <span style="display:inline-block;padding:5px 12px;border-radius:999px;background:#1e293b;border:1px solid #334155;color:#e2e8f0;font-size:12px;font-weight:600;">{sev_esc}</span>
                </td>
              </tr>
            </table>
          </td>
        </tr>
        <tr>
          <td style="padding:12px 22px;background:#f8fafc;border-bottom:1px solid #e2e8f0;">
            <table role="presentation" cellpadding="0" cellspacing="0" width="100%" style="font-size:12.5px;">
              <tr>
                <td style="padding:3px 12px 3px 0;color:#64748b;width:28%;"><strong style="color:#334155;">Sender:</strong> <span style="color:#0f172a;">{_html.escape(sender_label)}</span></td>
                <td style="padding:3px 12px 3px 0;color:#64748b;width:26%;"><strong style="color:#334155;">Recipient:</strong> <span style="color:#0f172a;">{_html.escape(recipient_label)}</span></td>
                <td style="padding:3px 12px 3px 0;color:#64748b;width:23%;"><strong style="color:#334155;">Cloud / Source:</strong> <span style="color:#0f172a;">Firewalls</span></td>
                <td style="padding:3px 0;color:#64748b;width:23%;text-align:right;"><strong style="color:#334155;">Detected At:</strong> <span style="color:#0f172a;">{ts_esc}</span></td>
              </tr>
            </table>
          </td>
        </tr>
        <tr>
          <td style="padding:18px 22px 6px 22px;">
            <table role="presentation" cellpadding="0" cellspacing="0" width="100%" style="border-collapse:separate;border-spacing:0;background:#ffffff;border:1px solid #cbd5e1;border-radius:10px;overflow:hidden;margin-bottom:16px;">
              <tr>
                <td colspan="2" style="padding:12px 16px;background:#f8fafc;border-bottom:1px solid #e2e8f0;">
                  <table role="presentation" cellpadding="0" cellspacing="0" width="100%">
                    <tr>
                      <td style="vertical-align:middle;">
                        <span style="display:inline-block;padding:3px 10px;border-radius:999px;font-size:11px;font-weight:700;letter-spacing:0.3px;background:{abg};border:1px solid {abdr};color:{atxt};margin-right:8px;">{sev_esc}</span>
                        <span style="font-size:15px;font-weight:700;color:#0f172a;vertical-align:middle;">{title_esc}: {fw_esc} ({ip_esc})</span>
                      </td>
                      <td style="text-align:right;vertical-align:middle;white-space:nowrap;">
                        <span style="display:inline-block;padding:3px 10px;border-radius:999px;font-size:11px;font-weight:600;background:#fff1f2;border:1px solid #fda4af;color:#be123f;">Firewalls</span>
                      </td>
                    </tr>
                  </table>
                </td>
              </tr>
              {rows_html}
              {impact_row}
            </table>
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


def _vendor_display_name(vendor: str) -> str:
    v = str(vendor or "fortinet").strip().lower()
    if v == "paloalto":
        return "Palo Alto Networks (PAN-OS)"
    if v == "checkpoint":
        return "Check Point Quantum (Gaia)"
    return "Fortinet FortiGate (FortiOS)"


def _emit_global_firewall_event(
    *,
    resource_type: str,
    resource_id: str,
    resource_name: str,
    action: str,
    severity: str,
    summary: str,
    details: str,
    vendor: str = "fortinet",
    location: str = "",
    host: str = "",
    scope: str = "",
) -> None:
    """Record a Firewall event in monitoring_store and dispatch via Settings -> Notifications (Gmail)."""
    try:
        backend_root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
        if backend_root not in sys.path:
            sys.path.insert(0, backend_root)
        from monitoring_store import record_monitoring_event

        vendor_disp = _vendor_display_name(vendor)
        loc_clean = str(location or "").strip() or "-"
        record_monitoring_event(
            category="Firewalls",
            resource_type=resource_type,
            resource_id=resource_id,
            resource_name=resource_name,
            action=action,
            severity=severity,
            summary=summary,
            details=details,
            source="firewall_monitor",
            meta={
                "account_name": vendor_disp,
                "region": loc_clean,
                "host": str(host or "").strip(),
                "os_name": vendor_disp,
                "scope": str(scope or "").strip(),
                "raw_resource_id": resource_id,
            },
        )
    except Exception as e:
        print(f"[EmailNotifier] Global notification dispatch error: {e}")

def should_send_alert(alert_key: str, cooldown_minutes: int = 60, alert_type: str = "general", fw_id: str = "", target: str = "") -> tuple:
    """
    Evaluates whether an alert email should be dispatched.
    Persisted in SQLite database to survive Ctrl+C, restarts, and reloads.
    
    Returns: (should_send: bool, send_count: int, elapsed_seconds: float)
    """
    return should_send_alert_persistent(alert_key, alert_type, fw_id, target, cooldown_minutes)

def clear_alert_state(alert_key: str):
    """Clears an alert state when the condition has recovered (e.g. interface UP, FW reachable)."""
    clear_alert_persistent(alert_key)
    print(f"[EmailNotifier] Cleared resolved alert state for {alert_key}")

def clear_alert_prefix(prefix: str):
    """Clears all alert states starting with prefix from persistent database."""
    clear_alert_prefix_persistent(prefix)
    print(f"[EmailNotifier] Cleared alert states for prefix {prefix}")

def reset_alert_cooldown(alert_key: str):
    clear_alert_state(alert_key)

# High-level Alert Triggers called by the polling & event loop

def notify_firewall_unreachable(fw_id: str, fw_name: str, host: str, error_msg: str, down_since_iso: str, vendor: str = "fortinet", location: str = ""):
    _emit_global_firewall_event(
        resource_type="Firewall Appliance",
        resource_id=fw_id,
        resource_name=fw_name,
        action="DOWN",
        severity="critical",
        summary=f"Firewall '{fw_name}' ({host}) is DOWN / UNREACHABLE",
        details=f"- Appliance Status: DOWN / UNREACHABLE since {down_since_iso}; Diagnostic: {error_msg or 'HTTPS Connection Timed Out'}",
        vendor=vendor,
        location=location,
        host=host,
    )
    cfg = load_email_config()
    if not cfg.get("enabled") or not cfg.get("notify_on_down", True):
        return
    cooldown_min = cfg.get("cooldown_minutes", 60)
    alert_key = f"fw_down:{fw_id}"
    should_send, send_count, elapsed = should_send_alert(alert_key, cooldown_min, alert_type="fw_down", fw_id=fw_id, target=host)
    if not should_send:
        mins_left = int(max(1, (cooldown_min * 60 - elapsed) / 60))
        print(f"[EmailNotifier] Suppressed duplicate unreachable alert for {fw_name} ({alert_key}). Active & suppressed. Next repeat in {mins_left}m.")
        return

    is_repeat = (send_count > 1)
    prefix_tag = f"[CRITICAL REMINDER - ACTIVE {int(elapsed/60)}m]" if is_repeat else "[CRITICAL ALERT]"
    subject = f"{prefix_tag} Firewall Unreachable: {fw_name} ({host})"
    if is_repeat:
        subject += f" (Repeat #{send_count})"

    details = {
        "Firewall Hostname": fw_name,
        "Public / Host IP": host,
        "Status": "DOWN / UNREACHABLE",
        "Offline Since": down_since_iso,
        "Diagnostic": error_msg or "Port 443 HTTPS Connection Timed Out",
        "Alert Delivery": f"Repeat Alert #{send_count} (Suppressed duplicates during {cooldown_min}m cooldown)" if is_repeat else f"Initial Alert (Subsequent duplicates suppressed for {cooldown_min}m)"
    }
    notes = error_msg
    if is_repeat:
        notes += f"\n\nPersistent Alert Reminder: This firewall remains unreachable after {int(elapsed/60)} minutes. Duplicate alerts were suppressed during the {cooldown_min}-minute cooldown window."
    html = build_alert_html("CRITICAL", "Firewall Appliance Unreachable" + (f" (Reminder #{send_count})" if is_repeat else ""), fw_name, host, down_since_iso, details, notes)
    text = f"CRITICAL: Firewall {fw_name} ({host}) is UNREACHABLE.\nOffline Since: {down_since_iso}\nDiagnostic: {error_msg}\nAlert #{send_count}"
    _send_smtp(cfg, subject, html, text)

def notify_interface_down(fw_id: str, fw_name: str, host: str, if_name: str, if_type: str, ip: str, incident_time_iso: str, vendor: str = "fortinet", location: str = ""):
    _emit_global_firewall_event(
        resource_type="Firewall Interface",
        resource_id=f"{fw_id}:{if_name}",
        resource_name=f"{fw_name} · {if_name}",
        action="IF_DOWN",
        severity="critical",
        summary=f"Interface '{if_name}' DOWN on firewall '{fw_name}' ({ip})",
        details=f"- Carrier Link Loss on interface {if_name} ({if_type}); Assigned IP/Subnet: {ip}; Detected At: {incident_time_iso}",
        vendor=vendor,
        location=location,
        host=host,
        scope=f"{if_name} ({ip})",
    )
    cfg = load_email_config()
    if not cfg.get("enabled") or not cfg.get("notify_on_interface_down", True):
        return
    cooldown_min = cfg.get("cooldown_minutes", 60)
    alert_key = f"if_down:{fw_id}:{if_name}"
    should_send, send_count, elapsed = should_send_alert(alert_key, cooldown_min, alert_type="if_down", fw_id=fw_id, target=if_name)
    if not should_send:
        mins_left = int(max(1, (cooldown_min * 60 - elapsed) / 60))
        print(f"[EmailNotifier] Suppressed duplicate interface down alert for {fw_name} -> {if_name}. Next repeat in {mins_left}m.")
        return

    is_repeat = (send_count > 1)
    prefix_tag = f"[CRITICAL REMINDER - ACTIVE {int(elapsed/60)}m]" if is_repeat else "[CRITICAL ALERT]"
    subject = f"{prefix_tag} Interface Carrier Loss: {fw_name} -> {if_name} DOWN"
    if is_repeat:
        subject += f" (Repeat #{send_count})"

    details = {
        "Firewall Hostname": fw_name,
        "Public IP": host,
        "Interface Name": if_name,
        "Interface Type": if_type,
        "Assigned IP/Subnet": ip,
        "Carrier Status": "DOWN (Link Loss / Physical Carrier Drop)",
        "Incident Detected": incident_time_iso,
        "Alert Delivery": f"Repeat Alert #{send_count} (Suppressed duplicates during {cooldown_min}m cooldown)" if is_repeat else f"Initial Alert (Subsequent duplicates suppressed for {cooldown_min}m)"
    }
    notes = f"Physical link or virtual carrier signal dropped on {if_name} ({ip}). Traffic forwarding interrupted."
    if is_repeat:
        notes += f"\n\nPersistent Alert Reminder: Interface {if_name} remains DOWN after {int(elapsed/60)} minutes. Duplicates were suppressed during the {cooldown_min}-minute cooldown window."
    html = build_alert_html("CRITICAL", f"Interface Link Loss: {if_name}" + (f" (Reminder #{send_count})" if is_repeat else ""), fw_name, host, incident_time_iso, details, notes)
    text = f"CRITICAL: Interface {if_name} ({ip}) on {fw_name} is DOWN.\nDetected At: {incident_time_iso}\nAlert #{send_count}"
    _send_smtp(cfg, subject, html, text)

def notify_interface_admin_down(fw_id: str, fw_name: str, host: str, if_name: str, if_type: str, ip: str, incident_time_iso: str, vendor: str = "fortinet", location: str = ""):
    _emit_global_firewall_event(
        resource_type="Firewall Interface",
        resource_id=f"{fw_id}:{if_name}",
        resource_name=f"{fw_name} · {if_name}",
        action="ADMIN_DOWN",
        severity="warning",
        summary=f"Interface '{if_name}' administratively disabled on '{fw_name}'",
        details=f"Interface {if_name} ({if_type}, IP: {ip}) is in ADMIN DOWN state; Logged Time: {incident_time_iso}",
        vendor=vendor,
        location=location,
        host=host,
        scope=f"{if_name} ({ip})",
    )
    cfg = load_email_config()
    if not cfg.get("enabled") or not cfg.get("notify_on_admin_down", True):
        return
    cooldown_min = cfg.get("cooldown_minutes", 60)
    alert_key = f"if_admin_down:{fw_id}:{if_name}"
    should_send, send_count, elapsed = should_send_alert(alert_key, cooldown_min, alert_type="if_admin_down", fw_id=fw_id, target=if_name)
    if not should_send:
        mins_left = int(max(1, (cooldown_min * 60 - elapsed) / 60))
        print(f"[EmailNotifier] Suppressed duplicate admin down alert for {fw_name} -> {if_name}. Next repeat in {mins_left}m.")
        return

    is_repeat = (send_count > 1)
    prefix_tag = f"[NOTICE REMINDER - ACTIVE {int(elapsed/60)}m]" if is_repeat else "[NOTICE]"
    subject = f"{prefix_tag} Interface Administratively Disabled: {fw_name} -> {if_name}"
    if is_repeat:
        subject += f" (Repeat #{send_count})"

    details = {
        "Firewall Hostname": fw_name,
        "Public IP": host,
        "Interface Name": if_name,
        "Interface Type": if_type,
        "Assigned IP/Subnet": ip,
        "Administrative State": "DISABLED (Admin Shutdown)",
        "Logged Time": incident_time_iso,
        "Alert Delivery": f"Repeat Alert #{send_count} (Suppressed duplicates during {cooldown_min}m cooldown)" if is_repeat else f"Initial Alert (Subsequent duplicates suppressed for {cooldown_min}m)"
    }
    notes = f"Interface {if_name} was administratively disabled (status set to down) for maintenance or decommission."
    html = build_alert_html("NOTICE", f"Interface Admin Disabled: {if_name}" + (f" (Reminder #{send_count})" if is_repeat else ""), fw_name, host, incident_time_iso, details, notes)
    text = f"NOTICE: Interface {if_name} on {fw_name} was administratively disabled at {incident_time_iso}.\nAlert #{send_count}"
    _send_smtp(cfg, subject, html, text)

def notify_high_resources(fw_id: str, fw_name: str, host: str, cpu: float, memory: float, sessions: str, severity: str, incident_time_iso: str, vendor: str = "fortinet", location: str = ""):
    act_kind = "HIGH_CPU" if float(cpu or 0) >= float(memory or 0) else "HIGH_MEM"
    _emit_global_firewall_event(
        resource_type="Firewall Appliance",
        resource_id=f"{fw_id}:{act_kind}",
        resource_name=fw_name,
        action=act_kind,
        severity=severity.lower(),
        summary=f"{severity}: High Resource Load on '{fw_name}' (CPU {cpu}%, RAM {memory}%)",
        details=f"- {severity} Resource Threshold Exceeded; CPU: {cpu}% (Warn >=66%, Crit >=76%); Memory: {memory}% (Warn >=66%, Crit >=76%); Active Sessions: {sessions}; Time: {incident_time_iso}",
        vendor=vendor,
        location=location,
        host=host,
    )
    cfg = load_email_config()
    if not cfg.get("enabled") or not cfg.get("notify_on_high_resources", True):
        return
    cooldown_min = cfg.get("cooldown_minutes", 60)
    alert_key = f"high_res:{fw_id}:{severity}"
    should_send, send_count, elapsed = should_send_alert(alert_key, cooldown_min, alert_type="high_res", fw_id=fw_id, target=severity)
    if not should_send:
        mins_left = int(max(1, (cooldown_min * 60 - elapsed) / 60))
        print(f"[EmailNotifier] Suppressed duplicate high resource ({severity}) alert for {fw_name}. Next repeat in {mins_left}m.")
        return

    is_repeat = (send_count > 1)
    prefix_tag = f"[{severity} REMINDER - ACTIVE {int(elapsed/60)}m]" if is_repeat else f"[{severity} ALERT]"
    subject = f"{prefix_tag} High Resource Load: {fw_name} (CPU: {cpu}%, RAM: {memory}%)"
    if is_repeat:
        subject += f" (Repeat #{send_count})"

    details = {
        "Firewall Hostname": fw_name,
        "Public IP": host,
        "Severity Level": severity,
        "CPU Utilization": f"{cpu}% (Warning ≥66%, Critical ≥76%)",
        "Memory Utilization": f"{memory}% (Warning ≥66%, Critical ≥76%)",
        "Active Sessions": sessions,
        "Timestamp": incident_time_iso,
        "Alert Delivery": f"Repeat Alert #{send_count} (Suppressed duplicates during {cooldown_min}m cooldown)" if is_repeat else f"Initial Alert (Subsequent duplicates suppressed for {cooldown_min}m)"
    }
    notes = f"System utilization on {fw_name} exceeded operating threshold. Current CPU: {cpu}%, Memory: {memory}%, Sessions: {sessions}."
    html = build_alert_html(severity, f"High Resource Load ({severity})" + (f" (Reminder #{send_count})" if is_repeat else ""), fw_name, host, incident_time_iso, details, notes)
    text = f"{severity}: High Resource Load on {fw_name} ({host}). CPU: {cpu}%, Memory: {memory}%, Sessions: {sessions} at {incident_time_iso}\nAlert #{send_count}"
    _send_smtp(cfg, subject, html, text)

def notify_threat_intercept(fw_id: str, fw_name: str, host: str, threat: Dict[str, Any], incident_time_iso: str, vendor: str = "fortinet", location: str = ""):
    target = threat.get("exact_ip") or threat.get("matched_value") or threat.get("matched_indicator", "")
    src = threat.get("src_ip", "Internal Client")
    dst = threat.get("dst_ip", target)
    src_p = threat.get("src_port")
    dst_p = threat.get("dst_port")
    src_endpoint = f"{src}:{src_p}" if src_p and int(src_p) > 0 else src
    dst_endpoint = f"{dst}:{dst_p}" if dst_p and int(dst_p) > 0 else dst
    traffic_flow_str = f"{src_endpoint} -> {dst_endpoint}"
    protocol_str = threat.get("protocol") or threat.get("service") or "TCP"
    status_str = threat.get("status") or (threat.get("action", "intercepted").upper())
    policy_id = str(threat.get("policy_id", "0"))
    feeds = ", ".join(threat.get("feed_sources", ["Threat Intelligence Blocklist"]))
    log_time_display = threat.get("log_time") or threat.get("time_str") or incident_time_iso
    src_intf = threat.get("src_intf", "")
    dst_intf = threat.get("dst_intf", "")
    intf_flow = f"{src_intf} -> {dst_intf}".strip(" -> ") if (src_intf or dst_intf) else "Default Gateway / Interface"

    _emit_global_firewall_event(
        resource_type="Threat Intercept",
        resource_id=f"{fw_id}:{target or 'indicator'}",
        resource_name=fw_name,
        action="THREAT_HIT",
        severity="critical",
        summary=f"Threat Intercept on '{fw_name}': {target} ({protocol_str} · {status_str})",
        details=(
            f"- Threat Indicator Matched: {target} (Feed: {feeds}); "
            f"Traffic Flow: {traffic_flow_str} [{protocol_str}]; "
            f"Disposition: {status_str} (Policy ID: {policy_id}); "
            f"Interfaces: {intf_flow}; "
            f"Event Time: {log_time_display}"
        ),
        vendor=vendor,
        location=location,
        host=host,
        scope=intf_flow,
    )

    cfg = load_email_config()
    if not cfg.get("enabled") or not cfg.get("notify_on_threat_hit", True):
        return
    cooldown_min = cfg.get("cooldown_minutes", 60)
    alert_key = f"threat_hit:{fw_id}:{target}"
    should_send, send_count, elapsed = should_send_alert(alert_key, cooldown_min, alert_type="threat_hit", fw_id=fw_id, target=target)
    if not should_send:
        mins_left = int(max(1, (cooldown_min * 60 - elapsed) / 60))
        print(f"[EmailNotifier] Suppressed duplicate threat intercept alert for {target} on {fw_name}. Next repeat in {mins_left}m.")
        return

    is_repeat = (send_count > 1)
    prefix_tag = f"[SECURITY REMINDER - ACTIVE {int(elapsed/60)}m]" if is_repeat else "[SECURITY ALERT]"
    subject = f"{prefix_tag} Malicious Threat Intercept: {target} on {fw_name} ({protocol_str})"
    if is_repeat:
        subject += f" (Repeat #{send_count})"

    details = {
        "Firewall Hostname": fw_name,
        "Public Host IP": host,
        "Blocked Target Indicator": target,
        "Monitored Activity": f"{protocol_str} traffic flow to blocked threat target",
        "Source Endpoint (Initiator)": src_endpoint,
        "Destination Endpoint (Target)": dst_endpoint,
        "Protocol & Service": protocol_str,
        "Security Action / Status": status_str,
        "Security Policy ID": policy_id,
        "Interface Routing": intf_flow,
        "Threat Intelligence Feed": feeds,
        "Packet Event Time": log_time_display,
        "Alert Delivery Status": f"Repeat Alert #{send_count} (Suppressed duplicates during {cooldown_min}m cooldown)" if is_repeat else f"Live Monitored Alert (Subsequent duplicates of {target} suppressed for {cooldown_min}m)"
    }
    notes = f"Real-time packet inspection on {fw_name} detected active connection matching threat feed '{feeds}'.\nFlow: {traffic_flow_str} [{protocol_str}] - Policy ID: {policy_id} - Disposition: {status_str}."
    html = build_alert_html("SECURITY ALERT", f"Threat Intercept: {target}" + (f" (Reminder #{send_count})" if is_repeat else ""), fw_name, host, log_time_display, details, notes)
    text = f"SECURITY ALERT: Threat Intercept on {fw_name} ({host})\nTarget: {target}\nFlow: {traffic_flow_str}\nProtocol: {protocol_str}\nStatus: {status_str}\nPolicy: {policy_id}\nFeed: {feeds}\nTime: {log_time_display}\nAlert #{send_count}"
    _send_smtp(cfg, subject, html, text)

def notify_untrusted_admin_access(fw_id: str, fw_name: str, host: str, event_data: Dict[str, Any], incident_time_iso: str, vendor: str = "fortinet", location: str = ""):
    src_ip = event_data.get("src_ip", "Unknown")
    user = event_data.get("user", "Unknown")
    proto = event_data.get("protocol", "HTTPS/SSH")
    violation = event_data.get("message", "Untrusted admin access detected")
    _emit_global_firewall_event(
        resource_type="Security Audit Flag",
        resource_id=f"{fw_id}:{src_ip}:{user}",
        resource_name=fw_name,
        action="SECURITY_FLAG",
        severity="critical",
        summary=f"Security Audit Flag on '{fw_name}': {user} from {src_ip} ({proto})",
        details=f"- {violation}; Source IP: {src_ip}; Attempted User: {user}; Service: {proto}; Detected Time: {incident_time_iso}",
        vendor=vendor,
        location=location,
        host=host,
    )

    cfg = load_email_config()
    if not cfg.get("enabled"):
        return
    cooldown_min = cfg.get("cooldown_minutes", 60)
    alert_key = f"untrusted_admin:{fw_id}:{src_ip}:{user}"
    should_send, send_count, elapsed = should_send_alert(alert_key, cooldown_min, alert_type="untrusted_admin", fw_id=fw_id, target=src_ip)
    if not should_send:
        return

    is_repeat = (send_count > 1)
    prefix_tag = f"[SECURITY REMINDER - ACTIVE {int(elapsed/60)}m]" if is_repeat else "[ADMIN SECURITY VIOLATION]"
    subject = f"{prefix_tag} Untrusted Admin Access on {fw_name} ({src_ip} / {user})"
    if is_repeat:
        subject += f" (Repeat #{send_count})"

    details = {
        "Firewall Hostname": fw_name,
        "Public Host IP": host,
        "Attempted Source IP": src_ip,
        "Attempted Username": user,
        "Admin Service / Protocol": proto,
        "Violation Cause": violation,
        "Security Assessment": "Access attempt originated from an IP outside the configured Trusted Host range or with a non-existent admin user ID.",
        "Timestamp": incident_time_iso
    }
    notes = f"SECURITY AUDIT: {violation}\nSource: {src_ip} | User: {user} | Service: {proto} | Time: {incident_time_iso}"
    html = build_alert_html("CRITICAL SECURITY ALERT", f"Untrusted Admin Access: {src_ip} ({user})", fw_name, host, incident_time_iso, details, notes)
    text = f"CRITICAL SECURITY ALERT: Untrusted Admin Access on {fw_name} ({host})\nSource IP: {src_ip}\nUser: {user}\nProtocol: {proto}\nViolation: {violation}\nTime: {incident_time_iso}"
    _send_smtp(cfg, subject, html, text)

def notify_firewall_flag(fw_id: str, fw_name: str, host: str, flag_action: str, severity: str, title: str, details_str: str, vendor: str = "fortinet", location: str = ""):
    """Dispatch notification for structural/HA/policy firewall flags (e.g. HA_SPLIT)."""
    _emit_global_firewall_event(
        resource_type="Firewall Security / Health Flag",
        resource_id=f"{fw_id}:{flag_action}",
        resource_name=fw_name,
        action=flag_action,
        severity=severity.lower(),
        summary=f"{title} on '{fw_name}' ({host})",
        details=f"- {details_str}",
        vendor=vendor,
        location=location,
        host=host,
    )
    cfg = load_email_config()
    if not cfg.get("enabled") or not cfg.get("notify_on_down", True):
        return
    cooldown_min = cfg.get("cooldown_minutes", 60)
    alert_key = f"fw_flag:{fw_id}:{flag_action}"
    should_send, _, _ = should_send_alert(alert_key, cooldown_min, alert_type=flag_action.lower(), fw_id=fw_id, target=host)
    if not should_send:
        return
    now_str = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    subject = f"[{severity.upper()} FLAG] {title}: {fw_name} ({host})"
    html = build_alert_html(severity.upper(), title, fw_name, host, now_str, {"Firewall": fw_name, "Host / IP": host, "Location": location or "-", "Finding": details_str}, details_str)
    text = f"{severity.upper()}: {title} on {fw_name} ({host}). {details_str} at {now_str}"
    _send_smtp(cfg, subject, html, text)

def notify_firewall_change(action: str, fw_name: str, host: str, details_str: str, fw_id: str = "", vendor: str = "fortinet", location: str = ""):
    act_l = str(action or "updated").strip().lower()
    act_map = {"added": "CREATED", "created": "CREATED", "updated": "MODIFIED", "modified": "MODIFIED", "deleted": "DELETED", "removed": "DELETED"}
    ev_action = act_map.get(act_l, "MODIFIED")
    sev = "warning" if ev_action == "DELETED" else "info"
    prefix_sign = "+" if ev_action == "CREATED" else ("-" if ev_action == "DELETED" else "~")
    detail_line = details_str if details_str.startswith(("+", "-")) else f"{prefix_sign} {details_str}"
    _emit_global_firewall_event(
        resource_type=f"{_vendor_display_name(vendor).split(' ')[0]} Firewall",
        resource_id=fw_id or host or fw_name,
        resource_name=fw_name,
        action=ev_action,
        severity=sev,
        summary=f"Firewall '{fw_name}' ({host}) {act_l}",
        details=detail_line,
        vendor=vendor,
        location=location,
        host=host,
    )

    cfg = load_email_config()
    if not cfg.get("enabled") or not cfg.get("notify_on_config_change", True):
        return
    incident_time_iso = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    subject = f"[CONFIG CHANGE] Firewall {action.capitalize()}: {fw_name} ({host})"
    details = {
        "Change Action": action.upper(),
        "Firewall Name": fw_name,
        "Host / IP": host,
        "Location / Site": location or "-",
        "Details": details_str,
        "Timestamp": incident_time_iso
    }
    html = build_alert_html("ADDED" if ev_action == "CREATED" else ("CRITICAL" if ev_action == "DELETED" else "NOTICE"), f"Firewall Configuration {action.capitalize()}", fw_name, host, incident_time_iso, details, details_str)
    text = f"CONFIG CHANGE: Firewall {action} - {fw_name} ({host}). Details: {details_str} at {incident_time_iso}"
    _send_smtp(cfg, subject, html, text)

def send_test_email(cfg: Dict[str, Any]) -> Dict[str, Any]:
    now_str = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    subject = "[TEST] Firewall Fleet Monitor Email Notification Verification"
    details = {
        "Status": "SMTP Connection Successful",
        "SMTP Server": f"{cfg.get('smtp_server')}:{cfg.get('smtp_port')}",
        "Sender": cfg.get("sender_email", ""),
        "TLS / SSL": f"TLS: {cfg.get('use_tls')}, SSL: {cfg.get('use_ssl')}",
        "Test Time": now_str
    }
    notes = "This is a verification test email from your Firewall Fleet Monitor. Alert notifications for outages, link loss, high utilization, and threat intercepts are operational."
    html = build_alert_html("NOTICE", "Email Alerting Channel Verified", "Fleet Monitor", "127.0.0.1", now_str, details, notes)
    text = f"Test email from Firewall Fleet Monitor. SMTP Connection Successful at {now_str}."
    return _send_smtp(cfg, subject, html, text)
