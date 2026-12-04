import os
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

CONFIG_FILE = os.path.join(os.path.dirname(__file__), "email_config.json")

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

ALERT_STATE_FILE = os.path.join(os.path.dirname(__file__), "alert_state.json")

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
    action_notes: Optional[str] = None
) -> str:
    color_map = {
        "CRITICAL": {"bg": "#dc2626", "badge": "#991b1b", "border": "#ef4444"},
        "SECURITY ALERT": {"bg": "#e11d48", "badge": "#9f1239", "border": "#f43f5e"},
        "WARNING": {"bg": "#d97706", "badge": "#92400e", "border": "#f59e0b"},
        "NOTICE": {"bg": "#2563eb", "badge": "#1e40af", "border": "#3b82f6"}
    }
    theme = color_map.get(severity, color_map["NOTICE"])

    rows_html = ""
    for k, v in details.items():
        rows_html += f"""
        <tr>
            <td style="padding: 9px 14px; border-bottom: 1px solid #334155; color: #94a3b8; font-size: 13px; width: 35%;">{k}</td>
            <td style="padding: 9px 14px; border-bottom: 1px solid #334155; color: #f1f5f9; font-size: 13px; font-weight: normal;">{v}</td>
        </tr>
        """

    action_block = ""
    if action_notes:
        action_block = f"""
        <div style="margin-top: 18px; padding: 14px; background-color: #0f172a; border-left: 4px solid {theme['border']}; border-radius: 6px;">
            <div style="font-size: 12px; color: #94a3b8; text-transform: uppercase; letter-spacing: 0.5px; margin-bottom: 4px;">Incident Details & Diagnosis</div>
            <div style="font-size: 13px; color: #e2e8f0; line-height: 1.5;">{action_notes}</div>
        </div>
        """

    return f"""<!DOCTYPE html>
<html>
<head>
    <meta charset="utf-8">
    <title>{title}</title>
</head>
<body style="margin: 0; padding: 0; background-color: #0b0f19; font-family: -apple-system, BlinkMacSystemFont, 'Segoe UI', Roboto, Helvetica, Arial, sans-serif; color: #e2e8f0;">
    <div style="max-width: 620px; margin: 24px auto; background-color: #1e293b; border-radius: 12px; border: 1px solid #334155; overflow: hidden; box-shadow: 0 10px 25px rgba(0,0,0,0.5);">
        
        <!-- Header Banner -->
        <div style="background: linear-gradient(135deg, {theme['bg']} 0%, {theme['badge']} 100%); padding: 18px 24px; color: #ffffff;">
            <div style="display: inline-block; background-color: rgba(0,0,0,0.3); padding: 4px 10px; border-radius: 4px; font-size: 11px; font-weight: bold; text-transform: uppercase; letter-spacing: 1px; margin-bottom: 8px;">
                {severity}
            </div>
            <h2 style="margin: 0; font-size: 20px; font-weight: normal; color: #ffffff;">{title}</h2>
            <div style="font-size: 13px; color: rgba(255,255,255,0.85); margin-top: 4px;">
                Appliance: <strong>{firewall_name}</strong> ({firewall_ip})
            </div>
        </div>

        <!-- Content Body -->
        <div style="padding: 24px;">
            <table style="width: 100%; border-collapse: collapse; background-color: #0f172a; border-radius: 8px; overflow: hidden; border: 1px solid #334155;">
                {rows_html}
            </table>

            {action_block}

            <div style="margin-top: 24px; padding-top: 16px; border-top: 1px solid #334155; display: flex; justify-content: space-between; align-items: center; font-size: 12px; color: #64748b;">
                <span>Automated SOC Alert • Firewall Fleet Monitor</span>
                <span>Incident Time: {incident_time}</span>
            </div>
        </div>
    </div>
</body>
</html>
"""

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

def notify_firewall_unreachable(fw_id: str, fw_name: str, host: str, error_msg: str, down_since_iso: str):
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

def notify_interface_down(fw_id: str, fw_name: str, host: str, if_name: str, if_type: str, ip: str, incident_time_iso: str):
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

def notify_interface_admin_down(fw_id: str, fw_name: str, host: str, if_name: str, if_type: str, ip: str, incident_time_iso: str):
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

def notify_high_resources(fw_id: str, fw_name: str, host: str, cpu: float, memory: float, sessions: str, severity: str, incident_time_iso: str):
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

def notify_threat_intercept(fw_id: str, fw_name: str, host: str, threat: Dict[str, Any], incident_time_iso: str):
    cfg = load_email_config()
    if not cfg.get("enabled") or not cfg.get("notify_on_threat_hit", True):
        return
    cooldown_min = cfg.get("cooldown_minutes", 60)
    target = threat.get("exact_ip") or threat.get("matched_value") or threat.get("matched_indicator", "")
    alert_key = f"threat_hit:{fw_id}:{target}"
    should_send, send_count, elapsed = should_send_alert(alert_key, cooldown_min, alert_type="threat_hit", fw_id=fw_id, target=target)
    if not should_send:
        mins_left = int(max(1, (cooldown_min * 60 - elapsed) / 60))
        print(f"[EmailNotifier] Suppressed duplicate threat intercept alert for {target} on {fw_name}. Next repeat in {mins_left}m.")
        return

    is_repeat = (send_count > 1)
    direction = threat.get("direction", "External")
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

def notify_untrusted_admin_access(fw_id: str, fw_name: str, host: str, event_data: Dict[str, Any], incident_time_iso: str):
    cfg = load_email_config()
    if not cfg.get("enabled"):
        return
    cooldown_min = cfg.get("cooldown_minutes", 60)
    src_ip = event_data.get("src_ip", "Unknown")
    user = event_data.get("user", "Unknown")
    alert_key = f"untrusted_admin:{fw_id}:{src_ip}:{user}"
    should_send, send_count, elapsed = should_send_alert(alert_key, cooldown_min, alert_type="untrusted_admin", fw_id=fw_id, target=src_ip)
    if not should_send:
        return

    is_repeat = (send_count > 1)
    proto = event_data.get("protocol", "HTTPS/SSH")
    violation = event_data.get("message", "Untrusted admin access detected")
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

def notify_firewall_change(action: str, fw_name: str, host: str, details_str: str):
    cfg = load_email_config()
    if not cfg.get("enabled") or not cfg.get("notify_on_config_change", True):
        return
    incident_time_iso = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    subject = f"[CONFIG CHANGE] Firewall {action.capitalize()}: {fw_name} ({host})"
    details = {
        "Change Action": action.upper(),
        "Firewall Name": fw_name,
        "Host / IP": host,
        "Details": details_str,
        "Timestamp": incident_time_iso
    }
    html = build_alert_html("NOTICE", f"Firewall Configuration {action.capitalize()}", fw_name, host, incident_time_iso, details, details_str)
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
