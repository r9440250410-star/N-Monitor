from datetime import datetime, timezone
from email.message import EmailMessage
import hashlib
import hmac
import html
import json
import os
import re
import secrets
import shutil
import smtplib
import sqlite3
import ssl
import time
from typing import Any, Dict, List, Optional, Tuple
import uuid

from fastapi import APIRouter, Header, HTTPException, Request
from fastapi.responses import HTMLResponse
from pydantic import BaseModel

from secrets_crypto import clear_tenant_dek, create_wrapped_dek, decrypt_secret, get_tenant_dek, rewrap_dek, set_tenant_dek, unwrap_dek, wrap_existing_dek
from tenant_context import BASE_DIR, SESSIONS_FILE, TENANTS_DB, TENANTS_ROOT, get_current_account_id, get_tenant_dir, tenant_path


def _get_captcha_secret() -> str:
    env_sec = (os.environ.get("NMON_CAPTCHA_SECRET") or "").strip()
    if env_sec:
        return env_sec
    try:
        from secrets_crypto import MASTER_KEY_FILE, _get_fernet
        _get_fernet()
        with open(MASTER_KEY_FILE, "rb") as f:
            return hashlib.sha256(b"captcha:" + f.read().strip()).hexdigest()
    except Exception:
        return "fallback-nmon-captcha-secret"


_CAPTCHA_SECRET = _get_captcha_secret()

_RESERVED_ACCOUNT_IDS = {"default", "admin", "administrator", "root", "system", "api", "www", "cloudpulseops", "support", "null", "none"}
_DISPOSABLE_DOMAINS = {
    "mailinator.com", "tempmail.com", "temp-mail.org", "guerrillamail.com", "guerrillamail.net",
    "yopmail.com", "10minutemail.com", "trashmail.com", "sharklasers.com", "throwawaymail.com",
    "fakeinbox.com", "getnada.com", "dispostable.com", "maildrop.cc", "mintemail.com",
}

user_router = APIRouter()


def _utc_now_iso() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _users_file(account_id: Optional[str] = None) -> str:
    return tenant_path("users.json", account_id)


def _init_tenants_db() -> None:
    conn = sqlite3.connect(TENANTS_DB, timeout=10.0)
    try:
        conn.execute("PRAGMA journal_mode=WAL")
        conn.execute("PRAGMA synchronous=NORMAL")
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS tenants (
                account_id TEXT PRIMARY KEY,
                company_name TEXT NOT NULL,
                status TEXT NOT NULL DEFAULT 'active',
                owner_email TEXT NOT NULL DEFAULT '',
                owner_name TEXT NOT NULL DEFAULT '',
                owner_phone TEXT NOT NULL DEFAULT '',
                max_oci_tenancies INTEGER NOT NULL DEFAULT 5,
                max_firewalls INTEGER NOT NULL DEFAULT 50,
                max_snmp INTEGER NOT NULL DEFAULT 100,
                kek_salt TEXT NOT NULL DEFAULT '',
                wrapped_dek TEXT NOT NULL DEFAULT '',
                auto_wrapped_dek TEXT NOT NULL DEFAULT '',
                created_at TEXT NOT NULL
            )
            """
        )
        t_cols = {r[1] for r in conn.execute("PRAGMA table_info(tenants)").fetchall()}
        if "max_oci_tenancies" not in t_cols:
            conn.execute("ALTER TABLE tenants ADD COLUMN max_oci_tenancies INTEGER NOT NULL DEFAULT 5")
        if "max_firewalls" not in t_cols:
            conn.execute("ALTER TABLE tenants ADD COLUMN max_firewalls INTEGER NOT NULL DEFAULT 50")
        if "max_snmp" not in t_cols:
            conn.execute("ALTER TABLE tenants ADD COLUMN max_snmp INTEGER NOT NULL DEFAULT 100")
        if "kek_salt" not in t_cols:
            conn.execute("ALTER TABLE tenants ADD COLUMN kek_salt TEXT NOT NULL DEFAULT ''")
        if "wrapped_dek" not in t_cols:
            conn.execute("ALTER TABLE tenants ADD COLUMN wrapped_dek TEXT NOT NULL DEFAULT ''")
        if "auto_wrapped_dek" not in t_cols:
            conn.execute("ALTER TABLE tenants ADD COLUMN auto_wrapped_dek TEXT NOT NULL DEFAULT ''")
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS password_resets (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                account_id TEXT NOT NULL,
                username TEXT NOT NULL,
                email TEXT NOT NULL,
                otp_hash TEXT NOT NULL,
                attempts INTEGER NOT NULL DEFAULT 0,
                expires_ts INTEGER NOT NULL,
                used INTEGER NOT NULL DEFAULT 0,
                created_at TEXT NOT NULL
            )
            """
        )
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS account_exits (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                account_id TEXT NOT NULL,
                requested_by TEXT NOT NULL,
                email TEXT NOT NULL,
                otp_hash TEXT NOT NULL,
                attempts INTEGER NOT NULL DEFAULT 0,
                expires_ts INTEGER NOT NULL,
                used INTEGER NOT NULL DEFAULT 0,
                created_at TEXT NOT NULL
            )
            """
        )
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS used_captcha_nonces (
                nonce TEXT PRIMARY KEY,
                expires_ts INTEGER NOT NULL
            )
            """
        )
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS rate_limit_hits (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                rl_key TEXT NOT NULL,
                hit_ts INTEGER NOT NULL
            )
            """
        )
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS admin_approvals (
                token_hash TEXT PRIMARY KEY,
                account_id TEXT NOT NULL,
                expires_ts INTEGER NOT NULL,
                created_at TEXT NOT NULL
            )
            """
        )
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS pending_signups (
                token_hash TEXT PRIMARY KEY,
                account_id TEXT NOT NULL,
                company_name TEXT NOT NULL,
                full_name TEXT NOT NULL,
                email TEXT NOT NULL,
                phone TEXT NOT NULL,
                password_salt TEXT NOT NULL,
                password_hash TEXT NOT NULL,
                expires_ts INTEGER NOT NULL,
                created_at TEXT NOT NULL
            )
            """
        )
        conn.execute(
            """
            INSERT OR IGNORE INTO tenants (account_id, company_name, status, owner_email, owner_name, owner_phone, created_at)
            VALUES ('default', 'Default Workspace', 'active', '', 'Administrator', '', ?)
            """,
            (_utc_now_iso(),),
        )
        conn.commit()
    finally:
        conn.close()


_init_tenants_db()


def list_active_account_ids() -> List[str]:
    _init_tenants_db()
    conn = sqlite3.connect(TENANTS_DB, timeout=10.0)
    try:
        rows = conn.execute("SELECT account_id FROM tenants WHERE status = 'active' ORDER BY CASE WHEN account_id='default' THEN 0 ELSE 1 END, created_at ASC").fetchall()
        ids = [str(r[0]) for r in rows if r and r[0]]
        return ids or ["default"]
    finally:
        conn.close()


def get_tenant_quotas(account_id: Optional[str] = None) -> Dict[str, int]:
    acct = account_id or get_current_account_id() or "default"
    _init_tenants_db()
    conn = sqlite3.connect(TENANTS_DB, timeout=10.0)
    try:
        r = conn.execute(
            "SELECT max_oci_tenancies, max_firewalls, max_snmp FROM tenants WHERE account_id = ?",
            (acct,),
        ).fetchone()
        if r:
            return {
                "max_oci_tenancies": int(r[0] or 5),
                "max_firewalls": int(r[1] or 50),
                "max_snmp": int(r[2] or 100),
            }
    finally:
        conn.close()
    return {"max_oci_tenancies": 5, "max_firewalls": 50, "max_snmp": 100}


def _get_tenant_record(account_id: str) -> Optional[Dict[str, Any]]:
    _init_tenants_db()
    conn = sqlite3.connect(TENANTS_DB, timeout=10.0)
    try:
        r = conn.execute(
            "SELECT account_id, company_name, status, owner_email, owner_name, owner_phone, created_at FROM tenants WHERE account_id = ?",
            (account_id,),
        ).fetchone()
        if not r:
            return None
        return {
            "account_id": r[0],
            "company_name": r[1],
            "status": r[2],
            "owner_email": r[3],
            "owner_name": r[4],
            "owner_phone": r[5],
            "created_at": r[6],
        }
    finally:
        conn.close()


def _hash_password(password: str, salt_hex: Optional[str] = None) -> tuple:
    if not salt_hex:
        salt_hex = secrets.token_hex(16)
    dk = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), bytes.fromhex(salt_hex), 200_000)
    return salt_hex, dk.hex()


def _verify_password(password: str, salt_hex: str, hash_hex: str) -> bool:
    if not password or not salt_hex or not hash_hex:
        return False
    _, computed = _hash_password(password, salt_hex)
    return hmac.compare_digest(computed, hash_hex)


def _ensure_default_admin(store: Dict[str, Any], account_id: Optional[str] = None) -> bool:
    """Ensure default admin/admin user exists on the 'default' workspace."""
    acct = account_id if account_id is not None else get_current_account_id()
    changed = False
    users = store.get("users")
    if not isinstance(users, list):
        users = []
        store["users"] = users
        changed = True
    if len(users) == 0 and acct == "default":
        salt_hex, hash_hex = _hash_password("admin")
        now_iso = _utc_now_iso()
        users.append({
            "id": "admin-default",
            "username": "admin",
            "full_name": "Administrator",
            "email": "",
            "role": "Admin",
            "enabled": True,
            "must_change_password": False,
            "password_salt": salt_hex,
            "password_hash": hash_hex,
            "created_at": now_iso,
            "password_updated_at": now_iso,
            "last_login_at": "",
        })
        store["require_login"] = True
        changed = True
    elif "require_login" not in store:
        store["require_login"] = True
        changed = True
    return changed


def _load_store(account_id: Optional[str] = None) -> Dict[str, Any]:
    uf = _users_file(account_id)
    if not os.path.exists(uf):
        store: Dict[str, Any] = {"require_login": True, "users": []}
        _ensure_default_admin(store, account_id)
        _save_store(store, account_id)
        return store
    try:
        with open(uf, "r", encoding="utf-8") as f:
            data = json.load(f)
        if not isinstance(data, dict):
            data = {"require_login": True, "users": []}
        data.setdefault("require_login", True)
        data.setdefault("users", [])
        if _ensure_default_admin(data, account_id):
            _save_store(data, account_id)
        return data
    except Exception:
        store = {"require_login": True, "users": []}
        _ensure_default_admin(store, account_id)
        return store


def _save_store(store: Dict[str, Any], account_id: Optional[str] = None) -> None:
    uf = _users_file(account_id)
    tmp = f"{uf}.tmp"
    with open(tmp, "w", encoding="utf-8") as f:
        json.dump(store, f, indent=2)
        f.flush()
        os.fsync(f.fileno())
    os.replace(tmp, uf)


def _load_sessions() -> Dict[str, Any]:
    if not os.path.exists(SESSIONS_FILE):
        return {}
    try:
        with open(SESSIONS_FILE, "r", encoding="utf-8") as f:
            d = json.load(f)
            return d if isinstance(d, dict) else {}
    except Exception:
        return {}


def _save_sessions(sessions: Dict[str, Any]) -> None:
    tmp = f"{SESSIONS_FILE}.tmp"
    with open(tmp, "w", encoding="utf-8") as f:
        json.dump(sessions, f, indent=2)
        f.flush()
        os.fsync(f.fileno())
    os.replace(tmp, SESSIONS_FILE)


def resolve_session_account(token: Optional[str]) -> Optional[Tuple[str, Dict[str, Any]]]:
    if not token:
        return None
    sess = _load_sessions().get(token)
    if not isinstance(sess, dict):
        return None
    acct = str(sess.get("account_id") or "default").strip().lower() or "default"
    return acct, sess


def resolve_session_user(token: Optional[str]) -> Optional[Tuple[str, Dict[str, Any], Optional[Dict[str, Any]]]]:
    res = resolve_session_account(token)
    if not res:
        return None
    acct, sess = res
    store = _load_store(acct)
    uid = sess.get("user_id")
    user = next((u for u in store.get("users", []) if u.get("id") == uid), None)
    return acct, sess, user


def _send_system_email(to_email: str, subject: str, text_body: str, html_body: str) -> Tuple[bool, str]:
    cfg_path = os.path.join(BASE_DIR, "notifications_config.json")
    try:
        with open(cfg_path, "r", encoding="utf-8") as f:
            cfg = json.load(f) or {}
    except Exception:
        cfg = {}
    sender = str(cfg.get("email") or "").strip()
    pwd = decrypt_secret(cfg.get("password") or "").strip()
    if not cfg.get("authenticated") or not sender or not pwd:
        return False, "System SMTP sender is not configured yet. Ask the administrator to authenticate SMTP in Settings."

    msg = EmailMessage()
    msg["Subject"] = subject
    msg["From"] = f"CloudPulseOps <{sender}>"
    msg["To"] = to_email
    msg.set_content(text_body)
    msg.add_alternative(html_body, subtype="html")
    try:
        ctx = ssl.create_default_context()
        with smtplib.SMTP_SSL("smtp.gmail.com", 465, timeout=15, context=ctx) as smtp:
            smtp.login(sender, pwd)
            smtp.sendmail(sender, [to_email], msg.as_string())
        return True, sender
    except Exception as exc:
        return False, str(exc)


def _get_admin_email() -> str:
    cfg_path = os.path.join(BASE_DIR, "notifications_config.json")
    try:
        with open(cfg_path, "r", encoding="utf-8") as f:
            cfg = json.load(f) or {}
        return str(cfg.get("email") or "").strip()
    except Exception:
        return ""


def _send_activation_email(to_email: str, full_name: str, account_id: str, company_name: str, activate_url: str) -> Tuple[bool, str]:
    subject = f"[CloudPulseOps] Activate your account '{account_id}'"
    text_b = (
        f"Hi {full_name},\n\n"
        f"Thank you for signing up for CloudPulseOps ({company_name}).\n"
        f"Your Account ID: {account_id}\n\n"
        f"Click the link below within 30 minutes to verify your email:\n"
        f"{activate_url}\n\n"
        f"If you did not request this account, please ignore this email.\n"
    )
    html_b = (
        f"""
        <div style="font-family:Calibri,Arial,sans-serif;max-width:560px;margin:0 auto;padding:24px;border:1px solid #e2e8f0;border-radius:10px;">
          <h2 style="margin:0 0 12px;color:#0f172a;">Verify your CloudPulseOps Email</h2>
          <p style="color:#334155;font-size:15px;">Hi {full_name},</p>
          <p style="color:#334155;font-size:15px;">Your workspace for <b>{company_name}</b> is ready for email verification.</p>
          <div style="background:#f8fafc;border:1px solid #e2e8f0;border-radius:8px;padding:12px 16px;margin:16px 0;">
            <div style="font-size:13px;color:#64748b;">Account ID</div>
            <div style="font-size:18px;color:#0284c7;"><b>{account_id}</b></div>
          </div>
          <p style="margin:20px 0;">
            <a href="{activate_url}" style="display:inline-block;background:#0284c7;color:#ffffff;text-decoration:none;padding:10px 22px;border-radius:8px;font-size:15px;">Verify Email</a>
          </p>
          <p style="color:#64748b;font-size:13px;">This link expires in 30 minutes. Or copy &amp; paste: {activate_url}</p>
        </div>
        """
    )
    return _send_system_email(to_email, subject, text_b, html_b)


def _check_rate_limit(request: Request, action: str, max_hits: int = 12, window_sec: int = 300) -> None:
    ip = (request.headers.get("x-forwarded-for") or "").split(",")[0].strip() or (request.client.host if request.client else "unknown")
    key = f"{ip}:{action}"
    now = int(time.time())
    cutoff = now - window_sec
    _init_tenants_db()
    conn = sqlite3.connect(TENANTS_DB, timeout=10.0)
    try:
        conn.execute("DELETE FROM rate_limit_hits WHERE hit_ts <= ?", (cutoff,))
        cnt = conn.execute("SELECT COUNT(*) FROM rate_limit_hits WHERE rl_key = ? AND hit_ts > ?", (key, cutoff)).fetchone()[0]
        if int(cnt) >= max_hits:
            conn.commit()
            raise HTTPException(status_code=429, detail="Too many attempts. Please wait a few minutes and try again.")
        conn.execute("INSERT INTO rate_limit_hits (rl_key, hit_ts) VALUES (?, ?)", (key, now))
        conn.commit()
    finally:
        conn.close()


def _generate_captcha() -> Dict[str, str]:
    alphabet = "ABCDEFGHJKLMNPQRSTUVWXYZ23456789"
    code = "".join(secrets.choice(alphabet) for _ in range(5))
    nonce = secrets.token_hex(8)
    exp_ts = int(time.time()) + 300
    payload = f"{code}:{nonce}:{exp_ts}"
    sig = hmac.new(_CAPTCHA_SECRET.encode("utf-8"), payload.encode("utf-8"), hashlib.sha256).hexdigest()[:24]
    token = f"{nonce}.{exp_ts}.{sig}"
    chars_svg = []
    colors = ["#38bdf8", "#34d399", "#fbbf24", "#f472b6", "#a78bfa"]
    for i, ch in enumerate(code):
        x = 14 + i * 24
        y = 26 + ((i % 2) * 3 - 1)
        rot = ((i * 7) % 15) - 7
        col = colors[i % len(colors)]
        chars_svg.append(f'<text x="{x}" y="{y}" fill="{col}" font-family="monospace" font-size="21" font-weight="bold" transform="rotate({rot} {x} {y})">{ch}</text>')
    svg = (
        '<svg xmlns="http://www.w3.org/2000/svg" width="140" height="38" viewBox="0 0 140 38">'
        '<rect width="140" height="38" rx="6" fill="#0b1220" stroke="#334155"/>'
        '<line x1="6" y1="10" x2="134" y2="28" stroke="#334155" stroke-width="1"/>'
        '<line x1="10" y1="30" x2="130" y2="9" stroke="#334155" stroke-width="1"/>'
        + "".join(chars_svg)
        + "</svg>"
    )
    return {"captcha_token": token, "svg": svg}


def _verify_captcha(captcha_token: str, captcha_answer: str) -> None:
    tok = str(captcha_token or "").strip()
    ans = str(captcha_answer or "").strip().upper()
    if not tok or not ans:
        raise HTTPException(status_code=400, detail="Please enter the CAPTCHA code.")
    parts = tok.split(".")
    if len(parts) != 3:
        raise HTTPException(status_code=400, detail="Invalid CAPTCHA token. Please refresh CAPTCHA.")
    nonce, exp_s, sig = parts
    try:
        exp_ts = int(exp_s)
    except Exception:
        raise HTTPException(status_code=400, detail="Invalid CAPTCHA token.")
    now = int(time.time())
    if exp_ts < now:
        raise HTTPException(status_code=400, detail="CAPTCHA expired. Please refresh CAPTCHA.")
    expected_payload = f"{ans}:{nonce}:{exp_ts}"
    expected_sig = hmac.new(_CAPTCHA_SECRET.encode("utf-8"), expected_payload.encode("utf-8"), hashlib.sha256).hexdigest()[:24]
    if not hmac.compare_digest(sig, expected_sig):
        raise HTTPException(status_code=400, detail="Incorrect CAPTCHA code. Please try again.")
    _init_tenants_db()
    conn = sqlite3.connect(TENANTS_DB, timeout=10.0)
    try:
        conn.execute("DELETE FROM used_captcha_nonces WHERE expires_ts < ?", (now,))
        exists = conn.execute("SELECT 1 FROM used_captcha_nonces WHERE nonce = ?", (nonce,)).fetchone()
        if exists:
            conn.commit()
            raise HTTPException(status_code=400, detail="CAPTCHA already used. Please refresh CAPTCHA.")
        conn.execute("INSERT INTO used_captcha_nonces (nonce, expires_ts) VALUES (?, ?)", (nonce, exp_ts))
        conn.commit()
    finally:
        conn.close()


def _sanitize_user(u: Dict[str, Any]) -> Dict[str, Any]:
    return {
        "id": u.get("id", ""),
        "username": u.get("username", ""),
        "full_name": u.get("full_name", ""),
        "email": u.get("email", ""),
        "phone": u.get("phone", ""),
        "role": u.get("role", "Operator"),
        "enabled": bool(u.get("enabled", True)),
        "must_change_password": bool(u.get("must_change_password", False)),
        "created_at": u.get("created_at", ""),
        "last_login_at": u.get("last_login_at", ""),
        "password_updated_at": u.get("password_updated_at", ""),
    }


class CreateUserPayload(BaseModel):
    username: str
    full_name: str = ""
    email: str = ""
    role: str = "Operator"
    password: str = ""
    must_change_password: bool = True
    enabled: bool = True


class UpdateUserPayload(BaseModel):
    full_name: Optional[str] = None
    email: Optional[str] = None
    phone: Optional[str] = None
    role: Optional[str] = None
    password: Optional[str] = None
    must_change_password: Optional[bool] = None
    enabled: Optional[bool] = None


class UserSettingsPayload(BaseModel):
    require_login: bool


class LoginPayload(BaseModel):
    account_id: str = "default"
    username: str
    password: str
    captcha_token: str = ""
    captcha_answer: str = ""


class SignupPayload(BaseModel):
    account_id: str
    company_name: str
    full_name: str
    email: str
    phone: str = ""
    password: str
    captcha_token: str = ""
    captcha_answer: str = ""


class ChangePasswordPayload(BaseModel):
    account_id: str = "default"
    username: str
    current_password: str
    new_password: str


class ForgotPasswordPayload(BaseModel):
    account_id: str = "default"
    username: str
    captcha_token: str = ""
    captcha_answer: str = ""


class ResetPasswordPayload(BaseModel):
    account_id: str = "default"
    username: str
    otp: str
    new_password: str
    captcha_token: str = ""
    captcha_answer: str = ""


class RequestExitOtpPayload(BaseModel):
    password: str
    captcha_token: str = ""
    captcha_answer: str = ""


class ConfirmExitPayload(BaseModel):
    confirm_account_id: str
    password: str
    otp: str
    captcha_token: str = ""
    captcha_answer: str = ""


class ProfileUpdatePayload(BaseModel):
    full_name: str
    email: str
    phone: str = ""


def _enforce_admin_if_logged_in(x_auth_token: Optional[str]) -> Optional[Dict[str, Any]]:
    tok = (x_auth_token or "").strip()
    if not tok:
        return None
    sess = _load_sessions().get(tok)
    if not sess:
        raise HTTPException(status_code=401, detail="Invalid or expired session.")
    acct_id = str(sess.get("account_id") or "default").strip().lower() or "default"
    store = _load_store(acct_id)
    u = next((x for x in store.get("users", []) if x.get("id") == sess.get("user_id")), None)
    if not u or not u.get("enabled", True):
        raise HTTPException(status_code=403, detail="User account is disabled.")
    if str(u.get("role") or "").lower() != "admin":
        raise HTTPException(status_code=403, detail="Only a workspace Admin can manage users.")
    return u


@user_router.get("/api/users")
def list_users(x_auth_token: Optional[str] = Header(default=None, alias="X-Auth-Token")):
    acct_id = get_current_account_id() or "default"
    store = _load_store(acct_id)
    users = store.get("users", [])
    tok = (x_auth_token or "").strip()
    if tok:
        sess = _load_sessions().get(tok)
        if sess:
            me = next((x for x in users if x.get("id") == sess.get("user_id")), None)
            if me and str(me.get("role") or "").lower() != "admin":
                users = [me]
    return {
        "require_login": bool(store.get("require_login", False)),
        "users": [_sanitize_user(u) for u in users],
    }


@user_router.post("/api/users")
def create_user(
    payload: CreateUserPayload,
    request: Request,
    x_auth_token: Optional[str] = Header(default=None, alias="X-Auth-Token"),
):
    _enforce_admin_if_logged_in(x_auth_token)
    uname = (payload.username or "").strip()
    email = (payload.email or "").strip()
    if len(uname) < 2:
        raise HTTPException(status_code=400, detail="Username must be at least 2 characters.")
    if not email or "@" not in email or "." not in email.split("@")[-1]:
        raise HTTPException(status_code=400, detail="A valid email address is required to onboard a user.")
    raw_pwd = (payload.password or "").strip()
    auto_temp_pwd = False
    if not raw_pwd:
        raw_pwd = secrets.token_urlsafe(9)
        auto_temp_pwd = True
    elif len(raw_pwd) < 4:
        raise HTTPException(status_code=400, detail="Password must be at least 4 characters.")

    acct_id = get_current_account_id() or "default"
    store = _load_store(acct_id)
    if any(u.get("username", "").lower() == uname.lower() for u in store["users"]):
        raise HTTPException(status_code=409, detail=f"User '{uname}' already exists.")
    if any((u.get("email") or "").strip().lower() == email.lower() for u in store["users"]):
        raise HTTPException(status_code=409, detail=f"Email '{email}' is already assigned to another user in this workspace.")

    salt_hex, hash_hex = _hash_password(raw_pwd)
    now_iso = _utc_now_iso()
    user_rec: Dict[str, Any] = {
        "id": str(uuid.uuid4())[:12],
        "username": uname,
        "full_name": (payload.full_name or "").strip() or uname,
        "email": email,
        "role": (payload.role or "Operator").strip(),
        "enabled": bool(payload.enabled),
        "must_change_password": True if auto_temp_pwd else bool(payload.must_change_password),
        "password_salt": salt_hex,
        "password_hash": hash_hex,
        "created_at": now_iso,
        "password_updated_at": now_iso,
        "last_login_at": "",
    }
    active_dek = get_tenant_dek(acct_id)
    if active_dek:
        u_salt, u_wrapped = wrap_existing_dek(raw_pwd, active_dek)
        user_rec["user_kek_salt"] = u_salt
        user_rec["user_wrapped_dek"] = u_wrapped

    store["users"].append(user_rec)
    _save_store(store, acct_id)

    trec = _get_tenant_record(acct_id)
    company_name = (trec or {}).get("company_name") or acct_id
    host_hdr = request.headers.get("host") or "cloudpulseops.com"
    login_url = f"https://{host_hdr}/"
    safe_fname = html.escape(user_rec["full_name"])
    safe_company = html.escape(company_name)
    safe_acct = html.escape(acct_id)
    safe_uname = html.escape(uname)
    safe_email = html.escape(email)
    safe_role = html.escape(user_rec["role"])
    safe_pwd = html.escape(raw_pwd)
    sent_ok, sent_msg = _send_system_email(
        email,
        f"[CloudPulseOps] Welcome to '{company_name}' ({acct_id}) — Temporary Password & Login Details",
        (
            f"Hi {user_rec['full_name']},\n\n"
            f"Your CloudPulseOps user account has been created.\n\n"
            f"Login URL (FQDN): {login_url}\n"
            f"Account ID (Tenant ID): {acct_id}\n"
            f"Workspace: {company_name}\n"
            f"Username: {uname}\n"
            f"Email: {email}\n"
            f"Role: {user_rec['role']}\n"
            f"Temporary Password: {raw_pwd}\n\n"
            f"{'Sign in with this temporary password; you will be prompted to set your own permanent password immediately.' if user_rec['must_change_password'] else ''}\n"
        ),
        f"""
        <div style="font-family:Calibri,Arial,sans-serif;max-width:580px;margin:0 auto;padding:24px;border:1px solid #e2e8f0;border-radius:10px;">
          <h2 style="margin:0 0 10px;color:#0f172a;">Your CloudPulseOps Account is Ready</h2>
          <p style="color:#334155;font-size:15px;">Hi {safe_fname},</p>
          <p style="color:#334155;font-size:15px;">An account has been created for you in <b>{safe_company}</b>. Sign in using the temporary password below:</p>
          <table style="width:100%;border-collapse:collapse;margin:14px 0;font-size:14px;">
            <tr><td style="padding:6px 8px;color:#64748b;border-bottom:1px solid #f1f5f9;">Login URL (FQDN)</td><td style="padding:6px 8px;border-bottom:1px solid #f1f5f9;"><a href="{login_url}" style="color:#0284c7;">{login_url}</a></td></tr>
            <tr><td style="padding:6px 8px;color:#64748b;border-bottom:1px solid #f1f5f9;">Tenant / Account ID</td><td style="padding:6px 8px;border-bottom:1px solid #f1f5f9;"><b>{safe_acct}</b></td></tr>
            <tr><td style="padding:6px 8px;color:#64748b;border-bottom:1px solid #f1f5f9;">Username</td><td style="padding:6px 8px;border-bottom:1px solid #f1f5f9;"><b>{safe_uname}</b></td></tr>
            <tr><td style="padding:6px 8px;color:#64748b;border-bottom:1px solid #f1f5f9;">Email</td><td style="padding:6px 8px;border-bottom:1px solid #f1f5f9;">{safe_email}</td></tr>
            <tr><td style="padding:6px 8px;color:#64748b;border-bottom:1px solid #f1f5f9;">Role</td><td style="padding:6px 8px;border-bottom:1px solid #f1f5f9;">{safe_role}</td></tr>
            <tr><td style="padding:6px 8px;color:#64748b;">Temporary Password</td><td style="padding:6px 8px;"><code>{safe_pwd}</code></td></tr>
          </table>
          <p style="color:#64748b;font-size:13px;">{"You will be required to set your own permanent password on your first login." if user_rec["must_change_password"] else ""}</p>
          <p style="margin:18px 0 0;"><a href="{login_url}" style="display:inline-block;background:#0284c7;color:#fff;text-decoration:none;padding:10px 22px;border-radius:8px;font-size:15px;">Sign In to CloudPulseOps</a></p>
        </div>
        """,
    )

    out = _sanitize_user(user_rec)
    out["onboarding_email_sent"] = sent_ok
    out["onboarding_email_detail"] = sent_msg
    return out


def _is_workspace_owner(acct_id: str, user: Dict[str, Any], store: Dict[str, Any]) -> bool:
    if not user:
        return False
    if user.get("is_owner"):
        return True
    trec = _get_tenant_record(acct_id)
    owner_em = ((trec or {}).get("owner_email") or "").strip().lower()
    if owner_em and (user.get("email") or "").strip().lower() == owner_em:
        return True
    users = store.get("users") or []
    return bool(users and users[0].get("id") == user.get("id"))


@user_router.put("/api/users/{user_id}")
def update_user(
    user_id: str,
    payload: UpdateUserPayload,
    x_auth_token: Optional[str] = Header(default=None, alias="X-Auth-Token"),
):
    caller = _enforce_admin_if_logged_in(x_auth_token)
    acct_id = get_current_account_id() or "default"
    store = _load_store(acct_id)
    for u in store["users"]:
        if u.get("id") == user_id:
            is_self = bool(caller and caller.get("id") == u.get("id"))
            target_is_owner = _is_workspace_owner(acct_id, u, store)
            if target_is_owner and caller and caller.get("id") != u.get("id"):
                if (payload.role is not None and payload.role.strip().lower() != "admin") or (payload.enabled is False):
                    raise HTTPException(status_code=403, detail="The registered Workspace Owner account cannot be demoted or disabled.")
            if payload.full_name is not None:
                u["full_name"] = payload.full_name.strip() or u["username"]
            if payload.phone is not None:
                u["phone"] = payload.phone.strip()
            # Registered email is locked once set (allow setting only if previously empty)
            if payload.email is not None and not (u.get("email") or "").strip():
                em = payload.email.strip()
                if em:
                    if "@" not in em or "." not in em.split("@")[-1]:
                        raise HTTPException(status_code=400, detail="A valid email address is required.")
                    if any(x.get("id") != user_id and (x.get("email") or "").strip().lower() == em.lower() for x in store.get("users", [])):
                        raise HTTPException(status_code=409, detail=f"Email '{em}' is already used by another user.")
                    u["email"] = em
            if not is_self:
                if payload.role is not None:
                    u["role"] = payload.role.strip()
                if payload.enabled is not None:
                    u["enabled"] = bool(payload.enabled)
                if payload.must_change_password is not None:
                    u["must_change_password"] = bool(payload.must_change_password)
            if payload.password:
                if len(payload.password) < 4:
                    raise HTTPException(status_code=400, detail="Password must be at least 4 characters.")
                salt_hex, hash_hex = _hash_password(payload.password)
                u["password_salt"] = salt_hex
                u["password_hash"] = hash_hex
                u["password_updated_at"] = _utc_now_iso()
            _save_store(store)
            return _sanitize_user(u)
    raise HTTPException(status_code=404, detail="User not found.")


@user_router.delete("/api/users/{user_id}")
def delete_user(
    user_id: str,
    x_auth_token: Optional[str] = Header(default=None, alias="X-Auth-Token"),
):
    _enforce_admin_if_logged_in(x_auth_token)
    acct_id = get_current_account_id() or "default"
    store = _load_store(acct_id)
    target = next((u for u in store["users"] if u.get("id") == user_id), None)
    if not target:
        raise HTTPException(status_code=404, detail="User not found.")
    if _is_workspace_owner(acct_id, target, store):
        raise HTTPException(status_code=403, detail="The registered Workspace Owner account cannot be deleted.")
    store["users"] = [u for u in store["users"] if u.get("id") != user_id]
    if not any(u.get("enabled", True) for u in store["users"]):
        store["require_login"] = False
    _save_store(store, acct_id)

    sessions = _load_sessions()
    cleaned = {tok: info for tok, info in sessions.items() if info.get("user_id") != user_id}
    if len(cleaned) != len(sessions):
        _save_sessions(cleaned)
    return {"deleted": True, "id": user_id}


@user_router.patch("/api/users/settings")
def update_user_settings(
    payload: UserSettingsPayload,
    x_auth_token: Optional[str] = Header(default=None, alias="X-Auth-Token"),
):
    _enforce_admin_if_logged_in(x_auth_token)
    store = _load_store()
    store["require_login"] = bool(payload.require_login)
    _save_store(store)
    has_enabled = any(u.get("enabled", True) for u in store.get("users", []))
    return {"require_login": store["require_login"], "active_gate": store["require_login"] and has_enabled}


@user_router.get("/api/auth/captcha")
def get_auth_captcha():
    return _generate_captcha()


@user_router.post("/api/auth/signup")
def signup_account(payload: SignupPayload, request: Request):
    _check_rate_limit(request, "signup", max_hits=10, window_sec=300)
    _verify_captcha(payload.captcha_token, payload.captcha_answer)
    acct_id = str(payload.account_id or "").strip().lower()
    if not re.match(r"^[a-z0-9][a-z0-9-]{1,30}[a-z0-9]$", acct_id):
        raise HTTPException(status_code=400, detail="Account ID must be 3-32 lowercase letters, numbers, or hyphens (e.g. techcore).")
    if acct_id in _RESERVED_ACCOUNT_IDS:
        raise HTTPException(status_code=400, detail=f"Account ID '{acct_id}' is reserved. Please choose another.")

    company = (payload.company_name or "").strip()
    fname = (payload.full_name or "").strip()
    email = (payload.email or "").strip().lower()
    phone = (payload.phone or "").strip()
    pwd = payload.password or ""
    if len(company) < 2:
        raise HTTPException(status_code=400, detail="Company / Account Name is required.")
    if len(fname) < 2:
        raise HTTPException(status_code=400, detail="Full Name is required.")
    if not re.match(r"^[^@\s]+@[^@\s]+\.[^@\s]+$", email):
        raise HTTPException(status_code=400, detail="Please enter a valid email address.")
    dom = email.split("@", 1)[1]
    if dom in _DISPOSABLE_DOMAINS:
        raise HTTPException(status_code=400, detail="Disposable email domains are not allowed. Use your work email.")
    if len(pwd) < 8:
        raise HTTPException(status_code=400, detail="Password must be at least 8 characters.")

    if _get_tenant_record(acct_id) or os.path.exists(os.path.join(TENANTS_ROOT, acct_id)):
        raise HTTPException(status_code=409, detail=f"Account ID '{acct_id}' is already registered.")

    raw_token = secrets.token_urlsafe(32)
    token_hash = hashlib.sha256(raw_token.encode("utf-8")).hexdigest()
    salt_hex, hash_hex = _hash_password(pwd)
    now_ts = int(time.time())
    expires_ts = now_ts + 1800
    now_iso = _utc_now_iso()

    _init_tenants_db()
    conn = sqlite3.connect(TENANTS_DB, timeout=10.0)
    try:
        conn.execute("DELETE FROM pending_signups WHERE account_id = ? OR expires_ts < ?", (acct_id, now_ts))
        conn.execute(
            """
            INSERT INTO pending_signups
            (token_hash, account_id, company_name, full_name, email, phone, password_salt, password_hash, expires_ts, created_at)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (token_hash, acct_id, company, fname, email, phone, salt_hex, hash_hex, expires_ts, now_iso),
        )
        conn.commit()
    finally:
        conn.close()

    host_hdr = request.headers.get("host") or "cloudpulseops.com"
    activate_url = f"https://{host_hdr}/api/auth/activate?token={raw_token}"
    ok, err_msg = _send_activation_email(email, fname, acct_id, company, activate_url)
    if not ok:
        conn = sqlite3.connect(TENANTS_DB, timeout=10.0)
        try:
            conn.execute("DELETE FROM pending_signups WHERE token_hash = ?", (token_hash,))
            conn.commit()
        finally:
            conn.close()
        raise HTTPException(status_code=500, detail=f"Could not send activation email: {err_msg}")

    return {
        "ok": True,
        "account_id": acct_id,
        "email": email,
        "message": f"Activation link sent to {email}. Click the link in your email to activate '{acct_id}'.",
    }


@user_router.get("/api/auth/activate", response_class=HTMLResponse)
def activate_account(token: str, request: Request):
    tok_h = hashlib.sha256(str(token or "").encode("utf-8")).hexdigest()
    now_ts = int(time.time())
    _init_tenants_db()
    conn = sqlite3.connect(TENANTS_DB, timeout=10.0)
    try:
        row = conn.execute(
            """
            SELECT account_id, company_name, full_name, email, phone, password_salt, password_hash, expires_ts
            FROM pending_signups
            WHERE token_hash = ?
            """,
            (tok_h,),
        ).fetchone()
        if not row:
            return HTMLResponse(
                "<div style='font-family:Calibri,Arial,sans-serif;max-width:480px;margin:60px auto;padding:28px;border:1px solid #fecaca;border-radius:10px;background:#fef2f2;color:#991b1b;'>"
                "<h3>Activation Link Invalid or Already Used</h3><p>Please sign up again or sign in if your account is already approved.</p>"
                "<a href='/' style='display:inline-block;margin-top:10px;padding:8px 18px;background:#0284c7;color:#fff;text-decoration:none;border-radius:6px;'>Go to Login</a></div>",
                status_code=400,
            )
        acct_id, company, fname, email, phone, p_salt, p_hash, exp_ts = row
        if int(exp_ts) < now_ts:
            conn.execute("DELETE FROM pending_signups WHERE token_hash = ?", (tok_h,))
            conn.commit()
            return HTMLResponse(
                "<div style='font-family:Calibri,Arial,sans-serif;max-width:480px;margin:60px auto;padding:28px;border:1px solid #fde68a;border-radius:10px;background:#fffbeb;color:#92400e;'>"
                "<h3>Activation Link Expired</h3><p>Your 30-minute activation link expired. Please sign up again.</p>"
                "<a href='/' style='display:inline-block;margin-top:10px;padding:8px 18px;background:#0284c7;color:#fff;text-decoration:none;border-radius:6px;'>Back to Sign Up</a></div>",
                status_code=400,
            )

        now_iso = _utc_now_iso()
        conn.execute(
            """
            INSERT OR REPLACE INTO tenants (account_id, company_name, status, owner_email, owner_name, owner_phone, created_at)
            VALUES (?, ?, 'pending_approval', ?, ?, ?, ?)
            """,
            (acct_id, company, email, fname, phone, now_iso),
        )
        conn.execute("DELETE FROM pending_signups WHERE token_hash = ?", (tok_h,))
        adm_raw = secrets.token_urlsafe(32)
        adm_h = hashlib.sha256(adm_raw.encode("utf-8")).hexdigest()
        conn.execute("DELETE FROM admin_approvals WHERE account_id = ? OR expires_ts < ?", (acct_id, now_ts))
        conn.execute(
            "INSERT INTO admin_approvals (token_hash, account_id, expires_ts, created_at) VALUES (?, ?, ?, ?)",
            (adm_h, acct_id, now_ts + 1800, now_iso),
        )
        conn.commit()
    finally:
        conn.close()

    get_tenant_dir(acct_id)
    store = {
        "require_login": True,
        "users": [{
            "id": str(uuid.uuid4())[:12],
            "username": email,
            "full_name": fname,
            "email": email,
            "phone": phone,
            "role": "Admin",
            "enabled": True,
            "must_change_password": False,
            "password_salt": p_salt,
            "password_hash": p_hash,
            "created_at": now_iso,
            "password_updated_at": now_iso,
            "last_login_at": "",
        }],
    }
    _save_store(store, acct_id)

    admin_email = _get_admin_email()
    if admin_email:
        host_hdr = request.headers.get("host") or "cloudpulseops.com"
        approve_url = f"https://{host_hdr}/api/auth/admin-approve?token={adm_raw}"
        reject_url = f"https://{host_hdr}/api/auth/admin-approve?token={adm_raw}&action=reject"
        _send_system_email(
            admin_email,
            f"[CloudPulseOps Admin] Approve New Account '{acct_id}' ({company})",
            f"New customer verified email and awaits approval (expires in 30 mins):\nAccount ID: {acct_id}\nCompany: {company}\nName: {fname}\nEmail: {email}\nPhone: {phone}\n\nApprove: {approve_url}\nReject: {reject_url}",
            f"""
            <div style="font-family:Calibri,Arial,sans-serif;max-width:580px;margin:0 auto;padding:24px;border:1px solid #e2e8f0;border-radius:10px;">
              <h2 style="margin:0 0 10px;color:#0f172a;">New Customer Account Pending Approval</h2>
              <p style="color:#334155;font-size:15px;">The user below verified their email and is waiting for your approval (link valid for <b>30 minutes</b>):</p>
              <table style="width:100%;border-collapse:collapse;margin:14px 0;font-size:14px;">
                <tr><td style="padding:6px 8px;color:#64748b;border-bottom:1px solid #f1f5f9;">Account ID</td><td style="padding:6px 8px;border-bottom:1px solid #f1f5f9;"><b>{acct_id}</b></td></tr>
                <tr><td style="padding:6px 8px;color:#64748b;border-bottom:1px solid #f1f5f9;">Company</td><td style="padding:6px 8px;border-bottom:1px solid #f1f5f9;">{company}</td></tr>
                <tr><td style="padding:6px 8px;color:#64748b;border-bottom:1px solid #f1f5f9;">Full Name</td><td style="padding:6px 8px;border-bottom:1px solid #f1f5f9;">{fname}</td></tr>
                <tr><td style="padding:6px 8px;color:#64748b;border-bottom:1px solid #f1f5f9;">Work Email</td><td style="padding:6px 8px;border-bottom:1px solid #f1f5f9;">{email}</td></tr>
                <tr><td style="padding:6px 8px;color:#64748b;">Phone</td><td style="padding:6px 8px;">{phone or '-'}</td></tr>
              </table>
              <div style="margin:20px 0;display:flex;gap:12px;">
                <a href="{approve_url}" style="display:inline-block;background:#16a34a;color:#ffffff;text-decoration:none;padding:10px 20px;border-radius:8px;font-size:15px;">Approve &amp; Enable Account</a>
                <a href="{reject_url}" style="display:inline-block;background:#dc2626;color:#ffffff;text-decoration:none;padding:10px 20px;border-radius:8px;font-size:15px;">Reject</a>
              </div>
            </div>
            """,
        )

    safe_fname = html.escape(str(fname or ""))
    safe_company = html.escape(str(company or ""))
    safe_acct = html.escape(str(acct_id or ""))
    return HTMLResponse(
        f"<div style='font-family:Calibri,Arial,sans-serif;max-width:520px;margin:60px auto;padding:28px;border:1px solid #bfdbfe;border-radius:10px;background:#eff6ff;color:#1e40af;'>"
        f"<h2 style='margin-top:0;'>Email Verified — Pending Admin Approval</h2>"
        f"<p>Thank you, <b>{safe_fname}</b>. Your email for <b>{safe_company}</b> (Account ID: <code>{safe_acct}</code>) is verified.</p>"
        f"<p>A confirmation request has been sent to the CloudPulseOps Administrator (30-minute approval window). You will receive an email once your account is enabled.</p>"
        f"<a href='/' style='display:inline-block;margin-top:12px;padding:10px 22px;background:#0284c7;color:#fff;text-decoration:none;border-radius:8px;'>Back to Sign In</a>"
        f"</div>"
    )


@user_router.get("/api/auth/admin-approve", response_class=HTMLResponse)
def admin_approve_account(token: str, action: str = "approve"):
    tok_h = hashlib.sha256(str(token or "").encode("utf-8")).hexdigest()
    now_ts = int(time.time())
    _init_tenants_db()
    conn = sqlite3.connect(TENANTS_DB, timeout=10.0)
    try:
        row = conn.execute("SELECT account_id, expires_ts FROM admin_approvals WHERE token_hash = ?", (tok_h,)).fetchone()
        if not row:
            return HTMLResponse("<div style='font-family:Calibri,Arial,sans-serif;max-width:480px;margin:60px auto;padding:24px;border:1px solid #fecaca;border-radius:10px;background:#fef2f2;color:#991b1b;'><h3>Approval Link Invalid or Already Used</h3></div>", status_code=400)
        acct_id, exp_ts = row
        if int(exp_ts) < now_ts:
            conn.execute("DELETE FROM admin_approvals WHERE token_hash = ?", (tok_h,))
            conn.commit()
            return HTMLResponse("<div style='font-family:Calibri,Arial,sans-serif;max-width:480px;margin:60px auto;padding:24px;border:1px solid #fde68a;border-radius:10px;background:#fffbeb;color:#92400e;'><h3>Approval Link Expired (30 mins exceeded)</h3></div>", status_code=400)
        t_row = conn.execute("SELECT company_name, owner_email, owner_name FROM tenants WHERE account_id = ?", (acct_id,)).fetchone()
        new_status = "rejected" if str(action).lower() == "reject" else "active"
        conn.execute("UPDATE tenants SET status = ? WHERE account_id = ?", (new_status, acct_id))
        conn.execute("DELETE FROM admin_approvals WHERE token_hash = ?", (tok_h,))
        conn.commit()
    finally:
        conn.close()

    if t_row and new_status == "active" and t_row[1]:
        _send_system_email(
            t_row[1],
            f"[CloudPulseOps] Your Account '{acct_id}' is Approved & Active",
            f"Hi {t_row[2]},\n\nYour CloudPulseOps workspace '{acct_id}' ({t_row[0]}) has been approved by the administrator and is now active.\nSign in at https://cloudpulseops.com/\n",
            f"<div style='font-family:Calibri,Arial,sans-serif;max-width:520px;margin:0 auto;padding:24px;border:1px solid #bbf7d0;border-radius:10px;'>"
            f"<h2 style='color:#166534;margin-top:0;'>Account Approved!</h2>"
            f"<p>Hi {t_row[2]}, your CloudPulseOps workspace <b>{t_row[0]}</b> (<code>{acct_id}</code>) is now active.</p>"
            f"<a href='https://cloudpulseops.com/' style='display:inline-block;margin-top:10px;padding:10px 20px;background:#0284c7;color:#fff;text-decoration:none;border-radius:8px;'>Sign In Now</a></div>",
        )

    bg = "#fef2f2" if new_status == "rejected" else "#f0fdf4"
    col = "#991b1b" if new_status == "rejected" else "#166534"
    lbl = "Rejected" if new_status == "rejected" else "Approved & Activated"
    return HTMLResponse(
        f"<div style='font-family:Calibri,Arial,sans-serif;max-width:480px;margin:60px auto;padding:28px;border:1px solid #cbd5e1;border-radius:10px;background:{bg};color:{col};'>"
        f"<h2 style='margin-top:0;'>Account {lbl}</h2>"
        f"<p>Workspace <code>{acct_id}</code> is now <b>{new_status}</b>.</p></div>"
    )


@user_router.post("/api/auth/login")
def login_user(payload: LoginPayload, request: Request):
    _check_rate_limit(request, "login", max_hits=15, window_sec=300)
    _verify_captcha(payload.captcha_token, payload.captcha_answer)
    acct_id = str(payload.account_id or "default").strip().lower() or "default"
    tenant = _get_tenant_record(acct_id)
    if not tenant:
        _init_tenants_db()
        conn = sqlite3.connect(TENANTS_DB, timeout=10.0)
        try:
            pend = conn.execute("SELECT email FROM pending_signups WHERE account_id = ? AND expires_ts >= ?", (acct_id, int(time.time()))).fetchone()
        finally:
            conn.close()
        if pend:
            raise HTTPException(status_code=403, detail=f"Account '{acct_id}' is not activated yet. Check {pend[0]} for the activation link.")
        raise HTTPException(status_code=404, detail=f"Account ID '{acct_id}' not found.")

    if tenant["status"] != "active":
        raise HTTPException(status_code=403, detail=f"Account '{acct_id}' is currently {tenant['status']}.")

    uname = (payload.username or "").strip().lower()
    store = _load_store(acct_id)
    target = next(
        (u for u in store["users"] if u.get("username", "").lower() == uname or (u.get("email") or "").lower() == uname),
        None,
    )
    if not target or not _verify_password(payload.password, target.get("password_salt", ""), target.get("password_hash", "")):
        raise HTTPException(status_code=401, detail="Invalid email/username or password.")
    if not target.get("enabled", True):
        raise HTTPException(status_code=403, detail="User account is disabled. Contact an administrator.")

    now_iso = _utc_now_iso()
    target["last_login_at"] = now_iso
    _save_store(store, acct_id)

    # Unwrap (or initialize) tenant's envelope Data Encryption Key in RAM only
    try:
        unwrapped_dek = None
        if target.get("user_kek_salt") and target.get("user_wrapped_dek"):
            unwrapped_dek = unwrap_dek(payload.password, target["user_kek_salt"], target["user_wrapped_dek"])
        if unwrapped_dek:
            set_tenant_dek(acct_id, unwrapped_dek)
        else:
            conn_dek = sqlite3.connect(TENANTS_DB, timeout=10.0)
            try:
                d_row = conn_dek.execute(
                    "SELECT kek_salt, wrapped_dek FROM tenants WHERE account_id = ?",
                    (acct_id,),
                ).fetchone()
                if d_row and d_row[0] and d_row[1]:
                    dek = unwrap_dek(payload.password, d_row[0], d_row[1])
                    if dek:
                        set_tenant_dek(acct_id, dek)
                else:
                    k_salt, w_dek, dek = create_wrapped_dek(payload.password)
                    conn_dek.execute(
                        "UPDATE tenants SET kek_salt = ?, wrapped_dek = ? WHERE account_id = ?",
                        (k_salt, w_dek, acct_id),
                    )
                    conn_dek.commit()
                    set_tenant_dek(acct_id, dek)
            finally:
                conn_dek.close()
    except Exception:
        pass

    token = secrets.token_urlsafe(32)
    sessions = _load_sessions()
    sessions[token] = {
        "user_id": target["id"],
        "username": target["username"],
        "account_id": acct_id,
        "created_at": now_iso,
    }
    _save_sessions(sessions)
    return {
        "token": token,
        "account_id": acct_id,
        "company_name": tenant["company_name"],
        "user": _sanitize_user(target),
        "must_change_password": bool(target.get("must_change_password", False)),
    }


@user_router.post("/api/auth/change-password")
def change_password(payload: ChangePasswordPayload):
    acct_id = str(payload.account_id or get_current_account_id() or "default").strip().lower() or "default"
    uname = (payload.username or "").strip().lower()
    if not payload.new_password or len(payload.new_password) < 4:
        raise HTTPException(status_code=400, detail="New password must be at least 4 characters.")
    if payload.new_password == payload.current_password:
        raise HTTPException(status_code=400, detail="New password must be different from your current password.")

    store = _load_store(acct_id)
    target = next(
        (u for u in store["users"] if u.get("username", "").lower() == uname or (u.get("email") or "").lower() == uname),
        None,
    )
    if not target or not _verify_password(payload.current_password, target.get("password_salt", ""), target.get("password_hash", "")):
        raise HTTPException(status_code=401, detail="Current password is incorrect.")

    salt_hex, hash_hex = _hash_password(payload.new_password)
    now_iso = _utc_now_iso()
    target["password_salt"] = salt_hex
    target["password_hash"] = hash_hex
    target["must_change_password"] = False
    target["password_updated_at"] = now_iso
    if not target.get("last_login_at"):
        target["last_login_at"] = now_iso
    _save_store(store, acct_id)

    try:
        if target.get("user_kek_salt") and target.get("user_wrapped_dek"):
            u_res = rewrap_dek(payload.current_password, payload.new_password, target["user_kek_salt"], target["user_wrapped_dek"])
            if u_res:
                target["user_kek_salt"], target["user_wrapped_dek"], u_dek = u_res
                _save_store(store, acct_id)
                set_tenant_dek(acct_id, u_dek)
        else:
            conn_dek = sqlite3.connect(TENANTS_DB, timeout=10.0)
            try:
                d_row = conn_dek.execute(
                    "SELECT kek_salt, wrapped_dek FROM tenants WHERE account_id = ?",
                    (acct_id,),
                ).fetchone()
                res = None
                if d_row and d_row[0] and d_row[1]:
                    res = rewrap_dek(payload.current_password, payload.new_password, d_row[0], d_row[1])
                if not res:
                    res = create_wrapped_dek(payload.new_password)
                new_salt, new_wrapped, dek = res
                conn_dek.execute(
                    "UPDATE tenants SET kek_salt = ?, wrapped_dek = ? WHERE account_id = ?",
                    (new_salt, new_wrapped, acct_id),
                )
                conn_dek.commit()
                set_tenant_dek(acct_id, dek)
            finally:
                conn_dek.close()
    except Exception:
        pass

    return {"status": "ok", "user": _sanitize_user(target)}


@user_router.post("/api/auth/forgot-password")
def forgot_password(payload: ForgotPasswordPayload, request: Request):
    _check_rate_limit(request, "forgot_pwd", max_hits=6, window_sec=300)
    _verify_captcha(payload.captcha_token, payload.captcha_answer)
    acct_id = str(payload.account_id or "default").strip().lower() or "default"
    uname = (payload.username or "").strip().lower()
    if not uname:
        raise HTTPException(status_code=400, detail="Enter your registered Email or Username.")

    tenant = _get_tenant_record(acct_id)
    if not tenant:
        raise HTTPException(status_code=404, detail=f"Account ID '{acct_id}' not found.")
    if tenant.get("status") != "active":
        raise HTTPException(status_code=403, detail=f"Account '{acct_id}' is currently {tenant.get('status')}.")

    store = _load_store(acct_id)
    target = next(
        (u for u in store["users"] if u.get("username", "").lower() == uname or (u.get("email") or "").lower() == uname),
        None,
    )
    if not target:
        raise HTTPException(status_code=404, detail=f"No user matching '{payload.username}' found in Account '{acct_id}'.")
    if not target.get("enabled", True):
        raise HTTPException(status_code=403, detail="User account is disabled. Contact your workspace administrator.")

    dest_email = (target.get("email") or tenant.get("owner_email") or "").strip()
    if not dest_email or "@" not in dest_email:
        raise HTTPException(status_code=400, detail=f"User '{target['username']}' has no registered email configured. Set an email in Settings → Users first.")

    otp = f"{secrets.randbelow(900000) + 100000}"
    otp_hash = hashlib.sha256(f"{acct_id}:{target['username'].lower()}:{otp}".encode("utf-8")).hexdigest()
    now_ts = int(time.time())
    now_iso = _utc_now_iso()

    _init_tenants_db()
    conn = sqlite3.connect(TENANTS_DB, timeout=10.0)
    try:
        conn.execute(
            "UPDATE password_resets SET used = 1 WHERE account_id = ? AND LOWER(username) = ? AND used = 0",
            (acct_id, target["username"].lower()),
        )
        conn.execute(
            """
            INSERT INTO password_resets (account_id, username, email, otp_hash, attempts, expires_ts, used, created_at)
            VALUES (?, ?, ?, ?, 0, ?, 0, ?)
            """,
            (acct_id, target["username"], dest_email, otp_hash, now_ts + 600, now_iso),
        )
        conn.commit()
    finally:
        conn.close()

    sent_ok, sent_msg = _send_system_email(
        dest_email,
        f"[CloudPulseOps] Password Reset OTP for '{acct_id}'",
        f"Hi {target.get('full_name') or target['username']},\n\nYour password reset OTP for Account ID '{acct_id}' is: {otp}\nThis OTP is valid for 10 minutes.\n\nIf you did not request a password reset, ignore this email.\n",
        f"""
        <div style="font-family:Calibri,Arial,sans-serif;max-width:540px;margin:0 auto;padding:24px;border:1px solid #e2e8f0;border-radius:10px;">
          <h2 style="margin:0 0 10px;color:#0f172a;">Password Reset OTP</h2>
          <p style="color:#334155;font-size:15px;">Hi {target.get('full_name') or target['username']},</p>
          <p style="color:#334155;font-size:15px;">Use the 6-digit OTP below to reset your password for Account ID <code>{acct_id}</code>:</p>
          <div style="background:#f8fafc;border:1px solid #cbd5e1;border-radius:8px;padding:14px 18px;margin:16px 0;text-align:center;">
            <span style="font-size:28px;letter-spacing:6px;color:#0284c7;">{otp}</span>
          </div>
          <p style="color:#64748b;font-size:13px;">This OTP expires in 10 minutes (maximum 5 verification attempts). If you did not request this, you can safely ignore this email.</p>
        </div>
        """,
    )
    if not sent_ok:
        raise HTTPException(status_code=503, detail=f"Unable to send OTP email right now: {sent_msg}")

    return {"status": "ok", "message": "A 6-digit OTP has been sent to your registered email (valid for 10 minutes)."}


@user_router.post("/api/auth/reset-password")
def reset_password_with_otp(payload: ResetPasswordPayload, request: Request):
    _check_rate_limit(request, "reset_pwd", max_hits=10, window_sec=300)
    _verify_captcha(payload.captcha_token, payload.captcha_answer)
    acct_id = str(payload.account_id or "default").strip().lower() or "default"
    uname = (payload.username or "").strip().lower()
    otp = re.sub(r"\s+", "", str(payload.otp or ""))
    if not uname or len(otp) != 6 or not otp.isdigit():
        raise HTTPException(status_code=400, detail="Enter a valid Account ID, email/username, and 6-digit OTP.")
    if not payload.new_password or len(payload.new_password) < 8:
        raise HTTPException(status_code=400, detail="New password must be at least 8 characters.")

    store = _load_store(acct_id)
    target = next(
        (u for u in store["users"] if u.get("username", "").lower() == uname or (u.get("email") or "").lower() == uname),
        None,
    )
    if not target:
        raise HTTPException(status_code=400, detail="Invalid OTP or account details.")

    now_ts = int(time.time())
    _init_tenants_db()
    conn = sqlite3.connect(TENANTS_DB, timeout=10.0)
    try:
        row = conn.execute(
            """
            SELECT id, otp_hash, attempts, expires_ts, email
            FROM password_resets
            WHERE account_id = ? AND LOWER(username) = ? AND used = 0
            ORDER BY id DESC LIMIT 1
            """,
            (acct_id, target["username"].lower()),
        ).fetchone()
        if not row:
            raise HTTPException(status_code=400, detail="No active OTP found. Please request a new OTP.")
        rid, stored_hash, attempts, exp_ts, dest_email = row
        if int(exp_ts) < now_ts:
            conn.execute("UPDATE password_resets SET used = 1 WHERE id = ?", (rid,))
            conn.commit()
            raise HTTPException(status_code=400, detail="OTP has expired. Please request a new OTP.")
        if int(attempts) >= 5:
            conn.execute("UPDATE password_resets SET used = 1 WHERE id = ?", (rid,))
            conn.commit()
            raise HTTPException(status_code=429, detail="Maximum OTP attempts exceeded. Please request a new OTP.")

        computed = hashlib.sha256(f"{acct_id}:{target['username'].lower()}:{otp}".encode("utf-8")).hexdigest()
        if not hmac.compare_digest(computed, stored_hash):
            new_att = int(attempts) + 1
            conn.execute(
                "UPDATE password_resets SET attempts = ?, used = ? WHERE id = ?",
                (new_att, 1 if new_att >= 5 else 0, rid),
            )
            conn.commit()
            rem = max(0, 5 - new_att)
            raise HTTPException(status_code=400, detail=f"Incorrect OTP ({rem} attempt(s) remaining).")

        conn.execute("UPDATE password_resets SET used = 1 WHERE id = ?", (rid,))
        # Re-key envelope DEK under the new password
        new_salt, new_wrapped, dek = create_wrapped_dek(payload.new_password)
        conn.execute(
            "UPDATE tenants SET kek_salt = ?, wrapped_dek = ? WHERE account_id = ?",
            (new_salt, new_wrapped, acct_id),
        )
        conn.commit()
        set_tenant_dek(acct_id, dek)
    finally:
        conn.close()

    salt_hex, hash_hex = _hash_password(payload.new_password)
    now_iso = _utc_now_iso()
    target["password_salt"] = salt_hex
    target["password_hash"] = hash_hex
    target["must_change_password"] = False
    target["password_updated_at"] = now_iso
    _save_store(store, acct_id)

    if dest_email:
        _send_system_email(
            dest_email,
            f"[CloudPulseOps] Password Changed for '{acct_id}'",
            f"Hi {target.get('full_name') or target['username']},\n\nYour password for Account ID '{acct_id}' was successfully reset.\nIf you did not perform this change, contact support immediately.\n",
            f"<div style='font-family:Calibri,Arial,sans-serif;max-width:520px;margin:0 auto;padding:24px;border:1px solid #bbf7d0;border-radius:10px;'>"
            f"<h2 style='color:#166534;margin-top:0;'>Password Reset Successful</h2>"
            f"<p style='color:#334155;'>Your password for Account ID <code>{acct_id}</code> has been updated. You can now sign in with your new password.</p></div>",
        )

    return {"status": "ok", "message": "Password reset successful. You can now sign in with your new password."}


@user_router.post("/api/auth/logout")
def logout_user(x_auth_token: Optional[str] = Header(default=None)):
    if x_auth_token:
        sessions = _load_sessions()
        if x_auth_token in sessions:
            sessions.pop(x_auth_token, None)
            _save_sessions(sessions)
    return {"logged_out": True}


@user_router.get("/api/auth/session")
def get_auth_session(x_auth_token: Optional[str] = Header(default=None)):
    acct_id = "default"
    current_user = None
    company_name = "Default Workspace"
    if x_auth_token:
        sess = _load_sessions().get(x_auth_token)
        if isinstance(sess, dict):
            acct_id = str(sess.get("account_id") or "default").strip().lower() or "default"
            store = _load_store(acct_id)
            found = next((u for u in store.get("users", []) if u.get("id") == sess.get("user_id")), None)
            if found and found.get("enabled", True):
                # If tenant uses enc:v2: envelope encryption and worker RAM DEK was cleared (e.g. service restart),
                # require fresh sign-in so the user never operates with locked cloud credentials.
                dek_locked = False
                if acct_id != "default" and get_tenant_dek(acct_id) is None:
                    try:
                        conn_d = sqlite3.connect(TENANTS_DB, timeout=10.0)
                        try:
                            drow = conn_d.execute("SELECT wrapped_dek FROM tenants WHERE account_id = ?", (acct_id,)).fetchone()
                            if drow and drow[0]:
                                dek_locked = True
                        finally:
                            conn_d.close()
                    except Exception:
                        pass
                if not dek_locked:
                    current_user = _sanitize_user(found)
            trec = _get_tenant_record(acct_id)
            if trec:
                company_name = trec["company_name"]
    else:
        store = _load_store("default")

    has_users = len(store.get("users", [])) > 0
    require_login = bool(store.get("require_login", True)) and has_users
    return {
        "authenticated": current_user is not None,
        "account_id": acct_id,
        "company_name": company_name,
        "user": current_user,
        "require_login": require_login,
        "has_users": has_users,
    }


def _require_authenticated_tenant_admin(x_auth_token: Optional[str]) -> Tuple[str, Dict[str, Any], Dict[str, Any]]:
    tok = (x_auth_token or "").strip()
    if not tok:
        raise HTTPException(status_code=401, detail="Authentication required.")
    sessions = _load_sessions()
    sess = sessions.get(tok)
    if not sess:
        raise HTTPException(status_code=401, detail="Invalid or expired session.")
    acct_id = str(sess.get("account_id") or "").strip().lower()
    ctx_acct = (get_current_account_id() or "default").strip().lower()
    if not acct_id or acct_id != ctx_acct:
        raise HTTPException(status_code=403, detail="Workspace session mismatch. Only the workspace owner inside their own session can exit.")
    if acct_id == "default":
        raise HTTPException(status_code=403, detail="The default system workspace cannot be deleted.")
    tenant = _get_tenant_record(acct_id)
    if not tenant or tenant.get("status") != "active":
        raise HTTPException(status_code=403, detail="Workspace is not active.")
    store = _load_store(acct_id)
    user = next((u for u in store.get("users", []) if u.get("id") == sess.get("user_id")), None)
    if not user or not user.get("enabled", True):
        raise HTTPException(status_code=403, detail="User account is disabled.")
    if str(user.get("role") or "").lower() != "admin" or not _is_workspace_owner(acct_id, user, store):
        raise HTTPException(status_code=403, detail="Only the registered Workspace Owner can permanently exit and delete the workspace.")
    return acct_id, tenant, user


@user_router.post("/api/auth/request-exit-otp")
def request_tenant_exit_otp(
    payload: RequestExitOtpPayload,
    request: Request,
    x_auth_token: Optional[str] = Header(default=None, alias="X-Auth-Token"),
):
    _check_rate_limit(request, "exit_otp", max_hits=5, window_sec=300)
    _verify_captcha(payload.captcha_token, payload.captcha_answer)
    acct_id, tenant, user = _require_authenticated_tenant_admin(x_auth_token)

    if not _verify_password(payload.password, user.get("password_salt", ""), user.get("password_hash", "")):
        raise HTTPException(status_code=401, detail="Current password is incorrect.")

    dest_email = (tenant.get("owner_email") or user.get("email") or "").strip()
    if not dest_email or "@" not in dest_email:
        raise HTTPException(status_code=400, detail="No registered owner email found for this workspace.")

    otp = f"{secrets.randbelow(900000) + 100000}"
    otp_hash = hashlib.sha256(f"exit:{acct_id}:{user['username'].lower()}:{otp}".encode("utf-8")).hexdigest()
    now_ts = int(time.time())
    now_iso = _utc_now_iso()

    _init_tenants_db()
    conn = sqlite3.connect(TENANTS_DB, timeout=10.0)
    try:
        conn.execute("UPDATE account_exits SET used = 1 WHERE account_id = ? AND used = 0", (acct_id,))
        conn.execute(
            """
            INSERT INTO account_exits (account_id, requested_by, email, otp_hash, attempts, expires_ts, used, created_at)
            VALUES (?, ?, ?, ?, 0, ?, 0, ?)
            """,
            (acct_id, user["username"], dest_email, otp_hash, now_ts + 600, now_iso),
        )
        conn.commit()
    finally:
        conn.close()

    sent_ok, sent_msg = _send_system_email(
        dest_email,
        f"[CloudPulseOps] Workspace Exit Verification OTP for '{acct_id}'",
        f"Hi {user.get('full_name') or user['username']},\n\nYou requested to permanently exit and delete workspace '{acct_id}' ({tenant.get('company_name')}).\nYour 6-digit Exit OTP is: {otp}\n\nThis OTP expires in 10 minutes. All cloud credentials, alerts, and monitoring data will be permanently erased.\nIf you did not request this, change your password immediately.\n",
        f"""
        <div style="font-family:Calibri,Arial,sans-serif;max-width:560px;margin:0 auto;padding:24px;border:1px solid #fecaca;border-radius:10px;">
          <h2 style="margin:0 0 10px;color:#991b1b;">Workspace Exit Verification OTP</h2>
          <p style="color:#334155;font-size:15px;">Hi {user.get('full_name') or user['username']},</p>
          <p style="color:#334155;font-size:15px;">You requested to permanently exit and delete workspace <code>{acct_id}</code> (<b>{tenant.get('company_name')}</b>).</p>
          <div style="background:#fef2f2;border:1px solid #fca5a5;border-radius:8px;padding:14px 18px;margin:16px 0;text-align:center;">
            <span style="font-size:28px;letter-spacing:6px;color:#b91c1c;">{otp}</span>
          </div>
          <p style="color:#64748b;font-size:13px;">Valid for 10 minutes (max 5 attempts). Confirming will permanently shred all encryption keys and delete all workspace data.</p>
        </div>
        """,
    )
    if not sent_ok:
        raise HTTPException(status_code=503, detail=f"Unable to send Exit OTP email: {sent_msg}")

    return {
        "status": "ok",
        "message": f"Exit verification OTP sent to {dest_email} (valid for 10 minutes).",
    }


@user_router.post("/api/auth/confirm-exit")
def confirm_tenant_exit(
    payload: ConfirmExitPayload,
    request: Request,
    x_auth_token: Optional[str] = Header(default=None, alias="X-Auth-Token"),
):
    _check_rate_limit(request, "confirm_exit", max_hits=5, window_sec=300)
    _verify_captcha(payload.captcha_token, payload.captcha_answer)
    acct_id, tenant, user = _require_authenticated_tenant_admin(x_auth_token)

    if str(payload.confirm_account_id or "").strip().lower() != acct_id:
        raise HTTPException(status_code=400, detail=f"Account ID confirmation does not match '{acct_id}'.")
    if not _verify_password(payload.password, user.get("password_salt", ""), user.get("password_hash", "")):
        raise HTTPException(status_code=401, detail="Current password is incorrect.")

    otp = re.sub(r"\s+", "", str(payload.otp or ""))
    if len(otp) != 6 or not otp.isdigit():
        raise HTTPException(status_code=400, detail="Enter the 6-digit Exit OTP.")

    now_ts = int(time.time())
    _init_tenants_db()
    conn = sqlite3.connect(TENANTS_DB, timeout=10.0)
    try:
        row = conn.execute(
            """
            SELECT id, otp_hash, attempts, expires_ts, email
            FROM account_exits
            WHERE account_id = ? AND used = 0
            ORDER BY id DESC LIMIT 1
            """,
            (acct_id,),
        ).fetchone()
        if not row:
            raise HTTPException(status_code=400, detail="No active Exit OTP found. Request a new OTP first.")
        rid, stored_hash, attempts, exp_ts, dest_email = row
        if int(exp_ts) < now_ts:
            conn.execute("UPDATE account_exits SET used = 1 WHERE id = ?", (rid,))
            conn.commit()
            raise HTTPException(status_code=400, detail="Exit OTP expired. Request a new OTP.")
        if int(attempts) >= 5:
            conn.execute("UPDATE account_exits SET used = 1 WHERE id = ?", (rid,))
            conn.commit()
            raise HTTPException(status_code=429, detail="Maximum OTP attempts exceeded. Request a new OTP.")

        computed = hashlib.sha256(f"exit:{acct_id}:{user['username'].lower()}:{otp}".encode("utf-8")).hexdigest()
        if not hmac.compare_digest(computed, stored_hash):
            new_att = int(attempts) + 1
            conn.execute(
                "UPDATE account_exits SET attempts = ?, used = ? WHERE id = ?",
                (new_att, 1 if new_att >= 5 else 0, rid),
            )
            conn.commit()
            rem = max(0, 5 - new_att)
            raise HTTPException(status_code=400, detail=f"Incorrect Exit OTP ({rem} attempt(s) remaining).")

        # 1. Cryptographic erasure & DB scrub (tombstone keeps account_id reserved with zero PII/keys)
        clear_tenant_dek(acct_id)
        conn.execute("DELETE FROM account_exits WHERE account_id = ?", (acct_id,))
        conn.execute("DELETE FROM password_resets WHERE account_id = ?", (acct_id,))
        conn.execute("DELETE FROM admin_approvals WHERE account_id = ?", (acct_id,))
        conn.execute("DELETE FROM pending_signups WHERE account_id = ?", (acct_id,))
        conn.execute(
            """
            UPDATE tenants
            SET status = 'deleted',
                company_name = '[Deleted Workspace]',
                owner_email = '',
                owner_name = '',
                owner_phone = '',
                kek_salt = '',
                wrapped_dek = ''
            WHERE account_id = ?
            """,
            (acct_id,),
        )
        conn.commit()
    finally:
        conn.close()

    # 2. Revoke all active sessions for this tenant
    sessions = _load_sessions()
    cleaned_sessions = {k: v for k, v in sessions.items() if str(v.get("account_id") or "").lower() != acct_id}
    if len(cleaned_sessions) != len(sessions):
        _save_sessions(cleaned_sessions)

    # 3. Physically delete the isolated tenant directory safely
    t_dir = os.path.realpath(get_tenant_dir(acct_id))
    t_root = os.path.realpath(TENANTS_ROOT)
    if t_dir.startswith(t_root + os.sep) and os.path.isdir(t_dir):
        shutil.rmtree(t_dir, ignore_errors=False)

    # 4. Send final confirmation email with cloud-side cleanup reminder
    if dest_email:
        _send_system_email(
            dest_email,
            f"[CloudPulseOps] Workspace '{acct_id}' Permanently Deleted",
            f"Your CloudPulseOps workspace '{acct_id}' has been permanently deleted.\n\nAll encryption keys, cloud credentials, alert configs, and monitoring data have been erased.\nPlease also revoke any OCI IAM API keys, AWS IAM keys, Firewall API tokens, and SNMP allowlists you created for CloudPulseOps.\n",
            f"""
            <div style="font-family:Calibri,Arial,sans-serif;max-width:560px;margin:0 auto;padding:24px;border:1px solid #cbd5e1;border-radius:10px;">
              <h2 style="margin:0 0 10px;color:#0f172a;">Workspace Permanently Deleted</h2>
              <p style="color:#334155;font-size:15px;">Your CloudPulseOps workspace <code>{acct_id}</code> has been permanently deleted, and all encryption keys and stored credentials have been erased.</p>
              <p style="color:#334155;font-size:14px;"><b>Recommended cloud-side cleanup:</b></p>
              <ul style="color:#475569;font-size:14px;">
                <li>Revoke the OCI IAM API key / user / policy created for N-Monitor</li>
                <li>Revoke any AWS IAM access keys</li>
                <li>Remove Firewall API tokens, SNMP community strings, and IP allowlists</li>
              </ul>
            </div>
            """,
        )

    return {"status": "deleted", "account_id": acct_id, "message": f"Workspace '{acct_id}' has been permanently deleted."}


def _resolve_auth_user(x_auth_token: Optional[str]) -> Tuple[str, Dict[str, Any], Dict[str, Any], Dict[str, Any]]:
    tok = (x_auth_token or "").strip()
    if not tok:
        raise HTTPException(status_code=401, detail="Authentication required.")
    sess = _load_sessions().get(tok)
    if not sess:
        raise HTTPException(status_code=401, detail="Invalid or expired session.")
    acct_id = str(sess.get("account_id") or "default").strip().lower() or "default"
    store = _load_store(acct_id)
    user = next((u for u in store.get("users", []) if u.get("id") == sess.get("user_id")), None)
    if not user:
        raise HTTPException(status_code=404, detail="User not found.")
    trec = _get_tenant_record(acct_id) or {
        "account_id": acct_id,
        "company_name": acct_id,
        "status": "active",
        "owner_email": "",
        "owner_name": "",
        "owner_phone": "",
        "created_at": "",
    }
    return acct_id, trec, store, user


@user_router.get("/api/auth/profile")
def get_my_profile(x_auth_token: Optional[str] = Header(default=None, alias="X-Auth-Token")):
    acct_id, trec, store, user = _resolve_auth_user(x_auth_token)
    quotas = get_tenant_quotas(acct_id)
    return {
        "account_id": acct_id,
        "company_name": trec.get("company_name") or acct_id,
        "status": trec.get("status") or "active",
        "workspace_created_at": trec.get("created_at") or "",
        "user": _sanitize_user(user),
        "quotas": quotas,
        "user_count": len(store.get("users", [])),
    }


@user_router.put("/api/auth/profile")
def update_my_profile(
    payload: ProfileUpdatePayload,
    x_auth_token: Optional[str] = Header(default=None, alias="X-Auth-Token"),
):
    acct_id, trec, store, user = _resolve_auth_user(x_auth_token)
    fname = (payload.full_name or "").strip()
    phone = (payload.phone or "").strip()
    if not fname:
        raise HTTPException(status_code=400, detail="Full Name is required.")

    # Registered email is locked once set (only default admin with blank email can set initial email)
    cur_email = (user.get("email") or "").strip()
    req_email = (payload.email or "").strip()
    if not cur_email and req_email:
        if "@" not in req_email or "." not in req_email.split("@")[-1]:
            raise HTTPException(status_code=400, detail="A valid Email address is required.")
        if any(u.get("id") != user.get("id") and (u.get("email") or "").strip().lower() == req_email.lower() for u in store.get("users", [])):
            raise HTTPException(status_code=409, detail=f"Email '{req_email}' is already used by another user in this workspace.")
        user["email"] = req_email
        cur_email = req_email

    user["full_name"] = fname
    user["phone"] = phone
    _save_store(store, acct_id)

    # Keep tenants.owner_name / owner_phone synced if this user is Admin/Owner
    if str(user.get("role") or "").lower() == "admin":
        _init_tenants_db()
        conn = sqlite3.connect(TENANTS_DB, timeout=10.0)
        try:
            conn.execute(
                "UPDATE tenants SET owner_email = ?, owner_name = ?, owner_phone = ? WHERE account_id = ?",
                (cur_email, fname, phone, acct_id),
            )
            conn.commit()
        finally:
            conn.close()

    return {
        "status": "ok",
        "account_id": acct_id,
        "user": _sanitize_user(user),
    }
