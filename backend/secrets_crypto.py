"""Envelope & symmetric encryption-at-rest helper for CloudPulseOps / N-Monitor secrets.

- enc:v2: Per-tenant Data Encryption Key (DEK) wrapped by a password-derived KEK (PBKDF2-SHA256).
          The KEK is never stored on disk; the unwrapped DEK lives in RAM only during active sessions,
          so even a VM root administrator inspecting disk files cannot decrypt tenant cloud credentials.
- enc:v1: Legacy/system-level Fernet key (.master.key) used only for system SMTP or fallback.
"""

import base64
import hashlib
import os
import threading
from typing import Any, Dict, List, Optional, Tuple
from cryptography.fernet import Fernet

from tenant_context import MASTER_KEY_FILE, TENANTS_DB
BASE_DIR = os.path.dirname(os.path.abspath(__file__))
ENC_PREFIX_V1 = "enc:v1:"
ENC_PREFIX_V2 = "enc:v2:"

_fernet_instance = None
_TENANT_DEKS: Dict[str, bytes] = {}
_DEK_LOCK = threading.Lock()


def _current_acct() -> str:
    try:
        from tenant_context import get_current_account_id
        return (get_current_account_id() or "default").strip().lower() or "default"
    except Exception:
        return "default"


def derive_kek(password: str, salt_b64: str) -> bytes:
    """Derive a 32-byte URL-safe base64 Fernet Key Encryption Key from user password."""
    salt = base64.urlsafe_b64decode(salt_b64.encode("utf-8"))
    dk = hashlib.pbkdf2_hmac("sha256", str(password).encode("utf-8"), salt, 200_000, dklen=32)
    return base64.urlsafe_b64encode(dk)


def create_wrapped_dek(password: str) -> Tuple[str, str, bytes]:
    """Generate a new random tenant DEK and wrap it with the user's password-derived KEK."""
    salt_b64 = base64.urlsafe_b64encode(os.urandom(16)).decode("utf-8")
    kek = derive_kek(password, salt_b64)
    dek = Fernet.generate_key()
    wrapped = Fernet(kek).encrypt(dek).decode("utf-8")
    return salt_b64, wrapped, dek


def wrap_existing_dek(password: str, dek: bytes) -> Tuple[str, str]:
    """Wrap an existing tenant DEK under a child user's password-derived KEK."""
    salt_b64 = base64.urlsafe_b64encode(os.urandom(16)).decode("utf-8")
    kek = derive_kek(password, salt_b64)
    wrapped = Fernet(kek).encrypt(dek).decode("utf-8")
    return salt_b64, wrapped


def unwrap_dek(password: str, salt_b64: str, wrapped_dek: str) -> Optional[bytes]:
    """Unwrap a tenant's DEK in RAM using their password. Returns None on failure."""
    if not password or not salt_b64 or not wrapped_dek:
        return None
    try:
        kek = derive_kek(password, salt_b64)
        return Fernet(kek).decrypt(wrapped_dek.encode("utf-8"))
    except Exception:
        return None


def rewrap_dek(old_password: str, new_password: str, salt_b64: str, wrapped_dek: str) -> Optional[Tuple[str, str, bytes]]:
    """Re-wrap an existing tenant DEK under a new password without re-encrypting stored secrets."""
    dek = unwrap_dek(old_password, salt_b64, wrapped_dek)
    if not dek:
        return None
    new_salt = base64.urlsafe_b64encode(os.urandom(16)).decode("utf-8")
    new_kek = derive_kek(new_password, new_salt)
    new_wrapped = Fernet(new_kek).encrypt(dek).decode("utf-8")
    return new_salt, new_wrapped, dek


def _norm_acct(account_id: Optional[str]) -> str:
    try:
        from tenant_context import normalize_account_id
        return normalize_account_id(account_id)
    except Exception:
        return (account_id or "default").strip().lower() or "default"


def _persist_auto_wrapped_dek(acct: str, dek: bytes) -> None:
    if not acct or acct == "default" or not dek:
        return
    try:
        import sqlite3
        if not os.path.exists(TENANTS_DB):
            return
        wrapped = _get_fernet().encrypt(dek).decode("utf-8")
        conn = sqlite3.connect(TENANTS_DB, timeout=5.0)
        try:
            cols = {r[1] for r in conn.execute("PRAGMA table_info(tenants)").fetchall()}
            if "auto_wrapped_dek" not in cols:
                conn.execute("ALTER TABLE tenants ADD COLUMN auto_wrapped_dek TEXT NOT NULL DEFAULT ''")
            conn.execute("UPDATE tenants SET auto_wrapped_dek = ? WHERE account_id = ?", (wrapped, acct))
            conn.commit()
        finally:
            conn.close()
    except Exception:
        pass


def _load_auto_wrapped_dek(acct: str) -> Optional[bytes]:
    if not acct or acct == "default":
        return None
    try:
        import sqlite3
        if not os.path.exists(TENANTS_DB):
            return None
        conn = sqlite3.connect(TENANTS_DB, timeout=5.0)
        try:
            cols = {r[1] for r in conn.execute("PRAGMA table_info(tenants)").fetchall()}
            if "auto_wrapped_dek" not in cols:
                return None
            row = conn.execute("SELECT auto_wrapped_dek FROM tenants WHERE account_id = ?", (acct,)).fetchone()
            if not row or not row[0]:
                return None
            return _get_fernet().decrypt(str(row[0]).encode("utf-8"))
        finally:
            conn.close()
    except Exception:
        return None


def set_tenant_dek(account_id: str, dek: bytes) -> None:
    acct = _norm_acct(account_id)
    with _DEK_LOCK:
        _TENANT_DEKS[acct] = dek
    try:
        from dek_vault import vault_set_dek
        vault_set_dek(acct, dek)
    except Exception:
        pass
    _persist_auto_wrapped_dek(acct, dek)


def get_tenant_dek(account_id: Optional[str] = None) -> Optional[bytes]:
    acct = _norm_acct(account_id) if account_id else _current_acct()
    try:
        from dek_vault import SOCK_PATH, vault_get_dek
        if os.path.exists(SOCK_PATH):
            v = vault_get_dek(acct)
            if v:
                with _DEK_LOCK:
                    _TENANT_DEKS[acct] = v
                return v
    except Exception:
        pass
    with _DEK_LOCK:
        v = _TENANT_DEKS.get(acct)
    if v:
        return v
    auto_dek = _load_auto_wrapped_dek(acct)
    if auto_dek:
        with _DEK_LOCK:
            _TENANT_DEKS[acct] = auto_dek
        try:
            from dek_vault import vault_set_dek
            vault_set_dek(acct, auto_dek)
        except Exception:
            pass
        return auto_dek
    return None


def clear_tenant_dek(account_id: str) -> None:
    acct = _norm_acct(account_id)
    with _DEK_LOCK:
        _TENANT_DEKS.pop(acct, None)
    try:
        from dek_vault import vault_del_dek
        vault_del_dek(acct)
    except Exception:
        pass


def is_tenant_dek_locked(account_id: str) -> bool:
    """Return True if tenant has envelope-encrypted keys on disk whose DEK is not currently unlocked in RAM."""
    acct = _norm_acct(account_id)
    if acct == "default":
        return False
    if get_tenant_dek(acct) is not None:
        return False
    try:
        import sqlite3
        db_path = TENANTS_DB
        if not os.path.exists(db_path):
            return False
        conn = sqlite3.connect(db_path, timeout=5.0)
        try:
            row = conn.execute("SELECT wrapped_dek FROM tenants WHERE account_id = ?", (acct,)).fetchone()
            return bool(row and row[0])
        finally:
            conn.close()
    except Exception:
        return False


def preserve_locked_fields_from_file(
    filepath: Any,
    items: List[Dict[str, Any]],
    fields: tuple,
    id_key: str = "id",
) -> List[Dict[str, Any]]:
    """Never overwrite existing enc:v2: secrets on disk with '' when the tenant DEK is locked."""
    if get_tenant_dek() is not None:
        return items
    fpath = os.fspath(filepath)
    if not os.path.exists(fpath):
        return items
    try:
        import json
        with open(fpath, "r", encoding="utf-8") as f:
            existing = json.load(f)
        if not isinstance(existing, list):
            return items
        by_id = {str(x.get(id_key) or ""): x for x in existing if isinstance(x, dict) and x.get(id_key)}
        out: List[Dict[str, Any]] = []
        for it in items:
            if not isinstance(it, dict):
                out.append(it)
                continue
            copy = dict(it)
            old = by_id.get(str(copy.get(id_key) or ""))
            if old:
                for fld in fields:
                    if not copy.get(fld) and str(old.get(fld) or "").startswith(ENC_PREFIX_V2):
                        copy[fld] = old[fld]
            out.append(copy)
        return out
    except Exception:
        return items


def _get_fernet() -> Fernet:
    global _fernet_instance
    if _fernet_instance is not None:
        return _fernet_instance
    env_key = (os.environ.get("NMON_ENCRYPTION_KEY") or "").strip()
    if env_key:
        _fernet_instance = Fernet(env_key.encode("utf-8"))
        return _fernet_instance
    if os.path.exists(MASTER_KEY_FILE):
        with open(MASTER_KEY_FILE, "rb") as f:
            key = f.read().strip()
    else:
        key = Fernet.generate_key()
        tmp = f"{MASTER_KEY_FILE}.tmp"
        with open(tmp, "wb") as f:
            f.write(key)
            f.flush()
            os.fsync(f.fileno())
        os.chmod(tmp, 0o600)
        os.replace(tmp, MASTER_KEY_FILE)
    _fernet_instance = Fernet(key)
    return _fernet_instance


def encrypt_secret(val: Any) -> str:
    s = str(val or "")
    if not s:
        return ""
    if s.startswith(ENC_PREFIX_V2):
        return s
    if s.startswith(ENC_PREFIX_V1):
        # If tenant DEK is active in RAM, upgrade enc:v1 to tenant-bound enc:v2
        dek = get_tenant_dek()
        if not dek:
            return s
        s = decrypt_secret(s)
        if not s:
            return ""
    dek = get_tenant_dek()
    if dek:
        tok = Fernet(dek).encrypt(s.encode("utf-8")).decode("utf-8")
        return f"{ENC_PREFIX_V2}{tok}"
    tok = _get_fernet().encrypt(s.encode("utf-8")).decode("utf-8")
    return f"{ENC_PREFIX_V1}{tok}"


def decrypt_secret(val: Any) -> str:
    s = str(val or "")
    if not s:
        return ""
    if s.startswith(ENC_PREFIX_V2):
        dek = get_tenant_dek()
        if not dek:
            return ""
        try:
            raw = s[len(ENC_PREFIX_V2):].encode("utf-8")
            return Fernet(dek).decrypt(raw).decode("utf-8")
        except Exception:
            return ""
    if s.startswith(ENC_PREFIX_V1):
        try:
            raw = s[len(ENC_PREFIX_V1):].encode("utf-8")
            return _get_fernet().decrypt(raw).decode("utf-8")
        except Exception:
            return ""
    return s


def encrypt_dict_fields(items: List[Dict[str, Any]], fields: tuple) -> List[Dict[str, Any]]:
    out: List[Dict[str, Any]] = []
    for item in items:
        if not isinstance(item, dict):
            out.append(item)
            continue
        copy = dict(item)
        for fld in fields:
            if copy.get(fld):
                copy[fld] = encrypt_secret(copy[fld])
        out.append(copy)
    return out


def decrypt_dict_fields(items: List[Dict[str, Any]], fields: tuple) -> List[Dict[str, Any]]:
    out: List[Dict[str, Any]] = []
    for item in items:
        if not isinstance(item, dict):
            out.append(item)
            continue
        copy = dict(item)
        for fld in fields:
            if copy.get(fld):
                copy[fld] = decrypt_secret(copy[fld])
        out.append(copy)
    return out
