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

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
MASTER_KEY_FILE = os.path.join(BASE_DIR, ".master.key")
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


def set_tenant_dek(account_id: str, dek: bytes) -> None:
    acct = _norm_acct(account_id)
    with _DEK_LOCK:
        _TENANT_DEKS[acct] = dek
    try:
        from dek_vault import vault_set_dek
        vault_set_dek(acct, dek)
    except Exception:
        pass


def get_tenant_dek(account_id: Optional[str] = None) -> Optional[bytes]:
    acct = _norm_acct(account_id) if account_id else _current_acct()
    try:
        from dek_vault import SOCK_PATH, vault_get_dek
        if os.path.exists(SOCK_PATH):
            v = vault_get_dek(acct)
            with _DEK_LOCK:
                if v:
                    _TENANT_DEKS[acct] = v
                else:
                    _TENANT_DEKS.pop(acct, None)
            return v
    except Exception:
        pass
    with _DEK_LOCK:
        return _TENANT_DEKS.get(acct)


def clear_tenant_dek(account_id: str) -> None:
    acct = _norm_acct(account_id)
    with _DEK_LOCK:
        _TENANT_DEKS.pop(acct, None)
    try:
        from dek_vault import vault_del_dek
        vault_del_dek(acct)
    except Exception:
        pass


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
