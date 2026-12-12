from datetime import datetime, timezone
import hashlib
import hmac
import json
import os
import secrets
from typing import Any, Dict, List, Optional
import uuid

from fastapi import APIRouter, Header, HTTPException
from pydantic import BaseModel

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
USERS_FILE = os.path.join(BASE_DIR, "users.json")
SESSIONS_FILE = os.path.join(BASE_DIR, "sessions.json")

user_router = APIRouter()


def _utc_now_iso() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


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


def _ensure_default_admin(store: Dict[str, Any]) -> bool:
    """Ensure default admin/admin user exists and portal login gate is enabled."""
    changed = False
    users = store.get("users")
    if not isinstance(users, list):
        users = []
        store["users"] = users
        changed = True
    if len(users) == 0:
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


def _load_store() -> Dict[str, Any]:
    if not os.path.exists(USERS_FILE):
        store: Dict[str, Any] = {"require_login": True, "users": []}
        _ensure_default_admin(store)
        _save_store(store)
        return store
    try:
        with open(USERS_FILE, "r", encoding="utf-8") as f:
            data = json.load(f)
        if not isinstance(data, dict):
            data = {"require_login": True, "users": []}
        data.setdefault("require_login", True)
        data.setdefault("users", [])
        if _ensure_default_admin(data):
            _save_store(data)
        return data
    except Exception:
        store = {"require_login": True, "users": []}
        _ensure_default_admin(store)
        return store


def _save_store(store: Dict[str, Any]) -> None:
    tmp = f"{USERS_FILE}.tmp"
    with open(tmp, "w", encoding="utf-8") as f:
        json.dump(store, f, indent=2)
    os.replace(tmp, USERS_FILE)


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
    os.replace(tmp, SESSIONS_FILE)


def _sanitize_user(u: Dict[str, Any]) -> Dict[str, Any]:
    return {
        "id": u.get("id", ""),
        "username": u.get("username", ""),
        "full_name": u.get("full_name", ""),
        "email": u.get("email", ""),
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
    password: str
    must_change_password: bool = True
    enabled: bool = True


class UpdateUserPayload(BaseModel):
    full_name: Optional[str] = None
    email: Optional[str] = None
    role: Optional[str] = None
    password: Optional[str] = None
    must_change_password: Optional[bool] = None
    enabled: Optional[bool] = None


class UserSettingsPayload(BaseModel):
    require_login: bool


class LoginPayload(BaseModel):
    username: str
    password: str


class ChangePasswordPayload(BaseModel):
    username: str
    current_password: str
    new_password: str


@user_router.get("/api/users")
def list_users():
    store = _load_store()
    return {
        "require_login": bool(store.get("require_login", False)),
        "users": [_sanitize_user(u) for u in store.get("users", [])],
    }


@user_router.post("/api/users")
def create_user(payload: CreateUserPayload):
    uname = (payload.username or "").strip()
    if len(uname) < 2:
        raise HTTPException(status_code=400, detail="Username must be at least 2 characters.")
    if not payload.password or len(payload.password) < 4:
        raise HTTPException(status_code=400, detail="Password must be at least 4 characters.")

    store = _load_store()
    if any(u.get("username", "").lower() == uname.lower() for u in store["users"]):
        raise HTTPException(status_code=409, detail=f"User '{uname}' already exists.")

    salt_hex, hash_hex = _hash_password(payload.password)
    now_iso = _utc_now_iso()
    user_rec = {
        "id": str(uuid.uuid4())[:12],
        "username": uname,
        "full_name": (payload.full_name or "").strip() or uname,
        "email": (payload.email or "").strip(),
        "role": (payload.role or "Operator").strip(),
        "enabled": bool(payload.enabled),
        "must_change_password": bool(payload.must_change_password),
        "password_salt": salt_hex,
        "password_hash": hash_hex,
        "created_at": now_iso,
        "password_updated_at": now_iso,
        "last_login_at": "",
    }
    store["users"].append(user_rec)
    _save_store(store)
    return _sanitize_user(user_rec)


@user_router.put("/api/users/{user_id}")
def update_user(user_id: str, payload: UpdateUserPayload):
    store = _load_store()
    for u in store["users"]:
        if u.get("id") == user_id:
            if payload.full_name is not None:
                u["full_name"] = payload.full_name.strip() or u["username"]
            if payload.email is not None:
                u["email"] = payload.email.strip()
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
def delete_user(user_id: str):
    store = _load_store()
    before = len(store["users"])
    store["users"] = [u for u in store["users"] if u.get("id") != user_id]
    if len(store["users"]) == before:
        raise HTTPException(status_code=404, detail="User not found.")
    if not any(u.get("enabled", True) for u in store["users"]):
        store["require_login"] = False
    _save_store(store)

    sessions = _load_sessions()
    cleaned = {tok: info for tok, info in sessions.items() if info.get("user_id") != user_id}
    if len(cleaned) != len(sessions):
        _save_sessions(cleaned)
    return {"deleted": True, "id": user_id}


@user_router.patch("/api/users/settings")
def update_user_settings(payload: UserSettingsPayload):
    store = _load_store()
    store["require_login"] = bool(payload.require_login)
    _save_store(store)
    has_enabled = any(u.get("enabled", True) for u in store.get("users", []))
    return {"require_login": store["require_login"], "active_gate": store["require_login"] and has_enabled}


@user_router.post("/api/auth/login")
def login_user(payload: LoginPayload):
    uname = (payload.username or "").strip()
    store = _load_store()
    target = next((u for u in store["users"] if u.get("username", "").lower() == uname.lower()), None)
    if not target or not _verify_password(payload.password, target.get("password_salt", ""), target.get("password_hash", "")):
        raise HTTPException(status_code=401, detail="Invalid username or password.")
    if not target.get("enabled", True):
        raise HTTPException(status_code=403, detail="User account is disabled. Contact an administrator.")

    now_iso = _utc_now_iso()
    target["last_login_at"] = now_iso
    _save_store(store)

    token = secrets.token_urlsafe(32)
    sessions = _load_sessions()
    sessions[token] = {
        "user_id": target["id"],
        "username": target["username"],
        "created_at": now_iso,
    }
    _save_sessions(sessions)
    return {
        "token": token,
        "user": _sanitize_user(target),
        "must_change_password": bool(target.get("must_change_password", False)),
    }


@user_router.post("/api/auth/change-password")
def change_password(payload: ChangePasswordPayload):
    uname = (payload.username or "").strip()
    if not payload.new_password or len(payload.new_password) < 4:
        raise HTTPException(status_code=400, detail="New password must be at least 4 characters.")
    if payload.new_password == payload.current_password:
        raise HTTPException(status_code=400, detail="New password must be different from your current password.")

    store = _load_store()
    target = next((u for u in store["users"] if u.get("username", "").lower() == uname.lower()), None)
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
    _save_store(store)
    return {"status": "ok", "user": _sanitize_user(target)}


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
    store = _load_store()
    has_users = len(store.get("users", [])) > 0
    require_login = bool(store.get("require_login", False)) and has_users
    current_user = None
    if x_auth_token:
        sessions = _load_sessions()
        sess = sessions.get(x_auth_token)
        if sess:
            found = next((u for u in store.get("users", []) if u.get("id") == sess.get("user_id")), None)
            if found and found.get("enabled", True):
                current_user = _sanitize_user(found)
    return {
        "authenticated": current_user is not None,
        "user": current_user,
        "require_login": require_login,
        "has_users": has_users,
    }
