"""Per-request and per-background-task tenant (Account ID) data directory isolation."""

from contextvars import ContextVar
import os
import re
from typing import Optional

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
DB_ROOT = os.path.abspath(os.path.join(BASE_DIR, "..", "DB"))
os.makedirs(DB_ROOT, exist_ok=True)
TENANTS_ROOT = DB_ROOT
TENANTS_DB = os.path.join(DB_ROOT, "tenants.db")
SESSIONS_FILE = os.path.join(DB_ROOT, "sessions.json")
MASTER_KEY_FILE = os.path.join(DB_ROOT, ".master.key")

_current_account_id: ContextVar[str] = ContextVar("current_account_id", default="default")


def normalize_account_id(account_id: Optional[str]) -> str:
    raw = re.sub(r"[^a-z0-9-]", "", str(account_id or "").strip().lower())
    return raw or "default"


def get_current_account_id() -> str:
    return _current_account_id.get() or "default"


def set_current_account_id(account_id: Optional[str]):
    return _current_account_id.set(normalize_account_id(account_id))


def reset_current_account_id(token) -> None:
    _current_account_id.reset(token)


def get_tenant_dir(account_id: Optional[str] = None) -> str:
    acct = normalize_account_id(account_id) if account_id is not None else get_current_account_id()
    d = os.path.join(TENANTS_ROOT, acct)
    os.makedirs(d, exist_ok=True)
    return d


def tenant_path(
    filename: str,
    account_id: Optional[str] = None,
    subdir: str = "",
    default_dir: Optional[str] = None,
) -> str:
    acct = normalize_account_id(account_id) if account_id is not None else get_current_account_id()
    base = get_tenant_dir(acct)
    if subdir:
        base = os.path.join(base, subdir)
        os.makedirs(base, exist_ok=True)
    return os.path.join(base, filename)


class TenantPath(os.PathLike):
    """Dynamic path object resolving to the active tenant's data directory on every access."""

    def __init__(self, filename: str, subdir: str = "", default_dir: Optional[str] = None) -> None:
        self.filename = filename
        self.subdir = subdir
        self.default_dir = default_dir

    def _resolve(self) -> str:
        return tenant_path(self.filename, subdir=self.subdir, default_dir=self.default_dir)

    def __fspath__(self) -> str:
        return self._resolve()

    def __str__(self) -> str:
        return self._resolve()

    def __repr__(self) -> str:
        return f"TenantPath({self.filename!r} -> {self._resolve()!r})"


def get_dynamic_sync_concurrency(active_count: int = 0) -> int:
    """Compute tenant sync concurrency dynamically for 1 to 30+ customers."""
    env_val = (os.environ.get("NMON_SYNC_CONCURRENCY") or "").strip()
    if env_val.isdigit() and int(env_val) > 0:
        return max(1, min(32, int(env_val)))
    cpus = os.cpu_count() or 2
    base = max(4, cpus * 3)
    if active_count > 0:
        return max(4, min(16, max(base, (active_count + 1) // 2)))
    return min(16, base)
