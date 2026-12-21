"""RAM-only Unix Domain Socket DEK vault shared across API workers and the Sync Worker.

Keys live strictly in process RAM of the worker daemon and are never written to disk.
"""

import json
import os
import socket
import threading
from typing import Dict, Optional

SOCK_PATH = os.environ.get("NMON_DEK_SOCK", "/tmp/nmon_dek_vault.sock")

_LOCAL_DEKS: Dict[str, str] = {}
_LOCAL_LOCK = threading.Lock()
_SERVER_STARTED = False


def _handle_conn(conn: socket.socket) -> None:
    try:
        data = b""
        while True:
            chunk = conn.recv(4096)
            if not chunk:
                break
            data += chunk
            if b"\n" in data or len(data) > 65536:
                break
        if not data:
            return
        req = json.loads(data.decode("utf-8").strip())
        op = req.get("op")
        acct = str(req.get("acct") or "default").strip().lower() or "default"
        if op == "set":
            dek_b64 = str(req.get("dek") or "")
            with _LOCAL_LOCK:
                _LOCAL_DEKS[acct] = dek_b64
            conn.sendall(b'{"ok":true}\n')
        elif op == "get":
            with _LOCAL_LOCK:
                dek_b64 = _LOCAL_DEKS.get(acct, "")
            conn.sendall((json.dumps({"ok": bool(dek_b64), "dek": dek_b64}) + "\n").encode("utf-8"))
        elif op == "del":
            with _LOCAL_LOCK:
                _LOCAL_DEKS.pop(acct, None)
            conn.sendall(b'{"ok":true}\n')
        else:
            conn.sendall(b'{"ok":false}\n')
    except Exception:
        try:
            conn.sendall(b'{"ok":false}\n')
        except Exception:
            pass
    finally:
        try:
            conn.close()
        except Exception:
            pass


def start_dek_vault_server() -> None:
    global _SERVER_STARTED
    if _SERVER_STARTED:
        return
    _SERVER_STARTED = True
    try:
        if os.path.exists(SOCK_PATH):
            os.unlink(SOCK_PATH)
    except Exception:
        pass
    srv = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    srv.bind(SOCK_PATH)
    os.chmod(SOCK_PATH, 0o600)
    srv.listen(64)

    def _accept_loop() -> None:
        while True:
            try:
                conn, _ = srv.accept()
                threading.Thread(target=_handle_conn, args=(conn,), daemon=True).start()
            except Exception:
                break

    threading.Thread(target=_accept_loop, daemon=True).start()


def _rpc(payload: dict) -> Optional[dict]:
    if not os.path.exists(SOCK_PATH):
        return None
    s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    s.settimeout(1.5)
    try:
        s.connect(SOCK_PATH)
        s.sendall((json.dumps(payload) + "\n").encode("utf-8"))
        buf = b""
        while True:
            chunk = s.recv(4096)
            if not chunk:
                break
            buf += chunk
            if b"\n" in buf:
                break
        return json.loads(buf.decode("utf-8").strip()) if buf else None
    except Exception:
        return None
    finally:
        try:
            s.close()
        except Exception:
            pass


def vault_set_dek(acct: str, dek_bytes: bytes) -> None:
    dek_str = dek_bytes.decode("utf-8")
    with _LOCAL_LOCK:
        _LOCAL_DEKS[acct] = dek_str
    _rpc({"op": "set", "acct": acct, "dek": dek_str})


def vault_get_dek(acct: str) -> Optional[bytes]:
    res = _rpc({"op": "get", "acct": acct})
    if res is not None:
        if res.get("ok") and res.get("dek"):
            dek_b = str(res["dek"]).encode("utf-8")
            with _LOCAL_LOCK:
                _LOCAL_DEKS[acct] = str(res["dek"])
            return dek_b
        with _LOCAL_LOCK:
            _LOCAL_DEKS.pop(acct, None)
        return None
    with _LOCAL_LOCK:
        v = _LOCAL_DEKS.get(acct)
    return v.encode("utf-8") if v else None


def vault_del_dek(acct: str) -> None:
    with _LOCAL_LOCK:
        _LOCAL_DEKS.pop(acct, None)
    _rpc({"op": "del", "acct": acct})
