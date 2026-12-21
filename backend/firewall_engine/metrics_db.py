"""
30-Day Firewall Metrics History Store (SQLite: firewall_metrics.db).
Records live CPU %, Memory %, Disk %, and Active Sessions on every firewall telemetry poll,
retaining 30 days of history and supporting 1h / 6h / 24h / 7d / 30d queries.
"""

from __future__ import annotations

import os
import re
import sqlite3
import threading
import time
from typing import Any, Dict, List, Optional

from tenant_context import TenantPath

_FW_DIR = os.path.dirname(os.path.abspath(__file__))
FW_METRICS_DB = TenantPath("firewall_metrics.db", subdir="firewall_engine", default_dir=_FW_DIR)
RETENTION_SECONDS = 30 * 86400  # 30 days
_LOCK = threading.Lock()
_LAST_RECORDED: Dict[str, int] = {}


def init_fw_metrics_db() -> None:
    with _LOCK:
        conn = sqlite3.connect(FW_METRICS_DB, timeout=10)
        try:
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS fw_metrics (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    fw_id TEXT NOT NULL,
                    ts INTEGER NOT NULL,
                    cpu_pct REAL,
                    mem_pct REAL,
                    disk_pct REAL,
                    sessions INTEGER
                )
                """
            )
            conn.execute("CREATE INDEX IF NOT EXISTS idx_fw_metrics_id_ts ON fw_metrics(fw_id, ts)")
            conn.commit()
        finally:
            conn.close()


init_fw_metrics_db()


def _parse_float(val: Any) -> Optional[float]:
    if val is None or isinstance(val, bool):
        return None
    if isinstance(val, (int, float)):
        return float(val)
    m = re.search(r"[-+]?\d*\.?\d+", str(val))
    return float(m.group(0)) if m else None


def _parse_int(val: Any, default: int = 0) -> int:
    if val is None or isinstance(val, bool):
        return default
    if isinstance(val, int):
        return val
    if isinstance(val, float):
        return int(val)
    m = re.search(r"[-+]?\d+", str(val))
    return int(m.group(0)) if m else default


def record_firewall_metrics_batch(telemetry_map: Dict[str, Dict[str, Any]]) -> None:
    if not telemetry_map:
        return
    now_ts = int(time.time())
    rows_to_insert = []
    for fw_id, fw in telemetry_map.items():
        if not isinstance(fw, dict) or fw.get("status") == "Down":
            continue
        last_ts = _LAST_RECORDED.get(fw_id, 0)
        if now_ts - last_ts < 55:
            continue
        _LAST_RECORDED[fw_id] = now_ts
        cpu_v = _parse_float(fw.get("cpu"))
        cpu_hist = [x for x in (fw.get("cpu_history") or []) if isinstance(x, (int, float))]
        if cpu_hist and (cpu_v is None or cpu_v == 0.0):
            cpu_v = round(sum(cpu_hist[-10:]) / len(cpu_hist[-10:]), 1)
        rows_to_insert.append((
            fw_id,
            now_ts,
            cpu_v,
            _parse_float(fw.get("memory")),
            _parse_float(fw.get("disk")),
            _parse_int(fw.get("sessions"), 0),
        ))
    if not rows_to_insert:
        return
    cutoff = now_ts - RETENTION_SECONDS
    with _LOCK:
        conn = sqlite3.connect(FW_METRICS_DB, timeout=10)
        try:
            conn.executemany(
                "INSERT INTO fw_metrics (fw_id, ts, cpu_pct, mem_pct, disk_pct, sessions) VALUES (?, ?, ?, ?, ?, ?)",
                rows_to_insert,
            )
            conn.execute("DELETE FROM fw_metrics WHERE ts < ?", (cutoff,))
            conn.commit()
        finally:
            conn.close()


def backfill_firewall_metrics_from_cache(telemetry_map: Dict[str, Dict[str, Any]]) -> None:
    """Seed fw_metrics from cached time_series when a firewall has no DB rows yet."""
    if not telemetry_map:
        return
    with _LOCK:
        conn = sqlite3.connect(FW_METRICS_DB, timeout=10)
        try:
            existing_ids = {r[0] for r in conn.execute("SELECT DISTINCT fw_id FROM fw_metrics").fetchall()}
            rows = []
            for fw_id, fw in telemetry_map.items():
                if not isinstance(fw, dict) or fw_id in existing_ids:
                    continue
                cpu_ts = fw.get("cpu_time_series") or []
                mem_ts = fw.get("mem_time_series") or []
                sess_ts = fw.get("session_time_series") or fw.get("sessions_time_series") or []
                by_ts: Dict[int, Dict[str, Any]] = {}
                for pt in cpu_ts:
                    if isinstance(pt, dict) and pt.get("ts"):
                        by_ts.setdefault(int(pt["ts"]), {})["cpu"] = _parse_float(pt.get("val"))
                for pt in mem_ts:
                    if isinstance(pt, dict) and pt.get("ts"):
                        by_ts.setdefault(int(pt["ts"]), {})["mem"] = _parse_float(pt.get("val"))
                for pt in sess_ts:
                    if isinstance(pt, dict) and pt.get("ts"):
                        by_ts.setdefault(int(pt["ts"]), {})["sess"] = _parse_int(pt.get("val"), 0)
                disk_v = _parse_float(fw.get("disk"))
                for ts_val, vals in sorted(by_ts.items()):
                    rows.append((fw_id, ts_val, vals.get("cpu"), vals.get("mem"), disk_v, vals.get("sess", 0)))
            if rows:
                conn.executemany(
                    "INSERT INTO fw_metrics (fw_id, ts, cpu_pct, mem_pct, disk_pct, sessions) VALUES (?, ?, ?, ?, ?, ?)",
                    rows,
                )
                conn.commit()
        finally:
            conn.close()


def query_firewall_metrics(
    fw_id: str,
    window_seconds: int = 86400,
    start_ts: Optional[int] = None,
    end_ts: Optional[int] = None,
) -> Dict[str, Any]:
    now_ts = int(time.time())
    if start_ts is not None and end_ts is not None and end_ts > start_ts:
        since_ts = max(now_ts - RETENTION_SECONDS, int(start_ts))
        until_ts = int(end_ts)
        win = until_ts - since_ts
    else:
        win = max(300, min(RETENTION_SECONDS, int(window_seconds or 86400)))
        since_ts = now_ts - win
        until_ts = now_ts + 60

    with _LOCK:
        conn = sqlite3.connect(FW_METRICS_DB, timeout=10)
        try:
            rows = conn.execute(
                "SELECT ts, cpu_pct, mem_pct, disk_pct, sessions FROM fw_metrics WHERE fw_id = ? AND ts >= ? AND ts <= ? ORDER BY ts ASC",
                (fw_id, since_ts, until_ts),
            ).fetchall()
        finally:
            conn.close()

    # Downsample cleanly if > 180 points for smooth chart rendering
    if len(rows) > 180:
        step = max(1, len(rows) // 180)
        rows = rows[::step]

    points: List[Dict[str, Any]] = []
    for ts, cpu, mem, disk, sess in rows:
        points.append({
            "ts": ts,
            "cpu": cpu,
            "memory": mem,
            "disk": disk,
            "sessions": sess,
        })
    return {
        "fw_id": fw_id,
        "window_seconds": win,
        "start_ts": since_ts,
        "end_ts": until_ts,
        "count": len(points),
        "points": points,
    }
