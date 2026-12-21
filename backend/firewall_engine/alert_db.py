import os
import time
import json
import sqlite3
from typing import Dict, List, Any, Optional, Set, Tuple

from tenant_context import TenantPath

_FW_DIR = os.path.dirname(os.path.abspath(__file__))
DB_PATH = TenantPath("threat_intel.db", subdir="firewall_engine", default_dir=_FW_DIR)

_INIT_ALERT_PATHS: Set[str] = set()


def get_db():
    p = os.fspath(DB_PATH)
    if p not in _INIT_ALERT_PATHS:
        _INIT_ALERT_PATHS.add(p)
        init_alert_db()
    conn = sqlite3.connect(p, timeout=10.0)
    conn.execute("PRAGMA journal_mode=WAL")
    conn.execute("PRAGMA synchronous=NORMAL")
    conn.row_factory = sqlite3.Row
    return conn


def _ensure_alert_tables(conn):
    """Initializes persistent tables for dispatched alerts, processed events, security flags, and cutoffs."""
    conn.execute("""
            CREATE TABLE IF NOT EXISTS dispatched_alerts (
                alert_key TEXT PRIMARY KEY,
                alert_type TEXT,
                fw_id TEXT,
                target TEXT,
                first_triggered_ts INTEGER,
                last_sent_ts INTEGER,
                send_count INTEGER DEFAULT 1,
                status TEXT DEFAULT 'firing',
                details_json TEXT,
                updated_at INTEGER
            )
        """)


def init_alert_db():
    """Initializes persistent tables for dispatched alerts, processed events, security flags, and cutoffs."""
    with get_db() as conn:
        _ensure_alert_tables(conn)
        conn.execute("CREATE INDEX IF NOT EXISTS idx_dispatched_alerts_fw ON dispatched_alerts(fw_id)")
        conn.execute("CREATE INDEX IF NOT EXISTS idx_dispatched_alerts_type ON dispatched_alerts(alert_type)")

        conn.execute("""
            CREATE TABLE IF NOT EXISTS processed_events (
                event_id TEXT PRIMARY KEY,
                fw_id TEXT,
                event_type TEXT,
                timestamp INTEGER,
                created_at INTEGER
            )
        """)
        conn.execute("CREATE INDEX IF NOT EXISTS idx_processed_events_fw ON processed_events(fw_id)")

        conn.execute("""
            CREATE TABLE IF NOT EXISTS security_flags (
                flag_id TEXT PRIMARY KEY,
                fw_id TEXT,
                timestamp INTEGER,
                time_str TEXT,
                src_ip TEXT,
                src_port INTEGER,
                dst_port INTEGER,
                user TEXT,
                protocol TEXT,
                status TEXT,
                violation_type TEXT,
                severity TEXT,
                message TEXT,
                logdesc TEXT,
                cleared INTEGER DEFAULT 0,
                cleared_at INTEGER DEFAULT 0,
                created_at INTEGER
            )
        """)
        conn.execute("CREATE INDEX IF NOT EXISTS idx_sec_flags_fw_cleared ON security_flags(fw_id, cleared)")
        conn.execute("CREATE INDEX IF NOT EXISTS idx_sec_flags_ts ON security_flags(timestamp)")

        conn.execute("""
            CREATE TABLE IF NOT EXISTS cleared_cutoffs (
                fw_id TEXT PRIMARY KEY,
                security_cutoff INTEGER DEFAULT 0,
                threat_cutoff INTEGER DEFAULT 0,
                updated_at INTEGER
            )
        """)
        conn.commit()
    print("[AlertDB] Persistent alert & security audit tables initialized in SQLite (threat_intel.db).")

# ==========================================
# PROCESSED LOG EVENTS (Deduplication across restarts)
# ==========================================

def load_processed_event_ids(fw_id: Optional[str] = None, event_type: Optional[str] = None) -> Set[str]:
    """Loads all previously processed event IDs from SQLite to memory for instant set lookup."""
    try:
        with get_db() as conn:
            if fw_id and event_type:
                rows = conn.execute("SELECT event_id FROM processed_events WHERE fw_id = ? AND event_type = ?", (fw_id, event_type)).fetchall()
            elif fw_id:
                rows = conn.execute("SELECT event_id FROM processed_events WHERE fw_id = ?", (fw_id,)).fetchall()
            elif event_type:
                rows = conn.execute("SELECT event_id FROM processed_events WHERE event_type = ?", (event_type,)).fetchall()
            else:
                rows = conn.execute("SELECT event_id FROM processed_events").fetchall()
            return {r["event_id"] for r in rows}
    except Exception as e:
        print(f"[AlertDB] Error loading processed events: {e}")
        return set()

def is_event_processed(event_id: str) -> bool:
    """Checks whether an event UID was already processed and alerted in any previous session."""
    if not event_id:
        return False
    try:
        with get_db() as conn:
            row = conn.execute("SELECT 1 FROM processed_events WHERE event_id = ? LIMIT 1", (event_id,)).fetchone()
            return row is not None
    except Exception:
        return False

def record_processed_event(event_id: str, fw_id: str, event_type: str, timestamp: int = 0):
    """Persists a processed event ID to SQLite so it never triggers duplicate alerts after restart."""
    if not event_id:
        return
    now_ts = int(time.time())
    try:
        with get_db() as conn:
            conn.execute("""
                INSERT OR IGNORE INTO processed_events (event_id, fw_id, event_type, timestamp, created_at)
                VALUES (?, ?, ?, ?, ?)
            """, (event_id, fw_id, event_type, timestamp or now_ts, now_ts))
            conn.commit()
    except Exception as e:
        print(f"[AlertDB] Error recording processed event: {e}")

def record_processed_events_batch(events: List[Tuple[str, str, str, int]]):
    """Batch persists processed event IDs for performance."""
    if not events:
        return
    now_ts = int(time.time())
    data = [(e[0], e[1], e[2], e[3] or now_ts, now_ts) for e in events if e[0]]
    try:
        with get_db() as conn:
            conn.executemany("""
                INSERT OR IGNORE INTO processed_events (event_id, fw_id, event_type, timestamp, created_at)
                VALUES (?, ?, ?, ?, ?)
            """, data)
            conn.commit()
    except Exception as e:
        print(f"[AlertDB] Error batch recording processed events: {e}")

# ==========================================
# SECURITY AUDIT FLAGS (Persisted across tool restarts)
# ==========================================

def save_security_flag(flag: Dict[str, Any]):
    """Saves or updates a security flag in SQLite."""
    now_ts = int(time.time())
    try:
        with get_db() as conn:
            conn.execute("""
                INSERT OR REPLACE INTO security_flags (
                    flag_id, fw_id, timestamp, time_str, src_ip, src_port, dst_port,
                    user, protocol, status, violation_type, severity, message, logdesc,
                    cleared, cleared_at, created_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 0, 0, ?)
            """, (
                flag.get("id"),
                flag.get("fw_id"),
                flag.get("timestamp", now_ts),
                flag.get("time_str", ""),
                flag.get("src_ip", ""),
                flag.get("src_port", 0),
                flag.get("dst_port", 0),
                flag.get("user", "Unknown"),
                flag.get("protocol", ""),
                flag.get("status", ""),
                flag.get("violation_type", ""),
                flag.get("severity", "HIGH"),
                flag.get("message", ""),
                flag.get("logdesc", ""),
                now_ts
            ))
            conn.commit()
    except Exception as e:
        print(f"[AlertDB] Error saving security flag: {e}")

def get_active_security_flags(fw_id: str) -> List[Dict[str, Any]]:
    """Retrieves all active (uncleared) security audit flags for a firewall, newest first."""
    cutoff = get_security_cutoff(fw_id)
    try:
        with get_db() as conn:
            rows = conn.execute("""
                SELECT * FROM security_flags 
                WHERE fw_id = ? AND cleared = 0 AND timestamp > ?
                ORDER BY timestamp DESC LIMIT 100
            """, (fw_id, cutoff)).fetchall()
            return [dict(r) for r in rows]
    except Exception as e:
        print(f"[AlertDB] Error retrieving security flags: {e}")
        return []

def clear_security_flags_db(fw_id: str) -> int:
    """Marks all existing security flags as cleared and updates persistent cutoff timestamp."""
    now_ts = int(time.time())
    try:
        with get_db() as conn:
            cur = conn.execute("""
                UPDATE security_flags 
                SET cleared = 1, cleared_at = ? 
                WHERE fw_id = ? AND cleared = 0
            """, (now_ts, fw_id))
            cleared_count = cur.rowcount

            conn.execute("""
                INSERT INTO cleared_cutoffs (fw_id, security_cutoff, updated_at)
                VALUES (?, ?, ?)
                ON CONFLICT(fw_id) DO UPDATE SET security_cutoff = excluded.security_cutoff, updated_at = excluded.updated_at
            """, (fw_id, now_ts, now_ts))
            conn.commit()
            print(f"[AlertDB] Cleared {cleared_count} security flags for {fw_id} in DB. Cutoff set to {now_ts}.")
            return cleared_count
    except Exception as e:
        print(f"[AlertDB] Error clearing security flags in DB: {e}")
        return 0

def get_security_cutoff(fw_id: str) -> int:
    """Gets the persistent security clearance cutoff timestamp."""
    try:
        with get_db() as conn:
            row = conn.execute("SELECT security_cutoff FROM cleared_cutoffs WHERE fw_id = ?", (fw_id,)).fetchone()
            return int(row["security_cutoff"]) if row else 0
    except Exception:
        return 0

def clear_threat_flags_db(fw_id: str) -> int:
    """Marks threat flags cleared in DB and sets persistent threat cutoff."""
    now_ts = int(time.time())
    try:
        with get_db() as conn:
            conn.execute("""
                INSERT INTO cleared_cutoffs (fw_id, threat_cutoff, updated_at)
                VALUES (?, ?, ?)
                ON CONFLICT(fw_id) DO UPDATE SET threat_cutoff = excluded.threat_cutoff, updated_at = excluded.updated_at
            """, (fw_id, now_ts, now_ts))
            conn.execute("DELETE FROM threat_hits WHERE firewall_id = ?", (fw_id,))
            conn.commit()
            print(f"[AlertDB] Set threat cutoff {now_ts} and cleared threat hits for {fw_id} in DB.")
            return now_ts
    except Exception as e:
        print(f"[AlertDB] Error setting threat cutoff: {e}")
        return now_ts

def get_threat_cutoff(fw_id: str) -> int:
    """Gets the persistent threat clearance cutoff timestamp."""
    try:
        with get_db() as conn:
            row = conn.execute("SELECT threat_cutoff FROM cleared_cutoffs WHERE fw_id = ?", (fw_id,)).fetchone()
            return int(row["threat_cutoff"]) if row else 0
    except Exception:
        return 0

# ==========================================
# DISPATCHED ALERTS PERSISTENCE (Anti-spam cooldown stored in DB)
# ==========================================

def should_send_alert_persistent(
    alert_key: str, 
    alert_type: str = "general", 
    fw_id: str = "", 
    target: str = "", 
    cooldown_minutes: int = 60,
    details: Optional[Dict[str, Any]] = None
) -> Tuple[bool, int, float]:
    """
    Evaluates whether an alert email should be dispatched using persistent SQLite records.
    Persists across process restarts and Ctrl+C.
    
    Returns: (should_send: bool, send_count: int, elapsed_seconds: float)
    """
    now = time.time()
    now_int = int(now)
    cooldown_sec = max(60, int(cooldown_minutes) * 60)
    details_str = json.dumps(details or {})

    try:
        with get_db() as conn:
            row = conn.execute("SELECT * FROM dispatched_alerts WHERE alert_key = ?", (alert_key,)).fetchone()
            
            if not row:
                # Brand new alert condition -> Insert into DB and dispatch immediately
                conn.execute("""
                    INSERT INTO dispatched_alerts (
                        alert_key, alert_type, fw_id, target, first_triggered_ts,
                        last_sent_ts, send_count, status, details_json, updated_at
                    ) VALUES (?, ?, ?, ?, ?, ?, 1, 'firing', ?, ?)
                """, (alert_key, alert_type, fw_id, target, now_int, now_int, details_str, now_int))
                conn.commit()
                return True, 1, 0.0

            # Alert exists in DB -> check cooldown
            last_sent = int(row["last_sent_ts"] or 0)
            send_count = int(row["send_count"] or 1)
            elapsed = now - last_sent

            if elapsed >= cooldown_sec:
                # Cooldown expired -> dispatch repeat reminder alert and update DB
                new_count = send_count + 1
                conn.execute("""
                    UPDATE dispatched_alerts 
                    SET last_sent_ts = ?, send_count = ?, status = 'firing', details_json = ?, updated_at = ?
                    WHERE alert_key = ?
                """, (now_int, new_count, details_str, now_int, alert_key))
                conn.commit()
                return True, new_count, elapsed

            # Condition still firing, but within cooldown window -> SUPPRESS DUPLICATE EMAIL!
            return False, send_count, elapsed
    except Exception as e:
        print(f"[AlertDB] Error in should_send_alert_persistent: {e}")
        # Fail safe to allowing alert if DB fails
        return True, 1, 0.0

def clear_alert_persistent(alert_key: str):
    """Deletes or marks resolved an alert state in SQLite."""
    try:
        with get_db() as conn:
            conn.execute("DELETE FROM dispatched_alerts WHERE alert_key = ?", (alert_key,))
            conn.commit()
    except Exception as e:
        print(f"[AlertDB] Error clearing alert {alert_key}: {e}")

def clear_alert_prefix_persistent(prefix: str):
    """Deletes all alert states starting with prefix from SQLite."""
    try:
        with get_db() as conn:
            conn.execute("DELETE FROM dispatched_alerts WHERE alert_key LIKE ?", (f"{prefix}%",))
            conn.commit()
    except Exception as e:
        print(f"[AlertDB] Error clearing alert prefix {prefix}: {e}")
