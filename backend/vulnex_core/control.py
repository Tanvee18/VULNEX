"""Persistent, fail-closed kill switch shared by API and worker processes."""
import threading
import time

from . import audit, db

KILL = threading.Event()
_state_lock = threading.Lock()
_cached_engaged = True
_cache_until = 0.0
_CACHE_SECONDS = 1.0


def _invalidate_cache() -> None:
    global _cache_until
    with _state_lock:
        _cache_until = 0.0


def reset_state_cache() -> None:
    """Reset the process-local DB cache; useful after DB reconfiguration and in tests."""
    global _cached_engaged, _cache_until
    with _state_lock:
        _cached_engaged = True
        _cache_until = 0.0


def is_engaged() -> bool:
    """Return persisted state with a one-second cache; database failure blocks egress.

    A local event can make engagement immediate, but cannot be treated as permanent:
    another process may have safely disengaged the persisted switch.
    """
    global _cached_engaged, _cache_until
    now = time.monotonic()
    with _state_lock:
        # Keep direct local event changes fail-closed while preserving refresh of
        # cross-process disengagement after the cache expires.
        if KILL.is_set() and not _cached_engaged:
            _cached_engaged = True
            _cache_until = now + _CACHE_SECONDS
        if now < _cache_until:
            return _cached_engaged
        try:
            with db.read() as conn:
                row = conn.execute("SELECT engaged FROM kill_switch WHERE id=1").fetchone()
            _cached_engaged = bool(row and row["engaged"])
        except Exception:
            # A failed shared-state read must stop scanning, not silently enable egress.
            _cached_engaged = True
        _cache_until = now + _CACHE_SECONDS
        if _cached_engaged:
            KILL.set()
        else:
            KILL.clear()
        return _cached_engaged


def engage_kill_switch(reason: str = "", engaged_by: str = "system") -> None:
    """Persist and audit engagement, then block this process immediately."""
    global _cached_engaged
    KILL.set()
    with db.tx() as conn:
        conn.execute("""INSERT INTO kill_switch(id,engaged,engaged_at,engaged_by,reason)
            VALUES(1,1,CURRENT_TIMESTAMP,?,?) ON CONFLICT(id) DO UPDATE SET
            engaged=1,engaged_at=CURRENT_TIMESTAMP,engaged_by=excluded.engaged_by,reason=excluded.reason""",
            (engaged_by, reason))
        audit.append(engaged_by, "kill_switch.engage", {"reason": reason, "engaged_by": engaged_by}, conn)
    with _state_lock:
        _cached_engaged = True
    _invalidate_cache()


def disengage_kill_switch(reason: str = "", engaged_by: str = "system") -> None:
    """Persist audited disengagement before allowing this process to resume egress."""
    global _cached_engaged
    with db.tx() as conn:
        conn.execute("""INSERT INTO kill_switch(id,engaged,engaged_at,engaged_by,reason)
            VALUES(1,0,CURRENT_TIMESTAMP,?,?) ON CONFLICT(id) DO UPDATE SET
            engaged=0,engaged_at=CURRENT_TIMESTAMP,engaged_by=excluded.engaged_by,reason=excluded.reason""",
            (engaged_by, reason))
        audit.append(engaged_by, "kill_switch.disengage", {"reason": reason, "engaged_by": engaged_by}, conn)
    KILL.clear()
    with _state_lock:
        _cached_engaged = False
    _invalidate_cache()


def load_kill_switch_state() -> None:
    """Synchronize process state in both directions from SQLite at startup."""
    global _cached_engaged
    try:
        with db.read() as conn:
            row = conn.execute("SELECT engaged FROM kill_switch WHERE id=1").fetchone()
        engaged = bool(row and row["engaged"])
    except Exception:
        engaged = True
    if engaged:
        KILL.set()
    else:
        KILL.clear()
    with _state_lock:
        _cached_engaged = engaged
    _invalidate_cache()
