"""Persistent scan history in SQLite.

Every scan gets a row when it starts and is updated when it finishes, fails,
or is cancelled, so results survive a server restart and past scans can be
reopened from the UI. Summary columns (counts, model, duration) are stored
separately from the full result so the history list never has to load and
decompress every result document.
"""
import json
import os
import re
import sqlite3
import threading
import time
import zlib
from contextlib import contextmanager
from pathlib import Path

_DEFAULT_DB = Path(__file__).resolve().parent.parent / "webscan_history.db"
DB_PATH = Path(os.getenv("WEBSCAN_DB", str(_DEFAULT_DB)))

# Oldest finished scans beyond this are pruned. 0 keeps everything.
_KEEP = int(os.getenv("WEBSCAN_HISTORY_LIMIT", "200"))

RUNNING, DONE, ERROR, CANCELLED, INTERRUPTED = (
    "running", "done", "error", "cancelled", "interrupted")

_SCHEMA = """
CREATE TABLE IF NOT EXISTS scans (
    id          TEXT PRIMARY KEY,
    created     REAL NOT NULL,
    finished    REAL,
    status      TEXT NOT NULL,
    target      TEXT,
    backend     TEXT,
    model       TEXT,
    options     TEXT,
    rejected    TEXT,
    error       TEXT,
    files       INTEGER,
    functions   INTEGER,
    total       INTEGER,
    actionable  INTEGER,
    high        INTEGER,
    medium      INTEGER,
    low         INTEGER,
    dismissed   INTEGER,
    duration    REAL,
    tokens      INTEGER,
    result      BLOB
);
CREATE INDEX IF NOT EXISTS scans_created ON scans(created DESC);

-- Findings marked as false positives (see core/suppress.py).
CREATE TABLE IF NOT EXISTS suppressions (
    id          INTEGER PRIMARY KEY AUTOINCREMENT,
    created     REAL NOT NULL,
    target      TEXT NOT NULL,
    file        TEXT NOT NULL,
    function    TEXT NOT NULL,
    kind        TEXT NOT NULL,
    vuln_type   TEXT,
    anchor      TEXT NOT NULL DEFAULT '',
    code_hash   TEXT,
    reason      TEXT,
    scan_id     TEXT
);
CREATE INDEX IF NOT EXISTS suppressions_target ON suppressions(target);
"""

_SUMMARY_COLS = ("id", "created", "finished", "status", "target", "backend", "model",
                 "options", "error", "files", "functions", "total", "actionable",
                 "high", "medium", "low", "dismissed", "duration", "tokens")

_init_lock = threading.Lock()
_initialised = False


@contextmanager
def _db():
    """One short-lived connection per operation: safe across scan threads."""
    global _initialised
    conn = sqlite3.connect(DB_PATH, timeout=15)
    conn.row_factory = sqlite3.Row
    try:
        if not _initialised:
            with _init_lock:
                if not _initialised:
                    conn.execute("PRAGMA journal_mode=WAL")
                    conn.executescript(_SCHEMA)
                    _initialised = True
        yield conn
        conn.commit()
    finally:
        conn.close()


def _pack(result: dict) -> bytes:
    return zlib.compress(json.dumps(result, ensure_ascii=False).encode("utf-8"), 6)


def _unpack(blob: bytes | None) -> dict | None:
    if not blob:
        return None
    return json.loads(zlib.decompress(blob).decode("utf-8"))


def _summary(row: sqlite3.Row) -> dict:
    out = {k: row[k] for k in _SUMMARY_COLS}
    out["options"] = json.loads(out["options"] or "{}")
    return out


# ── Writes ─────────────────────────────────────────────────────────────────────

def create(scan_id: str, target: str, backend: str, model: str,
           options: dict, rejected: list[str]) -> None:
    with _db() as conn:
        conn.execute(
            "INSERT INTO scans (id, created, status, target, backend, model, options, rejected)"
            " VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
            (scan_id, time.time(), RUNNING, target, backend, model,
             json.dumps(options), json.dumps(rejected)))


def finish(scan_id: str, result: dict) -> None:
    stats, meta = result.get("stats", {}), result.get("meta", {})
    sev = stats.get("by_severity", {})
    with _db() as conn:
        conn.execute(
            "UPDATE scans SET status=?, finished=?, backend=?, model=?, files=?, functions=?,"
            " total=?, actionable=?, high=?, medium=?, low=?, dismissed=?, duration=?,"
            " tokens=?, result=? WHERE id=?",
            (DONE, time.time(), meta.get("backend"), meta.get("model"),
             meta.get("files_scanned"), meta.get("functions_analysed"),
             stats.get("total"), stats.get("actionable"),
             sev.get("High"), sev.get("Medium"), sev.get("Low"), stats.get("dismissed"),
             meta.get("duration_seconds"), meta.get("tokens_total"),
             _pack(result), scan_id))
    prune()


def update_summary(scan_id: str, result: dict) -> None:
    """Refresh the list columns after the visible findings change (e.g. a
    finding was marked as a false positive). The stored result is untouched."""
    stats = result.get("stats", {})
    sev = stats.get("by_severity", {})
    with _db() as conn:
        conn.execute(
            "UPDATE scans SET total=?, actionable=?, high=?, medium=?, low=?, dismissed=?"
            " WHERE id=?",
            (stats.get("total"), stats.get("actionable"), sev.get("High"),
             sev.get("Medium"), sev.get("Low"), stats.get("dismissed"), scan_id))


def done_ids_for_target(target: str) -> list[str]:
    with _db() as conn:
        rows = conn.execute("SELECT id FROM scans WHERE target=? AND status=?",
                            (target, DONE)).fetchall()
    return [r["id"] for r in rows]


def fail(scan_id: str, status: str, error: str) -> None:
    with _db() as conn:
        conn.execute("UPDATE scans SET status=?, finished=?, error=? WHERE id=?",
                     (status, time.time(), error, scan_id))


def mark_interrupted() -> int:
    """At startup: no scan can still be running, so any 'running' row was cut
    off by a restart or crash."""
    with _db() as conn:
        cur = conn.execute(
            "UPDATE scans SET status=?, finished=?, error=? WHERE status=?",
            (INTERRUPTED, time.time(), "The server stopped before this scan finished.",
             RUNNING))
        return cur.rowcount


def delete(scan_id: str) -> bool:
    with _db() as conn:
        return conn.execute("DELETE FROM scans WHERE id=? AND status<>?",
                            (scan_id, RUNNING)).rowcount > 0


def clear() -> int:
    """Delete every finished scan. Running scans are left alone."""
    with _db() as conn:
        return conn.execute("DELETE FROM scans WHERE status<>?", (RUNNING,)).rowcount


def prune(keep: int = _KEEP) -> int:
    if keep <= 0:
        return 0
    with _db() as conn:
        return conn.execute(
            "DELETE FROM scans WHERE status<>? AND id NOT IN"
            " (SELECT id FROM scans ORDER BY created DESC LIMIT ?)",
            (RUNNING, keep)).rowcount


# ── Reads ──────────────────────────────────────────────────────────────────────

def list_scans(limit: int = 50) -> list[dict]:
    cols = ", ".join(_SUMMARY_COLS)
    with _db() as conn:
        rows = conn.execute(f"SELECT {cols} FROM scans ORDER BY created DESC LIMIT ?",
                            (limit,)).fetchall()
    return [_summary(r) for r in rows]


_GENERIC_TARGET = re.compile(r"^\d+ files?$")


def previous_of(scan_id: str) -> str | None:
    """The most recent finished scan of the same target before this one.

    A loose multi-file upload is labelled just "N files", which says nothing
    about what was scanned, so those are never paired automatically."""
    with _db() as conn:
        row = conn.execute(
            "SELECT p.id, s.target FROM scans s JOIN scans p ON p.target = s.target"
            " WHERE s.id = ? AND p.status = ? AND p.created < s.created"
            " ORDER BY p.created DESC LIMIT 1", (scan_id, DONE)).fetchone()
    if row is None or _GENERIC_TARGET.match(row["target"] or ""):
        return None
    return row["id"]


def recent_meta(model: str, limit: int = 10) -> list[dict]:
    """`meta` of the latest finished scans with this model (newest first)."""
    with _db() as conn:
        rows = conn.execute(
            "SELECT result FROM scans WHERE model=? AND status=? AND result IS NOT NULL"
            " ORDER BY created DESC LIMIT ?", (model, DONE, limit)).fetchall()
    out = []
    for r in rows:
        try:
            out.append((_unpack(r["result"]) or {}).get("meta", {}))
        except Exception:
            continue
    return out


def get(scan_id: str) -> dict | None:
    """Summary plus the full result document (None until the scan is done)."""
    with _db() as conn:
        row = conn.execute("SELECT * FROM scans WHERE id=?", (scan_id,)).fetchone()
    if row is None:
        return None
    out = _summary(row)
    out["rejected"] = json.loads(row["rejected"] or "[]")
    out["result"] = _unpack(row["result"])
    return out
