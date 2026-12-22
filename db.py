"""
db.py - VulnProbe SQLite persistence layer. The only file that talks to SQLite.

Every row carries a username. There are no accounts any more, so it is always
db.owner(); the column stays because older databases were written with it.
"""

import hashlib
import os
import json
import sqlite3
from datetime import datetime, timezone

SCRIPT_DIR = os.path.dirname(os.path.abspath(__file__))
DB_PATH = os.environ.get("VULNPROBE_DB") or os.path.join(SCRIPT_DIR, "vulnprobe.db")

SEVERITY_ORDER = ["Critical", "High", "Medium", "Low", "Info"]


def _now() -> str:
    """UTC ISO-8601 timestamp, second precision."""
    return datetime.now(timezone.utc).replace(microsecond=0).isoformat()


def get_conn() -> sqlite3.Connection:
    """Open a connection with row access by column name."""
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA foreign_keys = ON")
    return conn


def init_db() -> None:
    """Create tables if missing."""
    with get_conn() as conn:
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS users (
                id            INTEGER PRIMARY KEY AUTOINCREMENT,
                username      TEXT    UNIQUE NOT NULL,
                email         TEXT,
                password_hash TEXT    NOT NULL,
                role          TEXT    NOT NULL DEFAULT 'user',
                created_at    TEXT    NOT NULL
            )
            """
        )
        _ensure_user_columns(conn)
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS scans (
                id               INTEGER PRIMARY KEY AUTOINCREMENT,
                username         TEXT    NOT NULL,
                target           TEXT    NOT NULL,
                scanner          TEXT    NOT NULL,
                findings_json    TEXT    NOT NULL,
                findings_count   INTEGER NOT NULL,
                severity_summary TEXT    NOT NULL,
                pdf_path         TEXT,
                created_at       TEXT    NOT NULL
            )
            """
        )
        conn.execute(
            "CREATE INDEX IF NOT EXISTS idx_scans_user_time "
            "ON scans (username, created_at DESC)"
        )
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS scheduled_scans (
                id          INTEGER PRIMARY KEY AUTOINCREMENT,
                username    TEXT    NOT NULL,
                target      TEXT    NOT NULL,
                scanner     TEXT    NOT NULL,
                frequency   TEXT    NOT NULL,          -- once | daily | weekly
                params_json TEXT    NOT NULL DEFAULT '{}',
                next_run    TEXT    NOT NULL,          -- naive UTC 'YYYY-MM-DDTHH:MM:SS'
                last_run    TEXT,
                status      TEXT    NOT NULL DEFAULT 'active',  -- active|paused|done
                created_at  TEXT    NOT NULL
            )
            """
        )
        conn.execute(
            "CREATE INDEX IF NOT EXISTS idx_sched_due "
            "ON scheduled_scans (status, next_run)"
        )
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS api_keys (
                id         INTEGER PRIMARY KEY AUTOINCREMENT,
                username   TEXT    NOT NULL,
                key        TEXT    UNIQUE NOT NULL,
                created_at TEXT    NOT NULL,
                last_used  TEXT
            )
            """
        )
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS notifications (
                id         INTEGER PRIMARY KEY AUTOINCREMENT,
                username   TEXT    NOT NULL,
                message    TEXT    NOT NULL,
                link       TEXT,
                read       INTEGER NOT NULL DEFAULT 0,
                created_at TEXT    NOT NULL
            )
            """
        )
        conn.execute(
            "CREATE INDEX IF NOT EXISTS idx_notif_user "
            "ON notifications (username, read, created_at DESC)"
        )

        conn.executescript(
            """
            CREATE TABLE IF NOT EXISTS scope (
                id INTEGER PRIMARY KEY, username TEXT NOT NULL, host TEXT NOT NULL,
                basis TEXT NOT NULL, created_at TEXT NOT NULL, UNIQUE (username, host));
            CREATE TABLE IF NOT EXISTS mail_samples (
                id INTEGER PRIMARY KEY, username TEXT NOT NULL, sender TEXT, subject TEXT,
                signals TEXT NOT NULL, label INTEGER NOT NULL, created_at TEXT NOT NULL);
            CREATE TABLE IF NOT EXISTS viva (
                id INTEGER PRIMARY KEY, username TEXT NOT NULL, question TEXT NOT NULL,
                score REAL NOT NULL, created_at TEXT NOT NULL);
            """
        )
        # API keys used to be stored readable. Replace any that remain with a hash.
        for r in conn.execute("SELECT id, key FROM api_keys WHERE substr(key, 1, 3) = 'vp_'").fetchall():
            conn.execute("UPDATE api_keys SET key = ? WHERE id = ?", (_hash_key(r["key"]), r["id"]))


def _hash_key(key: str) -> str:
    """SHA-256 is enough here: keys are 256 random bits, so there is nothing to guess."""
    return hashlib.sha256(key.encode()).hexdigest()


def _ensure_user_columns(conn) -> None:
    """Add columns introduced after the initial schema to pre-existing DBs."""
    existing = {r["name"] for r in conn.execute("PRAGMA table_info(users)").fetchall()}
    if "email" not in existing:
        conn.execute("ALTER TABLE users ADD COLUMN email TEXT")
    if "role" not in existing:
        conn.execute("ALTER TABLE users ADD COLUMN role TEXT NOT NULL DEFAULT 'admin'")


# ── Owner ─────────────────────────────────────────────────────────────────────

def owner() -> str:
    """The one name everything is saved under.

    VulnProbe used to have accounts. The users table is kept so that scans saved
    by the old admin account still show up; a new install is simply 'local'."""
    with get_conn() as conn:
        row = conn.execute("SELECT username FROM users "
                           "ORDER BY role = 'admin' DESC, id LIMIT 1").fetchone()
    return row["username"] if row else "local"


# ── Scans ─────────────────────────────────────────────────────────────────────

def active_findings(findings: list) -> list:
    """Findings excluding those marked as false positives."""
    return [f for f in (findings or []) if not f.get("false_positive")]


def severity_summary(findings: list) -> dict:
    """Count findings by severity, ordered Critical→Info.

    False-positive findings are excluded so dashboard, trend, and report
    totals all reflect confirmed issues only.
    """
    summary = {s: 0 for s in SEVERITY_ORDER}
    for f in active_findings(findings):
        sev = str(f.get("severity", "Info")).title()
        if sev not in summary:
            summary[sev] = 0
        summary[sev] += 1
    return summary


def save_scan(username, scanner, target, findings, pdf_path=None) -> int:
    """Persist one scan run; return the new scan id."""
    findings = findings or []
    with get_conn() as conn:
        cur = conn.execute(
            "INSERT INTO scans "
            "(username, target, scanner, findings_json, findings_count, "
            " severity_summary, pdf_path, created_at) "
            "VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
            (
                username,
                target,
                scanner,
                json.dumps(findings),
                len(active_findings(findings)),
                json.dumps(severity_summary(findings)),
                pdf_path,
                _now(),
            ),
        )
        return cur.lastrowid


def update_scan_findings(scan_id: int, findings: list) -> None:
    """Overwrite a scan's findings JSON and recompute count + severity summary.

    Used when a finding is edited in place (false-positive toggle, analyst note).
    """
    findings = findings or []
    with get_conn() as conn:
        conn.execute(
            "UPDATE scans SET findings_json = ?, findings_count = ?, "
            "severity_summary = ? WHERE id = ?",
            (
                json.dumps(findings),
                len(active_findings(findings)),
                json.dumps(severity_summary(findings)),
                scan_id,
            ),
        )


def set_scan_pdf(scan_id: int, pdf_path: str) -> None:
    """Attach a generated PDF path to an existing scan row."""
    with get_conn() as conn:
        conn.execute(
            "UPDATE scans SET pdf_path = ? WHERE id = ?", (pdf_path, scan_id)
        )


def delete_scan(scan_id: int) -> None:
    """Permanently remove a scan row."""
    with get_conn() as conn:
        conn.execute("DELETE FROM scans WHERE id = ?", (scan_id,))


def get_scan(scan_id: int):
    """Return a single scan row (with findings parsed) or None."""
    with get_conn() as conn:
        row = conn.execute("SELECT * FROM scans WHERE id = ?", (scan_id,)).fetchone()
    return _scan_to_dict(row) if row else None


def get_scans(username: str, limit: int = 50) -> list:
    """Return recent scans for a user, newest first."""
    with get_conn() as conn:
        rows = conn.execute(
            "SELECT * FROM scans WHERE username = ? "
            "ORDER BY created_at DESC, id DESC LIMIT ?",
            (username, limit),
        ).fetchall()
    return [_scan_to_dict(r) for r in rows]


def get_stats(username: str) -> dict:
    """Aggregate dashboard stats for a user."""
    with get_conn() as conn:
        rows = conn.execute(
            "SELECT findings_count, severity_summary FROM scans WHERE username = ?",
            (username,),
        ).fetchall()

    total_findings = 0
    severity = {s: 0 for s in SEVERITY_ORDER}
    for r in rows:
        total_findings += r["findings_count"]
        try:
            for sev, n in json.loads(r["severity_summary"]).items():
                severity[sev] = severity.get(sev, 0) + n
        except (json.JSONDecodeError, TypeError):
            continue

    return {
        "total_scans": len(rows),
        "total_findings": total_findings,
        "severity": severity,
    }


def _scan_to_dict(row) -> dict:
    """Convert a scans row to a plain dict with parsed JSON fields."""
    try:
        findings = json.loads(row["findings_json"])
    except (json.JSONDecodeError, TypeError):
        findings = []
    try:
        summary = json.loads(row["severity_summary"])
    except (json.JSONDecodeError, TypeError):
        summary = {}
    return {
        "id": row["id"],
        "username": row["username"],
        "target": row["target"],
        "scanner": row["scanner"],
        "findings": findings,
        "findings_count": row["findings_count"],
        "severity_summary": summary,
        "pdf_path": row["pdf_path"],
        "created_at": row["created_at"],
    }


# ── Scheduled scans ────────────────────────────────────────────────────────────

def _row_to_sched(row) -> dict:
    try:
        params = json.loads(row["params_json"])
    except (json.JSONDecodeError, TypeError):
        params = {}
    return {
        "id": row["id"],
        "username": row["username"],
        "target": row["target"],
        "scanner": row["scanner"],
        "frequency": row["frequency"],
        "params": params,
        "next_run": row["next_run"],
        "last_run": row["last_run"],
        "status": row["status"],
        "created_at": row["created_at"],
    }


def create_scheduled_scan(username, target, scanner, frequency, next_run, params=None) -> int:
    """Insert a new scheduled scan; return its id."""
    with get_conn() as conn:
        cur = conn.execute(
            "INSERT INTO scheduled_scans "
            "(username, target, scanner, frequency, params_json, next_run, status, created_at) "
            "VALUES (?, ?, ?, ?, ?, ?, 'active', ?)",
            (
                username,
                target,
                scanner,
                frequency,
                json.dumps(params or {}),
                next_run,
                _now(),
            ),
        )
        return cur.lastrowid


def get_scheduled_scans(username=None) -> list:
    """All scheduled scans (admin view) when username is None, else one user's."""
    with get_conn() as conn:
        if username is None:
            rows = conn.execute(
                "SELECT * FROM scheduled_scans ORDER BY next_run ASC"
            ).fetchall()
        else:
            rows = conn.execute(
                "SELECT * FROM scheduled_scans WHERE username = ? ORDER BY next_run ASC",
                (username,),
            ).fetchall()
    return [_row_to_sched(r) for r in rows]


def get_scheduled_scan(sched_id: int):
    with get_conn() as conn:
        row = conn.execute(
            "SELECT * FROM scheduled_scans WHERE id = ?", (sched_id,)
        ).fetchone()
    return _row_to_sched(row) if row else None


def get_due_scheduled_scans(now_str: str) -> list:
    """Active schedules whose next_run has passed."""
    with get_conn() as conn:
        rows = conn.execute(
            "SELECT * FROM scheduled_scans "
            "WHERE status = 'active' AND next_run <= ? ORDER BY next_run ASC",
            (now_str,),
        ).fetchall()
    return [_row_to_sched(r) for r in rows]


def mark_scheduled_run(sched_id: int, last_run: str, next_run: str, status: str) -> None:
    """Record a completed run: update last_run, the new next_run, and status."""
    with get_conn() as conn:
        conn.execute(
            "UPDATE scheduled_scans SET last_run = ?, next_run = ?, status = ? WHERE id = ?",
            (last_run, next_run, status, sched_id),
        )


def set_scheduled_status(sched_id: int, status: str) -> None:
    with get_conn() as conn:
        conn.execute(
            "UPDATE scheduled_scans SET status = ? WHERE id = ?", (status, sched_id)
        )


def delete_scheduled_scan(sched_id: int) -> None:
    with get_conn() as conn:
        conn.execute("DELETE FROM scheduled_scans WHERE id = ?", (sched_id,))


# ── API keys ───────────────────────────────────────────────────────────────────

def create_api_key(username: str, key: str) -> int:
    """Store a new API key for a user (one active key per user — older are removed)."""
    with get_conn() as conn:
        conn.execute("DELETE FROM api_keys WHERE username = ?", (username,))
        cur = conn.execute(
            "INSERT INTO api_keys (username, key, created_at) VALUES (?, ?, ?)",
            (username, _hash_key(key), _now()),
        )
        return cur.lastrowid


def get_api_key_for_user(username: str):
    with get_conn() as conn:
        return conn.execute(
            "SELECT * FROM api_keys WHERE username = ? ORDER BY id DESC LIMIT 1",
            (username,),
        ).fetchone()


def use_api_key(key: str) -> bool:
    """True if *key* is valid. Also records when it was last used."""
    with get_conn() as conn:
        cur = conn.execute("UPDATE api_keys SET last_used = ? WHERE key = ? AND username = ?",
                           (_now(), _hash_key(key), owner()))
        return cur.rowcount > 0


def revoke_api_key(username: str) -> None:
    with get_conn() as conn:
        conn.execute("DELETE FROM api_keys WHERE username = ?", (username,))


# ── Notifications ──────────────────────────────────────────────────────────────

def create_notification(username: str, message: str, link: str = None) -> int:
    with get_conn() as conn:
        cur = conn.execute(
            "INSERT INTO notifications (username, message, link, read, created_at) "
            "VALUES (?, ?, ?, 0, ?)",
            (username, message, link, _now()),
        )
        return cur.lastrowid


def get_unread_notifications(username: str) -> list:
    with get_conn() as conn:
        rows = conn.execute(
            "SELECT * FROM notifications WHERE username = ? AND read = 0 "
            "ORDER BY created_at DESC, id DESC",
            (username,),
        ).fetchall()
    return [dict(r) for r in rows]


def get_recent_notifications(username: str, limit: int = 15) -> list:
    with get_conn() as conn:
        rows = conn.execute(
            "SELECT * FROM notifications WHERE username = ? "
            "ORDER BY created_at DESC, id DESC LIMIT ?",
            (username, limit),
        ).fetchall()
    return [dict(r) for r in rows]


def mark_notification_read(notif_id: int, username: str) -> None:
    with get_conn() as conn:
        conn.execute(
            "UPDATE notifications SET read = 1 WHERE id = ? AND username = ?",
            (notif_id, username),
        )


def mark_all_notifications_read(username: str) -> None:
    with get_conn() as conn:
        conn.execute(
            "UPDATE notifications SET read = 1 WHERE username = ?", (username,)
        )


# ── Permitted targets, labelled mail, viva scores ─────────────────────────────

def get_scope(username: str) -> list:
    with get_conn() as conn:
        return [dict(r) for r in conn.execute(
            "SELECT * FROM scope WHERE username = ? ORDER BY host", (username,))]


def add_scope(username: str, host: str, basis: str) -> None:
    with get_conn() as conn:
        conn.execute("INSERT OR REPLACE INTO scope (username, host, basis, created_at) "
                     "VALUES (?, ?, ?, ?)", (username, host, basis, _now()))


def remove_scope(username: str, scope_id: int) -> None:
    with get_conn() as conn:
        conn.execute("DELETE FROM scope WHERE id = ? AND username = ?", (scope_id, username))


def add_mail_sample(username, sender, subject, signals, label) -> None:
    with get_conn() as conn:
        conn.execute("INSERT INTO mail_samples (username, sender, subject, signals, label, created_at) "
                     "VALUES (?, ?, ?, ?, ?, ?)",
                     (username, sender[:200], subject[:200], json.dumps(sorted(signals)), int(label), _now()))


def get_mail_samples(username: str) -> list:
    with get_conn() as conn:
        rows = conn.execute("SELECT * FROM mail_samples WHERE username = ? ORDER BY id",
                            (username,)).fetchall()
    return [(set(json.loads(r["signals"])), r["label"]) for r in rows]


def add_viva(username: str, question: str, score: float) -> None:
    with get_conn() as conn:
        conn.execute("INSERT INTO viva (username, question, score, created_at) VALUES (?, ?, ?, ?)",
                     (username, question, score, _now()))


def get_viva(username: str) -> dict:
    """question id -> latest score"""
    with get_conn() as conn:
        rows = conn.execute("SELECT question, score FROM viva WHERE username = ? ORDER BY id",
                            (username,)).fetchall()
    return {r["question"]: r["score"] for r in rows}
