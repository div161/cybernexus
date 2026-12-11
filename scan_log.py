"""A record of every website name the monitor scored, flagged or not."""
from datetime import datetime, timezone

import db


def ensure_tables():
    conn = db.connect()
    conn.executescript(
        """
        CREATE TABLE IF NOT EXISTS scanned (
            domain TEXT PRIMARY KEY,
            brand TEXT,
            score INTEGER,
            top_reason TEXT,
            registered_on TEXT,
            sample INTEGER,
            origin TEXT,
            scanned_at TEXT
        );
        """
    )
    conn.commit()
    conn.close()


def record(host, brand, scored, enrichment, sample, origin):
    """Remember one scored website. Newer scans replace older ones."""
    host = (host or "").strip().lower()
    data = enrichment or {}
    conn = db.connect()
    conn.execute(
        "INSERT OR REPLACE INTO scanned "
        "(domain, brand, score, top_reason, registered_on, sample, origin, scanned_at) "
        "VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
        (
            host,
            brand or "",
            int(scored.get("score") or 0),
            scored.get("top_reason") or "",
            data.get("registered_on") or "",
            1 if sample else 0,
            origin or "",
            datetime.now(timezone.utc).isoformat(timespec="seconds"),
        ),
    )
    conn.commit()
    conn.close()

def record_skipped(host, brand, note):
    """Remember a name the monitor saw but did not score, such as an official website."""
    host = (host or "").strip().lower()
    conn = db.connect()
    conn.execute(
        "INSERT OR REPLACE INTO scanned "
        "(domain, brand, score, top_reason, registered_on, sample, origin, scanned_at) "
        "VALUES (?, ?, 0, ?, '', 0, 'live', ?)",
        (host, brand or "", note, datetime.now(timezone.utc).isoformat(timespec="seconds")),
    )
    conn.commit()
    conn.close()

def record_seen_only(host, brand, note):
    """Remember a name the monitor saw but did not score. Never overwrites a scored row."""
    host = (host or "").strip().lower()
    conn = db.connect()
    conn.execute(
        "INSERT OR IGNORE INTO scanned "
        "(domain, brand, score, top_reason, registered_on, sample, origin, scanned_at) "
        "VALUES (?, ?, NULL, ?, '', 0, 'live', ?)",
        (host, brand or "", note, datetime.now(timezone.utc).isoformat(timespec="seconds")),
    )
    conn.commit()
    conn.close()

def all_rows():
    conn = db.connect()
    rows = conn.execute(
        "SELECT * FROM scanned ORDER BY score DESC, scanned_at DESC LIMIT 500"
    ).fetchall()
    conn.close()
    return [dict(r) for r in rows]


def clear_sample():
    """Remove demo rows, so demo data never lingers."""
    conn = db.connect()
    conn.execute("DELETE FROM scanned WHERE sample = 1")
    conn.commit()
    conn.close()


ensure_tables()