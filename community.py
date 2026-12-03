"""Reports that come from CyberNexus itself, kept apart from reports made by people.
Only people's reports raise a website's risk score."""
from datetime import datetime, timezone

import db


def _now():
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def ensure_tables():
    conn = db.connect()
    conn.executescript(
        """
        CREATE TABLE IF NOT EXISTS agent_reports (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            domain TEXT UNIQUE,
            scam_type TEXT,
            reason TEXT,
            score INTEGER,
            demo INTEGER,
            approved_at TEXT
        );
        """
    )
    conn.commit()
    conn.close()


def add_agent_report(domain, flagged, reason):
    """Save one approved finding. Returns True if it was new."""
    conn = db.connect()
    cur = conn.execute(
        "INSERT OR IGNORE INTO agent_reports "
        "(domain, scam_type, reason, score, demo, approved_at) VALUES (?, ?, ?, ?, ?, ?)",
        (
            domain,
            (flagged or {}).get("scam_type") or "",
            reason,
            int((flagged or {}).get("score") or 0),
            1 if (flagged or {}).get("sample") else 0,
            _now(),
        ),
    )
    added = cur.rowcount > 0
    conn.commit()
    conn.close()
    return added


def people_reports():
    conn = db.connect()
    rows = conn.execute(
        "SELECT id, domain, phone, upi, scam_type, demo, created_at "
        "FROM reports ORDER BY id DESC LIMIT 200"
    ).fetchall()
    conn.close()
    return [dict(r) for r in rows]


def agent_report_rows():
    conn = db.connect()
    rows = conn.execute("SELECT * FROM agent_reports ORDER BY id DESC LIMIT 200").fetchall()
    conn.close()
    return [dict(r) for r in rows]


def clear_demo():
    """Remove demo findings, so sample data never lingers."""
    conn = db.connect()
    conn.execute("DELETE FROM agent_reports WHERE demo = 1")
    conn.commit()
    conn.close()


ensure_tables()