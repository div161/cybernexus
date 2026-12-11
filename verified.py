"""Official contact numbers that people on our team copied by hand from the
organisation's own website. Every entry names the source page and the date checked."""
import re
import sqlite3
from datetime import datetime, timezone

import db


def ensure_tables():
    conn = db.connect()
    conn.executescript(
        """
        CREATE TABLE IF NOT EXISTS verified_contacts (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            name TEXT NOT NULL,
            kind TEXT NOT NULL,
            value TEXT NOT NULL,
            source_url TEXT NOT NULL,
            checked_on TEXT,
            UNIQUE(kind, value)
        );
        """
    )
    conn.commit()
    conn.close()
    db.bump_version("verified_version")


def normalise_number(text):
    digits = re.sub(r"\D", "", text or "")
    if len(digits) == 12 and digits.startswith("91"):
        digits = digits[2:]
    if len(digits) == 11 and digits.startswith("0"):
        digits = digits[1:]
    return digits


def add_contact(name, number, source_url):
    name = (name or "").strip()[:80]
    value = normalise_number(number)
    source = (source_url or "").strip()
    if not name or not (4 <= len(value) <= 13):
        return False, "Give the organisation name and a valid number."
    if not re.match(r"^https://\S+$", source):
        return False, "Paste the https:// address of the official page where you found this number."
    conn = db.connect()
    try:
        conn.execute(
            "INSERT INTO verified_contacts (name, kind, value, source_url, checked_on) "
            "VALUES (?, 'phone', ?, ?, ?)",
            (name, value, source[:300], datetime.now(timezone.utc).date().isoformat()),
        )
        conn.commit()
        result = (True, "Added.")
    except sqlite3.IntegrityError:
        result = (False, "That number is already in the list.")
    conn.close()
    if result[0]:
        db.bump_version("verified_version")
    return result


def find_number(number):
    value = normalise_number(number)
    if not value:
        return None
    conn = db.connect()
    row = conn.execute(
        "SELECT * FROM verified_contacts WHERE kind = 'phone' AND value = ?", (value,)
    ).fetchone()
    conn.close()
    return dict(row) if row else None


def all_contacts():
    conn = db.connect()
    rows = conn.execute("SELECT * FROM verified_contacts ORDER BY name").fetchall()
    conn.close()
    return [dict(r) for r in rows]


def remove_contact(contact_id):
    conn = db.connect()
    conn.execute("DELETE FROM verified_contacts WHERE id = ?", (contact_id,))
    conn.commit()
    conn.close()
    db.bump_version("verified_version")


ensure_tables()