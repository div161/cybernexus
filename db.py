"""SQLite storage for CyberNexus. No ORM, just the built-in sqlite3 module."""

import os
import sqlite3
from datetime import datetime, timedelta, timezone

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
DATA_DIR = os.path.join(BASE_DIR, "data")
DB_PATH = os.path.join(DATA_DIR, "cybernexus.db")

# How long an external lookup can be reused. After this we ask again.
CACHE_HOURS = 24


def connect():
    """Open the database file and return rows as dictionaries."""
    os.makedirs(os.path.dirname(DB_PATH) or ".", exist_ok=True)
    conn = sqlite3.connect(DB_PATH, timeout=15)
    conn.execute("PRAGMA journal_mode=WAL;")
    conn.execute("PRAGMA busy_timeout=15000;")
    conn.row_factory = sqlite3.Row
    return conn


def init_db(default_watchlist=None):
    """Create tables and seed the watchlist the first time we run."""
    conn = connect()
    conn.executescript(
        """
        CREATE TABLE IF NOT EXISTS cache (
            key TEXT PRIMARY KEY,
            value TEXT NOT NULL,
            fetched_at TEXT NOT NULL
        );

        CREATE TABLE IF NOT EXISTS watchlist (
            brand TEXT PRIMARY KEY
        );

        CREATE TABLE IF NOT EXISTS seen_domains (
            domain TEXT PRIMARY KEY,
            seen_at TEXT NOT NULL
        );

        CREATE TABLE IF NOT EXISTS flagged (
            domain TEXT PRIMARY KEY,
            brand TEXT,
            score INTEGER,
            reasons TEXT,
            top_reason TEXT,
            status TEXT,
            registered_on TEXT,
            registrar TEXT,
            hosted_by TEXT,
            country TEXT,
            cert_issuer TEXT,
            cert_issued TEXT,
            vt_result TEXT,
            ip TEXT,
            scam_type TEXT,
            sample INTEGER,
            origin TEXT,
            first_seen TEXT,
            last_seen TEXT
        );

        CREATE TABLE IF NOT EXISTS reports (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            domain TEXT,
            phone TEXT,
            upi TEXT,
            scam_type TEXT,
            masked_message TEXT,
            demo INTEGER,
            batch TEXT,
            created_at TEXT
        );

        CREATE TABLE IF NOT EXISTS meta (
            key TEXT PRIMARY KEY,
            value TEXT
        );

        CREATE INDEX IF NOT EXISTS idx_reports_domain ON reports(domain);
        CREATE INDEX IF NOT EXISTS idx_reports_phone ON reports(phone);
        CREATE INDEX IF NOT EXISTS idx_reports_upi ON reports(upi);
        """
    )
    if default_watchlist:
        count = conn.execute("SELECT COUNT(*) AS n FROM watchlist").fetchone()["n"]
        if count == 0:
            for brand in default_watchlist:
                conn.execute(
                    "INSERT INTO watchlist (brand) VALUES (?)",
                    (brand.lower(),),
                )
    conn.commit()
    conn.close()


def _now():
    """Current local time as a short ISO string."""
    return datetime.now().astimezone().isoformat(timespec="seconds")


def cache_get(key, max_hours=CACHE_HOURS):
    """Return a cached response if it is still younger than max_hours."""
    conn = connect()
    row = conn.execute("SELECT value, fetched_at FROM cache WHERE key = ?", (key,)).fetchone()
    conn.close()
    if row is None:
        return None
    try:
        fetched = datetime.fromisoformat(row["fetched_at"])
    except ValueError:
        return None
    if fetched.tzinfo is None:
        fetched = fetched.replace(tzinfo=timezone.utc)
    age = datetime.now(timezone.utc) - fetched.astimezone(timezone.utc)
    if age > timedelta(hours=max_hours):
        return None
    return row["value"]


def cache_set(key, value):
    """Save an external response so the demo still works if the network drops."""
    conn = connect()
    conn.execute(
        """
        INSERT INTO cache (key, value, fetched_at)
        VALUES (?, ?, ?)
        ON CONFLICT(key) DO UPDATE SET value = excluded.value, fetched_at = excluded.fetched_at
        """,
        (key, value, datetime.now(timezone.utc).isoformat(timespec="seconds")),
    )
    conn.commit()
    conn.close()


def _ensure_meta(conn):
    conn.execute("CREATE TABLE IF NOT EXISTS meta (key TEXT PRIMARY KEY, value TEXT)")


def meta_get(key, default=None):
    """Read one small setting, such as the last scan time."""
    conn = connect()
    _ensure_meta(conn)
    row = conn.execute("SELECT value FROM meta WHERE key = ?", (key,)).fetchone()
    conn.close()
    if row is None:
        return default
    return row["value"]


def meta_set(key, value):
    """Save one small setting."""
    conn = connect()
    _ensure_meta(conn)
    conn.execute(
        """
        INSERT INTO meta (key, value) VALUES (?, ?)
        ON CONFLICT(key) DO UPDATE SET value = excluded.value
        """,
        (key, str(value)),
    )
    conn.commit()
    conn.close()


def bump_version(key):
    """Increment an integer version counter in meta and return the new string value."""
    current = meta_get(key, "0")
    try:
        nxt = int(current) + 1
    except (TypeError, ValueError):
        nxt = 1
    val = str(nxt)
    meta_set(key, val)
    return val


def get_watchlist():
    """Return the brand words we currently watch, in alphabetical order."""
    conn = connect()
    rows = conn.execute("SELECT brand FROM watchlist ORDER BY brand").fetchall()
    conn.close()
    brands = []
    for row in rows:
        brands.append(row["brand"])
    return brands


def add_brand(brand):
    """Add one brand word. Returns False if it was already there."""
    conn = connect()
    try:
        conn.execute("INSERT INTO watchlist (brand) VALUES (?)", (brand.lower(),))
        conn.commit()
        added = True
    except sqlite3.IntegrityError:
        added = False
    conn.close()
    return added


def remove_brand(brand):
    """Remove one brand word from the watchlist."""
    conn = connect()
    conn.execute("DELETE FROM watchlist WHERE brand = ?", (brand.lower(),))
    conn.commit()
    conn.close()


def has_seen(domain):
    """True if a live scan already considered this website name."""
    conn = connect()
    row = conn.execute(
        "SELECT domain FROM seen_domains WHERE domain = ?",
        (domain.lower(),),
    ).fetchone()
    conn.close()
    return row is not None


def mark_seen(domain):
    """Remember a website name so the next live scan can skip it."""
    conn = connect()
    conn.execute(
        """
        INSERT INTO seen_domains (domain, seen_at) VALUES (?, ?)
        ON CONFLICT(domain) DO NOTHING
        """,
        (domain.lower(), _now()),
    )
    conn.commit()
    conn.close()


def get_flagged(domain):
    """Return one flagged website, or None."""
    conn = connect()
    row = conn.execute("SELECT * FROM flagged WHERE domain = ?", (domain.lower(),)).fetchone()
    conn.close()
    if row is None:
        return None
    return dict(row)


def upsert_flagged(row):
    """Insert or refresh a flagged website. A reviewer's status is kept."""
    conn = connect()
    existing = conn.execute(
        "SELECT status, first_seen, origin, sample FROM flagged WHERE domain = ?",
        (row["domain"].lower(),),
    ).fetchone()
    status = row.get("status") or "new"
    first_seen = row.get("first_seen") or _now()
    origin = row.get("origin") or "live"
    sample = 1 if row.get("sample") else 0
    if existing is not None:
        status = existing["status"]
        first_seen = existing["first_seen"]
        # A live scan should not wipe the "this came from the sample file" mark.
        if existing["origin"] in ("replay", "demo-seed") and origin == "live":
            origin = existing["origin"]
            sample = existing["sample"]
    conn.execute(
        """
        INSERT INTO flagged (
            domain, brand, score, reasons, top_reason, status, registered_on,
            registrar, hosted_by, country, cert_issuer, cert_issued, vt_result,
            ip, scam_type, sample, origin, first_seen, last_seen
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
        ON CONFLICT(domain) DO UPDATE SET
            brand = excluded.brand,
            score = excluded.score,
            reasons = excluded.reasons,
            top_reason = excluded.top_reason,
            status = excluded.status,
            registered_on = excluded.registered_on,
            registrar = excluded.registrar,
            hosted_by = excluded.hosted_by,
            country = excluded.country,
            cert_issuer = excluded.cert_issuer,
            cert_issued = excluded.cert_issued,
            vt_result = excluded.vt_result,
            ip = excluded.ip,
            scam_type = excluded.scam_type,
            sample = excluded.sample,
            origin = excluded.origin,
            first_seen = excluded.first_seen,
            last_seen = excluded.last_seen
        """,
        (
            row["domain"].lower(),
            row.get("brand") or "",
            int(row.get("score") or 0),
            row.get("reasons") or "[]",
            row.get("top_reason") or "",
            status,
            row.get("registered_on") or "",
            row.get("registrar") or "",
            row.get("hosted_by") or "",
            row.get("country") or "",
            row.get("cert_issuer") or "",
            row.get("cert_issued") or "",
            row.get("vt_result") or "",
            row.get("ip") or "",
            row.get("scam_type") or "other",
            sample,
            origin,
            first_seen,
            _now(),
        ),
    )
    conn.commit()
    conn.close()


def update_status(domain, status):
    """Set a flagged website to new, reviewed, or ignored."""
    if status not in ("new", "reviewed", "ignored"):
        return
    conn = connect()
    conn.execute(
        "UPDATE flagged SET status = ? WHERE domain = ?",
        (status, domain.lower()),
    )
    conn.commit()
    conn.close()


def update_vt(domain, vt_text, score, reasons, top_reason):
    """Store a VirusTotal result and the score after that result is included."""
    conn = connect()
    conn.execute(
        """
        UPDATE flagged
        SET vt_result = ?, score = ?, reasons = ?, top_reason = ?
        WHERE domain = ?
        """,
        (vt_text, int(score), reasons, top_reason, domain.lower()),
    )
    conn.commit()
    conn.close()


def all_flagged():
    """Return every flagged website, newest first."""
    conn = connect()
    rows = conn.execute(
        "SELECT * FROM flagged ORDER BY last_seen DESC"
    ).fetchall()
    conn.close()
    return [dict(row) for row in rows]


def report_count(kind, value):
    """Count community reports for one domain, phone number, or UPI ID."""
    if not value:
        return 0
    column = {"domain": "domain", "phone": "phone", "upi": "upi"}.get(kind)
    if column is None:
        return 0
    conn = connect()
    row = conn.execute(
        f"SELECT COUNT(*) AS n FROM reports WHERE {column} = ?",
        (value,),
    ).fetchone()
    conn.close()
    return int(row["n"])


def add_report(domain, phone, upi, scam_type, masked_message, demo, batch):
    """Save one report. Only indicators and a masked message are stored."""
    conn = connect()
    cursor = conn.execute(
        """
        INSERT INTO reports (
            domain, phone, upi, scam_type, masked_message, demo, batch, created_at
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?)
        """,
        (
            domain or "",
            phone or "",
            upi or "",
            scam_type or "other",
            masked_message or "",
            1 if demo else 0,
            batch or "",
            _now(),
        ),
    )
    report_id = cursor.lastrowid
    conn.commit()
    conn.close()
    bump_version("reports_version")
    return report_id


def all_reports():
    """Return every community report, oldest first."""
    conn = connect()
    rows = conn.execute("SELECT * FROM reports ORDER BY id").fetchall()
    conn.close()
    return [dict(row) for row in rows]


def demo_report_count():
    """How many seeded demo reports are currently stored."""
    conn = connect()
    row = conn.execute("SELECT COUNT(*) AS n FROM reports WHERE demo = 1").fetchone()
    conn.close()
    return int(row["n"])


def clear_demo_data():
    """Remove seeded demo reports and the flagged rows that were added only for them."""
    conn = connect()
    conn.execute("DELETE FROM reports WHERE demo = 1")
    conn.execute("DELETE FROM flagged WHERE origin = 'demo-seed'")
    conn.commit()
    conn.close()
    bump_version("reports_version")


def demo_data_present():
    """True when any demo report or sample flagged website is in the database."""
    conn = connect()
    reports = conn.execute("SELECT 1 FROM reports WHERE demo = 1 LIMIT 1").fetchone()
    flagged = conn.execute("SELECT 1 FROM flagged WHERE sample = 1 LIMIT 1").fetchone()
    conn.close()
    return reports is not None or flagged is not None
