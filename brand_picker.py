"""Brand groups for the Monitor picker, plus official websites for brands people add."""
import re

import db

# Group name -> brand words. These are the words we search for in the certificate log.
CATEGORIES = {
    "Banks": ["hdfc", "sbi", "icici", "axis", "kotak", "canara", "pnb", "indusind", "idfc"],
    "UPI and payments": ["phonepe", "gpay", "paytm", "bhim", "upi", "mobikwik"],
    "Utilities": ["bescom", "bwssb", "indane"],
    "Telecom": ["jio", "airtel", "bsnl", "vodafone"],
    "Government": ["aadhaar", "epfo", "incometax", "challan", "digilocker", "parivahan"],
    "Delivery and shopping": ["indiapost", "amazon", "flipkart", "delhivery", "bluedart"],
}
CUSTOM_GROUP = "Added by you"
OTHER_GROUP = "Other brands on the watchlist"


def ensure_tables():
    """Create the table for extra brand details. Safe to run every time."""
    conn = db.connect()
    conn.executescript(
        """
        CREATE TABLE IF NOT EXISTS brand_meta (
            brand TEXT PRIMARY KEY,
            official_domain TEXT,
            custom INTEGER
        );
        """
    )
    conn.commit()
    conn.close()
    invalidate_cache()


def clean_domain(text):
    """Turn what a person typed into a plain website name, or '' if it looks wrong."""
    value = (text or "").strip().lower()
    value = re.sub(r"^https?://", "", value)
    value = value.split("/")[0].split("?")[0].strip()
    if value.startswith("www."):
        value = value[4:]
    if re.fullmatch(r"[a-z0-9-]+(\.[a-z0-9-]+)+", value):
        return value
    return ""


_OFFICIAL_DOMAINS_CACHE = None


def invalidate_cache():
    """Clear the cached official domains list."""
    global _OFFICIAL_DOMAINS_CACHE
    _OFFICIAL_DOMAINS_CACHE = None


def official_domains():
    """Official websites that people gave us for their own brands."""
    global _OFFICIAL_DOMAINS_CACHE
    if _OFFICIAL_DOMAINS_CACHE is None:
        conn = db.connect()
        rows = conn.execute(
            "SELECT official_domain FROM brand_meta WHERE official_domain != ''"
        ).fetchall()
        conn.close()
        _OFFICIAL_DOMAINS_CACHE = [r["official_domain"] for r in rows]
    return _OFFICIAL_DOMAINS_CACHE


def remove_brand_meta(brand):
    """Delete brand metadata and invalidate the official domains cache."""
    conn = db.connect()
    conn.execute("DELETE FROM brand_meta WHERE brand = ?", ((brand or "").strip().lower(),))
    conn.commit()
    conn.close()
    invalidate_cache()


def is_official(host):
    """True if this website is the official site of a brand someone added."""
    try:
        host = (host or "").lower().strip()
        for domain in official_domains():
            if host == domain or host.endswith("." + domain):
                return True
    except Exception:
        pass
    return False


def picker_data():
    """Everything the Monitor page needs to draw the brand picker."""
    watch = set(db.get_watchlist())
    conn = db.connect()
    meta = {r["brand"]: dict(r) for r in conn.execute("SELECT * FROM brand_meta").fetchall()}
    conn.close()

    groups = []
    used = set()
    for name, words in CATEGORIES.items():
        items = []
        for word in words:
            items.append({"brand": word, "official": (meta.get(word) or {}).get("official_domain") or ""})
            used.add(word)
        groups.append({"name": name, "brands": items})

    custom = []
    other = []
    for word in sorted(watch):
        if word in used:
            continue
        info = meta.get(word)
        if info and info.get("custom"):
            custom.append({"brand": word, "official": info.get("official_domain") or ""})
        else:
            other.append({"brand": word, "official": (info or {}).get("official_domain") or ""})
    if custom:
        groups.append({"name": CUSTOM_GROUP, "brands": custom})
    if other:
        groups.append({"name": OTHER_GROUP, "brands": other})
    return groups


def add_custom_brand(brand, official_text):
    """Add a brand and, if given, its official website. Returns (ok, message)."""
    brand = (brand or "").strip().lower()
    if not re.fullmatch(r"[a-z0-9]{3,30}", brand):
        return False, "Use 3 to 30 letters or digits for the brand, with no spaces."
    official = clean_domain(official_text)
    if (official_text or "").strip() and not official:
        return False, "That official website doesn't look right. Try something like examplebank.com."

    added = db.add_brand(brand)
    conn = db.connect()
    existing = conn.execute("SELECT 1 FROM brand_meta WHERE brand = ?", (brand,)).fetchone()
    if existing:
        if official:
            conn.execute("UPDATE brand_meta SET official_domain = ? WHERE brand = ?", (official, brand))
    else:
        conn.execute(
            "INSERT INTO brand_meta (brand, official_domain, custom) VALUES (?, ?, ?)",
            (brand, official, 1 if added else 0),
        )
    conn.commit()
    conn.close()
    invalidate_cache()

    if not added and not official:
        return False, "That brand is already on the list."
    if official:
        return True, "Added " + brand + ". Pages on " + official + " will not be flagged."
    return True, ("Added " + brand + ". We don't know its official website, so real pages of this "
                  "brand may show up as suspicious. Add the website to avoid that.")


ensure_tables()