"""External lookups for CyberNexus.

Each lookup has a timeout. If it fails, the caller shows "couldn't check"
and the rest of the page still works. Successful answers are cached for 24 hours.
Demo and replay domains are never looked up.
The VirusTotal key is read from the environment and is never printed.
"""

import concurrent.futures
import ipaddress
import json
import os
import socket
import threading
import time
from datetime import datetime, timezone
from urllib.parse import urlsplit

import requests
from dotenv import load_dotenv

import db
import engine

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
load_dotenv(os.path.join(BASE_DIR, ".env"))

USER_AGENT = "CyberNexus/1.0 (college project; local phishing checker)"
REPLAY_PATH = os.path.join(BASE_DIR, "data", "replay_domains.json")
VT_GAP_SECONDS = 16

# Filled once, the first time we need the sample list.
_SAMPLE_DOMAINS = None
_REPLAY_ROWS = None
_DNS_EXECUTOR = concurrent.futures.ThreadPoolExecutor(max_workers=4)
_OPENPHISH_LOCK = threading.Lock()
_OPENPHISH_CACHE = None  # (urls_set, hosts_set, loaded_at)
OPENPHISH_URLS = (
    "https://raw.githubusercontent.com/openphish/public_feed/refs/heads/main/feed.txt",
    "https://openphish.com/feed.txt",
)


def _timeout(seconds):
    """Keep every network call inside the 8 to 15 second window."""
    if seconds < 8:
        return 8
    if seconds > 15:
        return 15
    return seconds


def load_replay_rows():
    """Read the saved certificate-log sample. Dates in the file are day counts."""
    global _REPLAY_ROWS
    if _REPLAY_ROWS is not None:
        return _REPLAY_ROWS
    _REPLAY_ROWS = []
    try:
        with open(REPLAY_PATH, "r", encoding="utf-8") as handle:
            payload = json.load(handle)
    except (OSError, ValueError):
        return _REPLAY_ROWS
    rows = payload.get("domains") if isinstance(payload, dict) else None
    if not isinstance(rows, list):
        return _REPLAY_ROWS
    for row in rows:
        if isinstance(row, dict) and row.get("domain"):
            _REPLAY_ROWS.append(row)
    return _REPLAY_ROWS


def sample_domain_set():
    """Domains that must never trigger a live lookup."""
    global _SAMPLE_DOMAINS
    if _SAMPLE_DOMAINS is not None:
        return _SAMPLE_DOMAINS
    names = set()
    for domain in engine.DEMO_ENRICHMENT:
        names.add(domain.lower())
    for row in load_replay_rows():
        names.add(str(row.get("domain", "")).lower())
    _SAMPLE_DOMAINS = names
    return names


def is_sample_domain(domain):
    """True for built-in examples and for names in the replay file."""
    if not domain:
        return False
    name = domain.lower().strip(".")
    if name.startswith("www."):
        name = name[4:]
    samples = sample_domain_set()
    if name in samples:
        return True
    # Also block subdomains of a sample name, such as www or login.
    for sample in samples:
        if name.endswith("." + sample):
            return True
    return False


def replay_by_domain():
    """A dict of the replay file, keyed by domain."""
    found = {}
    for row in load_replay_rows():
        found[str(row["domain"]).lower()] = row
    return found


def _parse_when(value):
    """Read a date from RDAP or crt.sh. Returns None if it is not a date."""
    if not value or not isinstance(value, str):
        return None
    text = value.strip()
    if text.endswith("Z"):
        text = text[:-1] + "+00:00"
    if "." in text:
        # Drop fractional seconds so older parsers stay happy.
        head, tail = text.split(".", 1)
        plus = tail.find("+")
        minus = tail.find("-")
        zone_at = -1
        if plus >= 0:
            zone_at = plus
        if minus >= 0 and (zone_at < 0 or minus < zone_at):
            zone_at = minus
        if zone_at >= 0:
            text = head + tail[zone_at:]
        else:
            text = head
    try:
        parsed = datetime.fromisoformat(text)
    except ValueError:
        parsed = None
        for pattern in ("%Y-%m-%dT%H:%M:%S", "%Y-%m-%d"):
            try:
                parsed = datetime.strptime(text[:19] if "T" in pattern else text[:10], pattern)
                break
            except ValueError:
                parsed = None
        if parsed is None:
            return None
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=timezone.utc)
    return parsed


def _days_ago(parsed):
    """Whole days from a date until now."""
    if parsed is None:
        return None
    now = datetime.now(timezone.utc)
    seconds = (now - parsed.astimezone(timezone.utc)).total_seconds()
    if seconds < 0:
        return 0
    return int(seconds // 86400)


def _short_issuer(name):
    """Pull the organisation out of a long certificate issuer string."""
    if not name:
        return ""
    text = str(name)
    for key in ("CN=", "O="):
        if key in text:
            part = text.split(key, 1)[1]
            part = part.split(",", 1)[0].strip()
            if part:
                return part
    if len(text) > 80:
        return text[:80]
    return text


def _public_ip(ip_text):
    """False for localhost and private addresses. We do not send those to ip-api."""
    try:
        address = ipaddress.ip_address(ip_text)
    except ValueError:
        return False
    if address.is_private or address.is_loopback or address.is_link_local:
        return False
    if address.is_multicast or address.is_reserved or address.is_unspecified:
        return False
    return True


def _vt_allowed():
    """Free VirusTotal allows about 4 calls a minute. We wait 16 seconds."""
    last = db.meta_get("vt_last_call", "")
    if not last:
        return True
    try:
        last_number = float(last)
    except ValueError:
        return True
    return (datetime.now().timestamp() - last_number) >= VT_GAP_SECONDS


def _remember_vt_call():
    """Record that we just contacted VirusTotal."""
    db.meta_set("vt_last_call", str(datetime.now().timestamp()))


def certificates_query(query, cache_key, timeout):
    """Ask crt.sh for certificate rows. None means the log did not answer."""
    cached = db.cache_get(cache_key)
    if cached is not None:
        try:
            data = json.loads(cached)
        except ValueError:
            data = None
        if isinstance(data, list):
            return data
    try:
        crt_timeout = max(8, min(int(timeout), 45))
        response = requests.get(
            "https://crt.sh/",
            params={"q": query, "output": "json"},
            headers={"User-Agent": USER_AGENT},
            timeout=crt_timeout,
        )
    except requests.RequestException:
        return None
    if response.status_code != 200:
        return None
    try:
        data = response.json()
    except ValueError:
        return None
    if not isinstance(data, list):
        return None
    # Keep the newest rows only, so one huge answer cannot fill the database.
    def sort_key(row):
        if isinstance(row, dict):
            return str(row.get("not_before") or "")
        return ""

    data.sort(key=sort_key, reverse=True)
    trimmed = data[:100]
    try:
        db.cache_set(cache_key, json.dumps(trimmed))
    except (TypeError, ValueError):
        pass
    return trimmed


def certificates_for_brand(brand, timeout=12):
    """Certificate log search for names that contain a brand word."""
    if not brand:
        return None
    query = "%" + brand + "%"
    return certificates_query(query, "crt:brand:" + brand.lower(), timeout)


def certificate_for_domain(domain, timeout=12):
    """The newest certificate we can see for one website."""
    if not domain or is_sample_domain(domain):
        return None
    rows = certificates_query(domain, "crt:domain:" + domain.lower(), timeout)
    if not rows:
        return None
    newest = None
    newest_when = None
    for row in rows:
        if not isinstance(row, dict):
            continue
        parsed = _parse_when(row.get("not_before"))
        if newest is None or (parsed is not None and (newest_when is None or parsed > newest_when)):
            newest = row
            newest_when = parsed
    if newest is None:
        return None
    issued = ""
    if newest_when is not None:
        issued = newest_when.date().isoformat()
    return {
        "issuer": _short_issuer(newest.get("issuer_name")),
        "cert_days": _days_ago(newest_when),
        "cert_on": issued,
    }


def names_from_certificates(rows, limit):
    """Take the newest website names out of a crt.sh answer."""
    details = {}
    if not rows:
        return [], details
    ordered = sorted(
        rows,
        key=lambda row: str(row.get("not_before") or "") if isinstance(row, dict) else "",
        reverse=True,
    )
    names = []
    seen = set()
    for row in ordered:
        if not isinstance(row, dict):
            continue
        raw_names = str(row.get("name_value") or "")
        for part in raw_names.splitlines():
            name = part.strip().lower()
            if name.startswith("*."):
                name = name[2:]
            name = name.strip(".")
            if not name or " " in name or "@" in name or "*" in name:
                continue
            if "." not in name or not engine.looks_like_domain(name):
                continue
            if name in seen:
                continue
            seen.add(name)
            names.append(name)
            details[name] = {
                "issuer": _short_issuer(row.get("issuer_name")),
                "not_before": row.get("not_before") or "",
            }
            if len(names) >= limit:
                return names, details
    return names, details


def _vcard_name(entity):
    """Read the display name from an RDAP contact card."""
    vcard = entity.get("vcardArray") if isinstance(entity, dict) else None
    if not isinstance(vcard, list) or len(vcard) < 2:
        return ""
    entries = vcard[1]
    if not isinstance(entries, list):
        return ""
    for entry in entries:
        if isinstance(entry, list) and len(entry) >= 4 and entry[0] == "fn":
            if entry[3]:
                return str(entry[3])
    return ""


def _registrar_from_entity(entity):
    """Return the registrar name if this RDAP entity is the registrar."""
    if not isinstance(entity, dict):
        return ""
    roles = entity.get("roles") or []
    is_registrar = False
    for role in roles:
        if str(role).lower() == "registrar":
            is_registrar = True
            break
    if is_registrar:
        name = _vcard_name(entity)
        if name:
            return name
    for child in entity.get("entities") or []:
        name = _registrar_from_entity(child)
        if name:
            return name
    return ""


def fetch_rdap(domain, timeout=12):
    """Registration date and registrar. None means RDAP did not answer."""
    if not domain or is_sample_domain(domain) or engine.is_ip_host(domain):
        return None
    root = engine.registrable_domain(domain) or domain.lower().strip(".")
    cache_key = "rdap:" + root
    cached = db.cache_get(cache_key)
    if cached is not None:
        try:
            return json.loads(cached)
        except ValueError:
            return None
    try:
        response = requests.get(
            "https://rdap.org/domain/" + root,
            headers={"User-Agent": USER_AGENT, "Accept": "application/rdap+json, application/json"},
            timeout=_timeout(timeout),
        )
    except requests.RequestException:
        return None
    if response.status_code == 404:
        result = {"found": False, "registered_on": "", "registrar": "", "age_days": None}
        db.cache_set(cache_key, json.dumps(result))
        return result
    if response.status_code != 200:
        return None
    try:
        payload = response.json()
    except ValueError:
        return None
    registered_on = ""
    age_days = None
    for event in payload.get("events") or []:
        if not isinstance(event, dict):
            continue
        if str(event.get("eventAction") or "").lower() != "registration":
            continue
        parsed = _parse_when(event.get("eventDate"))
        if parsed is None:
            continue
        registered_on = parsed.date().isoformat()
        age_days = _days_ago(parsed)
        break
    registrar = ""
    for entity in payload.get("entities") or []:
        registrar = _registrar_from_entity(entity)
        if registrar:
            break
    result = {
        "found": True,
        "registered_on": registered_on,
        "registrar": registrar,
        "age_days": age_days,
    }
    db.cache_set(cache_key, json.dumps(result))
    return result


def resolve_ip(domain, timeout=8):
    """Turn a website name into an IP address. Empty string if DNS fails."""
    if not domain or is_sample_domain(domain):
        return ""
    if engine.is_ip_host(domain):
        return domain
    cache_key = "dns:" + domain.lower()
    cached = db.cache_get(cache_key)
    if cached is not None:
        return cached
    try:
        future = _DNS_EXECUTOR.submit(socket.gethostbyname, domain.lower())
        ip_text = future.result(timeout=_timeout(timeout))
    except (concurrent.futures.TimeoutError, socket.gaierror, socket.timeout, OSError, UnicodeError):
        return ""
    if ip_text:
        db.cache_set(cache_key, ip_text)
    return ip_text or ""


def _normalize_openphish_url(raw_url):
    """Return (normalized_url, normalized_host) for an OpenPhish entry."""
    text = (raw_url or "").strip()
    if not text or text.startswith("#"):
        return "", ""
    if "://" not in text:
        text = "http://" + text
    try:
        parts = urlsplit(text)
    except ValueError:
        return "", ""
    host = (parts.hostname or "").lower().strip(".")
    if not host:
        return "", ""
    path = (parts.path or "").rstrip("/")
    norm_url = f"{parts.scheme.lower()}://{host}{path}"
    if parts.query:
        norm_url += f"?{parts.query}"
    return norm_url, host


def _parse_openphish_feed(raw_text):
    """Parse raw OpenPhish feed text into (urls_set, hosts_set)."""
    urls = set()
    hosts = set()
    for line in (raw_text or "").splitlines():
        norm_url, host = _normalize_openphish_url(line)
        if not host:
            continue
        urls.add(norm_url)
        hosts.add(host)
        if host.startswith("www."):
            hosts.add(host[4:])
    return urls, hosts


def _load_openphish_feed():
    """Load OpenPhish feed from memory, SQLite cache (12h), or remote feed."""
    global _OPENPHISH_CACHE
    now = time.monotonic()
    if _OPENPHISH_CACHE is not None and (now - _OPENPHISH_CACHE[2]) < 12 * 3600:
        return _OPENPHISH_CACHE[0], _OPENPHISH_CACHE[1]

    with _OPENPHISH_LOCK:
        now = time.monotonic()
        if _OPENPHISH_CACHE is not None and (now - _OPENPHISH_CACHE[2]) < 12 * 3600:
            return _OPENPHISH_CACHE[0], _OPENPHISH_CACHE[1]

        raw_text = db.cache_get("feed:openphish", max_hours=12)
        if raw_text is None:
            for feed_url in OPENPHISH_URLS:
                try:
                    response = requests.get(
                        feed_url,
                        headers={"User-Agent": USER_AGENT},
                        timeout=10,
                    )
                    if response.status_code == 200 and response.text:
                        raw_text = response.text
                        db.cache_set("feed:openphish", raw_text)
                        break
                except requests.RequestException:
                    continue
        if not raw_text:
            return set(), set()

        urls, hosts = _parse_openphish_feed(raw_text)
        _OPENPHISH_CACHE = (urls, hosts, time.monotonic())
        return urls, hosts


def check_openphish(url, host):
    """True if normalized URL or host appears in the OpenPhish Community Feed."""
    clean_host = (host or "").lower().strip(".")
    if not clean_host or is_sample_domain(clean_host) or engine.is_whitelisted(clean_host):
        return False
    try:
        urls, hosts = _load_openphish_feed()
        if not urls and not hosts:
            return False
        if clean_host in hosts:
            return True
        if clean_host.startswith("www.") and clean_host[4:] in hosts:
            return True
        if url:
            norm_url, _ = _normalize_openphish_url(url)
            if norm_url and norm_url in urls:
                return True
    except Exception:
        return False
    return False


def fetch_ip_info(ip_text, timeout=12):
    """Country and hosting company from ip-api. The free tier is HTTP only."""
    if not ip_text or not _public_ip(ip_text):
        return None
    cache_key = "ip:" + ip_text
    cached = db.cache_get(cache_key)
    if cached is not None:
        try:
            return json.loads(cached)
        except ValueError:
            return None
    try:
        response = requests.get(
            "http://ip-api.com/json/" + ip_text,
            params={"fields": "status,country,isp,as,org"},
            headers={"User-Agent": USER_AGENT},
            timeout=_timeout(timeout),
        )
    except requests.RequestException:
        return None
    if response.status_code != 200:
        return None
    try:
        payload = response.json()
    except ValueError:
        return None
    if not isinstance(payload, dict) or payload.get("status") != "success":
        return None
    hosted = payload.get("org") or payload.get("isp") or payload.get("as") or ""
    result = {
        "hosted_by": str(hosted),
        "country": str(payload.get("country") or ""),
        "isp": str(payload.get("isp") or ""),
    }
    db.cache_set(cache_key, json.dumps(result))
    return result


def fetch_virustotal(domain, timeout=12):
    """How many VirusTotal engines mark this domain. None means we did not get an answer.

    Called only from the Check page and for the top flagged sites on Monitor.
    """
    if not domain or is_sample_domain(domain) or engine.is_ip_host(domain):
        return None
    cache_key = "vt:" + domain.lower()
    cached = db.cache_get(cache_key)
    if cached is not None:
        try:
            payload = json.loads(cached)
        except ValueError:
            payload = None
        if isinstance(payload, dict) and "malicious" in payload:
            return int(payload["malicious"])
    # The key stays in the request header. It is never written to the page or the log.
    api_key = os.environ.get("VT_API_KEY", "").strip()
    if not api_key:
        return None
    if not _vt_allowed():
        return None
    try:
        response = requests.get(
            "https://www.virustotal.com/api/v3/domains/" + domain.lower(),
            headers={"x-apikey": api_key, "User-Agent": USER_AGENT},
            timeout=_timeout(timeout),
        )
    except requests.RequestException:
        _remember_vt_call()
        return None
    _remember_vt_call()
    if response.status_code != 200:
        return None
    try:
        payload = response.json()
    except ValueError:
        return None
    stats = {}
    data = payload.get("data") if isinstance(payload, dict) else None
    if isinstance(data, dict):
        attributes = data.get("attributes") or {}
        if isinstance(attributes, dict):
            stats = attributes.get("last_analysis_stats") or {}
    if not isinstance(stats, dict) or "malicious" not in stats:
        return None
    try:
        malicious = int(stats.get("malicious") or 0)
    except (TypeError, ValueError):
        return None
    db.cache_set(cache_key, json.dumps({"malicious": malicious}))
    return malicious


def lookup_domain(domain, with_vt, timeout=12):
    """Gather age, host, certificate, and maybe VirusTotal for one website.

    Any missing piece stays empty. The page then says "couldn't check".
    """
    result = engine.blank_enrichment()
    if not domain or is_sample_domain(domain):
        return result
    if engine.is_ip_host(domain):
        result["ip"] = domain
        info = fetch_ip_info(domain, timeout=timeout)
        if info:
            result["hosted_by"] = info.get("hosted_by") or ""
            result["country"] = info.get("country") or ""
        return result

    rdap = fetch_rdap(domain, timeout=timeout)
    if rdap and rdap.get("found"):
        result["age_days"] = rdap.get("age_days")
        result["registered_on"] = rdap.get("registered_on") or ""
        result["registrar"] = rdap.get("registrar") or ""

    ip_text = resolve_ip(domain, timeout=min(timeout, 8))
    if ip_text:
        result["ip"] = ip_text
        info = fetch_ip_info(ip_text, timeout=timeout)
        if info:
            result["hosted_by"] = info.get("hosted_by") or ""
            result["country"] = info.get("country") or ""

    cert = certificate_for_domain(domain, timeout=timeout)
    if cert:
        result["issuer"] = cert.get("issuer") or ""
        result["cert_days"] = cert.get("cert_days")
        result["cert_on"] = cert.get("cert_on") or ""

    if with_vt:
        vt_value = fetch_virustotal(domain, timeout=timeout)
        if vt_value is not None:
            result["vt_malicious"] = vt_value
    return result
