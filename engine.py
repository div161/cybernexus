"""Turn a pasted message into a score and a list of reasons.

Every reason is a short sentence plus the points it added.
The Check page, the Monitor page, and evaluate.py all use this file.
Nothing in here contacts the network.
"""

import re
from datetime import datetime, timedelta

# Brands we watch on a fresh install. The Monitor page can add and remove them.
DEFAULT_WATCHLIST = [
    "hdfc",
    "sbi",
    "icici",
    "axis",
    "kotak",
    "canara",
    "pnb",
    "phonepe",
    "gpay",
    "paytm",
    "bhim",
    "upi",
    "bescom",
    "bwssb",
    "jio",
    "airtel",
    "indiapost",
    "aadhaar",
    "epfo",
    "incometax",
    "challan",
    "digilocker",
    "amazon",
    "flipkart",
]

# Real websites. A copycat is scored. These names are not.
WHITELIST = {
    "hdfcbank.com",
    "sbi.co.in",
    "onlinesbi.sbi",
    "icicibank.com",
    "axisbank.com",
    "kotak.com",
    "phonepe.com",
    "paytm.com",
    "jio.com",
    "airtel.in",
    "bescom.co.in",
    "indiapost.gov.in",
    "npci.org.in",
    "amazon.in",
    "flipkart.com",
    "hdfclife.com",
    "icicilombard.com",
    "canarabank.com",
    "canarabank.in",
    "pnbindia.in",
    "paytmpayments.com",
    "paytmpayments.in",
    "paytmbank.com",
    "hdfcsec.com",
    "indusind.com",
    "idfcfirstbank.com",
    "mobikwik.com",
    "bsnl.co.in",
    "vodafone.in",
    "myvi.in",
    "delhivery.com",
    "bluedart.com",
    "indane.co.in",
    "iocl.com",
    "digilocker.gov.in",
    "epfindia.gov.in",
    "uidai.gov.in",
    "incometax.gov.in",
    "parivahan.gov.in",
}

# Second-last label of names like sbi.co.in and nic.in.
PUBLIC_SUFFIX_LABELS = {"co", "com", "org", "net", "gov", "ac"}

CHEAP_TLDS = {
    "top",
    "xyz",
    "click",
    "icu",
    "buzz",
    "cfd",
    "sbs",
    "vip",
    "cyou",
    "rest",
    "live",
    "site",
    "online",
}

SCAM_DOMAIN_WORDS = [
    "kyc",
    "verify",
    "update",
    "refund",
    "bill",
    "claim",
    "reward",
    "challan",
    "blocked",
    "login",
    "secure",
    "pay",
]

SHORTENERS = {
    "bit.ly",
    "tinyurl.com",
    "cutt.ly",
    "rb.gy",
    "is.gd",
    "t.co",
}

# File endings that look a bit like domains but are not websites.
FILE_ENDINGS = {
    "pdf",
    "jpg",
    "jpeg",
    "png",
    "gif",
    "doc",
    "docx",
    "xls",
    "xlsx",
    "txt",
    "csv",
    "html",
    "htm",
    "ppt",
    "pptx",
}

UPI_HANDLES = {
    "upi",
    "okhdfcbank",
    "okaxis",
    "oksbi",
    "okicici",
    "ybl",
    "ibl",
    "axl",
    "paytm",
    "apl",
    "sbi",
    "hdfcbank",
    "icici",
    "ptyes",
    "ptaxis",
    "pthdfc",
    "ptsbi",
    "kotak",
    "indus",
    "idfc",
    "okbizaxis",
    "barodampay",
    "cnrb",
    "pnb",
    "jio",
    "airtel",
    "freecharge",
    "ikwik",
    "fbl",
    "yesbank",
    "waaxis",
    "wahdfcbank",
    "waicici",
    "wasbi",
}

# Wording rules only apply when the message also gives the reader something to act on.
URGENCY_PHRASES = [
    "within 24 hours",
    "last day",
    "tonight",
    "immediately",
    "urgent",
    "today",
    "expire",
    "disconnected",
    "blocked",
    "suspended",
]

SENSITIVE_PHRASES = [
    "otp",
    "pin",
    "cvv",
    "password",
    "kyc",
    "aadhaar",
    "aadhar",
    "pan",
    "verify",
    "update",
]

MONEY_PHRASES = [
    "refund",
    "cashback",
    "reward",
    "won",
    "prize",
    "lottery",
    "collect request",
]

# Short words that must be whole words, so "won" does not match "won't".
WHOLE_WORDS = {"otp", "pin", "cvv", "pan", "won", "kyc"}

BRAND_LABELS = {
    "hdfc": "HDFC",
    "sbi": "SBI",
    "icici": "ICICI",
    "axis": "Axis Bank",
    "kotak": "Kotak",
    "canara": "Canara Bank",
    "pnb": "PNB",
    "phonepe": "PhonePe",
    "gpay": "GPay",
    "paytm": "Paytm",
    "bhim": "BHIM",
    "upi": "UPI",
    "bescom": "BESCOM",
    "bwssb": "BWSSB",
    "jio": "Jio",
    "airtel": "Airtel",
    "indiapost": "India Post",
    "aadhaar": "Aadhaar",
    "epfo": "EPFO",
    "incometax": "Income Tax",
    "challan": "challan",
    "digilocker": "DigiLocker",
    "amazon": "Amazon",
    "flipkart": "Flipkart",
}

BRAND_CATEGORY = {
    "bescom": "fake bill",
    "bwssb": "fake bill",
    "airtel": "fake bill",
    "jio": "fake bill",
    "hdfc": "fake KYC",
    "sbi": "fake KYC",
    "icici": "fake KYC",
    "axis": "fake KYC",
    "kotak": "fake KYC",
    "canara": "fake KYC",
    "pnb": "fake KYC",
    "aadhaar": "fake KYC",
    "epfo": "fake KYC",
    "incometax": "fake KYC",
    "digilocker": "fake KYC",
    "challan": "fake KYC",
    "phonepe": "fake refund",
    "gpay": "fake refund",
    "paytm": "fake refund",
    "bhim": "fake refund",
    "upi": "fake refund",
    "amazon": "fake refund",
    "flipkart": "fake refund",
    "indiapost": "fake courier",
}

# Shown on the Learn page so the points stay in one place.
SCORE_GUIDE = [
    ("Listed in the OpenPhish live phishing feed", 45),
    ("Website name copies a watched brand, and it is not the real site", 30),
    ("Registered less than 7 days ago", 25),
    ("Registered 7 to 30 days ago", 15),
    ("Registered 31 to 90 days ago", 5),
    ("Age could not be confirmed", 5),
    ("Security certificate issued in the last 7 days", 10),
    ("Address ends with a cheap or often-abused ending", 10),
    ("Two or more hyphens, or scam-like words in the website name", 10),
    ("Link shortener hides where the link really goes", 15),
    ("The short link path mentions a watched brand", 20),
    ("The link points to an Android app download (APK)", 20),
    ("The link sends you to a Telegram group or channel", 15),
    ("Link starts with http:// and has no HTTPS", 10),
    ("Link goes to a raw IP address", 20),
    ("Punycode (xn--) or an @ sign inside the link", 15),
    ("VirusTotal: 3 or more engines", 30),
    ("VirusTotal: 1 or 2 engines", 15),
    ("1 community report of this link, number, or UPI ID", 10),
    ("2 or 3 community reports", 20),
    ("4 or more community reports", 30),
    ("Already flagged by our monitor", 10),
    ("Message tries to rush you (only if it also has a link, number, or UPI ID)", 10),
    ("Message asks for a secret or a KYC-style action", 15),
    ("Message dangles a refund, prize, or cashback", 10),
    ("It asks for a secret and also rushes or tempts you", 10),
]

# The four scam examples use these values instead of live lookups.
# The fifth example is a normal OTP and has no website to look up.
DEMO_EXAMPLES = [
    {
        "label": "Fake electricity bill",
        "text": "BESCOM: Your power will be disconnected tonight 9:30 PM due to unpaid bill. Update now: http://bescom-bill-update.in",
    },
    {
        "label": "Fake KYC",
        "text": "Dear customer, your HDFC Bank account is blocked. Complete KYC today to avoid closure: https://hdfc-kyc-verify.top",
    },
    {
        "label": "Fake refund",
        "text": "Refund of Rs 4,999 is pending for you. Claim within 24 hours: http://upi-refund-claim.in or pay Rs 5 to refund@okhdfcbank to verify",
    },
    {
        "label": "Fake courier",
        "text": "India Post: your parcel is held. Pay Rs 25 customs fee today: https://indiapost-redelivery.xyz",
    },
    {
        "label": "A genuine message",
        "text": "Your OTP is 482913 for your HDFC Bank transaction of Rs 1,200. Do not share this OTP with anyone.",
    },
]

DEMO_ENRICHMENT = {
    "bescom-bill-update.in": {
        "registered_days_ago": 2,
        "registrar": "North Registry",
        "ip": "203.0.113.50",
        "isp": "Sample Net A",
        "country": "Netherlands",
        "issuer": "Let's Encrypt",
        "cert_days_ago": 1,
        "vt_malicious": 5,
    },
    "hdfc-kyc-verify.top": {
        "registered_days_ago": 12,
        "registrar": "Harbour Domains",
        "ip": "203.0.113.51",
        "isp": "Sample Net B",
        "country": "Germany",
        "issuer": "ZeroSSL",
        "cert_days_ago": 4,
        "vt_malicious": 2,
    },
    "upi-refund-claim.in": {
        "registered_days_ago": 20,
        "registrar": "North Registry",
        "ip": "203.0.113.50",
        "isp": "Sample Net A",
        "country": "Netherlands",
        "issuer": "Let's Encrypt",
        "cert_days_ago": 9,
        "vt_malicious": 0,
    },
    "indiapost-redelivery.xyz": {
        "registered_days_ago": 4,
        "registrar": "Peak Names",
        "ip": "198.51.100.21",
        "isp": "Sample Net C",
        "country": "Singapore",
        "issuer": "Let's Encrypt",
        "cert_days_ago": 2,
        "vt_malicious": 4,
    },
}

URL_RE = re.compile(r"https?://[^\s<>\"']+", re.IGNORECASE)
DOMAIN_RE = re.compile(
    r"\b(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,24}\b",
    re.IGNORECASE,
)
PHONE_RE = re.compile(
    r"(?<!\d)(?:\+?91[\s-]?)?([6-9](?:[\s-]?\d){9})(?!\d)"
)
UPI_RE = re.compile(
    r"\b([a-z0-9][a-z0-9._-]{1,40})@(" + "|".join(sorted(UPI_HANDLES, key=len, reverse=True)) + r")\b",
    re.IGNORECASE,
)

VT_ZERO_NOTE = "0 detections does not mean safe. New fake sites are often not detected yet."


def brand_label(brand):
    """Show a brand the way a person would say it."""
    if not brand:
        return ""
    key = brand.lower()
    if key in BRAND_LABELS:
        return BRAND_LABELS[key]
    return brand.upper()


def scam_type_for_brand(brand):
    """Map a copied brand to the chart categories on the dashboard."""
    if not brand:
        return "other"
    return BRAND_CATEGORY.get(brand.lower(), "other")


def registrable_domain(host):
    """Return the main website name, such as hdfcbank.com or sbi.co.in."""
    if not host:
        return ""
    name = host.lower().strip(".")
    if name.startswith("www."):
        name = name[4:]
    if is_ip_host(name):
        return name
    labels = name.split(".")
    if len(labels) < 2:
        return name
    tld = labels[-1]
    second = labels[-2]
    if len(labels) >= 3 and second in PUBLIC_SUFFIX_LABELS and len(tld) == 2:
        return ".".join(labels[-3:])
    return ".".join(labels[-2:])


def is_whitelisted(host):
    """True for the real bank, bill, and government sites we refuse to call copies."""
    try:
        from brand_picker import is_official
        if is_official(host):
            return True
    except Exception:
        pass
    if not host:
        return False
    name = host.lower().strip(".")
    if name.startswith("www."):
        name = name[4:]
    if (
        name.endswith(".gov.in")
        or name.endswith(".nic.in")
        or name.endswith(".bank.in")
        or name.endswith(".hdfc")
        or name.endswith(".sbi")
    ):
        return True
    return registrable_domain(name) in WHITELIST


def is_ip_host(host):
    """True when the host is a raw IPv4 address rather than a name."""
    if not host:
        return False
    parts = host.split(".")
    if len(parts) != 4:
        return False
    for part in parts:
        if not part.isdigit():
            return False
        number = int(part)
        if number < 0 or number > 255:
            return False
    return True


def normalize_lookalikes(text):
    """Swap characters that scammers use to fake a brand name."""
    folded = text.lower()
    folded = folded.replace("rn", "m")
    folded = folded.replace("vv", "w")
    folded = folded.replace("0", "o")
    folded = folded.replace("1", "l")
    return folded


def edit_distance(left, right):
    """Count one-letter edits. We only care whether the distance is 0 or 1."""
    if left == right:
        return 0
    if abs(len(left) - len(right)) > 1:
        return 2
    previous = []
    for index in range(len(right) + 1):
        previous.append(index)
    for i in range(1, len(left) + 1):
        current = [i]
        for j in range(1, len(right) + 1):
            if left[i - 1] == right[j - 1]:
                cost = 0
            else:
                cost = 1
            insert_cost = current[j - 1] + 1
            delete_cost = previous[j] + 1
            replace_cost = previous[j - 1] + cost
            current.append(min(insert_cost, delete_cost, replace_cost))
        previous = current
    return previous[-1]


SHORT_BRAND_CONTEXT = (
    "online", "bank", "pay", "kyc", "verify", "secure", "login", "refund",
    "claim", "card", "update", "app", "bill", "help", "care", "alert",
    "reward", "account", "portal",
)


def imitated_brand(host, watchlist):
    """Return the watched brand this website name is copying, or an empty string."""
    if not host or is_ip_host(host) or is_whitelisted(host):
        return ""
    name = host.lower().strip(".")
    if name.startswith("www."):
        name = name[4:]
    folded = normalize_lookalikes(name)
    tokens = re.split(r"[.\-]", name)
    folded_tokens = re.split(r"[.\-]", folded)
    found = []
    for brand in watchlist:
        word = brand.lower().strip()
        if len(word) < 2:
            continue
        if len(word) <= 3:
            if word in tokens or word in folded_tokens:
                found.append(word)
                continue
            combined_match = False
            for tok in tokens + folded_tokens:
                if word in tok and any(ctx in tok for ctx in SHORT_BRAND_CONTEXT):
                    combined_match = True
                    break
            if combined_match:
                found.append(word)
            continue
        if word in name or word in folded:
            found.append(word)
            continue
        if len(word) < 5:
            continue
        for token in tokens:
            if token and abs(len(token) - len(word)) <= 1 and edit_distance(token, word) == 1:
                found.append(word)
                break
        else:
            for token in folded_tokens:
                if token and abs(len(token) - len(word)) <= 1 and edit_distance(token, word) == 1:
                    found.append(word)
                    break
    if not found:
        return ""
    # Prefer the longer brand so "phonepe" wins over a shorter word inside it.
    found.sort(key=len, reverse=True)
    return found[0]


def is_shortener(host):
    """True for link shorteners, which hide the real destination."""
    if not host:
        return False
    name = host.lower().strip(".")
    if name.startswith("www."):
        name = name[4:]
    if name in SHORTENERS:
        return True
    return registrable_domain(name) in SHORTENERS


def trim_url(raw):
    """Drop punctuation that was stuck to the end of a pasted link."""
    url = raw.strip()
    while url and url[-1] in ".,;:!?)]}>\"'":
        url = url[:-1]
    return url


def host_from_url(url):
    """Read the website name out of a link. The part after @ is the real host."""
    if "://" not in url:
        return ""
    rest = url.split("://", 1)[1]
    rest = rest.split("/", 1)[0]
    rest = rest.split("?", 1)[0]
    rest = rest.split("#", 1)[0]
    if "@" in rest:
        rest = rest.split("@")[-1]
    if rest.startswith("["):
        return ""
    if ":" in rest:
        rest = rest.split(":")[0]
    return rest.strip(".").lower()


def describe_link(host, url):
    """Collect the link facts the scorer needs."""
    name = host.lower().strip(".")
    if name.startswith("www."):
        name = name[4:]
    scheme = ""
    lowered = url.lower() if url else ""
    if lowered.startswith("https://"):
        scheme = "https"
    elif lowered.startswith("http://"):
        scheme = "http"
    return {
        "host": name,
        "url": url or "",
        "scheme": scheme,
        "has_at": "@" in (url or ""),
        "punycode": "xn--" in name,
        "ip": is_ip_host(name),
        "shortener": is_shortener(name),
    }


def looks_like_domain(host):
    """Reject file names and other dotted words that are not websites."""
    if not host or "." not in host:
        return False
    if is_ip_host(host):
        return True
    tld = host.rsplit(".", 1)[-1].lower()
    if tld in FILE_ENDINGS:
        return False
    if len(tld) < 2 or not tld.isalpha():
        return False
    return True


def extract(text):
    """Pull links, bare website names, Indian mobile numbers, and UPI IDs from text."""
    raw = text or ""
    targets = []
    seen = set()
    urls = []
    for match in URL_RE.findall(raw):
        url = trim_url(match)
        if url:
            urls.append(url)
    for url in urls:
        host = host_from_url(url)
        if not host or not looks_like_domain(host):
            continue
        if host in seen:
            continue
        seen.add(host)
        targets.append(describe_link(host, url))

    remainder = raw
    for url in urls:
        remainder = remainder.replace(url, " ")
    for match in DOMAIN_RE.findall(remainder):
        host = match.lower().strip(".")
        if host.startswith("www."):
            host = host[4:]
        if host in seen or not looks_like_domain(host):
            continue
        seen.add(host)
        targets.append(describe_link(host, ""))

    phones = []
    phone_seen = set()
    phone_source = remainder
    for match in PHONE_RE.findall(phone_source):
        digits = re.sub(r"\D", "", match)
        if len(digits) != 10:
            continue
        if digits in phone_seen:
            continue
        phone_seen.add(digits)
        phones.append(digits)

    upis = []
    upi_seen = set()
    for match in UPI_RE.findall(raw):
        upi = (match[0] + "@" + match[1]).lower()
        if upi in upi_seen:
            continue
        upi_seen.add(upi)
        upis.append(upi)

    return {"targets": targets, "phones": phones, "upis": upis}


def contains_phrase(text, phrase):
    """True when a clue word appears. Short words must be whole words."""
    haystack = text.lower()
    needle = phrase.lower()
    if needle in WHOLE_WORDS:
        pattern = r"(?<![a-z0-9])" + re.escape(needle) + r"(?![a-z0-9])"
        return re.search(pattern, haystack) is not None
    return needle in haystack


def any_phrase(text, phrases):
    """True if any phrase in the list is in the text."""
    for phrase in phrases:
        if contains_phrase(text, phrase):
            return True
    return False


def wording_reasons(text):
    """Score the wording. Caller must check that a link, number, or UPI ID exists."""
    reasons = []
    if any_phrase(text, URGENCY_PHRASES):
        reasons.append({"text": "The message tries to rush you", "points": 10})
    if any_phrase(text, SENSITIVE_PHRASES):
        reasons.append(
            {"text": "The message asks you to verify something or share a secret", "points": 15}
        )
    if any_phrase(text, MONEY_PHRASES):
        reasons.append({"text": "The message offers money, a refund, or a prize", "points": 10})
    return reasons


def blank_enrichment():
    """Used when we must not contact the network. Unknown fields stay empty."""
    return {
        "age_days": None,
        "registered_on": "",
        "registrar": "",
        "ip": "",
        "hosted_by": "",
        "country": "",
        "issuer": "",
        "cert_days": None,
        "cert_on": "",
        "vt_malicious": None,
        "openphish": False,
        "demo": False,
    }


def report_points(count, label):
    """Points from how many people have already reported this indicator."""
    if count >= 4:
        points = 30
    elif count >= 2:
        points = 20
    elif count == 1:
        points = 10
    else:
        return None
    if count == 1:
        sentence = "1 person has already reported " + label
    else:
        sentence = str(count) + " people have already reported " + label
    return {"text": sentence, "points": points}


def age_phrase(days):
    """Say a number of days in a normal sentence."""
    if days <= 0:
        return "today"
    if days == 1:
        return "1 day ago"
    return str(days) + " days ago"


def score_domain(host, link, enrichment, watchlist, report_count, already_flagged):
    """Score one website. Returns the points, the reasons, and the brand it copies."""
    reasons = []
    total = 0
    data = enrichment or blank_enrichment()
    info = link or describe_link(host, "")
    trusted_official = (
        is_whitelisted(host)
        and not info.get("has_at")
        and not info.get("punycode")
        and not info.get("ip")
    )

    brand = imitated_brand(host, watchlist)
    if brand:
        reason = {
            "text": "The website name copies " + brand_label(brand),
            "points": 30,
        }
        reasons.append(reason)
        total = total + 30

    age_days = data.get("age_days")
    if not info.get("ip") and not trusted_official:
        if age_days is None:
            reasons.append({"text": "We couldn't confirm its age", "points": 5})
            total = total + 5
        elif age_days < 7:
            reasons.append(
                {
                    "text": "The site was registered only " + age_phrase(age_days),
                    "points": 25,
                }
            )
            total = total + 25
        elif age_days <= 30:
            reasons.append(
                {
                    "text": "The site was registered " + age_phrase(age_days),
                    "points": 15,
                }
            )
            total = total + 15
        elif age_days <= 90:
            reasons.append(
                {
                    "text": "The site was registered " + age_phrase(age_days),
                    "points": 5,
                }
            )
            total = total + 5

    cert_days = data.get("cert_days")
    if (
        cert_days is not None
        and cert_days < 7
        and not trusted_official
        and (age_days is None or age_days <= 90)
    ):
        reasons.append(
            {
                "text": "Its security certificate was issued " + age_phrase(cert_days),
                "points": 10,
            }
        )
        total = total + 10

    if not info.get("ip") and not trusted_official and "." in (host or ""):
        tld = host.lower().rsplit(".", 1)[-1]
        if tld in CHEAP_TLDS:
            reasons.append(
                {
                    "text": "The address ends with ." + tld + ", which scams often use",
                    "points": 10,
                }
            )
            total = total + 10

    if not info.get("ip") and not trusted_official:
        lowered = (host or "").lower()
        hyphen_hit = lowered.count("-") >= 2
        word_hit = False
        for word in SCAM_DOMAIN_WORDS:
            if word in lowered:
                word_hit = True
                break
        if hyphen_hit or word_hit:
            reasons.append(
                {
                    "text": "The website name has scam-like words or several hyphens",
                    "points": 10,
                }
            )
            total = total + 10

    raw_url = (info.get("url") or "").lower()
    url_path = ""
    if "://" in raw_url:
        after_scheme = raw_url.split("://", 1)[1]
        if "/" in after_scheme:
            url_path = "/" + after_scheme.split("/", 1)[1]

    if info.get("shortener"):
        reasons.append(
            {
                "text": "This short link hides where the link really goes",
                "points": 15,
            }
        )
        total = total + 15
        if url_path:
            for brand_word in watchlist:
                clean_brand = brand_word.lower().strip()
                if len(clean_brand) >= 3 and clean_brand in url_path:
                    reasons.append(
                        {
                            "text": "The short link path mentions a watched brand",
                            "points": 20,
                        }
                    )
                    total = total + 20
                    break

    if url_path and re.search(r"(?:\.apk|-apk)(?:$|[/?#])", url_path):
        reasons.append(
            {
                "text": "The link points to an Android app download (APK)",
                "points": 20,
            }
        )
        total = total + 20

    clean_host = (host or "").lower().strip(".")
    if clean_host.startswith("www."):
        clean_host = clean_host[4:]
    if clean_host in ("t.me", "telegram.me"):
        reasons.append(
            {
                "text": "The link sends you to a Telegram group or channel",
                "points": 15,
            }
        )
        total = total + 15

    if data.get("openphish"):
        reasons.append(
            {
                "text": "Listed in the OpenPhish live phishing feed",
                "points": 45,
            }
        )
        total = total + 45

    if info.get("scheme") == "http":
        reasons.append(
            {
                "text": "The link does not use a secure connection (https)",
                "points": 10,
            }
        )
        total = total + 10

    if info.get("ip"):
        reasons.append({"text": "The link goes to a raw IP address", "points": 20})
        total = total + 20

    if info.get("punycode") or info.get("has_at"):
        reasons.append(
            {
                "text": "The link uses a disguised name (punycode or an @ sign)",
                "points": 15,
            }
        )
        total = total + 15

    vt_value = data.get("vt_malicious")
    if vt_value is not None:
        vt_number = int(vt_value)
        if vt_number >= 3:
            reasons.append(
                {
                    "text": "VirusTotal flagged this site on " + str(vt_number) + " security tools",
                    "points": 30,
                }
            )
            total = total + 30
        elif vt_number >= 1:
            reasons.append(
                {
                    "text": "VirusTotal flagged this site on " + str(vt_number) + " security tools",
                    "points": 15,
                }
            )
            total = total + 15
        else:
            reasons.append({"text": VT_ZERO_NOTE, "points": 0})

    community = report_points(int(report_count or 0), "this website")
    if community is not None:
        reasons.append(community)
        total = total + community["points"]

    if already_flagged:
        reasons.append({"text": "Our monitor already flagged this website", "points": 10})
        total = total + 10

    if total > 100:
        score = 100
    else:
        score = total

    top_reason = ""
    top_points = -1
    for reason in reasons:
        if reason["points"] > top_points:
            top_points = reason["points"]
            top_reason = reason["text"]

    return {
        "host": host,
        "score": score,
        "raw_score": total,
        "verdict": verdict_for(score),
        "reasons": reasons,
        "brand": brand,
        "scam_type": scam_type_for_brand(brand),
        "top_reason": top_reason,
    }


def verdict_for(score):
    """Turn a score into safe, suspicious, or dangerous."""
    if score >= 60:
        return "dangerous"
    if score >= 30:
        return "suspicious"
    return "safe"


def headline_for(verdict):
    """The one sentence at the top of a result."""
    if verdict == "dangerous":
        return "This looks like a scam."
    if verdict == "suspicious":
        return "This looks suspicious. Be careful."
    return "We didn't find warning signs."


def steps_for(verdict):
    """What we tell the person to do next."""
    if verdict == "dangerous":
        return [
            "Don't click the link or call the number.",
            "Never share an OTP, PIN, or card details.",
            "Report it at 1930 or at cybercrime.gov.in.",
            "If you already paid, call your bank right away.",
        ]
    if verdict == "suspicious":
        return [
            "Don't click the link or call the number yet.",
            "Open the official app, or the website you already know, and check there.",
            "Never share an OTP, PIN, or card details.",
            "If it still feels wrong, report it at 1930 or at cybercrime.gov.in.",
        ]
    return [
        "We did not find the usual signs of a scam in this message.",
        "Still open the service through its official app, or the website you already know.",
        "Do not share an OTP, PIN, or card details with anyone who asks.",
        "If money moved and you did not expect it, call your bank.",
    ]


def show_age(days, registered_on):
    """A short label for the facts table."""
    if days is None and not registered_on:
        return ""
    if days is None:
        return registered_on
    if days <= 90:
        return age_phrase(days)
    if registered_on:
        return registered_on
    return age_phrase(days)


def show_vt(value):
    """A short VirusTotal label. Empty means we could not check."""
    if value is None:
        return ""
    number = int(value)
    if number == 1:
        return "1 detection"
    return str(number) + " detections"


def score_message(text, targets, phone_counts, upi_counts, flagged_hosts, watchlist):
    """Score every link in a message and keep the one with the highest score."""
    found = extract(text)
    phones = found["phones"]
    upis = found["upis"]
    has_action = bool(targets or phones or upis)
    all_official_links = (
        bool(targets)
        and not phones
        and not upis
        and all(
            is_whitelisted(item["link"]["host"])
            and not item["link"].get("has_at")
            and not item["link"].get("punycode")
            and not item["link"].get("ip")
            for item in targets
        )
    )
    wording = []
    if has_action and not all_official_links:
        wording = wording_reasons(text)
        names = [r["text"] for r in wording]
        has_secret = "The message asks you to verify something or share a secret" in names
        has_push = ("The message tries to rush you" in names
                    or "The message offers money, a refund, or a prize" in names)
        if has_secret and has_push:
            wording.append({"text": "It asks for a secret and also rushes or tempts you", "points": 10})

    extra = []
    for phone in phones:
        reason = report_points(int(phone_counts.get(phone, 0)), "this phone number")
        if reason is not None:
            extra.append(reason)
    for upi in upis:
        reason = report_points(int(upi_counts.get(upi, 0)), "this UPI ID")
        if reason is not None:
            extra.append(reason)

    wording_points = 0
    for reason in wording:
        wording_points = wording_points + reason["points"]
    extra_points = 0
    for reason in extra:
        extra_points = extra_points + reason["points"]

    if not targets:
        total = wording_points + extra_points
        if total > 100:
            score = 100
        else:
            score = total
        verdict = verdict_for(score)
        reasons = []
        for reason in wording:
            reasons.append(reason)
        for reason in extra:
            reasons.append(reason)
        report_total = 0
        for phone in phones:
            report_total = report_total + int(phone_counts.get(phone, 0))
        for upi in upis:
            report_total = report_total + int(upi_counts.get(upi, 0))
        facts = [
            {"label": "Domain", "value": "No website in this message"},
            {"label": "Registered", "value": "—"},
            {"label": "Hosted by", "value": "—"},
            {"label": "Country", "value": "—"},
            {"label": "Certificate issued by", "value": "—"},
            {"label": "Certificate issued", "value": "—"},
            {"label": "VirusTotal", "value": "—"},
            {"label": "Reports from people", "value": str(report_total)},
        ]
        return {
            "headline": headline_for(verdict),
            "verdict": verdict,
            "score": score,
            "raw_score": total,
            "reasons": reasons,
            "facts": facts,
            "steps": steps_for(verdict),
            "demo": False,
            "no_indicator": not has_action,
            "no_link": True,
            "checked_links": 0,
            "host": "",
            "brand": "",
            "scam_type": "other",
            "phones": phones,
            "upis": upis,
            "url": "",
        }

    ranked = []
    for item in targets:
        host = item["link"]["host"]
        counted = int(item.get("report_count") or 0)
        flagged = host in flagged_hosts
        domain_score = score_domain(
            host,
            item["link"],
            item.get("enrichment"),
            watchlist,
            counted,
            flagged,
        )
        combined = []
        for reason in domain_score["reasons"]:
            combined.append(reason)
        for reason in wording:
            combined.append(reason)
        for reason in extra:
            combined.append(reason)
        raw = domain_score["raw_score"] + wording_points + extra_points
        if raw > 100:
            score = 100
        else:
            score = raw
        top_reason = domain_score["top_reason"]
        top_points = -1
        for reason in combined:
            if reason["points"] > top_points:
                top_points = reason["points"]
                top_reason = reason["text"]
        ranked.append(
            {
                "score": score,
                "raw_score": raw,
                "verdict": verdict_for(score),
                "reasons": combined,
                "top_reason": top_reason,
                "brand": domain_score["brand"],
                "scam_type": domain_score["scam_type"],
                "link": item["link"],
                "enrichment": item.get("enrichment") or blank_enrichment(),
                "report_count": counted,
            }
        )

    ranked.sort(key=lambda row: row["score"], reverse=True)
    best = ranked[0]
    data = best["enrichment"]
    host = best["link"]["host"]
    demo = bool(data.get("demo"))

    def cell(value, tried):
        if value:
            return value
        if tried:
            return "couldn't check"
        return "—"

    tried_lookup = not best["link"].get("ip") or bool(data.get("ip"))
    # For a normal website we always try. For demo data the sample fills the cells.
    looked = True
    registered = show_age(data.get("age_days"), data.get("registered_on"))
    cert_issued = show_age(data.get("cert_days"), data.get("cert_on"))
    vt_label = show_vt(data.get("vt_malicious"))
    facts = [
        {"label": "Domain", "value": host},
        {"label": "Registered", "value": cell(registered, looked)},
        {"label": "Hosted by", "value": cell(data.get("hosted_by"), looked)},
        {"label": "Country", "value": cell(data.get("country"), looked)},
        {"label": "Certificate issued by", "value": cell(data.get("issuer"), looked)},
        {"label": "Certificate issued", "value": cell(cert_issued, looked)},
        {"label": "VirusTotal", "value": cell(vt_label, looked)},
        {"label": "Reports from people", "value": str(best["report_count"])},
    ]
    # tried_lookup is kept so a future change can mark "not looked up" separately.
    if not tried_lookup:
        pass

    return {
        "headline": headline_for(best["verdict"]),
        "verdict": best["verdict"],
        "score": best["score"],
        "raw_score": best["raw_score"],
        "reasons": best["reasons"],
        "facts": facts,
        "steps": steps_for(best["verdict"]),
        "demo": demo,
        "no_indicator": False,
        "no_link": False,
        "checked_links": len(ranked),
        "host": host,
        "brand": best["brand"],
        "scam_type": best["scam_type"] if best["brand"] else "other",
        "phones": phones,
        "upis": upis,
        "url": best["link"].get("url") or host,
        "top_reason": best["top_reason"],
    }


def days_between(left, right):
    """Whole days between two YYYY-MM-DD dates. None if either date is missing."""
    if not left or not right:
        return None
    try:
        first = datetime.strptime(left[:10], "%Y-%m-%d")
        second = datetime.strptime(right[:10], "%Y-%m-%d")
    except ValueError:
        return None
    return abs((first - second).days)


def group_campaigns(domains, reports):
    """Group flagged websites that share a server, a registrar pattern, or a report.

    Two sites are linked when:
    - they use the same IP address, or
    - they share a registrar and a brand and were registered within 3 days, or
    - reports tie them to the same phone number, UPI ID, or the same submission.
    """
    active = []
    for domain in domains:
        if domain.get("status") == "ignored":
            continue
        active.append(domain)
    if not active:
        return []

    parent = {}

    def find(name):
        if name not in parent:
            parent[name] = name
        while parent[name] != name:
            parent[name] = parent[parent[name]]
            name = parent[name]
        return name

    def union(left, right):
        root_left = find(left)
        root_right = find(right)
        if root_left != root_right:
            parent[root_right] = root_left

    for domain in active:
        find(domain["domain"])

    edges = []
    cdn_hosts = (
        "cloudflare",
        "akamai",
        "fastly",
        "cloudfront",
        "aws global accelerator",
        "google llc",
    )
    by_ip = {}
    for domain in active:
        ip = (domain.get("ip") or "").strip()
        if not ip:
            continue
        hosted_by = (domain.get("hosted_by") or "").lower()
        if any(cdn in hosted_by for cdn in cdn_hosts):
            continue
        if ip not in by_ip:
            by_ip[ip] = []
        by_ip[ip].append(domain["domain"])
    for ip, names in by_ip.items():
        first = names[0]
        for other in names[1:]:
            union(first, other)
            edges.append({"a": first, "b": other, "why": "ip", "value": ip})

    for i in range(len(active)):
        for j in range(i + 1, len(active)):
            left = active[i]
            right = active[j]
            if not left.get("registrar") or not right.get("registrar"):
                continue
            if left["registrar"].lower() != right["registrar"].lower():
                continue
            if (left.get("brand") or "").lower() != (right.get("brand") or "").lower():
                continue
            if not left.get("brand"):
                continue
            gap = days_between(left.get("registered_on"), right.get("registered_on"))
            if gap is None or gap > 3:
                continue
            union(left["domain"], right["domain"])
            edges.append(
                {
                    "a": left["domain"],
                    "b": right["domain"],
                    "why": "registrar",
                    "value": left["registrar"],
                }
            )

    def domains_for(key_name):
        groups = {}
        for report in reports:
            value = (report.get(key_name) or "").strip()
            domain_name = (report.get("domain") or "").strip().lower()
            if not value or not domain_name:
                continue
            if value not in groups:
                groups[value] = []
            if domain_name not in groups[value]:
                groups[value].append(domain_name)
        return groups

    known = set()
    for domain in active:
        known.add(domain["domain"])

    for phone, names in domains_for("phone").items():
        present = []
        for name in names:
            if name in known:
                present.append(name)
        if len(present) < 2:
            continue
        first = present[0]
        for other in present[1:]:
            union(first, other)
            edges.append({"a": first, "b": other, "why": "phone", "value": phone})

    for upi, names in domains_for("upi").items():
        present = []
        for name in names:
            if name in known:
                present.append(name)
        if len(present) < 2:
            continue
        first = present[0]
        for other in present[1:]:
            union(first, other)
            edges.append({"a": first, "b": other, "why": "upi", "value": upi})

    batches = {}
    for report in reports:
        batch = (report.get("batch") or "").strip()
        domain_name = (report.get("domain") or "").strip().lower()
        if not batch or not domain_name or domain_name not in known:
            continue
        if batch not in batches:
            batches[batch] = []
        if domain_name not in batches[batch]:
            batches[batch].append(domain_name)
    for batch, names in batches.items():
        if len(names) < 2:
            continue
        first = names[0]
        for other in names[1:]:
            union(first, other)
            edges.append({"a": first, "b": other, "why": "report", "value": batch})

    grouped = {}
    for domain in active:
        root = find(domain["domain"])
        if root not in grouped:
            grouped[root] = []
        grouped[root].append(domain)

    campaigns = []
    for members in grouped.values():
        if len(members) < 2:
            continue
        names = set()
        for member in members:
            names.add(member["domain"])
        brand_counts = {}
        for member in members:
            brand = (member.get("brand") or "").lower()
            if not brand:
                continue
            brand_counts[brand] = brand_counts.get(brand, 0) + 1
        top_brand = ""
        top_count = 0
        for brand, count in brand_counts.items():
            if count > top_count:
                top_brand = brand
                top_count = count
        shares = {"ip": [], "registrar": [], "phone": [], "upi": [], "report": []}
        seen_edge = set()
        for edge in edges:
            if edge["a"] not in names or edge["b"] not in names:
                continue
            marker = edge["why"] + ":" + edge["value"]
            if marker in seen_edge:
                continue
            seen_edge.add(marker)
            shares[edge["why"]].append(edge["value"])
        first_seen = ""
        last_seen = ""
        sample = False
        for member in members:
            if member.get("sample"):
                sample = True
            start = member.get("first_seen") or ""
            end = member.get("last_seen") or ""
            if start and (not first_seen or start < first_seen):
                first_seen = start
            if end and (not last_seen or end > last_seen):
                last_seen = end
        report_ids = set()
        phones = set(shares["phone"])
        upis = set(shares["upi"])
        for report in reports:
            domain_name = (report.get("domain") or "").lower()
            phone = report.get("phone") or ""
            upi = report.get("upi") or ""
            if domain_name in names or phone in phones or upi in upis:
                report_ids.add(report.get("id"))
        members_sorted = sorted(members, key=lambda item: item.get("score") or 0, reverse=True)
        campaigns.append(
            {
                "brand": top_brand,
                "mixed": bool(top_brand) and top_count * 2 < len(members),
                "members": members_sorted,
                "size": len(members),
                "shares": shares,
                "first_seen": first_seen,
                "last_seen": last_seen,
                "report_count": len(report_ids),
                "sample": sample,
            }
        )

    campaigns.sort(key=lambda item: item["size"], reverse=True)
    number = 1
    for campaign in campaigns:
        if campaign["mixed"] or not campaign["brand"]:
            campaign["title"] = "Campaign " + str(number) + ": mixed look-alikes"
        else:
            campaign["title"] = (
                "Campaign " + str(number) + ": " + brand_label(campaign["brand"]) + " look-alikes"
            )
        number = number + 1
    return campaigns


def date_from_days_ago(days):
    """Turn '2 days ago' into a YYYY-MM-DD date, counted from today."""
    if days is None or days == "":
        return ""
    day = datetime.now().date() - timedelta(days=int(days))
    return day.isoformat()
