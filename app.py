"""CyberNexus web app. Run it with: python app.py"""

import hashlib
import json
import os
import re
import threading
import time
import uuid
from datetime import datetime, timedelta

from flask import Flask, redirect, render_template, request, session, url_for, jsonify

import db
import engine

db.init_db(engine.DEFAULT_WATCHLIST)

import agent
import brand_picker
import scan_log
import community
import auto_triage
import enrich

app = Flask(__name__)
# Local demo only. There are no accounts. This just signs the "thanks" flash message.
app.secret_key = os.environ.get("CYBERNEXUS_SECRET_KEY", "cybernexus-local-session")
app.config["MAX_CONTENT_LENGTH"] = 1024 * 1024

# A live scan must finish while someone is waiting, so we cap the work.
SCAN_BRANDS = 3
SCAN_NAMES_PER_BRAND = 40
SCAN_NEW_PER_BRAND = 5
SCAN_TIME_BUDGET = 35

ADVISORIES = [
    "Fake electricity messages say the power will be cut tonight. The real BESCOM does not collect bills through a random link.",
    "Bank messages that threaten to close an account today, and then ask for KYC, are a common lure.",
    "A parcel 'customs fee' of a small amount, with a link, is usually not India Post.",
    "A refund that asks you to pay a fee first, or to approve a collect request, is a trick.",
    "Anyone who asks for an OTP on a call or in a chat is not your bank.",
]

SCAM_TYPES = ["fake bill", "fake KYC", "fake refund", "fake courier", "other"]

_RULE_CACHE_LOCK = threading.Lock()
_RULE_CACHE = {}  # sha256(message) -> (result, monotonic_ts)
_RULE_CACHE_TTL = 120
_RULE_CACHE_MAX = 50
_VT_REFRESH_LOCK = threading.Lock()


def _get_cached_rule(message):
    key = hashlib.sha256((message or "").encode("utf-8")).hexdigest()
    now = time.monotonic()
    with _RULE_CACHE_LOCK:
        entry = _RULE_CACHE.get(key)
        if entry is None:
            return None
        result, stored_at = entry
        if (now - stored_at) > _RULE_CACHE_TTL:
            _RULE_CACHE.pop(key, None)
            return None
        return result


def _set_cached_rule(message, result):
    key = hashlib.sha256((message or "").encode("utf-8")).hexdigest()
    now = time.monotonic()
    with _RULE_CACHE_LOCK:
        if len(_RULE_CACHE) >= _RULE_CACHE_MAX:
            expired = [k for k, (_, ts) in _RULE_CACHE.items() if (now - ts) > _RULE_CACHE_TTL]
            for k in expired:
                _RULE_CACHE.pop(k, None)
            if len(_RULE_CACHE) >= _RULE_CACHE_MAX:
                oldest_key = min(_RULE_CACHE.items(), key=lambda item: item[1][1])[0]
                _RULE_CACHE.pop(oldest_key, None)
        _RULE_CACHE[key] = (result, now)


def _start_vt_refresh_in_background():
    """Run refresh_one_virustotal() in a guarded daemon thread so GET /monitor stays fast."""
    if not _VT_REFRESH_LOCK.acquire(blocking=False):
        return

    def _worker():
        try:
            refresh_one_virustotal()
        finally:
            _VT_REFRESH_LOCK.release()

    threading.Thread(target=_worker, daemon=True).start()


def friendly_time(iso_text):
    """Show a stored time as a normal date, or a dash if we have none."""
    if not iso_text:
        return "not yet"
    try:
        parsed = datetime.fromisoformat(iso_text)
    except ValueError:
        return iso_text
    return parsed.strftime("%d %b %Y, %I:%M %p")


def within_days(iso_text, days):
    """True if an ISO time falls inside the last N days."""
    if not iso_text:
        return False
    try:
        parsed = datetime.fromisoformat(iso_text)
    except ValueError:
        return False
    if parsed.tzinfo is None:
        parsed = parsed.astimezone()
    cutoff = datetime.now().astimezone() - timedelta(days=days)
    return parsed >= cutoff


def mask_message(text):
    """Hide long numbers except the last two digits. Names are not extracted."""
    if not text:
        return ""

    def hide(match):
        digits = match.group(0)
        hidden = "*" * (len(digits) - 2)
        return hidden + digits[-2:]

    masked = re.sub(r"\d{4,}", hide, text)
    if len(masked) > 1000:
        masked = masked[:1000]
    return masked


def enrichment_from_sample(record):
    """Turn a sample record into the fields the scorer understands.

    Day counts are measured from today, so the file does not go stale.
    """
    age = record.get("registered_days_ago")
    cert_age = record.get("cert_days_ago")
    data = engine.blank_enrichment()
    data["demo"] = True
    data["age_days"] = age
    data["registered_on"] = engine.date_from_days_ago(age)
    data["registrar"] = record.get("registrar") or ""
    data["ip"] = record.get("ip") or ""
    data["hosted_by"] = record.get("isp") or record.get("hosted_by") or ""
    data["country"] = record.get("country") or ""
    data["issuer"] = record.get("issuer") or ""
    data["cert_days"] = cert_age
    data["cert_on"] = engine.date_from_days_ago(cert_age)
    if "vt_malicious" in record:
        data["vt_malicious"] = record.get("vt_malicious")
    return data


def sample_record_for(host):
    """Built-in example values, or a row from the replay file. None if it is a live domain."""
    if not host:
        return None
    name = host.lower().strip(".")
    if name.startswith("www."):
        name = name[4:]
    if name in engine.DEMO_ENRICHMENT:
        return engine.DEMO_ENRICHMENT[name]
    replay = enrich.replay_by_domain()
    if name in replay:
        return replay[name]
    return None


def prepare_target(link, with_vt, offline):
    """Attach enrichment to one link. Sample domains never cause a live request."""
    host = link["host"]
    sample = sample_record_for(host)
    # Evaluation mode never uses sample numbers or the network. Age stays unknown.
    if offline:
        data = engine.blank_enrichment()
    elif sample is not None:
        data = enrichment_from_sample(sample)
    elif enrich.is_sample_domain(host):
        data = engine.blank_enrichment()
        data["demo"] = True
    else:
        data = enrich.lookup_domain(host, with_vt=with_vt, timeout=8)
    return {
        "link": link,
        "enrichment": data,
        "report_count": 0 if offline else db.report_count("domain", host),
    }


def analyse_text(text, offline=False):
    """Run the checker. offline=True is for evaluate.py and never touches the network."""
    found = engine.extract(text)
    targets = []
    for link in found["targets"][:8]:
        target = prepare_target(link, with_vt=False, offline=offline)
        host = target["link"]["host"]
        if (
            not offline
            and sample_record_for(host) is None
            and not enrich.is_sample_domain(host)
            and not engine.is_whitelisted(host)
        ):
            target["enrichment"]["openphish"] = enrich.check_openphish(
                target["link"].get("url"), host
            )
        targets.append(target)
    phone_counts = {}
    upi_counts = {}
    if not offline:
        for phone in found["phones"]:
            phone_counts[phone] = db.report_count("phone", phone)
        for upi in found["upis"]:
            upi_counts[upi] = db.report_count("upi", upi)
    flagged_hosts = set()
    if not offline:
        for item in targets:
            row = db.get_flagged(item["link"]["host"])
            if row is not None and row.get("status") != "ignored":
                flagged_hosts.add(item["link"]["host"])
    watchlist = engine.DEFAULT_WATCHLIST if offline else db.get_watchlist()

    def run_score():
        return engine.score_message(
            text,
            targets,
            phone_counts,
            upi_counts,
            flagged_hosts,
            watchlist,
        )

    result = run_score()
    # One VirusTotal call, and only for the link that scored highest.
    winner = result.get("host") or ""
    if winner and not offline and sample_record_for(winner) is None and not enrich.is_sample_domain(winner):
        vt_value = enrich.fetch_virustotal(winner, timeout=12)
        if vt_value is not None:
            for item in targets:
                if item["link"]["host"] == winner:
                    item["enrichment"]["vt_malicious"] = vt_value
            result = run_score()
    result["trimmed"] = len(found["targets"]) > 8
    result["demo_example"] = winner in engine.DEMO_ENRICHMENT
    return result


def flagged_row_from_score(host, brand, scored, enrichment, sample, origin):
    """Build the database row for one flagged website."""
    data = enrichment or engine.blank_enrichment()
    reasons = json.dumps(scored["reasons"])
    vt_text = ""
    if data.get("vt_malicious") is not None:
        vt_text = str(data.get("vt_malicious"))
    used_brand = scored.get("brand") or brand or ""
    return {
        "domain": host,
        "brand": used_brand,
        "score": scored["score"],
        "reasons": reasons,
        "top_reason": scored.get("top_reason") or "",
        "status": "new",
        "registered_on": data.get("registered_on") or "",
        "registrar": data.get("registrar") or "",
        "hosted_by": data.get("hosted_by") or "",
        "country": data.get("country") or "",
        "cert_issuer": data.get("issuer") or "",
        "cert_issued": data.get("cert_on") or "",
        "vt_result": vt_text,
        "ip": data.get("ip") or "",
        "scam_type": engine.scam_type_for_brand(used_brand),
        "sample": sample,
        "origin": origin,
    }


def save_scored_domain(host, brand_hint, enrichment, sample, origin, watchlist):
    """Score one website with no message text, and save it when the score is 30 or more."""
    link = engine.describe_link(host, "")
    scored = engine.score_domain(
        host,
        link,
        enrichment,
        watchlist,
        db.report_count("domain", host),
        False,
    )
    if scored["score"] < 30 and not scored.get("brand") and brand_hint:
        # The certificate search found it under this brand even if the name check was unsure.
        scored["brand"] = brand_hint
        scored["scam_type"] = engine.scam_type_for_brand(brand_hint)
    scan_log.record(host, scored.get("brand") or brand_hint or "", scored, enrichment, sample, origin)
    if scored["score"] < 30:
        return False
    db.upsert_flagged(flagged_row_from_score(host, brand_hint, scored, enrichment, sample, origin))
    return True


def load_replay(intentional):
    """Save the sample certificate file into the flagged table. No live lookups."""
    rows = enrich.load_replay_rows()
    watchlist = db.get_watchlist()
    saved = 0
    for record in rows:
        host = str(record.get("domain") or "").lower()
        if not host:
            continue
        data = enrichment_from_sample(record)
        brand = str(record.get("brand") or "")
        if save_scored_domain(host, brand, data, True, "replay", watchlist):
            saved = saved + 1
    db.meta_set("last_scan", datetime.now().astimezone().isoformat(timespec="seconds"))
    db.meta_set("last_mode", "sample")
    if intentional:
        notice = "Showing saved sample data (demo mode)."
    else:
        notice = (
            "Showing saved sample data (demo mode) because the live certificate log didn't respond."
        )
    db.meta_set("last_notice", notice)
    return notice, saved


def run_live_scan(only_brands=None):
    """Check the certificate log for the next brands on the watchlist."""
    brands = db.get_watchlist()
    if not brands:
        return "Add a brand to the watchlist first.", 0
    if only_brands:
        chosen = [b for b in brands if b in only_brands][:SCAN_BRANDS]
        if not chosen:
            return "None of the ticked brands are on the watchlist.", 0
    else:
        offset_text = db.meta_get("watch_offset", "0")
        try:
            offset = int(offset_text)
        except ValueError:
            offset = 0
        chosen = []
        count = SCAN_BRANDS
        if count > len(brands):
            count = len(brands)
        for index in range(count):
            chosen.append(brands[(offset + index) % len(brands)])
        db.meta_set("watch_offset", str((offset + count) % len(brands)))

    answered = 0
    candidates = []
    for brand in chosen:
        rows = enrich.certificates_for_brand(brand, timeout=45)
        if rows is None:
            continue
        answered = answered + 1
        names, details = enrich.names_from_certificates(rows, SCAN_NAMES_PER_BRAND)
        kept = 0
        for name in names:
            if engine.is_whitelisted(name) or enrich.is_sample_domain(name):
                if not enrich.is_sample_domain(name):
                    scan_log.record_skipped(name, brand, "Official website, not scored")
                db.mark_seen(name)
                continue
            if db.has_seen(name):
                continue
            if kept >= SCAN_NEW_PER_BRAND:
                scan_log.record_seen_only(name, brand, "Seen, not scored this time (scan limit)")
                continue
            info = details.get(name) or {}
            candidates.append({"domain": name, "brand": brand, "cert": info})
            kept = kept + 1

    if answered == 0:
        notice, saved = load_replay(False)
        return notice, saved

    watchlist = db.get_watchlist()
    started = time.time()
    saved = 0
    stopped = False
    for item in candidates:
        if time.time() - started > SCAN_TIME_BUDGET:
            stopped = True
            break
        host = item["domain"]
        # Certificate date from the log we already fetched. Other fields are looked up.
        cert = item.get("cert") or {}
        data = enrich.lookup_domain(host, with_vt=False, timeout=8)
        parsed = enrich._parse_when(cert.get("not_before"))
        if parsed is not None:
            data["cert_days"] = enrich._days_ago(parsed)
            data["cert_on"] = parsed.date().isoformat()
            data["issuer"] = cert.get("issuer") or data.get("issuer") or ""
        if save_scored_domain(host, item["brand"], data, False, "live", watchlist):
            saved = saved + 1
        db.mark_seen(host)

    refresh_one_virustotal()
    db.meta_set("last_scan", datetime.now().astimezone().isoformat(timespec="seconds"))
    db.meta_set("last_mode", "live")
    notice = (
        "Checked "
        + str(len(chosen))
        + " brands. New names are limited to "
        + str(SCAN_NEW_PER_BRAND)
        + " per brand so this page can finish."
    )
    if stopped:
        notice = notice + " The time limit was reached. Run Scan now again to continue."
    if saved == 0:
        notice = notice + " Nothing new scored 30 or more."
    db.meta_set("last_notice", notice)
    return notice, saved


def refresh_one_virustotal():
    """Ask VirusTotal about one live flagged site, if the 16 second gap has passed.

    Sample domains are skipped. Refresh the Monitor page later to fill the next one.
    """
    rows = db.all_flagged()
    pending = []
    for row in rows:
        if row.get("sample"):
            continue
        if row.get("status") == "ignored":
            continue
        if row.get("vt_result"):
            continue
        pending.append(row)
    pending.sort(key=lambda row: row.get("score") or 0, reverse=True)
    if not pending:
        return
    target = pending[0]
    vt_value = enrich.fetch_virustotal(target["domain"], timeout=12)
    if vt_value is None:
        return
    data = engine.blank_enrichment()
    data["registered_on"] = target.get("registered_on") or ""
    data["registrar"] = target.get("registrar") or ""
    data["ip"] = target.get("ip") or ""
    data["hosted_by"] = target.get("hosted_by") or ""
    data["country"] = target.get("country") or ""
    data["issuer"] = target.get("cert_issuer") or ""
    data["cert_on"] = target.get("cert_issued") or ""
    if data["registered_on"]:
        try:
            registered = datetime.strptime(data["registered_on"][:10], "%Y-%m-%d")
            data["age_days"] = max(0, (datetime.now() - registered).days)
        except ValueError:
            data["age_days"] = None
    if data["cert_on"]:
        try:
            issued = datetime.strptime(data["cert_on"][:10], "%Y-%m-%d")
            data["cert_days"] = max(0, (datetime.now() - issued).days)
        except ValueError:
            data["cert_days"] = None
    data["vt_malicious"] = vt_value
    scored = engine.score_domain(
        target["domain"],
        engine.describe_link(target["domain"], ""),
        data,
        db.get_watchlist(),
        db.report_count("domain", target["domain"]),
        False,
    )
    db.update_vt(
        target["domain"],
        str(vt_value),
        scored["score"],
        json.dumps(scored["reasons"]),
        scored.get("top_reason") or "",
    )


def registered_label(iso_date):
    """Show a registration date as '3 days ago' when it is recent."""
    if not iso_date:
        return "couldn't check"
    try:
        day = datetime.strptime(iso_date[:10], "%Y-%m-%d")
    except ValueError:
        return iso_date
    days = (datetime.now() - day).days
    if days < 0:
        days = 0
    if days <= 90:
        return engine.age_phrase(days)
    return day.strftime("%d %b %Y")


def campaign_share_lines(campaign):
    """Plain sentences about what the websites in a campaign have in common."""
    lines = []
    shares = campaign["shares"]
    for ip in shares.get("ip") or []:
        lines.append("They share the hosting address " + ip + ".")
    for registrar in shares.get("registrar") or []:
        lines.append(
            "They use the registrar "
            + registrar
            + ", copy the same brand, and were registered within 3 days of each other."
        )
    for phone in shares.get("phone") or []:
        lines.append("Reports tie them to the phone number " + phone + ".")
    for upi in shares.get("upi") or []:
        lines.append("Reports tie them to the UPI ID " + upi + ".")
    if shares.get("report"):
        lines.append("Some of them were submitted in the same report.")
    if not lines:
        lines.append("They are grouped because their details overlap.")
    return lines


def dashboard_sentence(week_rows, campaigns):
    """One sentence built only from what is actually stored."""
    count = len(week_rows)
    if count == 0:
        return "Nothing has been flagged in the last 7 days."
    if count == 1:
        site_word = "website"
    else:
        site_word = "websites"
    week_names = set()
    for row in week_rows:
        week_names.add(row["domain"])
    groups = []
    covered = 0
    for campaign in campaigns:
        inside = 0
        for member in campaign["members"]:
            if member["domain"] in week_names:
                inside = inside + 1
        if inside >= 2:
            groups.append(inside)
            covered = covered + inside
    sentence = "This week we flagged " + str(count) + " suspicious " + site_word + "."
    if not groups:
        return sentence
    if len(groups) == 1:
        return sentence + " " + str(covered) + " of them look like they come from the same group."
    return (
        sentence
        + " "
        + str(covered)
        + " of them look like they come from the same "
        + str(len(groups))
        + " groups."
    )


def chart_counts(flagged_rows, reports):
    """Count scam types from flagged sites, plus reports that have no website."""
    counts = {}
    for name in SCAM_TYPES:
        counts[name] = 0
    flagged_names = set()
    for row in flagged_rows:
        if row.get("status") == "ignored":
            continue
        flagged_names.add(row["domain"])
        kind = row.get("scam_type") or "other"
        if kind not in counts:
            kind = "other"
        counts[kind] = counts[kind] + 1
    for report in reports:
        domain_name = (report.get("domain") or "").lower()
        if domain_name and domain_name in flagged_names:
            continue
        kind = report.get("scam_type") or "other"
        if kind not in counts:
            kind = "other"
        counts[kind] = counts[kind] + 1
    highest = 0
    for name in SCAM_TYPES:
        if counts[name] > highest:
            highest = counts[name]
    bars = []
    for name in SCAM_TYPES:
        width = 0
        if highest > 0 and counts[name] > 0:
            width = int(round((counts[name] / highest) * 100))
            if width < 4:
                width = 4
        bars.append({"label": name[:1].upper() + name[1:], "count": counts[name], "width": width})
    return bars, highest


def seed_demo_reports():
    """Insert 12 sample reports, and the sample websites they mention if needed.

    Running it again replaces the previous demo reports instead of stacking copies.
    """
    db.clear_demo_data()
    replay = enrich.replay_by_domain()
    plan = [
        ("fake bill", "bescom-bill-pay.xyz", "9845011122", "", "BESCOM bill pay link, pay tonight."),
        ("fake bill", "bescom-disconnect-now.top", "9845011122", "", "Power cut message with a BESCOM link."),
        ("fake bill", "mybescom-bill.online", "9845011122", "", "Another unpaid bill message."),
        ("fake KYC", "hdfc-kyc-urgent.top", "", "help@okhdfcbank", "Account blocked, complete KYC."),
        ("fake KYC", "hdfc-account-blocked.click", "", "help@okhdfcbank", "HDFC closure threat."),
        ("fake KYC", "hdfcbank-secure-login.xyz", "9012345678", "", "Login link for a blocked card."),
        ("fake refund", "phonepe-refund-claim.top", "", "claim@paytm", "Refund waiting, pay a fee."),
        ("fake refund", "phonepe-reward-now.xyz", "", "claim@paytm", "Reward claim link."),
        ("fake courier", "indiapost-customs-fee.xyz", "9123409876", "", "Customs fee for a parcel."),
        ("fake courier", "indiapost-tracking-pay.top", "9123409876", "", "Redelivery fee message."),
        ("fake refund", "phonepe-cashback.xyz", "", "win@ybl", "Cashback you did not expect."),
        ("other", "epfo-kyc-update.top", "9800012345", "", "EPFO update link."),
    ]
    watchlist = db.get_watchlist()
    for kind, domain, phone, upi, message in plan:
        record = replay.get(domain)
        if record is not None and db.get_flagged(domain) is None:
            data = enrichment_from_sample(record)
            save_scored_domain(
                domain,
                record.get("brand") or "",
                data,
                True,
                "demo-seed",
                watchlist,
            )
        db.add_report(domain, phone, upi, kind, mask_message(message), True, "")


def normalise_phone(value):
    """Keep a 10 digit Indian mobile number, or return an empty string."""
    digits = re.sub(r"\D", "", value or "")
    if digits.startswith("91") and len(digits) == 12:
        digits = digits[2:]
    if len(digits) == 10 and digits[0] in "6789":
        return digits
    return ""


def normalise_upi(value):
    """Keep a valid UPI ID from the dedicated UPI input field."""
    text = (value or "").strip().lower()
    if re.fullmatch(r"[a-z0-9._-]{2,50}@[a-z][a-z0-9]{1,30}", text):
        return text
    return ""


def normalise_link(value):
    """Turn a pasted link or bare domain into a host name."""
    text = (value or "").strip()
    if not text:
        return ""
    if "://" not in text and engine.looks_like_domain(text.lower()):
        host = text.lower().strip(".")
        if host.startswith("www."):
            host = host[4:]
        return host
    found = engine.extract(text)
    if found["targets"]:
        return found["targets"][0]["host"]
    return ""


@app.context_processor
def inject_nav():
    """Give every template the current page name."""
    return {"endpoint": request.endpoint}


@app.route("/", methods=["GET", "POST"])
def check():
    """Home page: paste a message and see the score. The AI investigator runs only on request."""
    message = ""
    result = None
    error = ""
    if request.method == "POST":
        message = (request.form.get("message") or "").strip()
        if not message:
            error = "Paste a message or a link first."
        elif len(message) > 8000:
            error = "That message is too long. Paste the suspicious part only."
        else:
            result = analyse_text(message, offline=False)
            _set_cached_rule(message, result)
    return render_template(
        "check.html",
        message=message,
        result=result,
        error=error,
        examples=engine.DEMO_EXAMPLES,
    )

@app.route("/check/investigate", methods=["POST"])
def check_investigate():
    """Run the investigator for the pasted message and return the answer as JSON."""
    message = (request.form.get("message") or "").strip()
    if not message or len(message) > 8000:
        return jsonify({"ok": False, "error": "No message to check."})
    rule = _get_cached_rule(message)
    if rule is None:
        rule = analyse_text(message, offline=False)
        _set_cached_rule(message, rule)
    return jsonify(agent.run_investigation(message, rule))

@app.route("/monitor", methods=["GET"])
def monitor():
    """Watchlist, brand picker, scan buttons, and the websites the monitor found."""
    # Fills VirusTotal for one live site at a time in the background. Sample rows are skipped.
    _start_vt_refresh_in_background()
    view = request.args.get("view") or "review"
    if view not in ("review", "all"):
        view = "review"

    flagged = []
    for row in db.all_flagged():
        item = dict(row)
        item["registered_label"] = registered_label(item.get("registered_on"))
        item["brand_label"] = engine.brand_label(item.get("brand"))
        flagged.append(item)
    flagged_by_domain = {r["domain"]: r for r in flagged}

    # Everything the monitor scored, plus flagged rows saved before the log existed.
    found = []
    for r in scan_log.all_rows():
        item = dict(r)
        item["registered_label"] = registered_label(item.get("registered_on"))
        item["brand_label"] = engine.brand_label(item.get("brand"))
        flag = flagged_by_domain.get(item["domain"])
        item["flagged"] = flag is not None
        item["status"] = flag.get("status") if flag else ""
        found.append(item)
    logged = {r["domain"] for r in found}
    for r in flagged:
        if r["domain"] not in logged:
            extra = dict(r)
            extra["flagged"] = True
            found.append(extra)
    found.sort(key=lambda r: -(r.get("score") or 0))

    hide_demo = db.meta_get("hide_demo", "0") == "1"
    if hide_demo:
        flagged = [r for r in flagged if not r.get("sample")]
        found = [r for r in found if not r.get("sample")]

    counts = {
        "all": len(found),
        "review": len([r for r in flagged if r.get("status") == "new"]),
    }
    rows = [r for r in flagged if r.get("status") == "new"] if view == "review" else []
    notice = request.args.get("notice") or ""
    return render_template(
        "monitor.html",
        brands=db.get_watchlist(),
        rows=rows,
        found=found if view == "all" else [],
        view=view,
        hide_demo=hide_demo,
        counts=counts,
        last_scan=friendly_time(db.meta_get("last_scan", "")),
        notice=notice,
        form_error=request.args.get("error") or "",
        picker=brand_picker.picker_data(),
        remaining=[b for b in (request.args.get("remaining") or "").split(",") if b],
        scan_limit=SCAN_BRANDS,
        scan_new_limit=SCAN_NEW_PER_BRAND,
    )

@app.route("/monitor/demo-toggle", methods=["POST"])
def monitor_demo_toggle():
    """Show or hide demo rows on the Monitor page. The choice is remembered."""
    hidden = db.meta_get("hide_demo", "0") == "1"
    db.meta_set("hide_demo", "0" if hidden else "1")
    return redirect(url_for("monitor", view=request.form.get("view") or "review"))

@app.route("/monitor/scan", methods=["POST"])
def monitor_scan():
    """Run a live certificate scan, or fall back to the sample file."""
    notice, _saved = run_live_scan()
    started = auto_triage.start_in_background()
    if started:
        notice += " The agent is reviewing " + str(started) + " new website(s) in the background. Open the review queue in a minute."
    return redirect(url_for("monitor", notice=notice))


@app.route("/monitor/sample", methods=["POST"])
def monitor_sample():
    """Load the replay file on purpose. It does not contact those domains."""
    notice, _saved = load_replay(True)
    return redirect(url_for("monitor", notice=notice))


@app.route("/monitor/watchlist", methods=["POST"])
def monitor_watchlist():
    """Add or remove one brand word."""
    action = request.form.get("action") or ""
    brand = (request.form.get("brand") or "").strip().lower()
    error = ""
    if action == "remove":
        if brand:
            db.remove_brand(brand)
            brand_picker.remove_brand_meta(brand)
    else:
        if not brand:
            error = "Type a brand to add."
        elif not re.fullmatch(r"[a-z0-9]{2,30}", brand):
            error = "Use 2 to 30 letters or digits, with no spaces."
        elif not db.add_brand(brand):
            error = "That brand is already on the list."
    if error:
        return redirect(url_for("monitor", error=error))
    return redirect(url_for("monitor"))

@app.route("/monitor/scan-selected", methods=["POST"])
def monitor_scan_selected():
    """Scan only the brands the person ticked, one batch at a time."""
    picked = []
    for value in request.form.getlist("brands"):
        value = value.strip().lower()
        if re.fullmatch(r"[a-z0-9]{2,30}", value) and value not in picked:
            picked.append(value)
    picked = picked[:60]
    if not picked:
        return redirect(url_for("monitor", error="Tick at least one brand first."))
    for brand in picked:
        db.add_brand(brand)
    batch = picked[:SCAN_BRANDS]
    rest = picked[SCAN_BRANDS:]
    notice, _saved = run_live_scan(only_brands=batch)
    started = auto_triage.start_in_background()
    if started:
        notice += " The agent is reviewing " + str(started) + " new website(s) in the background."
    if rest:
        notice = (notice + " Scanned " + str(len(batch)) + " of " + str(len(picked))
                  + ". The rest are still ticked. Press Scan ticked brands again.")
    return redirect(url_for("monitor", notice=notice, remaining=",".join(rest)))


@app.route("/monitor/brand/add", methods=["POST"])
def monitor_brand_add():
    """Add a brand that is not on the list, with its official website."""
    ok, message = brand_picker.add_custom_brand(
        request.form.get("brand"), request.form.get("official"))
    if ok:
        return redirect(url_for("monitor", notice=message))
    return redirect(url_for("monitor", error=message))


@app.route("/monitor/status", methods=["POST"])
def monitor_status():
    """Change one flagged row to new, reviewed, or ignored."""
    domain = (request.form.get("domain") or "").strip().lower()
    status = request.form.get("status") or ""
    if domain:
        db.update_status(domain, status)
    return redirect(url_for("monitor"))


@app.route("/dashboard", methods=["GET"])
def dashboard():
    """A short picture of what has been flagged and reported."""
    flagged = db.all_flagged()
    reports = db.all_reports()
    week_rows = []
    latest = []
    for row in flagged:
        if row.get("status") == "ignored":
            continue
        if within_days(row.get("first_seen"), 7):
            week_rows.append(row)
        if len(latest) < 8:
            item = dict(row)
            item["brand_label"] = engine.brand_label(item.get("brand"))
            latest.append(item)
    campaigns = engine.group_campaigns(flagged, reports)
    bars, highest = chart_counts(flagged, reports)
    return render_template(
        "dashboard.html",
        sentence=dashboard_sentence(week_rows, campaigns),
        bars=bars,
        chart_empty=highest == 0,
        latest=latest,
        advisories=ADVISORIES,
        demo_included=db.demo_data_present(),
    )


@app.route("/dashboard/demo", methods=["POST"])
def dashboard_demo():
    """Add the 12 seeded reports so the dashboard and campaigns are not empty."""
    seed_demo_reports()
    return redirect(url_for("dashboard"))


@app.route("/dashboard/clear-demo", methods=["POST"])
def dashboard_clear_demo():
    """Remove the seeded reports and the flagged rows that exist only for them."""
    scan_log.clear_sample()
    community.clear_demo()
    db.clear_demo_data()
    return redirect(url_for("dashboard"))


@app.route("/campaigns", methods=["GET"])
def campaigns():
    """Group flagged websites that look like they come from the same operation."""
    flagged = db.all_flagged()
    reports = db.all_reports()
    grouped = engine.group_campaigns(flagged, reports)
    cards = []
    for campaign in grouped:
        members = []
        for member in campaign["members"]:
            members.append(
                {
                    "domain": member["domain"],
                    "score": member.get("score") or 0,
                    "brand_label": engine.brand_label(member.get("brand")),
                    "sample": bool(member.get("sample")),
                }
            )
        cards.append(
            {
                "title": campaign["title"],
                "size": campaign["size"],
                "lines": campaign_share_lines(campaign),
                "first_seen": friendly_time(campaign.get("first_seen")),
                "last_seen": friendly_time(campaign.get("last_seen")),
                "report_count": campaign["report_count"],
                "members": members,
                "sample": campaign["sample"],
            }
        )
    alone = 0
    active = 0
    for row in flagged:
        if row.get("status") == "ignored":
            continue
        active = active + 1
    grouped_count = 0
    for card in cards:
        grouped_count = grouped_count + card["size"]
    alone = active - grouped_count
    return render_template(
        "campaigns.html",
        cards=cards,
        alone=alone,
        demo_included=db.demo_data_present(),
    )


@app.route("/report", methods=["GET", "POST"])
def report():
    """Let a person store a link, number, or UPI ID for the next victim."""
    thanks = None
    error = ""
    form = {
        "message": request.args.get("message") or "",
        "link": request.args.get("link") or "",
        "phone": request.args.get("phone") or "",
        "upi": request.args.get("upi") or "",
        "scam_type": request.args.get("scam_type") or "other",
        "note": request.args.get("note") or "",
    }
    if request.method == "GET":
        thanks = session.pop("thanks", None)
    if request.method == "POST":
        form["message"] = request.form.get("message") or ""
        form["link"] = request.form.get("link") or ""
        form["phone"] = request.form.get("phone") or ""
        form["upi"] = request.form.get("upi") or ""
        form["scam_type"] = request.form.get("scam_type") or "other"
        form["note"] = request.form.get("note") or ""
        if form["scam_type"] not in SCAM_TYPES:
            form["scam_type"] = "other"
        if request.form.get("prefill") == "1":
            return render_template(
                "report.html",
                form=form,
                thanks=None,
                error="",
                scam_types=SCAM_TYPES,
            )
        combined = form["message"] + "\n" + form["note"]
        found = engine.extract(combined)
        domains = []
        for target in found["targets"]:
            if target["host"] not in domains:
                domains.append(target["host"])
        typed_link = normalise_link(form["link"])
        if typed_link and typed_link not in domains:
            domains.insert(0, typed_link)
        phones = list(found["phones"])
        typed_phone = normalise_phone(form["phone"])
        if typed_phone and typed_phone not in phones:
            phones.insert(0, typed_phone)
        upis = list(found["upis"])
        typed_upi = normalise_upi(form["upi"])
        if typed_upi and typed_upi not in upis:
            upis.insert(0, typed_upi)
        if not domains and not phones and not upis:
            error = "Add a link, a phone number, or a UPI ID so the next person can be warned."
        else:
            batch = uuid.uuid4().hex
            masked = mask_message(form["message"])
            max_rows = max(len(domains), len(phones), len(upis), 1)
            for idx in range(max_rows):
                domain = domains[idx] if idx < len(domains) else ""
                phone = phones[idx] if idx < len(phones) else ""
                upi = upis[idx] if idx < len(upis) else ""
                db.add_report(domain, phone, upi, form["scam_type"], masked if idx == 0 else "", False, batch)
            lines = []
            for domain in domains:
                count = db.report_count("domain", domain)
                lines.append(domain + " has been reported " + str(count) + " times.")
            for phone in phones:
                count = db.report_count("phone", phone)
                lines.append("The number " + phone + " has been reported " + str(count) + " times.")
            for upi in upis:
                count = db.report_count("upi", upi)
                lines.append(upi + " has been reported " + str(count) + " times.")
            session["thanks"] = lines
            return redirect(url_for("report"))
    return render_template(
        "report.html",
        form=form,
        thanks=thanks,
        error=error,
        scam_types=SCAM_TYPES,
    )


@app.route("/learn", methods=["GET"])
def learn():
    """Plain-language explanation of the tool, for the viva and for users."""
    return render_template("learn.html", score_guide=engine.SCORE_GUIDE)


@app.errorhandler(404)
def missing(_error):
    """A quiet page when the address is wrong."""
    return render_template("404.html"), 404

from review_routes import bp as review_bp
app.register_blueprint(review_bp)

from campaign_ai import bp as campaign_ai_bp
app.register_blueprint(campaign_ai_bp)

from lookup_routes import bp as lookup_bp
app.register_blueprint(lookup_bp)

from breach_routes import bp as breach_bp
app.register_blueprint(breach_bp)

if __name__ == "__main__":
    # Port 5000 is taken by macOS AirPlay, so the app listens on 5001 by default.
    app.run(
        host=os.environ.get("CYBERNEXUS_HOST", "127.0.0.1"),
        port=int(os.environ.get("PORT", "5001")),
        debug=os.environ.get("CYBERNEXUS_DEBUG", "0") == "1",
    )
