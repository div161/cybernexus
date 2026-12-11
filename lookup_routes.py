import re

from flask import Blueprint, jsonify, redirect, render_template, request, url_for

import db
import lookup_agent
import verified

bp = Blueprint("lookup", __name__)

UPI_RE = re.compile(r"^[a-z0-9._-]{2,50}@[a-z][a-z0-9]{1,30}$")


def clean_phone(text):
    digits = verified.normalise_number(text)
    return digits if re.fullmatch(r"[6-9][0-9]{9}", digits) else ""


def clean_upi(text):
    value = (text or "").strip().lower()
    return value if UPI_RE.match(value) else ""


def identify(query):
    """Returns (kind, value). Empty strings if it is not something we can look up."""
    phone = clean_phone(query)
    upi = clean_upi(query)
    digits = verified.normalise_number(query)
    if phone:
        return "phone", phone
    if upi:
        return "upi", upi
    if re.fullmatch(r"[0-9]{4,13}", digits) and verified.find_number(digits):
        return "phone", digits
    if re.fullmatch(r"(?:1800|1860)[0-9]{4,7}", digits):
        return "phone", digits
    return "", ""


def reports_for(column, value):
    """column is always 'phone' or 'upi' from this file, never from the user."""
    conn = db.connect()
    rows = conn.execute(
        "SELECT scam_type, demo, created_at FROM reports WHERE " + column
        + " = ? ORDER BY demo ASC, id DESC LIMIT 200",
        (value,),
    ).fetchall()
    conn.close()
    return [dict(r) for r in rows]


@bp.route("/lookup", methods=["GET", "POST"])
def lookup_page():
    query = ""
    kind = ""
    value = ""
    rows = []
    error = ""
    if request.method == "POST":
        query = (request.form.get("query") or "").strip()
        kind, value = identify(query)
        if not value:
            error = ("Type a 10 digit mobile number, a UPI ID like name@bank, "
                     "or a helpline number from our verified list.")
        else:
            rows = reports_for(kind, value)
    demo_count = sum(1 for r in rows if r.get("demo"))
    real_count = len(rows) - demo_count
    level = "dangerous" if real_count >= 2 else ("suspicious" if real_count == 1 else "none")
    official = verified.find_number(value) if kind == "phone" else None
    return render_template(
        "lookup.html",
        query=query, kind=kind, value=value, rows=rows, error=error,
        real_count=real_count, demo_count=demo_count, level=level, official=official,
    )


@bp.route("/lookup/investigate", methods=["POST"])
def lookup_investigate():
    kind, value = identify(request.form.get("value") or "")
    if not value:
        return jsonify({"ok": False, "error": "That is not a number or UPI ID we can look up."})
    return jsonify(lookup_agent.run_investigation(kind, value))


@bp.route("/verified", methods=["GET", "POST"])
def verified_page():
    if request.method == "POST":
        ok, message = verified.add_contact(
            request.form.get("name"), request.form.get("number"), request.form.get("source"))
        return redirect(url_for("lookup.verified_page", message=message))
    message = request.args.get("message") or ""
    return render_template("verified.html", contacts=verified.all_contacts(), message=message)


@bp.route("/verified/remove", methods=["POST"])
def verified_remove():
    contact_id = request.form.get("id") or ""
    if contact_id.isdigit():
        verified.remove_contact(int(contact_id))
    return redirect(url_for("lookup.verified_page"))