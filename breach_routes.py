import re

import requests
from flask import Blueprint, Response, render_template

bp = Blueprint("breach", __name__)


@bp.route("/breach")
def breach_page():
    return render_template("breach.html")


@bp.route("/breach/range/<prefix>")
def breach_range(prefix):
    """Pass the first 5 characters of a hash to the Pwned Passwords service. Nothing is stored."""
    prefix = prefix.upper()
    if not re.fullmatch(r"[0-9A-F]{5}", prefix):
        return Response("bad prefix", status=400, mimetype="text/plain")
    try:
        r = requests.get(
            "https://api.pwnedpasswords.com/range/" + prefix,
            headers={"Add-Padding": "true", "User-Agent": "CyberNexus-college-project"},
            timeout=10,
        )
        if r.status_code != 200:
            return Response("lookup failed", status=502, mimetype="text/plain")
        return Response(r.text, mimetype="text/plain")
    except requests.RequestException:
        return Response("lookup failed", status=502, mimetype="text/plain")