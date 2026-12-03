from flask import Blueprint, Response, redirect, render_template, request, url_for

import agent_review as ar
import db 
import community

bp = Blueprint("review", __name__)


@bp.route("/monitor/review", methods=["GET"])
def review_page():
    return render_template(
        "review.html",
        pending=ar.pending_proposals(),
        decided=ar.recent_decided(),
        blocklist=ar.blocklist_rows(),
        notice=request.args.get("notice") or "",
    )


@bp.route("/monitor/review/run", methods=["POST"])
def review_run():
    domains = [d.strip().lower() for d in request.form.getlist("domains") if d.strip()][:50]
    if not domains:
        return redirect(url_for("review.review_page", notice="Tick at least one website first."))
    out = ar.run_review(domains)
    notice = "The agent reviewed " + str(out["done"]) + " website(s)."
    if out["skipped"]:
        notice += " " + str(out["skipped"]) + " more were left out. Review at most " + str(ar.MAX_PER_BATCH) + " at a time."
    if out["failed"] or out["error"]:
        notice += " Some could not be reviewed (" + (out["error"] or "unknown") + ")."
    return redirect(url_for("review.review_page", notice=notice))


@bp.route("/monitor/review/decide", methods=["POST"])
def review_decide():
    ids = [int(i) for i in request.form.getlist("ids") if i.isdigit()]
    decision = request.form.get("decision")
    if decision not in ("approve", "approve_report", "reject") or not ids:
        return redirect(url_for("review.review_page", notice="Pick at least one row first."))
    approved, rejected, reported = ar.decide(ids, decision)
    note = str(approved) + " approved, " + str(rejected) + " rejected."
    if reported:
        note += " " + str(reported) + " added to community reports."
    return redirect(url_for("review.review_page", notice=note))


@bp.route("/monitor/blocklist/remove", methods=["POST"])
def blocklist_remove():
    domain = (request.form.get("domain") or "").strip().lower()
    if domain:
        ar.remove_from_blocklist(domain)
    return redirect(url_for("review.review_page", notice="Removed from the blocklist."))


@bp.route("/blocklist.txt")
def blocklist_file():
    include_demo = request.args.get("include_demo") == "1"
    return Response(ar.blocklist_text(include_demo), mimetype="text/plain")

@bp.route("/audit")
def audit_page():
    conn = db.connect()
    rows = conn.execute("SELECT * FROM audit_log ORDER BY id DESC LIMIT 200").fetchall()
    counts = conn.execute(
        "SELECT action, COUNT(*) AS n FROM audit_log GROUP BY action"
    ).fetchall()
    conn.close()
    return render_template(
        "audit.html",
        rows=[dict(r) for r in rows],
        counts={c["action"]: c["n"] for c in counts},
    )

@bp.route("/community")
def community_page():
    return render_template(
        "community.html",
        people=community.people_reports(),
        flagged=community.agent_report_rows(),
    )