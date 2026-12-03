"""After a scan, let the agent review the new flagged websites in the background.
It only proposes. A person approves in the review queue."""
import threading

import agent_review as ar
import db

_lock = threading.Lock()
_running = False


def has_proposal(domain):
    conn = db.connect()
    row = conn.execute("SELECT 1 FROM proposals WHERE domain = ?", (domain,)).fetchone()
    conn.close()
    return row is not None


def candidates():
    """New real (not demo) flagged websites with no proposal yet, highest score first."""
    rows = [r for r in db.all_flagged() if r.get("status") == "new" and not r.get("sample")]
    rows.sort(key=lambda r: -(r.get("score") or 0))
    out = [r["domain"] for r in rows if not has_proposal(r["domain"])]
    return out[: ar.MAX_PER_BATCH]


def _work(domains):
    global _running
    try:
        ar.run_review(domains)
    finally:
        _running = False


def start_in_background():
    """Returns how many websites the agent started reviewing."""
    global _running
    with _lock:
        if _running:
            return 0
        domains = candidates()
        if not domains:
            return 0
        _running = True
    threading.Thread(target=_work, args=(domains,), daemon=True).start()
    return len(domains)