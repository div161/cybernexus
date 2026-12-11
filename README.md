# CyberNexus

CyberNexus is a local Flask + SQLite phishing checker, certificate transparency monitor, and human-in-the-loop DNS blocklist manager built for everyday users in India. It pairs a deterministic, explainable rule engine with read-only Gemini AI investigators and optional live Pi-hole v6 DNS blocking.

## Why Rule Engine + Read-Only AI + Human Approval

- **Deterministic rule engine (`engine.py`):** Every message or domain is scored transparently from `0` to `100` with plain-English reasons and point values (`Safe < 30`, `Suspicious 30–59`, `Dangerous 60+`). Official Indian bank, payment, and government domains (`.gov.in`, `.nic.in`, `.bank.in`, `.hdfc`, `.sbi`, and `WHITELIST`) are protected against false positives.
- **Read-only AI second opinion (`agent.py`, `agent_review.py`, `campaign_ai.py`, `lookup_agent.py`):** Gemini models only see read-only tools (`extract_indicators`, `is_official_site`, `lookup_website`, `check_community_reports`, `check_monitor_flag`, `check_verified_helpline`, `get_rule_engine_result`). Code-enforced guardrails prevent the AI from lowering the rule engine's verdict, hallucinating unverified domain ages, or calling VirusTotal more than once per investigation.
- **Human-in-the-loop blocking (`pihole_client.py`, `review_routes.py`):** The AI only proposes actions (`block`, `watch`, `dismiss`). Nothing is ever blocked or reported automatically; a human must explicitly approve each block before CyberNexus writes to the blocklist and syncs it to Pi-hole v6.

## Core Features & Architecture

| Page / Route | Module(s) | Purpose |
| --- | --- | --- |
| **Check** (`/`) | `app.py`, `engine.py`, `enrich.py`, `agent.py` | Paste a message or link for instant rule scoring, OpenPhish feed lookup, RDAP/DNS/crt.sh/VirusTotal enrichment, and an optional AI second opinion. |
| **Monitor** (`/monitor`) | `app.py`, `brand_picker.py`, `auto_triage.py`, `scan_log.py` | Watch `crt.sh` certificate transparency logs for watched brands, add custom brands with official websites, and queue suspicious sites for background AI review. |
| **Review & Block** (`/monitor/review`, `/audit`, `/community`, `/blocklist.txt`) | `agent_review.py`, `review_routes.py`, `pihole_client.py`, `community.py` | Approve/reject AI block proposals, sync live to Pi-hole v6, test live DNS blocking (`0.0.0.0`), view the UTC audit log, and inspect community reports. |
| **Dashboard** (`/dashboard`) | `app.py`, `db.py` | Weekly summary, scam-type breakdown, latest flagged sites, sample advisories, and demo data controls. |
| **Campaigns** (`/campaigns`) | `engine.py`, `campaign_ai.py` | Group flagged sites sharing non-CDN infrastructure, registrar patterns, or reports; run the AI campaign analyst or prepare 5-checkbox gated draft reports. |
| **Report a scam** (`/report`) | `app.py`, `db.py` | Privacy-preserving indicator reporting (domains, phones, UPIs, masked messages). |
| **Look up** (`/lookup`, `/verified`, `/breach`) | `lookup_routes.py`, `lookup_agent.py`, `verified.py`, `breach_routes.py` | Check phone/UPI community reports, compare against verified official helplines, ask the lookup assistant, or run a browser-side SHA-1 k-anonymity password breach check. |
| **Learn** (`/learn`) | `app.py`, `templates/learn.html` | Emergency "Help me now" steps (1930 / `cybercrime.gov.in`), scoring table, and data source attribution. |

## Quick Start 1: Local Python Setup

```bash
python3 -m venv venv
source venv/bin/activate
pip install -r requirements.txt
cp .env.example .env
# Edit .env to add GEMINI_API_KEY / VT_API_KEY if desired (optional)
python seed_verified.py
python app.py
```

Open `http://127.0.0.1:5001` in your browser.

## Quick Start 2: Docker Compose + Live Pi-hole Blocking

1. Copy `.env.example` to `.env` and set `PIHOLE_PASSWORD` (and optionally `GEMINI_API_KEY`, `VT_API_KEY`).
2. Start CyberNexus and Pi-hole v6 together:

```bash
docker compose up --build
```

3. Point your Mac's DNS to Pi-hole for a live browser demo:

```bash
./demo_dns.sh on
# Test in Safari, or disable "Use secure DNS" (DoH) in Chrome/Brave so queries use local DNS.
# Restore normal DNS when finished:
./demo_dns.sh off
```

4. In CyberNexus, open **Review & Block** (`/monitor/review`), approve a domain (or use the manual test block section), and click **Test block** to verify Pi-hole returns `0.0.0.0`.

## Quick Start 3: Deploying the Web App on Render

CyberNexus includes a `render.yaml` Blueprint for deploying the Docker web service (`gunicorn -w 1 --threads 4`).

1. Push the repository to GitHub and create a new Blueprint on Render pointing to `render.yaml`.
2. Set `GEMINI_API_KEY` and `VT_API_KEY` in the Render dashboard.
3. Note: Render's free tier uses ephemeral storage (SQLite resets on restart/redeploy), and Pi-hole DNS blocking stays local to your LAN/Docker host.

## Evaluation Results

Run the offline benchmark (no network or API keys required):

```bash
python evaluate.py
```

- **Run 1 (`data/test_samples.csv`):** `Caught scams: 30`, `Missed scams: 0`, `False alarms: 0`.
- **Run 2 (`data/results_run2.txt`):** Stress-tested against Romanized Hindi/Kannada messages, generic non-brand phishing domains, and reply-only task scams—motivating the read-only Gemini AI second opinion and URL path/APK/Telegram rules.

## Known Limitations & Safety Guardrails

- **No automatic blocking:** AI proposals are advisory only; every block requires explicit human approval and refuses whitelisted official domains.
- **Voice-call and image scams:** CyberNexus analyses pasted text, links, phone numbers, and UPI IDs; it does not inspect screenshots or live phone calls.
- **Rate limits & offline fallback:** External lookups (`crt.sh`, RDAP, `ip-api.com`, VirusTotal, OpenPhish) use timeouts and SQLite caching so the checker continues working when a feed is slow or offline.
