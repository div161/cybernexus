# Running CyberNexus + Pi-hole for a Small Shop or Office

This 1-page guide explains how to run CyberNexus and Pi-hole together on a local network so every phone, tablet, and laptop on the shop or office Wi-Fi is protected against approved scam domains.

## 1. Hardware & Startup

You only need **one spare PC, mini-PC, or Raspberry Pi** connected to the shop Wi-Fi (ideally via Ethernet) with Docker and Docker Compose installed.

1. Copy `.env.example` to `.env` and set a strong `PIHOLE_PASSWORD`:
   ```bash
   cp .env.example .env
   ```
2. Give that machine a **static LAN IP** on your router (for example, `192.168.1.50`).
3. Start CyberNexus and Pi-hole in the background:
   ```bash
   docker compose up -d --build
   ```
   - CyberNexus web UI: `http://192.168.1.50:5001`
   - Pi-hole admin UI: `http://192.168.1.50:8081/admin`
   - DNS server port: `53` on `192.168.1.50`

## 2. Two Ways to Protect Every Device on the Wi-Fi

### Option A: Automatic Live Sync (Recommended)
CyberNexus and Pi-hole run together on the same machine (`192.168.1.50`).
1. Open your shop Wi-Fi router's **DHCP / LAN DNS settings**.
2. Set the Primary DNS server to `192.168.1.50` (leave Secondary DNS blank, or point it to a second Pi-hole if you have one).
3. Reconnect phones/laptops to the Wi-Fi. Every DNS lookup now passes through Pi-hole, and any domain approved in CyberNexus is blocked immediately across the whole shop.

### Option B: Existing Pi-hole Subscription
If you already run Pi-hole on another box:
1. Open your existing Pi-hole Admin -> **Lists** (Adlists).
2. Add CyberNexus's live feed URL:
   ```text
   http://192.168.1.50:5001/blocklist.txt
   ```
3. Run **Update Gravity** (`pihole -g`) on a schedule to pull newly approved scam domains.

## 3. Daily Human-in-the-Loop Workflow

1. **Scan:** Open `http://192.168.1.50:5001/monitor` and click **Scan now** (or let background triage queue suspicious domains).
2. **Review & Block:** Open **Review & Block** (`/monitor/review`), inspect the AI recommendation and evidence, and tick only genuine scam domains.
3. **Approve:** Click **Approve selected** (or **Approve and add to community reports**). CyberNexus saves the domain and immediately pushes it (plus its `www.` variant) to Pi-hole.
4. **Verify:** Click **Test block** next to any entry in the Approved blocklist to confirm Pi-hole responds with `0.0.0.0`, and check `/audit` for the full UTC history.

## 4. Safely Turning Off the Machine

If you shut down or unplug the CyberNexus + Pi-hole machine while your router's DHCP DNS still points to `192.168.1.50`, devices on the Wi-Fi will lose internet name resolution. Before turning off the machine permanently:
- Change the router's DHCP DNS setting back to **Automatic / ISP default** (or `1.1.1.1` / `8.8.8.8`).
- On a Mac used for local testing, run `./demo_dns.sh off` to restore automatic DNS.
