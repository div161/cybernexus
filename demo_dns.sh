#!/usr/bin/env bash
set -euo pipefail

detect_wifi_service() {
  local svc
  svc=$(networksetup -listallnetworkservices 2>/dev/null | grep -E '^(Wi-Fi|AirPort)$' | head -n 1 || true)
  if [ -z "$svc" ]; then
    svc="Wi-Fi"
  fi
  echo "$svc"
}

flush_dns_cache() {
  dscacheutil -flushcache 2>/dev/null || true
  if sudo -n true 2>/dev/null; then
    sudo killall -HUP mDNSResponder 2>/dev/null || true
  else
    echo "Note: Run 'sudo killall -HUP mDNSResponder' if your browser still caches old DNS."
  fi
}

SERVICE=$(detect_wifi_service)
CMD="${1:-status}"

case "$CMD" in
  on)
    networksetup -setdnsservers "$SERVICE" 127.0.0.1 ::1
    flush_dns_cache
    LOCAL_IP=$(ipconfig getifaddr en0 2>/dev/null || echo "<your-mac-ip>")
    echo "DNS for '$SERVICE' set to 127.0.0.1 and ::1 (Pi-hole)."
    echo "Mac Wi-Fi IP (for phone DNS testing): $LOCAL_IP"
    echo "Tip: Test in Safari, or turn off 'Use secure DNS' in Chrome/Brave so browser DoH does not bypass Pi-hole."
    ;;
  off)
    networksetup -setdnsservers "$SERVICE" Empty
    flush_dns_cache
    echo "DNS for '$SERVICE' restored to automatic (DHCP)."
    ;;
  status)
    echo "Network service: $SERVICE"
    echo "Current DNS servers:"
    networksetup -getdnsservers "$SERVICE"
    echo "Checking localhost:53..."
    if nc -z -w 2 127.0.0.1 53 2>/dev/null; then
      echo "Port 53 on 127.0.0.1 is reachable."
    else
      echo "Port 53 on 127.0.0.1 is not reachable."
    fi
    ;;
  *)
    echo "Usage: $0 {on|off|status}"
    exit 1
    ;;
esac
