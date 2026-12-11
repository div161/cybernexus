"""Pi-hole v6 API and DNS client for CyberNexus.

All functions are defensive and never raise unhandled exceptions, so CyberNexus
continues working smoothly when Pi-hole is offline or unconfigured.
"""

from contextlib import contextmanager
import os
import random
import re
import socket
import struct
import urllib.parse

import requests

import engine

HTTP_TIMEOUT = 5
DNS_TIMEOUT = 3


def _api_url():
    return (os.getenv("PIHOLE_API_URL") or "http://127.0.0.1:8081").strip().rstrip("/")


def _password():
    return os.getenv("PIHOLE_PASSWORD", "").strip()


def _dns_host():
    return (os.getenv("PIHOLE_DNS_HOST") or "127.0.0.1").strip()


def _dns_port():
    raw = (os.getenv("PIHOLE_DNS_PORT") or "53").strip()
    try:
        return int(raw)
    except ValueError:
        return 53


class _PiholeAuthError(Exception):
    """Short internal error for Pi-hole authentication failures."""


@contextmanager
def _pihole_session():
    """Authenticate with Pi-hole v6, yield (api_url, headers), and close the session."""
    base = _api_url()
    resp = requests.post(
        f"{base}/api/auth",
        json={"password": _password()},
        timeout=HTTP_TIMEOUT,
    )
    if resp.status_code >= 400:
        raise _PiholeAuthError(f"Pi-hole auth failed (HTTP {resp.status_code})")
    try:
        data = resp.json()
    except ValueError as exc:
        raise _PiholeAuthError("Pi-hole returned invalid JSON") from exc

    session_info = data.get("session") if isinstance(data, dict) else None
    if not isinstance(session_info, dict) or not session_info.get("valid"):
        msg = (session_info or {}).get("message") if isinstance(session_info, dict) else ""
        raise _PiholeAuthError(msg or "Pi-hole password rejected")

    sid = session_info.get("sid") or ""
    headers = {"X-FTL-SID": sid} if sid else {}
    try:
        yield base, headers
    finally:
        if sid:
            try:
                requests.delete(
                    f"{base}/api/auth",
                    headers={"X-FTL-SID": sid},
                    timeout=HTTP_TIMEOUT,
                )
            except requests.RequestException:
                pass


def _normalise_domain(domain):
    text = (domain or "").strip().lower()
    text = re.sub(r"^https?://", "", text)
    text = text.split("/", 1)[0].split("?", 1)[0].split("#", 1)[0]
    text = text.strip(".")
    if text.startswith("www."):
        text = text[4:]
    return text


def _valid_domain(domain):
    return bool(re.fullmatch(r"[a-z0-9-]+(\.[a-z0-9-]+)+", domain))


def _target_variants(domain):
    targets = [domain]
    if not domain.startswith("www."):
        targets.append("www." + domain)
    return targets


def _domain_regex(domain):
    """Regex matching apex domain and all subdomains for Pi-hole v6 deny/regex."""
    return r"(\.|^)" + re.escape(domain) + "$"


def _already_exists(resp):
    text = (resp.text or "").lower()
    return "already exists" in text or "unique constraint" in text


def status():
    """Return Pi-hole connection status, blocking state, and summary counts."""
    base = _api_url()
    dns_target = f"{_dns_host()}:{_dns_port()}"
    base_err = {
        "connected": False,
        "blocking": False,
        "queries_blocked": 0,
        "domains_blocked": 0,
        "api_url": base,
        "dns_target": dns_target,
    }
    try:
        with _pihole_session() as (api, headers):
            stats_resp = requests.get(f"{api}/api/stats/summary", headers=headers, timeout=HTTP_TIMEOUT)
            block_resp = requests.get(f"{api}/api/dns/blocking", headers=headers, timeout=HTTP_TIMEOUT)
            if stats_resp.status_code >= 400 or block_resp.status_code >= 400:
                return {**base_err, "message": "Pi-hole API returned an error"}
            stats = stats_resp.json() if stats_resp.content else {}
            block = block_resp.json() if block_resp.content else {}
            queries = stats.get("queries") if isinstance(stats.get("queries"), dict) else {}
            gravity = stats.get("gravity") if isinstance(stats.get("gravity"), dict) else {}
            blocking_val = block.get("blocking")
            is_blocking = blocking_val is True or str(blocking_val).lower() == "enabled"
            return {
                "connected": True,
                "blocking": is_blocking,
                "queries_blocked": int(queries.get("blocked") or 0),
                "domains_blocked": int(gravity.get("domains_being_blocked") or 0),
                "api_url": api,
                "dns_target": dns_target,
                "message": "Connected to Pi-hole",
            }
    except _PiholeAuthError as err:
        return {**base_err, "message": str(err)}
    except requests.Timeout:
        return {**base_err, "message": "Pi-hole timed out"}
    except requests.RequestException:
        return {**base_err, "message": "Pi-hole unreachable"}
    except Exception as err:
        return {**base_err, "message": str(err)[:80]}


def block_domain(domain, comment="Approved in CyberNexus"):
    """Add domain (exact + www. + regex) to Pi-hole's deny lists."""
    clean = _normalise_domain(domain)
    if not clean or not _valid_domain(clean):
        return {"ok": False, "synced": False, "error": "Invalid domain name"}
    if engine.is_whitelisted(clean):
        return {"ok": False, "synced": False, "error": "Official site cannot be blocked"}

    targets = _target_variants(clean)
    regex_rule = _domain_regex(clean)
    note = (comment or "Approved in CyberNexus")[:120]
    try:
        with _pihole_session() as (api, headers):
            for target in targets:
                resp = requests.post(
                    f"{api}/api/domains/deny/exact",
                    headers=headers,
                    json={"domain": target, "comment": note, "enabled": True},
                    timeout=HTTP_TIMEOUT,
                )
                if resp.status_code not in (200, 201, 204) and not _already_exists(resp):
                    return {"ok": False, "synced": False, "error": f"Pi-hole HTTP {resp.status_code}"}
            r_resp = requests.post(
                f"{api}/api/domains/deny/regex",
                headers=headers,
                json={"domain": regex_rule, "comment": note, "enabled": True},
                timeout=HTTP_TIMEOUT,
            )
            if r_resp.status_code not in (200, 201, 204) and not _already_exists(r_resp):
                return {"ok": False, "synced": False, "error": f"Pi-hole regex HTTP {r_resp.status_code}"}
        return {"ok": True, "synced": True, "domains": targets, "regex": regex_rule}
    except _PiholeAuthError as err:
        return {"ok": False, "synced": False, "error": str(err)}
    except requests.RequestException:
        return {"ok": False, "synced": False, "error": "Pi-hole unreachable"}
    except Exception as err:
        return {"ok": False, "synced": False, "error": str(err)[:80]}


def unblock_domain(domain):
    """Remove domain (exact + www. + regex) from Pi-hole's deny lists."""
    clean = _normalise_domain(domain)
    if not clean or not _valid_domain(clean):
        return {"ok": False, "synced": False, "error": "Invalid domain name"}

    targets = _target_variants(clean)
    regex_rule = _domain_regex(clean)
    try:
        with _pihole_session() as (api, headers):
            for target in targets:
                encoded = urllib.parse.quote(target, safe="")
                resp = requests.delete(
                    f"{api}/api/domains/deny/exact/{encoded}",
                    headers=headers,
                    timeout=HTTP_TIMEOUT,
                )
                if resp.status_code not in (200, 204, 404):
                    return {"ok": False, "synced": False, "error": f"Pi-hole HTTP {resp.status_code}"}
            encoded_rx = urllib.parse.quote(regex_rule, safe="")
            r_resp = requests.delete(
                f"{api}/api/domains/deny/regex/{encoded_rx}",
                headers=headers,
                timeout=HTTP_TIMEOUT,
            )
            if r_resp.status_code not in (200, 204, 404):
                return {"ok": False, "synced": False, "error": f"Pi-hole regex HTTP {r_resp.status_code}"}
        return {"ok": True, "synced": True}
    except _PiholeAuthError as err:
        return {"ok": False, "synced": False, "error": str(err)}
    except requests.RequestException:
        return {"ok": False, "synced": False, "error": "Pi-hole unreachable"}
    except Exception as err:
        return {"ok": False, "synced": False, "error": str(err)[:80]}


def sync_domains(domains):
    """Push a list of non-whitelisted domains (exact + www. + regex) to Pi-hole."""
    domain_list = list(domains or [])
    synced = 0
    failed = 0
    try:
        with _pihole_session() as (api, headers):
            for raw in domain_list:
                clean = _normalise_domain(raw)
                if not clean or not _valid_domain(clean) or engine.is_whitelisted(clean):
                    failed += 1
                    continue
                ok = True
                for target in _target_variants(clean):
                    resp = requests.post(
                        f"{api}/api/domains/deny/exact",
                        headers=headers,
                        json={"domain": target, "comment": "Synced from CyberNexus", "enabled": True},
                        timeout=HTTP_TIMEOUT,
                    )
                    if resp.status_code not in (200, 201, 204) and not _already_exists(resp):
                        ok = False
                        break
                if ok:
                    r_resp = requests.post(
                        f"{api}/api/domains/deny/regex",
                        headers=headers,
                        json={"domain": _domain_regex(clean), "comment": "Synced from CyberNexus", "enabled": True},
                        timeout=HTTP_TIMEOUT,
                    )
                    if r_resp.status_code not in (200, 201, 204) and not _already_exists(r_resp):
                        ok = False
                if ok:
                    synced += 1
                else:
                    failed += 1
        return {"ok": True, "synced": synced, "failed": failed}
    except _PiholeAuthError as err:
        return {"ok": False, "synced": 0, "failed": len(domain_list), "error": str(err)}
    except requests.RequestException:
        return {"ok": False, "synced": 0, "failed": len(domain_list), "error": "Pi-hole unreachable"}
    except Exception as err:
        return {"ok": False, "synced": 0, "failed": len(domain_list), "error": str(err)[:80]}


def _build_dns_query(domain, txid=None):
    """Build a standard UDP DNS A-record query packet (RD=1, QTYPE=A, QCLASS=IN)."""
    if txid is None:
        txid = random.randint(1, 65535)
    header = struct.pack("!HHHHHH", txid, 0x0100, 1, 0, 0, 0)
    qname = b"".join(
        bytes([len(label)]) + label.encode("ascii")
        for label in domain.strip(".").split(".")
        if label
    ) + b"\x00"
    question = struct.pack("!HH", 1, 1)
    return header + qname + question


def _skip_dns_name(packet, offset):
    """Advance offset past a DNS name, supporting 0xC0 compression pointers."""
    length = len(packet)
    while offset < length:
        size = packet[offset]
        if size == 0:
            return offset + 1
        if (size & 0xC0) == 0xC0:
            return offset + 2
        offset += 1 + size
    return offset


def _parse_dns_response(packet):
    """Return (rcode, [ipv4_strings]) from a raw DNS response packet."""
    if len(packet) < 12:
        return None, []
    _txid, flags, qdcount, ancount, _nscount, _arcount = struct.unpack("!HHHHHH", packet[:12])
    rcode = flags & 0x0F
    offset = 12
    for _ in range(qdcount):
        offset = _skip_dns_name(packet, offset) + 4
    ips = []
    for _ in range(ancount):
        if offset >= len(packet):
            break
        offset = _skip_dns_name(packet, offset)
        if offset + 10 > len(packet):
            break
        rtype, rclass, _ttl, rdlength = struct.unpack("!HHIH", packet[offset:offset + 10])
        offset += 10
        rdata = packet[offset:offset + rdlength]
        offset += rdlength
        if rtype == 1 and rclass == 1 and len(rdata) == 4:
            ips.append(socket.inet_ntoa(rdata))
    return rcode, ips


def test_dns_block(domain):
    """Query Pi-hole's DNS port directly for an A record to verify live blocking."""
    clean = _normalise_domain(domain)
    host = _dns_host()
    port = _dns_port()
    if not clean or not _valid_domain(clean):
        return {"reachable": False, "blocked": False, "ips": [], "label": "Invalid domain name"}

    query = _build_dns_query(clean)
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.settimeout(DNS_TIMEOUT)
    try:
        sock.sendto(query, (host, port))
        packet, _addr = sock.recvfrom(4096)
    except (OSError, socket.timeout):
        return {
            "reachable": False,
            "blocked": False,
            "ips": [],
            "label": f"Pi-hole DNS not reachable at {host}:{port}",
        }
    finally:
        sock.close()

    rcode, ips = _parse_dns_response(packet)
    if "0.0.0.0" in ips:
        return {"reachable": True, "blocked": True, "ips": ips, "label": "Blocked by Pi-hole (0.0.0.0)"}
    if ips:
        return {
            "reachable": True,
            "blocked": False,
            "ips": ips,
            "label": "Not blocked (resolves to " + ", ".join(ips[:2]) + ")",
        }
    if rcode == 3 or not ips:
        return {
            "reachable": True,
            "blocked": False,
            "ips": [],
            "label": "No IP returned (NXDOMAIN or empty)",
        }
    return {"reachable": True, "blocked": False, "ips": ips, "label": "No IP returned"}
