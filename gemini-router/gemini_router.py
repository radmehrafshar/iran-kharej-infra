#!/usr/bin/env python3
"""
Gemini & Antigravity Smart Selective Router (Runs on Foreign Server)
- Downloads and parses a V2Ray/Xray subscription URL (vless, vmess, trojan, ss)
- Filters candidate nodes by regex (e.g. Tun / NL / DE / multiplier nodes)
- Tests each candidate with a temporary Xray instance:
    1) Checks outbound IP/ASN and rejects Google-blocked datacenters (e.g. Hetzner AS24940)
    2) Verifies real HTTP 200 on https://gemini.google.com/app (not /sorry or geo-block)
- Sticky Mode: stays on the active node while it returns HTTP 200; auto-switches on failure
- Resolves IPv4 & IPv6 for all domains in domains.txt and atomically updates ipset
- Protected by fcntl.flock to prevent overlapping watchdog executions
"""

import base64
import concurrent.futures
import fcntl
import ipaddress
import json
import logging
import os
import re
import socket
import subprocess
import sys
import tempfile
import time
import urllib.parse
from pathlib import Path
from typing import Any, Dict, List, Optional, Set, Tuple

import requests

# Configuration from environment
SUBSCRIPTION_URL = os.environ.get("GEMINI_SUBSCRIPTION_URL", "")
NODE_FILTER_REGEX = os.environ.get("GEMINI_NODE_FILTER_REGEX", r"(Tun|NL|DE|1\.5x|2x|3x)")
BLOCKED_ASNS = {
    a.strip().upper()
    for a in os.environ.get("GEMINI_BLOCKED_ASNS", "AS24940").split(",")
    if a.strip()
}
DOMAINS_FILE = os.environ.get("GEMINI_DOMAINS_FILE", "/etc/gemini-router/domains.txt")
XRAY_BIN = os.environ.get("XRAY_BIN", "/usr/local/bin/xray")
PROXY_CONFIG_PATH = os.environ.get("GEMINI_PROXY_CONFIG", "/etc/gemini-router/config.json")
STATE_FILE = os.environ.get("GEMINI_STATE_FILE", "/var/lib/gemini-router/state.json")
LOCK_FILE = os.environ.get("GEMINI_LOCK_FILE", "/run/gemini-sub-router.lock")
LOG_FILE = os.environ.get("GEMINI_LOG_FILE", "/var/log/gemini-sub-router.log")
REDIRECT_PORT = int(os.environ.get("GEMINI_PROXY_REDIRECT_PORT", "12345"))
TPROXY_PORT = int(os.environ.get("GEMINI_PROXY_TPROXY_PORT", "12346"))
LOCAL_HEALTH_SOCKS_PORT = int(os.environ.get("GEMINI_HEALTH_SOCKS_PORT", "12347"))
TEST_URL = os.environ.get("GEMINI_TEST_URL", "https://gemini.google.com/app")
IPSET_V4 = os.environ.get("GEMINI_IPSET_V4", "gemini_domains_v4")
IPSET_V6 = os.environ.get("GEMINI_IPSET_V6", "gemini_domains_v6")
WATCHDOG_INTERVAL = int(os.environ.get("GEMINI_WATCHDOG_INTERVAL", "90"))
PROXY_SERVICE_NAME = os.environ.get("GEMINI_PROXY_SERVICE", "gemini-sub-proxy.service")

os.makedirs(os.path.dirname(LOG_FILE), exist_ok=True)
logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [%(levelname)s] %(message)s",
    handlers=[
        logging.FileHandler(LOG_FILE, encoding="utf-8"),
        logging.StreamHandler(sys.stdout),
    ],
)
logger = logging.getLogger("gemini-router")


# ------------------------------------------------------------------------------
# Subscription Parsing (VLESS / VMess / Trojan / Shadowsocks)
# ------------------------------------------------------------------------------
def safe_b64decode(data: str) -> str:
    data = data.strip().replace("-", "+").replace("_", "/")
    pad = len(data) % 4
    if pad:
        data += "=" * (4 - pad)
    return base64.b64decode(data).decode("utf-8", errors="ignore")


def parse_stream_settings(params: Dict[str, str], default_host: str) -> Dict[str, Any]:
    net = params.get("type", params.get("net", "tcp")).lower()
    sec = params.get("security", params.get("tls", "none")).lower()
    if sec == "tls" or params.get("tls") == "tls":
        sec = "tls"

    stream: Dict[str, Any] = {"network": net, "security": sec}

    if sec == "tls":
        sni = params.get("sni") or params.get("host") or default_host
        tls_settings: Dict[str, Any] = {
            "serverName": sni,
            "allowInsecure": params.get("allowInsecure", "0") in ("1", "true"),
        }
        fp = params.get("fp", "chrome")
        if fp:
            tls_settings["fingerprint"] = fp
        alpn = params.get("alpn")
        if alpn:
            tls_settings["alpn"] = [x.strip() for x in alpn.split(",") if x.strip()]
        stream["tlsSettings"] = tls_settings
    elif sec == "reality":
        stream["realitySettings"] = {
            "serverName": params.get("sni", default_host),
            "fingerprint": params.get("fp", "chrome"),
            "publicKey": params.get("pbk", ""),
            "shortId": params.get("sid", ""),
            "spiderX": params.get("spx", "/"),
        }

    if net == "ws":
        ws_headers = {}
        host = params.get("host") or params.get("sni")
        if host:
            ws_headers["Host"] = host
        stream["wsSettings"] = {
            "path": params.get("path", "/"),
            "headers": ws_headers,
        }
    elif net == "grpc":
        stream["grpcSettings"] = {
            "serviceName": params.get("serviceName", params.get("path", "")),
        }
    elif net in ("xhttp", "splithttp"):
        stream["network"] = "xhttp"
        stream["xhttpSettings"] = {
            "path": params.get("path", "/"),
            "host": params.get("host", ""),
        }

    return stream


def parse_uri_to_outbound(uri: str) -> Optional[Tuple[str, Dict[str, Any]]]:
    uri = uri.strip()
    if not uri or "://" not in uri:
        return None

    try:
        if uri.startswith("vless://"):
            parsed = urllib.parse.urlparse(uri)
            name = urllib.parse.unquote(parsed.fragment or f"vless-{parsed.hostname}")
            params = {k: v[0] for k, v in urllib.parse.parse_qs(parsed.query).items()}
            user_obj: Dict[str, Any] = {
                "id": parsed.username,
                "encryption": params.get("encryption", "none"),
            }
            if params.get("flow"):
                user_obj["flow"] = params["flow"]
            outbound = {
                "tag": "proxy",
                "protocol": "vless",
                "settings": {
                    "vnext": [
                        {
                            "address": parsed.hostname,
                            "port": parsed.port or 443,
                            "users": [user_obj],
                        }
                    ]
                },
                "streamSettings": parse_stream_settings(params, parsed.hostname or ""),
            }
            return name, outbound

        if uri.startswith("trojan://"):
            parsed = urllib.parse.urlparse(uri)
            name = urllib.parse.unquote(parsed.fragment or f"trojan-{parsed.hostname}")
            params = {k: v[0] for k, v in urllib.parse.parse_qs(parsed.query).items()}
            params.setdefault("security", "tls")
            outbound = {
                "tag": "proxy",
                "protocol": "trojan",
                "settings": {
                    "servers": [
                        {
                            "address": parsed.hostname,
                            "port": parsed.port or 443,
                            "password": parsed.username,
                        }
                    ]
                },
                "streamSettings": parse_stream_settings(params, parsed.hostname or ""),
            }
            return name, outbound

        if uri.startswith("vmess://"):
            raw_json = safe_b64decode(uri[len("vmess://"):])
            cfg = json.loads(raw_json)
            name = cfg.get("ps") or f"vmess-{cfg.get('add')}"
            params = {
                "type": cfg.get("net", "tcp"),
                "security": "tls" if cfg.get("tls") == "tls" else "none",
                "sni": cfg.get("sni") or cfg.get("host") or cfg.get("add", ""),
                "host": cfg.get("host", ""),
                "path": cfg.get("path", "/"),
                "fp": cfg.get("fp", "chrome"),
            }
            outbound = {
                "tag": "proxy",
                "protocol": "vmess",
                "settings": {
                    "vnext": [
                        {
                            "address": cfg["add"],
                            "port": int(cfg["port"]),
                            "users": [
                                {
                                    "id": cfg["id"],
                                    "alterId": int(cfg.get("aid", 0)),
                                    "security": cfg.get("scy", "auto"),
                                }
                            ],
                        }
                    ]
                },
                "streamSettings": parse_stream_settings(params, cfg.get("add", "")),
            }
            return name, outbound

        if uri.startswith("ss://"):
            parsed = urllib.parse.urlparse(uri)
            name = urllib.parse.unquote(parsed.fragment or f"ss-{parsed.hostname}")
            if parsed.username and not parsed.password:
                creds = safe_b64decode(parsed.username)
                method, password = creds.split(":", 1)
            else:
                method = parsed.username or "chacha20-ietf-poly1305"
                password = parsed.password or ""
            outbound = {
                "tag": "proxy",
                "protocol": "shadowsocks",
                "settings": {
                    "servers": [
                        {
                            "address": parsed.hostname,
                            "port": parsed.port,
                            "method": method,
                            "password": password,
                        }
                    ]
                },
            }
            return name, outbound
    except Exception as exc:
        logger.debug("Failed to parse URI: %s", exc)
    return None


def fetch_subscription_nodes(sub_url: str) -> List[Tuple[str, Dict[str, Any]]]:
    resp = requests.get(sub_url, timeout=15, headers={"User-Agent": "v2rayN/6.40"})
    resp.raise_for_status()
    body = resp.text.strip()

    if "://" not in body:
        body = safe_b64decode(body)

    nodes: List[Tuple[str, Dict[str, Any]]] = []
    for line in body.splitlines():
        parsed = parse_uri_to_outbound(line)
        if parsed:
            nodes.append(parsed)

    if not nodes:
        return []

    if NODE_FILTER_REGEX:
        pattern = re.compile(NODE_FILTER_REGEX, re.IGNORECASE)
        filtered = [n for n in nodes if pattern.search(n[0])]
        if filtered:
            logger.info("Filtered %d/%d candidate nodes matching /%s/", len(filtered), len(nodes), NODE_FILTER_REGEX)
            return filtered
        logger.warning("Regex /%s/ matched 0 nodes; falling back to all %d nodes.", NODE_FILTER_REGEX, len(nodes))
    return nodes


# ------------------------------------------------------------------------------
# Node Testing (ASN Filter + Real Gemini HTTP 200 Check)
# ------------------------------------------------------------------------------
def check_via_socks(socks_port: int) -> Tuple[bool, str]:
    proxies = {
        "http": f"socks5h://127.0.0.1:{socks_port}",
        "https": f"socks5h://127.0.0.1:{socks_port}",
    }
    # 1) Check IP & ASN (reject Hetzner AS24940 and other blocked ASNs)
    exit_ip = "unknown"
    org = "unknown"
    try:
        info = requests.get("https://ipinfo.io/json", proxies=proxies, timeout=8).json()
        exit_ip = info.get("ip", "unknown")
        org = info.get("org", "unknown")
        for blocked in BLOCKED_ASNS:
            if blocked in org.upper():
                return False, f"Blocked ASN ({org}) ip={exit_ip}"
    except Exception as exc:
        return False, f"ipinfo failed: {exc}"

    # 2) Real Gemini Web HTTP 200 check
    try:
        r = requests.get(
            TEST_URL,
            proxies=proxies,
            timeout=12,
            allow_redirects=True,
            headers={"User-Agent": "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 Chrome/128.0.0.0 Safari/537.36"},
        )
        final_url = r.url.lower()
        if "google.com/sorry" in final_url or "unsupported" in final_url:
            return False, f"Blocked/Sorry redirect ({r.url}) ip={exit_ip}"
        if r.status_code == 200:
            return True, f"HTTP 200 ip={exit_ip} org={org}"
        return False, f"HTTP {r.status_code} ip={exit_ip} org={org}"
    except Exception as exc:
        return False, f"Gemini probe error: {exc}"


def find_free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def test_candidate_node(name: str, outbound: Dict[str, Any]) -> Tuple[bool, str]:
    socks_port = find_free_port()
    test_cfg = {
        "log": {"loglevel": "none"},
        "inbounds": [
            {
                "listen": "127.0.0.1",
                "port": socks_port,
                "protocol": "socks",
                "settings": {"udp": False},
            }
        ],
        "outbounds": [outbound],
    }

    with tempfile.NamedTemporaryFile("w", suffix=".json", delete=False) as tf:
        json.dump(test_cfg, tf)
        cfg_path = tf.name

    proc = None
    try:
        proc = subprocess.Popen(
            [XRAY_BIN, "run", "-config", cfg_path],
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
        )
        time.sleep(1.2)
        if proc.poll() is not None:
            return False, "Temp Xray exited prematurely"
        return check_via_socks(socks_port)
    finally:
        if proc and proc.poll() is None:
            proc.terminate()
            try:
                proc.wait(timeout=3)
            except subprocess.TimeoutExpired:
                proc.kill()
        try:
            os.unlink(cfg_path)
        except OSError:
            pass


# ------------------------------------------------------------------------------
# Production Xray Proxy Config & Service Management
# ------------------------------------------------------------------------------
def write_proxy_config_and_restart(name: str, outbound: Dict[str, Any]) -> None:
    cfg = {
        "log": {"loglevel": "warning"},
        "inbounds": [
            {
                "tag": "redirect-in",
                "listen": "127.0.0.1",
                "port": REDIRECT_PORT,
                "protocol": "dokodemo-door",
                "settings": {"network": "tcp", "followRedirect": True},
                "sniffing": {"enabled": True, "destOverride": ["http", "tls"]},
            },
            {
                "tag": "tproxy-in",
                "listen": "127.0.0.1",
                "port": TPROXY_PORT,
                "protocol": "dokodemo-door",
                "settings": {"network": "tcp,udp", "followRedirect": True},
                "streamSettings": {"sockopt": {"tproxy": "tproxy"}},
                "sniffing": {"enabled": True, "destOverride": ["http", "tls", "quic"]},
            },
            {
                "tag": "health-socks",
                "listen": "127.0.0.1",
                "port": LOCAL_HEALTH_SOCKS_PORT,
                "protocol": "socks",
                "settings": {"udp": False},
            },
        ],
        "outbounds": [
            outbound,
            {"tag": "direct", "protocol": "freedom"},
        ],
    }

    os.makedirs(os.path.dirname(PROXY_CONFIG_PATH), exist_ok=True)
    with open(PROXY_CONFIG_PATH, "w", encoding="utf-8") as fh:
        json.dump(cfg, fh, indent=2)
    os.chmod(PROXY_CONFIG_PATH, 0o640)

    subprocess.run(["systemctl", "restart", PROXY_SERVICE_NAME], check=False)
    time.sleep(1.5)

    os.makedirs(os.path.dirname(STATE_FILE), exist_ok=True)
    with open(STATE_FILE, "w", encoding="utf-8") as fh:
        json.dump({"active_node": name, "switched_at": int(time.time())}, fh, indent=2)


# ------------------------------------------------------------------------------
# Domain Resolution -> IPv4 & IPv6 ipset Atomic Sync
# ------------------------------------------------------------------------------
def resolve_domain(domain: str) -> Tuple[Set[str], Set[str]]:
    v4: Set[str] = set()
    v6: Set[str] = set()
    try:
        infos = socket.getaddrinfo(domain, 443, type=socket.SOCK_STREAM)
        for family, _, _, _, sockaddr in infos:
            ip = sockaddr[0]
            if family == socket.AF_INET:
                v4.add(str(ipaddress.IPv4Address(ip)))
            elif family == socket.AF_INET6:
                v6.add(str(ipaddress.IPv6Address(ip)))
    except Exception:
        pass
    return v4, v6


def update_ipsets() -> Tuple[int, int]:
    if not os.path.exists(DOMAINS_FILE):
        logger.warning("Domains file not found: %s", DOMAINS_FILE)
        return 0, 0

    domains = []
    with open(DOMAINS_FILE, "r", encoding="utf-8") as fh:
        for line in fh:
            d = line.strip()
            if d and not d.startswith("#"):
                domains.append(d)

    all_v4: Set[str] = set()
    all_v6: Set[str] = set()
    with concurrent.futures.ThreadPoolExecutor(max_workers=20) as pool:
        for v4, v6 in pool.map(resolve_domain, domains):
            all_v4.update(v4)
            all_v6.update(v6)

    def sync_set(set_name: str, ips: Set[str], family: str) -> None:
        tmp = f"{set_name}_tmp"
        subprocess.run(["ipset", "create", set_name, "hash:ip", "family", family, "-exist"], check=True, capture_output=True)
        subprocess.run(["ipset", "destroy", tmp], check=False, capture_output=True)
        subprocess.run(["ipset", "create", tmp, "hash:ip", "family", family], check=True, capture_output=True)
        for ip in sorted(ips):
            subprocess.run(["ipset", "add", tmp, ip, "-exist"], check=False, capture_output=True)
        subprocess.run(["ipset", "swap", tmp, set_name], check=True, capture_output=True)
        subprocess.run(["ipset", "destroy", tmp], check=False, capture_output=True)

    try:
        sync_set(IPSET_V4, all_v4, "inet")
        sync_set(IPSET_V6, all_v6, "inet6")
    except FileNotFoundError:
        logger.warning("ipset binary not found; skipping ipset update.")
    except subprocess.CalledProcessError as exc:
        logger.error("ipset sync error: %s", exc.stderr)

    return len(all_v4), len(all_v6)


# ------------------------------------------------------------------------------
# Main Tick & Watchdog Loop
# ------------------------------------------------------------------------------
def load_state() -> Dict[str, Any]:
    if os.path.exists(STATE_FILE):
        try:
            with open(STATE_FILE, "r", encoding="utf-8") as fh:
                return json.load(fh)
        except Exception:
            pass
    return {}


def run_once() -> None:
    os.makedirs(os.path.dirname(LOCK_FILE), exist_ok=True)
    with open(LOCK_FILE, "w", encoding="utf-8") as lock_fh:
        try:
            fcntl.flock(lock_fh, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            logger.warning("Another gemini_router instance is running; skipping tick.")
            return

        v4_cnt, v6_cnt = update_ipsets()
        state = load_state()
        active_node = state.get("active_node", "none")

        # Sticky Mode: check currently active proxy first
        if os.path.exists(PROXY_CONFIG_PATH):
            ok, detail = check_via_socks(LOCAL_HEALTH_SOCKS_PORT)
            if ok:
                logger.info("STICKY OK | node=%s | %s | ipset v4=%d v6=%d", active_node, detail, v4_cnt, v6_cnt)
                return
            logger.warning("Active node '%s' failed health check (%s). Searching for replacement...", active_node, detail)

        if not SUBSCRIPTION_URL or "<" in SUBSCRIPTION_URL:
            logger.error("GEMINI_SUBSCRIPTION_URL is not configured.")
            return

        try:
            candidates = fetch_subscription_nodes(SUBSCRIPTION_URL)
        except Exception as exc:
            logger.error("Failed to fetch subscription: %s", exc)
            return

        for name, outbound in candidates:
            ok, detail = test_candidate_node(name, outbound)
            if ok:
                logger.info("SWITCHED  | node=%s | %s | ipset v4=%d v6=%d", name, detail, v4_cnt, v6_cnt)
                write_proxy_config_and_restart(name, outbound)
                return
            logger.info("REJECTED  | node=%s | %s", name, detail)

        logger.error("No healthy Gemini node found in subscription (%d candidates tested).", len(candidates))


def main() -> None:
    if "--daemon" in sys.argv:
        logger.info("Starting gemini-sub-watchdog daemon (interval=%ds)...", WATCHDOG_INTERVAL)
        while True:
            try:
                run_once()
            except Exception as exc:
                logger.exception("Unhandled error in watchdog tick: %s", exc)
            time.sleep(WATCHDOG_INTERVAL)
    else:
        run_once()


if __name__ == "__main__":
    main()
