#!/usr/bin/env python3
"""
Custom Game-DNS Server (Port 53 UDP & TCP)
- Matches sanctioned gaming domains (from game_domains.txt) and answers A queries
  with GAME_SNI_PROXY_IP (and empty NOERROR for AAAA so consoles use IPv4 SNI Proxy).
- Forwards all other queries to local Xray DNS upstream (127.0.0.1:5353).
"""

import logging
import os
import signal
import socket
import sys
import threading
from typing import Set, Tuple

from dnslib import QTYPE, RCODE, RR, A, DNSRecord
from dnslib.server import BaseResolver, DNSServer

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [%(levelname)s] custom-dns: %(message)s",
)
logger = logging.getLogger("custom-dns")

LISTEN_ADDR = os.environ.get("GAME_DNS_LISTEN", "0.0.0.0")
LISTEN_PORT = int(os.environ.get("GAME_DNS_PORT", "53"))
SNI_PROXY_IP = os.environ.get("GAME_SNI_PROXY_IP", "127.0.0.1")
UPSTREAM_HOST, UPSTREAM_PORT_STR = os.environ.get("GAME_DNS_UPSTREAM_XRAY", "127.0.0.1:5353").rsplit(":", 1)
UPSTREAM_PORT = int(UPSTREAM_PORT_STR)
DOMAINS_FILE = os.environ.get("GAME_DOMAINS_FILE", "/etc/game-dns/game_domains.txt")
ANSWER_TTL = int(os.environ.get("GAME_DNS_TTL", "60"))


def load_domains(path: str) -> Set[str]:
    domains: Set[str] = set()
    if not os.path.exists(path):
        logger.warning("Domains file not found: %s", path)
        return domains
    with open(path, "r", encoding="utf-8") as fh:
        for line in fh:
            d = line.strip().lower().rstrip(".")
            if not d or d.startswith("#"):
                continue
            domains.add(d)
    logger.info("Loaded %d game domains from %s", len(domains), path)
    return domains


class GameDNSResolver(BaseResolver):
    def __init__(self, domains: Set[str], sni_ip: str, upstream: Tuple[str, int]):
        self.domains = domains
        self.sni_ip = sni_ip
        self.upstream = upstream

    def is_game_domain(self, qname: str) -> bool:
        name = qname.lower().rstrip(".")
        if name in self.domains:
            return True
        parts = name.split(".")
        for i in range(1, len(parts) - 1):
            if ".".join(parts[i:]) in self.domains:
                return True
        return False

    def forward_upstream(self, request: DNSRecord, handler) -> DNSRecord:
        raw = request.pack()
        try:
            if getattr(handler, "protocol", "udp") == "tcp":
                with socket.create_connection(self.upstream, timeout=4.0) as sock:
                    sock.sendall(len(raw).to_bytes(2, "big") + raw)
                    hdr = sock.recv(2)
                    if len(hdr) < 2:
                        raise IOError("Short TCP DNS header from upstream")
                    resp_len = int.from_bytes(hdr, "big")
                    data = b""
                    while len(data) < resp_len:
                        chunk = sock.recv(resp_len - len(data))
                        if not chunk:
                            break
                        data += chunk
                    return DNSRecord.parse(data)
            else:
                with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
                    sock.settimeout(4.0)
                    sock.sendto(raw, self.upstream)
                    data, _ = sock.recvfrom(4096)
                    return DNSRecord.parse(data)
        except Exception as exc:
            logger.debug("Upstream DNS error for %s: %s", request.q.qname, exc)
            reply = request.reply()
            reply.header.rcode = RCODE.SERVFAIL
            return reply

    def resolve(self, request: DNSRecord, handler):
        qname = str(request.q.qname)
        qtype = QTYPE[request.q.qtype]

        if self.is_game_domain(qname):
            reply = request.reply()
            if qtype == "A":
                reply.add_answer(RR(request.q.qname, QTYPE.A, rdata=A(self.sni_ip), ttl=ANSWER_TTL))
                return reply
            if qtype == "AAAA":
                # Return empty NOERROR (NODATA) so clients prefer IPv4 SNI Proxy
                return reply
            # Other record types (TXT/SRV/CNAME) fall through to upstream

        return self.forward_upstream(request, handler)


def main() -> None:
    domains = load_domains(DOMAINS_FILE)
    resolver = GameDNSResolver(domains, SNI_PROXY_IP, (UPSTREAM_HOST, UPSTREAM_PORT))

    udp_server = DNSServer(resolver, port=LISTEN_PORT, address=LISTEN_ADDR, tcp=False)
    tcp_server = DNSServer(resolver, port=LISTEN_PORT, address=LISTEN_ADDR, tcp=True)

    logger.info(
        "Starting Game-DNS on %s:%d (SNI Proxy=%s, Upstream=%s:%d)",
        LISTEN_ADDR,
        LISTEN_PORT,
        SNI_PROXY_IP,
        UPSTREAM_HOST,
        UPSTREAM_PORT,
    )

    udp_server.start_thread()
    tcp_server.start_thread()

    stop_event = threading.Event()

    def handle_signal(_signum, _frame):
        logger.info("Shutting down Game-DNS...")
        stop_event.set()

    signal.signal(signal.SIGTERM, handle_signal)
    signal.signal(signal.SIGINT, handle_signal)
    stop_event.wait()

    udp_server.stop()
    tcp_server.stop()
    sys.exit(0)


if __name__ == "__main__":
    main()
