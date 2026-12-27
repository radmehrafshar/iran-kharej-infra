#!/usr/bin/env python3
"""
Game-DNS Peer-Sync Service (Runs on Iran Server 2, port 8091)
- Firewall-locked to accept connections ONLY from Iran Server 1 IP.
- Authenticates via X-Peer-Secret header.
- Atomically updates local ipset 'game_dns_allow' and persists it.
"""

import ipaddress
import logging
import os
import secrets
import subprocess
from typing import List

from fastapi import FastAPI, Header, HTTPException
from pydantic import BaseModel

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [%(levelname)s] peer-sync: %(message)s",
)
logger = logging.getLogger("peer-sync")

PEER_SYNC_SECRET = os.environ.get("PEER_SYNC_SECRET", "change_me_secret")
IPSET_NAME = os.environ.get("GAME_DNS_IPSET_NAME", "game_dns_allow")
IPSET_SAVE_FILE = os.environ.get("GAME_DNS_IPSET_SAVE", "/etc/iptables/ipset.rules")

app = FastAPI(title="Game-DNS Peer-Sync", version="1.0.0")


class SyncPayload(BaseModel):
    ips: List[str]


def apply_ipset(ips: List[str]) -> int:
    valid_ips = []
    for ip in ips:
        try:
            valid_ips.append(str(ipaddress.IPv4Address(ip.strip())))
        except ipaddress.AddressValueError:
            continue

    tmp_set = f"{IPSET_NAME}_tmp"
    subprocess.run(["ipset", "create", IPSET_NAME, "hash:ip", "-exist"], check=True, capture_output=True)
    subprocess.run(["ipset", "destroy", tmp_set], check=False, capture_output=True)
    subprocess.run(["ipset", "create", tmp_set, "hash:ip"], check=True, capture_output=True)
    for ip in valid_ips:
        subprocess.run(["ipset", "add", tmp_set, ip, "-exist"], check=True, capture_output=True)
    subprocess.run(["ipset", "swap", tmp_set, IPSET_NAME], check=True, capture_output=True)
    subprocess.run(["ipset", "destroy", tmp_set], check=False, capture_output=True)

    os.makedirs(os.path.dirname(IPSET_SAVE_FILE), exist_ok=True)
    save_proc = subprocess.run(["ipset", "save", IPSET_NAME], check=True, capture_output=True, text=True)
    with open(IPSET_SAVE_FILE, "w", encoding="utf-8") as fh:
        fh.write(save_proc.stdout)

    logger.info("Peer-synced %d IP(s) into ipset '%s'.", len(valid_ips), IPSET_NAME)
    return len(valid_ips)


@app.get("/health")
async def health():
    return {"status": "ok", "ipset": IPSET_NAME}


@app.post("/sync")
async def sync_ips(payload: SyncPayload, x_peer_secret: str = Header(default="")):
    if not secrets.compare_digest(x_peer_secret, PEER_SYNC_SECRET):
        raise HTTPException(status_code=403, detail="Invalid X-Peer-Secret")
    try:
        count = apply_ipset(payload.ips)
        return {"status": "synced", "count": count}
    except Exception as exc:
        logger.error("Failed to apply ipset: %s", exc)
        raise HTTPException(status_code=500, detail=str(exc))
