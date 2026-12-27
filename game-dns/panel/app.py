#!/usr/bin/env python3
"""
Game-DNS Single-User IP-Locked Web Panel & REST API
- Runs on Iran Server 1 (port 8090)
- SQLite backend with per-user activation token (/sub/<token>)
- Updates local ipset (game_dns_allow) and pushes live updates to Iran Server 2 Peer-Sync
"""

import asyncio
import html
import ipaddress
import logging
import os
import secrets
import sqlite3
import subprocess
import time
from contextlib import asynccontextmanager
from datetime import datetime, timedelta, timezone
from typing import List, Optional

import httpx
from fastapi import Depends, FastAPI, Form, Header, HTTPException, Request, status
from fastapi.responses import HTMLResponse, RedirectResponse
from fastapi.security import HTTPBasic, HTTPBasicCredentials
from pydantic import BaseModel, Field

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [%(levelname)s] %(name)s: %(message)s",
)
logger = logging.getLogger("game-dns-panel")

# Configuration from environment
DB_PATH = os.environ.get("GAME_DNS_DB_PATH", "/var/lib/game-dns/users.db")
ADMIN_USER = os.environ.get("GAME_DNS_ADMIN_USER", "admin")
ADMIN_PASS = os.environ.get("GAME_DNS_ADMIN_PASS", "change_me_now")
API_KEY = os.environ.get("GAME_DNS_API_KEY", "change_me_api_key")
PUBLIC_URL = os.environ.get("GAME_DNS_PUBLIC_URL", "http://<IRAN_SERVER_IP>:8090").rstrip("/")
PRIMARY_DNS_IP = os.environ.get("GAME_DNS_PRIMARY_IP", "<IRAN_SERVER_IP>")
SECONDARY_DNS_IP = os.environ.get("GAME_DNS_SECONDARY_IP", "<IRAN_SERVER_2_IP>")
PEER_SYNC_URL = os.environ.get("PEER_SYNC_URL", "").rstrip("/")
PEER_SYNC_SECRET = os.environ.get("PEER_SYNC_SECRET", "")
IPSET_NAME = os.environ.get("GAME_DNS_IPSET_NAME", "game_dns_allow")
IPSET_SAVE_FILE = os.environ.get("GAME_DNS_IPSET_SAVE", "/etc/iptables/ipset.rules")
TRUST_PROXY_HEADERS = os.environ.get("TRUST_PROXY_HEADERS", "0") == "1"

security = HTTPBasic(auto_error=False)


def get_db() -> sqlite3.Connection:
    os.makedirs(os.path.dirname(DB_PATH), exist_ok=True)
    conn = sqlite3.connect(DB_PATH, check_same_thread=False)
    conn.row_factory = sqlite3.Row
    return conn


def init_db() -> None:
    conn = get_db()
    with conn:
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS users (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                username TEXT UNIQUE NOT NULL,
                token TEXT UNIQUE NOT NULL,
                max_ips INTEGER NOT NULL DEFAULT 1,
                active_ips TEXT NOT NULL DEFAULT '',
                expires_at INTEGER NOT NULL,
                created_at INTEGER NOT NULL,
                last_activated_at INTEGER DEFAULT 0
            )
            """
        )
    conn.close()


def parse_ip_list(raw: str) -> List[str]:
    if not raw:
        return []
    return [ip.strip() for ip in raw.split(",") if ip.strip()]


def get_all_valid_ips() -> List[str]:
    now = int(time.time())
    conn = get_db()
    rows = conn.execute(
        "SELECT active_ips FROM users WHERE expires_at > ? AND active_ips != ''",
        (now,),
    ).fetchall()
    conn.close()
    ips = set()
    for row in rows:
        for ip in parse_ip_list(row["active_ips"]):
            try:
                ipaddress.IPv4Address(ip)
                ips.add(ip)
            except ipaddress.AddressValueError:
                continue
    return sorted(ips)


def apply_local_ipset(ips: List[str]) -> bool:
    """Atomically replace ipset contents so expired/replaced IPs are immediately revoked."""
    tmp_set = f"{IPSET_NAME}_tmp"
    try:
        subprocess.run(
            ["ipset", "create", IPSET_NAME, "hash:ip", "-exist"],
            check=True,
            capture_output=True,
        )
        subprocess.run(
            ["ipset", "destroy", tmp_set],
            check=False,
            capture_output=True,
        )
        subprocess.run(
            ["ipset", "create", tmp_set, "hash:ip"],
            check=True,
            capture_output=True,
        )
        for ip in ips:
            subprocess.run(
                ["ipset", "add", tmp_set, ip, "-exist"],
                check=True,
                capture_output=True,
            )
        subprocess.run(
            ["ipset", "swap", tmp_set, IPSET_NAME],
            check=True,
            capture_output=True,
        )
        subprocess.run(
            ["ipset", "destroy", tmp_set],
            check=False,
            capture_output=True,
        )
        os.makedirs(os.path.dirname(IPSET_SAVE_FILE), exist_ok=True)
        save_proc = subprocess.run(
            ["ipset", "save", IPSET_NAME],
            check=True,
            capture_output=True,
            text=True,
        )
        with open(IPSET_SAVE_FILE, "w", encoding="utf-8") as fh:
            fh.write(save_proc.stdout)
        logger.info("Updated local ipset '%s' with %d active IP(s).", IPSET_NAME, len(ips))
        return True
    except FileNotFoundError:
        logger.warning("ipset binary not found; skipping local firewall sync (dev mode).")
        return False
    except subprocess.CalledProcessError as exc:
        logger.error("Failed to update ipset: %s", exc.stderr)
        return False


async def push_peer_sync(ips: List[str]) -> bool:
    if not PEER_SYNC_URL or "<" in PEER_SYNC_URL:
        return False
    try:
        async with httpx.AsyncClient(timeout=5.0) as client:
            resp = await client.post(
                f"{PEER_SYNC_URL}/sync",
                json={"ips": ips},
                headers={"X-Peer-Secret": PEER_SYNC_SECRET},
            )
            resp.raise_for_status()
            logger.info("Synced %d IP(s) to peer %s.", len(ips), PEER_SYNC_URL)
            return True
    except Exception as exc:
        logger.error("Peer-sync to %s failed: %s", PEER_SYNC_URL, exc)
        return False


async def sync_firewall_everywhere() -> None:
    ips = get_all_valid_ips()
    apply_local_ipset(ips)
    await push_peer_sync(ips)


async def periodic_expiry_cleanup() -> None:
    while True:
        await asyncio.sleep(300)
        try:
            await sync_firewall_everywhere()
        except Exception as exc:
            logger.error("Periodic sync error: %s", exc)


@asynccontextmanager
async def lifespan(_app: FastAPI):
    init_db()
    await sync_firewall_everywhere()
    task = asyncio.create_task(periodic_expiry_cleanup())
    try:
        yield
    finally:
        task.cancel()


app = FastAPI(title="Game-DNS Panel & API", version="1.0.0", lifespan=lifespan)


def verify_admin(credentials: Optional[HTTPBasicCredentials] = Depends(security)) -> str:
    if credentials is None:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Authentication required",
            headers={"WWW-Authenticate": "Basic"},
        )
    valid_user = secrets.compare_digest(credentials.username, ADMIN_USER)
    valid_pass = secrets.compare_digest(credentials.password, ADMIN_PASS)
    if not (valid_user and valid_pass):
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid credentials",
            headers={"WWW-Authenticate": "Basic"},
        )
    return credentials.username


def verify_api_or_admin(
    x_api_key: Optional[str] = Header(default=None),
    credentials: Optional[HTTPBasicCredentials] = Depends(security),
) -> str:
    if x_api_key and secrets.compare_digest(x_api_key, API_KEY):
        return "api-key"
    if credentials:
        valid_user = secrets.compare_digest(credentials.username, ADMIN_USER)
        valid_pass = secrets.compare_digest(credentials.password, ADMIN_PASS)
        if valid_user and valid_pass:
            return credentials.username
    raise HTTPException(
        status_code=status.HTTP_401_UNAUTHORIZED,
        detail="Valid X-API-Key header or Admin Basic Auth required",
    )


def format_user_row(row: sqlite3.Row) -> dict:
    now = int(time.time())
    expires_at = int(row["expires_at"])
    remaining_days = max(0.0, round((expires_at - now) / 86400, 1))
    return {
        "username": row["username"],
        "token": row["token"],
        "sub_url": f"{PUBLIC_URL}/sub/{row['token']}",
        "max_ips": row["max_ips"],
        "active_ips": parse_ip_list(row["active_ips"]),
        "expires_at": expires_at,
        "expires_iso": datetime.fromtimestamp(expires_at, tz=timezone.utc).strftime("%Y-%m-%d %H:%M UTC"),
        "remaining_days": remaining_days,
        "is_active": expires_at > now,
        "last_activated_at": row["last_activated_at"],
    }


def extract_client_ip(request: Request) -> str:
    if TRUST_PROXY_HEADERS:
        xff = request.headers.get("X-Forwarded-For", "")
        if xff:
            candidate = xff.split(",")[0].strip()
            try:
                return str(ipaddress.IPv4Address(candidate))
            except ipaddress.AddressValueError:
                pass
    host = request.client.host if request.client else ""
    try:
        return str(ipaddress.IPv4Address(host))
    except ipaddress.AddressValueError:
        raise HTTPException(
            status_code=400,
            detail=f"Client IP '{host}' is not a valid IPv4 address. Please connect via IPv4.",
        )


# ------------------------------------------------------------------------------
# REST API Endpoints (Telegram Bot / Automation)
# ------------------------------------------------------------------------------
class CreateUserRequest(BaseModel):
    username: str = Field(..., min_length=2, max_length=64, pattern=r"^[a-zA-Z0-9_.-]+$")
    days: int = Field(default=30, ge=1, le=3650)
    max_ips: int = Field(default=1, ge=1, le=10)


class RenewUserRequest(BaseModel):
    days: int = Field(default=30, ge=1, le=3650)


@app.get("/api/users")
async def api_list_users(_auth: str = Depends(verify_api_or_admin)):
    conn = get_db()
    rows = conn.execute("SELECT * FROM users ORDER BY id DESC").fetchall()
    conn.close()
    return {"users": [format_user_row(r) for r in rows]}


@app.post("/api/users/create", status_code=201)
async def api_create_user(payload: CreateUserRequest, _auth: str = Depends(verify_api_or_admin)):
    now = int(time.time())
    expires_at = int((datetime.now(timezone.utc) + timedelta(days=payload.days)).timestamp())
    token = secrets.token_urlsafe(18)

    conn = get_db()
    try:
        with conn:
            conn.execute(
                """
                INSERT INTO users (username, token, max_ips, active_ips, expires_at, created_at)
                VALUES (?, ?, ?, '', ?, ?)
                """,
                (payload.username, token, payload.max_ips, expires_at, now),
            )
        row = conn.execute("SELECT * FROM users WHERE username = ?", (payload.username,)).fetchone()
    except sqlite3.IntegrityError:
        conn.close()
        raise HTTPException(status_code=409, detail="Username already exists")
    conn.close()
    return {"status": "created", "user": format_user_row(row)}


@app.get("/api/users/{username}")
async def api_get_user(username: str, _auth: str = Depends(verify_api_or_admin)):
    conn = get_db()
    row = conn.execute("SELECT * FROM users WHERE username = ?", (username,)).fetchone()
    conn.close()
    if not row:
        raise HTTPException(status_code=404, detail="User not found")
    return {"user": format_user_row(row)}


@app.post("/api/users/{username}/renew")
async def api_renew_user(
    username: str,
    payload: RenewUserRequest,
    _auth: str = Depends(verify_api_or_admin),
):
    conn = get_db()
    row = conn.execute("SELECT * FROM users WHERE username = ?", (username,)).fetchone()
    if not row:
        conn.close()
        raise HTTPException(status_code=404, detail="User not found")

    now = int(time.time())
    base_ts = max(now, int(row["expires_at"]))
    new_expires = base_ts + payload.days * 86400

    with conn:
        conn.execute("UPDATE users SET expires_at = ? WHERE username = ?", (new_expires, username))
    row = conn.execute("SELECT * FROM users WHERE username = ?", (username,)).fetchone()
    conn.close()

    await sync_firewall_everywhere()
    return {"status": "renewed", "user": format_user_row(row)}


@app.delete("/api/users/{username}")
async def api_delete_user(username: str, _auth: str = Depends(verify_api_or_admin)):
    conn = get_db()
    with conn:
        cur = conn.execute("DELETE FROM users WHERE username = ?", (username,))
    conn.close()
    if cur.rowcount == 0:
        raise HTTPException(status_code=404, detail="User not found")

    await sync_firewall_everywhere()
    return {"status": "deleted", "username": username}


# ------------------------------------------------------------------------------
# User Self-Activation Page (/sub/<token>)
# ------------------------------------------------------------------------------
@app.get("/sub/{token}", response_class=HTMLResponse)
async def activate_user_ip(token: str, request: Request):
    conn = get_db()
    row = conn.execute("SELECT * FROM users WHERE token = ?", (token,)).fetchone()
    if not row:
        conn.close()
        return HTMLResponse(
            "<h1>404 - Invalid Activation Link</h1><p>لینک فعال‌سازی نامعتبر است.</p>",
            status_code=404,
        )

    now = int(time.time())
    if int(row["expires_at"]) <= now:
        conn.close()
        return HTMLResponse(
            "<h1>Subscription Expired</h1><p>اشتراک شما منقضی شده است. لطفاً برای تمدید اقدام کنید.</p>",
            status_code=403,
        )

    client_ip = extract_client_ip(request)
    max_ips = int(row["max_ips"])
    ips = parse_ip_list(row["active_ips"])

    if client_ip in ips:
        ips.remove(client_ip)
    ips.append(client_ip)
    ips = ips[-max_ips:]

    with conn:
        conn.execute(
            "UPDATE users SET active_ips = ?, last_activated_at = ? WHERE id = ?",
            (",".join(ips), now, row["id"]),
        )
    conn.close()

    await sync_firewall_everywhere()

    remaining_days = max(0.0, round((int(row["expires_at"]) - now) / 86400, 1))
    safe_user = html.escape(row["username"])
    safe_ip = html.escape(client_ip)
    safe_dns1 = html.escape(PRIMARY_DNS_IP)
    safe_dns2 = html.escape(SECONDARY_DNS_IP)

    page = f"""<!DOCTYPE html>
<html lang="fa" dir="rtl">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <title>Game-DNS Activated</title>
  <style>
    body {{ font-family: system-ui, -apple-system, sans-serif; background: #0f172a; color: #e2e8f0; display: flex; justify-content: center; align-items: center; min-height: 100vh; margin: 0; padding: 16px; }}
    .card {{ background: #1e293b; border: 1px solid #334155; border-radius: 14px; padding: 28px; max-width: 460px; width: 100%; box-shadow: 0 12px 30px rgba(0,0,0,0.4); }}
    h1 {{ color: #38bdf8; margin-top: 0; font-size: 1.4rem; }}
    .badge {{ display: inline-block; background: #16a34a; color: #fff; padding: 4px 12px; border-radius: 999px; font-size: 0.85rem; margin-bottom: 16px; }}
    .box {{ background: #0f172a; border-radius: 10px; padding: 14px; margin: 12px 0; font-family: monospace; direction: ltr; text-align: left; }}
    .label {{ color: #94a3b8; font-size: 0.85rem; }}
    .val {{ color: #f8fafc; font-size: 1.05rem; font-weight: bold; }}
    p.note {{ color: #cbd5e1; font-size: 0.9rem; line-height: 1.6; }}
  </style>
</head>
<body>
  <div class="card">
    <span class="badge">فعال شد / Activated</span>
    <h1>Game-DNS اختصاصی ({safe_user})</h1>
    <p class="note">آی‌پی اینترنت فعلی شما با موفقیت ثبت و روی هر دو سرور همگام‌سازی شد. تمام دستگاه‌های متصل به این وای‌فای/اینترنت می‌توانند هم‌زمان متصل شوند.</p>
    <div class="box">
      <div class="label">Registered Public IP:</div>
      <div class="val">{safe_ip}</div>
    </div>
    <div class="box">
      <div class="label">Primary DNS (DNS 1):</div>
      <div class="val">{safe_dns1}</div>
      <div class="label" style="margin-top:8px;">Secondary DNS (DNS 2):</div>
      <div class="val">{safe_dns2}</div>
    </div>
    <p class="note">اعتبار باقی‌مانده: <strong>{remaining_days} روز</strong><br>در صورت تغییر آی‌پی مودم یا اینترنت، مجدداً همین لینک را باز کنید.</p>
  </div>
</body>
</html>"""
    return HTMLResponse(page)


# ------------------------------------------------------------------------------
# Web Admin Dashboard (/)
# ------------------------------------------------------------------------------
@app.get("/", response_class=HTMLResponse)
async def admin_dashboard(_user: str = Depends(verify_admin)):
    conn = get_db()
    rows = conn.execute("SELECT * FROM users ORDER BY id DESC").fetchall()
    conn.close()

    table_rows = []
    for r in rows:
        u = format_user_row(r)
        ips_str = ", ".join(u["active_ips"]) if u["active_ips"] else "—"
        status_badge = "✅ Active" if u["is_active"] else "❌ Expired"
        safe_name = html.escape(u["username"])
        safe_url = html.escape(u["sub_url"])
        table_rows.append(
            f"""<tr>
              <td>{safe_name}</td>
              <td>{status_badge} ({u['remaining_days']}d)</td>
              <td><code>{html.escape(ips_str)}</code> (max {u['max_ips']})</td>
              <td><a href="{safe_url}" target="_blank">{safe_url}</a></td>
              <td>
                <form method="post" action="/admin/renew" style="display:inline;">
                  <input type="hidden" name="username" value="{safe_name}">
                  <input type="hidden" name="days" value="30">
                  <button type="submit">+30d</button>
                </form>
                <form method="post" action="/admin/delete" style="display:inline;" onsubmit="return confirm('Delete {safe_name}?');">
                  <input type="hidden" name="username" value="{safe_name}">
                  <button type="submit" style="background:#dc2626;">Delete</button>
                </form>
              </td>
            </tr>"""
        )

    html_page = f"""<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <title>Game-DNS Admin Panel</title>
  <style>
    body {{ font-family: system-ui, sans-serif; background: #0f172a; color: #e2e8f0; margin: 0; padding: 24px; }}
    h1 {{ color: #38bdf8; }}
    form.create {{ background: #1e293b; padding: 16px; border-radius: 10px; margin-bottom: 24px; display: flex; gap: 10px; flex-wrap: wrap; align-items: center; }}
    input, button {{ padding: 8px 12px; border-radius: 6px; border: 1px solid #334155; background: #0f172a; color: #f8fafc; }}
    button {{ background: #2563eb; border: none; cursor: pointer; font-weight: 600; }}
    table {{ width: 100%; border-collapse: collapse; background: #1e293b; border-radius: 10px; overflow: hidden; }}
    th, td {{ padding: 12px; border-bottom: 1px solid #334155; text-align: left; font-size: 0.9rem; }}
    th {{ background: #0f172a; color: #94a3b8; }}
    a {{ color: #38bdf8; }}
  </style>
</head>
<body>
  <h1>Game-DNS Admin Panel</h1>
  <form class="create" method="post" action="/admin/create">
    <input name="username" placeholder="Username (e.g. gamer01)" required pattern="[a-zA-Z0-9_.-]+">
    <input name="days" type="number" value="30" min="1" max="3650" style="width:90px;">
    <input name="max_ips" type="number" value="1" min="1" max="10" style="width:80px;">
    <button type="submit">Create User</button>
  </form>
  <table>
    <thead>
      <tr><th>Username</th><th>Status</th><th>Active IP(s)</th><th>Activation Link (/sub)</th><th>Actions</th></tr>
    </thead>
    <tbody>{''.join(table_rows)}</tbody>
  </table>
</body>
</html>"""
    return HTMLResponse(html_page)


@app.post("/admin/create")
async def admin_create(
    username: str = Form(...),
    days: int = Form(30),
    max_ips: int = Form(1),
    _user: str = Depends(verify_admin),
):
    await api_create_user(CreateUserRequest(username=username, days=days, max_ips=max_ips), _auth="admin")
    return RedirectResponse("/", status_code=303)


@app.post("/admin/renew")
async def admin_renew(
    username: str = Form(...),
    days: int = Form(30),
    _user: str = Depends(verify_admin),
):
    await api_renew_user(username, RenewUserRequest(days=days), _auth="admin")
    return RedirectResponse("/", status_code=303)


@app.post("/admin/delete")
async def admin_delete(
    username: str = Form(...),
    _user: str = Depends(verify_admin),
):
    await api_delete_user(username, _auth="admin")
    return RedirectResponse("/", status_code=303)
