<div align="center">

# 🌐 Iran ⟷ Foreign Server Infrastructure (`iran-kharej-infra`)

**All-in-One Production Infrastructure Toolkit for Iran ⟷ Foreign Relay Servers**
*Backhaul v0.7.2 Encrypted Tunnels • Single-User Game-DNS Panel & Peer-Sync • Gemini & Antigravity Smart AI Router • Low-RAM Kernel Optimizer*

[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](./LICENSE)
[![OS: Ubuntu / Debian](https://img.shields.io/badge/OS-Ubuntu%2020.04%2B%20%7C%20Debian%2011%2B-orange.svg)](#system-requirements)
[![Backhaul](https://img.shields.io/badge/Backhaul-v0.7.2%20(wssmux%20%2F%20wss)-brightgreen.svg)](#module-1-backhaul-v072-tunnel--xray-fast-outbound)
[![Python](https://img.shields.io/badge/Python-3.9%2B%20FastAPI-3776AB.svg)](#module-2-game-dns-single-user-ip-locked-dns--peer-sync)

[🇮🇷 **مستندات کامل فارسی و آموزش نصب (README.fa.md)**](./README.fa.md)

</div>

---

## ⚡ One-Line Installation (Like 3X-UI)

Run this single command on **any server** (Iran 1, Iran 2, or Foreign) to install the toolkit and register the global `infra` command:

```bash
bash <(curl -Ls https://raw.githubusercontent.com/rdmhr/iran-kharej-infra/main/install.sh)
```

After installation, simply type **`infra`** from anywhere in your terminal to open the management panel!

| Command | Description |
| :--- | :--- |
| `infra` | Open the interactive management menu |
| `infra status` | Show live status of all installed services |
| `infra update` | Pull the latest version from GitHub |
| `infra uninstall` | Cleanly remove individual modules or the full toolkit |

---

## ✨ Key Features

- **🔒 Zero Hardcoded Secrets:** Every IP, password, API key, token, and subscription URL is read from `.env` (gitignored) or interactive prompts.
- **🚇 Backhaul v0.7.2 Dual-Profile Tunnel (`tunnel/`):**
  - **Profile A (`wssmux`):** Built for SSH & `2000+` concurrent connections over `16` pre-established TLS/SMUX v2 channels (eliminates peak-hour `TLS handshake error: EOF`).
  - **Profile B (`wss` + `xray-fast-8443`):** Zero-SMUX TLS tunnel paired with a local `127.0.0.1:8443` VLESS outbound (`security: none`) and Iran X-UI **REALITY** inbound — eliminates double-mux Head-of-Line blocking and fixes slow Instagram/video loading.
  - **Stealth Firewall & Multi-IP Source Routing:** Automatically locks tunnel ports to the Foreign IP via `iptables` (`DROP` all scanners) and injects `ip route replace ... src <FOREIGN_SRC_IP>` on multi-IP Foreign servers.
- **🎮 Single-User IP-Locked Game-DNS (`game-dns/`):**
  - FastAPI + SQLite Web Panel & REST API (`X-API-Key` ready for Telegram bots) on port `8090`.
  - Self-service `/sub/<token>` link locks the user's current public IPv4 into `ipset game_dns_allow` (all devices on the same Wi-Fi work simultaneously; sharing across different ISPs is blocked).
  - Real-time **Peer-Sync** (`8091`, firewall-locked to Iran 1) synchronizes `ipset` to Iran Server 2 + **Game SNI Proxy** (`80, 443, 42127, 42230`).
- **🤖 Gemini & Antigravity Smart AI Router (`gemini-router/`):**
  - Runs on the Foreign server and routes **only** ~89 Gemini Web/App, Antigravity Desktop, Google Code Assist & OAuth domains through a clean subscription node.
  - Automatically rejects Google-blocked datacenters (e.g., Hetzner `AS24940`), verifies real `HTTP 200` on `gemini.google.com/app`, stays in **Sticky Mode** while healthy, and uses a dedicated `gemini-proxy` UID in `iptables` to prevent routing loops.
- **⚙️ Low-RAM High-Concurrency Optimizer (`optimize/`):**
  - `BBR + fq`, `nf_conntrack_max` (`131072` / `262144`), short TCP conntrack timeouts, 1GB-safe TCP buffers, auto `1GB /swapfile`, `journald` caps, and unused service audit (`warp-svc`, idle `docker`).

---

## 🏗️ Architecture Diagram

```mermaid
flowchart LR
    subgraph Clients["End Users"]
        U1["SSH / High-Concurrency Users (2000+)"]
        U2["V2Ray / X-UI Mobile & Desktop Users"]
        U3["Consoles / PC (Xbox, PS5, FIFA, CoD)"]
    end

    subgraph Iran1["Iran Server 1 (Entry & Primary DNS)"]
        BH_SSH_S["Backhaul Server (wssmux :2087)<br/>Stealth iptables"]
        BH_XR_S["Backhaul Server (wss :2096)<br/>127.0.0.1:8443 only"]
        XUI["X-UI REALITY Inbound<br/>(XTLS-Vision + Domestic SNI)"]
        GDNS_P["Game-DNS Web Panel & API (:8090)<br/>SQLite + /sub/&lt;token&gt;"]
        DNS1["Custom DNS (:53)<br/>ipset game_dns_allow"]
    end

    subgraph Iran2["Iran Server 2 (Secondary DNS & SNI Proxy)"]
        PEER["Peer-Sync Receiver (:8091)<br/>Locked to Iran 1 IP"]
        DNS2["Secondary DNS (:53)<br/>ipset game_dns_allow"]
        SNI["Game SNI Proxy<br/>(80, 443, 42127, 42230)"]
    end

    subgraph Foreign["Foreign Server (Exit & AI Smart Router)"]
        BH_SSH_C["Backhaul Client (wssmux)<br/>Multi-IP Source Routing"]
        BH_XR_C["Backhaul Client (wss)<br/>No SMUX (Zero HoL)"]
        XRAY_F["xray-fast-8443<br/>127.0.0.1:8443 (VLESS none)"]
        GEM["gemini-sub-proxy (:12345)<br/>+ Watchdog (Sticky Node, No Hetzner)"]
        INET["Direct Internet"]
        SUB["Clean NL/DE Sub Node<br/>(Gemini / Antigravity HTTP 200)"]
    end

    U1 --> BH_SSH_S -->|WSS+SMUX v2| BH_SSH_C
    U2 --> XUI --> BH_XR_S -->|WSS TLS| BH_XR_C --> XRAY_F
    U3 -->|DNS :53| DNS1
    U3 -->|DNS :53| DNS2
    U3 -->|Game Traffic| SNI -->|Tunnel :1140| Foreign
    GDNS_P -->|Live ipset Sync| PEER

    BH_SSH_C -->|Normal Traffic| INET
    XRAY_F -->|Normal Traffic| INET
    BH_SSH_C -->|iptables GEMINI_SUB_ROUTE| GEM --> SUB
    XRAY_F -->|iptables GEMINI_SUB_ROUTE| GEM --> SUB
```

---

## 💻 System Requirements

- **OS:** Ubuntu 20.04 / 22.04 / 24.04 or Debian 11 / 12 (x86_64 or arm64)
- **RAM:** 1 GB minimum (2 GB+ recommended for Iran Server 1 running Panel + Tunnel)
- **Privileges:** Root access (`sudo`)

---

## 📁 Repository Structure

```text
iran-kharej-infra/
├── install.sh                 # 3X-UI style one-line installer & global `infra` CLI
├── .env.example               # Safe template for all environment variables
├── LICENSE                    # MIT License
├── README.md                  # English documentation + Mermaid diagram
├── README.fa.md               # Full Persian guide, verification commands & troubleshooting
├── tunnel/
│   ├── setup-backhaul.sh      # Backhaul v0.7.2 (wssmux & wss) + stealth iptables + Multi-IP
│   ├── setup-xray-outbound.sh # xray-fast-8443.service + X-UI Iran REALITY guide
│   └── templates/             # Sample server/client TOML, Xray JSON & systemd units
├── game-dns/
│   ├── panel/                 # FastAPI Web Panel + REST API + /sub/<token>
│   ├── dns-server/            # Custom DNS (port 53) + game_domains.txt + Xray DNS & SNI Proxy
│   ├── peer-sync/             # Real-time ipset sync receiver for Iran Server 2
│   └── setup-game-dns.sh      # Installer for Iran 1 (Primary) & Iran 2 (Secondary)
├── gemini-router/
│   ├── gemini_router.py       # Sub tester, Hetzner ASN filter, Sticky Mode & ipset updater
│   ├── domains.txt            # ~89 Gemini, Antigravity & Google Auth domains
│   ├── setup-gemini-router.sh # Proxy, watchdog & loop-safe iptables GEMINI_SUB_ROUTE setup
│   └── systemd/               # gemini-sub-proxy.service & gemini-sub-watchdog.service
└── optimize/
    └── tune-server.sh         # BBR, conntrack, TCP buffers, 1GB swap, journald & service audit
```

---

## 📄 License

Distributed under the [MIT License](./LICENSE).
