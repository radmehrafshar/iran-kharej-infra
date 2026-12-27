#!/usr/bin/env bash
# ==============================================================================
# Module 1 (Profile B): Lightweight Xray Fast Outbound (xray-fast-8443)
# Runs on FOREIGN server listening ONLY on 127.0.0.1:8443 (VLESS, security: none)
# Tunneled via Backhaul WSS (TLS encrypted at tunnel layer -> no double crypto)
# Also outputs the exact X-UI Iran REALITY Inbound + Routing guide.
# ==============================================================================
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ROOT_DIR="$(cd "${SCRIPT_DIR}/.." && pwd)"

if [[ -f "${ROOT_DIR}/.env" ]]; then
    # shellcheck disable=SC1091
    source "${ROOT_DIR}/.env"
fi

RED='\033[0;31m'
GREEN='\033[0;32m'
YELLOW='\033[1;33m'
CYAN='\033[0;36m'
NC='\033[0m'

log_info()  { echo -e "${CYAN}[INFO]${NC}  $*"; }
log_ok()    { echo -e "${GREEN}[OK]${NC}    $*"; }
log_err()   { echo -e "${RED}[ERROR]${NC} $*" >&2; }

require_root() {
    if [[ "${EUID}" -ne 0 ]]; then
        log_err "Run this script as root."
        exit 1
    fi
}

install_xray() {
    if [[ -x /usr/local/bin/xray ]]; then
        log_ok "Xray-core already installed: $(/usr/local/bin/xray version | head -n1)"
        return 0
    fi
    log_info "Installing official Xray-core..."
    bash -c "$(curl -fsSL https://github.com/XTLS/Xray-install/raw/main/install-release.sh)" @ install
    log_ok "Xray-core installed."
}

generate_uuid() {
    if [[ -x /usr/local/bin/xray ]]; then
        /usr/local/bin/xray uuid
    elif [[ -r /proc/sys/kernel/random/uuid ]]; then
        cat /proc/sys/kernel/random/uuid
    else
        python3 -c 'import uuid; print(uuid.uuid4())'
    fi
}

setup_foreign_xray() {
    install_xray

    local local_port="${XRAY_FAST_LOCAL_PORT:-8443}"
    local default_uuid="${XRAY_FAST_UUID:-}"
    if [[ -z "${default_uuid}" || "${default_uuid}" == "<RANDOM_UUID_V4>" ]]; then
        default_uuid="$(generate_uuid)"
    fi

    read -r -p "Local listen port on 127.0.0.1 [${local_port}]: " port_in
    local_port="${port_in:-${local_port}}"

    read -r -p "VLESS Client UUID [${default_uuid}]: " uuid_in
    local client_uuid="${uuid_in:-${default_uuid}}"

    mkdir -p /etc/xray-fast
    cat <<EOF > /etc/xray-fast/config.json
{
  "log": {
    "loglevel": "warning"
  },
  "inbounds": [
    {
      "tag": "fast-vless-in",
      "listen": "127.0.0.1",
      "port": ${local_port},
      "protocol": "vless",
      "settings": {
        "clients": [
          {
            "id": "${client_uuid}"
          }
        ],
        "decryption": "none"
      },
      "streamSettings": {
        "network": "tcp",
        "security": "none",
        "sockopt": {
          "tcpNoDelay": true,
          "tcpKeepAliveIdle": 60
        }
      },
      "sniffing": {
        "enabled": true,
        "destOverride": ["http", "tls", "quic"]
      }
    }
  ],
  "outbounds": [
    {
      "tag": "direct",
      "protocol": "freedom",
      "settings": {
        "domainStrategy": "UseIPv4"
      },
      "streamSettings": {
        "sockopt": {
          "tcpNoDelay": true
        }
      }
    },
    {
      "tag": "block",
      "protocol": "blackhole"
    }
  ],
  "routing": {
    "domainStrategy": "AsIs",
    "rules": [
      {
        "type": "field",
        "ip": ["geoip:private"],
        "outboundTag": "block"
      }
    ]
  }
}
EOF

    chmod 600 /etc/xray-fast/config.json

    cat <<'EOF' > /etc/systemd/system/xray-fast-8443.service
[Unit]
Description=Xray Lightweight Fast Outbound (127.0.0.1:8443)
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
ExecStart=/usr/local/bin/xray run -config /etc/xray-fast/config.json
Restart=always
RestartSec=3
LimitNOFILE=1048576

[Install]
WantedBy=multi-user.target
EOF

    systemctl daemon-reload
    systemctl enable --now xray-fast-8443.service

    log_ok "xray-fast-8443.service is active on 127.0.0.1:${local_port}!"
    print_xui_iran_guide "${local_port}" "${client_uuid}"
}

print_xui_iran_guide() {
    local port="$1"
    local uuid="$2"
    cat <<EOF

${GREEN}==============================================================================
  X-UI / 3X-UI Iran Server Integration Guide (REALITY -> 127.0.0.1:${port})
==============================================================================${NC}

1) On IRAN Server, ensure Backhaul Profile B (wss) forwards:
     127.0.0.1:${port}=127.0.0.1:${port}
   and iptables drops external access to port ${port}.

2) In Iran X-UI Panel -> Xray Configs -> Outbounds, add:
{
  "tag": "kharej-fast-8443",
  "protocol": "vless",
  "settings": {
    "vnext": [
      {
        "address": "127.0.0.1",
        "port": ${port},
        "users": [
          {
            "id": "${uuid}",
            "encryption": "none"
          }
        ]
      }
    ]
  },
  "streamSettings": {
    "network": "tcp",
    "security": "none",
    "sockopt": {
      "tcpNoDelay": true
    }
  }
}

3) In Iran X-UI Panel -> Inbounds, create a new VLESS Inbound:
   - Protocol   : vless
   - Security   : REALITY
   - Flow       : xtls-rprx-vision
   - Dest / SNI : www.aparat.com:443 (or another fast domestic TLS 1.3 SNI)
   - minClient  : "1.8.0" (ensures compatibility across V2rayNG/Hiddify/Streisand)
   - Inbound Tag: inbound-reality-fast

4) In Iran X-UI Panel -> Routing Rules, route "inbound-reality-fast" to:
   - outboundTag: "kharej-fast-8443"

Why this fixes slow Instagram/video loading:
  Phone --(VLESS+Vision+REALITY)--> Iran X-UI --(Backhaul WSS)--> Foreign 127.0.0.1:${port}
  DPI never sees cdninstagram.com / fbcdn.net SNI, and there is zero SMUX HoL blocking.
EOF
}

main() {
    require_root
    setup_foreign_xray
}

main "$@"
