#!/usr/bin/env bash
# ==============================================================================
# Module 2: Game-DNS Installer (Iran Server 1 & Iran Server 2)
# - Iran Server 1: Web Panel + REST API (8090) + Custom DNS (53) + Xray DNS (5353)
#                  + ipset game_dns_allow + iptables ACL
# - Iran Server 2: Secondary DNS (53) + Game SNI Proxy (80,443,42127,42230)
#                  + Peer-Sync (8091 locked to Iran 1) + ipset/iptables ACL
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
log_warn()  { echo -e "${YELLOW}[WARN]${NC}  $*"; }
log_err()   { echo -e "${RED}[ERROR]${NC} $*" >&2; }

require_root() {
    if [[ "${EUID}" -ne 0 ]]; then
        log_err "Run this script as root."
        exit 1
    fi
}

install_base_packages() {
    if command -v apt-get >/dev/null 2>&1; then
        apt-get update -qq
        DEBIAN_FRONTEND=noninteractive apt-get install -y -qq \
            python3 python3-venv python3-pip ipset iptables iptables-persistent curl >/dev/null 2>&1 || \
        DEBIAN_FRONTEND=noninteractive apt-get install -y -qq \
            python3 python3-venv python3-pip ipset iptables curl >/dev/null 2>&1
    fi
}

free_port_53() {
    if systemctl is-active --quiet systemd-resolved 2>/dev/null; then
        log_info "Freeing port 53 from systemd-resolved..."
        mkdir -p /etc/systemd/resolved.conf.d
        cat <<'EOF' > /etc/systemd/resolved.conf.d/99-no-stub.conf
[Resolve]
DNSStubListener=no
DNS=1.1.1.1 8.8.8.8
EOF
        systemctl restart systemd-resolved
        ln -sf /run/systemd/resolve/resolv.conf /etc/resolv.conf
        log_ok "systemd-resolved stub listener disabled."
    fi
}

setup_ipset_and_firewall() {
    local role="$1" # primary or secondary
    local peer_allow_ip="${2:-}"

    log_info "Configuring ipset 'game_dns_allow' and iptables GAME_DNS_ACL..."
    ipset create game_dns_allow hash:ip -exist

    mkdir -p /etc/iptables
    ipset save game_dns_allow > /etc/iptables/ipset.rules

    # Persist ipset restore on boot via systemd
    cat <<'EOF' > /etc/systemd/system/game-dns-ipset-restore.service
[Unit]
Description=Restore Game-DNS ipset allowlist on boot
Before=netfilter-persistent.service custom-dns.service

[Service]
Type=oneshot
ExecStart=/bin/sh -c '[ -f /etc/iptables/ipset.rules ] && /sbin/ipset restore -! < /etc/iptables/ipset.rules || /sbin/ipset create game_dns_allow hash:ip -exist'
RemainAfterExit=yes

[Install]
WantedBy=multi-user.target
EOF
    systemctl daemon-reload
    systemctl enable game-dns-ipset-restore.service

    # Build clean GAME_DNS_ACL chain
    iptables -N GAME_DNS_ACL 2>/dev/null || iptables -F GAME_DNS_ACL
    iptables -A GAME_DNS_ACL -s 127.0.0.1 -j ACCEPT
    iptables -A GAME_DNS_ACL -m set --match-set game_dns_allow src -j ACCEPT
    iptables -A GAME_DNS_ACL -j DROP

    # Protect DNS port 53 (UDP & TCP)
    for proto in udp tcp; do
        iptables -D INPUT -p "${proto}" --dport 53 -j GAME_DNS_ACL 2>/dev/null || true
        iptables -I INPUT 1 -p "${proto}" --dport 53 -j GAME_DNS_ACL
    done

    # Protect SNI Proxy ports (80, 443, 42127, 42230)
    for port in 80 443 42127 42230; do
        iptables -D INPUT -p tcp --dport "${port}" -j GAME_DNS_ACL 2>/dev/null || true
        iptables -I INPUT 1 -p tcp --dport "${port}" -j GAME_DNS_ACL
    done

    # If secondary server, lock Peer-Sync port 8091 to Iran Server 1 IP ONLY
    if [[ "${role}" == "secondary" && -n "${peer_allow_ip}" ]]; then
        local ps_port="${PEER_SYNC_PORT:-8091}"
        iptables -D INPUT -p tcp --dport "${ps_port}" -s "${peer_allow_ip}" -j ACCEPT 2>/dev/null || true
        iptables -D INPUT -p tcp --dport "${ps_port}" -j DROP 2>/dev/null || true
        iptables -I INPUT 1 -p tcp --dport "${ps_port}" -j DROP
        iptables -I INPUT 1 -p tcp --dport "${ps_port}" -s "${peer_allow_ip}" -j ACCEPT
        log_ok "Locked Peer-Sync port ${ps_port} exclusively to ${peer_allow_ip}."
    fi

    iptables-save > /etc/iptables/rules.v4
    if command -v netfilter-persistent >/dev/null 2>&1; then
        netfilter-persistent save >/dev/null 2>&1 || true
    fi
    log_ok "GAME_DNS_ACL firewall rules active and saved."
}

install_custom_dns() {
    local sni_proxy_ip="$1"
    local xray_uuid="$2"

    mkdir -p /opt/game-dns/dns-server /etc/game-dns
    cp "${SCRIPT_DIR}/dns-server/custom_dns.py" /opt/game-dns/dns-server/custom_dns.py
    cp "${SCRIPT_DIR}/dns-server/requirements.txt" /opt/game-dns/dns-server/requirements.txt
    cp "${SCRIPT_DIR}/dns-server/game_domains.txt" /etc/game-dns/game_domains.txt

    python3 -m venv /opt/game-dns/dns-server/.venv
    /opt/game-dns/dns-server/.venv/bin/pip install -q -r /opt/game-dns/dns-server/requirements.txt

    # Xray DNS forwarder config (127.0.0.1:5353)
    sed "s|<XRAY_FAST_UUID>|${xray_uuid}|g" \
        "${SCRIPT_DIR}/dns-server/custom-dns-xray.json" > /etc/game-dns/custom-dns-xray.json
    chmod 600 /etc/game-dns/custom-dns-xray.json

    cat <<'EOF' > /etc/systemd/system/custom-dns-xray.service
[Unit]
Description=Xray Upstream DNS Forwarder (127.0.0.1:5353)
After=network-online.target

[Service]
Type=simple
ExecStart=/usr/local/bin/xray run -config /etc/game-dns/custom-dns-xray.json
Restart=always
RestartSec=3

[Install]
WantedBy=multi-user.target
EOF

    cat <<EOF > /etc/systemd/system/custom-dns.service
[Unit]
Description=Custom Game-DNS Server (Port 53)
After=network-online.target custom-dns-xray.service

[Service]
Type=simple
Environment="GAME_SNI_PROXY_IP=${sni_proxy_ip}"
Environment="GAME_DNS_UPSTREAM_XRAY=${GAME_DNS_UPSTREAM_XRAY:-127.0.0.1:5353}"
Environment="GAME_DOMAINS_FILE=/etc/game-dns/game_domains.txt"
ExecStart=/opt/game-dns/dns-server/.venv/bin/python /opt/game-dns/dns-server/custom_dns.py
Restart=always
RestartSec=3
LimitNOFILE=65535

[Install]
WantedBy=multi-user.target
EOF

    systemctl daemon-reload
    if [[ -x /usr/local/bin/xray ]]; then
        systemctl enable --now custom-dns-xray.service
    else
        log_warn "/usr/local/bin/xray not found yet; install Xray and start custom-dns-xray.service."
    fi
    systemctl enable --now custom-dns.service
    log_ok "custom-dns.service is active on port 53 (SNI Proxy -> ${sni_proxy_ip})."
}

setup_primary_server() {
    free_port_53

    local panel_port="${GAME_DNS_PANEL_PORT:-8090}"
    local admin_user="${GAME_DNS_ADMIN_USER:-admin}"
    local admin_pass="${GAME_DNS_ADMIN_PASS:-$(openssl rand -hex 12)}"
    local api_key="${GAME_DNS_API_KEY:-$(openssl rand -hex 16)}"
    local peer_secret="${PEER_SYNC_SECRET:-$(openssl rand -hex 16)}"

    read -r -p "Iran Server 1 Public IP (Primary DNS) [${IRAN_SERVER_IP:-}]: " primary_ip
    primary_ip="${primary_ip:-${IRAN_SERVER_IP:-}}"
    read -r -p "Iran Server 2 Public IP (Secondary DNS & SNI Proxy) [${IRAN_SERVER_2_IP:-}]: " secondary_ip
    secondary_ip="${secondary_ip:-${IRAN_SERVER_2_IP:-}}"
    read -r -p "Panel Port [${panel_port}]: " p_in; panel_port="${p_in:-${panel_port}}"
    read -r -p "Admin Username [${admin_user}]: " u_in; admin_user="${u_in:-${admin_user}}"
    read -r -p "Admin Password [${admin_pass}]: " pw_in; admin_pass="${pw_in:-${admin_pass}}"
    read -r -p "REST API Key [${api_key}]: " ak_in; api_key="${ak_in:-${api_key}}"
    read -r -p "Peer-Sync Secret [${peer_secret}]: " ps_in; peer_secret="${ps_in:-${peer_secret}}"
    read -r -p "Xray Fast Outbound UUID (for upstream DNS) [${XRAY_FAST_UUID:-}]: " xray_uuid
    xray_uuid="${xray_uuid:-${XRAY_FAST_UUID:-}}"

    mkdir -p /opt/game-dns/panel /var/lib/game-dns
    cp "${SCRIPT_DIR}/panel/app.py" /opt/game-dns/panel/app.py
    cp "${SCRIPT_DIR}/panel/requirements.txt" /opt/game-dns/panel/requirements.txt

    python3 -m venv /opt/game-dns/panel/.venv
    /opt/game-dns/panel/.venv/bin/pip install -q -r /opt/game-dns/panel/requirements.txt

    cat <<EOF > /etc/game-dns/panel.env
GAME_DNS_DB_PATH=/var/lib/game-dns/users.db
GAME_DNS_ADMIN_USER=${admin_user}
GAME_DNS_ADMIN_PASS=${admin_pass}
GAME_DNS_API_KEY=${api_key}
GAME_DNS_PUBLIC_URL=http://${primary_ip}:${panel_port}
GAME_DNS_PRIMARY_IP=${primary_ip}
GAME_DNS_SECONDARY_IP=${secondary_ip}
PEER_SYNC_URL=http://${secondary_ip}:${PEER_SYNC_PORT:-8091}
PEER_SYNC_SECRET=${peer_secret}
GAME_DNS_IPSET_NAME=game_dns_allow
EOF
    chmod 600 /etc/game-dns/panel.env

    cat <<EOF > /etc/systemd/system/game-dns-panel.service
[Unit]
Description=Game-DNS Web Panel & REST API
After=network-online.target game-dns-ipset-restore.service

[Service]
Type=simple
EnvironmentFile=/etc/game-dns/panel.env
WorkingDirectory=/opt/game-dns/panel
ExecStart=/opt/game-dns/panel/.venv/bin/uvicorn app:app --host 0.0.0.0 --port ${panel_port}
Restart=always
RestartSec=3

[Install]
WantedBy=multi-user.target
EOF

    setup_ipset_and_firewall "primary"
    install_custom_dns "${secondary_ip}" "${xray_uuid}"

    systemctl daemon-reload
    systemctl enable --now game-dns-panel.service

    echo ""
    log_ok "Iran Server 1 (Primary Game-DNS + Panel) installed!"
    echo "  Web Panel : http://${primary_ip}:${panel_port}/"
    echo "  Admin     : ${admin_user} / ${admin_pass}"
    echo "  API Key   : ${api_key}"
    echo "  Peer Sec  : ${peer_secret}"
}

setup_secondary_server() {
    free_port_53

    local ps_port="${PEER_SYNC_PORT:-8091}"
    read -r -p "Iran Server 1 Public IP (allowed to call Peer-Sync) [${IRAN_SERVER_IP:-}]: " primary_ip
    primary_ip="${primary_ip:-${IRAN_SERVER_IP:-}}"
    read -r -p "This Server's Public IP (Secondary DNS & SNI Proxy) [${IRAN_SERVER_2_IP:-}]: " secondary_ip
    secondary_ip="${secondary_ip:-${IRAN_SERVER_2_IP:-}}"
    read -r -p "Peer-Sync Secret (must match Iran Server 1) [${PEER_SYNC_SECRET:-}]: " peer_secret
    peer_secret="${peer_secret:-${PEER_SYNC_SECRET:-}}"
    read -r -p "Xray Fast Outbound UUID (for SNI proxy & DNS) [${XRAY_FAST_UUID:-}]: " xray_uuid
    xray_uuid="${xray_uuid:-${XRAY_FAST_UUID:-}}"

    mkdir -p /opt/game-dns/peer-sync /etc/game-dns
    cp "${SCRIPT_DIR}/peer-sync/peer_sync.py" /opt/game-dns/peer-sync/peer_sync.py
    cp "${SCRIPT_DIR}/peer-sync/requirements.txt" /opt/game-dns/peer-sync/requirements.txt

    python3 -m venv /opt/game-dns/peer-sync/.venv
    /opt/game-dns/peer-sync/.venv/bin/pip install -q -r /opt/game-dns/peer-sync/requirements.txt

    cat <<EOF > /etc/game-dns/peer-sync.env
PEER_SYNC_SECRET=${peer_secret}
GAME_DNS_IPSET_NAME=game_dns_allow
EOF
    chmod 600 /etc/game-dns/peer-sync.env

    cat <<EOF > /etc/systemd/system/game-dns-peer-sync.service
[Unit]
Description=Game-DNS Peer-Sync Receiver (Port ${ps_port})
After=network-online.target game-dns-ipset-restore.service

[Service]
Type=simple
EnvironmentFile=/etc/game-dns/peer-sync.env
WorkingDirectory=/opt/game-dns/peer-sync
ExecStart=/opt/game-dns/peer-sync/.venv/bin/uvicorn peer_sync:app --host 0.0.0.0 --port ${ps_port}
Restart=always
RestartSec=3

[Install]
WantedBy=multi-user.target
EOF

    # Install Game SNI Proxy (ports 80, 443, 42127, 42230 -> tunneled 127.0.0.1:1140)
    sed "s|<XRAY_FAST_UUID>|${xray_uuid}|g" \
        "${SCRIPT_DIR}/dns-server/custom-game-sniproxy.json" > /etc/game-dns/custom-game-sniproxy.json
    chmod 600 /etc/game-dns/custom-game-sniproxy.json

    cat <<'EOF' > /etc/systemd/system/custom-game-sniproxy.service
[Unit]
Description=Game SNI Proxy (Ports 80, 443, 42127, 42230 -> Tunnel 1140)
After=network-online.target

[Service]
Type=simple
ExecStart=/usr/local/bin/xray run -config /etc/game-dns/custom-game-sniproxy.json
Restart=always
RestartSec=3
LimitNOFILE=65535

[Install]
WantedBy=multi-user.target
EOF

    setup_ipset_and_firewall "secondary" "${primary_ip}"
    install_custom_dns "${secondary_ip}" "${xray_uuid}"

    systemctl daemon-reload
    systemctl enable --now game-dns-peer-sync.service
    if [[ -x /usr/local/bin/xray ]]; then
        systemctl enable --now custom-game-sniproxy.service
    else
        log_warn "/usr/local/bin/xray not found yet; install Xray and start custom-game-sniproxy.service."
    fi

    echo ""
    log_ok "Iran Server 2 (Secondary Game-DNS + SNI Proxy + Peer-Sync) installed!"
    echo "  Peer-Sync : http://${secondary_ip}:${ps_port}/sync (locked to ${primary_ip})"
    echo "  SNI Ports : 80, 443, 42127, 42230 (locked to ipset game_dns_allow)"
}

main() {
    require_root
    install_base_packages

    echo ""
    echo -e "${CYAN}=== Module 2: Game-DNS Setup ===${NC}"
    echo "1) Iran Server 1 (Primary DNS + Web Panel + REST API + ipset ACL)"
    echo "2) Iran Server 2 (Secondary DNS + Game SNI Proxy + Peer-Sync + ipset ACL)"
    echo ""
    read -r -p "Select server role [1-2]: " role_choice
    case "${role_choice}" in
        1) setup_primary_server ;;
        2) setup_secondary_server ;;
        *) log_err "Invalid choice."; exit 1 ;;
    esac
}

main "$@"
