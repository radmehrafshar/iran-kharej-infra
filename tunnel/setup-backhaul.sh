#!/usr/bin/env bash
# ==============================================================================
# Module 1: Backhaul v0.7.2 Anti-Censorship Tunnel Installer
# Supports:
#   - Profile A (wssmux): SSH & 2000+ concurrent connections
#   - Profile B (wss)   : V2Ray / X-UI high-speed outbound (no double-mux)
#   - Stealth iptables firewall on Iran server (allow only Foreign IP)
#   - Multi-IP Source Routing on Foreign server (ExecStartPre ip route replace)
# ==============================================================================
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ROOT_DIR="$(cd "${SCRIPT_DIR}/.." && pwd)"

if [[ -f "${ROOT_DIR}/.env" ]]; then
    # shellcheck disable=SC1091
    source "${ROOT_DIR}/.env"
fi

BACKHAUL_VERSION="${BACKHAUL_VERSION:-v0.7.2}"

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

install_dependencies() {
    if command -v apt-get >/dev/null 2>&1; then
        apt-get update -qq
        DEBIAN_FRONTEND=noninteractive apt-get install -y -qq curl tar openssl iptables iptables-persistent iproute2 >/dev/null 2>&1 || \
        DEBIAN_FRONTEND=noninteractive apt-get install -y -qq curl tar openssl iptables iproute2 >/dev/null 2>&1
    fi
}

install_backhaul_binary() {
    if [[ -x /usr/local/bin/backhaul ]]; then
        log_ok "Backhaul binary already installed at /usr/local/bin/backhaul."
        return 0
    fi

    local arch
    case "$(uname -m)" in
        x86_64|amd64)  arch="amd64" ;;
        aarch64|arm64) arch="arm64" ;;
        *) log_err "Unsupported architecture: $(uname -m)"; exit 1 ;;
    esac

    local url="https://github.com/Musixal/Backhaul/releases/download/${BACKHAUL_VERSION}/backhaul_linux_${arch}.tar.gz"
    local tmpdir
    tmpdir="$(mktemp -d)"
    trap 'rm -rf "${tmpdir}"' EXIT

    log_info "Downloading Backhaul ${BACKHAUL_VERSION} (${arch})..."
    curl -fsSL "${url}" -o "${tmpdir}/backhaul.tar.gz"
    tar -xzf "${tmpdir}/backhaul.tar.gz" -C "${tmpdir}"
    install -m 0755 "${tmpdir}/backhaul" /usr/local/bin/backhaul
    rm -rf "${tmpdir}"
    trap - EXIT
    log_ok "Installed /usr/local/bin/backhaul (${BACKHAUL_VERSION})."
}

generate_ecdsa_cert() {
    local cert_dir="$1"
    local sni="${2:-www.aparat.com}"
    mkdir -p "${cert_dir}"
    if [[ -f "${cert_dir}/server.crt" && -f "${cert_dir}/server.key" ]]; then
        log_ok "TLS certificate already exists in ${cert_dir}."
        return 0
    fi
    log_info "Generating ECDSA (prime256v1) TLS certificate for CN=${sni}..."
    openssl ecparam -genkey -name prime256v1 -out "${cert_dir}/server.key"
    openssl req -new -x509 -sha256 -key "${cert_dir}/server.key" \
        -out "${cert_dir}/server.crt" -days 3650 \
        -subj "/CN=${sni}"
    chmod 600 "${cert_dir}/server.key"
    log_ok "Generated ECDSA certificate at ${cert_dir}/server.crt."
}

apply_stealth_firewall_iran() {
    local tunnel_port="$1"
    local foreign_ip="$2"
    local local_only_port="${3:-}"

    log_info "Applying stealth iptables rules on port ${tunnel_port} (allow ONLY ${foreign_ip})..."
    # Remove duplicates if re-running
    iptables -D INPUT -p tcp --dport "${tunnel_port}" -s "${foreign_ip}" -j ACCEPT 2>/dev/null || true
    iptables -D INPUT -p tcp --dport "${tunnel_port}" -j DROP 2>/dev/null || true

    iptables -I INPUT 1 -p tcp --dport "${tunnel_port}" -j DROP
    iptables -I INPUT 1 -p tcp --dport "${tunnel_port}" -s "${foreign_ip}" -j ACCEPT

    if [[ -n "${local_only_port}" ]]; then
        log_info "Locking port ${local_only_port} to 127.0.0.1 only..."
        iptables -D INPUT -p tcp --dport "${local_only_port}" -s 127.0.0.1 -j ACCEPT 2>/dev/null || true
        iptables -D INPUT -p tcp --dport "${local_only_port}" -j DROP 2>/dev/null || true
        iptables -I INPUT 1 -p tcp --dport "${local_only_port}" -j DROP
        iptables -I INPUT 1 -p tcp --dport "${local_only_port}" -s 127.0.0.1 -j ACCEPT
    fi

    mkdir -p /etc/iptables
    iptables-save > /etc/iptables/rules.v4
    if command -v netfilter-persistent >/dev/null 2>&1; then
        netfilter-persistent save >/dev/null 2>&1 || true
    fi
    log_ok "Stealth iptables rules applied and saved to /etc/iptables/rules.v4."
}

format_ports_toml() {
    local csv="$1"
    local IFS=','
    local out=""
    for entry in ${csv}; do
        entry="$(echo "${entry}" | xargs)"
        [[ -z "${entry}" ]] && continue
        out+="  \"${entry}\","$'\n'
    done
    # Strip trailing comma + newline
    printf '%s' "${out%,$'\n'}"
}

setup_iran_server() {
    local profile="$1" # ssh or xray
    local cfg_dir service_name transport default_port default_token default_ports

    if [[ "${profile}" == "ssh" ]]; then
        cfg_dir="/etc/backhaul-ssh"
        service_name="backhaul-ssh-server"
        transport="wssmux"
        default_port="${BACKHAUL_SSH_PORT:-2087}"
        default_token="${BACKHAUL_SSH_TOKEN:-$(openssl rand -hex 16)}"
        default_ports="${BACKHAUL_SSH_PORTS:-22222=127.0.0.1:22222,2053=127.0.0.1:2053}"
    else
        cfg_dir="/etc/backhaul-xray"
        service_name="backhaul-xray-server"
        transport="wss"
        default_port="${BACKHAUL_XRAY_PORT:-2096}"
        default_token="${BACKHAUL_XRAY_TOKEN:-$(openssl rand -hex 16)}"
        default_ports="127.0.0.1:${XRAY_FAST_LOCAL_PORT:-8443}=127.0.0.1:${XRAY_FAST_LOCAL_PORT:-8443}"
    fi

    read -r -p "Tunnel bind port [${default_port}]: " tunnel_port
    tunnel_port="${tunnel_port:-${default_port}}"

    read -r -p "Shared secret token [${default_token}]: " token
    token="${token:-${default_token}}"

    read -r -p "Foreign server IP (for stealth firewall whitelist) [${FOREIGN_SERVER_IP:-}]: " foreign_ip
    foreign_ip="${foreign_ip:-${FOREIGN_SERVER_IP:-}}"
    if [[ -z "${foreign_ip}" || "${foreign_ip}" == "<FOREIGN_SERVER_IP>" ]]; then
        log_err "A valid Foreign server IP is required for stealth firewall rules."
        exit 1
    fi

    read -r -p "Port mappings (comma-separated) [${default_ports}]: " ports_csv
    ports_csv="${ports_csv:-${default_ports}}"

    mkdir -p "${cfg_dir}"
    generate_ecdsa_cert "${cfg_dir}/certs" "${BACKHAUL_TLS_SNI:-www.aparat.com}"

    local formatted_ports
    formatted_ports="$(format_ports_toml "${ports_csv}")"

    if [[ "${transport}" == "wssmux" ]]; then
        cat <<EOF > "${cfg_dir}/server.toml"
[server]
bind_addr = "0.0.0.0:${tunnel_port}"
transport = "wssmux"
token = "${token}"
tls_cert = "${cfg_dir}/certs/server.crt"
tls_key = "${cfg_dir}/certs/server.key"
nodelay = true
keepalive_period = 30
heartbeat = 20
channel_size = 4096
mux_con = 16
mux_version = 2
mux_framesize = 32768
mux_recievebuffer = 4194304
mux_streambuffer = 2000000
sniffer = false
web_port = 0
log_level = "info"
ports = [
${formatted_ports}
]
EOF
    else
        cat <<EOF > "${cfg_dir}/server.toml"
[server]
bind_addr = "0.0.0.0:${tunnel_port}"
transport = "wss"
token = "${token}"
tls_cert = "${cfg_dir}/certs/server.crt"
tls_key = "${cfg_dir}/certs/server.key"
nodelay = true
keepalive_period = 30
heartbeat = 20
channel_size = 4096
sniffer = false
web_port = 0
log_level = "info"
ports = [
${formatted_ports}
]
EOF
    fi

    chmod 600 "${cfg_dir}/server.toml"

    cat <<EOF > "/etc/systemd/system/${service_name}.service"
[Unit]
Description=Backhaul Tunnel (${profile} / ${transport} - Iran Server)
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
ExecStart=/usr/local/bin/backhaul -c ${cfg_dir}/server.toml
Restart=always
RestartSec=3
LimitNOFILE=1048576
OOMScoreAdjust=-500

[Install]
WantedBy=multi-user.target
EOF

    systemctl daemon-reload
    systemctl enable --now "${service_name}.service"

    local lock_port=""
    if [[ "${profile}" == "xray" ]]; then
        lock_port="${XRAY_FAST_LOCAL_PORT:-8443}"
    fi
    apply_stealth_firewall_iran "${tunnel_port}" "${foreign_ip}" "${lock_port}"

    echo ""
    log_ok "Backhaul Iran Server (${service_name}) is running!"
    echo -e "  Config : ${cfg_dir}/server.toml"
    echo -e "  Port   : ${tunnel_port} (stealth-locked to ${foreign_ip})"
    echo -e "  Token  : ${token}"
    echo -e "  Logs   : journalctl -u ${service_name} -f"
}

setup_foreign_client() {
    local profile="$1" # ssh or xray
    local cfg_dir service_name transport aggressive default_port default_token

    if [[ "${profile}" == "ssh" ]]; then
        cfg_dir="/etc/backhaul-ssh"
        service_name="backhaul-ssh-client"
        transport="wssmux"
        aggressive="false"
        default_port="${BACKHAUL_SSH_PORT:-2087}"
        default_token="${BACKHAUL_SSH_TOKEN:-}"
    else
        cfg_dir="/etc/backhaul-xray"
        service_name="backhaul-xray-client"
        transport="wss"
        aggressive="true"
        default_port="${BACKHAUL_XRAY_PORT:-2096}"
        default_token="${BACKHAUL_XRAY_TOKEN:-}"
    fi

    read -r -p "Iran server IP [${IRAN_SERVER_IP:-}]: " iran_ip
    iran_ip="${iran_ip:-${IRAN_SERVER_IP:-}}"
    if [[ -z "${iran_ip}" || "${iran_ip}" == "<IRAN_SERVER_IP>" ]]; then
        log_err "Iran server IP is required."
        exit 1
    fi

    read -r -p "Iran tunnel port [${default_port}]: " tunnel_port
    tunnel_port="${tunnel_port:-${default_port}}"

    read -r -p "Shared secret token [${default_token}]: " token
    token="${token:-${default_token}}"
    if [[ -z "${token}" ]]; then
        log_err "Shared secret token is required (must match Iran server)."
        exit 1
    fi

    # Optional Multi-IP Source Routing
    local exec_pre_line=""
    read -r -p "Enable Multi-IP Source Routing (for multi-IP Foreign VPS)? [y/N]: " multi_ip
    if [[ "${multi_ip,,}" == "y" ]]; then
        local default_gw default_if
        default_gw="${FOREIGN_GATEWAY:-$(ip route show default | awk '/default/ {print $3; exit}')}"
        default_if="${FOREIGN_IFACE:-$(ip route show default | awk '/default/ {print $5; exit}')}"

        read -r -p "Source IPv4 on this Foreign server [${FOREIGN_SRC_IP:-}]: " src_ip
        src_ip="${src_ip:-${FOREIGN_SRC_IP:-}}"
        read -r -p "Default Gateway [${default_gw}]: " gw_ip
        gw_ip="${gw_ip:-${default_gw}}"
        read -r -p "Network Interface [${default_if}]: " net_if
        net_if="${net_if:-${default_if}}"

        if [[ -n "${src_ip}" && -n "${gw_ip}" && -n "${net_if}" ]]; then
            exec_pre_line="ExecStartPre=/sbin/ip route replace ${iran_ip}/32 via ${gw_ip} dev ${net_if} onlink src ${src_ip}"
            log_info "Configured Multi-IP source route: ${iran_ip}/32 via ${gw_ip} dev ${net_if} src ${src_ip}"
        fi
    fi

    mkdir -p "${cfg_dir}"

    if [[ "${transport}" == "wssmux" ]]; then
        cat <<EOF > "${cfg_dir}/client.toml"
[client]
remote_addr = "${iran_ip}:${tunnel_port}"
edge_ip = ""
transport = "wssmux"
token = "${token}"
connection_pool = 16
aggressive_pool = ${aggressive}
keepalive_period = 30
dial_timeout = 10
retry_interval = 2
nodelay = true
mux_version = 2
mux_framesize = 32768
mux_recievebuffer = 4194304
mux_streambuffer = 2000000
sniffer = false
web_port = 0
log_level = "info"
EOF
    else
        cat <<EOF > "${cfg_dir}/client.toml"
[client]
remote_addr = "${iran_ip}:${tunnel_port}"
edge_ip = ""
transport = "wss"
token = "${token}"
connection_pool = 16
aggressive_pool = ${aggressive}
keepalive_period = 30
dial_timeout = 10
retry_interval = 2
nodelay = true
sniffer = false
web_port = 0
log_level = "info"
EOF
    fi

    chmod 600 "${cfg_dir}/client.toml"

    cat <<EOF > "/etc/systemd/system/${service_name}.service"
[Unit]
Description=Backhaul Tunnel (${profile} / ${transport} - Foreign Client)
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
${exec_pre_line}
ExecStart=/usr/local/bin/backhaul -c ${cfg_dir}/client.toml
Restart=always
RestartSec=3
LimitNOFILE=1048576
OOMScoreAdjust=-500

[Install]
WantedBy=multi-user.target
EOF

    systemctl daemon-reload
    systemctl enable --now "${service_name}.service"

    echo ""
    log_ok "Backhaul Foreign Client (${service_name}) is running!"
    echo -e "  Config : ${cfg_dir}/client.toml"
    echo -e "  Target : ${iran_ip}:${tunnel_port}"
    echo -e "  Logs   : journalctl -u ${service_name} -f"
}

main() {
    require_root
    install_dependencies
    install_backhaul_binary

    echo ""
    echo -e "${CYAN}=== Backhaul v0.7.2 Tunnel Setup ===${NC}"
    echo "1) Iran Server    - Profile A (wssmux / SSH & 2000+ concurrent users)"
    echo "2) Foreign Client - Profile A (wssmux / SSH & 2000+ concurrent users)"
    echo "3) Iran Server    - Profile B (wss / V2Ray & X-UI high-speed outbound)"
    echo "4) Foreign Client - Profile B (wss / V2Ray & X-UI high-speed outbound)"
    echo ""
    read -r -p "Select role & profile [1-4]: " choice

    case "${choice}" in
        1) setup_iran_server "ssh" ;;
        2) setup_foreign_client "ssh" ;;
        3) setup_iran_server "xray" ;;
        4) setup_foreign_client "xray" ;;
        *) log_err "Invalid choice."; exit 1 ;;
    esac
}

main "$@"
