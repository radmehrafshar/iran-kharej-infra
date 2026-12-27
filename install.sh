#!/usr/bin/env bash
# ==============================================================================
# Iran <-> Foreign Infrastructure — 3X-UI Style One-Line Installer & CLI (`infra`)
#
# One-Line Install:
#   bash <(curl -Ls https://raw.githubusercontent.com/rdmhr/iran-kharej-infra/main/install.sh)
#
# Global CLI Commands (after installation):
#   infra              Open interactive management menu
#   infra status       Show status of all installed modules/services
#   infra update       Pull latest version from GitHub
#   infra uninstall    Uninstall specific module(s) or full toolkit
# ==============================================================================
set -euo pipefail

REPO_URL="${REPO_URL:-https://github.com/rdmhr/iran-kharej-infra.git}"
INSTALL_DIR="/opt/iran-kharej-infra"
CLI_BIN="/usr/local/bin/infra"

RED='\033[0;31m'
GREEN='\033[0;32m'
YELLOW='\033[1;33m'
CYAN='\033[0;36m'
BOLD='\033[1m'
NC='\033[0m'

require_root() {
    if [[ "${EUID}" -ne 0 ]]; then
        echo -e "${RED}[ERROR]${NC} Please run as root (sudo)." >&2
        exit 1
    fi
}

# Resolve repo directory: if invoked via `bash <(curl ...)`, bootstrap into /opt/iran-kharej-infra
resolve_workdir() {
    local self_path="${BASH_SOURCE[0]:-}"
    if [[ -n "${self_path}" && -f "${self_path}" ]]; then
        local dir
        dir="$(cd "$(dirname "$(readlink -f "${self_path}")")" && pwd)"
        if [[ -d "${dir}/tunnel" && -d "${dir}/game-dns" && -d "${dir}/gemini-router" ]]; then
            WORKDIR="${dir}"
            # Ensure global `infra` symlink points here
            ln -sf "${WORKDIR}/install.sh" "${CLI_BIN}" 2>/dev/null || true
            return 0
        fi
    fi

    # Bootstrapping from curl one-liner
    echo -e "${CYAN}[INFO]${NC} Bootstrapping iran-kharej-infra into ${INSTALL_DIR}..."
    if ! command -v git >/dev/null 2>&1; then
        if command -v apt-get >/dev/null 2>&1; then
            apt-get update -qq && DEBIAN_FRONTEND=noninteractive apt-get install -y -qq git curl >/dev/null
        fi
    fi

    if [[ -d "${INSTALL_DIR}/.git" ]]; then
        git -C "${INSTALL_DIR}" pull --ff-only origin main || true
    else
        rm -rf "${INSTALL_DIR}"
        git clone --depth 1 "${REPO_URL}" "${INSTALL_DIR}"
    fi

    chmod +x "${INSTALL_DIR}/install.sh" \
        "${INSTALL_DIR}/optimize/tune-server.sh" \
        "${INSTALL_DIR}/tunnel/setup-backhaul.sh" \
        "${INSTALL_DIR}/tunnel/setup-xray-outbound.sh" \
        "${INSTALL_DIR}/game-dns/setup-game-dns.sh" \
        "${INSTALL_DIR}/gemini-router/setup-gemini-router.sh"

    ln -sf "${INSTALL_DIR}/install.sh" "${CLI_BIN}"
    WORKDIR="${INSTALL_DIR}"
    echo -e "${GREEN}[OK]${NC} Installed! You can run '${BOLD}infra${NC}' from anywhere at any time."
}

update_repo() {
    echo -e "${CYAN}[INFO]${NC} Updating iran-kharej-infra from GitHub..."
    if [[ -d "${WORKDIR}/.git" ]]; then
        git -C "${WORKDIR}" pull --ff-only origin main
        chmod +x "${WORKDIR}/install.sh" "${WORKDIR}"/*/*.sh 2>/dev/null || true
        echo -e "${GREEN}[OK]${NC} Updated successfully."
    else
        echo -e "${YELLOW}[WARN]${NC} ${WORKDIR} is not a git repository."
    fi
}

check_status() {
    echo -e "\n${CYAN}${BOLD}================ Infrastructure Services Status ================${NC}"
    local services=(
        "backhaul-ssh-server"
        "backhaul-ssh-client"
        "backhaul-xray-server"
        "backhaul-xray-client"
        "xray-fast-8443"
        "game-dns-panel"
        "game-dns-peer-sync"
        "custom-dns"
        "custom-dns-xray"
        "custom-game-sniproxy"
        "gemini-sub-proxy"
        "gemini-sub-watchdog"
    )
    local found=0
    for svc in "${services[@]}"; do
        if systemctl list-unit-files "${svc}.service" --no-legend 2>/dev/null | grep -q "${svc}"; then
            found=1
            local state
            state="$(systemctl is-active "${svc}.service" 2>/dev/null || true)"
            if [[ "${state}" == "active" ]]; then
                printf "  %-26s : ${GREEN}● %s${NC}\n" "${svc}" "${state}"
            else
                printf "  %-26s : ${RED}● %s${NC}\n" "${svc}" "${state}"
            fi
        fi
    done
    if [[ "${found}" -eq 0 ]]; then
        echo -e "  ${YELLOW}No modules installed on this server yet.${NC}"
    fi
    echo -e "${CYAN}${BOLD}================================================================${NC}\n"
}

show_system_info() {
    local bbr conntrack_cur conntrack_max ram_used ram_tot
    bbr="$(sysctl -n net.ipv4.tcp_congestion_control 2>/dev/null || echo 'N/A')"
    conntrack_cur="$(cat /proc/sys/net/netfilter/nf_conntrack_count 2>/dev/null || echo '0')"
    conntrack_max="$(sysctl -n net.netfilter.nf_conntrack_max 2>/dev/null || echo 'N/A')"
    ram_used="$(free -m | awk '/^Mem:/ {print $3}')"
    ram_tot="$(free -m | awk '/^Mem:/ {print $2}')"
    echo -e "  ${BOLD}RAM:${NC} ${ram_used}MB / ${ram_tot}MB  |  ${BOLD}TCP:${NC} ${bbr}  |  ${BOLD}Conntrack:${NC} ${conntrack_cur}/${conntrack_max}"
}

uninstall_menu() {
    echo -e "\n${YELLOW}${BOLD}=== Uninstall Module ===${NC}"
    echo "  1) Uninstall Backhaul Tunnel Services"
    echo "  2) Uninstall Xray Fast Outbound (xray-fast-8443)"
    echo "  3) Uninstall Game-DNS (Panel / DNS / Peer-Sync / SNI Proxy)"
    echo "  4) Uninstall Gemini & Antigravity Smart Router"
    echo "  5) Remove Global 'infra' CLI & /opt/iran-kharej-infra"
    echo "  0) Back"
    read -r -p "Select option [0-5]: " u_choice

    case "${u_choice}" in
        1)
            for s in backhaul-ssh-server backhaul-ssh-client backhaul-xray-server backhaul-xray-client; do
                systemctl disable --now "${s}.service" 2>/dev/null || true
                rm -f "/etc/systemd/system/${s}.service"
            done
            rm -rf /etc/backhaul-ssh /etc/backhaul-xray
            systemctl daemon-reload
            echo -e "${GREEN}[OK]${NC} Backhaul services and configs removed."
            ;;
        2)
            systemctl disable --now xray-fast-8443.service 2>/dev/null || true
            rm -f /etc/systemd/system/xray-fast-8443.service
            rm -rf /etc/xray-fast
            systemctl daemon-reload
            echo -e "${GREEN}[OK]${NC} xray-fast-8443 removed."
            ;;
        3)
            for s in game-dns-panel game-dns-peer-sync custom-dns custom-dns-xray custom-game-sniproxy game-dns-ipset-restore; do
                systemctl disable --now "${s}.service" 2>/dev/null || true
                rm -f "/etc/systemd/system/${s}.service"
            done
            for proto in udp tcp; do
                iptables -D INPUT -p "${proto}" --dport 53 -j GAME_DNS_ACL 2>/dev/null || true
            done
            for port in 80 443 42127 42230; do
                iptables -D INPUT -p tcp --dport "${port}" -j GAME_DNS_ACL 2>/dev/null || true
            done
            iptables -F GAME_DNS_ACL 2>/dev/null || true
            iptables -X GAME_DNS_ACL 2>/dev/null || true
            ipset destroy game_dns_allow 2>/dev/null || true
            rm -rf /opt/game-dns /etc/game-dns
            systemctl daemon-reload
            echo -e "${GREEN}[OK]${NC} Game-DNS removed (SQLite DB preserved in /var/lib/game-dns)."
            ;;
        4)
            for s in gemini-sub-watchdog gemini-sub-proxy; do
                systemctl disable --now "${s}.service" 2>/dev/null || true
                rm -f "/etc/systemd/system/${s}.service"
            done
            iptables -t nat -D OUTPUT -p tcp -j GEMINI_SUB_ROUTE 2>/dev/null || true
            iptables -t nat -F GEMINI_SUB_ROUTE 2>/dev/null || true
            iptables -t nat -X GEMINI_SUB_ROUTE 2>/dev/null || true
            ipset destroy gemini_domains_v4 2>/dev/null || true
            ipset destroy gemini_domains_v6 2>/dev/null || true
            rm -rf /opt/gemini-router /etc/gemini-router /var/lib/gemini-router
            systemctl daemon-reload
            echo -e "${GREEN}[OK]${NC} Gemini Smart Router removed."
            ;;
        5)
            rm -f "${CLI_BIN}"
            rm -rf "${INSTALL_DIR}"
            echo -e "${GREEN}[OK]${NC} Removed ${CLI_BIN} and ${INSTALL_DIR}."
            exit 0
            ;;
        0) return 0 ;;
        *) echo -e "${RED}Invalid option.${NC}" ;;
    esac
}

show_menu() {
    echo ""
    echo -e "${CYAN}${BOLD}╔══════════════════════════════════════════════════════════════╗${NC}"
    echo -e "${CYAN}${BOLD}║         Iran <-> Foreign Infrastructure Manager (infra)      ║${NC}"
    echo -e "${CYAN}${BOLD}╚══════════════════════════════════════════════════════════════╝${NC}"
    show_system_info
    echo -e "${CYAN}────────────────────────────────────────────────────────────────${NC}"
    echo -e "  ${GREEN}1.${NC} [Module 1] Backhaul v0.7.2 Tunnel (wssmux / wss) + Stealth FW"
    echo -e "  ${GREEN}2.${NC} [Module 1] Xray Fast Outbound (127.0.0.1:8443) + X-UI Guide"
    echo -e "  ${GREEN}3.${NC} [Module 2] Game-DNS Panel, Custom DNS, SNI Proxy & Peer-Sync"
    echo -e "  ${GREEN}4.${NC} [Module 3] Gemini & Antigravity Smart Router (Foreign Server)"
    echo -e "  ${GREEN}5.${NC} [Module 4] Optimize Server (BBR, Conntrack, Swap, Journald)"
    echo -e "${CYAN}────────────────────────────────────────────────────────────────${NC}"
    echo -e "  ${YELLOW}6.${NC} Check Services Status"
    echo -e "  ${YELLOW}7.${NC} Update Toolkit from GitHub"
    echo -e "  ${RED}8.${NC} Uninstall a Module"
    echo -e "  ${BOLD}0.${NC} Exit"
    echo ""
}

main() {
    require_root
    resolve_workdir

    case "${1:-}" in
        status)    check_status; exit 0 ;;
        update)    update_repo; exit 0 ;;
        uninstall) uninstall_menu; exit 0 ;;
    esac

    if [[ ! -f "${WORKDIR}/.env" && -f "${WORKDIR}/.env.example" ]]; then
        echo -e "${YELLOW}[TIP]${NC} Copy ${WORKDIR}/.env.example to ${WORKDIR}/.env for preset defaults, or enter values interactively."
    fi

    while true; do
        show_menu
        read -r -p "Enter your choice [0-8]: " choice
        case "${choice}" in
            1) bash "${WORKDIR}/tunnel/setup-backhaul.sh" ;;
            2) bash "${WORKDIR}/tunnel/setup-xray-outbound.sh" ;;
            3) bash "${WORKDIR}/game-dns/setup-game-dns.sh" ;;
            4) bash "${WORKDIR}/gemini-router/setup-gemini-router.sh" ;;
            5) bash "${WORKDIR}/optimize/tune-server.sh" ;;
            6) check_status ;;
            7) update_repo ;;
            8) uninstall_menu ;;
            0) echo "Goodbye!"; exit 0 ;;
            *) echo -e "${RED}Invalid selection.${NC}" ;;
        esac
    done
}

main "$@"
