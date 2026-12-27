#!/usr/bin/env bash
# ==============================================================================
# Server Kernel, Network, Swap & Service Optimizer
# Designed for low-RAM (1GB+) Iran/Foreign relay servers handling 2000+ conns.
# ==============================================================================
set -euo pipefail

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
        log_err "This script must be run as root (sudo)."
        exit 1
    fi
}

detect_ram_mb() {
    awk '/MemTotal/ { printf "%.0f\n", $2 / 1024 }' /proc/meminfo
}

configure_sysctl() {
    local ram_mb conntrack_max conntrack_buckets
    ram_mb="$(detect_ram_mb)"

    if (( ram_mb >= 1800 )); then
        conntrack_max=262144
        conntrack_buckets=65536
    else
        conntrack_max=131072
        conntrack_buckets=32768
    fi

    log_info "Detected RAM: ${ram_mb} MB -> nf_conntrack_max=${conntrack_max}"

    # Ensure nf_conntrack & tcp_bbr modules are loaded
    modprobe nf_conntrack 2>/dev/null || true
    modprobe tcp_bbr 2>/dev/null || true

    cat <<'EOF' > /etc/modules-load.d/99-infra-tuning.conf
nf_conntrack
tcp_bbr
EOF

    cat <<EOF > /etc/sysctl.d/99-iran-kharej-infra.conf
# ==============================================================================
# Iran <-> Foreign Infra Kernel & TCP Optimization
# ==============================================================================

# Congestion Control (BBR + FQ)
net.core.default_qdisc = fq
net.ipv4.tcp_congestion_control = bbr

# Connection Tracking (Conntrack)
net.netfilter.nf_conntrack_max = ${conntrack_max}
net.netfilter.nf_conntrack_buckets = ${conntrack_buckets}
net.netfilter.nf_conntrack_tcp_timeout_time_wait = 15
net.netfilter.nf_conntrack_tcp_timeout_close_wait = 15
net.netfilter.nf_conntrack_tcp_timeout_established = 1800
net.netfilter.nf_conntrack_tcp_timeout_fin_wait = 30

# Socket & Backlog Limits
net.core.somaxconn = 65535
net.core.netdev_max_backlog = 32768
net.ipv4.tcp_max_syn_backlog = 32768
net.ipv4.ip_local_port_range = 10240 65535

# TCP Fast & Reuse Tuning
net.ipv4.tcp_tw_reuse = 1
net.ipv4.tcp_fin_timeout = 15
net.ipv4.tcp_fastopen = 3
net.ipv4.tcp_slow_start_after_idle = 0
net.ipv4.tcp_mtu_probing = 1
net.ipv4.tcp_keepalive_time = 300
net.ipv4.tcp_keepalive_intvl = 30
net.ipv4.tcp_keepalive_probes = 5

# TCP Buffers (Safe for 1GB+ RAM, prevents OOM under 2000+ concurrent sockets)
net.core.rmem_max = 8388608
net.core.wmem_max = 8388608
net.core.rmem_default = 262144
net.core.wmem_default = 262144
net.ipv4.tcp_rmem = 4096 65536 4194304
net.ipv4.tcp_wmem = 4096 65536 4194304

# Memory & File Descriptors
vm.swappiness = 10
fs.file-max = 1048576
EOF

    sysctl --system >/dev/null 2>&1 || sysctl -p /etc/sysctl.d/99-iran-kharej-infra.conf || true

    # Apply file descriptor limits
    cat <<'EOF' > /etc/security/limits.d/99-iran-kharej-infra.conf
* soft nofile 1048576
* hard nofile 1048576
root soft nofile 1048576
root hard nofile 1048576
EOF

    log_ok "Kernel sysctl parameters (BBR, conntrack, TCP buffers) applied."
}

configure_swap() {
    if swapon --show | grep -q '^/'; then
        log_ok "Swap is already active:"
        swapon --show
        return 0
    fi

    log_info "No active swap detected. Creating 1GB /swapfile..."
    if command -v fallocate >/dev/null 2>&1; then
        fallocate -l 1G /swapfile || dd if=/dev/zero of=/swapfile bs=1M count=1024 status=progress
    else
        dd if=/dev/zero of=/swapfile bs=1M count=1024 status=progress
    fi

    chmod 600 /swapfile
    mkswap /swapfile >/dev/null
    swapon /swapfile

    if ! grep -q '^/swapfile ' /etc/fstab; then
        echo '/swapfile none swap sw 0 0' >> /etc/fstab
    fi

    sysctl -w vm.swappiness=10 >/dev/null
    log_ok "1GB Swapfile created and enabled (vm.swappiness=10)."
}

configure_journald() {
    log_info "Limiting systemd-journald memory and disk usage..."
    mkdir -p /etc/systemd/journald.conf.d
    cat <<'EOF' > /etc/systemd/journald.conf.d/99-size-limit.conf
[Journal]
RuntimeMaxUse=20M
SystemMaxUse=40M
MaxRetentionSec=7day
EOF
    systemctl restart systemd-journald
    journalctl --vacuum-size=40M >/dev/null 2>&1 || true
    log_ok "systemd-journald capped at RuntimeMaxUse=20M, SystemMaxUse=40M."
}

audit_unused_services() {
    log_info "Auditing unused heavy services..."

    # 1. Check unregistered warp-svc
    if systemctl is-active --quiet warp-svc 2>/dev/null; then
        if command -v warp-cli >/dev/null 2>&1; then
            if ! warp-cli --accept-tos status 2>/dev/null | grep -qiE 'Connected|Connecting'; then
                log_warn "warp-svc is running but not connected/registered."
                if [[ "${AUTO_DISABLE_UNUSED:-0}" == "1" ]]; then
                    systemctl disable --now warp-svc
                    log_ok "Disabled unused warp-svc."
                else
                    read -r -p "Disable unused warp-svc to save RAM? [y/N]: " ans || ans="n"
                    if [[ "${ans,,}" == "y" ]]; then
                        systemctl disable --now warp-svc
                        log_ok "Disabled warp-svc."
                    fi
                fi
            fi
        fi
    fi

    # 2. Check Docker with 0 running containers
    if systemctl is-active --quiet docker 2>/dev/null; then
        local running_containers=0
        if command -v docker >/dev/null 2>&1; then
            running_containers="$(docker ps -q 2>/dev/null | wc -l | tr -d ' ')"
        fi
        if [[ "${running_containers}" == "0" ]]; then
            log_warn "docker.service is active with 0 running containers."
            if [[ "${AUTO_DISABLE_UNUSED:-0}" == "1" ]]; then
                systemctl disable --now docker docker.socket containerd 2>/dev/null || true
                log_ok "Disabled unused docker/containerd."
            else
                read -r -p "Disable unused docker/containerd to save RAM? [y/N]: " ans || ans="n"
                if [[ "${ans,,}" == "y" ]]; then
                    systemctl disable --now docker docker.socket containerd 2>/dev/null || true
                    log_ok "Disabled docker/containerd."
                fi
            fi
        fi
    fi

    # 3. Check snapd (common RAM consumer on Ubuntu VPS)
    if systemctl is-active --quiet snapd 2>/dev/null; then
        log_warn "snapd is running. If unused, consider: systemctl disable --now snapd snapd.socket"
    fi

    log_ok "Service audit completed."
}

print_summary() {
    echo ""
    echo -e "${GREEN}=== Optimization Verification ===${NC}"
    echo "Congestion Control : $(sysctl -n net.ipv4.tcp_congestion_control 2>/dev/null || echo unknown)"
    echo "Default Qdisc      : $(sysctl -n net.core.default_qdisc 2>/dev/null || echo unknown)"
    echo "Conntrack Max      : $(sysctl -n net.netfilter.nf_conntrack_max 2>/dev/null || echo N/A)"
    echo "Somaxconn          : $(sysctl -n net.core.somaxconn 2>/dev/null || echo N/A)"
    echo "Swap Status        : $(free -h | awk '/^Swap:/ {print $2 " total, " $3 " used"}')"
}

main() {
    require_root
    configure_sysctl
    configure_swap
    configure_journald
    audit_unused_services
    print_summary
}

main "$@"
