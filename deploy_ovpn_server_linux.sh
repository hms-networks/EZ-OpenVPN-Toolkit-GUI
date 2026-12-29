#!/bin/bash
set -euo pipefail

###############################################################################
# OpenVPN Server Deployment Script
# Firewall-aware / Multi-distro / Multi-interface aware
# Refactored + CRLF-safe
###############################################################################

###############################################################################
# Ensure system is using systemd
###############################################################################
if [ ! -d /etc/systemd/system ]; then
    echo "This script is only for systemd systems" >&2
    exit 2
fi

###############################################################################
# Ensure script is run as root
###############################################################################
if [ "$(id -u)" != "0" ]; then
    echo "This script must be run as root" >&2
    exit 1
fi

###############################################################################
# Logging helpers
###############################################################################
log() {
    echo "[INFO] $*"
}

warn() {
    echo "[WARN] $*" >&2
}

die() {
    echo "[ERROR] $*" >&2
    exit 1
}

###############################################################################
# Ensure required commands are available
###############################################################################
for cmd in awk grep sed date ip systemctl tr; do
    if ! command -v "$cmd" >/dev/null 2>&1; then
        die "Required command missing: $cmd"
    fi
done

###############################################################################
# CRLF cleanup helper
###############################################################################
sanitize_file() {

    local file="$1"

    if [ -f "$file" ]; then
        sed -i 's/\r$//' "$file"
    fi
}

###############################################################################
# Sanitize important files
###############################################################################
sanitize_file "$0"

###############################################################################
# Detect distro and package manager
###############################################################################
if grep -Ei 'debian|ubuntu' /etc/os-release >/dev/null; then

    PKG_MGR="apt"

elif grep -Ei 'fedora|rhel|centos|rocky|alma' /etc/os-release >/dev/null; then

    if command -v dnf >/dev/null 2>&1; then
        PKG_MGR="dnf"

    elif command -v yum >/dev/null 2>&1; then
        PKG_MGR="yum"

    else
        die "Could not determine package manager."
    fi

    ###########################################################################
    # SELinux handling
    ###########################################################################
    # SELinux is left enforcing by default. Files are relabeled and a custom
    # port is labeled after deployment (see "SELinux labeling" below).
    # Set OVPN_SELINUX_PERMISSIVE=1 to force the old behavior (permanently
    # permissive) if you cannot get OpenVPN working under enforcing mode.
    if command -v getenforce >/dev/null 2>&1 && \
       [ "${OVPN_SELINUX_PERMISSIVE:-0}" = "1" ]; then

        warn "OVPN_SELINUX_PERMISSIVE=1: setting SELinux to permissive permanently."

        sed -i 's/^SELINUX=.*/SELINUX=permissive/' \
            /etc/selinux/config || true

        setenforce 0 || true
    fi

else
    die "Unsupported distribution."
fi

###############################################################################
# Install OpenVPN if missing
###############################################################################
if ! command -v openvpn >/dev/null 2>&1; then

    log "Installing OpenVPN..."

    if [ "$PKG_MGR" = "apt" ]; then

        apt update
        apt install -y openvpn

    else

        $PKG_MGR install -y openvpn
    fi
fi

###############################################################################
# Locate server.conf
###############################################################################
if [ -f "./server/server.conf" ]; then

    SERVER_CONF="./server/server.conf"

elif [ -f "/etc/openvpn/server/server.conf" ]; then

    SERVER_CONF="/etc/openvpn/server/server.conf"

else
    die "Could not locate server.conf"
fi

###############################################################################
# Sanitize server.conf
###############################################################################
sanitize_file "$SERVER_CONF"

log "Using server.conf: $SERVER_CONF"

###############################################################################
# Helper to safely parse config values
###############################################################################
get_conf_value() {

    local pattern="$1"

    awk "$pattern" "$SERVER_CONF" | \
        tr -d '\r' | \
        xargs | \
        head -n1
}

###############################################################################
# Parse OpenVPN settings
###############################################################################
OVPN_PORT=$(get_conf_value '/^port / {print $2}')
OVPN_PROTO=$(get_conf_value '/^proto / {print $2}')

OVPN_PORT="${OVPN_PORT:-1194}"
OVPN_PROTO="${OVPN_PROTO:-udp}"

# Management interface port (empty when the config has no management line)
MGMT_PORT=$(get_conf_value '/^management / {print $3}')

###############################################################################
# Validate protocol
###############################################################################
case "$OVPN_PROTO" in
    udp|tcp)
        ;;
    *)
        die "Invalid OpenVPN protocol detected: '$OVPN_PROTO'"
        ;;
esac

###############################################################################
# Parse OpenVPN VPN subnet
###############################################################################
OVPN_NETWORK=$(get_conf_value '/^server / {print $2}')
OVPN_NETMASK=$(get_conf_value '/^server / {print $3}')

OVPN_NETWORK="${OVPN_NETWORK:-10.0.0.0}"
OVPN_NETMASK="${OVPN_NETMASK:-255.255.255.0}"

###############################################################################
# Convert subnet mask to CIDR
###############################################################################
mask2cidr() {

    local mask=$1
    local IFS=.
    local cidr=0

    for x in $mask; do

        case $x in
            255) ((cidr+=8)) ;;
            254) ((cidr+=7)) ;;
            252) ((cidr+=6)) ;;
            248) ((cidr+=5)) ;;
            240) ((cidr+=4)) ;;
            224) ((cidr+=3)) ;;
            192) ((cidr+=2)) ;;
            128) ((cidr+=1)) ;;
            0) ;;
            *) die "Invalid netmask: $mask" ;;
        esac
    done

    echo "$cidr"
}

OVPN_CIDR=$(mask2cidr "$OVPN_NETMASK")

log "Detected OpenVPN port: $OVPN_PORT/$OVPN_PROTO"
log "Detected VPN subnet: $OVPN_NETWORK/$OVPN_CIDR"

###############################################################################
# Parse server LAN subnet
###############################################################################
LAN_NETWORK=""
LAN_MASK=""

if grep -q "server_local_private_subnet" "$SERVER_CONF"; then

    LAN_NETWORK=$(awk \
        '/server_local_private_subnet/ && $1=="route" {print $2}' \
        "$SERVER_CONF" | tr -d '\r' | head -n1)

    LAN_MASK=$(awk \
        '/server_local_private_subnet/ && $1=="route" {print $3}' \
        "$SERVER_CONF" | tr -d '\r' | head -n1)

    log "Detected LAN subnet: $LAN_NETWORK $LAN_MASK"

else
    warn "No server_local_private_subnet route found."
fi

###############################################################################
# Detect active firewall backend
###############################################################################
FIREWALL="none"

if command -v firewall-cmd >/dev/null 2>&1 && \
   systemctl is-active --quiet firewalld; then

    FIREWALL="firewalld"

elif command -v ufw >/dev/null 2>&1 && \
     ufw status 2>/dev/null | grep -qi "Status: active"; then

    FIREWALL="ufw"

elif command -v nft >/dev/null 2>&1 && \
     [ "$(nft list ruleset 2>/dev/null | wc -l)" -gt 0 ]; then

    FIREWALL="nftables"

elif command -v iptables >/dev/null 2>&1; then

    FIREWALL="iptables"
fi

log "Detected firewall backend: $FIREWALL"

###############################################################################
# Detect WAN interface
###############################################################################
WAN_IF=$(ip route show default | awk '/default/ {print $5}' | head -n1)

if [ -z "$WAN_IF" ]; then
    die "Could not determine WAN interface."
fi

log "Detected WAN interface: $WAN_IF"

###############################################################################
# Helper: IP to integer
###############################################################################
ip_to_int() {

    local a b c d

    IFS=. read -r a b c d <<< "$1"

    echo $(( (a << 24) + (b << 16) + (c << 8) + d ))
}

###############################################################################
# Helper: Check if IP belongs to subnet
###############################################################################
ip_in_subnet() {

    local ip="$1"
    local network="$2"
    local mask="$3"

    local ip_int
    local net_int
    local mask_int

    ip_int=$(ip_to_int "$ip")
    net_int=$(ip_to_int "$network")
    mask_int=$(ip_to_int "$mask")

    [ $((ip_int & mask_int)) -eq $((net_int & mask_int)) ]
}

###############################################################################
# Detect LAN interface
###############################################################################
LAN_IF=""

if [ -n "$LAN_NETWORK" ] && [ -n "$LAN_MASK" ]; then

    for iface in $(ip -o -4 addr show | awk '{print $2}' | sort -u); do

        [ "$iface" = "lo" ] && continue
        [ "$iface" = "$WAN_IF" ] && continue

        iface_ip=$(ip -o -4 addr show "$iface" | \
            awk '{print $4}' | cut -d/ -f1 | head -n1)

        if [ -n "$iface_ip" ]; then

            if ip_in_subnet "$iface_ip" "$LAN_NETWORK" "$LAN_MASK"; then

                LAN_IF="$iface"
                break
            fi
        fi
    done
fi

if [ -n "$LAN_IF" ]; then
    log "Detected LAN interface: $LAN_IF"
else
    warn "No separate LAN interface detected."
fi

###############################################################################
# Configure firewall
###############################################################################
case "$FIREWALL" in

###############################################################################
# FIREWALLD
###############################################################################
firewalld)

    log "Configuring firewalld..."

    # Use the zone the WAN interface is already in. Moving it to another zone
    # fails on NetworkManager-managed interfaces and would leave the port rule
    # in a zone that is not applied to the interface.
    WAN_ZONE=$(firewall-cmd --get-zone-of-interface="$WAN_IF" 2>/dev/null || true)

    case "$WAN_ZONE" in
        ""|*"no zone"*)
            WAN_ZONE=$(firewall-cmd --get-default-zone)
            ;;
    esac

    log "Using firewalld zone '$WAN_ZONE' for $WAN_IF"

    firewall-cmd --permanent --zone="$WAN_ZONE" \
        --add-port="${OVPN_PORT}/${OVPN_PROTO}"

    firewall-cmd --permanent --zone="$WAN_ZONE" \
        --add-masquerade

    if [ -n "$LAN_IF" ]; then

        firewall-cmd --permanent --zone=internal \
            --add-interface="$LAN_IF" || true
    fi

    firewall-cmd --permanent --zone=internal \
        --add-interface=tun0 || true

    firewall-cmd --reload
    ;;

###############################################################################
# UFW
###############################################################################
ufw)

    log "Configuring UFW..."

    ufw allow in on "$WAN_IF" \
        to any port "$OVPN_PORT" proto "$OVPN_PROTO"

    ;;

###############################################################################
# NFTABLES
###############################################################################
nftables)

    log "Configuring nftables..."

    nft list table inet ovpn_fw >/dev/null 2>&1 || \
        nft add table inet ovpn_fw

    nft list chain inet ovpn_fw input >/dev/null 2>&1 || \
        nft add chain inet ovpn_fw input \
        '{ type filter hook input priority 0; policy accept; }'

    nft add rule inet ovpn_fw input \
        iifname "$WAN_IF" \
        "$OVPN_PROTO" dport "$OVPN_PORT" accept \
        2>/dev/null || true

    ;;

###############################################################################
# IPTABLES
###############################################################################
iptables)

    log "Configuring iptables..."

    iptables -C INPUT \
        -p "$OVPN_PROTO" \
        --dport "$OVPN_PORT" \
        -j ACCEPT 2>/dev/null || \
    iptables -I INPUT 1 \
        -p "$OVPN_PROTO" \
        --dport "$OVPN_PORT" \
        -j ACCEPT

    iptables -C FORWARD \
        -i tun0 \
        -m state --state NEW,RELATED,ESTABLISHED \
        -j ACCEPT 2>/dev/null || \
    iptables -I FORWARD 1 \
        -i tun0 \
        -m state --state NEW,RELATED,ESTABLISHED \
        -j ACCEPT

    iptables -C FORWARD \
        -o tun0 \
        -m state --state RELATED,ESTABLISHED \
        -j ACCEPT 2>/dev/null || \
    iptables -I FORWARD 1 \
        -o tun0 \
        -m state --state RELATED,ESTABLISHED \
        -j ACCEPT

    iptables -t nat -C POSTROUTING \
        -s "${OVPN_NETWORK}/${OVPN_CIDR}" \
        -o "$WAN_IF" \
        -j MASQUERADE 2>/dev/null || \
    iptables -t nat -I POSTROUTING 1 \
        -s "${OVPN_NETWORK}/${OVPN_CIDR}" \
        -o "$WAN_IF" \
        -j MASQUERADE
    ;;

###############################################################################
# NO FIREWALL
###############################################################################
none)

    warn "No firewall backend detected."
    ;;

esac

###############################################################################
# Persist iptables rules
###############################################################################
if [ "$FIREWALL" = "iptables" ]; then

    if [ "$PKG_MGR" = "dnf" ] || [ "$PKG_MGR" = "yum" ]; then

        if ! rpm -q iptables-services >/dev/null 2>&1; then
            $PKG_MGR install -y iptables-services
        fi

        service iptables save || true
        systemctl enable iptables || true

    elif [ "$PKG_MGR" = "apt" ]; then

        export DEBIAN_FRONTEND=noninteractive

        apt install -y iptables-persistent || true
        netfilter-persistent save || true
    fi
fi

###############################################################################
# Ensure OpenVPN directory exists
###############################################################################
mkdir -p /etc/openvpn/server

###############################################################################
# Backup existing config
###############################################################################
BACKUP_DIR="/etc/openvpn/server/backup_$(date +%F_%H-%M-%S)"

mkdir -p "$BACKUP_DIR"

for i in ccd ipp.txt server.conf openvpn.log openvpn-status.log; do

    if [ -e /etc/openvpn/server/$i ]; then
        mv /etc/openvpn/server/$i "$BACKUP_DIR"
    fi
done

###############################################################################
# Deploy OpenVPN files
###############################################################################
log "Deploying OpenVPN configuration..."

cp -r ./server/* /etc/openvpn/server/

# The management interface has no password, so it must only listen locally.
# Packages generated by older versions used 0.0.0.0; fix the deployed copy.
if grep -q '^management 0\.0\.0\.0 ' /etc/openvpn/server/server.conf; then
    warn "management was bound to 0.0.0.0; changing the deployed copy to 127.0.0.1."
    sed -i 's/^management 0\.0\.0\.0 /management 127.0.0.1 /' /etc/openvpn/server/server.conf
fi

###############################################################################
# Ensure CCD directory exists
###############################################################################
mkdir -p /etc/openvpn/server/ccd

###############################################################################
# Ensure runtime files exist
###############################################################################
touch /etc/openvpn/server/ipp.txt
touch /etc/openvpn/server/openvpn.log
touch /etc/openvpn/server/openvpn-status.log

###############################################################################
# SELinux labeling (only when SELinux is enforcing)
###############################################################################
if command -v getenforce >/dev/null 2>&1 && \
   [ "$(getenforce 2>/dev/null)" != "Disabled" ]; then

    log "SELinux is active; relabeling OpenVPN files..."

    # OpenVPN's SELinux domain may not write to files under /etc/openvpn.
    # Point the files it writes at locations the default policy already
    # labels for it (only the deployed copy of server.conf is changed):
    #   /var/log/openvpn.log         openvpn_var_log_t
    #   /var/log/openvpn-status.log  openvpn_status_t
    #   /var/lib/openvpn/ipp.txt     openvpn_var_lib_t
    mkdir -p /var/lib/openvpn
    touch /var/log/openvpn.log /var/log/openvpn-status.log /var/lib/openvpn/ipp.txt

    sed -i \
        -e 's|^log-append .*|log-append /var/log/openvpn.log|' \
        -e 's|^status .*|status /var/log/openvpn-status.log|' \
        -e 's|^ifconfig-pool-persist .*|ifconfig-pool-persist /var/lib/openvpn/ipp.txt|' \
        /etc/openvpn/server/server.conf

    if command -v restorecon >/dev/null 2>&1; then
        restorecon -R /etc/openvpn || warn "restorecon failed."
        restorecon /var/log/openvpn.log /var/log/openvpn-status.log \
            /var/lib/openvpn /var/lib/openvpn/ipp.txt || \
            warn "restorecon failed for log/state files."
    fi

    # OpenVPN's SELinux domain may only bind ports labeled openvpn_port_t.
    # 1194 is labeled by default; a custom listening port and the management
    # port (TCP) need a label.
    NEED_PORT_LABELS=0
    if [ "$OVPN_PORT" != "1194" ] || [ -n "$MGMT_PORT" ]; then
        NEED_PORT_LABELS=1
    fi

    if [ "$NEED_PORT_LABELS" = "1" ]; then

        if ! command -v semanage >/dev/null 2>&1; then
            log "Installing semanage (policycoreutils-python-utils)..."
            $PKG_MGR install -y policycoreutils-python-utils || \
                warn "Could not install semanage."
        fi

        label_port() {
            local proto="$1" port="$2"
            semanage port -a -t openvpn_port_t -p "$proto" "$port" 2>/dev/null || \
                semanage port -m -t openvpn_port_t -p "$proto" "$port" || \
                warn "Could not label port $port/$proto for SELinux."
        }

        if command -v semanage >/dev/null 2>&1; then
            if [ "$OVPN_PORT" != "1194" ]; then
                label_port "$OVPN_PROTO" "$OVPN_PORT"
            fi
            if [ -n "$MGMT_PORT" ]; then
                label_port tcp "$MGMT_PORT"
            fi
        fi
    fi
fi

###############################################################################
# Enable IPv4 forwarding
###############################################################################
log "Enabling IPv4 forwarding..."

sysctl -w net.ipv4.ip_forward=1

if [ "$(cat /proc/sys/net/ipv4/ip_forward)" != "1" ]; then
    die "IPv4 forwarding failed to enable."
fi

if ! grep -q "^net.ipv4.ip_forward=1" /etc/sysctl.conf; then
    echo "net.ipv4.ip_forward=1" >> /etc/sysctl.conf
fi

###############################################################################
# Stop existing service
###############################################################################
if systemctl is-active --quiet openvpn-server@server.service; then

    log "Stopping existing OpenVPN service..."

    systemctl stop openvpn-server@server.service
fi

###############################################################################
# Enable OpenVPN service
###############################################################################
systemctl enable openvpn-server@server.service

###############################################################################
# Start OpenVPN
###############################################################################
log "Starting OpenVPN..."

# Do not let a failed restart abort the script (set -e): the verification
# below prints the journal and SELinux hints.
systemctl restart openvpn-server@server.service || \
    warn "systemctl restart reported a failure."

sleep 3

###############################################################################
# Verify service
###############################################################################
if systemctl is-active --quiet openvpn-server@server.service; then

    log "OpenVPN started successfully."

else

    journalctl -u openvpn-server@server.service \
        -n 50 \
        --no-pager

    if command -v getenforce >/dev/null 2>&1 && \
       [ "$(getenforce 2>/dev/null)" = "Enforcing" ]; then
        if command -v ausearch >/dev/null 2>&1; then
            echo "---- Recent SELinux denials ----" >&2
            ausearch -m avc -ts recent 2>&1 | tail -n 20 >&2 || true
        fi
        warn "SELinux is enforcing. Check denials with: ausearch -m avc -ts recent"
        warn "To fall back to the old behavior, re-run with OVPN_SELINUX_PERMISSIVE=1"
    fi

    die "OpenVPN failed to start."
fi

###############################################################################
# Final summary
###############################################################################
echo
echo "=================================================="
echo " OpenVPN Deployment Summary"
echo "=================================================="
echo " Firewall Backend : $FIREWALL"
echo " WAN Interface    : $WAN_IF"
echo " LAN Interface    : ${LAN_IF:-none}"
if [ "$FIREWALL" = "firewalld" ]; then
    echo " Firewalld Zone   : ${WAN_ZONE:-unknown}"
fi
echo " OpenVPN Port     : $OVPN_PORT/$OVPN_PROTO"
echo " VPN Subnet       : ${OVPN_NETWORK}/${OVPN_CIDR}"
echo " Management Port  : 127.0.0.1:7505 (local only)"
echo "=================================================="
echo