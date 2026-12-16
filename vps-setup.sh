#!/usr/bin/env bash
#
# vps-setup.sh - one-shot WireGuard full-tunnel server for a Linux VPS.
#
# Run this ON THE VPS as root (Debian/Ubuntu, RHEL/Fedora, or Alpine):
#
#   sudo bash vps-setup.sh
#
# It will:
#   1. install WireGuard if needed
#   2. enable IP forwarding
#   3. write /etc/wireguard/wg0.conf with a single client peer
#   4. set up NAT (masquerade) so ALL client traffic exits via this VPS
#   5. start the tunnel immediately (and on boot)
#   6. write a ready-to-use client config (full tunnel: 0.0.0.0/0)
#
# Copy the generated client .conf to your Windows box, then:
#
#   python wg0.py up client1.conf
#
# All traffic then goes through the VPS.
#
# Optional environment overrides (put before the command):
#   WG_PORT=51820  WG_SERVER_IP=10.66.66.1  WG_CLIENT_OCTET=2
#   WG_DNS="1.1.1.1, 1.0.0.1"  CLIENT_NAME=client1
#   PUBLIC_IP=<vps public ip>  PUBLIC_IFACE=eth0  ALLOW_IPV6=auto|yes|no
#   OUT_FILE=/root/client1.conf
#
# Add extra clients to an existing setup:
#   sudo bash vps-setup.sh --add-client phone
#
# Show each configured client's latest handshake and traffic counters:
#   sudo bash vps-setup.sh --status
#
set -euo pipefail

# --------------------------------------------------------------------------
# Configuration (override via environment)
# --------------------------------------------------------------------------
WG_IF="${WG_IF:-wg0}"
WG_PORT="${WG_PORT:-51820}"
WG_SERVER_IP="${WG_SERVER_IP:-10.66.66.1}"
WG_CLIENT_OCTET="${WG_CLIENT_OCTET:-2}"
WG_CIDR="${WG_CIDR:-24}"
WG_MTU="${WG_MTU:-1420}"
WG_DNS="${WG_DNS:-1.1.1.1, 1.0.0.1}"
WG_SERVER_IP6="${WG_SERVER_IP6:-fd42:42:42::1}"
WG_CIDR6="${WG_CIDR6:-64}"
ALLOW_IPV6="${ALLOW_IPV6:-auto}"     # auto | yes | no
CLIENT_NAME="${CLIENT_NAME:-client1}"
PUBLIC_IP="${PUBLIC_IP:-}"
PUBLIC_IFACE="${PUBLIC_IFACE:-}"

CONF="${WG_CONF:-/etc/wireguard/${WG_IF}.conf}"
ADD_CLIENT=""
SHOW_STATUS=0
FORCE=0

# --------------------------------------------------------------------------
# Helpers
# --------------------------------------------------------------------------
log()  { printf '==> %s\n' "$*"; }
warn() { printf 'WARNING: %s\n' "$*" >&2; }
die()  { printf 'ERROR: %s\n' "$*" >&2; exit 1; }

usage() {
    sed -n '2,45p' "$0" | sed 's/^# \{0,1\}//'
}

need_root() { [ "$(id -u)" -eq 0 ] || die "run as root (sudo)"; }

detect_pm() {
    if command -v apt-get >/dev/null 2>&1; then echo apt
    elif command -v dnf >/dev/null 2>&1; then echo dnf
    elif command -v yum >/dev/null 2>&1; then echo yum
    elif command -v apk >/dev/null 2>&1; then echo apk
    else echo unknown; fi
}

install_wireguard() {
    if command -v wg >/dev/null 2>&1 && command -v wg-quick >/dev/null 2>&1; then
        log "WireGuard already installed"
    else
        local pm; pm="$(detect_pm)"
        log "Installing WireGuard ($pm)"
        case "$pm" in
            apt) DEBIAN_FRONTEND=noninteractive apt-get update -y
                 DEBIAN_FRONTEND=noninteractive apt-get install -y wireguard wireguard-tools iptables curl ;;
            dnf) dnf install -y wireguard-tools iptables curl ;;
            yum) yum install -y wireguard-tools iptables curl ;;
            apk) apk add --no-cache wireguard-tools iptables curl ;;
            *) die "unsupported package manager; install wireguard-tools + iptables manually" ;;
        esac
    fi
    command -v wg >/dev/null 2>&1 || die "wg not found after install"

    if ! command -v qrencode >/dev/null 2>&1; then
        local pm; pm="$(detect_pm)"
        log "Installing qrencode for phone QR codes"
        case "$pm" in
            apt) DEBIAN_FRONTEND=noninteractive apt-get install -y qrencode \
                     || warn "could not install qrencode; manual import remains available" ;;
            dnf) dnf install -y qrencode \
                     || warn "could not install qrencode; manual import remains available" ;;
            yum) yum install -y qrencode \
                     || warn "could not install qrencode; manual import remains available" ;;
            apk) apk add --no-cache qrencode \
                     || warn "could not install qrencode; manual import remains available" ;;
            *) warn "qrencode unavailable; phone configs can still be imported manually" ;;
        esac
        command -v qrencode >/dev/null 2>&1 \
            || warn "qrencode unavailable; phone configs can still be imported manually"
    fi
}

detect_iface() {
    if [ -n "$PUBLIC_IFACE" ]; then echo "$PUBLIC_IFACE"; return; fi
    ip -4 route show default 2>/dev/null \
        | awk '/default/ {for (i=1;i<=NF;i++) if ($i=="dev") {print $(i+1); exit}}'
}

detect_public_ip() {
    local url ip
    for url in "https://api.ipify.org" "https://ifconfig.me/ip" "https://icanhazip.com"; do
        ip="$(curl -4 -fsS --max-time 6 "$url" 2>/dev/null | tr -d '[:space:]' || true)"
        case "$ip" in
            *[!0-9.]*|"") : ;;
            *) echo "$ip"; return ;;
        esac
    done
    ip="$(ip -4 route get 1.1.1.1 2>/dev/null \
        | awk '{for (i=1;i<=NF;i++) if ($i=="src") {print $(i+1); exit}}')"
    [ -n "$ip" ] || die "could not determine public IP; pass PUBLIC_IP=x.x.x.x"
    echo "$ip"
}

is_ipv4_address() {
    local octets octet
    IFS='.' read -r -a octets <<< "$1"
    [ "${#octets[@]}" -eq 4 ] || return 1
    for octet in "${octets[@]}"; do
        [[ "$octet" =~ ^[0-9]{1,3}$ ]] || return 1
        ((10#$octet <= 255)) || return 1
    done
}

resolve_public_ip() {
    if [ -z "$PUBLIC_IP" ] && [ -t 0 ]; then
        local entered
        read -r -p "VPS public IPv4 address (blank to auto-detect): " entered
        [ -z "$entered" ] || PUBLIC_IP="$entered"
    fi
    if [ -z "$PUBLIC_IP" ]; then
        PUBLIC_IP="$(detect_public_ip)" || die "could not determine public IP; enter PUBLIC_IP=x.x.x.x"
    fi
    is_ipv4_address "$PUBLIC_IP" || die "PUBLIC_IP must be a valid IPv4 address, got: $PUBLIC_IP"
}

# Prints 1 if this host has working global IPv6, else 0.
detect_ipv6() {
    case "$ALLOW_IPV6" in
        yes) echo 1; return ;;
        no)  echo 0; return ;;
    esac
    if ip -6 route show default 2>/dev/null | grep -q default \
       && ip -6 addr show scope global dev "$IFACE" 2>/dev/null | grep -q 'inet6'; then
        echo 1
    else
        echo 0
    fi
}

enable_forwarding() {
    local v6="$1"
    log "Enabling IP forwarding"
    mkdir -p /etc/sysctl.d
    {
        echo "net.ipv4.ip_forward=1"
        [ "$v6" = "1" ] && echo "net.ipv6.conf.all.forwarding=1"
    } > /etc/sysctl.d/99-wireguard.conf
    sysctl --system >/dev/null 2>&1 || true
}

open_firewall() {
    if command -v ufw >/dev/null 2>&1 && ufw status 2>/dev/null | grep -qi '^Status: active'; then
        log "Opening UDP ${WG_PORT} in ufw"
        ufw allow "${WG_PORT}/udp" >/dev/null
    fi
    if command -v firewall-cmd >/dev/null 2>&1 && systemctl is-active --quiet firewalld 2>/dev/null; then
        log "Opening UDP ${WG_PORT} in firewalld"
        firewall-cmd --permanent --add-port="${WG_PORT}/udp" >/dev/null
        firewall-cmd --reload >/dev/null
    fi
}

# Build the NAT/forward rules shared by fresh setup.
build_rules() {
    local v6="$1"
    UP="iptables -A INPUT -p udp --dport ${WG_PORT} -j ACCEPT"
    UP="${UP}; iptables -A FORWARD -i %i -j ACCEPT"
    UP="${UP}; iptables -A FORWARD -o %i -j ACCEPT"
    UP="${UP}; iptables -t nat -A POSTROUTING -o ${IFACE} -j MASQUERADE"
    DOWN="iptables -D INPUT -p udp --dport ${WG_PORT} -j ACCEPT"
    DOWN="${DOWN}; iptables -D FORWARD -i %i -j ACCEPT"
    DOWN="${DOWN}; iptables -D FORWARD -o %i -j ACCEPT"
    DOWN="${DOWN}; iptables -t nat -D POSTROUTING -o ${IFACE} -j MASQUERADE"
    if [ "$v6" = "1" ]; then
        UP="${UP}; ip6tables -A INPUT -p udp --dport ${WG_PORT} -j ACCEPT"
        UP="${UP}; ip6tables -A FORWARD -i %i -j ACCEPT"
        UP="${UP}; ip6tables -A FORWARD -o %i -j ACCEPT"
        UP="${UP}; ip6tables -t nat -A POSTROUTING -o ${IFACE} -j MASQUERADE"
        DOWN="${DOWN}; ip6tables -D INPUT -p udp --dport ${WG_PORT} -j ACCEPT"
        DOWN="${DOWN}; ip6tables -D FORWARD -i %i -j ACCEPT"
        DOWN="${DOWN}; ip6tables -D FORWARD -o %i -j ACCEPT"
        DOWN="${DOWN}; ip6tables -t nat -D POSTROUTING -o ${IFACE} -j MASQUERADE"
    else
        UP="${UP}; ip6tables -I FORWARD 1 -i %i -j DROP"
        DOWN="${DOWN}; ip6tables -D FORWARD -i %i -j DROP"
    fi
}

write_client_conf() {
    # $1=output path  $2=client private key  $3=server public key  $4=psk
    # $5=client address line  $6=allowed ips line
    local out="$1" cpriv="$2" spub="$3" psk="$4" addr="$5" allowed="$6"
    umask 077
    cat > "$out" <<EOF
[Interface]
PrivateKey = ${cpriv}
Address = ${addr}
DNS = ${WG_DNS}
MTU = ${WG_MTU}

[Peer]
PublicKey = ${spub}
PresharedKey = ${psk}
Endpoint = ${PUBLIC_IP}:${WG_PORT}
AllowedIPs = ${allowed}
PersistentKeepalive = 25
EOF
    chmod 600 "$out"
}

apply_live() {
    # Reload peers without tearing the interface down.
    if systemctl is-active --quiet "wg-quick@${WG_IF}" 2>/dev/null; then
        wg syncconf "${WG_IF}" <(wg-quick strip "$CONF")
    fi
}

show_handshakes() {
    local dump public_key preshared endpoint allowed handshake rx tx keepalive name timestamp
    local -A peer_names=()
    while IFS=$'\t' read -r public_key name; do
        [ -n "$public_key" ] && peer_names["$public_key"]="$name"
    done < <(awk '
        /^# Client: / { name=substr($0, 11); next }
        /^\[Peer\][[:space:]]*$/ { in_peer=1; next }
        /^\[/ { in_peer=0 }
        in_peer && /^[[:space:]]*PublicKey[[:space:]]*=/ {
            key=$0
            sub(/^[^=]*=/, "", key)
            gsub(/[[:space:]]/, "", key)
            if (name == "") name="unnamed"
            print key "\t" name
            name=""
            in_peer=0
        }' "$CONF")

    dump="$(wg show "$WG_IF" dump)" || die "could not read WireGuard status for $WG_IF"
    [ -n "$dump" ] || die "WireGuard returned no status for $WG_IF"
    printf '%-20s %-24s %14s %14s\n' "DEVICE" "LATEST HANDSHAKE (UTC)" "RECEIVED" "SENT"
    while IFS=$'\t' read -r public_key preshared endpoint allowed handshake rx tx keepalive; do
        [ -n "$public_key" ] || continue
        name="${peer_names[$public_key]:-unknown-${public_key:0:8}}"
        if [[ "$handshake" =~ ^[0-9]+$ ]] && [ "$handshake" -gt 0 ]; then
            timestamp="$(date -u -d "@$handshake" '+%Y-%m-%d %H:%M:%S' 2>/dev/null)" \
                || timestamp="epoch $handshake"
        else
            timestamp="never"
        fi
        printf '%-20s %-24s %14s %14s\n' "$name" "$timestamp" "${rx:-0} bytes" "${tx:-0} bytes"
    done < <(printf '%s\n' "$dump" | tail -n +2)
}

# --- pure helpers (also exercised by the test suite) ---

# Echo the IPv4 address from an existing server config.
server_ipv4_of_conf() {
    awk -F'=' '
        /^[[:space:]]*Address[[:space:]]*=/ {
            sub(/^[^=]*=/, "");
            n = split($0, parts, ",");
            for (i = 1; i <= n; i++) {
                gsub(/[[:space:]]/, "", parts[i]);
                if (parts[i] ~ /^[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+(\/[0-9]+)?$/) {
                    sub(/\/.*/, "", parts[i]);
                    print parts[i];
                    exit;
                }
            }
        }' "$1"
}

# Echo the next free client octet for subnet base like 10.66.66.
next_client_octet() {
    local conf="$1" base3="$2" last
    last="$(awk -v b="$base3" '
        /^[[:space:]]*AllowedIPs[[:space:]]*=/ {
            sub(/#.*/, "");
            n = split($0, parts, ",");
            for (i = 1; i <= n; i++) {
                gsub(/[[:space:]]/, "", parts[i]);
                split(parts[i], a, "=");
                split(a[2], ip, "/");
                split(ip[1], o, ".");
                if (o[1] "." o[2] "." o[3] == b) print o[4];
            }
        }' "$conf" | sort -n | tail -1)"
    [ -z "$last" ] && last=1
    echo $((last + 1))
}

# --------------------------------------------------------------------------
# Modes
# --------------------------------------------------------------------------
fresh_setup() {
    [ -f "$CONF" ] && [ "$FORCE" != "1" ] \
        && die "$CONF already exists; use --force to overwrite or --add-client NAME"

    local v6; v6="$(detect_ipv6)"
    [ "$v6" = "1" ] && log "IPv6 detected: tunnel will carry IPv4 and IPv6" \
                    || log "No usable IPv6: tunnel will carry IPv4 only"

    enable_forwarding "$v6"
    build_rules "$v6"

    log "Generating keys"
    local server_priv server_pub client_priv client_pub psk
    server_priv="$(wg genkey)"
    server_pub="$(printf '%s' "$server_priv" | wg pubkey)"
    client_priv="$(wg genkey)"
    client_pub="$(printf '%s' "$client_priv" | wg pubkey)"
    psk="$(wg genpsk)"

    local server_addr="${WG_SERVER_IP}/${WG_CIDR}"
    local client_addr="${WG_SERVER_IP%.*}.${WG_CLIENT_OCTET}/${WG_CIDR}"
    local peer_allowed="${WG_SERVER_IP%.*}.${WG_CLIENT_OCTET}/32"
    local client_allowed="0.0.0.0/0, ::/0"

    if [ "$v6" = "1" ]; then
        local p6="${WG_SERVER_IP6%::*}::"
        server_addr="${server_addr}, ${WG_SERVER_IP6}/${WG_CIDR6}"
        client_addr="${client_addr}, ${p6}${WG_CLIENT_OCTET}/${WG_CIDR6}"
        peer_allowed="${peer_allowed}, ${p6}${WG_CLIENT_OCTET}/128"
        client_allowed="0.0.0.0/0, ::/0"
    fi

    log "Writing ${CONF}"
    install -d -m 700 "$(dirname "$CONF")"
    umask 077
    cat > "$CONF" <<EOF
[Interface]
Address = ${server_addr}
ListenPort = ${WG_PORT}
PrivateKey = ${server_priv}
MTU = ${WG_MTU}
PostUp = ${UP}
PostDown = ${DOWN}

# Client: ${CLIENT_NAME}
[Peer]
PublicKey = ${client_pub}
PresharedKey = ${psk}
AllowedIPs = ${peer_allowed}
EOF
    chmod 600 "$CONF"

    local out="${OUT_FILE:-$(pwd)/${CLIENT_NAME}.conf}"
    write_client_conf "$out" "$client_priv" "$server_pub" "$psk" "$client_addr" "$client_allowed"

    log "Starting tunnel"
    systemctl enable "wg-quick@${WG_IF}" >/dev/null 2>&1 || true
    systemctl restart "wg-quick@${WG_IF}" || die "failed to start wg-quick@${WG_IF}"
    sleep 1
    wg show "$WG_IF" >/dev/null 2>&1 || warn "tunnel did not come up cleanly; check: journalctl -u wg-quick@${WG_IF}"

    print_result "$out" "$client_allowed"
}

add_client() {
    local name="$1"
    [ -f "$CONF" ] || die "$CONF not found; run a fresh setup first"
    [[ "$name" =~ ^[A-Za-z0-9_.-]+$ ]] || die "client name may contain only letters, numbers, dot, underscore, and hyphen"
    resolve_public_ip

    local out="${OUT_FILE:-$(pwd)/${name}.conf}"
    local existing_pub client_priv client_pub
    existing_pub="$(awk -v marker="# Client: $name" '
        $0 == marker { found=1; next }
        found && /^\[/ && $0 != "[Peer]" { exit }
        found && /^[[:space:]]*PublicKey[[:space:]]*=/ {
            sub(/^[^=]*=/, ""); gsub(/[[:space:]]/, ""); print; exit
        }' "$CONF")"
    if [ -n "$existing_pub" ]; then
        [ -f "$out" ] || die "peer '$name' already exists, but its client config is missing: $out; refusing to generate a different key/IP"
        client_priv="$(awk -F'=' '/^[[:space:]]*PrivateKey[[:space:]]*=/ {sub(/^[^=]*=/, ""); gsub(/[[:space:]]/, ""); print; exit}' "$out")"
        [ -n "$client_priv" ] || die "client config has no PrivateKey: $out"
        client_pub="$(printf '%s' "$client_priv" | wg pubkey)"
        [ "$client_pub" = "$existing_pub" ] \
            || die "client config '$out' does not match the existing peer '$name'; refusing to change its key/IP"
        chmod 600 "$out"
        local existing_allowed
        existing_allowed="$(awk -v marker="# Client: $name" '
            $0 == marker { found=1; next }
            found && /^\[/ && $0 != "[Peer]" { exit }
            found && /^[[:space:]]*AllowedIPs[[:space:]]*=/ {
                sub(/^[^=]*=/, ""); sub(/[[:space:]]*#.*/, ""); print; exit
            }' "$CONF")"
        log "Reusing existing peer '$name' with AllowedIPs: ${existing_allowed:-unknown}"
        print_result "$out" "${existing_allowed:-existing routes}"
        return
    fi

    local server_priv server_pub server_v4 base3 octet
    server_priv="$(awk -F'=' '/^[[:space:]]*PrivateKey[[:space:]]*=/{sub(/^[^=]*=/,"");gsub(/[[:space:]]/,"");print;exit}' "$CONF")"
    [ -n "$server_priv" ] || die "could not read server PrivateKey from $CONF"
    server_pub="$(printf '%s' "$server_priv" | wg pubkey)"
    server_v4="$(server_ipv4_of_conf "$CONF")"
    [ -n "$server_v4" ] || die "could not read server Address from $CONF"
    base3="${server_v4%.*}"

    octet="$(next_client_octet "$CONF" "$base3")"
    [ "$octet" -ge 2 ] && [ "$octet" -le 254 ] || die "no free client IP in ${base3}.0/${WG_CIDR}"

    local cpriv cpub psk caddr callowed
    cpriv="$(wg genkey)"
    cpub="$(printf '%s' "$cpriv" | wg pubkey)"
    psk="$(wg genpsk)"
    caddr="${base3}.${octet}/${WG_CIDR}"
    callowed="0.0.0.0/0, ::/0"

    if grep -qE '^[[:space:]]*Address[[:space:]]*=.*:' "$CONF"; then
        local p6="${WG_SERVER_IP6%::*}::"
        caddr="${caddr}, ${p6}${octet}/${WG_CIDR6}"
        callowed="0.0.0.0/0, ::/0"
        printf '\n# Client: %s\n[Peer]\nPublicKey = %s\nPresharedKey = %s\nAllowedIPs = %s.%s/32, %s%s/128\n' \
            "$name" "$cpub" "$psk" "$base3" "$octet" "$p6" "$octet" >> "$CONF"
    else
        printf '\n# Client: %s\n[Peer]\nPublicKey = %s\nPresharedKey = %s\nAllowedIPs = %s.%s/32\n' \
            "$name" "$cpub" "$psk" "$base3" "$octet" >> "$CONF"
    fi

    apply_live
    write_client_conf "$out" "$cpriv" "$server_pub" "$psk" "$caddr" "$callowed"
    print_result "$out" "$callowed"
}

print_result() {
    local out="$1" allowed="$2"
    PUBLIC_IP="${PUBLIC_IP:-$(detect_public_ip)}"
    echo
    log "Client config: $out"
    echo "----------------------------------------------------------------"
    cat "$out"
    echo "----------------------------------------------------------------"
    echo
    log "All traffic rule: AllowedIPs = $allowed"
    log "Copy the config to Windows, then run:"
    echo "    python wg0.py up \"$(basename "$out")\""
    echo
    echo "Verify egress after connecting (should show $PUBLIC_IP):"
    echo "    curl https://api.ipify.org"
    echo
    warn "This file contains a PRIVATE KEY. Transfer it securely and delete it after import."
    if command -v qrencode >/dev/null 2>&1; then
        echo
        log "Scan this QR in the WireGuard phone app, or import the config file manually:"
        qrencode -t ANSIUTF8 < "$out"
    else
        warn "Install qrencode to display a QR code; the config file can still be imported manually."
    fi
}

main() {
    while [ "$#" -gt 0 ]; do
        case "$1" in
            --add-client) ADD_CLIENT="${2:-}"; [ -n "$ADD_CLIENT" ] || die "--add-client needs a name"; shift 2 ;;
            --add-client=*) ADD_CLIENT="${1#*=}"; shift ;;
            --status) SHOW_STATUS=1; shift ;;
            --force) FORCE=1; shift ;;
            -h|--help) usage; exit 0 ;;
            *) die "unknown argument: $1 (try --help)" ;;
        esac
    done

    need_root
    if [ "$SHOW_STATUS" = "1" ]; then
        command -v wg >/dev/null 2>&1 || die "wg not found; install WireGuard first"
        [ -f "$CONF" ] || die "WireGuard config not found: $CONF"
        show_handshakes
        exit 0
    fi
    install_wireguard

    IFACE="$(detect_iface)"
    [ -n "$IFACE" ] || die "could not detect the public network interface; set PUBLIC_IFACE=eth0"
    log "Public interface: $IFACE"

    resolve_public_ip
    log "Public IP: $PUBLIC_IP"

    open_firewall

    if [ -n "$ADD_CLIENT" ]; then
        add_client "$ADD_CLIENT"
    else
        fresh_setup
    fi

    echo
    log "Done. Status:"
    wg show "$WG_IF" 2>/dev/null || true
}

# Allow sourcing this file for testing without running main.
if [[ "${BASH_SOURCE[0]:-$0}" == "$0" ]]; then
    main "$@"
fi
