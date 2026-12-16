#!/usr/bin/env bash
#
# Configure a two-hop WireGuard route:
# laptop -> VPS1 (entry) -> VPS2 (internet exit).
#
# Run "prepare" on each VPS first, exchange the displayed public keys, then
# run "configure" with the other VPS's public key.
set -euo pipefail

WG_ENTRY_IF="${WG_ENTRY_IF:-wg-entry}"
WG_LINK_IF="${WG_LINK_IF:-wg-link}"
WG_EXIT_IF="${WG_EXIT_IF:-wg-exit}"
WG_ENTRY_PORT="${WG_ENTRY_PORT:-51820}"
WG_LINK_PORT="${WG_LINK_PORT:-51821}"
WG_CLIENT_NET="${WG_CLIENT_NET:-10.66.66.0/24}"
WG_CLIENT_SERVER="${WG_CLIENT_SERVER:-10.66.66.1}"
WG_CLIENT_IP="${WG_CLIENT_IP:-10.66.66.2}"
WG_LINK_ENTRY="${WG_LINK_ENTRY:-10.77.77.1}"
WG_LINK_EXIT="${WG_LINK_EXIT:-10.77.77.2}"
WG_LINK_PREFIX="${WG_LINK_PREFIX:-30}"
WG_ROUTE_TABLE="${WG_ROUTE_TABLE:-51820}"
WG_DNS="${WG_DNS:-1.1.1.1, 1.0.0.1}"
WG_MTU="${WG_MTU:-1380}"
CHAIN_CONF_DIR="${CHAIN_CONF_DIR:-/etc/wireguard}"
CHAIN_SYSTEMD_DIR="${CHAIN_SYSTEMD_DIR:-/etc/systemd/system}"
OUT_FILE="${OUT_FILE:-$(pwd)/client1.conf}"
FORCE="${FORCE:-0}"

log()  { printf '==> %s\n' "$*"; }
warn() { printf 'WARNING: %s\n' "$*" >&2; }
die()  { printf 'ERROR: %s\n' "$*" >&2; exit 1; }

need_root() { [ "$(id -u)" -eq 0 ] || die "run as root (sudo)"; }

install_wireguard() {
    if command -v wg >/dev/null 2>&1 \
        && command -v wg-quick >/dev/null 2>&1 \
        && command -v iptables >/dev/null 2>&1 \
        && command -v ip6tables >/dev/null 2>&1; then
        return
    fi
    local pm
    if command -v apt-get >/dev/null 2>&1; then pm=apt
    elif command -v dnf >/dev/null 2>&1; then pm=dnf
    elif command -v yum >/dev/null 2>&1; then pm=yum
    else die "install wireguard-tools, iptables, and curl before continuing"
    fi
    case "$pm" in
        apt)
            DEBIAN_FRONTEND=noninteractive apt-get update -y
            DEBIAN_FRONTEND=noninteractive apt-get install -y wireguard-tools iptables curl
            ;;
        dnf) dnf install -y wireguard-tools iptables curl ;;
        yum) yum install -y wireguard-tools iptables curl ;;
    esac
    command -v wg >/dev/null 2>&1 \
        && command -v wg-quick >/dev/null 2>&1 \
        && command -v iptables >/dev/null 2>&1 \
        && command -v ip6tables >/dev/null 2>&1 \
        || die "WireGuard, iptables, or ip6tables is missing after installation"
}

valid_key() { [[ "$1" =~ ^[A-Za-z0-9+/]{43}=$ ]]; }

is_ipv4_address() {
    local octets octet
    IFS='.' read -r -a octets <<< "$1"
    [ "${#octets[@]}" -eq 4 ] || return 1
    for octet in "${octets[@]}"; do
        [[ "$octet" =~ ^(0|[1-9][0-9]{0,2})$ ]] || return 1
        ((10#$octet <= 255)) || return 1
    done
}

ipv4_to_int() {
    local a b c d
    IFS='.' read -r a b c d <<< "$1"
    printf '%s\n' "$(( (10#$a << 24) | (10#$b << 16) | (10#$c << 8) | 10#$d ))"
}

address_in_cidr() {
    local address="$1" cidr="$2" base prefix mask address_num base_num
    base="${cidr%/*}"
    prefix="${cidr##*/}"
    address_num="$(ipv4_to_int "$address")"
    base_num="$(ipv4_to_int "$base")"
    mask=$(( (0xFFFFFFFF << (32 - prefix)) & 0xFFFFFFFF ))
    (( (address_num & mask) == (base_num & mask) ))
}

cidrs_overlap() {
    local first="$1" second="$2" first_prefix second_prefix prefix mask first_num second_num
    first_prefix="${first##*/}"
    second_prefix="${second##*/}"
    prefix="$first_prefix"
    [ "$second_prefix" -lt "$prefix" ] && prefix="$second_prefix"
    mask=$(( (0xFFFFFFFF << (32 - prefix)) & 0xFFFFFFFF ))
    first_num="$(ipv4_to_int "${first%/*}")"
    second_num="$(ipv4_to_int "${second%/*}")"
    (( (first_num & mask) == (second_num & mask) ))
}

is_usable_host() {
    local address="$1" cidr="$2" prefix base base_num address_num broadcast
    prefix="${cidr##*/}"
    [ "$prefix" -ge 31 ] && return 0
    base="${cidr%/*}"
    base_num="$(ipv4_to_int "$base")"
    address_num="$(ipv4_to_int "$address")"
    broadcast=$(( base_num | ((1 << (32 - prefix)) - 1) ))
    (( address_num != base_num && address_num != broadcast ))
}

validate_endpoint() {
    local host port
    [[ "$1" == *:* ]] || die "EXIT_ENDPOINT must be an IPv4 address and port, such as 203.0.113.8:51821"
    host="${1%:*}"
    port="${1##*:}"
    is_ipv4_address "$host" || die "EXIT_ENDPOINT must use a valid IPv4 address"
    [[ "$port" =~ ^[0-9]{1,5}$ ]] && [ "$port" -ge 1 ] && [ "$port" -le 65535 ] \
        || die "EXIT_ENDPOINT port must be between 1 and 65535"
}

validate_interface() {
    [[ "$1" =~ ^[A-Za-z0-9_.-]{1,15}$ ]] || die "invalid network interface name: $1"
}

detect_iface() {
    ip -4 route show default 2>/dev/null \
        | awk '/default/ {for (i=1;i<=NF;i++) if ($i=="dev") {print $(i+1); exit}}'
}

detect_public_ip() {
    local ip
    ip="$(curl -4 -fsS --max-time 6 https://api.ipify.org 2>/dev/null | tr -d '[:space:]' || true)"
    is_ipv4_address "$ip" || die "could not detect public IPv4; set PUBLIC_IP=x.x.x.x"
    printf '%s\n' "$ip"
}

validate_dns() {
    local item
    IFS=',' read -r -a dns_items <<< "$1"
    [ "${#dns_items[@]}" -gt 0 ] || die "WG_DNS must contain at least one IPv4 address"
    for item in "${dns_items[@]}"; do
        item="${item//[[:space:]]/}"
        is_ipv4_address "$item" || die "WG_DNS contains an invalid IPv4 address: $item"
    done
}

validate_cidr() {
    local cidr="$1" address prefix base_num mask
    [[ "$cidr" == */* ]] || die "invalid IPv4 network: $cidr"
    address="${cidr%/*}"
    prefix="${cidr##*/}"
    is_ipv4_address "$address" || die "invalid IPv4 network: $cidr"
    [[ "$prefix" =~ ^[0-9]{1,2}$ ]] && [ "$prefix" -ge 1 ] && [ "$prefix" -le 32 ] \
        || die "invalid IPv4 network prefix: $cidr"
    base_num="$(ipv4_to_int "$address")"
    mask=$(( (0xFFFFFFFF << (32 - prefix)) & 0xFFFFFFFF ))
    (( (base_num & mask) == base_num )) || die "IPv4 network must use its canonical network address: $cidr"
}

validate_port() {
    [[ "$1" =~ ^[0-9]{1,5}$ ]] && [ "$1" -ge 1 ] && [ "$1" -le 65535 ] \
        || die "invalid UDP port: $1"
}

validate_settings() {
    local iface
    for iface in "$WG_ENTRY_IF" "$WG_LINK_IF" "$WG_EXIT_IF"; do
        validate_interface "$iface"
    done
    [ "$WG_ENTRY_IF" != "$WG_LINK_IF" ] && [ "$WG_ENTRY_IF" != "$WG_EXIT_IF" ] \
        && [ "$WG_LINK_IF" != "$WG_EXIT_IF" ] || die "WireGuard interface names must be distinct"
    validate_port "$WG_ENTRY_PORT"
    validate_port "$WG_LINK_PORT"
    [ "$WG_ENTRY_PORT" != "$WG_LINK_PORT" ] || die "entry and inter-VPS UDP ports must differ"
    validate_cidr "$WG_CLIENT_NET"
    is_ipv4_address "$WG_CLIENT_SERVER" || die "invalid WG_CLIENT_SERVER IPv4 address"
    is_ipv4_address "$WG_CLIENT_IP" || die "invalid WG_CLIENT_IP IPv4 address"
    address_in_cidr "$WG_CLIENT_SERVER" "$WG_CLIENT_NET" \
        || die "WG_CLIENT_SERVER must be inside WG_CLIENT_NET"
    address_in_cidr "$WG_CLIENT_IP" "$WG_CLIENT_NET" \
        || die "WG_CLIENT_IP must be inside WG_CLIENT_NET"
    is_usable_host "$WG_CLIENT_SERVER" "$WG_CLIENT_NET" \
        || die "WG_CLIENT_SERVER cannot be the network or broadcast address"
    is_usable_host "$WG_CLIENT_IP" "$WG_CLIENT_NET" \
        || die "WG_CLIENT_IP cannot be the network or broadcast address"
    [ "$WG_CLIENT_SERVER" != "$WG_CLIENT_IP" ] \
        || die "WG_CLIENT_SERVER and WG_CLIENT_IP must differ"
    is_ipv4_address "$WG_LINK_ENTRY" || die "invalid WG_LINK_ENTRY IPv4 address"
    is_ipv4_address "$WG_LINK_EXIT" || die "invalid WG_LINK_EXIT IPv4 address"
    [[ "$WG_LINK_PREFIX" =~ ^[0-9]{1,2}$ ]] && [ "$WG_LINK_PREFIX" -ge 1 ] \
        && [ "$WG_LINK_PREFIX" -le 32 ] || die "invalid WG_LINK_PREFIX"
    address_in_cidr "$WG_LINK_EXIT" "${WG_LINK_ENTRY}/${WG_LINK_PREFIX}" \
        || die "VPS1 and VPS2 link addresses must share a subnet"
    is_usable_host "$WG_LINK_ENTRY" "${WG_LINK_ENTRY}/${WG_LINK_PREFIX}" \
        || die "WG_LINK_ENTRY cannot be the network or broadcast address"
    is_usable_host "$WG_LINK_EXIT" "${WG_LINK_ENTRY}/${WG_LINK_PREFIX}" \
        || die "WG_LINK_EXIT cannot be the network or broadcast address"
    [ "$WG_LINK_ENTRY" != "$WG_LINK_EXIT" ] || die "VPS1 and VPS2 link addresses must differ"
    cidrs_overlap "$WG_CLIENT_NET" "${WG_LINK_ENTRY}/${WG_LINK_PREFIX}" \
        && die "client and inter-VPS networks must not overlap"
    [[ "$WG_ROUTE_TABLE" =~ ^[0-9]{1,10}$ ]] && [ "$WG_ROUTE_TABLE" -ge 1 ] \
        && [ "$WG_ROUTE_TABLE" -le 2147483647 ] || die "invalid WG_ROUTE_TABLE"
    [[ "$WG_MTU" =~ ^[0-9]{3,4}$ ]] && [ "$WG_MTU" -ge 1280 ] \
        && [ "$WG_MTU" -le 1500 ] || die "WG_MTU must be between 1280 and 1500"
}

key_path() { printf '%s/%s.key' "$CHAIN_CONF_DIR" "$1"; }

prepare_role() {
    local role="$1" name path priv pub
    local -a names
    case "$role" in
        entry) names=("$WG_ENTRY_IF" "$WG_LINK_IF") ;;
        exit) names=("$WG_EXIT_IF") ;;
        *) die "role must be entry or exit" ;;
    esac
    mkdir -p "$CHAIN_CONF_DIR"
    chmod 700 "$CHAIN_CONF_DIR"
    umask 077
    for name in "${names[@]}"; do
        path="$(key_path "$name")"
        if [ ! -s "$path" ]; then
            wg genkey > "$path"
        fi
        chmod 600 "$path"
        priv="$(<"$path")"
        pub="$(printf '%s' "$priv" | wg pubkey)"
        printf '%s %s\n' "$name" "$pub"
    done
    if [ "$role" = "entry" ]; then
        log "Copy only the wg-link public key to VPS2; keep both .key files on VPS1."
    else
        log "Keep the wg-exit private key on VPS2; share only the wg-exit public key with VPS1."
    fi
}

write_client_conf() {
    local out="$1" private="$2" entry_public="$3" psk="$4" public_ip="$5"
    umask 077
    cat > "$out" <<EOF
[Interface]
PrivateKey = ${private}
Address = ${WG_CLIENT_IP}/32
DNS = ${WG_DNS}
MTU = ${WG_MTU}

[Peer]
PublicKey = ${entry_public}
PresharedKey = ${psk}
Endpoint = ${public_ip}:${WG_ENTRY_PORT}
AllowedIPs = 0.0.0.0/0, ::/0
PersistentKeepalive = 25
EOF
    chmod 600 "$out"
}

write_entry_configs() {
    local public_ip="$1" exit_public="$2" exit_endpoint="$3" client_private="$4"
    local client_public="$5" client_psk="$6" entry_private="$7" link_private="$8"
    local public_iface="$9"
    local entry_public link_public endpoint_port client_prefix
    entry_public="$(printf '%s' "$entry_private" | wg pubkey)"
    link_public="$(printf '%s' "$link_private" | wg pubkey)"
    endpoint_port="${exit_endpoint##*:}"
    client_prefix="${WG_CLIENT_NET##*/}"

    umask 077
    cat > "${CHAIN_CONF_DIR}/${WG_LINK_IF}.conf" <<EOF
[Interface]
Address = ${WG_LINK_ENTRY}/${WG_LINK_PREFIX}
PrivateKey = ${link_private}
Table = off

[Peer]
PublicKey = ${exit_public}
Endpoint = ${exit_endpoint}
AllowedIPs = 0.0.0.0/0
PersistentKeepalive = 25
EOF
    cat > "${CHAIN_CONF_DIR}/${WG_ENTRY_IF}.conf" <<EOF
[Interface]
Address = ${WG_CLIENT_SERVER}/${client_prefix}
ListenPort = ${WG_ENTRY_PORT}
PrivateKey = ${entry_private}
Table = off
PostUp = iptables -A INPUT -p udp --dport ${WG_ENTRY_PORT} -j ACCEPT
PostUp = iptables -A INPUT -i ${public_iface} -p udp -s ${exit_endpoint%:*} --sport ${endpoint_port} -m conntrack --ctstate ESTABLISHED -j ACCEPT
PostUp = iptables -A FORWARD -i %i -o ${WG_LINK_IF} -s ${WG_CLIENT_NET} -j ACCEPT
PostUp = iptables -A FORWARD -i ${WG_LINK_IF} -o %i -d ${WG_CLIENT_NET} -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT
PostUp = ip6tables -I FORWARD 1 -i %i -j DROP
PostUp = ip6tables -I FORWARD 1 -i ${WG_LINK_IF} -j DROP
PostUp = ip route add blackhole default metric 32767 table ${WG_ROUTE_TABLE}
PostUp = ip route add default dev ${WG_LINK_IF} metric 100 table ${WG_ROUTE_TABLE}
PostUp = ip rule add from ${WG_CLIENT_NET} table ${WG_ROUTE_TABLE}
PostDown = ip rule del from ${WG_CLIENT_NET} table ${WG_ROUTE_TABLE} 2>/dev/null || true
PostDown = ip route del default dev ${WG_LINK_IF} metric 100 table ${WG_ROUTE_TABLE} 2>/dev/null || true
PostDown = ip route del blackhole default metric 32767 table ${WG_ROUTE_TABLE} 2>/dev/null || true
PostDown = iptables -D FORWARD -i ${WG_LINK_IF} -o %i -d ${WG_CLIENT_NET} -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT
PostDown = iptables -D FORWARD -i %i -o ${WG_LINK_IF} -s ${WG_CLIENT_NET} -j ACCEPT
PostDown = ip6tables -D FORWARD -i ${WG_LINK_IF} -j DROP
PostDown = ip6tables -D FORWARD -i %i -j DROP
PostDown = iptables -D INPUT -i ${public_iface} -p udp -s ${exit_endpoint%:*} --sport ${endpoint_port} -m conntrack --ctstate ESTABLISHED -j ACCEPT
PostDown = iptables -D INPUT -p udp --dport ${WG_ENTRY_PORT} -j ACCEPT

# Laptop client
[Peer]
PublicKey = ${client_public}
PresharedKey = ${client_psk}
AllowedIPs = ${WG_CLIENT_IP}/32
EOF

    mkdir -p "${CHAIN_SYSTEMD_DIR}/wg-quick@${WG_ENTRY_IF}.service.d"
    chmod 755 "$CHAIN_SYSTEMD_DIR" \
        "${CHAIN_SYSTEMD_DIR}/wg-quick@${WG_ENTRY_IF}.service.d"
    cat > "${CHAIN_SYSTEMD_DIR}/wg-quick@${WG_ENTRY_IF}.service.d/override.conf" <<EOF
[Unit]
Requires=wg-quick@${WG_LINK_IF}.service
After=wg-quick@${WG_LINK_IF}.service
EOF
    chmod 600 "${CHAIN_CONF_DIR}/${WG_LINK_IF}.conf" "${CHAIN_CONF_DIR}/${WG_ENTRY_IF}.conf"
    chmod 644 "${CHAIN_SYSTEMD_DIR}/wg-quick@${WG_ENTRY_IF}.service.d/override.conf"
    log "Entry public key: ${entry_public}"
    log "VPS1-to-VPS2 public key: ${link_public}"
    log "VPS1 client endpoint: ${public_ip}:${WG_ENTRY_PORT}"
    log "VPS2 WireGuard port: ${endpoint_port}"
}

write_exit_config() {
    local entry_public="$1" exit_private="$2" iface="$3"
    validate_interface "$iface"
    local entry_link_public="${WG_LINK_ENTRY}/32"
    umask 077
    cat > "${CHAIN_CONF_DIR}/${WG_EXIT_IF}.conf" <<EOF
[Interface]
Address = ${WG_LINK_EXIT}/${WG_LINK_PREFIX}
ListenPort = ${WG_LINK_PORT}
PrivateKey = ${exit_private}
PostUp = iptables -A INPUT -p udp --dport ${WG_LINK_PORT} -j ACCEPT
PostUp = iptables -A FORWARD -i %i -o ${iface} -s ${WG_CLIENT_NET} -j ACCEPT
PostUp = iptables -A FORWARD -i ${iface} -o %i -d ${WG_CLIENT_NET} -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT
PostUp = iptables -t nat -A POSTROUTING -s ${WG_CLIENT_NET} -o ${iface} -j MASQUERADE
PostUp = ip6tables -I FORWARD 1 -i %i -j DROP
PostDown = iptables -t nat -D POSTROUTING -s ${WG_CLIENT_NET} -o ${iface} -j MASQUERADE
PostDown = iptables -D FORWARD -i ${iface} -o %i -d ${WG_CLIENT_NET} -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT
PostDown = iptables -D FORWARD -i %i -o ${iface} -s ${WG_CLIENT_NET} -j ACCEPT
PostDown = ip6tables -D FORWARD -i %i -j DROP
PostDown = iptables -D INPUT -p udp --dport ${WG_LINK_PORT} -j ACCEPT

[Peer]
PublicKey = ${entry_public}
AllowedIPs = ${WG_CLIENT_NET}, ${entry_link_public}
EOF
    chmod 600 "${CHAIN_CONF_DIR}/${WG_EXIT_IF}.conf"
}

enable_forwarding() {
    install -d -m 755 /etc/sysctl.d
    printf 'net.ipv4.ip_forward=1\n' > /etc/sysctl.d/99-wg0-chain.conf
    chmod 644 /etc/sysctl.d/99-wg0-chain.conf
    sysctl -w net.ipv4.ip_forward=1 >/dev/null
}

open_firewall_port() {
    local port="$1"
    if command -v ufw >/dev/null 2>&1 && ufw status 2>/dev/null | grep -qi '^Status: active'; then
        ufw allow "${port}/udp" >/dev/null
    fi
    if command -v firewall-cmd >/dev/null 2>&1 && systemctl is-active --quiet firewalld 2>/dev/null; then
        firewall-cmd --permanent --add-port="${port}/udp" >/dev/null
        firewall-cmd --reload >/dev/null
    fi
}

open_forwarding_rules() {
    local role="$1" public_iface="$2" in_iface out_iface
    if [ "$role" = "entry" ]; then
        in_iface="$WG_ENTRY_IF"
        out_iface="$WG_LINK_IF"
    else
        in_iface="$WG_EXIT_IF"
        out_iface="$public_iface"
    fi

    if command -v ufw >/dev/null 2>&1 && ufw status 2>/dev/null | grep -qi '^Status: active'; then
        ufw route allow in on "$in_iface" out on "$out_iface" \
            from "$WG_CLIENT_NET" to any >/dev/null
    fi
    if command -v firewall-cmd >/dev/null 2>&1 && systemctl is-active --quiet firewalld 2>/dev/null; then
        firewall-cmd --permanent --direct --add-rule ipv4 filter FORWARD 0 \
            -i "$in_iface" -o "$out_iface" -s "$WG_CLIENT_NET" -j ACCEPT >/dev/null
        firewall-cmd --permanent --direct --add-rule ipv4 filter FORWARD 0 \
            -i "$out_iface" -o "$in_iface" -d "$WG_CLIENT_NET" \
            -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT >/dev/null
        if [ "$role" = "exit" ]; then
            firewall-cmd --permanent --direct --add-rule ipv4 nat POSTROUTING 0 \
                -s "$WG_CLIENT_NET" -o "$public_iface" -j MASQUERADE >/dev/null
        fi
        firewall-cmd --reload >/dev/null
    fi
}

check_fresh_config() {
    local path
    for path in "$@"; do
        [ ! -e "$path" ] || [ "$FORCE" = "1" ] \
            || die "$path already exists; set FORCE=1 to overwrite"
    done
}

check_route_table_available() {
    if ip route show table "$WG_ROUTE_TABLE" 2>/dev/null | grep -q .; then
        die "routing table $WG_ROUTE_TABLE is already in use; set WG_ROUTE_TABLE to an unused table"
    fi
    if ip rule show 2>/dev/null | grep -Eq "(lookup|table)[[:space:]]+${WG_ROUTE_TABLE}([[:space:]]|$)"; then
        die "routing table $WG_ROUTE_TABLE is referenced by an existing policy rule"
    fi
}

configure_entry() {
    local exit_public="${EXIT_PUBLIC_KEY:-}" endpoint="${EXIT_ENDPOINT:-}"
    local entry_key link_key client_private client_public psk public_ip iface
    valid_key "$exit_public" || die "set EXIT_PUBLIC_KEY to the VPS2 link public key"
    validate_endpoint "$endpoint"
    [ "${endpoint##*:}" = "$WG_LINK_PORT" ] \
        || die "EXIT_ENDPOINT port must match WG_LINK_PORT ($WG_LINK_PORT)"
    validate_dns "$WG_DNS"
    entry_key="$(key_path "$WG_ENTRY_IF")"
    link_key="$(key_path "$WG_LINK_IF")"
    [ -s "$entry_key" ] && [ -s "$link_key" ] || die "run prepare entry first"
    check_fresh_config "${CHAIN_CONF_DIR}/${WG_ENTRY_IF}.conf" \
        "${CHAIN_CONF_DIR}/${WG_LINK_IF}.conf" "$OUT_FILE"
    [ "$FORCE" = "1" ] || check_route_table_available
    public_ip="${PUBLIC_IP:-$(detect_public_ip)}"
    is_ipv4_address "$public_ip" || die "PUBLIC_IP must be a valid IPv4 address"
    iface="${PUBLIC_IFACE:-$(detect_iface)}"
    [ -n "$iface" ] || die "could not detect public interface; set PUBLIC_IFACE"
    validate_interface "$iface"

    client_private="$(wg genkey)"
    client_public="$(printf '%s' "$client_private" | wg pubkey)"
    psk="$(wg genpsk)"
    enable_forwarding
    open_firewall_port "$WG_ENTRY_PORT"
    open_forwarding_rules entry "$iface"
    write_entry_configs "$public_ip" "$exit_public" "$endpoint" "$client_private" \
        "$client_public" "$psk" "$(<"$entry_key")" "$(<"$link_key")" "$iface"
    systemctl daemon-reload
    systemctl enable "wg-quick@${WG_LINK_IF}" "wg-quick@${WG_ENTRY_IF}" >/dev/null
    systemctl restart "wg-quick@${WG_LINK_IF}" || die "failed to start ${WG_LINK_IF}"
    systemctl restart "wg-quick@${WG_ENTRY_IF}" || die "failed to start ${WG_ENTRY_IF}"
    write_client_conf "$OUT_FILE" "$client_private" \
        "$(printf '%s' "$(<"$entry_key")" | wg pubkey)" "$psk" "$public_ip"
    log "Laptop config: $OUT_FILE"
    warn "The laptop config contains a private key. Transfer it securely."
}

configure_exit() {
    local entry_public="${ENTRY_LINK_PUBLIC_KEY:-}" iface
    valid_key "$entry_public" || die "set ENTRY_LINK_PUBLIC_KEY to the VPS1-to-VPS2 public key"
    local exit_key
    exit_key="$(key_path "$WG_EXIT_IF")"
    [ -s "$exit_key" ] || die "run prepare exit first"
    check_fresh_config "${CHAIN_CONF_DIR}/${WG_EXIT_IF}.conf"
    iface="${PUBLIC_IFACE:-$(detect_iface)}"
    [ -n "$iface" ] || die "could not detect public interface; set PUBLIC_IFACE"
    validate_interface "$iface"
    enable_forwarding
    open_firewall_port "$WG_LINK_PORT"
    open_forwarding_rules exit "$iface"
    write_exit_config "$entry_public" "$(<"$exit_key")" "$iface"
    systemctl enable "wg-quick@${WG_EXIT_IF}" >/dev/null
    systemctl restart "wg-quick@${WG_EXIT_IF}" || die "failed to start ${WG_EXIT_IF}"
}

usage() {
    cat <<'EOF'
Usage:
  vps-chain-setup.sh prepare entry|exit
  vps-chain-setup.sh configure entry|exit

Prepare prints the public key(s) to exchange with the other VPS.
Configure environment:
  entry: EXIT_PUBLIC_KEY, EXIT_ENDPOINT, PUBLIC_IP (optional), OUT_FILE (optional)
  exit:  ENTRY_LINK_PUBLIC_KEY
Optional: PUBLIC_IFACE, WG_DNS, WG_ENTRY_PORT, WG_LINK_PORT, WG_ROUTE_TABLE, FORCE=1
EOF
}

main() {
    local action="${1:-}" role="${2:-}"
    [ "$#" -eq 2 ] || { usage >&2; exit 2; }
    need_root
    validate_settings
    install_wireguard
    case "$action:$role" in
        prepare:entry|prepare:exit) prepare_role "$role" ;;
        configure:entry) configure_entry ;;
        configure:exit) configure_exit ;;
        *) usage >&2; exit 2 ;;
    esac
}

if [[ "${BASH_SOURCE[0]:-$0}" == "$0" ]]; then
    main "$@"
fi
