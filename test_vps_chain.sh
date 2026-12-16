#!/usr/bin/env bash
# Tests for the two-hop VPS configuration generator.
set -euo pipefail

HERE="$(cd "$(dirname "$0")" && pwd)"
TMP="$(mktemp -d)"
trap 'rm -rf "$TMP"' EXIT

export CHAIN_CONF_DIR="$TMP/wireguard"
export CHAIN_SYSTEMD_DIR="$TMP/systemd"
export OUT_FILE="$TMP/client1.conf"

# shellcheck source=vps-chain-setup.sh
source "$HERE/vps-chain-setup.sh"

fail=0
check() {
    if grep -qF -- "$2" "$1"; then printf 'ok   %s\n' "$3"
    else printf 'FAIL %s\n     missing: %s\n' "$3" "$2"; fail=1; fi
}

wg() {
    case "${1:-}" in
        genkey) echo "test-private-key" ;;
        pubkey) cat >/dev/null; echo "UFVCTElDLUtFWS1CQVNFNjQtRFVNTUktVkFMVUUAAA==" ;;
        *) return 1 ;;
    esac
}

printf '%s\n' '== key preparation =='
prepare_role entry > "$TMP/prepared-keys.txt"
check "$TMP/prepared-keys.txt" "wg-entry " "entry key is prepared"
check "$TMP/prepared-keys.txt" "wg-link " "inter-VPS key is prepared"
key_mode="$(stat -c '%a' "${CHAIN_CONF_DIR}/${WG_ENTRY_IF}.key" 2>/dev/null || echo '?')"
if [ "$key_mode" = "600" ]; then echo "ok   private key permissions are 600"
else echo "FAIL private key permissions are $key_mode"; fail=1; fi

printf '%s\n' '== client config =='
write_client_conf "$OUT_FILE" "client-private" "entry-public" "client-psk" "203.0.113.10"
check "$OUT_FILE" "Endpoint = 203.0.113.10:51820" "laptop connects to the entry VPS"
check "$OUT_FILE" "AllowedIPs = 0.0.0.0/0, ::/0" "IPv6 is routed into the tunnel"
check "$OUT_FILE" "DNS = 1.1.1.1, 1.0.0.1" "client DNS uses IPv4"

printf '%s\n' '== entry VPS configs =='
write_entry_configs "203.0.113.10" "exit-public" "198.51.100.20:51821" \
    "client-private" "client-public" "client-psk" "entry-private" "link-private" "eth0" \
    >/dev/null
check "${CHAIN_CONF_DIR}/${WG_LINK_IF}.conf" "AllowedIPs = 0.0.0.0/0" "entry sends routes to exit peer"
check "${CHAIN_CONF_DIR}/${WG_ENTRY_IF}.conf" "default dev wg-link metric 100 table 51820" "client traffic uses inter-VPS link"
check "${CHAIN_CONF_DIR}/${WG_ENTRY_IF}.conf" "blackhole default metric 32767 table 51820" "entry fails closed if inter-VPS route disappears"
check "${CHAIN_CONF_DIR}/${WG_ENTRY_IF}.conf" "ip6tables -I FORWARD 1 -i %i -j DROP" "entry drops forwarded IPv6"
check "${CHAIN_CONF_DIR}/${WG_ENTRY_IF}.conf" "ip6tables -I FORWARD 1 -i wg-link -j DROP" "entry drops forwarded IPv6 from the exit link"
if grep -qF 'MASQUERADE' "${CHAIN_CONF_DIR}/${WG_ENTRY_IF}.conf"; then
    echo "FAIL entry VPS must not NAT client traffic"; fail=1
else
    echo "ok   entry VPS does not NAT client traffic"
fi
check "${CHAIN_SYSTEMD_DIR}/wg-quick@${WG_ENTRY_IF}.service.d/override.conf" \
    "Requires=wg-quick@wg-link.service" "entry starts only after the inter-VPS link"

printf '%s\n' '== exit VPS config =='
write_exit_config "entry-link-public" "exit-private" "eth0"
check "${CHAIN_CONF_DIR}/${WG_EXIT_IF}.conf" \
    "AllowedIPs = 10.66.66.0/24, 10.77.77.1/32" "exit routes client replies to entry"
if grep -qF 'Table = off' "${CHAIN_CONF_DIR}/${WG_EXIT_IF}.conf"; then
    echo "FAIL exit peer routes must be installed by wg-quick"; fail=1
else
    echo "ok   exit peer routes are installed"
fi
check "${CHAIN_CONF_DIR}/${WG_EXIT_IF}.conf" \
    "POSTROUTING -s 10.66.66.0/24 -o eth0 -j MASQUERADE" "only exit VPS NATs client traffic"
check "${CHAIN_CONF_DIR}/${WG_EXIT_IF}.conf" \
    "ip6tables -I FORWARD 1 -i %i -j DROP" "exit drops forwarded IPv6"
check "${CHAIN_CONF_DIR}/${WG_EXIT_IF}.conf" \
    "ESTABLISHED,RELATED -j ACCEPT" "exit only accepts return traffic"

config_mode="$(stat -c '%a' "${CHAIN_CONF_DIR}/${WG_ENTRY_IF}.conf" 2>/dev/null || echo '?')"
if [ "$config_mode" = "600" ]; then echo "ok   server config permissions are 600"
else echo "FAIL server config permissions are $config_mode"; fail=1; fi

printf '%s\n' '== network validation =='
if ( WG_CLIENT_NET="10.77.77.0/24"; validate_settings ) 2>/dev/null; then
    echo "FAIL overlapping tunnel networks should be rejected"; fail=1
else
    echo "ok   overlapping tunnel networks are rejected"
fi
if ( WG_CLIENT_IP="10.66.66.255"; validate_settings ) 2>/dev/null; then
    echo "FAIL broadcast client address should be rejected"; fail=1
else
    echo "ok   broadcast client address is rejected"
fi

[ "$fail" -eq 0 ] && echo "ALL TWO-HOP TESTS PASSED" || echo "SOME TWO-HOP TESTS FAILED"
exit "$fail"
