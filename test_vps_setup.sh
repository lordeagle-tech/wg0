#!/usr/bin/env bash
# Tests for vps-setup.sh. Stubs the Linux/system tools so it runs anywhere with bash.
# Validates the generated server + client configs and add-client logic.
set -uo pipefail

HERE="$(cd "$(dirname "$0")" && pwd)"

# WG_CONF is read when vps-setup.sh is sourced, so set it BEFORE sourcing.
TMP="$(mktemp -d)"
export WG_CONF="$TMP/wg0.conf"
export OUT_FILE="$TMP/client1.conf"

# shellcheck source=vps-setup.sh
source "$HERE/vps-setup.sh"
set +e   # keep going so every assertion is reported

fail=0
check() {  # check <file> <literal> <desc>
    if grep -qF -- "$2" "$1"; then printf 'ok   %s\n' "$3"
    else printf 'FAIL %s\n     missing: %s\n' "$3" "$2"; fail=1; fi
}
check_rc() {  # check_rc <code> <desc>
    if [ "$1" -eq 0 ]; then printf 'ok   %s\n' "$2"
    else printf 'FAIL %s (rc=%s)\n' "$2" "$1"; fail=1; fi
}

# --- stubs -----------------------------------------------------------------
PUBLIC_IP="203.0.113.9"
IFACE="eth0"
FAKE_V6=0

# --- public VPS endpoint validation ----------------------------------------
echo "== public VPS endpoint =="
if is_ipv4_address "203.0.113.9" && ! is_ipv4_address "203.0.113.999" \
    && ! is_ipv4_address "vpn.example.com"; then
    echo "ok   accepts IPv4 and rejects invalid endpoints"
else
    echo "FAIL public IPv4 validation"; fail=1
fi

wg() {
    case "${1:-}" in
        genkey)  echo "UFJJVkFURS1LRVktQkFTRTY0LURVTU1ZLVZBTFVFQQ==" ;;
        genpsk)  echo "UFJFU0hBUkVELUtFWS1CQVNFNjQtRFVNTUktVkFMVUU=" ;;
        pubkey)  cat >/dev/null; echo "UFVCTElDLUtFWS1CQVNFNjQtRFVNTUktVkFMVUUAAA==" ;;
        show)
            if [ "${3:-}" = "dump" ]; then
                printf 'private\tserver-public\t51820\toff\n'
                printf 'laptop-public\t(none)\t198.51.100.2:51820\t0.0.0.0/0\t1700000000\t1024\t2048\t25\n'
                printf 'phone-public\t(none)\t198.51.100.3:51820\t0.0.0.0/0\t0\t0\t0\t25\n'
            else
                echo "interface: ${WG_IF}"
            fi
            ;;
        syncconf) cat >/dev/null ;;
        *)       : ;;
    esac
}
systemctl() {
    [ "${1:-}" = "is-active" ] && return 1
    return 0
}
sleep() { :; }
qrencode() { cat >/dev/null; echo "TEST-QR"; }
enable_forwarding() { :; }
open_firewall() { :; }
detect_ipv6() { echo "$FAKE_V6"; }
detect_iface() { echo "eth0"; }
detect_public_ip() { echo "203.0.113.9"; }

# --- IPv4-only fresh setup -------------------------------------------------
echo "== fresh setup (IPv4) =="
FAKE_V6=0
fresh_setup >/dev/null 2>&1
check_rc $? "fresh_setup exits 0"
check "$WG_CONF" "Address = 10.66.66.1/24"          "server address"
check "$WG_CONF" "ListenPort = 51820"              "listen port"
check "$WG_CONF" "MASQUERADE"                      "NAT masquerade rule"
check "$WG_CONF" "AllowedIPs = 10.66.66.2/32"      "server allows client IP"
check "$WG_CONF" "ip6tables -I FORWARD 1 -i %i -j DROP" "IPv6 forwarding is blocked on an IPv4-only server"
if grep -q 'fd42:' "$WG_CONF"; then echo "FAIL no ipv6 expected in v4-only"; fail=1
else echo "ok   no IPv6 in v4-only setup"; fi
check "$OUT_FILE" "AllowedIPs = 0.0.0.0/0, ::/0"  "client full-tunnel (v4 with IPv6 fail-closed)"
check "$OUT_FILE" "Endpoint = 203.0.113.9:51820"   "client endpoint"
check "$OUT_FILE" "DNS = 1.1.1.1, 1.0.0.1"         "client DNS"
check "$OUT_FILE" "PersistentKeepalive = 25"       "client keepalive"
if ! grep -q '::/0' "$OUT_FILE"; then echo "FAIL ::/0 should route IPv6 into v4-only tunnel"; fail=1
else echo "ok   IPv6 is routed into the v4-only tunnel"; fi

# --- Add a client to an IPv4-only setup ------------------------------------
echo "== add-client (IPv4-only server) =="
OUT_FILE="$TMP/phone-v4.conf"
add_client "phone-v4" >/dev/null 2>&1
check_rc $? "add_client (IPv4-only server) exits 0"
check "$OUT_FILE" "AllowedIPs = 0.0.0.0/0, ::/0" "added client routes IPv6 into the tunnel"
check "$WG_CONF" "AllowedIPs = 10.66.66.3/32" "server accepts only the client's IPv4 address"

# --- Dual-stack fresh setup ------------------------------------------------
echo "== fresh setup (IPv4 + IPv6) =="
OUT_FILE="$TMP/client1.conf"
rm -f "$WG_CONF" "$OUT_FILE"
FAKE_V6=1
fresh_setup >/dev/null 2>&1
check_rc $? "fresh_setup (dual-stack) exits 0"
check "$WG_CONF" "Address = 10.66.66.1/24, fd42:42:42::1/64" "server dual address"
check "$WG_CONF" "AllowedIPs = 10.66.66.2/32, fd42:42:42::2/128" "server allows v4+v6"
check "$OUT_FILE" "AllowedIPs = 0.0.0.0/0, ::/0"  "client full-tunnel (v4+v6)"
check "$OUT_FILE" "Address = 10.66.66.2/24, fd42:42:42::2/64" "client dual address"

# --- Add a second client ---------------------------------------------------
echo "== add-client =="
export OUT_FILE="$TMP/phone.conf"
add_client "phone" >/dev/null 2>&1
check_rc $? "add_client exits 0"
check "$WG_CONF" "# Client: phone"                               "server has phone peer"
check "$WG_CONF" "AllowedIPs = 10.66.66.3/32, fd42:42:42::3/128" "phone gets next IP"
check "$OUT_FILE" "AllowedIPs = 0.0.0.0/0, ::/0"                 "phone full-tunnel"
check "$OUT_FILE" "Address = 10.66.66.3/24, fd42:42:42::3/64"    "phone address"
peer_count="$(grep -cF '# Client: phone' "$WG_CONF")"
add_client "phone" >/dev/null 2>&1
check_rc $? "re-adding phone reuses existing peer"
if [ "$(grep -cF '# Client: phone' "$WG_CONF")" = "$peer_count" ]; then
    echo "ok   phone keeps its existing key-to-IP assignment"
else
    echo "FAIL re-adding phone created another peer"; fail=1
fi

# --- Handshake status ------------------------------------------------------
echo "== handshake status =="
cat > "$TMP/status.conf" <<'EOF'
[Interface]
PrivateKey = server-private

# Client: laptop
[Peer]
PublicKey = laptop-public
AllowedIPs = 10.66.66.2/32

# Client: phone
[Peer]
PublicKey = phone-public
AllowedIPs = 10.66.66.3/32
EOF
CONF="$TMP/status.conf"
show_handshakes > "$TMP/status-output.txt"
check "$TMP/status-output.txt" "laptop" "status maps the laptop peer name"
if grep -q '^laptop[[:space:]]' "$TMP/status-output.txt"; then
    echo "ok   device name is cleanly formatted"
else
    echo "FAIL device name has unexpected whitespace"; fail=1
fi
check "$TMP/status-output.txt" "2023-11-14 22:13:20" "status formats last handshake time"
check "$TMP/status-output.txt" "phone" "status maps the phone peer name"
check "$TMP/status-output.txt" "never" "status reports peers that never handshook"
if grep -q "laptop-public\|phone-public\|server-private" "$TMP/status-output.txt"; then
    echo "FAIL status output exposed key material"; fail=1
else
    echo "ok   status output excludes keys"
fi

# --- Phone QR --------------------------------------------------------------
echo "== phone QR =="
print_result "$OUT_FILE" "0.0.0.0/0, ::/0" > "$TMP/phone-output.txt"
check "$TMP/phone-output.txt" "TEST-QR" "QR code output is included"

# --- Permissions -----------------------------------------------------------
echo "== permissions =="
perm="$(stat -c '%a' "$WG_CONF" 2>/dev/null || echo '?')"
if [ "$perm" = "600" ]; then echo "ok   server conf is 600"
else echo "FAIL server conf perm=$perm"; fail=1; fi

rm -rf "$TMP"
echo
[ "$fail" -eq 0 ] && echo "ALL SERVER TESTS PASSED" || echo "SOME TESTS FAILED"
exit "$fail"
