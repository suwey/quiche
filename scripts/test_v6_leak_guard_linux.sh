#!/bin/bash
# Manually verify the Linux IPv6 leak guard (see tun/platform/linux.rs).
#
# Checklist mirrors scripts/test_v6_leak_guard.sh (macOS):
#   1. ensure a global v6 address on a physical interface (real RA or a
#      doc-space alias),
#   2. observe the same unreachable routes anywhere installs,
#   3. fail-fast check: v6 connects must error immediately (no leak),
#   4. link-local must stay intact (NDP/RA unaffected),
#   5. with anywhere running: DNS must be hijacked (no router-v6 bypass)
#      and v4 traffic still flows through the tunnel.
#
# Run with sudo (ip route needs root):
#   sudo scripts/test_v6_leak_guard_linux.sh [iface]   # default: eth0

set -euo pipefail
IFACE="${1:-eth0}"

if [[ $EUID -ne 0 ]]; then
    echo "ERROR: run with sudo" >&2
    exit 1
fi

cleanup() {
    ip -6 route del unreachable ::/1 2>/dev/null || true
    ip -6 route del unreachable 8000::/1 2>/dev/null || true
    ip -6 addr del 2001:db8::1/64 dev "$IFACE" 2>/dev/null || true
    echo "=== cleanup done (alias + guard routes removed) ==="
}
trap cleanup EXIT

echo "=== 1. Global v6 on $IFACE (2001:db8:: is doc space; skip if RA exists) ==="
if ip -o -6 addr show dev "$IFACE" | grep -qE 'inet6 [23]0'; then
    echo "interface already has a global v6 address (real RA) — no alias needed"
else
    ip -6 addr add 2001:db8::1/64 dev "$IFACE"
fi
ip -o -6 addr show dev "$IFACE"

echo ""
echo "=== 2. Install the same guard routes anywhere installs ==="
ip -6 route replace unreachable ::/1
ip -6 route replace unreachable 8000::/1
ip -6 route show | grep -E '::/1|8000::/1' || true

echo ""
echo "=== 3. Fail-fast check: v6 connect must error immediately ==="
START=$(date +%s%N)
if curl -6 -s --max-time 10 -o /dev/null 'http://[2400:3200::1]/' 2>/dev/null; then
    echo "UNEXPECTED: v6 connect succeeded — guard routes not effective!"
    exit 1
else
    END=$(date +%s%N)
    echo "v6 connect failed as expected (fast-fail, took $(( (END-START)/1000000 ))ms)"
fi

echo ""
echo "=== 4. Link-local must still work (NDP/RA intact) ==="
ip -6 route show | grep -i 'link' | head -3 || true
ping -6 -c 1 -w 2 "fe80::1%$IFACE" 2>/dev/null \
    && echo "link-local ping OK" \
    || echo "(no link-local peer on $IFACE to ping — check 'ip -6 neigh' manually)"

echo ""
echo "=== 5. With anywhere running (v4-only config): DNS + v4 sanity ==="
echo "  - nslookup www.taobao.com 127.0.0.1   # expect a fake-ip 198.18.x answer"
echo "  - ip -6 route get 2400:3200::1        # expect 'unreachable'"
echo "  - curl -4 -s https://api.ipify.org    # expect the proxy/egress address"
echo "(run these against a live anywhere instance, then re-run this script's cleanup)"
