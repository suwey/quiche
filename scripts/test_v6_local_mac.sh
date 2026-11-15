#!/bin/bash
# Local macOS verification of the three TUN address-family modes:
#   v4    — v4-only tunnel (10.0.0.1/24): leak guard ON (physical en0 has a
#           real global v6), fake-ip A answers, AAAA answered EMPTY (the
#           DnsHijack::v6_plane gate), v6 egress must fail fast, no leak.
#   v6    — v6-only tunnel (addr = fdfe:dcba:9876::1/128): v6 capture routes,
#           system DNS switched to the TUN's v6 gateway address so the
#           hijack works without any v4 plane, fake-ip AAAA end-to-end.
#   dual  — 10.0.0.1/24 + addr6(/128): both capture routes, fake-ip on BOTH
#           families, curl -4 and curl -6 both ride the tunnel.
#
# Topology: TUN client → the REAL vless-ws node from ~/config.toml. An
# earlier loopback-anytls server topology was structurally broken: the
# client's DNS hijack re-points the WHOLE system resolver at the hijack,
# so the co-located server resolved destination domains to fake-ips too
# and dialed them straight into the void (every e2e curl timed out). A
# remote node resolves on the far side — no shared-DNS self-poisoning.
#
# Readiness: the script polls the engine's lifecycle phase via
# `<workdir>/engine_status.json` (every StatusEvent::Phase rewrites it).
# `ready` is emitted only AFTER every inbound started — TUN created +
# routing installed + DNS hijack listening — and geo rule-set downloads
# happen in the LoadingRules phase BEFORE that.
#
# DNS probes: all dig calls target the CURRENT system resolver
# (`scutil --dns`), which anywhere re-points into the hijack path — a v4
# tunnel gets 223.5.5.5 (routed into the TUN), a v6-primary tunnel gets
# the TUN's own v6 gateway address. Probing the configured resolver is
# mode-agnostic.
#
# Usage (root needed for utun + routes):
#   sudo scripts/test_v6_local_mac.sh v4|v6|dual|all

set -uo pipefail

MODE="${1:-all}"
REPO="$(cd "$(dirname "$0")/.." && pwd)"
BIN="$REPO/target/debug/anywhere"
WORK="$(mktemp -d /tmp/anywhere-v6-test.XXXXXX)"
chmod 755 "$WORK"
PASS=0; FAIL=0
READY_TIMEOUT=90   # covers geo rule-set downloads on a cold cache
DIG_TIMEOUT=15     # DNS hijack readiness probe budget after `ready`

if [[ $EUID -ne 0 ]]; then
    echo "ERROR: run with sudo (utun + route setup need root)" >&2
    exit 1
fi
if [[ ! -x "$BIN" ]]; then
    echo "building anywhere (debug)..."
    (cd "$REPO/anywhere" && cargo build -p anywhere --bin anywhere) || exit 1
fi

say()  { printf '\n\033[1m== %s ==\033[0m\n' "$*"; }
ok()   { printf '  \033[32mPASS\033[0m %s\n' "$*"; PASS=$((PASS+1)); }
bad()  { printf '  \033[31mFAIL\033[0m %s\n' "$*"; FAIL=$((FAIL+1)); }
note() { printf '  \033[33mNOTE\033[0m %s\n' "$*"; }

CLI_PID=""
# Purge NDP entries for the project's ULA range. Failed NDP resolutions
# leave HOST routes (/128) that OUTRANK every prefix route (::/1, fdfe::/16)
# and survive process exit - a single stale entry permanently blackholes
# that fake-ip across runs.
flush_ndp() {
    # Stale connected route from the /64-prefix era: when the TUN carried
    # fdfe:dcba:9876::1/64, macOS generated `fdfe:dcba:9876::/64 -> utun`;
    # after the interface died the route was RE-HOMED onto en0 and survives
    # every run — its /64 prefix outranks the /16 capture route and swallows
    # every in-subnet destination (DNS fdfe::2, fake-ips) toward en0.
    route -n delete -inet6 fdfe:dcba:9876::/64 2>/dev/null
    # NDP-failed HOST routes (UHLWI en0) from earlier probes: /128, longer
    # than any prefix route — same permanent-blackhole effect per address.
    ndp -an 2>/dev/null | awk '/fdfe:/ {print $1}' \
        | while read -r a; do
            ndp -d "$a" 2>/dev/null
            route -n delete -inet6 "$a" 2>/dev/null
          done
    return 0
}
cleanup() {
    # Kill ANY leaked anywhere process from earlier runs (an old revision
    # leaked per-mode servers that squatted port 8443 for whole rounds and
    # starved every later e2e check).
    pkill -f "$BIN" 2>/dev/null
    [[ -n "$CLI_PID" ]] && kill -TERM "$CLI_PID" 2>/dev/null
    sleep 1
    # Anywhere's TunGuard removes routes on SIGTERM; sweep anyway.
    route -n delete -inet6 ::/1 2>/dev/null
    route -n delete -inet6 8000::/1 2>/dev/null
    flush_ndp
    chmod -R a+rX "$WORK" 2>/dev/null
    echo "=== cleanup done (logs: $WORK) ==="
}
trap cleanup EXIT

# ---------------------------------------------------------------- client ---
client_tun_section() { # $1 = extra tun lines
    cat <<EOF
[[inbounds]]
type = "tun"
tag = "tun-in"
local_direct = false
$1

[[outbounds]]
# Real node from the user's own config (vless + ws): the destination
# domain is resolved on the FAR side, immune to this machine's hijack.
type = "vless"
tag = "proxy"
server = "8.39.125.61:2096"
password = "92fc1fa1-2dc7-42c9-86e5-7261e985aa90"
sni = "openclaw-8jk.pages.dev"

[outbounds.transport]
type = "ws"

[outbounds.transport.ws]
path = "/"
max_early_data = 2048
headers = { Host = "openclaw-8jk.pages.dev" }

[[rules]]
outbound = "proxy"
EOF
}

write_client() { # $1 = mode
    {
        echo "[common]"
        echo "cache_dir = \"$WORK/client-cache\""
        echo ""
        echo '[dns]'
        echo 'fakeip = "198.18.0.0/15"'
        echo 'fakeip_inet6_range = "fdfe:dcba:9876::/64"'
        case "$1" in
            v4)   client_tun_section 'addr = "10.0.0.1/24"' ;;
            # macOS: /128 matters — a /64 on the TUN makes the kernel treat
            # in-subnet fake-ips as on-link neighbours and NDP-hang them (utun
            # has no NDP). /128 routes everything else via the capture routes.
            v6)   client_tun_section 'addr = "fdfe:dcba:9876::1/128"' ;;
            dual) client_tun_section 'addr = "10.0.0.1/24"
addr6 = "fdfe:dcba:9876::1/128"' ;;
        esac
    } > "$WORK/client-$1.toml"
}

# ------------------------------------------------------- readiness waits ---
phase() { # current engine phase (best-effort JSON scrape)
    python3 -c '
import json,sys
try:
    with open(sys.argv[1]) as f: print(json.load(f).get("phase",""))
except Exception:
    print("")
' "$WORK/client-cache/engine_status.json" 2>/dev/null
}

sys_dns() { # the resolver anywhere pointed the system at (hijack path)
    scutil --dns 2>/dev/null \
        | awk '/nameserver\[0\]/ {print $3; exit}'
}

wait_ready() {
    local waited=0
    while (( waited < READY_TIMEOUT )); do
        [[ "$(phase)" == "ready" ]] && return 0
        sleep 1
        waited=$((waited + 1))
    done
    return 1
}

# The fake-ip path answers A (and, on a v6 plane, AAAA) for ANY name —
# readiness = either family responds with its family's fake prefix.
wait_dns_hijack() {
    local waited=0
    while (( waited < DIG_TIMEOUT )); do
        if dig @"$(sys_dns)" +short +time=2 +tries=1 A readiness.probe \
            2>/dev/null | grep -qE '^198\.1[89]\.'
        then
            return 0
        fi
        if dig @"$(sys_dns)" +short +time=2 +tries=1 AAAA readiness.probe \
            2>/dev/null | grep -qE '^fdfe:dcba:9876:'
        then
            return 0
        fi
        sleep 1
        waited=$((waited + 1))
    done
    return 1
}

dump_on_fail() { # diagnostics when startup didn't reach ready
    echo "    --- engine_status.json ---"
    cat "$WORK/client-cache/engine_status.json" 2>/dev/null | sed 's/^/    /'
    echo "    --- client log tail ---"
    tail -12 "$WORK/client-$1.log" 2>/dev/null | sed 's/^/    /'
}

# ---------------------------------------------------------------- runner ---
start_stack() { # $1 = mode
    write_client "$1"
    "$BIN" -c "$WORK/client-$1.toml" > "$WORK/client-$1.log" 2>&1 &
    CLI_PID=$!

    if wait_ready; then
        ok "engine phase → ready (${READY_TIMEOUT}s budget; includes rules download)"
    else
        bad "engine did not reach 'ready' within ${READY_TIMEOUT}s"
        dump_on_fail "$1"
        return 1
    fi
    if wait_dns_hijack; then
        ok "DNS hijack answering (fake-ip probe via $(sys_dns))"
    else
        bad "DNS hijack not answering within ${DIG_TIMEOUT}s (resolver: $(sys_dns))"
        echo "    --- A probe raw ---"
        dig @"$(sys_dns)" +short +time=2 +tries=1 A readiness.probe 2>&1 | sed 's/^/    /'
        echo "    --- AAAA probe raw ---"
        dig @"$(sys_dns)" +short +time=2 +tries=1 AAAA readiness.probe 2>&1 | sed 's/^/    /'
        echo "    --- client log DNS lines ---"
        grep -E "DNS hijack: system DNS|DNS loopback" "$WORK/client-$1.log" 2>/dev/null | sed 's/^/    /'
    fi
}

stop_stack() {
    [[ -n "$CLI_PID" ]] && kill -TERM "$CLI_PID" 2>/dev/null && wait "$CLI_PID" 2>/dev/null
    CLI_PID=""
    sleep 1
}

have_route()      { netstat -rn -f inet6 2>/dev/null | grep -qE "$1"; }
# v4 split check anchored on the TUN interface: macOS clones scoped 0/1
# routes onto every physical interface (0/1 → <gw> en0), which would
# otherwise make this assertion read unrelated system state.
v4_split_installed() {
    netstat -rn -f inet 2>/dev/null \
        | grep -E '^0/1 |^0\.0\.0\.0/1 ' | grep -q "utun"
}
dump_v6_routes()  { netstat -rn -f inet6 2>/dev/null | grep -E '::/1|8000::/1' | sed 's/^/    /'; }
dump_v4_routes()  { netstat -rn -f inet 2>/dev/null | grep -E '^0/1 |^0\.0\.0\.0/1 |^128\.0\.0\.0/1 |^128/1 ' | sed 's/^/    /'; }

fake_v4_answer()  { dig @"$(sys_dns)" +short +time=3 +tries=1 A "$1" 2>/dev/null | grep -qE '^198\.1[89]\.'; }
empty_aaaa()      { [[ -z "$(dig @"$(sys_dns)" +short +time=3 +tries=1 AAAA "$1" 2>/dev/null | grep -v '^$')" ]]; }
fake_v6_answer()  { dig @"$(sys_dns)" +short +time=3 +tries=1 AAAA "$1" 2>/dev/null | grep -qE '^fdfe:dcba:9876:'; }
curl4_ok()        { curl -4 -s --max-time 15 -o /dev/null -w '%{http_code}' "$1" 2>/dev/null | grep -qE '^[23]'; }
curl6_ok()        { curl -6 -s --max-time 15 -o /dev/null -w '%{http_code}' "$1" 2>/dev/null | grep -qE '^[23]'; }
curl6_fast_fail() { # fails, and not by hanging to the timeout
    local t0=$(date +%s)
    curl -6 -s --max-time 8 -o /dev/null 'http://[2400:3200::1]/' 2>/dev/null
    [[ $? -ne 0 && $(($(date +%s) - t0)) -lt 7 ]]
}
no_v6_leak() { # the ipify v6 probe must NOT return the machine's real v6
    local real realout
    real=$(ifconfig en0 2>/dev/null | grep 'inet6 240e:' | head -1 | awk '{print $2}')
    realout=$(curl -6 -s --max-time 8 https://api64.ipify.org 2>/dev/null)
    [[ -z "$realout" || "$realout" != "$real" ]]
}

# ================================================================== mode v4 =
test_v4() {
    say "MODE v4-only (guard active — en0 has real global v6)"
    start_stack v4 || { stop_stack; return; }

    if have_route '^::/1 ' && have_route '^8000::/1 '; then
        ok "guard capture routes installed (::/1 + 8000::/1 → TUN)"
        dump_v6_routes
    else
        bad "guard capture routes missing — full v6 route table:"
        netstat -rn -f inet6 2>/dev/null | head -20 | sed 's/^/    /'
        route -n get -inet6 ::/1 2>&1 | sed 's/^/    /'
    fi

    fake_v4_answer www.qq.com && ok "DNS hijack: A → fake-ip 198.18.x" \
        || bad "DNS hijack A broken"
    empty_aaaa www.qq.com && ok "DNS gate: AAAA → empty NOERROR (v6_plane=false)" \
        || bad "AAAA not empty — fake v6 answered on a v4-only tunnel"
    fake_v6_answer www.qq.com && bad "unexpected fake v6 AAAA" || ok "no fake v6 handed out"

    curl6_fast_fail \
        && ok "v6 connect fails fast (guard capture + ICMPv6 no-route, no hang)" \
        || bad "v6 connect did not fail fast (leak or timeout)"
    no_v6_leak && ok "no real v6 egress (ipify -6 probe blocked)" \
        || bad "REAL V6 LEAKED via ipify"

    curl4_ok http://www.qq.com && ok "v4 e2e through tunnel+real node: HTTP ok" \
        || { bad "v4 e2e failed — verbose curl:"; curl -4 -v --max-time 8 \
             http://www.qq.com 2>&1 | tail -8 | sed 's/^/    /'; }
    stop_stack
}

# ================================================================== mode v6 =
test_v6() {
    say "MODE v6-only (addr = fdfe:dcba:9876::1/128)"
    start_stack v6 || { stop_stack; return; }

    if have_route '^::/1 ' && have_route '^8000::/1 '; then
        ok "v6 capture routes installed"
        dump_v6_routes
    else
        bad "v6 capture routes missing — full v6 route table:"
        netstat -rn -f inet6 2>/dev/null | head -20 | sed 's/^/    /'
    fi
    v4_split_installed \
        && note "v4 capture routes present too (unexpected for v6-primary)" \
        || ok "no v4 capture (v4 traffic keeps the main table — recorded behavior)"

    fake_v6_answer www.qq.com && ok "DNS hijack: AAAA → fake-ip fdfe:: (via v6 DNS)" \
        || bad "DNS hijack AAAA broken"
    fake_v4_answer www.qq.com && note "fake A also answered (client would blackhole on v4-less TUN — known v6-primary caveat)" \
        || ok "no fake A handed out (v4_plane gate)"

    curl6_ok http://www.qq.com && ok "v6 e2e through tunnel+real node: HTTP ok" \
        || { bad "v6 e2e failed — verbose curl + route lookup:"; \
             curl -6 -v --max-time 8 http://www.qq.com 2>&1 | tail -6 | sed 's/^/    /'; \
             route -n get -inet6 fdfe:dcba:9876::8 2>&1 | sed 's/^/    /'; }
    curl4_ok http://www.qq.com \
        && note "v4 still works (goes direct via main table)" \
        || note "v4 to this site failed (fake-A gate + direct path) — recorded caveat"

    stop_stack
}

# ================================================================ mode dual =
test_dual() {
    say "MODE dual-stack (10.0.0.1/24 + addr6/128)"
    start_stack dual || { stop_stack; return; }

    if have_route '^::/1 ' && have_route '^8000::/1 '; then
        ok "v6 capture routes installed"
        dump_v6_routes
    else
        bad "v6 capture routes missing — full v6 route table:"
        netstat -rn -f inet6 2>/dev/null | head -20 | sed 's/^/    /'
    fi
    if v4_split_installed; then
        ok "v4 split routes installed"
        dump_v4_routes
    else
        bad "v4 split routes missing — v4 routes currently visible:"
        dump_v4_routes
    fi

    fake_v4_answer www.qq.com && ok "DNS hijack: A → fake-ip 198.18.x" \
        || bad "DNS hijack A broken"
    fake_v6_answer www.qq.com && ok "DNS gate: AAAA → fake-ip fdfe:: (v6_plane=true)" \
        || bad "fake AAAA missing on a dual-stack tunnel"

    curl4_ok http://www.qq.com && ok "v4 e2e through tunnel: HTTP ok" \
        || { bad "v4 e2e failed — verbose curl:"; curl -4 -v --max-time 8 \
             http://www.qq.com 2>&1 | tail -8 | sed 's/^/    /'; }
    curl6_ok http://www.qq.com && ok "v6 e2e through tunnel: HTTP ok" \
        || { bad "v6 e2e failed — verbose curl + route lookup:"; \
             curl -6 -v --max-time 8 http://www.qq.com 2>&1 | tail -6 | sed 's/^/    /'; \
             route -n get -inet6 fdfe:dcba:9876::8 2>&1 | sed 's/^/    /'; }

    stop_stack
}

flush_ndp
test_v4
test_v6
test_dual

say "RESULT: $PASS passed, $FAIL failed (logs in $WORK)"
exit $(( FAIL > 0 ? 1 : 0 ))
