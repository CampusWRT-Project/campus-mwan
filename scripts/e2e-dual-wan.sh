#!/usr/bin/env bash
# SPDX-License-Identifier: MIT
# Isolated 3-netns Dual-WAN live kernel E2E test suite for campus-mwan.
# Verifies: clsact attach, auto ip-rule/route/rp_filter sync, TCP/ICMP/HTTP probes,
# failover + recovery, LPM CIDR pin, per-client pin, SIGHUP weighted 3:1 load balance,
# SIGHUP lowest-RTT selection under netem delay, and clean SIGTERM teardown.
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "$0")/.." && pwd)"
MWAN_BIN="${MWAN_BIN:-$ROOT_DIR/target/release/mwan-core}"
MWAN_EBPF="${MWAN_EBPF:-$ROOT_DIR/openwrt/campus-mwan/files/mwan-ebpf}"

if [ "$(id -u)" -ne 0 ]; then
    echo "error: run as root (sudo $0)" >&2
    exit 1
fi
if [ ! -x "$MWAN_BIN" ] || [ ! -s "$MWAN_EBPF" ]; then
    echo "error: build mwan-ebpf and mwan-core first:" >&2
    echo "  cargo run -p xtask -- build-ebpf --release && cargo build -p mwan-core --release" >&2
    exit 1
fi

PASS=0
FAIL=0
pass() { echo "  [PASS] $1"; PASS=$((PASS + 1)); }
fail() { echo "  [FAIL] $1"; FAIL=$((FAIL + 1)); }

MWAN_PID=""
SRV_PID=""
TMP_DIR="$(mktemp -d "${TMPDIR:-/tmp}"/campus-mwan-e2e.XXXXXXXX)"
export CAMPUSWRT_OWNER_LEASE="$TMP_DIR/owner-lease.json" CAMPUSWRT_LOCK_DIR="$TMP_DIR/locks"
export CAMPUSWRT_LOCK_DIR="$TMP_DIR/locks" CAMPUSWRT_BUDGET_FILE="$TMP_DIR/budget.json"
wait_mwan() {
    python3 "$ROOT_DIR/scripts/wait_mwan.py" "$TMP_DIR" "$MWAN_PID" "$@" || {
        cat "$TMP_DIR/mwan.log" "$TMP_DIR/receipt.json" >&2
        return 1
    }
}
created_namespaces=()
# Keep local test requests inside the namespace, even on hosts with a proxy.
export NO_PROXY='*' no_proxy='*'

cleanup() {
    set +e
    [ -n "$MWAN_PID" ] && kill -TERM "$MWAN_PID" 2>/dev/null && wait "$MWAN_PID" 2>/dev/null
    [ -n "$SRV_PID" ] && kill -TERM "$SRV_PID" 2>/dev/null && wait "$SRV_PID" 2>/dev/null
    local ns
    for ns in "${created_namespaces[@]}"; do
        ip netns del "$ns"
    done
    rm -rf -- "$TMP_DIR"
}
trap cleanup EXIT

# A name collision aborts setup without deleting an existing namespace.
for ns in ns_mw_lan ns_mw_rtr ns_mw_isp; do
    ip netns add "$ns"
    created_namespaces+=("$ns")
    ip -n "$ns" link set lo up
done

# LAN <-> Router bridge
ip -n ns_mw_lan link add veth_lan_c type veth peer name veth_lan_r netns ns_mw_rtr

ip -n ns_mw_rtr link add br_mw_lan type bridge
ip -n ns_mw_rtr link set veth_lan_r master br_mw_lan
ip -n ns_mw_rtr link set veth_lan_r up
ip -n ns_mw_rtr link set br_mw_lan up
ip -n ns_mw_rtr addr add 192.168.200.1/24 dev br_mw_lan

ip -n ns_mw_lan link set veth_lan_c up
ip -n ns_mw_lan addr add 192.168.200.10/24 dev veth_lan_c
ip -n ns_mw_lan addr add 192.168.200.20/24 dev veth_lan_c
ip -n ns_mw_lan route add default via 192.168.200.1 dev veth_lan_c

# Router <-> ISP WAN1 & WAN2
ip -n ns_mw_rtr link add veth_w1_r type veth peer name veth_w1_i netns ns_mw_isp

ip -n ns_mw_rtr link add veth_w2_r type veth peer name veth_w2_i netns ns_mw_isp

ip -n ns_mw_rtr link set veth_w1_r up
ip -n ns_mw_rtr addr add 10.99.1.2/24 dev veth_w1_r
ip -n ns_mw_rtr link set veth_w2_r up
ip -n ns_mw_rtr addr add 10.99.2.2/24 dev veth_w2_r
ip -n ns_mw_rtr route add default via 10.99.1.1 dev veth_w1_r metric 10
ip -n ns_mw_rtr route add default via 10.99.2.1 dev veth_w2_r metric 20

ip -n ns_mw_isp link set veth_w1_i up
ip -n ns_mw_isp addr add 10.99.1.1/24 dev veth_w1_i
ip -n ns_mw_isp link set veth_w2_i up
ip -n ns_mw_isp addr add 10.99.2.1/24 dev veth_w2_i
ip -n ns_mw_isp addr add 203.0.113.50/32 dev lo
ip -n ns_mw_isp addr add 203.0.113.99/32 dev lo

# Enable forwarding & SNAT MASQUERADE on router (strict all.rp_filter=1 to verify loose override)
ip netns exec ns_mw_rtr sysctl -q -w net.ipv4.ip_forward=1
ip netns exec ns_mw_rtr sysctl -q -w net.ipv4.conf.all.rp_filter=1
ip netns exec ns_mw_rtr nft -f - <<'EOF'
table ip nat {
    chain postrouting {
        type nat hook postrouting priority 100; policy accept;
        oifname "veth_w1_r" masquerade
        oifname "veth_w2_r" masquerade
    }
}
EOF

# Lightweight HTTP source-IP echo server inside ns_mw_isp (binds 0.0.0.0:8080)
cat > "$TMP_DIR/echo_srv.py" <<'PYEOF'
import http.server, socketserver, sys
from pathlib import Path

class H(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        if self.path in ('/redirect','/wrong','/exact'):
            self.send_response({'/redirect':302,'/wrong':200,'/exact':204}[self.path])
            self.send_header("Content-Length","0")
            self.end_headers()
            return
        body = (self.client_address[0] + "\n").encode()
        self.send_response(200)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)
    def do_HEAD(self):
        self.send_response(200)
        self.send_header("Content-Length", "0")
        self.end_headers()
    def log_message(self, *args):
        pass

class S(socketserver.ThreadingMixIn, http.server.HTTPServer):
    allow_reuse_address = True
    daemon_threads = True

server = S(("0.0.0.0", 8080), H)
Path(sys.argv[1]).touch()
server.serve_forever()
PYEOF

ip netns exec ns_mw_isp python3 "$TMP_DIR/echo_srv.py" "$TMP_DIR/listening" &
SRV_PID=$!
python3 "$ROOT_DIR/scripts/wait_mwan.py" "$TMP_DIR" "$SRV_PID" server

# Initial policy: failover mode, WAN1 (tcp probe) metric 10, WAN2 (icmp probe) metric 20
# + LPM pin 203.0.113.99/32 -> wan2, + Client pin 192.168.200.20 -> wan2
cat > "$TMP_DIR/policy.conf" <<'EOF'
enabled=1
mode=failover
sticky_mode=dst
sticky_timeout_s=600
lan_ip=192.168.200.1
lan_mask=255.255.255.0
preserve_mark=0
manage_routes=1
flush_ct_on_fail=0

wan wan1 veth_w1_r 3 10 1000 tcp 203.0.113.50:8080 400 250 3 2 -
wan wan2 veth_w2_r 1 20 1001 icmp 203.0.113.50 400 250 3 2 -
capacity wan1 shared 12500000 2500000 12500000 2500000
capacity wan2 shared 6250000 1250000 12500000 2500000

lpm 203.0.113.99/32 pin wan2 1
client 192.168.200.20 pin wan2 1
EOF

# Check the daemon holds both locks even for readback and teardown. The
# namespace-local fault injector can deny only read-only route lookups.
mkdir "$TMP_DIR/bin"
cat > "$TMP_DIR/bin/ip" <<'EOF'
#!/bin/sh
for lock in campuswrt-owner.lock campusmwan-route.lock; do
    if flock -n "$CAMPUSWRT_LOCK_DIR/$lock" true; then
        echo "missing $lock during ip $*" >> "$MW_TEST_DIR/unguarded"
        exit 1
    fi
done
case "$*" in
    "-4 -N route get "*" mark "*) [ ! -f "$MW_TEST_DIR/deny-lookup" ] || exit 1 ;;
esac
exec "$MW_REAL_IP" "$@"
EOF
chmod 700 "$TMP_DIR/bin/ip"
echo "=== Starting mwan-core in ns_mw_rtr ==="
ip netns exec ns_mw_rtr env MW_TEST_DIR="$TMP_DIR" MW_REAL_IP="$(command -v ip)" PATH="$TMP_DIR/bin:$PATH" "$MWAN_BIN" \
    --ebpf "$MWAN_EBPF" \
    --iface br_mw_lan \
    --config "$TMP_DIR/policy.conf" \
    --stats-file "$TMP_DIR/stats.json" \
    --stats-interval-ms 500 > "$TMP_DIR/mwan.log" 2>&1 &
MWAN_PID=$!

wait_mwan 1 1 applied ok probes
cat "$TMP_DIR/mwan.log"

# Test 1: eBPF attach (TCX on Linux >= 6.6 or clsact on < 6.6) + ip rule + route tables + rp_filter + probes
is_mwan_attached() {
    if command -v bpftool >/dev/null 2>&1 && \
       ip netns exec ns_mw_rtr bpftool net show dev br_mw_lan 2>/dev/null | grep -q "mwan_lan_ingres"; then
        return 0
    fi
    if ip netns exec ns_mw_rtr tc filter show dev br_mw_lan ingress 2>/dev/null | grep -q "mwan_lan_ingres"; then
        return 0
    fi
    return 1
}

if is_mwan_attached; then
    pass "eBPF mwan_lan_ingress attached to br_mw_lan ingress (Linux $(uname -r))"
else
    fail "eBPF mwan_lan_ingress not found on br_mw_lan"
    ip netns exec ns_mw_rtr bpftool net show dev br_mw_lan 2>&1 || true
    ip netns exec ns_mw_rtr tc filter show dev br_mw_lan ingress 2>&1 || true
fi

if ip -n ns_mw_rtr rule show | grep -q "0x4000000/0xfc000000 lookup 1000" && \
   ip -n ns_mw_rtr rule show | grep -q "0x8000000/0xfc000000 lookup 1001" && \
   ip -n ns_mw_rtr rule show | grep -q "suppress_prefixlength 0"; then
    pass "Automatic ip rule fwmark (1000/1001) + suppress_prefixlength 0 configured"
else
    fail "ip rule sync missing expected entries"
    ip -n ns_mw_rtr rule show
fi

if [ "$(ip netns exec ns_mw_rtr cat /proc/sys/net/ipv4/conf/veth_w2_r/rp_filter)" = "2" ]; then
    pass "Loose rp_filter=2 automatically applied on WAN interfaces"
else
    fail "rp_filter not set to 2"
fi

python3 - "$TMP_DIR/stats.json" <<'PYEOF'
import json, sys
d = json.load(open(sys.argv[1]))
assert d["global"]["healthy_wans"] == 2, f"expected 2 healthy wans: {d}"
assert d["wans"][0]["up"] and d["wans"][0]["rtt_ms"] > 0, f"wan1 tcp probe failed: {d['wans'][0]}"
assert d["wans"][1]["up"] and d["wans"][1]["rtt_ms"] > 0, f"wan2 icmp probe failed: {d['wans'][1]}"
print(f"  probed rtt: wan1(tcp)={d['wans'][0]['rtt_ms']}ms, wan2(icmp)={d['wans'][1]['rtt_ms']}ms")
PYEOF
pass "TCP (wan1) and ICMP (wan2) SO_BINDTODEVICE+SO_MARK probes both UP with RTT > 0"

# Exercise the very same private records consumed by init, LuCI and QoS.
PYTHONPATH="$ROOT_DIR/scripts" python3 -B - "$TMP_DIR" "$MWAN_BIN" "$MWAN_PID" <<'PYEOF'
import json, stat, subprocess, sys
from pathlib import Path
from wait_mwan import wait_for
root = Path(sys.argv[1])
def record(name, cap):
    path = root / name
    assert stat.S_IMODE(path.stat().st_mode) == 0o600 and path.stat().st_uid == 0
    assert path.stat().st_size <= cap
    return json.loads(path.read_bytes())
receipt = record("receipt.json", 4096)
assert receipt["schema_version"] == 1 and receipt["ready"], receipt
assert receipt["applied_generation"] == receipt["desired_generation"] == 1
assert all(receipt["checks"][key] is True for key in ("routes","rules","guard","schedule","maps","links","local_out"))
subprocess.run([sys.argv[2], "--stats-file", str(root/"stats.json"), "--check-receipt", receipt["request_id"]], check=True)
def snapshot():
    stats = record("stats.json", 65536)
    assert stats["schema_version"] == 2 and stats["validity"]["topology"], stats
    assert stats["operation_id"] == receipt["operation_id"]
    assert stats["abi_version"] == 3 and receipt["link"]["program_id"] > 0
    assert stats["local_out"]["table"] == 1000 and stats["groups"][0]["dl_Bps"] == 12500000
    assert stats["instance_id"] == receipt["instance_id"]
    assert stats["instance_start_ms"] <= stats["monotonic_ms"] <= stats["published_ms"]
    assert stats["validity"]["capacity"] and stats["wans"][1]["ul_Bps"] == 1250000
    for section in [stats["global"], *stats["wans"]]:
        for key, value in section["counters_u64"].items():
            assert value is None or value == str(section[key])
    return stats
first = snapshot()
for src, dst, expected in [("192.168.200.10","203.0.113.50",0),("192.168.200.10","203.0.113.99",1),("192.168.200.20","203.0.113.50",1)]:
    query = json.dumps(dict(generation=1,family=4,src=src,dst=dst,protocol=6,sport=10001,dport=8080))
    result = json.loads(subprocess.check_output([sys.argv[2],"--stats-file",str(root/"stats.json"),"explain_selection",query]))
    assert result["simulated_slot"] == expected and result["actual_sticky"] == "unknown", result
def advanced():
    current = snapshot()
    if current["seq"] > first["seq"] and current["monotonic_ms"] > first["monotonic_ms"]:
        return current
second = wait_for(sys.argv[3], advanced, "newer seq and monotonic_ms")
assert second["seq"] > first["seq"] and second["monotonic_ms"] > first["monotonic_ms"]
for key in ("sticky_hits","sticky_misses","client_hits","lpm_hits"):
    assert first["global"][key] == second["global"][key]
print("  receipt checks=7/7, seq", first["seq"], "->", second["seq"], "predictions=3/3, sticky delta=0")
PYEOF
pass "applied receipt + monotonic stats + synthetic cold election"

if [ -n "${UCODE:-}" ]; then
    MWAN_LIVE_DIR="$TMP_DIR" python3 "$ROOT_DIR/scripts/check-rpc.py"
    pass "ucode validates live owner PID, private snapshots and explain socket"
fi

# Test 2: Failover primary + sticky hits
W1_OK=0
for _ in 1 2 3 4 5; do
    SRC=$(ip netns exec ns_mw_lan curl -s --max-time 2 --interface 192.168.200.10 http://203.0.113.50:8080/)
    [ "$SRC" = "10.99.1.2" ] && W1_OK=$((W1_OK + 1))
done
if [ "$W1_OK" -eq 5 ]; then
    pass "Failover primary: 5/5 requests from 192.168.200.10 exited WAN1 (10.99.1.2)"
else
    fail "Failover primary expected 5/5 via 10.99.1.2, got $W1_OK"
fi

# Test 3: LPM CIDR pin (203.0.113.99/32 -> wan2)
LPM_SRC=$(ip netns exec ns_mw_lan curl -s --max-time 2 --interface 192.168.200.10 http://203.0.113.99:8080/)
if [ "$LPM_SRC" = "10.99.2.2" ]; then
    pass "LPM CIDR rule: 203.0.113.99/32 pinned cleanly to WAN2 (10.99.2.2)"
else
    fail "LPM CIDR rule expected 10.99.2.2, got '$LPM_SRC'"
fi

# Test 4: Per-client LAN IP pin (192.168.200.20 -> wan2)
CLI_SRC=$(ip netns exec ns_mw_lan curl -s --max-time 2 --interface 192.168.200.20 http://203.0.113.50:8080/)
if [ "$CLI_SRC" = "10.99.2.2" ]; then
    pass "Per-client LAN rule: 192.168.200.20 pinned cleanly to WAN2 (10.99.2.2)"
else
    fail "Per-client LAN rule expected 10.99.2.2, got '$CLI_SRC'"
fi

wait_mwan 1 1 applied ok counters
python3 - "$TMP_DIR/stats.json" <<'PYEOF'
import json, sys
g = json.load(open(sys.argv[1]))["global"]
assert g["sticky_hits"] > 0, f"sticky_hits=0: {g}"
assert g["lpm_hits"] > 0, f"lpm_hits=0: {g}"
assert g["client_hits"] > 0, f"client_hits=0: {g}"
print(f"  counters: sticky_hits={g['sticky_hits']} lpm_hits={g['lpm_hits']} client_hits={g['client_hits']}")
PYEOF
pass "BPF telemetry counters recorded sticky_hits, lpm_hits, and client_hits"

# Test 5: Simulate upstream blackhole on WAN1 -> automatic failover to WAN2 -> recovery
echo "=== Simulating WAN1 upstream blackhole ==="
ip netns exec ns_mw_isp nft -f - <<'EOF'
table ip blk {
    chain input {
        type filter hook input priority 0; policy accept;
        iifname "veth_w1_i" drop
    }
}
EOF
wait_mwan 1 1 applied ok down

FO_SRC=$(ip netns exec ns_mw_lan curl -s --max-time 2 --interface 192.168.200.10 http://203.0.113.50:8080/)
wait_mwan 1 1 applied ok rerouted
if [ "$FO_SRC" = "10.99.2.2" ]; then
    pass "Automatic failover: WAN1 blackholed -> traffic immediately rerouted to WAN2 (10.99.2.2)"
else
    fail "Automatic failover expected 10.99.2.2, got '$FO_SRC'"
fi

python3 - "$TMP_DIR/stats.json" <<'PYEOF'
import json, sys
d = json.load(open(sys.argv[1]))
assert d["wans"][0]["up"] is False, f"wan1 should be DOWN: {d['wans'][0]}"
assert d["wans"][1]["up"] is True, f"wan2 should be UP: {d['wans'][1]}"
assert d["global"]["failover_reroutes"] > 0, f"expected failover_reroutes>0: {d['global']}"
print(f"  failover verified: wan1.up=False, failover_reroutes={d['global']['failover_reroutes']}")
PYEOF
pass "Prober marked wan1 DOWN and eBPF recorded failover_reroutes > 0"

ip netns exec ns_mw_isp nft delete table ip blk
wait_mwan 1 1 applied ok recovered
python3 - "$TMP_DIR/stats.json" <<'PYEOF'
import json, sys
d = json.load(open(sys.argv[1]))
assert d["wans"][0]["up"] is True, f"wan1 failed to recover UP: {d['wans'][0]}"
PYEOF
pass "WAN1 recovered automatically to UP after upstream restoration"

# Test 6: SIGHUP hot-reload to weighted (3:1) + sticky_mode=flow
echo "=== Hot-reloading via SIGHUP -> weighted (3:1) + sticky_mode=flow ==="
cat > "$TMP_DIR/policy.conf" <<'EOF'
enabled=1
mode=weighted
sticky_mode=flow
sticky_timeout_s=60
lan_ip=192.168.200.1
lan_mask=255.255.255.0
preserve_mark=0
manage_routes=1
flush_ct_on_fail=0

wan wan1 veth_w1_r 3 10 1000 tcp 203.0.113.50:8080 400 250 3 2 -
wan wan2 veth_w2_r 1 20 1001 icmp 203.0.113.50 400 250 3 2 -
capacity wan1 shared 12500000 2500000 12500000 2500000
capacity wan2 shared 6250000 1250000 12500000 2500000
EOF
kill -HUP "$MWAN_PID"
wait_mwan 2 2 applied ok

C1=0
C2=0
for ((i = 0; i < 40; i++)); do
    SRC=$(ip netns exec ns_mw_lan curl -s --max-time 2 --interface 192.168.200.10 http://203.0.113.50:8080/)
    if [ "$SRC" = "10.99.1.2" ]; then C1=$((C1 + 1)); fi
    if [ "$SRC" = "10.99.2.2" ]; then C2=$((C2 + 1)); fi
done
echo "  weighted 3:1 split across 40 flows -> WAN1=$C1, WAN2=$C2"
if [ "$C1" -ge 15 ] && [ "$C2" -ge 3 ] && [ "$((C1 + C2))" -eq 40 ] && [ "$C1" -gt "$C2" ]; then
    pass "Weighted 3:1 load balance distributed 40 flows across both WANs (WAN1=$C1, WAN2=$C2)"
else
    fail "Weighted 3:1 unexpected split: WAN1=$C1, WAN2=$C2"
fi

# Test 7: SIGHUP hot-reload to lowest_rtt + HTTP probe on WAN1 + netem 60ms delay on WAN1
echo "=== Hot-reloading via SIGHUP -> lowest_rtt + HTTP probe + netem 60ms on WAN1 ==="
ip netns exec ns_mw_isp tc qdisc add dev veth_w1_i root netem delay 60ms
cat > "$TMP_DIR/policy.conf" <<'EOF'
enabled=1
mode=lowest_rtt
sticky_mode=flow
sticky_timeout_s=60
lan_ip=192.168.200.1
lan_mask=255.255.255.0
preserve_mark=0
manage_routes=1
flush_ct_on_fail=0

wan wan1 veth_w1_r 1 10 1000 http http://203.0.113.50:8080/health 350 250 3 2 -
wan wan2 veth_w2_r 1 20 1001 tcp 203.0.113.50:8080 350 250 3 2 -
EOF
kill -HUP "$MWAN_PID"
wait_mwan 3 3 applied ok latency

python3 - "$TMP_DIR/stats.json" <<'PYEOF'
import json, sys
d = json.load(open(sys.argv[1]))
r1 = d["wans"][0]["rtt_ms"]
r2 = d["wans"][1]["rtt_ms"]
print(f"  lowest_rtt measured: wan1(http+netem60ms)={r1}ms, wan2(tcp)={r2}ms")
assert d["wans"][0]["up"] and r1 > 20.0, f"expected wan1 http rtt > 20ms: {d['wans'][0]}"
assert d["wans"][1]["up"] and r2 < r1, f"expected wan2 faster than wan1: {d['wans']}"
PYEOF
pass "HTTP probe + netem measured WAN1 higher RTT than WAN2"

LR_W2=0
for ((i = 0; i < 10; i++)); do
    SRC=$(ip netns exec ns_mw_lan curl -s --max-time 2 --interface 192.168.200.10 http://203.0.113.50:8080/)
    [ "$SRC" = "10.99.2.2" ] && LR_W2=$((LR_W2 + 1))
done
if [ "$LR_W2" -eq 10 ]; then
    pass "Lowest-RTT mode routed 10/10 flows via lower-latency WAN2 (10.99.2.2)"
else
    fail "Lowest-RTT expected 10/10 via WAN2, got $LR_W2"
fi

# Test 8: Clean SIGTERM shutdown & teardown of ip rules + clsact filter
# A rejected request must keep the previous revision and never imply readiness.
printf 'mode=bad\n' >> "$TMP_DIR/policy.conf"
kill -HUP "$MWAN_PID"
wait_mwan 4 3 rejected invalid_policy
python3 - "$TMP_DIR/receipt.json" <<'PYEOF'
import json, sys
r = json.load(open(sys.argv[1]))
assert not r["ready"] and r["applied_generation"] == 3 and r["desired_generation"] == 4, r
print("  rejected request: desired=4 applied=3 ready=false")
PYEOF
pass "failed policy preserves last verified revision"

# Return a 302 and wrong body through the real marked WAN socket.
sed -i '/^mode=bad/d;s|http://203.0.113.50:8080/health|http://203.0.113.50:8080/redirect,http://203.0.113.99:8080/wrong|' "$TMP_DIR/policy.conf"
echo "service wan1 204" >> "$TMP_DIR/policy.conf"
kill -HUP "$MWAN_PID"
wait_mwan 5 5 applied ok captive_suspected
python3 - "$TMP_DIR/stats.json" <<'PYEOF'
import json, sys
d = json.load(open(sys.argv[1]))
wan = d["wans"][0]
assert wan["link"] == "up" and wan["service"] == "captive_suspected" and wan["up"], wan
assert d["applied_generation"] == 5, d
PYEOF
pass "302 + unexpected 200 preserve transport, signal captive after three windows"

sed -i 's|8080/wrong|8080/exact|' "$TMP_DIR/policy.conf"
kill -HUP "$MWAN_PID"
wait_mwan 6 6 applied ok usable
python3 - "$TMP_DIR/stats.json" <<'PYEOF'
import json, sys
d = json.load(open(sys.argv[1]))
assert d["wans"][0]["service"] == "usable" and d["applied_generation"] == 6, d
PYEOF
pass "exact 204 alternate proves service"

touch "$TMP_DIR/deny-lookup"
kill -HUP "$MWAN_PID"
wait_mwan 7 6 failed readback_failed
python3 - "$TMP_DIR/receipt.json" <<'PYEOF'
import json, sys
r = json.load(open(sys.argv[1]))
assert r["phase"] == "failed" and r["ready"] is False and r["applied_generation"] == 6 and r["desired_generation"] == 7, r
PYEOF
pass "failed kernel route lookup retained applied revision 6"

# Block a real reload, compare kernel state, then allow the same operation to retry.
exec 9>"$CAMPUSWRT_LOCK_DIR/campusmwan-route.lock"
flock -w 3 9
ip -n ns_mw_rtr -4 -N route show table all proto 242 > "$TMP_DIR/before.routes"
ip -n ns_mw_rtr -4 -N rule show > "$TMP_DIR/before.rules"
rm "$TMP_DIR/deny-lookup"
sed -i 's/ 1001 tcp / 1201 tcp /' "$TMP_DIR/policy.conf"
kill -HUP "$MWAN_PID"
wait_mwan 8 6 failed lock_busy
ip -n ns_mw_rtr -4 -N route show table all proto 242 | cmp - "$TMP_DIR/before.routes"
ip -n ns_mw_rtr -4 -N rule show | cmp - "$TMP_DIR/before.rules"
flock -u 9
exec 9>&-
wait_mwan 8 8 applied ok
ip -n ns_mw_rtr -4 -N route show table 1201 proto 242 | grep -q '^default'
pass "lock_busy retained revision 6 and all kernel tuples, retry applied revision 8"

echo "=== Verifying clean SIGTERM teardown ==="
kill -TERM "$MWAN_PID"
wait "$MWAN_PID" || fail "mwan-core exited unsuccessfully on SIGTERM"
MWAN_PID=""

if [ -s "$TMP_DIR/unguarded" ]; then
    cat "$TMP_DIR/unguarded" >&2
    exit 1
fi
pass "daemon ip calls held owner and route locks through cleanup"

if ! ip -n ns_mw_rtr rule show | grep -q "0x4000000/0xfc000000" && \
   ! ip -n ns_mw_rtr rule show | grep -q "0x8000000/0xfc000000" && \
   ! is_mwan_attached; then
    pass "Clean SIGTERM teardown removed ip rules and detached eBPF classifier"
else
    fail "Leftover ip rules or eBPF classifier after SIGTERM"
    ip -n ns_mw_rtr rule show
    ip netns exec ns_mw_rtr bpftool net show dev br_mw_lan 2>&1 || true
    ip netns exec ns_mw_rtr tc filter show dev br_mw_lan ingress 2>&1 || true
fi

echo "=== Daemon log ==="
cat "$TMP_DIR/mwan.log"
echo "=== SUMMARY: PASS=$PASS FAIL=$FAIL ==="
[ "$FAIL" -eq 0 ]
