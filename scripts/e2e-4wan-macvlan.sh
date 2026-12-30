#!/usr/bin/env bash
# SPDX-License-Identifier: MIT
# Isolated 3-netns 4-WAN Same-Subnet Macvlan E2E test for campus-mwan.
# Reproduces real single-line campus multi-dial topology (4 macvlans on 1 physical port,
# identical subnet 10.9.212.0/24 & gateway 10.9.212.254) and proves:
# 1) ARP isolation sysctls (arp_ignore=1, arp_announce=2, arp_filter=1) & per-WAN from-IP rules
# 2) Late DHCP gateway convergence (no broken gateway-less route on macvlan; 2s fast sync recovers)
# 3) Duplicate table_id rejection and explicit allocation across 4 WANs
# 4) Uniform 4-way flow distribution across ALL 4 macvlan IPs + real NIC RX/TX byte telemetry
# 5) Clean SIGTERM teardown of all 4 fwmark + source-IP rules and routing tables.
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "$0")/.." && pwd)"
MWAN_BIN="${MWAN_BIN:-$ROOT_DIR/target/release/mwan-core}"
MWAN_EBPF="${MWAN_EBPF:-$ROOT_DIR/openwrt/campus-mwan/files/mwan-ebpf}"

if [ "$(id -u)" -ne 0 ]; then
    echo "error: run as root (sudo $0)" >&2
    exit 1
fi
if [ ! -x "$MWAN_BIN" ] || [ ! -s "$MWAN_EBPF" ]; then
    echo "error: build mwan-ebpf and mwan-core first" >&2
    exit 1
fi

PASS=0
FAIL=0
pass() { echo "  [PASS] $1"; PASS=$((PASS + 1)); }
fail() { echo "  [FAIL] $1"; FAIL=$((FAIL + 1)); }

MWAN_PID=""
SRV_PID=""
TMP_DIR="$(mktemp -d "${TMPDIR:-/tmp}"/campus-mwan-4wan-e2e.XXXXXXXX)"
export CAMPUSWRT_OWNER_LEASE="$TMP_DIR/owner-lease.json" CAMPUSWRT_LOCK_DIR="$TMP_DIR/locks"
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
for ns in ns_m4_lan ns_m4_rtr ns_m4_isp; do
    ip netns add "$ns"
    created_namespaces+=("$ns")
    ip -n "$ns" link set lo up
done

# LAN <-> Router bridge
ip -n ns_m4_lan link add v4_lan_c type veth peer name v4_lan_r netns ns_m4_rtr

ip -n ns_m4_rtr link add br_m4_lan type bridge
ip -n ns_m4_rtr link set v4_lan_r master br_m4_lan
ip -n ns_m4_rtr link set v4_lan_r up
ip -n ns_m4_rtr link set br_m4_lan up
ip -n ns_m4_rtr addr add 192.168.210.1/24 dev br_m4_lan

ip -n ns_m4_lan link set v4_lan_c up
ip -n ns_m4_lan addr add 192.168.210.50/24 dev v4_lan_c
ip -n ns_m4_lan route add default via 192.168.210.1 dev v4_lan_c

# Single physical WAN wire Router <-> Campus Switch/Gateway (10.9.212.254/24)
ip -n ns_m4_rtr link add v4_wan_r type veth peer name v4_wan_i netns ns_m4_isp

ip -n ns_m4_rtr link set v4_wan_r up
ip -n ns_m4_rtr addr add 10.9.212.10/24 dev v4_wan_r
ip -n ns_m4_rtr route add default via 10.9.212.254 dev v4_wan_r metric 10

ip -n ns_m4_isp link set v4_wan_i up
ip -n ns_m4_isp addr add 10.9.212.254/24 dev v4_wan_i
ip -n ns_m4_isp addr add 203.0.113.88/32 dev lo

# Create 4 private macvlans on the single physical parent v4_wan_r (same subnet 10.9.212.0/24)
readonly DEVS=(mdw1 mdm1 mdw2 mdm2)
readonly IPS=(10.9.212.101 10.9.212.102 10.9.212.103 10.9.212.104)
readonly MACS=(00:e0:4c:11:22:01 ac:c1:ee:11:22:02 a4:bb:6d:11:22:03 50:ec:50:11:22:04)

for idx in "${!DEVS[@]}"; do
    dev="${DEVS[idx]}"
    ip_addr="${IPS[idx]}"
    mac="${MACS[idx]}"
    metric=$((100 + idx * 10))
    ip -n ns_m4_rtr link add link v4_wan_r name "$dev" address "$mac" type macvlan mode private
    ip -n ns_m4_rtr link set "$dev" up
    ip -n ns_m4_rtr addr add "${ip_addr}/24" dev "$dev"
    # Deliberately omit mdm2's default route initially to test late-DHCP 2s fast convergence!
    if [ "$dev" != "mdm2" ]; then
        ip -n ns_m4_rtr route add default via 10.9.212.254 dev "$dev" metric "$metric"
    fi
done

ip netns exec ns_m4_rtr sysctl -q -w net.ipv4.ip_forward=1
ip netns exec ns_m4_rtr sysctl -q -w net.ipv4.conf.all.rp_filter=1
ip netns exec ns_m4_rtr nft -f - <<'EOF'
table ip nat {
    chain postrouting {
        type nat hook postrouting priority 100; policy accept;
        oifname { "v4_wan_r", "mdw1", "mdm1", "mdw2", "mdm2" } masquerade
    }
}
EOF

# HTTP echo + 16KB payload server in ns_m4_isp so real NIC RX bytes are non-trivial
cat > "$TMP_DIR/srv.py" <<'PYEOF'
import http.server, socketserver

PAD = b"X" * 16384

class H(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        body = (self.client_address[0] + "\n").encode() + PAD
        self.send_response(200)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)
    def log_message(self, *args):
        pass

class S(socketserver.ThreadingMixIn, http.server.HTTPServer):
    allow_reuse_address = True
    daemon_threads = True

S(("0.0.0.0", 8080), H).serve_forever()
PYEOF

ip netns exec ns_m4_isp python3 "$TMP_DIR/srv.py" &
SRV_PID=$!
sleep 0.4

# Intentionally pass duplicate table_id=1000 on md_w2 and md_m2 to verify rejection before startup.
cat > "$TMP_DIR/policy.conf" <<'EOF'
enabled=1
mode=weighted
sticky_mode=flow
sticky_timeout_s=60
lan_ip=192.168.210.1
lan_mask=255.255.255.0
preserve_mark=0
manage_routes=1
flush_ct_on_fail=0

wan md_w1 mdw1 1 100 1000 tcp 203.0.113.88:8080 400 250 3 2 -
wan md_m1 mdm1 1 110 1001 tcp 203.0.113.88:8080 400 250 3 2 -
wan md_w2 mdw2 1 120 1000 tcp 203.0.113.88:8080 400 250 3 2 -
wan md_m2 mdm2 1 130 1000 tcp 203.0.113.88:8080 400 250 3 2 -
EOF

if "$MWAN_BIN" --check-policy --config "$TMP_DIR/policy.conf"; then
    fail "duplicate table admitted"
    exit 1
fi
pass "duplicate table rejected before setup"
sed -i 's/120 1000 tcp/120 1002 tcp/;s/130 1000 tcp/130 1003 tcp/' "$TMP_DIR/policy.conf"
echo "=== Starting mwan-core with 4 same-subnet macvlans (mdm2 gateway delayed) ==="
ip netns exec ns_m4_rtr "$MWAN_BIN" \
    --ebpf "$MWAN_EBPF" \
    --iface br_m4_lan \
    --config "$TMP_DIR/policy.conf" \
    --stats-file "$TMP_DIR/stats.json" \
    --stats-interval-ms 500 > "$TMP_DIR/mwan.log" 2>&1 &
MWAN_PID=$!
sleep 1.2

# 1. Verify no broken gateway-less route was installed on mdm2 before DHCP arrives
if ip -n ns_m4_rtr route show table 1003 | grep -q "^default dev mdm2"; then
    fail "Broken gateway-less route installed on Ethernet macvlan mdm2"
else
    pass "No broken gateway-less default route installed on macvlan mdm2 before DHCP"
fi

# 2. Verify ARP isolation sysctls
AI=$(ip netns exec ns_m4_rtr cat /proc/sys/net/ipv4/conf/all/arp_ignore)
AA=$(ip netns exec ns_m4_rtr cat /proc/sys/net/ipv4/conf/all/arp_announce)
AF=$(ip netns exec ns_m4_rtr cat /proc/sys/net/ipv4/conf/all/arp_filter)
if [ "$AI" = "1" ] && [ "$AA" = "2" ] && [ "$AF" = "1" ]; then
    pass "Same-subnet ARP isolation sysctls active (arp_ignore=1, arp_announce=2, arp_filter=1)"
else
    fail "ARP sysctls unexpected: ignore=$AI announce=$AA filter=$AF"
fi

# 3. Simulate late DHCP gateway arriving on mdm2 -> verify 2s fast convergence
echo "=== Simulating late DHCP gateway on mdm2 ==="
ip -n ns_m4_rtr route add default via 10.9.212.254 dev mdm2 metric 130
sleep 3.5

# 4. Verify all 4 routing tables (1000..1003 explicit), fwmark rules, and from-IP rules
R_OK=1
for i in "${!DEVS[@]}"; do
    tbl=$((1000 + i))
    dev="${DEVS[i]}"
    ip_addr="${IPS[i]}"
    printf -v mark '0x%x' "$(((i + 1) << 26))"
    if ! ip -n ns_m4_rtr rule show | grep -Fq "fwmark $mark/0xfc000000 lookup $tbl"; then
        echo "  missing fwmark rule for table $tbl"
        R_OK=0
    fi
    if ! ip -n ns_m4_rtr route show table "$tbl" | grep -Fq "10.9.212.0/24 dev $dev"; then
        echo "  missing connected subnet in table $tbl"
        R_OK=0
    fi
    if ! ip -n ns_m4_rtr route show table "$tbl" | grep -Fq "default via 10.9.212.254 dev $dev"; then
        echo "  missing default route in table $tbl for $dev"
        R_OK=0
    fi
    if ! ip -n ns_m4_rtr rule show | grep -Fq "from $ip_addr lookup $tbl"; then
        echo "  missing from $ip_addr lookup $tbl rule"
        R_OK=0
    fi
done
if [ "$R_OK" -eq 1 ]; then
    pass "All 4 explicit tables (T1000..T1003), connected routes, fwmark & from-IP rules verified"
else
    fail "Routing table or ip rule check failed"
    ip -n ns_m4_rtr rule show
    for t in 1000 1001 1002 1003; do echo "-- T$t --"; ip -n ns_m4_rtr route show table $t; done
fi

# 5. Send 120 flows from LAN -> ISP and verify ALL 4 macvlan source IPs carry balanced traffic
echo "=== Running 120 flows across 4 same-subnet macvlans ==="
ip netns exec ns_m4_lan python3 - <<'PYEOF' > "$TMP_DIR/flows.txt"
import urllib.request, concurrent.futures

def fetch(_):
    with urllib.request.urlopen("http://203.0.113.88:8080/", timeout=3) as r:
        data = r.read()
        return data.split(b"\n", 1)[0].decode()

with concurrent.futures.ThreadPoolExecutor(max_workers=12) as ex:
    for src in ex.map(fetch, range(120)):
        print(src)
PYEOF

sleep 0.8
python3 - "$TMP_DIR/flows.txt" "$TMP_DIR/stats.json" <<'PYEOF'
import collections, json, sys

lines = [l.strip() for l in open(sys.argv[1]) if l.strip()]
cnt = collections.Counter(lines)
print("  observed ISP source IPs (120 flows):", dict(sorted(cnt.items())))
expected = ["10.9.212.101", "10.9.212.102", "10.9.212.103", "10.9.212.104"]
assert len(lines) == 120, f"expected 120 completed flows, got {len(lines)}"
for ip in expected:
    assert cnt[ip] >= 12, f"WAN {ip} under-utilized: {cnt}"

st = json.load(open(sys.argv[2]))
assert st["global"]["healthy_wans"] == 4, f"expected 4 healthy wans: {st['global']}"
for w in st["wans"]:
    assert w["withdrawal"] == "Active" and w["path_epoch"] > 0, w
    assert w["up"], f"wan not up: {w}"
    assert w["dev_rx_bytes"] > 100_000, f"expected >100KB real NIC RX on {w['dev']}: {w}"
    print(f"  {w['name']} ({w['dev']}): T{w['table_id']} {w['fwmark']} dev_rx={w['dev_rx_bytes']}B dev_tx={w['dev_tx_bytes']}B ebpf_bytes={w['bytes']}B")
PYEOF
pass "All 4 same-subnet macvlans carried balanced flows (120/120) with >100KB real NIC RX each"

# 6. Verify clean SIGTERM teardown removes all 4 fwmark + 4 from-IP rules
kill -TERM "$MWAN_PID"
wait "$MWAN_PID" || fail "mwan-core exited unsuccessfully on SIGTERM"
MWAN_PID=""
sleep 0.2
if ! ip -n ns_m4_rtr rule show | grep -qE "0xfc000000|from 10\.9\.212\.10"; then
    pass "Clean SIGTERM teardown removed all 4 fwmark and 4 from-IP policy rules"
else
    fail "Leftover rules after SIGTERM"
    ip -n ns_m4_rtr rule show
fi

echo "=== SUMMARY: PASS=$PASS FAIL=$FAIL ==="
[ "$FAIL" -eq 0 ]
