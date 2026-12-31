#!/bin/sh
# Exercise the shipped init adapter with deterministic UCI and netifd values.
set -eu
bin="$1"
work="$(mktemp -d "${TMPDIR:-/tmp}/mwan-policy.XXXXXX")"
trap 'rm -rf "$work"' EXIT
sed '/^\. \/lib\/functions/d' openwrt/campus-mwan/files/campusmwan.init > "$work/init"
. "$work/init"
MWAN_BIN="$bin"
MWAN_DIR="$work"
MWAN_POLICY="$work/policy.conf"
CAMPUSWRT_BUDGET_FILE="$work/budget.json"
logger() { :; }
network_flush_cache() { :; }
network_get_ipaddr() { lan_ip=192.168.50.1; }
network_get_device() { :; }
uci() { printf '%s\n' 255.255.255.0; }
config_load() { :; }
config_get() {
	local v="$4"
	case "$2.$3" in
		main.enabled|main.symmetric_return) v=1 ;;
		b.line_id) v="$line_fixture" ;;
		main.mode) v="$mode_fixture" ;;
		a.device) v=eth1 ;;
		b.device) v="$dev_fixture" ;;
		c.device|d.device|e.device) v="eth$2" ;;
		b.weight) v="$weight_fixture" ;;
		b.table_id) v="$table_fixture" ;;
		b.slot) v="$slot_fixture" ;;
		b.timeout_ms) v="$timeout_fixture" ;;
		pin.type) v=client ;;
		pin.match) v=192.168.50.12 ;;
		pin.target) v="$target_fixture" ;;
		pin.fallback) v="$fallback_fixture" ;;
		pin.family) v="$family_fixture" ;;
	esac
	export "$1=$v"
}
config_foreach() {
	case "$2" in
		interface) for name in $lines; do "$1" "$name"; done ;;
		rule) "$1" pin ;;
	esac
}
defaults() {
	lines="a b" weight_fixture=3 line_fixture=second slot_fixture=""
	dev_fixture=eth2 table_fixture=1001 timeout_fixture=500 target_fixture=b
	family_fixture=ipv4 fallback_fixture=0 mode_fixture=weighted
}
defaults
_mwan_request
mwan_generate_policy
cp "$MWAN_POLICY" "$work/good"
grep -q "^symmetric_return=1$" "$MWAN_POLICY"
grep -q " line_id=second$" "$MWAN_POLICY"
for bad in line_id table guard_pc guard_mb mode timeout target family fallback device; do
	defaults
	case "$bad" in
		line_id) line_fixture=a ;;
		table) table_fixture=1000 ;;
		guard_pc) table_fixture=1240 ;;
		guard_mb) table_fixture=1241 ;;
		mode) mode_fixture=typo ;;
		timeout) timeout_fixture=abc ;;
		target) target_fixture=missing ;;
		family) family_fixture=dual ;;
		fallback) fallback_fixture=2 ;;
		device) dev_fixture='' ;;
	esac
	if mwan_generate_policy 2>/dev/null; then
		echo "invalid $bad accepted" >&2
		exit 1
	fi
	cmp "$MWAN_POLICY" "$work/good"
done
defaults
lines=b slot_fixture=1
mwan_generate_policy
grep -qx 'slot b 1' "$MWAN_POLICY"
cp "$MWAN_POLICY" "$work/good"
for slot_fixture in 0 24 -1 bad; do
	if mwan_generate_policy 2>/dev/null; then
		echo "invalid slot $slot_fixture accepted" >&2
		exit 1
	fi
	cmp "$MWAN_POLICY" "$work/good"
done
echo "sparse init policy: slot 1 emitted, mismatch and invalid slots rejected"
defaults
printf '{"schema_version":1,"boot_id":"%s","limits":{"mwan_lines":4}}\n' \
    "$(cat /proc/sys/kernel/random/boot_id)" > "$CAMPUSWRT_BUDGET_FILE"
lines="a b c d"
mwan_generate_policy
cp "$MWAN_POLICY" "$work/good"
lines="a b c d e"
if mwan_generate_policy 2>"$work/error"; then
	echo "fifth WAN accepted" >&2
	exit 1
fi
grep -q budget_exceeded "$work/error" || { cat "$work/error"; exit 1; }
cmp "$MWAN_POLICY" "$work/good"
echo "init policy validation: 2 valid, 11 rejected including Guard tables and budget_exceeded, 0 overwrites"

defaults
lines="a b"
mwan_generate_policy
grep -q '^wan b eth2 3 ' "$MWAN_POLICY"
cp "$MWAN_POLICY" "$work/good"
table_fixture=1500
if mwan_generate_policy 2>/dev/null; then exit 1; fi
cmp "$MWAN_POLICY" "$work/good"
printf '{"schema_version":1,"boot_id":"%s","slots":[{"line_id":"old","slot":1,"path_epoch":1,"dev":"eth8","table":1001}]}\n' "$(cat /proc/sys/kernel/random/boot_id)" > "$work/line-slots.json"
defaults
if mwan_generate_policy 2>/dev/null; then exit 1; fi
cmp "$MWAN_POLICY" "$work/good"
rm -f "$work/line-slots.json"
printf 'wan a eth1 1 1 1500 none - 1000 500 2 2\nlpm 192.0.2.9/24 mode weighted\nlpm 192.0.2.0/25 mode weighted\nlpm 192.0.2.128/25 mode failover\n' > "$work/standalone"
"$bin" --check --stats-file "$work/stats" --config "$work/standalone" 2>"$work/warnings"
grep -q 'fully_covered 192.0.2.0/24' "$work/warnings"
echo "weight 3 retained, managed 1500 and tombstone rejected, standalone 1500 accepted, union warning verified"
