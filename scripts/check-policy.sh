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
	lines="a b" line_fixture=second slot_fixture=""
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
