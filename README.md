# campus-mwan

A standalone **Rust + Aya eBPF (`SchedClassifier` — TCX on Linux 6.6+ / `clsact` fallback on older kernels)** Multi-WAN policy router for OpenWrt and Linux — designed as a modern, compiled, lock-free replacement for shell/iptables-based `mwan3`.

## Architecture

```text
LAN Client ──► br-lan (clsact ingress: mwan_lan_ingress)
                  │
                  ├─ 1. Bypass local / router / LAN-to-LAN / multicast traffic
                  ├─ 2. CLIENT_POLICY (HashMap<src_ipv4, PolicyRule>) — per-client pin/mode override
                  ├─ 3. DST_POLICY    (LpmTrie<dst_cidr, PolicyRule>) — destination CIDR routing
                  ├─ 4. STICKY_FLOW   (LruHashMap<Affinity4, StickyEntry>, 16K slots) — session stickiness
                  ├─ 5. WAN_TABLE     (Array<WanState>, up to 24 WANs) — Failover / Weighted / Lowest-RTT
                  └─ 6. Stamp skb->mark high 6 bits (0xFC00_0000), return TCX_NEXT / TC_ACT_UNSPEC (-1)
                                          │
                                          ▼
                  Linux FIB (`ip rule fwmark 0x04000000/0xfc000000 lookup 1000..1023`)
                                          │
                                          ▼
                  Standard nftables/iptables MASQUERADE on WAN1..WAN24
```

### Why `skb->mark` + Linux FIB instead of `bpf_redirect_neigh`?

`campus-mwan` performs packet classification, LPM CIDR lookup, session stickiness, and WAN selection in eBPF, then hands the chosen WAN slot to standard Linux policy routing (`ip rule fwmark` + per-WAN tables) and `nftables` MASQUERADE.
This preserves full conntrack/NAT compatibility, clean coexistence with other `clsact` classifiers, and zero custom ARP/neighbour re-implementation.

### Coexistence Contract (`skb->mark`)

`campus-mwan` returns `TC_ACT_UNSPEC (-1)` and modifies **only** the top 6 bits of `skb->mark`:

| Component | `skb->mark` Mask | Values | Hook on `br-lan` |
|---|---|---|---|
| `ua2f-rs` | `0x000F_FFFF` | Pass-through / HTTP rewrite marks | `clsact` (`SchedClassifier`) |
| `campus-qos` | `0x0100_0000` | P1-Media mark | `clsact` (`SchedClassifier`) |
| **`campus-mwan`** | **`0xFC00_0000`** | `0x0400_0000` (WAN0) .. `0x6000_0000` (WAN23) | **`SchedClassifier` (TCX / `clsact`) ingress** |

> **Offload boundary**
>
> Established offloaded flows may bypass TC and nftables.
> Keep routing on the software path until the board verifies scoped eviction.
> Sticky selection cannot migrate an established NAT session.

## Features (v0.1)

* **Up to 24 IPv4 WANs** (`MAX_WANS = 24`, sufficient for 10×2 dual-channel single-line multi-dial) with three routing modes:
  * `failover`: lowest `metric` among healthy WANs
  * `weighted`: deterministic hash-based weighted load balancing across healthy WANs
  * `lowest_rtt`: automatically routes new flows via the healthy WAN with lowest EWMA RTT
* **Session Stickiness**: 16,384-entry `BPF_MAP_TYPE_LRU_HASH` supporting `dst` (src+dst), `flow` (5-tuple), `src` (per-client), or `none`, with immediate reroute if the pinned WAN goes down.
* **LPM CIDR & Per-Client Overrides**: kernel `BPF_MAP_TYPE_LPM_TRIE` for destination subnets (e.g., campus intranet, VPN endpoints) and `HashMap` for per-client LAN IP pinning or mode overrides, with configurable `fallback`.
* **Multi-Protocol Health Prober (`mwan-core`)**: per-WAN lightweight threads using **both** `SO_BINDTODEVICE` and `SO_MARK` supporting `tcp`, `icmp`, and `http` probes, configurable hysteresis (`down_count` / `up_count`), 20-sample sliding-window packet loss, and EWMA RTT updates to `WAN_TABLE`.
* **Automatic Route & Rule Management**: manages per-WAN routing tables (`table 1000..1023`), `ip rule pref 900 lookup main suppress_prefixlength 0`, `ip rule pref 1000..1023 fwmark`, loose `rp_filter=2` on WAN devices, and clean teardown on exit.
* **Hot reload (`SIGHUP`)** publishes the same banked policy as health updates, without detaching the ingress program.
* **OpenWrt & LuCI Integration**: flat UCI config (`/etc/config/campusmwan`), `procd` init script, zero-fork `ucode` rpcd telemetry backend, and live LuCI dashboard.

## Building

### Prerequisites

Run the workspace on Linux or in WSL.
The Aya loader and socket probes require Linux APIs.
The OpenWrt package pairs its daemon with a digest-pinned ABI v3 ELF. The loader disables kernel BTF and rejects v2 objects.
Rebuild it only when changing the classifier or its shared map layouts.

* Stable Rust toolchain (for `mwan-common`, `mwan-core`, `xtask`)
* Rust nightly (`nightly-2025-12-01` with `rust-src`) + `bpf-linker 0.13.0` (for `mwan-ebpf`)

### Commands

```bash
# Run workspace unit tests (WAN selection, config parser, health hysteresis, ICMP checksum, /proc/net/route)
cargo test --workspace
cargo fmt --all -- --check
cargo clippy --workspace --all-targets -- -D warnings

# Optional: rebuild the eBPF ELF (also copies artifact to openwrt/campus-mwan/files/mwan-ebpf)
cargo +stable run --locked -p xtask -- build-ebpf --release
python3 scripts/check-elf.py openwrt/campus-mwan/files/mwan-ebpf

# Build the userspace daemon
cargo build -p mwan-core --release

# Run on a Linux test host with network namespaces, BPF, bpftool, nft,
# iproute2, curl, Python 3, and the required bridge, macvlan and netem modules.
sudo bash scripts/e2e-dual-wan.sh
sudo bash scripts/e2e-4wan-macvlan.sh
# Optional positional argument points to the old v2 ELF for the rejection check.
sudo python3 scripts/e2e-abi-v3.py
```

### Policy publication and affinity

`POLICY_SELECTOR[0]` is an RCU-replaced hash value with a high 32-bit
generation and low 32-bit bank number. The sole writer checks the inactive
bank's reader count before changing it. It verifies both exact rule key sets,
all 24 WAN entries, the schedule and global config before one selector swap.
Generation or policy ID exhaustion stops publication. A reader increments its
bank reference and rechecks the selector before using that bank. A delayed
reader therefore cannot resume against a recycled bank with the same number.
The final generation check precedes sticky replacement and mark writes. A
second mismatch increments `selector_mismatches` and continues the TC chain
with no decision committed. Counters and the 16,384-entry LRU remain shared.

The placement hash only chooses a schedule bucket. Cache identity is the
20-byte normalized IPv4 key, including the effective policy ID. The 24-byte
value also binds the slot to a path epoch. Changing weight or RTT retains
affinity. Gateway, source, table, device or ifindex replacement advances the
epoch. Changing rule selection or mode renews policy IDs. A down WAN cannot
satisfy a cache hit.

## Standalone Linux Usage

Create a private, root-owned directory for policy and telemetry files.
Save this example as `/tmp/campus-mwan/policy.conf`.

```ini
enabled=1
mode=failover
sticky_mode=dst
sticky_timeout_s=600
lan_ip=192.168.100.1
lan_mask=255.255.255.0
preserve_mark=0
manage_routes=1
symmetric_return=0
flush_ct_on_fail=0

# wan <name> <dev> <weight> <metric> <table_id> <probe_mode> <targets_csv> <interval_ms> <timeout_ms> <down_count> <up_count> [gateway] [line_id=<id>]
wan wan1 eth1 3 10 1000 tcp 223.5.5.5:443,1.12.12.12:443 2000 1000 3 2 - line_id=fiber
wan wan2 eth2 1 20 1001 tcp 223.5.5.5:443,1.12.12.12:443 2000 1000 3 2 -

# Optional rules
lpm 10.0.0.0/8 pin wan1 1
client 192.168.100.50 mode lowest_rtt
```

Use a unique name for each WAN and dedicate a separate routing table to it.
UCI `line_id` defaults to the WAN section name. The private boot-local
`line-slots.json` beside the stats file preserves IDs, slots and epochs
across reorder and daemon restart. Removed IDs keep their slot reserved for
the boot. A duplicate or 25th binding is rejected. With `auto` as the table
field, the ID follows the bound slot, starting at 1000.
Set UCI `option slot '1'` or add `slot wan2 1` after the corresponding WAN
directive to reserve a slot from 0 through 23. A table in the 1000–1023
range implies the matching slot even without a boot journal. Conflicting
reservations are rejected. Gaps stay disabled in the classifier and do
not count against the active line budget.
Custom IDs must be in 100–65000, excluding Linux tables 253–255 and
CampusGuard tables 1240 and 1241. Both Guard IDs stay reserved on an empty host.
Duplicate IDs, conflicting names, unknown modes and ambiguous pins are errors.
The daemon removes only the exact rules and routes it recorded. Unattributed
entries, even ones tagged protocol 242, block activation in dedicated tables.
Check the previous owner's state before retrying a failed handover.
Reserve rule priorities 900, 1000–1023, 1100–1123 and 1150 when route management is enabled.
Use `--no-route-sync` if another service owns the routing policy.

The init script runs `mwan-core --check-policy` before publishing the policy.
The daemon checks again under the route locks before applying it. A version 1
`/tmp/campuswrt/budget.json` for the current boot caps enabled WANs at
`limits.mwan_lines` (4, 12 or 24 for 128, 256 or 512 MiB). Excess plans fail
with `budget_exceeded`. Missing, other-boot or other-version grants leave the
standalone ceiling of 24 in place. Unreadable or malformed grants fail closed.

Each routing transaction holds `/var/lock/campuswrt-owner.lock` and then
`/var/lock/campusmwan-route.lock` through readback or rollback, including
cleanup. A two-second shared deadline bounds contention. A `lock_busy` receipt
is retryable, retains the applied generation and reports `ready: false`.
The private `writer.lock` only serializes daemon instances. Tests may override
`CAMPUSWRT_LOCK_DIR`, `CAMPUSWRT_BUDGET_FILE` and `CAMPUSWRT_OWNER_LEASE`.

With no lease the daemon can start standalone. When present,
`/tmp/campuswrt/owner-lease.json` must grant `mwan` the current boot in
`active` or `activating` phase. The daemon checks under the owner lock,
including on refresh and shutdown. Unreadable, invalid, stale, withdrawn or
foreign grants block writes. The lease generation appears in receipts and
stats. The one-second hook check also compares the live TCX link and program
IDs or classic filter handle, priority and program ID with the LAN ifindex.
Repair leaves shared clsact and peer filters in place.

Set `symmetric_return=1` for managed, distinct WAN interfaces. The private
`inet campusmwan_sym` table captures the WAN scalar before DNAT for new
zone-0 IPv4 connections arriving on a WAN. Only tracked replies from LAN or
local output restore that scalar. The two low 26-bit fields stay independent.
Use the correct LAN address and mask to exclude hairpin sources.

Probe targets are comma-separated IPv4 addresses with optional ports.
HTTP targets may include `http://` and a path.
By default the prober uses HEAD and accepts status codes 200–399.
To observe service availability, configure two distinct IPv4 HTTP endpoints
and set the interface option `service_expect` to `204` or `200:alive`. An exact
200 body can contain up to 64 letters, digits, underscores, dots or hyphens.
The service check uses GET and never follows redirects. Three adverse windows
signal an outage or suspected captive portal. Two exact successes clear it.
These observations do not initiate authentication or change routing weights.

Set `group_id`, `dl_Bps`, `ul_Bps`, `group_dl_Bps` and `group_ul_Bps`
together to describe a shared bottleneck in bytes per second. Every line in a
group must declare the same ceilings. The equivalent standalone directives
follow the WAN entry. Replace the documentation addresses with your endpoints.

```ini
wan a eth1 1 10 1000 http http://192.0.2.1/check,http://198.51.100.1/check 2000 1000 3 2 -
service a 204
capacity a shared 12500000 2500000 12500000 2500000
```

Use `none` to disable probing.
A sticky timeout of zero disables expiry until eviction or failover.

Run `mwan-core` as root:

```bash
sudo target/release/mwan-core \
  --ebpf openwrt/campus-mwan/files/mwan-ebpf \
  --iface br-lan \
  --config /tmp/campus-mwan/policy.conf \
  --stats-file /tmp/campus-mwan/mwan_stats.json \
  --stats-interval-ms 1000
```

Set `MWAN_PID` to the PID of this instance in another terminal.
Send `SIGHUP` to reload the policy without detaching eBPF.

```bash
sudo kill -HUP "$MWAN_PID"
```

Run `mwan-core --check-policy --config PATH` before applying a change.
Init waits for a matching request in the root-private `receipt.json`. A failed
or pending operation retains the previous applied generation. External routing
remains unverified. Every four seconds the daemon renews an applied receipt
after checking the grant, routes, rules, local lookup, firewall protection,
classifier attachment, selector, schedule and active maps. Failure revokes
readiness. Consumers reject proof aged ten seconds or more. Run
`python3 scripts/e2e-abi-v3.py --sparse` as root with the built daemon to
exercise slot recovery, live renewal, suspended expiry and readback failures.

On a down transition the daemon verifies
`inet campusmwan_fence` before removing the default. The table retains its
metric-65535 unreachable guard and device-specific probe host routes.
`withdrawal` records the software stage per slot. Recovery verifies route
restoration before releasing the fence. The `local_out` export requires
a matching unmarked IPv4 route lookup, source, gateway and live ifindex.
Ambiguous or tunnel paths yield null.

Global ECM invalidation stays disabled.
On failover or an accepted reload, the daemon deletes conntrack entries by
WAN reply destination if CampusGuard uses selective offload, nftables has
a flowtable, or `flush_ct_on_fail=1` is set.
An address change targets only the old IPv4 address.
Shutdown evicts managed paths when offload is active.
Requests hold both locks and skip addresses reassigned to another interface.
A successful request does not prove hardware eviction.

Read `mwan_stats.json` as a boot-bound v2 snapshot. Totals are available as
decimal strings under `counters_u64`. A sample becomes stale at 10 seconds and
expires after 15 seconds. The `campuswrt-read` grant exposes only
`luci.campusmwan.summary_v2`. A separate `campuswrt-diagnose` grant permits
`explain_selection`. The local equivalent takes the current applied generation.

```bash
sudo mwan-core --explain-selection '{"generation":1,"family":4,"src":"192.168.100.50","dst":"203.0.113.10","protocol":6,"sport":32000,"dport":443}'
```

The prediction assumes a cold sticky cache. It never reads the live LRU.
Non-initial IPv4 fragments lack port information. The classifier skips native
IPv6 and unstripped in-band VLAN headers.

## OpenWrt Packaging

The OpenWrt build needs the workspace sources and both package directories.

* `openwrt/campus-mwan/` — daemon, prebuilt `mwan-ebpf` ELF, `/etc/config/campusmwan`, `/etc/init.d/campusmwan`
* `openwrt/luci-app-campus-mwan/` — LuCI client-side view (`Network -> CampusMWAN`), `ucode` rpcd backend, ACL/menu definitions

The service is disabled by default.
Configure the interfaces under Network → CampusMWAN, then enable the service.
After editing `/etc/config/campusmwan` directly, run `/etc/init.d/campusmwan reload`.

## Scope & Limitations (v0.1)

* **IPv4 only**: IPv6 multi-WAN policy routing is planned for a future release.
* **Pre-NAT LAN ingress**: `mwan_lan_ingress` runs on `br-lan` ingress (per-packet classifier; does not classify router-originated traffic unless marked by the caller).
* **Kernel requirements**: Linux 5.15+ with `clsact` qdisc and BPF `LPM_TRIE` + `LRU_HASH` support (tested on Linux 7.0).

## License

MIT — see [LICENSE](LICENSE).
