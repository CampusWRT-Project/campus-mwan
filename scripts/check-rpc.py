"""Run the real ucode projection with a stub for the OpenWrt UCI binding."""
import json
import os
from pathlib import Path
import subprocess

ROOT = Path('openwrt/luci-app-campus-mwan/root/usr/share/rpcd')
ACL = json.loads((ROOT / 'acl.d/luci-app-campus-mwan.json').read_text())
assert ACL['campuswrt-read']['read'] == {'ubus': {'luci.campusmwan': ['summary_v2']}}
assert not ACL['campuswrt-read'].get('write')
assert 'uci' not in ACL['luci-app-campus-mwan']['read']
source = (ROOT / 'ucode/luci.campusmwan').read_text()
source = source.replace("import { cursor } from 'uci';", "function cursor() { die('UCI access'); }")
source = source.split("return { 'luci.campusmwan': methods };")[0]
tests = r"""
const nonce = '0123456789abcdef0123456789abcdef';
const boot = '12345678-1234-4234-9234-123456789abc';
const inst = { boot_id: boot, instance_start_ms: 50, instance_id: nonce };
const r = { ...inst, schema_version: 1, owner: 'campus-mwan', role: 'main', operation_id: nonce,
	phase: 'applied', ready: true, desired_generation: 4, applied_generation: 4,
	topology_generation: 4, owner_generation: 4 };
const row = { slot: 0, table_id: 1000, line_id: 'canary', dev: 'canary', up: false, counters_u64: { bytes: '18446744073709551615' } };
const data = { ...inst, schema_version: 2, producer: 'campus-mwan', role: 'main',
	monotonic_ms: 100, published_ms: 101, interval_ms: 1000, seq: 1, valid_for_ms: 10000,
	operation_id: nonce, applied_generation: 4, topology_generation: 4, owner_generation: 4,
	degraded: false, validity: { topology: true }, counters_u64: { export_errors: '0' },
	effective_configured_wans: 1, effective_healthy_wans: 0, enabled: true, coverage_state: 'canary',
	global: { configured_wans: 1, healthy_wans: 0, counters_u64: {}, secret: 'canary' }, wans: [ row ] };
function read(o, t) { return project(sprintf('%J', o), boot, inst, r, t); }
function check(ok, name) { if (!ok) die('failed: ' + name); }
const fresh = read(data, 10099);
check(summary(fresh).schema_version === 2 && summary(unavailable('missing')).schema_version === 2, 'summary schema');
check(fresh.reason == 'unhealthy' && summary(fresh).healthy === 0, 'real all down');
check(index(sprintf('%J', summary(fresh)), 'canary') < 0, 'redaction');
check(read(data, 10100).reason == 'stale' && read(data, 15100).reason == 'stale', 'stale endpoints');
check(read(data, 15101).reason == 'expired', 'expired');
check(summary(project(null, boot, inst, r, 200)).healthy === null, 'missing');
check(read({ ...data, extra: 1 }, 103).reason == 'invalid', 'same-seq mutation');
for (let patch in [
	{boot_id:'bad'}, {instance_id:'bad'}, {role:'bad'}, {published_ms:201}, {seq:0},
	{monotonic_ms:99,seq:2}, {applied_generation:5}, {effective_healthy_wans:1},
	{counters_u64:{bytes:'01'}}, {counters_u64:{bytes:'18446744073709551616'}},
	{wans:[row,row],global:{...data.global,configured_wans:2}},
	{seq:4294967296}, {valid_for_ms:0}
]) {
	check(read({ ...data, seq:2, ...patch }, 200).reason == 'invalid', sprintf('%J', patch));
}
check(read({...data,seq:2,monotonic_ms:150,published_ms:160},200).state=='fresh','sequence');
check(read(data,200).reason=='invalid','regression');
check(methods.summary_v2.call({args:{role:'admin'}}).error=='unexpected_arguments','role injection');
check(methods.pin_client.call({args:{ip:'192.0.2.1',target:'w',fallback:2}}).ok===false,'fallback');
check(methods.set_mode.call({args:{mode:'typo'}}).ok===false,'mode');
check(legacy({ ...data, ts:90 }, 90, 100).running === false,'legacy display only');
check(legacy({ ...data, ts:101 }, 100, 100).reason == 'invalid','legacy future');
check(methods.pin_client.call({args:{ip:'192.0.2.1',target:'w',fallback:0,family:'dual'}}).ok===false,'family');
check(uptimeMs() > 0, 'boottime');
print("ucode freshness, generation, counters, ACL and canary checks passed\n");

const bootId = trim(readfile('/proc/sys/kernel/random/boot_id'));
const proc = split(readfile('/proc/self/stat'), ' ');
const instance = { ...inst, boot_id: bootId, pid: int(proc[0]), start_ticks: int(proc[21]) };
function boundary(patch, times, reason) {
	previous = null;
	const doc = { ...data, boot_id: bootId, ...patch };
	const files = {
		'mwan_stats.json': sprintf('%J', doc),
		'instance.json': sprintf('%J', instance),
		'receipt.json': sprintf('%J', { ...r, boot_id: bootId })
	};
	const trace = [];
	readPrivate = (name) => { push(trace, name); return files[name]; };
	uptimeMs = () => { push(trace, 'clock'); return shift(times); };
	global.sleep = (ms) => { push(trace, ms); };
	const retry = length(times) == 2;
	const result = methods.stats.call({args:{}});
	const expected = 'mwan_stats.json,instance.json,receipt.json,clock' + (retry ? ',15,clock' : '');
	check(join(',', trace) == expected, 'snapshot reads: ' + join(',', trace));
	check(result.reason == reason && result.running === (reason == 'unhealthy'), sprintf('%J', result));
	return result;
}
boundary({ published_ms: 100 }, [100], 'unhealthy');
for (let lead = 1; lead < 10; lead++) {
	const result = boundary({ published_ms: 100 + lead }, [100, 120], 'unhealthy');
	check(result.age_ms === 20, 'observed clock after retry');
}
boundary({ published_ms: 109 }, [100, 100], 'invalid');
boundary({ monotonic_ms: 101, published_ms: 110 }, [100], 'invalid');
boundary({ published_ms: 111 }, [100], 'invalid');
boundary({ instance_start_ms: 110 }, [100], 'invalid');
boundary({ monotonic_ms: -1 }, [100], 'invalid');
boundary({ published_ms: '101' }, [100], 'invalid');
boundary({ applied_generation: 5 }, [100, 120], 'invalid');
boundary({ valid_for_ms: 20 }, [100, 120], 'stale');
boundary({ valid_for_ms: 20000 }, [10100], 'stale');
boundary({}, [15100], 'stale');
boundary({}, [15101], 'expired');
print("ucode frozen snapshot: +1..9 ms retried once, persistent and >=10 ms leads rejected, stale/expired enforced\n");
"""
if os.getenv("MWAN_LIVE_DIR"):
    source = source.replace("/tmp/campus-mwan", os.environ["MWAN_LIVE_DIR"])
    source = source.replace("mwan_stats.json", "stats.json")
    tests = """
const info = methods.summary_v2.call({args:{}});
if (info.schema_version !== 2 || info.healthy !== 2 || info.phase !== 'applied') die(sprintf('%J',info));
const res=methods.explain_selection.call({args:{generation:1,family:4,src:'192.168.200.10',dst:'203.0.113.99',protocol:6}});
if (res?.simulated_slot !== 1) die(sprintf('%J',res));
print("ucode live summary and bounded diagnostic passed\\n");
"""
else:
    # Make the two input functions replaceable only in the unit-test process.
    for name in ('readPrivate', 'uptimeMs'):
        source = source.replace(f'function {name}(', f'let {name};\nfunction real_{name}(')
        tests = f'{name} = real_{name};\n' + tests
cmd = [os.getenv("UCODE", "ucode")]
if os.getenv("UCODE_LIB"):
    cmd.extend(["-L", os.environ["UCODE_LIB"]])
raise SystemExit(subprocess.run([*cmd, "-e", source + tests]).returncode)
