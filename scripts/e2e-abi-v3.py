"""Live TCX, nft and route assertions. Requires root, iproute2 and bpftool."""

import json
import os
import resource
import signal
import struct
import subprocess as sp
import sys
import tempfile
import time
from contextlib import ExitStack
from pathlib import Path

BASE = Path(__file__).resolve().parents[1]
BIN = os.environ.get("MWAN_BIN", BASE / "target/release/mwan-core")
ELF = BASE / "openwrt/campus-mwan/files/mwan-ebpf"
PEER = "198.51.100.42"
LAN = "192.168.80"
names = {n: f"mw3-{os.getpid()}-{n}" for n in ("r", "l", "w1", "w2")}
created = []
procs = []


def run(ns, *args, stdin=None):
    cmd = (["ip", "netns", "exec", names[ns]] if ns else []) + list(map(str, args))
    return sp.run(cmd, input=stdin, text=True, check=True, stdout=sp.PIPE, timeout=8).stdout


def ip(ns, *args):
    return run(ns, "ip", "-4", *args)


def nft(ns, text):
    run(ns, "nft", "-f", "-", stdin=text)


def spawn(ns, *args):
    p = sp.Popen(["ip", "netns", "exec", names[ns], *map(str, args)], stdout=sp.PIPE, text=True)
    procs.append(p)
    return p


def wait(what, read):
    until = time.monotonic() + 10
    while time.monotonic() < until:
        if daemon.poll() is not None:
            raise RuntimeError(f"daemon exited during {what}")
        try:
            if result := read():
                return result
        except FileNotFoundError:
            pass
        time.sleep(.05)
    raise RuntimeError(f"timeout during {what}: {receipt()} {stats()}")


def setup():
    for n, name in names.items():
        run(None, "ip", "netns", "add", name)
        created.append(name)
        ip(n, "link", "set", "lo", "up")
    for n, dev, net in [("l", "lan", LAN), ("w1", "wan1", "10.18.1"), ("w2", "wan2", "10.18.2")]:
        ip("r", "link", "add", dev, "type", "veth", "peer", "name", "edge", "netns", names[n])
        for node, iface, addr in [("r", dev, 1 if n == "l" else 2), (n, "edge", 2 if n == "l" else 1)]:
            ip(node, "addr", "add", f"{net}.{addr}/24", "dev", iface)
            ip(node, "link", "set", iface, "up")
        if n != "l":
            ip(n, "addr", "add", PEER + "/32", "dev", "lo")
            ip(n, "addr", "add", f"{net}.254/24", "dev", "edge")
            ip("r", "route", "add", "default", "via", net + ".1", "metric", 10 * int(n[-1]))
            ip(n, "route", "add", LAN + ".0/24", "via", net + ".2")
    for host in (3, 4):
        ip("l", "addr", "add", f"{LAN}.{host}/24", "dev", "edge")
    ip("l", "route", "add", "default", "via", LAN + ".1")
    run("r", "sysctl", "-qw", "net.ipv4.ip_forward=1", "net.ipv4.conf.all.rp_filter=0")
    for n in ("w1", "w2"):
        run(n, "sysctl", "-qw", "net.ipv4.conf.all.rp_filter=0", "net.ipv4.conf.edge.rp_filter=0")
    nft("r", f"""
table ip proof {{
 chain pre {{
  type filter hook prerouting priority -170; policy accept;
  iifname {{ "wan1", "wan2" }} ct direction original udp dport {{ 9000, 9001 }} ct mark set 0x01f23456
  iifname "lan" ct direction reply meta mark set 0x01523456
  iifname "lan" ct direction original udp dport 7777 ct mark set 0x02123456 meta mark set meta mark | 0x01523456
 }}
 chain local {{
  type route hook output priority -170; policy accept;
  ct direction reply udp sport 9000 meta mark set 0x01523456
 }}
 chain translate {{
  type nat hook prerouting priority dstnat; policy accept;
  iifname {{ "wan1", "wan2" }} udp dport 9001 dnat to {LAN}.2:9001
 }}
 chain after {{
  type filter hook postrouting priority 110; policy accept;
  oifname "wan1" ct direction reply ct mark 0x05f23456 meta mark 0x05523456 counter comment "reply1"
  oifname "wan2" ct direction reply ct mark 0x09f23456 meta mark 0x09523456 counter comment "reply2"
  iifname "lan" ct direction original udp dport 7777 ct mark 0x02123456 meta mark 0x05523456 counter comment "original"
 }}
}}
""")
    nft("w2", """table ip watch {
 chain detect {
  type filter hook prerouting priority raw; policy accept;
  ip daddr 198.18.0.77 udp dport 7778 counter comment "leaks"
 }
}""")
    echo = """
import select,socket,sys
socks=[]
for ip in sys.argv[2:]:
    s=socket.socket(socket.AF_INET,socket.SOCK_DGRAM)
    s.bind((ip,int(sys.argv[1])))
    socks.append(s)
print("ready",flush=True)
while True:
    for s in select.select(socks,[],[])[0]:
        b,src=s.recvfrom(200)
        s.sendto(b,src)
"""
    for n, port, hosts in [("r", 9000, ["10.18.1.2", "10.18.2.2"]), ("l", 9001, [LAN + ".2"])]:
        assert spawn(n, "python3", "-c", echo, port, *hosts).stdout.readline().strip() == "ready"


def count(n, table, label):
    items = json.loads(run(n, "nft", "-j", "list", "table", "ip", table))["nftables"]
    return next(expr["counter"]["packets"] for r in items if r.get("rule", {}).get("comment") == label
                for expr in r["rule"]["expr"] if "counter" in expr)


def send(n, src, dst, port, amount, base):
    return int(run(n, "python3", "-c", """
import socket,sys
src,dst,port,num,base=sys.argv[1:]
ok=0
for i in range(int(num)):
    with socket.socket(socket.AF_INET,socket.SOCK_DGRAM) as s:
        s.bind((src,int(base)+i))
        s.settimeout(.3)
        s.sendto(b'proof',(dst,int(port)))
        if int(port)>=9000:
            try:
                data,peer=s.recvfrom(100)
                ok+=int(data==b'proof' and peer==(dst,int(port)))
            except TimeoutError:
                pass
print(ok)
""", src, dst, port, amount, base))


def policy(weight=1, gw=1, symmetric=0, probe=False, rule="", reverse=False):
    health = f"icmp {PEER}" if probe else "none -"
    lines = [f"wan red wan1 {weight} 10 1000 {health} 300 160 2 2 10.18.1.{gw} line_id=fiber",
             "wan blue wan2 1 20 1001 none - 300 160 2 2 10.18.2.1 line_id=radio"]
    if reverse:
        lines.reverse()
    return "\n".join(["mode=failover", "sticky_mode=src", f"symmetric_return={symmetric}",
                      f"lan_ip={LAN}.1", "lan_mask=255.255.255.0", *lines,
                      f"client {LAN}.3 pin red 0", rule, ""])


def receipt():
    return json.loads((root / "receipt.json").read_text())


def stats():
    return json.loads((root / "stats.json").read_text())


def reload(text):
    generation = receipt()["desired_generation"] + 1
    config.write_text(text)
    daemon.send_signal(signal.SIGHUP)
    wait("reload", lambda: receipt()["ready"] and receipt()["applied_generation"] == generation
         and stats()["applied_generation"] == generation)
    return stats()


def bpf(*args):
    obj = json.loads(run("r", "bpftool", "-j", *args))
    return obj


def dump(name):
    return {bytes(int(v, 16) for v in r["key"]): bytes(int(v, 16) for v in r["value"])
            for r in bpf("map", "dump", "id", maps[name])}


def selector():
    return struct.unpack("<II", dump("POLICY_SELECTOR")[bytes(4)])


def sticky():
    return {struct.unpack("<IIHHBBBBI", k): struct.unpack("<QIIII", v)
            for k, v in dump("STICKY_FLOW").items() if k[:4] == bytes([4, 80, 168, 192])}


def collect_maps(link):
    program = bpf("prog", "show", "id", link["program_id"])
    if isinstance(program, list):
        program = program[0]
    for map_id in program["map_ids"]:
        info = bpf("map", "show", "id", map_id)
        if isinstance(info, list):
            info = info[0]
        maps[info["name"]] = map_id


def check_renewal():
    initial = receipt()
    identity = ("applied_generation", "desired_generation", "operation_id", "instance_id",
                "owner_generation", "effective_digest", "request_id", "link")
    ack = [BIN, "--stats-file", root / "stats.json", "--check-receipt", initial["request_id"]]
    clock = lambda: time.clock_gettime_ns(time.CLOCK_BOOTTIME) // 1_000_000
    started = clock()
    stamps, ages = set(), []
    duration = max(17, int(os.getenv("MWAN_IDLE_SECONDS", "17")))
    while clock() - started < duration * 1000:
        r = receipt()
        assert all(initial[k] == r[k] for k in identity)
        assert r["ready"] and r["phase"] == "applied" and not r["degraded"]
        assert all(r["checks"][k] is True for k in
                   ("routes", "rules", "guard", "schedule", "maps", "links", "local_out"))
        assert r["monotonic_ms"] == r["verified_ms"]
        stamps.add(r["verified_ms"])
        ages.append(clock() - r["verified_ms"])
        assert 0 <= ages[-1] < 6000, r
        time.sleep(.05)
    assert len(stamps) >= 5
    run("r", *ack)
    print(f"Healthy {clock() - started} ms, {len(stamps)-1} renewals, {len(ages)} samples, "
          f"max age {max(ages)} ms, stable identity.", flush=True)
    daemon.send_signal(signal.SIGSTOP)
    try:
        wait("stopped", lambda: Path(f"/proc/{daemon.pid}/stat").read_text().split()[2] == "T")
        frozen = receipt()
        time.sleep(11)
        age = clock() - frozen["verified_ms"]
        assert frozen == receipt() and age > 10000
        assert sp.run(["ip", "netns", "exec", names["r"], *ack], check=False, timeout=5).returncode == 1
        print(f"SIGSTOP: unchanged receipt aged to {age} ms, --check-receipt refused.")
    finally:
        daemon.send_signal(signal.SIGCONT)
    wait("resumed readback", lambda: receipt()["ready"] and receipt()["verified_ms"] > frozen["verified_ms"])
    run("r", *ack)


def check_fd_reload():
    reload(policy(probe=True))
    wait("active worker", lambda: stats()["wans"][0].get("rtt_sample"))
    before = stats()
    task = Path(f"/proc/{daemon.pid}/task")

    def workers():
        return {d.name for d in task.iterdir() if (d / "comm").read_text().startswith("mwan-probe-")}

    live = workers()
    assert len(live) == 1
    old = resource.prlimit(daemon.pid, resource.RLIMIT_NOFILE)
    try:
        resource.prlimit(daemon.pid, resource.RLIMIT_NOFILE, (41, old[1]))
        config.write_text(policy(probe=True).replace("300 160", "350 160"))
        daemon.send_signal(signal.SIGHUP)
        wait("FD rejection", lambda: receipt()["code"] == "probe_fd_budget")
        assert receipt()["phase"] == "rejected"
        assert receipt()["applied_generation"] == before["applied_generation"]
        seq = stats()["health_seq"]
        wait("old worker still publishing", lambda: stats()["health_seq"] > seq)
        row = stats()["wans"][0]
        assert workers() == live and row["up"]
        assert row["rtt_sample"]["worker_generation"] == before["wans"][0]["rtt_sample"]["worker_generation"]
        print("RLIMIT_NOFILE 41 refused replacement, retained live thread", sorted(live),
              "and applied generation", before["applied_generation"])
    finally:
        resource.prlimit(daemon.pid, resource.RLIMIT_NOFILE, old)
    reload(policy())


def check_pressure():
    # Only the writer directory is on the small mount. Keep the policy, grant
    # and commands on the normal filesystem so failure is specific to publication.
    sentinel = root / "foreign"
    sentinel.write_bytes(b"untouched")
    for kind, spare in [("blocks", 10), ("inodes", 3)]:
        info = os.statvfs(root)
        assert info.f_frsize == 4096 and stats()["omitted"] == 0
        fillers = []

        def fill(remaining, *, kind=kind, block_size=info.f_frsize, fillers=fillers):
            if kind == "blocks":
                path = root / f"blocks-{remaining}"
                with path.open("xb") as f:
                    os.posix_fallocate(f.fileno(), 0, (os.statvfs(root).f_bavail - remaining) * block_size)
                fillers.append(path)
                assert os.statvfs(root).f_bavail == remaining
            else:
                while os.statvfs(root).f_favail > remaining:
                    path = root / f"inode-{len(fillers)}"
                    path.touch(exist_ok=False)
                    fillers.append(path)
                assert os.statvfs(root).f_favail == remaining

        # Both snapshots fit one block here. Four temporary inodes and eleven
        # blocks (including metadata) admit detail even below the old 84 KiB.
        assert (root / "stats.json").stat().st_size <= info.f_frsize
        fill(spare + 1)
        seq = stats()["seq"]
        wait("exact replacement margin", lambda seq=seq: stats()["seq"] > seq)
        assert stats()["omitted"] == 0
        fill(spare)
        wait("compact stats", lambda: stats()["omitted"] > 0)
        prior = receipt()["verified_ms"]
        journal = root / "line-slots.json"
        old_inode = journal.stat().st_ino
        compact = reload(policy(weight=2 if kind == "blocks" else 3))
        assert compact["omitted"] > 0 and compact["validity"]["topology"]
        assert "pkts" not in compact["wans"][0] and "pkts" in compact["wans"][0]["counters_u64"]
        assert receipt()["verified_ms"] > prior and len(json.loads(journal.read_text())["slots"]) == 2
        assert journal.stat().st_ino != old_inode
        print(kind, "full at", spare + 1, "compact at", spare, "omitted", compact["omitted"],
              "receipt and journal replaced")

        fill(0)
        frozen = receipt()
        seq = stats()["seq"]
        # Cross the actual renewal interval and the consumer's ten-second expiry.
        while time.clock_gettime_ns(time.CLOCK_BOOTTIME) // 1_000_000 - frozen["verified_ms"] <= 10000:
            assert daemon.poll() is None and stats()["seq"] == seq and receipt() == frozen
            time.sleep(.1)
        ack = [BIN, "--stats-file", root / "stats.json", "--check-receipt", frozen["request_id"]]
        assert sp.run(ack, check=False, timeout=5).returncode == 1
        for path in fillers:
            path.unlink()
        wait("renewal after ENOSPC", lambda seq=seq, verified_ms=frozen["verified_ms"]: (
            receipt()["ready"] and receipt()["verified_ms"] > verified_ms
            and stats()["seq"] > seq and stats()["omitted"] == 0
        ))
        run(None, *ack)
        assert sentinel.read_bytes() == b"untouched"
        print(kind, "exhausted, unchanged seq", seq, "and verified_ms", frozen["verified_ms"],
              "expired, then recovered")


def check_sparse():
    global daemon
    blue = "wan blue wan2 1 20 1001 none - 300 160 2 2 10.18.2.1 line_id=radio\nslot blue 1\n"
    red = "wan red wan1 1 10 auto none - 300 160 2 2 10.18.1.1 line_id=fiber\n"
    pin = f"client {LAN}.3 pin blue 0\n"
    journal = root / "line-slots.json"
    assert not journal.exists()
    config.write_text(blue + pin)
    daemon = spawn("r", *command, "--ebpf", ELF)
    wait("sparse start", lambda: receipt()["ready"] and stats()["local_out"])
    collect_maps(receipt()["link"])
    bank, gen = selector()
    zero, one = bytes(4), struct.pack("<I", 1)
    global_cfg = struct.unpack("<10I", dump(f"GLOBAL_CFG{bank}")[zero])
    states = dump(f"WAN_TABLE{bank}")
    assert global_cfg[6] == 2 and global_cfg[9] == gen
    assert states[zero] == bytes(40)
    live = struct.unpack("<10I", states[one])
    assert live[:2] == (1, 1) and live[5:7] == (0x08000000, 1001)
    assert stats()["global"]["configured_wans"] == 1
    assert stats()["local_out"]["slot"] == 1 and stats()["local_out"]["table"] == 1001
    assert "0x8000000/0xfc000000 lookup 1001" in ip("r", "rule", "show")
    assert "dev wan2" in ip("r", "route", "get", PEER, "mark", "0x08000000")
    for src in (LAN + ".3", LAN + ".4"):
        query = {
            "generation": 1, "family": 4, "src": src, "dst": PEER,
            "protocol": 17, "sport": 22000, "dport": 7777,
        }
        answer = json.loads(run("r", BIN, "--stats-file", root/"stats.json",
                                "--explain-selection", json.dumps(query)))
        assert answer["simulated_slot"] == 1 and answer["table"] == 1001
    nft("r", """add rule ip proof after iifname "lan" oifname "wan2" udp dport 7778 meta mark 0x08000000 counter comment "sparse" """)
    send("l", LAN + ".4", PEER, 7778, 5, 22000)
    assert count("r", "proof", "sparse") == 5
    wait("slot counters", lambda: stats()["wans"][0]["pkts"] >= 5)
    print(f"Fresh slot 1, inactive slot 0, wan_count=2, {live}, exact packet marks 5/5, explain 2/2.")
    check_renewal()

    def paths(s):
        return [(w["line_id"], w["slot"], w["table_id"], int(w["fwmark"], 16)) for w in s["wans"]]
    both = [("fiber", 0, 1000, 0x04000000), ("radio", 1, 1001, 0x08000000)]
    assert paths(reload(blue + red + pin)) == both
    recorded = journal.read_bytes()
    assert paths(reload(red + blue + pin)) == both and journal.read_bytes() == recorded
    assert paths(reload(blue + pin)) == both[1:] and journal.read_bytes() == recorded
    print("Added auto slot 0, reordered, removed it and retained both boot reservations.", both)
    bank, gen = selector()
    # Corrupt the active health bit without changing the selector or schedule.
    table = maps[f"WAN_TABLE{bank}"]
    state = bytearray(dump(f"WAN_TABLE{bank}")[one])
    struct.pack_into("<I", state, 4, 0)
    run("r", "bpftool", "map", "update", "id", table, "key", *one, "value", *state)
    wait("map mismatch", lambda: receipt()["checks"]["maps"] is False)
    failed = receipt()
    assert not failed["ready"] and failed["degraded"] and failed["verified_ms"] is None
    assert failed["code"] == "maps_readback_failed" and selector() == (bank, gen)
    wait("map repair", lambda: receipt()["ready"] and selector()[1] > gen)
    reload(blue + pin)
    ip("r", "rule", "del", "pref", 1150)
    wait("missing local rule", lambda: receipt()["checks"]["local_out"] is False)
    assert not receipt()["ready"] and receipt()["degraded"] and receipt()["verified_ms"] is None
    wait("local repair", lambda: receipt()["ready"] and stats()["local_out"])
    ip("r", "link", "del", "lan")
    wait("hook lost", lambda: receipt()["checks"]["links"] is False)
    assert not receipt()["ready"] and receipt()["degraded"] and receipt()["verified_ms"] is None
    print("Active WAN corruption, missing local rule and lost LAN all revoked readiness.")


def check_paths():
    first = stats()
    assert first["abi_version"] == 3 and first["owner_generation"] == receipt()["owner_generation"] == 71
    link = receipt()["link"]
    assert link["backend"] == "tcx"
    collect_maps(link)
    before = selector()
    send("l", LAN + ".4", "198.18.0.88", 7777, 4, 23000)
    assert count("r", "proof", "original") == 4
    prior = sticky()
    assert len(prior) == 1
    key, value = next(iter(prior.items()))
    assert key[1:8] == (0, 0, 0, 0, 3, 4, 1) and key[-1] == value[3] and value[1] == 0
    after = reload(policy(weight=9, reverse=True))
    assert [(w["line_id"], w["slot"], w["path_epoch"]) for w in after["wans"]] == [
        (w["line_id"], w["slot"], w["path_epoch"]) for w in first["wans"]]
    assert sticky() == prior and selector() == (before[0] ^ 1, before[1] + 1)
    hits = after["global"]["sticky_hits"]
    send("l", LAN + ".4", "198.18.0.89", 7777, 1, 23010)
    wait("retained hit", lambda: stats()["global"]["sticky_hits"] == hits + 1)
    assert count("r", "proof", "original") == 5
    changed = reload(policy(gw=254))
    local = changed["local_out"]
    route = ip("r", "route", "get", "192.0.2.253").split()
    index = int(ip("r", "-o", "link", "show", "wan1").split(":")[0])
    assert local == {
        "slot": 0,
        "table": int(route[route.index("table") + 1]),
        "ifindex": index,
        "source": route[route.index("src") + 1],
        "gateway": route[route.index("via") + 1],
        "path_epoch": value[2] + 1,
    }
    assert local["gateway"] == "10.18.1.254"
    assert sticky()[key][2] == value[2]
    misses = changed["global"]["sticky_misses"]
    send("l", LAN + ".4", "198.18.0.88", 7777, 1, 23011)
    assert sticky()[key][2] == local["path_epoch"]
    wait("gateway miss", lambda: stats()["global"]["sticky_misses"] == misses + 1)
    reload(policy(gw=254, rule="lpm 198.18.0.88/32 mode failover"))
    send("l", LAN + ".4", "198.18.0.88", 7777, 1, 23012)
    assert len(sticky()) == 2 and len({k[-1] for k in sticky()}) == 2
    wait("policy miss", lambda: stats()["global"]["sticky_misses"] == misses + 2)
    print("Weight/reorder kept the LRU entry byte-identical, gateway and LPM each forced a miss.", local)
    run("r", "bpftool", "link", "detach", "id", link["link_id"])
    wait("TCX repair", lambda: receipt()["ready"] and receipt()["link"]["link_id"] != link["link_id"])
    fresh = receipt()["link"]
    assert fresh["ifindex"] == link["ifindex"] and fresh["program_id"] == link["program_id"]
    assert "clsact" in run("r", "tc", "qdisc", "show", "dev", "lan")
    actual = bpf("net", "show", "dev", "lan")[0]["tc"]
    assert any(r["kind"] == "tcx/ingress" and r["link_id"] == fresh["link_id"]
               and r["prog_id"] == fresh["program_id"] and r["ifindex"] == fresh["ifindex"]
               for r in actual), actual
    print("TCX detached and restored", link, fresh)


def check_symmetry():
    assert send("w2", PEER, "10.18.2.2", 9001, 2, 31000) == 0
    for i in (1, 2):
        # Force the wrong main default, local-output table and ordinary LAN
        # classification for each inbound direction independently.
        if i == 1:
            ip("r", "route", "add", "default", "via", "10.18.2.1", "metric", 5)
            text = policy(symmetric=1, rule=f"client {LAN}.2 pin blue 1").replace("10 1000", "30 1000")
        else:
            ip("r", "route", "del", "default", "via", "10.18.2.1", "metric", 5)
            text = policy(symmetric=1, rule=f"client {LAN}.2 pin red 1")
        assert reload(text)["local_out"]["slot"] == 2-i
        assert f"dev wan{3-i}" in ip("r", "route", "get", PEER)
        for port in (9000, 9001):
            assert send(f"w{i}", PEER, f"10.18.{i}.2", port, 10, 32000 + 100*i + 20*(port-9000)) == 10
        assert count("r", "proof", f"reply{i}") == 20
    before = count("r", "proof", "original")
    send("l", LAN + ".4", "198.18.0.88", 7777, 5, 28000)
    assert count("r", "proof", "original") == before + 5
    print("Off: WAN2 DNAT 0/2. On: 40/40 local and DNAT replies against opposite defaults with exact marks, LAN original 5/5.")


def check_fence():
    reload(policy(probe=True))
    wait("probe up", lambda: stats()["wans"][0]["rtt_ms"] > 0)
    ip("r", "route", "add", "198.18.0.77/32", "via", "10.18.2.1")
    send("l", LAN + ".3", "198.18.0.77", 7778, 5, 26000)
    assert count("w2", "watch", "leaks") == 5
    nft("w1", """table ip block {
 chain probe {
  type filter hook input priority filter; policy accept;
  ip protocol icmp ip daddr 198.51.100.42 drop
 }
}""")
    wait("strict withdrawal", lambda: stats()["wans"][0]["withdrawal"] == "ProbeOnly")
    # Reconciliation during a probe outage must not resurrect the default.
    reload(policy(probe=True, reverse=True, weight=3))
    assert stats()["wans"][0]["withdrawal"] == "ProbeOnly"
    routes = ip("r", "route", "show", "table", 1000)
    assert "default via" not in routes and "unreachable default" in routes and PEER in routes
    assert stats()["local_out"]["slot"] == 1
    send("l", LAN + ".3", "198.18.0.77", 7778, 50, 26010)
    assert count("w2", "watch", "leaks") == 5
    assert "counter packets 50 " in run("r", "nft", "list", "chain", "inet", "campusmwan_fence", "forward_guard")
    run("w1", "nft", "delete", "table", "ip", "block")
    wait("recovery", lambda: stats()["wans"][0]["withdrawal"] == "Active")
    assert "default via" in ip("r", "route", "show", "table", 1000)
    assert "campusmwan_fence" not in run("r", "nft", "list", "tables")
    ip("r", "route", "del", "198.18.0.77/32")
    print("Down with live gateway and a preferred main route: 5/5 control, 50 fence drops, 0 leaks, recovered.")


def check_lease():
    reload(policy())
    def kernel():
        return (ip("r", "-N", "route", "show", "table", "all"),
                ip("r", "-N", "rule", "show"))
    baseline = kernel()
    for phase, generation in [("fenced", 72), ("active", 73)]:
        tmp = lease.with_suffix(".new")
        tmp.write_text(json.dumps(dict(json.loads(lease.read_text()), phase=phase,
                                       owner_generation=generation)))
        tmp.replace(lease)
        if phase == "fenced":
            wait("live owner fence", lambda: receipt()["code"] == "owner_fenced")
            assert kernel() == baseline
            assert not bpf("net", "show", "dev", "lan")[0]["tc"]
        else:
            wait("live regrant", lambda: receipt()["ready"] and stats()["owner_generation"] == 73
                 and stats()["local_out"])
    print("Live lease revoked without changing routes or rules. TCX suspended and regranted at generation 73.")


def check_staging():
    reload(policy())
    # Hold the inactive-bank reference as a reader paused after a flip.
    before = selector()
    inactive = before[0] ^ 1
    def hold(n):
        run("r", "bpftool", "map", "update", "id", maps["BANK_READERS"], "key",
            *struct.pack("<I", inactive), "value", *struct.pack("<Q", n))
    saved = dump(f"WAN_TABLE{inactive}")
    hold(1)
    try:
        config.write_text(policy(weight=5))
        daemon.send_signal(signal.SIGHUP)
        wait("busy bank", lambda: receipt()["code"] == "readback_failed")
        assert selector() == before and saved == dump(f"WAN_TABLE{inactive}")
    finally:
        hold(0)
    wait("reader quiescence", lambda: receipt()["ready"] and stats()["wans"][0]["weight"] == 5)
    assert selector()[1] > before[1]
    print("Held bank was untouched until quiescence. A fresh generation followed release.")
    reload(policy(rule=f"lpm 198.18.0.88/32 mode weighted\nclient {LAN}.4 mode weighted"))
    populated = selector()[0]
    assert len(dump(f"CLIENT_POLICY{populated}")) == 2 and len(dump(f"DST_POLICY{populated}")) == 1
    reload(policy())
    reload(policy())
    assert not dump("DST_POLICY0") and not dump("DST_POLICY1")
    assert len(dump("CLIENT_POLICY0")) == len(dump("CLIENT_POLICY1")) == 1
    original = selector()
    inactive = original[0] ^ 1
    run("r", "bpftool", "map", "freeze", "id", maps[f"GLOBAL_CFG{inactive}"])
    config.write_text(policy(weight=7, rule="lpm 198.18.0.0/16 pin blue 1"))
    daemon.send_signal(signal.SIGHUP)
    wait("failed bank write", lambda: receipt()["code"] == "readback_failed")
    assert selector() == original and dump(f"DST_POLICY{inactive}") and not dump(f"DST_POLICY{original[0]}")
    print("Inactive config frozen after stale keys retired. Failed partial stage kept selector", original)


with tempfile.TemporaryDirectory() as directory, ExitStack() as cleanup:
    root = Path(directory)
    config = root / "policy"
    maps = {}
    lease = root / "owner-lease.json"
    os.environ.update(CAMPUSWRT_OWNER_LEASE=str(lease), CAMPUSWRT_LOCK_DIR=str(root/"locks"),
                      CAMPUSWRT_BUDGET_FILE=str(root/"budget"))
    lease.write_text(json.dumps({
        "schema_version": 1,
        "boot_id": Path("/proc/sys/kernel/random/boot_id").read_text().strip(),
        "owner_generation": 71,
        "owner": "mwan",
        "phase": "active",
    }))
    config.write_text(policy())
    if sys.argv[1:] == ["--pressure"]:
        root = root / "publication"
        root.mkdir(mode=0o700)
        run(None, "mount", "-t", "tmpfs", "-o", "size=1M,nr_inodes=64,mode=0700,nodev,nosuid", "tmpfs", root)
        cleanup.callback(run, None, "umount", root)
    try:
        setup()
        command = [BIN, "--iface", "lan", "--config", config, "--stats-file", root/"stats.json", "--stats-interval-ms", "200"]
        if sys.argv[1:] == ["--sparse"]:
            check_sparse()
            raise SystemExit(0)
        if sys.argv[1:] == ["--pressure"]:
            daemon = spawn("r", *command, "--ebpf", ELF)
            wait("start", lambda: receipt()["ready"] and stats()["local_out"])
            check_fd_reload()
            check_pressure()
            raise SystemExit(0)
        if len(sys.argv) > 1:
            old = sp.run(["ip", "netns", "exec", names["r"], *command, "--ebpf", sys.argv[1]],
                         text=True, capture_output=True, check=False, timeout=10)
            assert old.returncode and "untrusted classifier identity" in old.stderr, old
            print("Old ABI rejected.")
        daemon = spawn("r", *command, "--ebpf", ELF)
        wait("start", lambda: receipt()["ready"] and stats()["local_out"])
        check_paths()
        check_symmetry()
        check_fence()
        check_lease()
        recorded = json.loads((root / "line-slots.json").read_text())["slots"]
        daemon.terminate()
        assert daemon.wait(5) == 0
        config.write_text(policy(reverse=True))
        daemon = spawn("r", *command, "--ebpf", ELF)
        wait("restart", lambda: receipt()["ready"] and stats()["local_out"])
        assert recorded == json.loads((root / "line-slots.json").read_text())["slots"]
        assert [w["line_id"] for w in stats()["wans"]] == ["fiber", "radio"]
        print("Reversed restart preserved slots and epochs.", [(v["line_id"],v["slot"],v["path_epoch"]) for v in recorded])
        collect_maps(receipt()["link"])
        check_staging()
    finally:
        for p in reversed(procs):
            p.terminate()
            try:
                p.wait(5)
            except sp.TimeoutExpired:
                p.kill()
                p.wait()
        for name in created:
            sp.run(["ip", "netns", "del", name], check=True)
