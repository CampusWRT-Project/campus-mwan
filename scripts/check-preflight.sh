#!/bin/bash
# Run in a disposable network namespace. No writes to the host's routing state.
set -euo pipefail
if [[ "$1" != --isolated ]]; then
  exec unshare --mount --propagation private --net bash "$0" --isolated "$1"
fi
bin="$2"
root=$(mktemp -d "${TMPDIR:-/tmp}/preflight.XXXXXX")
trap 'rm -rf -- "$root"' EXIT
mkdir "$root/locks"
mount --bind "$root/locks" /var/lock
unset CAMPUSWRT_LOCK_DIR
export CAMPUSWRT_OWNER_LEASE="$root/lease.json"
export CAMPUSWRT_BUDGET_FILE="$root/budget.json"
ip link set lo up
for i in {1..5}; do
  ip link add "eth$i" type dummy
  ip link set "eth$i" up
  ip addr add "10.66.$i.2/24" dev "eth$i"
  printf 'wan w%d eth%d 1 10 %d none - 2000 1000 3 2 10.66.%d.1\n' \
    "$i" "$i" "$((999 + i))" "$i" >> "$root/five"
done
ip -4 -N rule show > "$root/unlocked.rules"
ip -4 -N route show table all > "$root/unlocked.routes"
python3 - "$bin" "$root" <<'PY'
import fcntl, json, os, subprocess, sys, time
from contextlib import ExitStack
from pathlib import Path

binary, root = sys.argv[1], Path(sys.argv[2])
budget = Path(os.environ["CAMPUSWRT_BUDGET_FILE"])
boot = Path("/proc/sys/kernel/random/boot_id").read_text().strip()
owner, route = "campuswrt-owner.lock", "campusmwan-route.lock"
cmd = [binary, "--iface", "lo", "--config", root/"five", "--stats-file", root/"stats.json",
       "--ebpf", "openwrt/campus-mwan/files/mwan-ebpf"]
for name, locks in [("route", [route]), ("owner", [owner]), ("both", [owner, route]),
                    ("override", [route]), ("budget", [])]:
    env = os.environ.copy()
    directory = Path("/var/lock")
    if name == "override":
        directory = root/"override"
        directory.mkdir()
        env["CAMPUSWRT_LOCK_DIR"] = str(directory)
    if not locks:
        budget.write_text(json.dumps(dict(schema_version=1, boot_id=boot, limits=dict(mwan_lines=4))))
    with ExitStack() as stack:
        for filename in locks:
            handle = stack.enter_context((directory/filename).open("a"))
            fcntl.flock(handle, fcntl.LOCK_EX | fcntl.LOCK_NB)
        start = time.monotonic()
        result = subprocess.run(["timeout", "8", "strace", "-f", "-qq", "-e", "trace=execve,openat,bpf",
                                 "-s", "512", "-o", root/f"trace.{name}", *cmd],
                                capture_output=True, text=True, env=env)
        elapsed = time.monotonic() - start
        code = "lock_busy" if locks else "budget_exceeded"
        assert result.returncode == 1 and code in result.stderr, result
        assert not locks or elapsed >= 1.9, elapsed
        r = json.loads((root/"receipt.json").read_bytes())
        assert r["code"] == code and r["ready"] is False and r["retryable"] is bool(locks), r
        assert r["applied_generation"] is None, r
        routes = subprocess.check_output(["ip", "-4", "route", "show", "table", "all", "proto", "242"])
        assert not routes, routes
        print(f"{name}: {code}, ready=false, protocol-242 routes=0, elapsed={elapsed:.2f}s")
budget.unlink()
lease = Path(os.environ["CAMPUSWRT_OWNER_LEASE"])
for owner, phase in [("guard", "active"), ("mwan", "fenced"), ("none", "quiesced"),
                     ("mwan", "preparing"), ("mwan", "rolling_back"), ("mwan", "repair_required")]:
    lease.write_text(json.dumps(dict(schema_version=1, boot_id=boot, owner_generation=77,
                                     owner=owner, phase=phase)))
    res = subprocess.run(["strace", "-f", "-qq", "-e", "trace=execve,openat,bpf", "-s", "512",
                          "-o", root/f"trace.{phase}", *cmd], capture_output=True, text=True)
    r = json.loads((root/"receipt.json").read_bytes())
    assert res.returncode == 1 and not r["ready"], (res, r)
    assert r["code"] == ("owner_not_granted" if phase == "active" else "owner_fenced"), r
    assert r["owner_generation"] == 77, r
    assert not subprocess.check_output(["ip", "-4", "route", "show", "table", "all", "proto", "242"])
lease.unlink()
print("6/6 OwnerLease denials before any write, protocol-242 routes=0")
PY
ip -4 -N rule show | cmp - "$root/unlocked.rules"
ip -4 -N route show table all | cmp - "$root/unlocked.routes"
ip rule add pref 100 fwmark 0x10000000/0xf0000000 lookup 1240
ip rule add pref 101 fwmark 0x20000000/0xf0000000 lookup 1241
ip -4 -N rule show > "$root/before.rules"
ip -4 -N route show table all > "$root/before.routes"
for ((i = 0; i < 24; i++)); do
  printf 'wan w%d eth%d 1 10 %d none - 2000 1000 3 2 -\n' \
    "$i" "$i" "$((1000 + i))" >> "$root/policy"
done
for ((i = 0; i < 10; i++)); do
  if strace -f -qq -e trace=execve,openat,bpf -s 512 -o "$root/trace.$i" \
      "$bin" --iface lo --config "$root/policy" \
      --stats-file "$root/stats.json" >"$root/out" 2>&1; then
    echo "conflict accepted" >&2
    exit 1
  fi
  if ! grep -q 'routing conflict' "$root/out"; then
    cat "$root/out" >&2
    exit 1
  fi
done
# Only grep's no-match status proves that all traces were clean.
if grep -E \
    -e 'execve\(".*/(conntrack|nft)"' \
    -e 'execve\(".*/ip".*"(add|del|replace|flush|change)"' \
    -e 'openat\(.*"/(proc/sys/|sys/).*O_(WRONLY|RDWR)' \
    -e 'bpf\(BPF_(PROG_LOAD|LINK_CREATE|MAP_UPDATE_ELEM)' \
    "$root"/trace.*; then
  echo "side effect before acceptance" >&2
  exit 1
elif [[ $? -ne 1 ]]; then
  echo "could not inspect preflight traces" >&2
  exit 1
fi
ip -4 -N rule show | cmp - "$root/before.rules"
ip -4 -N route show table all | cmp - "$root/before.routes"
echo "10/10 live Guard conflicts rejected, ip/sysctl/ECM/BPF mutations 0/0/0/0."
echo "No conntrack or nft invocations. Rules and routes unchanged."
