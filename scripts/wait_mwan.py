"""Bounded observations for the live dual-WAN suite."""
import json
from pathlib import Path
import sys
import time


def wait_for(pid, observe, description):
    deadline = time.monotonic() + 12
    while True:
        try:
            state = Path(f"/proc/{pid}/stat").read_text().rsplit(")", 1)[1].split()[0]
        except FileNotFoundError:
            state = "exited"
        if state in {"exited", "Z", "X"}:
            raise SystemExit(f"process {pid} exited while waiting for {description}")
        result = observe()
        if result:
            return result
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            raise SystemExit(f"timed out waiting for {description}")
        time.sleep(min(remaining, 0.05))


def matches(stats, condition):
    wan, peer = stats["wans"]
    if condition == "probes":
        return all(w["up"] and w["rtt_ms"] > 0 for w in (wan, peer))
    if condition == "counters":
        return all(stats["global"][k] > 0 for k in ("sticky_hits", "lpm_hits", "client_hits"))
    if condition == "down":
        return not wan["up"] and peer["up"]
    if condition == "rerouted":
        return not wan["up"] and peer["up"] and stats["global"]["failover_reroutes"] > 0
    if condition == "recovered":
        return wan["up"] and peer["up"]
    if condition == "latency":
        return (wan["up"] and peer["up"] and wan["rtt_ms"] > 20
                and 0 < peer["rtt_ms"] < wan["rtt_ms"])
    return not condition or wan["service"] == condition


def published(root, desired, applied, phase, code, condition=""):
    try:
        receipt = json.loads((root / "receipt.json").read_bytes())
        if (receipt["desired_generation"] != int(desired)
                or receipt["applied_generation"] != int(applied)
                or receipt["phase"] != phase or receipt["code"] != code
                or receipt["ready"] is not (phase == "applied")):
            return False
        if phase != "applied":
            return code != "lock_busy" or receipt["retryable"] is True
        stats = json.loads((root / "stats.json").read_bytes())
        return (stats["instance_id"] == receipt["instance_id"]
                and stats["operation_id"] == receipt["operation_id"]
                and stats["applied_generation"] == int(applied) and matches(stats, condition))
    except FileNotFoundError:
        return False


if __name__ == "__main__":
    path, pid, *args = sys.argv[1:]
    root = Path(path)
    if args == ["server"]:
        wait_for(pid, (root / "listening").exists, "HTTP server")
    else:
        wait_for(pid, lambda: published(root, *args), " ".join(args))
