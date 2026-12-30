"""Verify the ABI v3 Aya map contract without loading the packaged classifier."""

import argparse
import gzip
import hashlib
import json
from pathlib import Path
import platform
import stat
import re
import struct
import subprocess
import sys


# Map type, key size, value size, capacity, flags (NO_PREALLOC = 1).
MAPS = {
    'POLICY_SELECTOR': (1, 4, 8, 1, 1),
    'BANK_READERS': (2, 4, 8, 2, 0),
    'GLOBAL_STATS': (6, 4, 88, 1, 0),
    'STICKY_FLOW': (9, 20, 24, 16384, 0),
    'WAN_STATS': (6, 4, 32, 24, 0),
}
for bank in (0, 1):
    MAPS.update({
        f'GLOBAL_CFG{bank}': (2, 4, 40, 1, 0),
        f'WAN_TABLE{bank}': (2, 4, 40, 24, 0),
        f'SCHEDULE{bank}': (2, 4, 144, 1, 0),
        f'CLIENT_POLICY{bank}': (1, 4, 20, 256, 0),
        f'DST_POLICY{bank}': (11, 8, 20, 1024, 1),
    })


TRUSTED = "40adb0e5d70c938a87683b57ec867e3e55ef5dd0e2aa48bb9d88968dbbc1b52f"


def check(path):
    if not stat.S_ISREG(path.lstat().st_mode):
        sys.exit("Not a plain file")
    data = path.read_bytes()
    if hashlib.sha256(data).hexdigest() != TRUSTED:
        sys.exit('Packaged classifier digest mismatch')
    if (data[:6] != b'\x7fELF\x02\x01' or
            struct.unpack_from('<HH', data, 16) != (1, 247)):
        sys.exit('Expected relocatable little-endian ELF64 BPF')
    listing = subprocess.check_output(['readelf', '-WSs', path], text=True)
    sections = {}
    for index, name, offset, size in re.findall(
            r'\[\s*(\d+)\]\s+(\S+)\s+PROGBITS\s+\w+\s+(\w+)\s+(\w+)', listing):
        sections[name] = (index, int(offset, 16), int(size, 16))
    index, start, length = sections['maps']
    if length != 28 * len(MAPS):
        sys.exit('Unexpected maps section size')
    seen = {}
    classifier = False
    for line in listing.splitlines():
        fields = line.split()
        if len(fields) != 8 or fields[4] != 'GLOBAL':
            continue
        _, value, size, kind, _, _, section, name = fields
        if kind == 'FUNC' and name == 'mwan_lan_ingress':
            classifier = section == sections['classifier'][0] and int(size) > 0
        if section != index:
            continue
        pos = int(value, 16)
        if kind != 'OBJECT' or size != '28' or pos % 28 or pos >= length:
            sys.exit(f'Invalid map symbol {name}')
        record = struct.unpack_from('<7I', data, start + pos)
        if name not in MAPS or record != (*MAPS[name], 0, 0) or pos in seen:
            sys.exit(f'Unexpected map {name} at {pos}: {record}')
        seen[pos] = name
    if not classifier or set(seen.values()) != set(MAPS):
        sys.exit('Missing classifier or map symbols')
    print(f'mwan_lan_ingress and {len(seen)} packaged maps verified')


def run(*args):
    return subprocess.check_output(args, text=True).strip()


def inventory(elf, core, target):
    root = Path("openwrt/campus-mwan")
    makefile = (root / "Makefile").read_text()
    if not target or not core.is_file() or core.is_symlink():
        sys.exit("Expected a plain built core and its target")
    arch = target.split("-")[0]
    machine = {"x86_64": 62, "aarch64": 183, "arm": 40, "mipsel": 8, "riscv64gc": 243}.get(arch)
    header = core.read_bytes()[:20]
    if (header[:4] != b"\x7fELF" or header[5] != 1 or
            int.from_bytes(header[18:20], 'little') != machine):
        sys.exit("Wrong core architecture or byte order")
    members = [
        (core, "usr/bin/mwan-core", "core", 0o755),
        (elf, "usr/lib/campus-mwan/mwan-ebpf", "classifier", 0o644),
        (root / "files/campusmwan.init", "etc/init.d/campusmwan", "init", 0o755),
        (root / "files/campusmwan.hotplug", "etc/hotplug.d/iface/75-campusmwan", "hotplug", 0o755),
        (root / "files/campusmwan.config", "etc/config/campusmwan", "config", 0o600),
    ]
    files = []
    for source, destination, kind, mode in members:
        if not stat.S_ISREG(source.lstat().st_mode):
            sys.exit(f"Unexpected member {source}")
        blob = source.read_bytes()
        if not blob or (kind in ("init", "hotplug", "config") and b"\r" in blob):
            sys.exit(f"Empty or non-LF member {source}")
        if kind in ("init", "core") and not source.stat().st_mode & 0o111:
            sys.exit(f"Missing executable mode {source}")
        install = {0o755: "BIN", 0o644: "DATA", 0o600: "CONF"}[mode]
        if not re.search(rf"\$\(INSTALL_{install}\).*? \$\(1\)/{re.escape(destination)}$", makefile, re.M):
            sys.exit(f"Unexpected install mode or path {destination}")
        files.append({"path": destination, "kind": kind, "bytes": len(blob),
                      "sha256": hashlib.sha256(blob).hexdigest(), "mode": f"{mode:04o}",
                      "gzip_bytes": len(gzip.compress(blob, mtime=0)), "qualification": "host_candidate"})
    metadata = dict(re.findall(r"^PKG_(NAME|VERSION|RELEASE):=(\S+)", makefile, re.M))
    if set(metadata) != {"NAME", "VERSION", "RELEASE"}:
        sys.exit("Incomplete package identity")
    return {
        "schema_version": 1, "role": "companion", "package": metadata["NAME"],
        "version": metadata["VERSION"], "release": metadata["RELEASE"],
        "commit": run("git", "rev-parse", "HEAD"),
        "dirty": bool(run("git", "status", "--porcelain")),
        "target": target, "endianness": "little", "ebpf_abi": 3,
        "kernel": platform.release(), "requires": ["sched_cls", "clsact", "bpf", "policy_routing"],
        "toolchain": run("rustc", "-Vv"), "files": files, "maps": MAPS,
        "storage": {"unpacked_bytes": sum(f["bytes"] for f in files),
                    "gzip_member_bytes": sum(f["gzip_bytes"] for f in files),
                    "ipk_bytes": None, "upgrade_peak_bytes": None},
        "tests": ["elf-identity", "map-contract", "openwrt-syntax", "policy", "rpc-fixtures", "workspace"],
        "publishable": False, "qualification": "unsigned_host_candidate",
    }


if __name__ == '__main__':
    parser = argparse.ArgumentParser()
    parser.add_argument("elf", type=Path)
    parser.add_argument("--core", type=Path)
    parser.add_argument("--target")
    parser.add_argument("--manifest", type=Path)
    args = parser.parse_args()
    check(args.elf)
    if args.manifest:
        if not args.core or not args.target:
            parser.error("--manifest needs --core and --target")
        data = inventory(args.elf, args.core, args.target)
        args.manifest.write_text(json.dumps(data, sort_keys=True, separators=(",", ":")) + "\n")
        print(f"Verified {len(data['files'])} candidate members, {data['storage']['unpacked_bytes']} bytes")
