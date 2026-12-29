"""Verify the legacy Aya map contract without loading the packaged classifier."""

from pathlib import Path
import re
import struct
import subprocess
import sys


# Map type, key size, value size, capacity, flags. POLICY_LPM uses NO_PREALLOC.
MAPS = {
    'CLIENT_POLICY': (1, 4, 16, 256, 0),
    'GLOBAL_CFG': (2, 4, 32, 1, 0),
    'GLOBAL_STATS': (6, 4, 72, 1, 0),
    'POLICY_LPM': (11, 8, 16, 1024, 1),
    'RR_CURSOR': (2, 4, 4, 1, 0),
    'SCRATCH': (6, 4, 16, 1, 0),
    'STICKY_FLOW': (9, 4, 16, 16384, 0),
    'WAN_SCHED': (2, 4, 144, 1, 0),
    'WAN_STATS': (6, 4, 32, 24, 0),
    'WAN_TABLE': (2, 4, 32, 24, 0),
}


def check(path):
    data = path.read_bytes()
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


if __name__ == '__main__':
    check(Path(sys.argv[1]))
