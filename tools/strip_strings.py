#!/usr/bin/env python3
import sys, struct, random, time

path = sys.argv[1]
data = bytearray(open(path, 'rb').read())

targets = [
    b'GCC: (GNU)',
    b'Mingw-w64 runtime failure:',
    b'libgcc_s_dw2-1.dll',
    b'runtime error ',
    b'x86_64-w64-mingw32',
    b'GNU C',
    b'GNU AS',
    b'.file\x00',
]

for t in targets:
    while True:
        pos = data.find(t)
        if pos == -1:
            break
        for i in range(len(t)):
            data[pos + i] = 0

# Strip Rich header (between "DanS" XOR'd marker and "Rich" signature)
rich_pos = data.find(b'Rich')
if rich_pos != -1:
    rich_key = struct.unpack_from('<I', data, rich_pos + 4)[0]
    dans_marker = struct.pack('<I', 0x536E6144 ^ rich_key)
    dans_pos = data.find(dans_marker, 0, rich_pos)
    if dans_pos != -1:
        for i in range(dans_pos, rich_pos + 8):
            data[i] = 0

# Randomize PE TimeDateStamp to look like a recent legitimate build
e_lfanew = struct.unpack_from('<I', data, 0x3C)[0]
ts_base = int(time.mktime(time.strptime("2024-06-01", "%Y-%m-%d")))
ts_range = int(time.mktime(time.strptime("2025-03-01", "%Y-%m-%d"))) - ts_base
fake_ts = ts_base + random.randint(0, ts_range)
struct.pack_into('<I', data, e_lfanew + 8, fake_ts)

open(path, 'wb').write(data)
