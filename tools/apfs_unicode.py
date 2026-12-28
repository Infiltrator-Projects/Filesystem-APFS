# SPDX-License-Identifier: GPL-3.0-or-later
"""Generate the APFS lookup tables from Unicode 9.0, offline.

Pass icu4c/source/data/unidata from unicode-org/icu
409ddcd4596f13863e7c9ec20f48f2fc0021fffc and redirect stdout to
native/apfs_unicode_data.h. Only the generated constants ship.
"""
import hashlib
from pathlib import Path
import sys


def lines(name, expected):
    raw = (Path(sys.argv[1]) / name).read_bytes()
    if hashlib.sha256(raw).hexdigest() != expected:
        raise ValueError(f"Unexpected Unicode 9 source: {name}")
    return raw.decode("utf8").splitlines()


decomp, ccc, fold = {}, {}, {}
for row in lines("UnicodeData.txt", "68dfc414d28257b9b5d6ddbb8b466c768c00ebdf6cbf7784364a9b6cad55ee8f"):
    fields = row.split(";")
    cp = int(fields[0], 16)
    if fields[3] != '0':
        ccc[cp] = int(fields[3])
    if fields[5] and not fields[5].startswith("<"):
        decomp[cp] = tuple(int(v, 16) for v in fields[5].split())
for row in lines("CaseFolding.txt", "37d40cf8c2c35637f4a04e746814e1fc4eb764c272bed9238a87ee96a4866857"):
    if row.startswith("#") or not row.strip():
        continue
    code, mode, chars, _ = row.split(";")
    if mode.strip() in ("C", "F"):
        fold[int(code, 16)] = tuple(int(v, 16) for v in chars.split())


def nfd(cp):
    if cp not in decomp:
        return (cp,)
    return tuple(d for c in decomp[cp] for d in nfd(c))


pool, indexes = [0], {}


def pack(sequence):
    if sequence not in indexes:
        indexes[sequence] = len(pool)
        pool.extend((len(sequence), *sequence))
    return indexes[sequence]


records = []
for cp in sorted(decomp.keys() | ccc.keys() | fold.keys()):
    plain = nfd(cp)
    lower = tuple(d for c in plain for f in fold.get(c, (c,)) for d in nfd(f))
    assert max(len(plain), len(lower)) <= 4
    records.append((cp, 0 if plain == (cp,) else pack(plain),
                    0 if lower == (cp,) else pack(lower), ccc.get(cp, 0)))
assert len(pool) <= 65535
print("/* Generated Unicode 9 data. See UNICODE-NOTICE.txt and tools/apfs_unicode.py. */")
print("static const uint32_t unicode_values[]={")
for i in range(0, len(pool), 16):
    print(",".join(map(str, pool[i:i+16])) + ",")
print("};\nstatic const UnicodeEntry unicode_map[]={")
for r in records:
    print("{%d,%d,%d,%d}," % r)
print("};")
