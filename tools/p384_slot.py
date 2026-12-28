#!/usr/bin/env python3
"""The P-384 verifier's slot: where it is, how long it is, and what may be in it.

    p384_slot.py extent <map>                       prints "start code_size slot_size"
    p384_slot.py check  <map> <labels> <prg>        the whole guard

The slot starts where LIB_NISTCURVES_P256_CODE starts and is
max(that segment's size, P384_SLOT_MIN) bytes long. The bytes behind the P-256
code up to the slot's end are a reserved tail: the P-384 module overwrites
them, so nothing may be linked there. They are the region's $00 fill in the
PRG, and they are part of the pristine image, its SHA-256 and the restore.

P384_SLOT_MIN is the one definition of the reserve (the P-384 module's size at
the pinned libs/nistcurves). A module that outgrows the slot fails its link
(tools/integration/build_nistcurves_p384_module.sh); raise the number then.
"""
import os
import re
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from measure_margins import parse_map_segments  # noqa: E402

P384_SLOT_MIN = 8074
CODE_SEG = "LIB_NISTCURVES_P256_CODE"
SLOT_LIMIT = 0xA000             # boot zeroes $A000-$BFFF: the slot ends below it


def die(msg):
    sys.exit("ERROR: P-384 slot: " + msg)


def segments(map_path):
    return parse_map_segments(open(map_path).read())


def slot_extent(segs):
    """(start, code_size, slot_size) from a map's segment list."""
    hits = [s for s in segs if s["name"] == CODE_SEG and s["size"]]
    if len(hits) != 1:
        die("expected one %s segment in the link map" % CODE_SEG)
    start, code = hits[0]["start"], hits[0]["size"]
    return start, code, max(code, P384_SLOT_MIN)


def check_segments(segs):
    """slot_extent, after refusing anything else linked inside the slot."""
    start, code, size = slot_extent(segs)
    end = start + size - 1
    what = "the slot $%04X-$%04X (%s, %d B, plus a reserved tail of %d B)" % (
        start, end, CODE_SEG, code, size - code)
    bad = ["%s ($%04X-$%04X)" % (s["name"], s["start"], s["end"]) for s in segs
           if s["name"] != CODE_SEG and s["size"] and s["start"] <= end and s["end"] >= start]
    if bad:
        die("segment %s is inside %s; nothing else may be linked there" % (", ".join(bad), what))
    if end >= SLOT_LIMIT:
        die("%s runs past $%04X" % (what, SLOT_LIMIT - 1))
    return start, code, size


def check(map_path, labels_path, prg_path):
    """check_segments, plus: no label or exported symbol in the tail (a plain equate is not
    in the label file), and the tail is $00 in the PRG."""
    start, code, size = check_segments(segments(map_path))
    tail, end = start + code, start + size
    bad = []
    for line in open(labels_path):
        m = re.match(r"al\s+(?:C:)?([0-9A-Fa-f]+)\s+\.(\S+)", line)
        # __NAME__ symbols are ld65's own region/segment markers
        if m and tail <= int(m.group(1), 16) < end and not m.group(2).startswith("__"):
            bad.append("%s=$%04X" % (m.group(2), int(m.group(1), 16)))
    if bad:
        die("symbol %s is inside the reserved tail $%04X-$%04X" % (", ".join(sorted(bad)), tail, end - 1))
    prg = open(prg_path, "rb").read()
    load = prg[0] | (prg[1] << 8)
    cut = prg[tail - load + 2:end - load + 2]
    if len(cut) != end - tail:
        die("the reserved tail $%04X-$%04X is not inside the PRG file" % (tail, end - 1))
    if any(cut):
        at = next(i for i, b in enumerate(cut) if b)
        die("reserved tail byte $%04X is $%02X in the PRG, not $00" % (tail + at, cut[at]))
    return start, code, size


def main(argv):
    if len(argv) == 2 and argv[0] == "extent":
        print("%d %d %d" % check_segments(segments(argv[1])))
    elif len(argv) == 4 and argv[0] == "check":
        print("[p384-slot] $%04X: code %d B, slot %d B" % check(*argv[1:]))
    else:
        sys.exit(__doc__)


if __name__ == "__main__":
    main(sys.argv[1:])
