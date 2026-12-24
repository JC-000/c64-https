#!/usr/bin/env python3
"""cold_image_hash.py <prg> <labels> -- write the cold image's SHA-256 into a
linked uci-comb PRG (the Makefile runs it after ld65).

cold_bank_init (src/net/uci/cold_bank.s) stashes $C000.. only if those bytes
hash to cold_image_sha: after a cut-short LOAD they are a server-written TCP
ring. Neither ca65 nor ld65 can hash, so the digest is written here. A PRG
that skips this step refuses its cold bank. Deterministic.
"""
from __future__ import annotations

import hashlib
import re
import sys

LABEL = re.compile(r"^al\s+(?:C:)?([0-9A-Fa-f]+)\s+\.(\S+)$")


def patch(prg: bytes, labels_text: str) -> bytes:
    labels = {m[2]: int(m[1], 16)
              for m in map(LABEL.match, labels_text.splitlines()) if m}
    start = labels["__COLD_IMAGE_START__"]
    end, at = labels["cold_image_end"], labels["cold_image_sha"]
    base = (prg[0] | prg[1] << 8) - 2
    if not (base + 2 <= at and at + 32 <= start < end <= base + len(prg)):
        raise ValueError(f"cold image ${start:04X}-${end:04X} / digest ${at:04X} "
                         "do not fit this PRG")
    out = bytearray(prg)
    out[at - base:at - base + 32] = hashlib.sha256(prg[start - base:end - base]).digest()
    return bytes(out)


def main(argv: list[str]) -> int:
    if len(argv) != 3:
        print(__doc__, file=sys.stderr)
        return 2
    prg_path, labels_path = argv[1], argv[2]
    try:
        with open(prg_path, "rb") as f:
            prg = f.read()
        with open(labels_path) as f:
            out = patch(prg, f.read())
    except (OSError, KeyError, ValueError) as exc:
        print(f"ERROR: cold_image_hash: {type(exc).__name__}: {exc}", file=sys.stderr)
        return 1
    with open(prg_path, "wb") as f:
        f.write(out)
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
