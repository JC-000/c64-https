#!/usr/bin/env python3
"""test_cold_bank_vice.py -- a cut-short LOAD against cold_bank_init, in VICE.

Audit C11-2. $C000-$CFFF is where the uci-comb PRG carries its cold code AND
where the TCP ring lives. A LOAD that stops short of $C000 (RUN/STOP, a read
error) leaves the last session's ring there: bytes a server chose. This puts
such bytes in $C000-$CFFF (code at both tenants' entries, the marker at both
tail positions), then writes the PRG up to the cut, runs cold_bank_init and
calls a tenant, on a real 6510 with VICE's REU. The bank must refuse.

A whole LOAD is the control: it must be accepted, so a refusal means
something.

Not dispatched by run_all_tests.py (it needs its own comb build and its own
machine state). Usage:

    python3 tools/test_cold_bank_vice.py          # make clean && make <comb TS>
    C64_SKIP_BUILD=1 python3 tools/test_cold_bank_vice.py
    C64_COLD_PROFILE="BACKEND=uci USE_NISTCURVES_ONCHIP_COMB=1" ...

Exit 0 pass, 1 fail, 2 could not run.
"""
from __future__ import annotations

import os
import subprocess
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
REPO = HERE.parent
sys.path.insert(0, str(HERE))

from c64_test_harness import (                              # noqa: E402
    Labels, ViceInstanceManager, jsr, read_bytes, wait_for_text, write_bytes,
)
from _vice_helpers import default_vice_config               # noqa: E402
from _skip_policy import cannot_run, verdict                # noqa: E402

PRG = REPO / "build/c64-https.prg"
LABELS = REPO / "build/labels.txt"
PROFILE = os.environ.get(
    "C64_COLD_PROFILE",
    "BACKEND=uci USE_NISTCURVES_ONCHIP_COMB=1 TRUST_STORE=1").split()
CERTIFIES = "a cut-short LOAD cannot get stale $C000 bytes run as cold code"

LOAD = 0x0801
MARK = 0x5C
BOOT_STUB, CALL_STUB = 0x0340, 0x0360      # page 3, past jsr()'s $0334-$0338
FLAG_RAN, FLAG_P = 0x03F0, 0x03F1
# lda #$42 / sta FLAG_RAN / clc / rts
PAYLOAD = bytes([0xA9, 0x42, 0x8D, FLAG_RAN & 0xFF, FLAG_RAN >> 8, 0x18, 0x60])

PASSED, FAILED = 0, []


def check(ok, msg):
    global PASSED
    print(f"  {'PASS' if ok else 'FAIL'}  {msg}")
    if ok:
        PASSED += 1
    else:
        FAILED.append(msg)


def ram_write(t, addr, data):
    """Write RAM under whatever is banked in ($01 = $34 around it)."""
    old = read_bytes(t, 1, 1)
    write_bytes(t, 1, b"\x34")
    write_bytes(t, addr, data)
    write_bytes(t, 1, old)


def stale_ring(L, groups):
    lo = L["__COLD_IMAGE_START__"]
    ring = bytearray([0xEA]) * 0x1000
    for load, run, entry, tail in groups:
        at = L[load] - lo + L[entry] - L[run]
        ring[at:at + len(PAYLOAD)] = PAYLOAD
        ring[L[tail] - lo] = MARK
    return bytes(ring)


def bank_out(body):
    """BASIC ROM out around `body`, as the program runs."""
    return (bytes([0x78, 0xA5, 0x01, 0x29, 0xFE, 0x85, 0x01]) + body
            + bytes([0xA5, 0x01, 0x09, 0x01, 0x85, 0x01, 0x58, 0x60]))


def run_case(t, L, prg, groups, cut):
    """Stale ring at $C000, then a LOAD that wrote [$0801, cut); then boot's
    cold_bank_init and one call to each tenant. Returns (stashed, results)."""
    ram_write(t, 0xA000, bytes(0x2000))           # boot zeroes this span
    ram_write(t, 0xC000, stale_ring(L, groups))
    body = prg[2:]
    for lo, hi in ((LOAD, min(cut, 0xA000)), (0xC000, cut)):
        if hi > lo:
            ram_write(t, lo, body[lo - LOAD:hi - LOAD])
    init = L["cold_bank_init"]
    write_bytes(t, BOOT_STUB, bank_out(bytes([0x20, init & 0xFF, init >> 8])))
    jsr(t, BOOT_STUB, timeout=600)
    stashed = read_bytes(t, L["cold_stashed"], 1)[0]
    results = []
    call = L["cold_call"]
    for entry_no, (load, run, entry, _) in zip((0, 1), groups):   # COLD_E_*
        ram_write(t, L["net_tcp_state"], b"\0")
        ram_write(t, L["tls_state"], b"\0")
        write_bytes(t, FLAG_RAN, b"\0\0")
        write_bytes(t, CALL_STUB, bank_out(bytes(
            [0xA0, entry_no, 0x20, call & 0xFF, call >> 8,
             0x08, 0x68, 0x8D, FLAG_P & 0xFF, FLAG_P >> 8])))
        # A tenant whose entry did arrive is the real one, which talks to a
        # keyboard and a UCI this machine has not got: call only the others.
        if L[load] + L[entry] - L[run] < cut:
            continue
        jsr(t, CALL_STUB, timeout=600)
        ran, p = read_bytes(t, FLAG_RAN, 2)
        results.append((entry, ran == 0x42, bool(p & 1)))
    return stashed, results


def main() -> int:
    if os.environ.get("C64_SKIP_BUILD") != "1":
        subprocess.run(["make", "clean"], cwd=REPO, capture_output=True)
        p = subprocess.run(["make", *PROFILE], cwd=REPO, capture_output=True, text=True)
        if p.returncode != 0:
            return cannot_run(f"make {' '.join(PROFILE)} failed:\n{p.stdout[-1500:]}"
                              f"{p.stderr[-1500:]}", certifies=CERTIFIES)
    if not PRG.is_file() or not LABELS.is_file():
        return cannot_run("no build/c64-https.prg + labels.txt", certifies=CERTIFIES)
    L = Labels.from_file(str(LABELS))
    prg = PRG.read_bytes()
    if L.address("cold_bank_init") is None:
        return cannot_run("build/ is not a uci-comb cold-bank image",
                          certifies=CERTIFIES)
    groups = [("__TARGET_PROMPT_CODE_LOAD__", "__COLD_RUN_UI_START__",
               "cold_target_prompt", "__COLD_TAIL_UI_LOAD__")]
    lo = L["__COLD_IMAGE_START__"]
    cuts = [("LOAD stopped at $C000", lo),
            ("LOAD stopped inside the UI group", lo + 16)]
    if L.address("cold_ts_load") is not None:                   # TRUST_STORE
        groups.append(("__TRUST_STORE_CODE_LOAD__", "__COLD_RUN_TRUST_START__",
                       "cold_ts_load", "__COLD_TAIL_TRUST_LOAD__"))
        cuts.append(("LOAD stopped inside the TRUST group",     # at the entry
                     L["__TRUST_STORE_CODE_LOAD__"] + L["cold_ts_load"]
                     - L["__COLD_RUN_TRUST_START__"]))
    with ViceInstanceManager(config=default_vice_config(warp=True, sound=False)) as mgr:
        inst = mgr.acquire()
        t = inst.transport
        if wait_for_text(t, "READY.", timeout=60, verbose=False) is None:
            return cannot_run("VICE never reached READY.", certifies=CERTIFIES)
        stashed, _ = run_case(t, L, prg, groups, LOAD + len(prg) - 2)
        check(stashed == 1, f"control: a whole LOAD is stashed (cold_stashed={stashed})")
        for name, cut in cuts:
            stashed, results = run_case(t, L, prg, groups, cut)
            check(stashed == 0, f"{name}: not stashed (cold_stashed={stashed})")
            for entry, ran, carry in results:
                check(not ran and carry,
                      f"{name}: {entry} refused (payload ran={ran}, C={int(carry)})")
        mgr.release(inst)
    print(f"{PASSED} checks passed, {len(FAILED)} failed")
    return verdict(PASSED, len(FAILED), certifies=CERTIFIES)


if __name__ == "__main__":
    sys.exit(main())
