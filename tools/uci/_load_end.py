"""Did a KERNAL LOAD of a PRG run to its end? (rig_https_m3_demo.py)

A load from the mounted disk can end early with READY. and no error on the
screen. BASIC's direct-mode LOAD leaves the end address in VARTAB ($2D/$2E),
so compare that with where this PRG must end. Pure, so it is tested without
a device (tools/check_m3_client.py).
"""
from __future__ import annotations

VARTAB = 0x002D


def load_end(prg: bytes) -> int:
    """The address after the last byte of `prg` (2-byte load address first)."""
    return (prg[0] | (prg[1] << 8)) + len(prg) - 2


def check_load_end(prg: bytes, vartab: bytes) -> tuple[bool, str]:
    """(ok, reason) for the two bytes read at VARTAB after the LOAD."""
    want = load_end(prg)
    if len(vartab) != 2:
        return False, f"read {len(vartab)} byte(s) of VARTAB, not 2"
    got = vartab[0] | (vartab[1] << 8)
    if got != want:
        return False, f"LOAD ended at ${got:04X}, the PRG ends at ${want:04X}"
    return True, f"LOAD ran to ${want:04X}"
