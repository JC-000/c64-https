#!/usr/bin/env python3
"""test_server_closed_msg.py - a failed handshake on a CLOSED socket says so.

Why this exists
---------------
Servers enforce a handshake deadline (browserleaks.com 45 s).  A client that
is slower sends its Finished into a closed socket.  ``do_https_get``
(src/boot.s) always prints ``TLS HANDSHAKE FAILED`` when ``tls_connect``
fails, exactly as before, and when ``net_tcp_state`` reads CLOSED it prints
``SERVER CLOSED CONNECTION`` as a second line.  CLOSED = the peer closed the
connection (UCI: a zero-length read, i.e. FIN; ip65: FIN or RST); a UCI RST is ERROR.  The
second line never replaces the first, so a handshake that a closing peer
also failed on the crypto still shows the failure.  It then calls
``net_tcp_close`` in every case.

What this drives
----------------
No network.  do_https_get runs for real with DNS and TCP connect stubbed to
CLC/RTS, ``net_tcp_close`` replaced by a call counter, and tls_connect
replaced by ``LDA #state / STA net_tcp_state / SEC / RTS`` -- a failed
handshake with the socket left in the chosen state.  The screen is cleared
first and read after.

Cases: CLOSED -> both lines, in that order; CONNECTED, ERROR, CONNECT_FAIL
-> only the first.  net_tcp_close must have run exactly once in all four.

Usage:
    python3 tools/test_server_closed_msg.py [--verbose]

Env:
    C64_SKIP_BUILD=1   reuse the already-built PRG (either backend)

Requires: Python 3.10+, c64_test_harness, VICE x64sc
"""

from __future__ import annotations

import os
import subprocess
import sys

from c64_test_harness import (
    Labels, ViceInstanceManager, read_bytes, write_bytes, jsr, wait_for_text,
)

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from _vice_helpers import default_vice_config, menu_wait  # noqa: E402
from _skip_policy import verdict  # noqa: E402
from test_tls_connected_latch import Patcher, assert_shadow_ram_readable  # noqa: E402

PROJECT_ROOT = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..")
PRG_PATH = os.path.join(PROJECT_ROOT, "build", "c64-https.prg")
LABELS_PATH = os.path.join(PROJECT_ROOT, "build", "labels.txt")

VERBOSE = False

# src/net/net_states.inc
NET_TCP_CLOSED, NET_TCP_CONNECTED, NET_TCP_ERROR, NET_TCP_CONNECT_FAIL = 0, 1, 2, 3

NEW_MSG = "SERVER CLOSED CONNECTION"
OLD_MSG = "TLS HANDSHAKE FAILED"

REQUIRED_LABELS = ["do_https_get", "net_initialized", "net_dns_resolve",
                   "net_tcp_connect", "net_tcp_close", "tls_connect",
                   "net_tcp_state", "tls_reached_connected"]

SCREEN = 0x0400
KERNAL_CLRSCR = 0xE544
DRIVER_ADDR = 0x03C0      # 10 B; cassette buffer, as test_tls_connected_latch
CARRY_ADDR = 0x03CA
CLOSE_COUNT_ADDR = 0x03CB  # net_tcp_close call counter
POISON = 0xA5
CLC_RTS = bytes([0x18, 0x60])


def screen_text(t) -> str:
    out = []
    for c in read_bytes(t, SCREEN, 1000):
        c &= 0x7F
        if 1 <= c <= 26:
            out.append(chr(c + 64))
        elif 0x20 <= c <= 0x3F:
            out.append(chr(c))
        else:
            out.append(" ")
    return " ".join("".join(out).split())


def run_case(t, labels, state: int) -> tuple[str, int]:
    """do_https_get with a failing tls_connect that leaves net_tcp_state."""
    p = Patcher(t)
    saved = t.read_registers()
    try:
        for name in ("net_dns_resolve", "net_tcp_connect"):
            p.patch(labels[name], CLC_RTS, f"{name} stub")
        n_lo, n_hi = CLOSE_COUNT_ADDR & 0xFF, CLOSE_COUNT_ADDR >> 8
        p.patch(labels["net_tcp_close"],
                bytes([0xEE, n_lo, n_hi, 0x18, 0x60]),   # INC count / CLC / RTS
                "net_tcp_close counter")
        p.patch(CLOSE_COUNT_ADDR, b"\x00", "close counter")
        p.patch(labels["net_initialized"], b"\x01", "net_initialized")
        s_lo, s_hi = labels["net_tcp_state"] & 0xFF, labels["net_tcp_state"] >> 8
        p.patch(labels["tls_connect"],
                bytes([0xA9, state, 0x8D, s_lo, s_hi, 0x38, 0x60]),
                "failing tls_connect")
        if labels.address("https_target_prompt") is not None:
            # UCI: 'G' asks for host and path first; two RETURNs keep the
            # build-time target.
            write_bytes(t, 0x0277, b"\x0d\x0d")
            write_bytes(t, 0x00C6, b"\x02")
        jsr(t, KERNAL_CLRSCR, timeout=10.0)
        c_lo, c_hi = CARRY_ADDR & 0xFF, CARRY_ADDR >> 8
        t_lo, t_hi = labels["do_https_get"] & 0xFF, labels["do_https_get"] >> 8
        p.patch(DRIVER_ADDR, bytes([0x20, t_lo, t_hi, 0xA9, 0x00, 0x2A,
                                    0x8D, c_lo, c_hi, 0x60]), "driver")
        p.patch(CARRY_ADDR, bytes([POISON]), "carry latch")
        jsr(t, DRIVER_ADDR, timeout=60.0)
        if read_bytes(t, CARRY_ADDR, 1)[0] == POISON:
            raise RuntimeError("driver never returned; inconclusive")
        return screen_text(t), read_bytes(t, CLOSE_COUNT_ADDR, 1)[0]
    finally:
        p.restore()
        t.set_registers({k: saved[k] for k in ("A", "X", "Y")})


def run_tests(transport, labels) -> tuple[int, int]:
    passed = failed = 0
    assert_shadow_ram_readable(transport, labels)  # positive control: $A000+ is RAM

    cases = [
        ("socket CLOSED (peer closed the connection)", NET_TCP_CLOSED, True),
        ("socket CONNECTED", NET_TCP_CONNECTED, False),
        ("socket ERROR (wedge or UCI RST)", NET_TCP_ERROR, False),
        ("socket CONNECT_FAIL", NET_TCP_CONNECT_FAIL, False),
    ]
    for name, state, want_closed in cases:
        scr, closes = run_case(transport, labels, state)
        i_old, i_new = scr.find(OLD_MSG), scr.find(NEW_MSG)
        checks = [
            ("generic line always printed", i_old >= 0),
            ("closed line printed iff CLOSED", (i_new >= 0) == want_closed),
            ("closed line comes after the generic one",
             (not want_closed) or i_new > i_old),
            ("net_tcp_close called exactly once", closes == 1),
        ]
        ok = all(g for _, g in checks)
        print(f"\n  [{'+' if ok else '-'}] {name}")
        for label, g in checks:
            if not g or VERBOSE:
                print(f"        {'ok  ' if g else 'FAIL'} {label}")
        if not ok or VERBOSE:
            print(f"        closes={closes} screen: {scr[:200]}")
        passed, failed = (passed + 1, failed) if ok else (passed, failed + 1)
    return passed, failed


def main() -> int:
    global VERBOSE
    os.chdir(PROJECT_ROOT)
    VERBOSE = "--verbose" in sys.argv

    if os.environ.get("C64_SKIP_BUILD"):
        print("\n=== Building (skipped: C64_SKIP_BUILD set) ===")
    else:
        print("\n=== Building ===")
        subprocess.run(["make", "clean"], capture_output=True)
        result = subprocess.run(["make"], capture_output=True, text=True)
        if result.returncode != 0:
            print(f"Build failed:\n{result.stderr}")
            return 1
        print("  Build OK")

    if not os.path.exists(PRG_PATH):
        print(f"FATAL: {PRG_PATH} not found")
        return 1

    labels = Labels.from_file(LABELS_PATH)
    missing = [n for n in REQUIRED_LABELS if labels.address(n) is None]
    if missing:
        print(f"FATAL: required label(s) not found: {', '.join(missing)}")
        return 1

    print("\n=== Starting VICE ===")
    config = default_vice_config(prg_path=PRG_PATH, warp=True, ntsc=True,
                                 sound=False)
    with ViceInstanceManager(config=config) as mgr:
        inst = mgr.acquire()
        transport = inst.transport
        print(f"  VICE PID={inst.pid}, port={inst.port}")
        grid = wait_for_text(transport, "Q=QUIT", timeout=menu_wait(120),
                             verbose=False)
        if grid is None:
            print("FATAL: Main menu did not appear")
            mgr.release(inst)
            return 1
        try:
            passed, failed = run_tests(transport, labels)
        finally:
            mgr.release(inst)

    total = passed + failed
    print("\n" + "=" * 60)
    print(f"  Passed: {passed}/{total}   Failed: {failed}/{total}")
    print("=" * 60)
    return verdict(passed, failed,
                   certifies="the server-closed handshake message")


if __name__ == "__main__":
    sys.exit(main())
