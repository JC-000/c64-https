#!/usr/bin/env python3
"""test_resp_display.py - what the menu shows belongs to THIS fetch.

Three boot.s properties, driven through the real menu routines with only the
network and TLS stubbed:

  display  do_https_get prints no more than the body this fetch received
           (http_resp_len). http_resp_buf is not cleared between fetches, so
           an earlier, longer body used to show as the tail of a later one,
           and a fetch that received nothing showed the previous page. The
           response is parsed by the production path (http_recv_body): only
           tls_recv is replaced, handing over one canned record.
  net      do_net_init leaves net_initialized = 0 when a re-init fails, so
           'G' and 'H' refuse instead of dialling on a failed adapter.
  redial   (TRUST_STORE builds) https_redial starts a new attempt: a failed
           redial does not keep the last handshake's latch or HTTP status.

On TRUST_STORE and P384_CHAIN builds the trust policy and the chain check are
stubbed to "allow", so the display group drives the image's own parser, body
gate and print routine there too; what the policy withholds is
tools/test_p384_policy.py's subject. No network.

Usage:
    python3 tools/test_resp_display.py [--verbose]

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

SCREEN = 0x0400
KERNAL_CLRSCR = 0xE544
RESPONSE_ADDR = 0xC000     # canned record; the TCP ring, idle with net stubbed
STUB_ADDR = 0xC800         # tls_recv stand-in
ARMED_ADDR = 0xC7FF        # 1 = the record has not been handed over yet
COUNT_ADDR = 0xC7FE        # DNS call counter
LEN_ADDR = 0xC7F0          # length of the canned record

# Body bytes no menu message contains, in a sequence that does not repeat within
# 200: what is on the screen can be compared with the body byte for byte.
MARKS = "#%&*"
PATTERN = "".join(MARKS[(i >> s) & 3] for i in range(256) for s in (6, 4, 2, 0))

CLC_RTS = bytes([0x18, 0x60])
SEC_RTS = bytes([0x38, 0x60])
RTS = bytes([0x60])

REQUIRED_LABELS = ["do_https_get", "do_http_get", "do_net_init",
                   "net_initialized", "net_init", "net_dhcp_acquire",
                   "net_dns_resolve", "net_tcp_connect", "net_tcp_close",
                   "net_poll", "tls_connect", "tls_send", "tls_recv",
                   "tls_close", "tls_app_ptr", "tls_app_len",
                   "http_resp_buf", "http_resp_init", "http_get_plain",
                   "http_status", "tls_reached_connected"]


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
    return "".join(out)


def word(addr: int) -> tuple[int, int]:
    return addr & 0xFF, addr >> 8


def call(t, labels, name: str) -> str:
    """Clear the screen, run one routine, return the screen."""
    saved = t.read_registers()
    try:
        jsr(t, KERNAL_CLRSCR, timeout=10.0)
        jsr(t, labels[name], timeout=120.0)
        return screen_text(t)
    finally:
        t.set_registers({k: saved[k] for k in ("A", "X", "Y")})


def stub_policy(p, labels) -> None:
    """Prompt, trust policy and chain check out of the way: every body is allowed."""
    post = SEC_RTS
    if labels.address("p384_body_deny") is not None:
        # do_https_get presets the deny byte; the policy is what clears it.
        post = bytes([0xA9, 0x00, 0x8D, *word(labels["p384_body_deny"]), 0x38, 0x60])
    for name, code in (("https_target_prompt", CLC_RTS), ("trust_pre", CLC_RTS),
                       ("trust_bundle", CLC_RTS), ("p384_gate", CLC_RTS),
                       ("p384_chain_check", RTS), ("trust_post", post)):
        if labels.address(name) is not None:
            p.patch(labels[name], code, f"{name} stub")


def stub_network(p, t, labels) -> None:
    for name in ("net_dns_resolve", "net_tcp_connect", "net_tcp_close",
                 "net_poll", "tls_connect", "tls_send", "tls_close"):
        p.patch(labels[name], CLC_RTS, f"{name} stub")
    stub_policy(p, labels)
    p.patch(labels["net_initialized"], b"\x01", "net_initialized")
    # tls_recv: hand over the canned record once, then "nothing" (C=1).
    ptr, length = labels["tls_app_ptr"], labels["tls_app_len"]
    stub = bytes([0xAD, *word(ARMED_ADDR), 0xF0, 0x1B,       # LDA armed / BEQ +27
                  0xA9, RESPONSE_ADDR & 0xFF, 0x8D, *word(ptr),
                  0xA9, RESPONSE_ADDR >> 8, 0x8D, *word(ptr + 1),
                  0xAD, *word(LEN_ADDR), 0x8D, *word(length),
                  0xAD, *word(LEN_ADDR + 1), 0x8D, *word(length + 1),
                  0xCE, *word(ARMED_ADDR), 0x18, 0x60,       # DEC armed / CLC
                  0x38, 0x60])                               # SEC / RTS
    assert stub[5 + 27:] == SEC_RTS, "stub branch offset"
    p.patch(STUB_ADDR, stub, "tls_recv stand-in")
    p.patch(labels["tls_recv"], bytes([0x4C, *word(STUB_ADDR)]), "tls_recv jmp")


def fetch(t, labels, body: bytes | None) -> str:
    """One 'G'. body=None: nothing at all is received."""
    if body is None:
        write_bytes(t, ARMED_ADDR, b"\x00")
    else:
        rec = (b"HTTP/1.1 200 OK\r\nContent-Length: %d\r\n\r\n" % len(body)) + body
        write_bytes(t, RESPONSE_ADDR, rec)
        write_bytes(t, LEN_ADDR, bytes(word(len(rec))))
        write_bytes(t, ARMED_ADDR, b"\x01")
    return call(t, labels, "do_https_get")


def report(results: list, name: str, checks: list, screen: str = "") -> None:
    ok = all(g for _, g in checks)
    print(f"\n  [{'+' if ok else '-'}] {name}")
    for label, g in checks:
        if not g or VERBOSE:
            print(f"        {'ok  ' if g else 'FAIL'} {label}")
    if screen and (not ok or VERBOSE):
        print(f"        screen: {' '.join(screen.split())[:300]}")
    results.append(ok)


def display_cases(t, labels, results) -> None:
    p = Patcher(t)
    try:
        stub_network(p, t, labels)
        # Markers that no menu message contains.
        scr = fetch(t, labels, b"#" * 150)
        report(results, "control: a 150-byte body", [
            ("display-control: 150 bytes shown", scr.count("#") == 150)], scr)

        scr = fetch(t, labels, b"%" * 5)
        report(results, "a shorter body after a longer one", [
            ("display-short: the 5 bytes of this body shown",
             scr.count("%") == 5),
            ("display-short: nothing of the earlier body",
             "#" not in scr)], scr)

        scr = fetch(t, labels, b"")
        report(results, "Content-Length: 0", [
            ("display-empty: nothing of an earlier body",
             "#" not in scr and "%" not in scr)], scr)

        write_bytes(t, labels["http_resp_buf"], b"#" * 200)
        scr = fetch(t, labels, None)
        report(results, "a fetch that receives nothing", [
            ("display-nothing: the previous body is not shown",
             "#" not in scr)], scr)

        # 256: the length's low byte is 0, only its high byte says "long".
        scr = fetch(t, labels, b"&" * 256)
        report(results, "a 256-byte body", [
            ("display-256: the first 200 bytes shown", scr.count("&") == 200)],
            scr)

        # Up to and past the 512-byte http_resp_buf (length $01FF, $0200, and
        # a 513th byte that is counted but not stored).
        for n in (511, 512, 513):
            scr = fetch(t, labels, PATTERN[:n].encode())
            shown = "".join(c for c in scr if c in MARKS)
            report(results, f"a {n}-byte body", [
                (f"display-{n}: exactly the body's first 200 bytes shown",
                 shown == PATTERN[:200])], scr)

        # 'H' prints through the same routine.
        write_bytes(t, labels["http_resp_buf"], b"#" * 200)
        init = labels["http_resp_init"]
        p.patch(labels["http_get_plain"],
                bytes([0x20, *word(init), 0x18, 0x60]), "empty plain GET")
        scr = call(t, labels, "do_http_get")
        report(results, "'H' with an empty body", [
            ("display-http: nothing of an earlier body", "#" not in scr)], scr)
    finally:
        p.restore()


def net_init_cases(t, labels, results) -> None:
    flag = labels["net_initialized"]
    cases = [
        ("net_init fails", SEC_RTS, CLC_RTS, 0),
        ("DHCP fails", CLC_RTS, SEC_RTS, 0),
        ("control: both succeed", CLC_RTS, CLC_RTS, 1),
    ]
    for name, init, dhcp, want in cases:
        p = Patcher(t)
        try:
            p.patch(labels["net_init"], init, "net_init stub")
            p.patch(labels["net_dhcp_acquire"], dhcp, "dhcp stub")
            p.patch(labels["net_dns_resolve"],
                    bytes([0xEE, *word(COUNT_ADDR), 0x38, 0x60]), "dns counter")
            p.patch(labels["net_tcp_connect"], SEC_RTS, "connect stub")
            stub_policy(p, labels)       # a 'G' that wrongly dials must return
            p.patch(flag, b"\x01", "a good boot-time init")
            call(t, labels, "do_net_init")
            got = read_bytes(t, flag, 1)[0]
            checks = [(f"net-init: {name}: net_initialized = {want}", got == want)]
            if want == 0:
                for key, routine in (("G", "do_https_get"), ("H", "do_http_get")):
                    write_bytes(t, COUNT_ADDR, b"\x00")
                    scr = call(t, labels, routine)
                    checks += [
                        (f"net-init: {name}: '{key}' says NOT INITIALIZED",
                         "NETWORK NOT INITIALIZED" in scr),
                        (f"net-init: {name}: '{key}' does not dial",
                         read_bytes(t, COUNT_ADDR, 1)[0] == 0)]
            report(results, name, checks)
        finally:
            p.restore()


def redial_cases(t, labels, results) -> None:
    p = Patcher(t)
    try:
        p.patch(labels["net_dns_resolve"], SEC_RTS, "failing DNS")
        p.patch(labels["https_finish"], RTS, "https_finish stub")
        p.patch(labels["tls_reached_connected"], b"\x01", "latch of dial 1")
        p.patch(labels["http_status"], b"\xc8\x00", "status of dial 1")
        call(t, labels, "https_redial")
        report(results, "a redial that fails at DNS", [
            ("redial: tls_reached_connected = 0",
             read_bytes(t, labels["tls_reached_connected"], 1) == b"\x00"),
            ("redial: http_status = 0",
             read_bytes(t, labels["http_status"], 2) == b"\x00\x00")])
    finally:
        p.restore()


def run_tests(transport, labels) -> tuple[int, int]:
    results: list = []
    assert_shadow_ram_readable(transport, labels)  # positive control: $A000+ is RAM

    display_cases(transport, labels, results)
    net_init_cases(transport, labels, results)
    if labels.address("https_redial") is not None:
        redial_cases(transport, labels, results)
    else:
        print("\n  redial group: no TRUST_STORE redial in this build, 0 checks")
    return results.count(True), results.count(False)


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
                   certifies="the response display and net-init state")


if __name__ == "__main__":
    sys.exit(main())
