"""Read and set the Ultimate's real-time clock through the UCI DOS GET_TIME / SET_TIME
commands, by running a small caller stub on the C64.

The REST config API has no clock item on this firmware ("Clock Settings" is a menu-only
store), so the only host-driven route is the UCI DOS target the product itself uses for
its date check (`dos_gettime` in src/net/uci/uci_dos.s). The stub calls the image's own
primitives (`uci_wait_idle`, `uci_begin_cmd`, `uci_put_byte`, `dos_finish`, `dos_gettime`)
and so shares the product's UCI protocol code, not a second copy of it. SET_TIME has no
product caller; its frame is target $01, command $27, then year-1900, month, day, hour,
minute, second (firmware filemanager/dos.cc), and it answers with the stored time.
SET_TIME writes the RTC chip (`set_time_in_chip`), so a value set here persists.

The stub and its data live in page 3 (`build_policy_and_low_ram_arbiter`), never in a
linked region. The C64 runs it from BASIC (`SYS`), so `boot_to_basic` brings the image up
to its menu and leaves it with Q first, exactly as the trust-store rig does.
"""
from __future__ import annotations

import datetime as dt
import time
from typing import Any, Callable

import _clock_model as cm

DOS_TARGET = 0x01
DOS_CMD_SET_TIME = 0x27
SENT = 0xA5
OP_GET, OP_SET = 0, 1

NEED = ("uci_wait_idle", "uci_begin_cmd", "uci_put_byte", "dos_finish", "dos_gettime", "dos_store",
        "dos_cap", "dos_cnt", "uci_tod_start")


class ClockStubError(RuntimeError):
    pass


def _w(v: int) -> tuple[int, int]:
    return v & 0xFF, v >> 8


def build_stub(L: dict[str, int], at: int, op: int, tm: int, resp: int, res: int, cnt: int,
               sent: int) -> bytes:
    """6502 code assembled to run at `at`. Data cells: op (1), tm (6), resp (24), res (1: the
    processor status after the call), cnt (1: bytes stored), sent (1: set to $A5 when done)."""
    c = bytearray()

    def e(*b: int) -> None:
        c.extend(b)

    def jsr(a: int) -> None:
        e(0x20, *_w(a))

    jsr(L["uci_tod_start"])
    e(0xAD, *_w(op))                                    # lda op
    i_beq = len(c)
    e(0xF0, 0)                                          # beq get
    # --- set: the SET_TIME frame, then the reply (23 B) into resp
    e(0xA9, resp & 0xFF, 0x8D, *_w(L["dos_store"] + 1))
    e(0xA9, resp >> 8, 0x8D, *_w(L["dos_store"] + 2))
    jsr(L["uci_wait_idle"])
    i_bcs = len(c)
    e(0xB0, 0)                                          # bcs fail (timed out)
    e(0xA9, DOS_TARGET)
    jsr(L["uci_begin_cmd"])
    e(0xA9, DOS_CMD_SET_TIME)
    jsr(L["uci_put_byte"])
    for i in range(6):
        e(0xAD, *_w(tm + i))
        jsr(L["uci_put_byte"])
    e(0xA9, 0, 0x8D, *_w(L["dos_cap"] + 1), 0x8D, *_w(L["dos_cnt"]), 0x8D, *_w(L["dos_cnt"] + 1))
    e(0xA9, 23, 0x8D, *_w(L["dos_cap"]))
    jsr(L["dos_finish"])
    i_jmp = len(c)
    e(0x4C, 0, 0)                                       # jmp done
    c[i_beq + 1] = len(c) - (i_beq + 2)
    e(0xA9, resp & 0xFF, 0xA2, resp >> 8)               # get:
    jsr(L["dos_gettime"])
    i_jmp2 = len(c)
    e(0x4C, 0, 0)                                       # jmp done
    c[i_bcs + 1] = len(c) - (i_bcs + 2)
    e(0x38)                                             # fail: sec
    done = at + len(c)
    for j in (i_jmp, i_jmp2):
        c[j + 1:j + 3] = bytes(_w(done))
    e(0x08, 0x68, 0x8D, *_w(res))                       # done: php / pla / sta res
    e(0xAD, *_w(L["dos_cnt"]), 0x8D, *_w(cnt))
    e(0xA9, SENT, 0x8D, *_w(sent), 0x60)                # sentinel last, rts
    return bytes(c)


def new_clock(client: Any, L: dict[str, int], labels_path, prg_path, *,
              out: Callable[[str], None] = print) -> "DeviceClock":
    """A DeviceClock whose stub and cells sit in the low-RAM scratch (page 3), never in a linked
    region. Lives here, not in the rigs, so the rigs' own scratch is unchanged."""
    from _memory_policy import build_policy_and_low_ram_arbiter
    _, arbiter = build_policy_and_low_ram_arbiter(labels_path, prg_path)
    return DeviceClock(client, L, arbiter.alloc, out=out)


class DeviceClock:
    """The stub installed in page 3 and the calls into it. `client` is an Ultimate64Client
    (read_mem / write_mem / send_text); `alloc` is the arbiter's allocator."""

    def __init__(self, client: Any, L: dict[str, int], alloc: Callable[..., int], *,
                 out: Callable[[str], None] = print):
        missing = [n for n in NEED if n not in L]
        if missing:
            raise ClockStubError(f"labels missing {missing}: needs a TRUST_STORE=1 UCI image")
        self.client, self.L, self.out = client, L, out
        # layout: code first (allocated by size), then the data cells
        probe = build_stub(L, 0, 0, 0, 0, 0, 0, 0)
        self.at = alloc(len(probe), name="clock_stub")
        self.op = alloc(1, name="clock_op")
        self.tm = alloc(6, name="clock_tm")
        self.resp = alloc(24, name="clock_resp")
        self.res = alloc(1, name="clock_res")
        self.cnt = alloc(1, name="clock_cnt")
        self.sent = alloc(1, name="clock_sent")
        self.code = build_stub(L, self.at, self.op, self.tm, self.resp, self.res, self.cnt, self.sent)
        assert len(self.code) == len(probe)

    def install(self) -> None:
        self.client.write_mem(self.at, self.code)
        back = bytes(self.client.read_mem(self.at, len(self.code)))
        if back != self.code:
            raise ClockStubError("the clock stub read back wrong")

    def _call(self, op: int, tm: bytes = b"\0" * 6, budget: float = 40.0) -> tuple[int, int, bytes]:
        self.client.write_mem(self.op, bytes([op]))
        self.client.write_mem(self.tm, tm)
        self.client.write_mem(self.resp, b"\0" * 24)
        self.client.write_mem(self.sent, b"\0")
        self.client.send_text(f"sys{self.at}\r", finish_with_return=False)
        end = time.monotonic() + budget
        while time.monotonic() < end:
            if bytes(self.client.read_mem(self.sent, 1))[0] == SENT:
                p = bytes(self.client.read_mem(self.res, 1))[0]
                n = bytes(self.client.read_mem(self.cnt, 1))[0]
                return p & 1, n, bytes(self.client.read_mem(self.resp, 24))
            time.sleep(0.1)
        raise ClockStubError(f"the clock stub did not finish in {budget:.0f} s")

    def get(self) -> dt.datetime:
        c, n, resp = self._call(OP_GET)
        if c or n != 19:
            raise ClockStubError(f"GET_TIME failed: C={c} bytes={n} reply={resp!r}")
        return cm.parse_device_time(resp[:19])

    def set(self, when: dt.datetime) -> dt.datetime:
        """SET_TIME; returns the time the device answers with (read back by the firmware)."""
        c, n, resp = self._call(OP_SET, cm.set_time_bytes(when))
        if c or n != 23:
            raise ClockStubError(f"SET_TIME failed: C={c} bytes={n} reply={resp!r}")
        return cm.parse_device_time(resp[:23])

    def set_reads_as(self, desired: dt.datetime, tries: int = 3, tol_s: float = 5.0) -> dt.datetime:
        """Make GET_TIME read `desired`. On this firmware GET does not invert SET by a fixed
        amount: in winter a SET of X reads back X - 1 h, in summer X (a DST asymmetry in the
        firmware's RTC code, measured on fw 3.15a, Western Europe zone). So set, read, and
        correct by the observed difference; fail loudly if it will not converge. The device's
        own SNTP-written value is a GET-visible one, so this is the value the product sees."""
        v = desired
        for _ in range(tries):
            self.set(v)
            got = self.get()
            err = (got - desired).total_seconds()
            if abs(err) <= tol_s:
                return got
            v = v - dt.timedelta(seconds=round(err))
        raise ClockStubError(f"GET_TIME will not read {desired}: last read {got}")


def boot_to_basic(client: Any, prg: bytes, *, menu_wait: float = 150.0,
                  out: Callable[[str], None] = print) -> None:
    """Reset the C64, load and start the image, wait for its menu and leave it with Q, so the
    stub can be SYS'd from BASIC. Call it only when no firmware socket is open (a reset with a
    live socket poisons the DHCP lease); at the menu, before 'I', none is."""
    from _prg_load import load_verified_and_run
    from boot_check import decode_screen
    client.reset()
    time.sleep(2.5)
    load_verified_and_run(client, prg)
    end = time.monotonic() + menu_wait
    while time.monotonic() < end:
        if "Q=QUIT" in " ".join(decode_screen(bytes(client.read_mem(0x0400, 1000)))).upper():
            break
        time.sleep(0.5)
    else:
        raise ClockStubError(f"the image's menu never appeared in {menu_wait:.0f} s")
    client.send_text("Q", finish_with_return=False)
    time.sleep(3.0)
    out("image up; left the menu with Q (BASIC)")
