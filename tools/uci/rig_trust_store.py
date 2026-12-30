#!/usr/bin/env python3
"""rig_trust_store.py -- the trust store's disk I/O on a real Ultimate (#155).

VICE has no UCI, so the DOS-target path of src/net/uci/trust_store.s is
proven here, on the U64E, against the firmware's real filesystem (a USB stick or SD card).
tools/test_trust_store_6502.py covers the same logic against a model; this
rig checks the model's assumptions and the bytes that land on the stick.

Build first (the rig refuses any store path but /<volume>/c64https-test, so
it can never touch a real TRUSTED-HOSTS.A / TRUSTED-HOSTS.B):

    make clean && make BACKEND=uci USE_NISTCURVES_ONCHIP=1 TRUST_STORE=1 \\
        TRUST_STORE_DIR=/USB1/c64https-test
    U64_HOST=... python3 tools/uci/rig_trust_store.py

On uci-comb (USE_NISTCURVES_ONCHIP_COMB=1) the store runs from the cold
bank (src/net/uci/cold_bank.s): every call is fetched from the REU into
cert_buf. Boot then includes the ~34 s precompute at 48 MHz, so set
C64_INIT_WAIT (e.g. 90), the seconds the boot may take to reach the menu.

Everything happens in /<volume>/c64https-test/ (the image's
TRUST_STORE_DIR), which the rig creates if missing and in which it only
ever writes and deletes TRUSTED-HOSTS.A / TRUSTED-HOSTS.B. The files go through
c64-test-harness's storage API (tools/uci/_trust_storage.py), under the
DeviceLock. The rig refuses a directory holding anything else (listing,
plus TRUSTED-HOSTS.P by name: listings omit hidden names) and removes the
directory at the end. The volume must be in storage_writable_volumes(); a
device without one (a C64U with no medium lists only Flash and Temp) is
COULD NOT RUN, exit 2, before the device is touched. Any other storage
error (lock, FTP) is a failure, exit 1.
An explicit TRUST_STORE_DIR in the environment must match the image. No
socket is ever opened (the program's boot DHCP is the only network
traffic), so the one reset the rig issues cannot poison a lease.

Phases (each checked against tools/trust_store.py, and read back from the
device's storage):
  1  load, empty directory                    -> EMPTY
  2  save github.com                          -> TRUSTED-HOSTS.A, generation 1
  3  load GitHub.COM                          -> VALID, record found
  4  save lwn.net                             -> TRUSTED-HOSTS.B, generation 2
  5  TORN WRITE: open TRUSTED-HOSTS.A for write, send 100 B of an image, never
     close; reset the C64 there. TRUSTED-HOSTS.B must be untouched.
  6  reload the PRG; load                     -> VALID from TRUSTED-HOSTS.B, the
     torn TRUSTED-HOSTS.A reported FORMAT/CHECKSUM
  7  save example.com                         -> repairs TRUSTED-HOSTS.A, gen 3
  8  corrupt TRUSTED-HOSTS.B                          -> VALID from TRUSTED-HOSTS.A
  9  corrupt both / one corrupt + one absent  -> FAIL CHECKSUM
 10  neither file                             -> EMPTY
 11  version 2 file                           -> FAIL VERSION
 12  32 records (2,064 B, multi-part read); replace one -> 9 write chunks
 13  (TURBO_MHZ=1 only) reset DURING trust_store_save's WRITE_DATA
 14  directory removed                        -> the load creates it (CREATE_DIR) and
     is EMPTY; the first save writes into it

The torn write in phase 5 is produced with the store's own DOS layer
(dos_open FA_WRITE|FA_CREATE_ALWAYS + one dos_write, no close), so it is
deterministic at any clock. Phase 13 interrupts the real save; only at
1 MHz is its write window (~1 s) wide enough for a REST poll to land in.

Exit: 0 pass, 1 a check failed (or a storage call failed), 2 could not run, 3 lock timeout, 4 device
prep/preflight/load refused.
"""
from __future__ import annotations

import hashlib
import json
import os
import sys
import time
from pathlib import Path

HERE = Path(__file__).resolve().parent
REPO = HERE.parents[1]
sys.path.insert(0, str(HERE))
sys.path.insert(0, str(REPO / "tools"))

from c64_test_harness.backends.device_lock import DeviceLock, DeviceLockTimeout  # noqa: E402
from c64_test_harness.backends.ultimate64 import Ultimate64Transport              # noqa: E402
from c64_test_harness.backends.ultimate64_client import Ultimate64Client          # noqa: E402
from c64_test_harness.keyboard import send_text                                   # noqa: E402
from c64_test_harness.uci_network import disable_uci, enable_uci                  # noqa: E402

from _device_lock_helper import LockTimeoutConfigError, acquire_device_lock        # noqa: E402
from _device_prep import DevicePrepError, prepare_device                          # noqa: E402
from _memory_policy import build_policy_and_low_ram_arbiter                       # noqa: E402
from _prg_load import PrgLoadError, load_verified_and_run                         # noqa: E402
from _reu_preflight import ReuPreflightError, preflight_reu                       # noqa: E402
from _skip_policy import cannot_run, verdict                                      # noqa: E402
from _trust_storage import (CANNOT_RUN_ERRORS, StoreUnavailable, TrustFiles,   # noqa: E402
                            StoreLeftovers, clean_up, final_exit, image_dir,
                            select_store_dir)
from c64_test_harness import Ultimate64StorageError                              # noqa: E402
import trust_store as ts                                                          # noqa: E402

HOST = os.environ.get("U64_HOST", "192.168.1.81")
TURBO_MHZ = int(os.environ.get("TURBO_MHZ", "48"))
SCALE = max(1.0, 48.0 / TURBO_MHZ)
PRG_PATH = REPO / "build" / "c64-https.prg"
LABELS_PATH = REPO / "build" / "labels.txt"
CERTIFIES = "the trust store's UCI DOS I/O on the U64E (#155 phase 2)"
TS_BUF = 0xC000
TEAR_LEN = 100
SENT = 0xA5
OP_LOAD, OP_SAVE, OP_TEAR = 0, 1, 2
FA_WRITE_NEW = 0x0A
COLD_MARK = 0x5C                # src/cold_bank.inc
SPKI_1 = hashlib.sha256(b"rig key one").digest()
SPKI_2 = hashlib.sha256(b"rig key two").digest()
NEEDED = ("trust_store_load", "trust_store_stage", "trust_store_save",
          "ts_state", "ts_reason", "ts_slot", "ts_gen", "ts_slot_st", "ts_rec",
          "ts_found", "ts_name", "ts_set_name", "ts_target", "dos_open",
          "dos_write", "dos_len", "net_initialized", "uci_status_buf",
          "uci_status_len")


def load_labels():
    out = {}
    for line in LABELS_PATH.read_text().splitlines():
        p = line.split()
        if len(p) >= 3 and p[0] == "al" and p[2].startswith("."):
            out[p[2][1:]] = int(p[1].split(":")[-1], 16)
    return out


def image_store_path(prg: bytes, labels) -> str:
    """The TRUST_STORE_DIR baked into the image (ts_name, up to the letter)."""
    load = prg[0] | prg[1] << 8
    # Cold bank: ts_name is linked to run in cert_buf; the PRG carries it
    # in the image at $C000.
    delta = (labels["__TRUST_STORE_CODE_LOAD__"] - labels["__TRUST_STORE_CODE_RUN__"]
             if "__TRUST_STORE_CODE_RUN__" in labels else 0)
    off = labels["ts_name"] + delta - load + 2
    end = labels["ts_letter"] + delta - load + 2
    return prg[off:end].decode("ascii", "replace")


def build_routine(L, a, rec, host, op, sent, ra, rp):
    """One SYS entry: op 0 load(host), 1 stage(rec)+save, 2 torn write."""
    c = bytearray()

    def e(*b):
        c.extend(b)

    def w(v):
        return (v & 0xFF, v >> 8)

    def jsr(x):
        e(0x20, *w(x))

    e(0xA5, 0x01, 0x48, 0xA9, 0x36, 0x85, 0x01)        # save $01, BASIC out
    e(0xAD, *w(op))
    i_beq = len(c)
    e(0xF0, 0x00)                                       # beq load
    e(0x4A)                                             # lsr
    i_bcs = len(c)
    e(0xB0, 0x00)                                       # bcs save
    # op 2: torn write into the slot NOT loaded, then spin: the rig resets.
    e(0xAD, *w(L["ts_slot"]), 0x49, 0x01, 0xAA)         # lda ts_slot/eor #1/tax
    jsr(L["ts_set_name"])
    e(0xA9, L["ts_name"] & 0xFF, 0xA2, L["ts_name"] >> 8, 0xA0, FA_WRITE_NEW)
    jsr(L["dos_open"])
    e(0x08, 0x68, 0x8D, *w(rp))                         # php/pla/sta rp
    e(0xA9, TEAR_LEN, 0x8D, *w(L["dos_len"]), 0xA9, 0x00, 0x8D, *w(L["dos_len"] + 1))
    e(0xA9, TS_BUF & 0xFF, 0xA2, TS_BUF >> 8)
    jsr(L["dos_write"])
    e(0x08, 0x68, 0x8D, *w(ra))                         # php/pla/sta ra
    e(0xA9, SENT, 0x8D, *w(sent))
    spin = a + len(c)
    e(0x4C, *w(spin))                                   # jmp * -- never closes
    c[i_beq + 1] = len(c) - (i_beq + 2)
    e(0xA9, host & 0xFF, 0xA2, host >> 8)               # load:
    jsr(L["trust_store_load"])
    i_jmp = len(c)
    e(0x4C, 0, 0)                                       # jmp res
    c[i_bcs + 1] = len(c) - (i_bcs + 2)
    e(0xA9, rec & 0xFF, 0xA2, rec >> 8)                 # save:
    jsr(L["trust_store_stage"])
    jsr(L["trust_store_save"])
    res = a + len(c)
    c[i_jmp + 1:i_jmp + 3] = bytes(w(res))
    e(0x08, 0x8D, *w(ra), 0x68, 0x8D, *w(rp))           # php/sta ra/pla/sta rp
    e(0x68, 0x85, 0x01)                                 # restore $01
    e(0xA9, SENT, 0x8D, *w(sent), 0x60)
    return bytes(c)


class Rig:
    def __init__(self, tr, client, L, prg, alloc, store):
        self.tr, self.client, self.L, self.prg = tr, client, L, prg
        (self.a, self.rec, self.host, self.op, self.sent, self.ra,
         self.rp) = alloc
        self.code = build_routine(L, self.a, self.rec, self.host, self.op,
                                  self.sent, self.ra, self.rp)
        self.passed = 0
        self.failed = []
        self.notes = {}
        self.ftp = store

    def require(self, cond, what):
        """A check every later phase depends on: stop the run if it fails."""
        self.check(cond, what)
        if not cond:
            raise RuntimeError(f"stopping: {what} failed")

    def check(self, cond, what):
        if cond:
            self.passed += 1
            print(f"    ok   {what}")
        else:
            self.failed.append(what)
            print(f"    FAIL {what}")

    def boot(self):
        self.client.reset()
        time.sleep(2.5)
        load_verified_and_run(self.client, self.prg)
        # Boot runs net_init (DHCP) before the menu; the store needs neither,
        # but 'q' must reach the menu, not the boot.
        deadline = time.monotonic() + float(os.environ.get(
            "C64_INIT_WAIT", 30.0 if SCALE == 1 else 180.0))
        while time.monotonic() < deadline:
            if self.tr.read_memory(self.L["net_initialized"], 1)[0]:
                break
            time.sleep(0.5)
        else:
            print("  note: net_initialized stayed 0 (the store does not need it)")
        time.sleep(2.0 * min(SCALE, 5))
        send_text(self.tr, "q\r")
        time.sleep(2.0 * min(SCALE, 5))
        self.tr.write_memory(self.a, self.code)
        if bytes(self.tr.read_memory(self.a, len(self.code))) != self.code:
            raise RuntimeError("routine read back wrong")

    def sys(self, op, *, host=None, rec=None, wait=True):
        if host is not None:
            self.tr.write_memory(self.host, host.encode("ascii") + b"\0")
        if rec is not None:
            self.tr.write_memory(self.rec, rec)
        self.tr.write_memory(self.op, bytes([op]))
        self.tr.write_memory(self.sent, b"\0")
        t0 = time.monotonic()
        send_text(self.tr, f"sys{self.a}\r")
        if not wait:
            return None
        budget = 30.0 if SCALE == 1 else 900.0
        deadline = t0 + budget
        while time.monotonic() < deadline:
            if self.tr.read_memory(self.sent, 1)[0] == SENT:
                break
            time.sleep(0.05)
        else:
            raise RuntimeError(f"op {op} did not finish in {budget:.0f} s")
        took = time.monotonic() - t0
        p = self.tr.read_memory(self.rp, 1)[0]
        a = self.tr.read_memory(self.ra, 1)[0]
        return p & 1, a, took

    def state(self):
        r = lambda n, k=1: bytes(self.tr.read_memory(self.L[n], k))  # noqa: E731
        st = {"state": r("ts_state")[0], "reason": r("ts_reason")[0],
              "slot": r("ts_slot")[0], "gen": int.from_bytes(r("ts_gen", 2), "little"),
              "slot_st": tuple(r("ts_slot_st", 2)), "found": r("ts_found")[0],
              "rec": r("ts_rec", 64)}
        n = r("uci_status_len")[0]
        st["status"] = r("uci_status_buf", min(n, 16)).decode("latin1") if n else ""
        return st

    def load(self, host):
        c, a, took = self.sys(OP_LOAD, host=host)
        st = self.state()
        print(f"  load({host}) C={c} A={a} {ts.STATE_NAMES.get(st['state'])} "
              f"reason={ts.REASON_NAMES.get(st['reason'])} slot={'AB'[st['slot'] & 1]} "
              f"gen={st['gen']} slot_st={[ts.REASON_NAMES.get(x, x) for x in st['slot_st']]} "
              f"found={st['found']} status={st['status']!r} ({took:.2f} s incl. SYS)")
        return c, a, st

    def save(self, host, rec):
        c, a, took = self.sys(OP_SAVE, rec=rec.pack())
        st = self.state()
        print(f"  save({host}) C={c} reason={ts.REASON_NAMES.get(st['reason'])} "
              f"slot={'AB'[st['slot'] & 1]} gen={st['gen']} status={st['status']!r} "
              f"({took:.2f} s incl. SYS)")
        return c, st

    def saved(self, host, rec, slot, gen):
        """Save, then reload: a successful save leaves ts_state NONE."""
        c, st = self.save(host, rec)
        cleared = st["state"] == ts.ST_NONE and st["found"] == 0
        _, _, st2 = self.load(host)
        return (c == 0 and cleared and (st2["state"], st2["slot"], st2["gen"])
                == (ts.ST_VALID, slot, gen) and st2["found"] == 1)

    def files(self):
        return self.ftp.get(self.ftp.a), self.ftp.get(self.ftp.b)


def rec(host, spki=SPKI_1):
    return ts.Record.for_host(host, spki)


def run_phases(r: Rig):
    ftp = r.ftp
    if os.environ.get("RIG_ONLY") == "13":
        return phase_midsave(r)
    print("\n[1] load, empty directory")
    c, a, st = r.load("github.com")
    r.require(c == 0 and a == ts.ST_EMPTY and st["slot_st"] == (1, 1), "EMPTY, C=0")

    print("\n[2] save github.com")
    fa, fb = r.files()
    want = ts.save(fa, fb, "github.com", rec("github.com"))
    ok = r.saved("github.com", rec("github.com"), 0, 1)
    fa, fb = r.files()
    r.require(ok, "saved; state cleared; reload: VALID, slot A, generation 1")
    r.check(fa == want[1] and fb is None, "TRUSTED-HOSTS.A on the stick == the mirror; no TRUSTED-HOSTS.B")

    print("\n[3] load GitHub.COM")
    c, a, st = r.load("GitHub.COM")
    r.check(c == 0 and st["found"] == 1 and st["rec"] == rec("github.com").pack(),
            "VALID, record found case-insensitively, bytes exact")

    print("\n[4] save lwn.net")
    want = ts.save(fa, fb, "lwn.net", rec("lwn.net", SPKI_2))
    r.load("lwn.net")
    ok = r.saved("lwn.net", rec("lwn.net", SPKI_2), 1, 2)
    fa2, fb2 = r.files()
    r.check(ok, "saved; reload: slot B, generation 2")
    r.check(fb2 == want[1] and fa2 == fa, "TRUSTED-HOSTS.B == mirror; TRUSTED-HOSTS.A untouched")

    print("\n[5] torn write into TRUSTED-HOSTS.A (open for write, 100 B, no close, reset)")
    c, a, st = r.load("lwn.net")                    # TS_BUF = TRUSTED-HOSTS.B's image
    r.check(st["slot"] == 1, "loaded slot B (the tear targets A)")
    pre_b = fb2
    if "cold_call" in r.L:
        # Cold bank: OP_TEAR jsr's ts_set_name / dos_open / dos_write where
        # they are linked, in cert_buf. The load above must have fetched
        # them there and nothing may have run since.
        err = r.tr.read_memory(r.L["cold_err"], 1)[0]
        mark = r.tr.read_memory(r.L["cold_marker_trust"], 1)[0]
        r.require(err == 0 and mark == COLD_MARK,
                  f"cold bank: the image is in cert_buf (cold_err={err}, "
                  f"marker=${mark:02X})")
    rp, ra, took = r.sys(OP_TEAR)
    ra &= 1                                         # the write's carry
    torn_open = ftp.get(ftp.a)
    r.notes["torn_open_c"], r.notes["torn_write_c"] = rp, ra
    r.notes["torn_A_size_before_reset"] = None if torn_open is None else len(torn_open)
    print(f"  dos_open C={rp} dos_write C={ra}; TRUSTED-HOSTS.A on the device before the reset: "
          f"{r.notes['torn_A_size_before_reset']} B")
    r.check(rp == 0 and ra == 0, "the torn open + write were accepted")
    r.client.reset()
    time.sleep(3.0)
    torn = ftp.get(ftp.a)
    r.notes["torn_A_size_after_reset"] = None if torn is None else len(torn)
    print(f"  TRUSTED-HOSTS.A after the reset: {r.notes['torn_A_size_after_reset']} B")
    r.check(ftp.get(ftp.b) == pre_b, "TRUSTED-HOSTS.B (the loaded slot) is byte-identical")
    r.check(torn is not None and ts.slot_result(torn) != ts.SLOT_OK,
            "TRUSTED-HOSTS.A is damaged, as DECISIONS #6 predicts")

    print("\n[6] reload the PRG; load after the torn write")
    r.boot()
    c, a, st = r.load("lwn.net")
    torn_after = ftp.get(ftp.a)
    r.notes["torn_A_size_after_load"] = None if torn_after is None else len(torn_after)
    print(f"  TRUSTED-HOSTS.A after the load's close-first: {r.notes['torn_A_size_after_load']} B")
    r.check(c == 0 and (st["state"], st["slot"], st["gen"]) == (ts.ST_VALID, 1, 2)
            and st["found"] == 1, "VALID from TRUSTED-HOSTS.B, generation 2, record found")
    r.check(st["slot_st"][0] in (ts.R_FORMAT, ts.R_CHECKSUM),
            f"torn TRUSTED-HOSTS.A reported {ts.REASON_NAMES.get(st['slot_st'][0])}")

    print("\n[7] save example.com repairs TRUSTED-HOSTS.A")
    fa, fb = r.files()
    want = ts.save(fa, fb, "example.com", rec("example.com"))
    r.load("example.com")
    ok = r.saved("example.com", rec("example.com"), 0, 3)
    fa, fb = r.files()
    r.check(ok, "saved; reload: slot A, generation 3")
    r.check(fa == want[1] and fb == pre_b, "TRUSTED-HOSTS.A == mirror; TRUSTED-HOSTS.B untouched")

    print("\n[8] corrupt TRUSTED-HOSTS.B")
    bad_b = bytearray(fb)
    bad_b[20] ^= 0x01
    ftp.put(ftp.b, bytes(bad_b))
    c, a, st = r.load("example.com")
    r.check(c == 0 and (st["state"], st["slot"], st["gen"]) == (ts.ST_VALID, 0, 3)
            and st["slot_st"][1] == ts.R_CHECKSUM, "VALID from A; B reported CHECKSUM")

    print("\n[9] corrupt both; then one corrupt beside an absent one")
    bad_a = bytearray(fa)
    bad_a[-1] ^= 0x80
    ftp.put(ftp.a, bytes(bad_a))
    c, a, st = r.load("example.com")
    r.check(c == 1 and a == ts.ST_FAIL and st["reason"] == ts.R_CHECKSUM,
            "both corrupt: FAIL CHECKSUM")
    ftp.delete("TRUSTED-HOSTS.A")
    c, a, st = r.load("example.com")
    r.check(c == 1 and st["reason"] == ts.R_CHECKSUM and st["slot_st"][0] == ts.SLOT_ABSENT,
            "absent + corrupt: FAIL CHECKSUM (not EMPTY)")

    print("\n[10] neither file")
    ftp.delete("TRUSTED-HOSTS.B")
    c, a, st = r.load("example.com")
    r.check(c == 0 and a == ts.ST_EMPTY, "EMPTY")

    print("\n[10b] one file missing beside a later generation: fail closed")
    ftp.put(ftp.a, ts.encode(3, [rec("example.com")]))
    c, a, st = r.load("example.com")
    r.check(c == 1 and st["reason"] == ts.R_IO and st["slot_st"] == (ts.SLOT_OK, ts.R_IO),
            "A at generation 3, no B: FAIL IO, B named")
    ftp.delete("TRUSTED-HOSTS.A")
    ftp.put(ftp.b, ts.encode(2, [rec("example.com")]))
    c, a, st = r.load("example.com")
    r.check(c == 1 and st["reason"] == ts.R_IO and st["slot_st"] == (ts.R_IO, ts.SLOT_OK),
            "B at generation 2, no A: FAIL IO, A named")
    ftp.delete("TRUSTED-HOSTS.B")

    print("\n[11] unknown version")
    v2 = bytearray(ts.encode(1, [rec("example.com")]))
    v2[4] = 2
    ftp.put(ftp.a, bytes(v2))
    c, a, st = r.load("example.com")
    r.check(c == 1 and st["reason"] == ts.R_VERSION, "FAIL VERSION")
    ftp.delete("TRUSTED-HOSTS.A")

    print("\n[12] 32 records: a 2,064 B image")
    # generation 1: the only one a store may have with TRUSTED-HOSTS.B missing
    full = ts.encode(1, [rec(f"h{i}.example") for i in range(32)])
    ftp.put(ftp.a, full)
    c, a, st = r.load("h31.example")
    r.check(c == 0 and st["found"] == 1 and st["rec"] == rec("h31.example").pack(),
            "record 32 of 32 found (five 512 B read parts)")
    want = ts.save(full, None, "h31.example", rec("h31.example", SPKI_2))
    ok = r.saved("h31.example", rec("h31.example", SPKI_2), 1, 2)
    fa, fb = r.files()
    r.check(ok and fb == want[1] and len(fb) == ts.FILE_MAX,
            "2,064 B TRUSTED-HOSTS.B == mirror (nine write chunks)")
    r.load("new.example")
    c, st = r.save("new.example", rec("new.example"))
    r.check(c == 1 and st["reason"] == ts.R_FULL, "33rd record refused: FULL")
    ftp.delete("TRUSTED-HOSTS.A")
    ftp.delete("TRUSTED-HOSTS.B")

    if TURBO_MHZ == 1:
        phase_midsave(r)

    phase_nopath(r)


def phase_nopath(r: Rig):
    """[14] the test directory itself removed: the load makes it (CREATE_DIR
    answered plain OK, so the volume is there) and reads an empty store; the
    first save then writes into it."""
    print("\n[14] no directory")
    ftp = r.ftp
    ftp.delete_ours()
    try:
        gone = ftp.remove_dir()
    except StoreLeftovers as exc:
        r.notes["nopath_rmdir"] = str(exc)
        # Setup proved the directory removable and the DeviceLock excludes
        # other writers: whatever is left was written by the program under
        # test, during the run. A failure, not device state.
        r.require(False, f"phase 14: {exc}; written DURING the run")
    r.notes["nopath_rmdir"] = gone
    r.require(gone is True, f"{ftp.dir} removed (rmdir returned {gone!r})")
    c, a, st = r.load("example.com")
    r.check(c == 0 and a == ts.ST_EMPTY and st["slot_st"] == (ts.R_NOPATH,) * 2,
            "load from a missing folder: EMPTY (both slots NOPATH, CREATE_DIR plain OK)")
    r.check(ftp.dir_exists(), f"{ftp.dir} exists now (created by the load)")
    want = ts.save(None, None, "example.com", rec("example.com"))
    ok = r.saved("example.com", rec("example.com"), 0, 1)
    r.check(ok, "save into the folder the load made; reload: VALID, slot A, generation 1")
    fa, fb = r.files()
    r.check(fa == want[1] and fb is None, "TRUSTED-HOSTS.A == the mirror; no TRUSTED-HOSTS.B")
    print("  second save into the now-existing folder")
    r.load("lwn.net")
    ok = r.saved("lwn.net", rec("lwn.net", SPKI_2), 1, 2)
    r.check(ok, "second save: slot B, generation 2")


def phase_midsave(r: Rig):
    ftp = r.ftp
    if TURBO_MHZ == 1:
        print("\n[13] reset DURING trust_store_save's write (1 MHz)")
        # generation 1: the only one a store may have with TRUSTED-HOSTS.B missing
        base = ts.encode(1, [rec("a.example"), rec("b.example"), rec("c.example")])
        ftp.put(ftp.a, base)
        c, a, st = r.load("d.example")
        r.check(c == 0 and st["slot"] == 0, "loaded generation 1 from A")
        # ts_target is store state in CRYPTO_OVERLAY: a deliberate, one-byte
        # poke so the poll below can see the save pick its target.
        r.tr.write_memory(r.L["ts_target"], b"\xff",
                          override="rig_trust_store: arm the mid-save poll")
        r.tr.write_memory(r.rec, rec("d.example").pack())
        r.sys(OP_SAVE, wait=False)
        hit = None
        t0 = time.monotonic()
        while time.monotonic() - t0 < 120:
            tgt = r.tr.read_memory(r.L["ts_target"], 1)[0]
            dl = bytes(r.tr.read_memory(r.L["dos_len"], 2))
            if tgt != 0xFF and dl == b"\0\0":
                r.client.reset()
                hit = time.monotonic() - t0
                break
            if r.tr.read_memory(r.sent, 1)[0] == SENT:
                break
            time.sleep(0.02)
        time.sleep(3.0)
        fa, fb = r.files()
        r.notes["midsave_reset_at_s"] = hit
        r.notes["midsave_B_size"] = None if fb is None else len(fb)
        if hit is None:
            r.notes["midsave"] = "missed"
            r.check(False, "the reset landed inside the save's write window")
        else:
            print(f"  reset {hit:.2f} s after SYS; TRUSTED-HOSTS.B now "
                  f"{r.notes['midsave_B_size']} B")
            r.check(fa == base, "TRUSTED-HOSTS.A (loaded) byte-identical after the reset")
            r.boot()
            c, a, st = r.load("d.example")
            r.check(c == 0 and (st["slot"], st["gen"]) == (0, 1) and st["found"] == 0,
                    "after the reset: VALID generation 1 from A, d.example absent")
        ftp.delete("TRUSTED-HOSTS.A")
        ftp.delete("TRUSTED-HOSTS.B")


def main() -> int:
    if not PRG_PATH.is_file() or not LABELS_PATH.is_file():
        return cannot_run("build/c64-https.prg or labels.txt missing (see the docstring)",
                          executed=0, total=None, certifies=CERTIFIES)
    L = load_labels()
    missing = [n for n in NEEDED if n not in L]
    if missing:
        return cannot_run(f"not a TRUST_STORE=1 build (missing {missing})",
                          executed=0, total=None, certifies=CERTIFIES)
    prg = PRG_PATH.read_bytes()
    path = image_store_path(prg, L)
    explicit = os.environ.get("TRUST_STORE_DIR")
    try:
        image_dir(path)
    except StoreUnavailable as exc:
        return cannot_run(str(exc), executed=0, total=None, certifies=CERTIFIES)
    policy, arbiter = build_policy_and_low_ram_arbiter(LABELS_PATH, PRG_PATH)
    code_len = len(build_routine(L, 0x0400, 0, 0, 0, 0, 0, 0))
    alloc = (arbiter.alloc(code_len, name="routine"), arbiter.alloc(64, name="record"),
             arbiter.alloc(16, name="host"), arbiter.alloc(1, name="op"),
             arbiter.alloc(1, name="sentinel"), arbiter.alloc(1, name="result_a"),
             arbiter.alloc(1, name="result_p"))
    sha = hashlib.sha256(prg).hexdigest()
    print(f"PRG sha256 {sha}\nstore {path}A/B; routine {code_len} B @ ${alloc[0]:04X}; "
          f"{TURBO_MHZ} MHz; device {HOST}; "
          f"{'cold bank (REU -> cert_buf)' if 'cold_call' in L else 'resident store'}")

    lock = DeviceLock(HOST)
    try:
        acquire_device_lock(lock)
    except LockTimeoutConfigError as exc:
        # exit 2 for a malformed C64_DEVICE_LOCK_TIMEOUT predates the
        # storage port (_device_lock_helper.py), unchanged here
        print(f"[fatal] {exc}", file=sys.stderr)
        return 2
    except DeviceLockTimeout as exc:
        print(f"[fatal] DeviceLock({HOST}): {exc}", file=sys.stderr)
        return 3
    run_dir = REPO / "build" / "rig_trust_store" / time.strftime("%Y%m%d-%H%M%S")
    run_dir.mkdir(parents=True, exist_ok=True)
    client = tr = rig = store = None
    uci_enabled = False
    try:
        # The store's volume first: a device with nowhere to write it is
        # COULD NOT RUN before anything on it is touched.
        try:
            store = TrustFiles(HOST, select_store_dir(HOST, path, explicit))
            store.prepare()
        except CANNOT_RUN_ERRORS as exc:
            # No writable volume, a directory that is not ours, or one that
            # cannot be removed (hidden entries): the device cannot host the
            # test store. Each names what it saw.
            store = None
            return cannot_run(f"trust store unavailable on {HOST}: {exc}",
                              executed=0, total=None, certifies=CERTIFIES)
        except Ultimate64StorageError as exc:
            # Lock not held, FTP unreachable, a failed transfer: a real
            # failure, never "no volume".
            store = None
            print(f"[fatal] storage on {HOST}: {exc}", file=sys.stderr)
            return 1
        print(f"store {store.dir} on {HOST}")
        # The harness sweeps /Temp itself for this client while the lock
        # is held (leak-prone firmware only): no private GC.
        client = Ultimate64Client(host=HOST, timeout=15.0)
        tr = Ultimate64Transport(host=HOST, timeout=15.0, client=client)
        tr.memory_policy = policy
        enable_uci(client)
        uci_enabled = True
        try:
            prepare_device(client, LABELS_PATH, turbo_mhz=TURBO_MHZ, artifact_dir=run_dir)
            preflight_reu(client, LABELS_PATH)
        except (DevicePrepError, ReuPreflightError) as exc:
            print(str(exc), file=sys.stderr)
            return 4
        rig = Rig(tr, client, L, prg, alloc, store)
        try:
            rig.boot()
        except PrgLoadError as exc:
            print(f"[fatal] {exc}", file=sys.stderr)
            return 4
        try:
            run_phases(rig)
        except Exception as exc:  # noqa: BLE001 - any escape is a failed run
            rig.failed.append(f"{type(exc).__name__}: {exc}")
            print(f"\n{exc}")
    finally:
        if rig is not None:
            summary = {"prg_sha256": sha, "turbo_mhz": TURBO_MHZ, "host": HOST,
                       "passed": rig.passed, "failed": rig.failed, "notes": rig.notes}
            (run_dir / "result.json").write_text(json.dumps(summary, indent=1))
            print(f"\nnotes: {json.dumps(rig.notes)}\nartifacts: {run_dir}")
        # Reset first: the 6502 must not be mid-DOS-write while the rig
        # deletes the files and removes the directory under it.
        if client is not None:
            try:
                if uci_enabled:
                    disable_uci(client)
                client.reset()
            except Exception as exc:  # noqa: BLE001
                print(f"WARNING: teardown: {exc}")
        cleanup = clean_up(store)
        print(cleanup[1])
        lock.release()
    return final_exit(verdict(rig.passed, len(rig.failed), certifies=CERTIFIES), cleanup)


if __name__ == "__main__":
    sys.exit(main())
