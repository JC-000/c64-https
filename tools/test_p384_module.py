#!/usr/bin/env python3
"""test_p384_module.py - the P-384 verifier module, swapped over the P-256 slot.

Step 2 of the post-session chain check. Nothing here is linked into a PRG:
`make ... p384-module` links the libs/nistcurves P-384 verifier at the address
of LIB_NISTCURVES_P256_CODE (the slot's start; tools/p384_slot.py gives the
slot's length) plus a small "ring image" at $C000, and
cuts the pristine P-256 slot bytes out of the PRG file. This test proves, in
VICE, on both swapping products (uci-onchip and uci-comb, TRUST_STORE=1
PQ_HYBRID=1):

  [A] P-256 works before the swap, and what it leaves in the slot is measured
      (the slot self-modifies; comb's boot precompute also runs from it).
  [B] with the module written over the slot (image + ring), upstream CAVP
      P-384/SHA-384 vectors give the right verdict: valid accepted, and
      Msg / R / S / Q changed rejected, plus three vectors made here (flipped
      signature bit, flipped digest bit, off-curve key). Every expectation is
      also computed host-side by `cryptography`, an independent oracle.
  [C] everything the P-384 run changed outside the slot is listed (a measured
      before/after diff of $0002-$CFFF, never reasoned).
  [D] the PRISTINE bytes restored into the slot hash to the recorded value and
      the P-256 KAT (tools/test_ecdsa_kat_oracle.py vectors) passes again.
  [E] the latch (p384_verifier_slot) is what keeps the resident verify out of
      the slot while it holds P-384: with a trap at ecdsa_verify_256's entry,
      latch P256 enters it (the control), latch P384 or EMPTY returns C=1
      without entering; with the whole P-384 image back and the latch P384, a
      valid P-256 vector returns C=1. A raw entry into the P-384 image is not
      safe (it can return "valid" for anything, depending on the layout), so
      nothing here relies on it.

The slot is max(LIB_NISTCURVES_P256_CODE's size, P384_SLOT_MIN) bytes. The
P-384 image can be shorter than the slot; whatever is left behind it is never
executed.

Usage:
    python3 tools/test_p384_module.py [--product onchip|comb|both] [--verbose]
Environment:
    C64_SKIP_BUILD=1      reuse build/ + build/p384 (one --product only)
    C64_P384_QUICK=1      2 P-384 valid + 2 invalid only (smoke, not the suite)
    C64_INIT_WAIT         menu wait override (comb boots run the precompute)
    P384_REPORT_DIR       directory for the measured lists (default: none)
"""

import hashlib
import json
import os
import re
import subprocess
import sys
import time

from c64_test_harness import (
    Labels, ViceInstanceManager, read_bytes, write_bytes, jsr, wait_for_text,
)

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from _vice_helpers import default_vice_config, menu_wait  # noqa: E402
from _skip_policy import verdict  # noqa: E402
import test_ecdsa_kat_oracle as kat  # noqa: E402

PROJECT_ROOT = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..")
PRG_PATH = os.path.join(PROJECT_ROOT, "build", "c64-https.prg")
LABELS_PATH = os.path.join(PROJECT_ROOT, "build", "labels.txt")
MOD_DIR = os.path.join(PROJECT_ROOT, "build", "p384")
RSP = os.path.join(PROJECT_ROOT, "libs", "nistcurves", "tools", "vectors",
                   "nist_p384_sigver.rsp")

sys.path.insert(0, os.path.join(PROJECT_ROOT, "libs", "nistcurves", "tools"))
from vectors.constants import N384, P384, A384, B384  # noqa: E402

PRODUCTS = {
    "onchip": ["BACKEND=uci", "USE_NISTCURVES_ONCHIP=1", "TRUST_STORE=1", "PQ_HYBRID=1"],
    "comb": ["BACKEND=uci", "USE_NISTCURVES_ONCHIP_COMB=1", "TRUST_STORE=1", "PQ_HYBRID=1"],
}

STRUCT_ADDR = 0xCE00     # 240 B BE r|s|h|Qx|Qy; inside the (dead) TCP ring, past the ring image
TRAP_MARK = 0xCF00       # [E]: incremented by the trap planted at ecdsa_verify_256
VSLOT_EMPTY, VSLOT_P384, VSLOT_P256 = 0x00, 0x5A, 0xA5   # src/p384_chain.s
VERBOSE = False
NTSC_JIFFY_HZ = 60.0

# Zero page the KERNAL IRQ touches on its own (jiffy clock, cursor blink,
# keyboard scan): listed apart so the module's own slots stand out.
KERNAL_ZP_NOISE = {0x91, 0xA0, 0xA1, 0xA2, 0xC5, 0xCB, 0xCC, 0xCD, 0xCE, 0xCF,
                   0xD0, 0xD3, 0xD4, 0xF5, 0xF6, 0xF7, 0xF8, 0x28A, 0x28B, 0x28C}


def log(msg=""):
    print(msg, flush=True)


# ---------------------------------------------------------------------------
# Vectors
# ---------------------------------------------------------------------------

def parse_rsp(path):
    recs, cur = [], {}
    for raw in open(path):
        line = raw.strip()
        if line.startswith("[") or line.startswith("#"):
            continue
        if not line:
            if cur:
                recs.append(cur)
                cur = {}
            continue
        k, _, v = line.partition("=")
        cur[k.strip()] = v.strip()
    if cur:
        recs.append(cur)
    return [r for r in recs if "Msg" in r]


def host_verdict(h, r, s, qx, qy):
    """0 = valid, 1 = invalid, by `cryptography` (independent of this repo)."""
    from cryptography.hazmat.primitives.asymmetric import ec, utils
    from cryptography.hazmat.primitives import hashes
    from cryptography.exceptions import InvalidSignature
    try:
        pub = ec.EllipticCurvePublicNumbers(int.from_bytes(qx, "big"),
                                            int.from_bytes(qy, "big"),
                                            ec.SECP384R1()).public_key()
    except ValueError:
        return 1                                   # not on the curve
    try:
        pub.verify(utils.encode_dss_signature(int.from_bytes(r, "big"),
                                              int.from_bytes(s, "big")),
                   h, ec.ECDSA(utils.Prehashed(hashes.SHA384())))
        return 0
    except InvalidSignature:
        return 1


def flip(b, bit=0):
    out = bytearray(b)
    out[-1 - bit // 8] ^= 1 << (bit % 8)
    return bytes(out)


FAST_EMU_S = 600       # a full verify is ~4,400 s emulated; the early-reject paths ~100-250 s


def on_curve(qx, qy):
    x, y = int.from_bytes(qx, "big"), int.from_bytes(qy, "big")
    return (y * y - (x * x * x + A384 * x + B384)) % P384 == 0


def p384_vectors(quick):
    """Each vector: tag, expect (host oracle, checked against the intent), fast
    (True = the verifier must reject on its early gate, in < FAST_EMU_S)."""
    recs = parse_rsp(RSP)
    out = []

    def mk(tag, base, expect, fast=False, **over):
        d = dict(base)
        d.update(over)
        host = host_verdict(d["h"], d["r"], d["s"], d["qx"], d["qy"])
        if host != expect:
            raise SystemExit(f"FATAL: host oracle disagrees with expectation for {tag}: "
                             f"host C={host}, expected C={expect}")
        out.append(dict(tag=tag, expect=expect, fast=fast, **d))

    def fields(rec):
        return dict(h=hashlib.sha384(bytes.fromhex(rec["Msg"])).digest(),
                    r=bytes.fromhex(rec["R"]), s=bytes.fromhex(rec["S"]),
                    qx=bytes.fromhex(rec["Qx"]), qy=bytes.fromhex(rec["Qy"]))

    valid = [r for r in recs if r["Result"].startswith("P")]
    bad = {}
    for r in recs:
        m = re.match(r"F \((\d) - (.*) changed\)", r["Result"])
        if m:
            bad.setdefault(m.group(2), r)
    assert len(valid) >= 2 and set(bad) == {"Message", "R", "S", "Q"}, (len(valid), sorted(bad))
    f0 = fields(valid[0])
    assert on_curve(f0["qx"], f0["qy"])
    be = lambda v: v.to_bytes(48, "big")   # noqa: E731
    zero = bytes(48)

    mk("CAVP P-384/SHA-384 valid #1", f0, 0)
    mk("CAVP P-384/SHA-384 invalid (F: R changed)", fields(bad["R"]), 1)
    mk("valid #1 with ONE signature bit flipped (s)", f0, 1, s=flip(f0["s"], 0))
    if not quick:
        mk("CAVP P-384/SHA-384 valid #2", fields(valid[1]), 0)
        mk("CAVP P-384/SHA-384 invalid (F: Message changed = wrong digest)", fields(bad["Message"]), 1)
        mk("CAVP P-384/SHA-384 invalid (F: S changed = wrong signature)", fields(bad["S"]), 1)
        # An on-curve Q that is the wrong key: the full verify runs, then rejects.
        wk = fields(bad["Q"])
        assert on_curve(wk["qx"], wk["qy"])
        mk("CAVP P-384/SHA-384 invalid (F: Q changed = wrong on-curve key, full verify)", wk, 1)
        mk("valid #1 with ONE digest bit flipped", f0, 1, h=flip(f0["h"], 0))
        mk("r = n-1 with the valid s (in range, wrong signature, full verify)", f0, 1, r=be(N384 - 1))
        # Input-validation gates: each must reject EARLY (fast=True).
        for tag, over in (("r = 0", dict(r=zero)), ("s = 0", dict(s=zero)),
                          ("r = s = 0", dict(r=zero, s=zero)),
                          ("r = n", dict(r=be(N384))), ("s = n", dict(s=be(N384))),
                          ("r = 2^384-1", dict(r=be(2**384 - 1))),
                          ("Q = (0,0)", dict(qx=zero, qy=zero))):
            mk(tag + " (range/validity gate)", f0, 1, fast=True, **over)
        oc = flip(f0["qy"], 0)
        assert not on_curve(f0["qx"], oc)
        mk("Qy low bit flipped: y^2 != x^3+ax+b (on-curve gate)", f0, 1, fast=True, qy=oc)
    return out


# ---------------------------------------------------------------------------
# Memory helpers
# ---------------------------------------------------------------------------

def rd(t, addr, n):
    out = bytearray()
    while n > 0:
        c = min(n, 0x1000)
        out += read_bytes(t, addr, c)
        addr += c
        n -= c
    return bytes(out)


def rd_ram(t, addr, n):
    """Read the RAM underneath ROM/I-O (VICE memory bank 'ram'), not the CPU view."""
    import struct
    from c64_test_harness.backends.vice_binary import CMD_MEM_GET
    bank = {name.lower(): bid for bid, name in t.banks_available()}.get("ram")
    if bank is None:
        raise RuntimeError("VICE exposes no 'ram' memory bank")
    out = bytearray()
    while n > 0:
        c = min(n, 0x1000)
        body = struct.pack("<BHHBH", 0, addr, addr + c - 1, 0, bank)
        resp = t._send_and_recv(CMD_MEM_GET, body)
        ln = struct.unpack_from("<H", resp.body, 0)[0]
        data = resp.body[2:2 + ln]
        if len(data) != c:
            raise RuntimeError(f"short RAM-bank read at ${addr:04X}")
        out += data
        addr += c
        n -= c
    return bytes(out)


def wr(t, addr, data):
    for i in range(0, len(data), 0x400):
        write_bytes(t, addr + i, data[i:i + 0x400])


def sha(b):
    return hashlib.sha256(b).hexdigest()


def ranges(offsets, base=0, gap=1):
    """Collapse sorted addresses into 'lo-hi' ranges (merging gaps < `gap`+1)."""
    out = []
    for a in offsets:
        a += base
        if out and a - out[-1][1] <= gap:
            out[-1][1] = a
        else:
            out.append([a, a])
    return out


def fmt_ranges(rs):
    return ", ".join("$%04X" % a if a == b else "$%04X-$%04X" % (a, b) for a, b in rs) or "(none)"


def diff_offsets(a, b):
    return [i for i, (x, y) in enumerate(zip(a, b)) if x != y]


def jiffies(t):
    j = read_bytes(t, 0xA0, 3)
    return (j[0] << 16) | (j[1] << 8) | j[2]


def emu_seconds(j0, j1):
    return ((j1 - j0) % (1 << 24)) / NTSC_JIFFY_HZ


# ---------------------------------------------------------------------------
# One product
# ---------------------------------------------------------------------------

class Counter:
    def __init__(self, name):
        self.name, self.passed, self.failed = name, 0, 0

    def check(self, ok, what, detail=""):
        if ok:
            self.passed += 1
        else:
            self.failed += 1
        log(f"  [{'PASS' if ok else 'FAIL'}] {what}" + (f"  ({detail})" if detail else ""))
        return ok


def run_product(name, report_dir, quick):
    res = Counter(name)
    make_args = PRODUCTS[name]
    log(f"\n{'=' * 70}\nPRODUCT {name}: make {' '.join(make_args)} p384-module\n{'=' * 70}")
    if os.environ.get("C64_SKIP_BUILD"):
        log("  build skipped (C64_SKIP_BUILD): reusing build/ and build/p384")
    else:
        subprocess.run(["make", "clean"], cwd=PROJECT_ROOT, capture_output=True)
        r = subprocess.run(["make"] + make_args + ["p384-module"], cwd=PROJECT_ROOT,
                           capture_output=True, text=True)
        if r.returncode != 0:
            log(r.stdout[-3000:] + r.stderr[-3000:])
            res.check(False, "build + module link")
            return res
    info = json.load(open(os.path.join(MOD_DIR, "p384-module.json")))
    prg_hash = sha(open(PRG_PATH, "rb").read())
    if info["prg_sha256"] != prg_hash:
        log(f"FATAL: build/p384 belongs to another PRG (json says {info['prg_sha256'][:12]}..., "
            f"build/c64-https.prg is {prg_hash[:12]}...). Rebuild with `make ... p384-module`.")
        res.check(False, "build/p384 matches the PRG being booted")
        return res
    res.check(True, "build/p384 matches the PRG being booted", prg_hash[:12])
    im = info["images"]
    slot_start, slot_size = info["slot"]["start"], info["slot"]["size"]
    slot_img = open(os.path.join(MOD_DIR, im["p384_slot"]["file"]), "rb").read()
    ring_img = open(os.path.join(MOD_DIR, im["p384_ring"]["file"]), "rb").read()
    pristine = open(os.path.join(MOD_DIR, im["p256_pristine"]["file"]), "rb").read()
    entry = info["symbols"]["ecdsa_verify_384"]
    res.check(sha(slot_img) == im["p384_slot"]["sha256"] and sha(ring_img) == im["p384_ring"]["sha256"]
              and sha(pristine) == im["p256_pristine"]["sha256"], "image files match the recorded hashes")
    res.check(len(slot_img) <= slot_size,
              f"module fits the slot: {len(slot_img)} of {slot_size} B "
              f"(slot ${slot_start:04X}-${slot_start + slot_size - 1:04X}, free {slot_size - len(slot_img)})")
    log(f"  ring image {len(ring_img)} B at $C000; entry ecdsa_verify_384 = ${entry:04X}")
    labels = Labels.from_file(LABELS_PATH)
    report = {"product": name, "slot": [slot_start, slot_size], "images": im}

    vecs = p384_vectors(quick)
    p256_all = kat.KAT_VECTORS
    config = default_vice_config(prg_path=PRG_PATH, warp=True, ntsc=True, sound=False)
    with ViceInstanceManager(config=config) as mgr:
        inst = mgr.acquire()
        t = inst.transport
        log(f"  VICE pid={inst.pid} port={inst.port}")
        log("  waiting for the menu (comb: after the boot precompute)...")
        t0 = time.time()
        if wait_for_text(t, "Q=QUIT", timeout=menu_wait(1800 if name == "comb" else 120),
                         verbose=False) is None:
            res.check(False, "main menu appeared")
            return res
        log(f"  menu up after {time.time() - t0:.0f} s wall")
        cpu01 = read_bytes(t, 0x01, 1)[0]
        res.check((cpu01 & 3) == 2, f"$01 = ${cpu01:02X}: RAM under the BASIC ROM is what the CPU sees")
        jsr(t, labels["sqtab_init"], timeout=60.0)

        # ---- [A] P-256 before the swap ---------------------------------
        log("\n[A] P-256 before the swap; slot vs pristine")
        s_boot = rd(t, slot_start, slot_size)
        d_boot = diff_offsets(s_boot, pristine)
        log(f"  slot after boot differs from pristine in {len(d_boot)} B: "
            f"{fmt_ranges(ranges(d_boot, slot_start, 8))}")
        report["slot_boot_diff"] = [len(d_boot), fmt_ranges(ranges(d_boot, slot_start, 8))]

        def p256(vec, timeout=2400.0):
            kat.setup_ecdsa_verify(t, labels, vec["hash"], vec["r"], vec["s"], vec["qx"], vec["qy"], 0)
            j0, w0 = jiffies(t), time.time()
            c = kat.jsr_with_carry(t, labels["ecdsa_verify"], timeout=timeout, poll_interval=5.0)
            return c, time.time() - w0, emu_seconds(j0, jiffies(t))

        slot_seen = {}
        for idx in (0, 3):
            v = p256_all[idx]
            c, wall, emu = p256(v)
            res.check(c == v["expect_carry"], f"P-256 before swap: {v['tag']}",
                      f"C={c}, {wall:.0f} s wall, {emu:.0f} s emulated")
            cur = rd(t, slot_start, slot_size)
            slot_seen[idx] = cur
            dd = diff_offsets(cur, pristine)
            log(f"      slot vs pristine after this verify: {len(dd)} B differ: "
                f"{fmt_ranges(ranges(dd, slot_start, 8))}")
            report[f"slot_diff_after_p256_{idx}"] = [len(dd), fmt_ranges(ranges(dd, slot_start, 8))]
        both = diff_offsets(slot_seen[0], slot_seen[3])
        log(f"  the two verifies leave {len(both)} B different from each other "
            f"({'data-dependent' if both else 'identical'}): {fmt_ranges(ranges(both, slot_start, 8))}")
        report["slot_diff_between_p256_verifies"] = [len(both), fmt_ranges(ranges(both, slot_start, 8))]

        # ---- swap in the module ---------------------------------------
        log("\n[B] swap: P-384 slot image + ring image")
        snap_b = rd(t, 0x0002, 0xD000 - 0x0002)
        ram_hi_before = rd_ram(t, 0xD000, 0x3000)
        wr(t, slot_start, slot_img)
        wr(t, 0xC000, ring_img)
        res.check(sha(rd(t, slot_start, len(slot_img))) == im["p384_slot"]["sha256"],
                  "slot holds the P-384 image (SHA-256 in place)")
        res.check(sha(rd(t, 0xC000, len(ring_img))) == im["p384_ring"]["sha256"],
                  "ring holds the ring image (SHA-256 in place)")
        timings = []
        for v in vecs:
            struct = v["r"] + v["s"] + v["h"] + v["qx"] + v["qy"]
            assert len(struct) == 240
            wr(t, STRUCT_ADDR, struct)
            j0, w0 = jiffies(t), time.time()
            try:
                c = kat.jsr_ax_with_carry(t, entry, STRUCT_ADDR & 0xFF, STRUCT_ADDR >> 8,
                                          timeout=3 * 3600, poll_interval=10.0)
            except TimeoutError as e:
                res.check(False, f"P-384: {v['tag']}", str(e))
                continue
            wall, emu = time.time() - w0, emu_seconds(j0, jiffies(t))
            timings.append((v["tag"], c, wall, emu))
            ok = c == v["expect"]
            note = ""
            if v["fast"]:
                # emulated clock is the measure; if the jiffy clock did not advance, fall back to wall time
                quick_ret = emu < FAST_EMU_S if emu > 0 else wall < 100
                ok = ok and quick_ret
                note = f", early-reject path {'ok' if quick_ret else 'TOO SLOW (gate missing?)'}"
            res.check(ok, f"P-384: {v['tag']}",
                      f"C={c} want {v['expect']}, {wall:.0f} s wall, {emu:.0f} s emulated at 1 MHz{note}")
        report["p384_timings"] = timings
        res.check(any(v["expect"] == 0 for v in vecs) and any(v["expect"] == 1 for v in vecs),
                  "the vector set has both accepts and rejects")

        # ---- [C] what the P-384 run changed ------------------------------
        log("\n[C] what the P-384 run changed (after - before, whole machine)")
        snap_c = rd(t, 0x0002, 0xD000 - 0x0002)
        hi_b, hi_c = ram_hi_before, rd_ram(t, 0xD000, 0x3000)
        dd = diff_offsets(snap_b, snap_c)
        addrs = [i + 2 for i in dd]
        zp = [a for a in addrs if a < 0x100]
        low = [a for a in addrs if 0x100 <= a < 0x0800]
        hi = [a for a in addrs if a >= 0x0800]
        ZP_OK = set(range(0x22, 0x2A)) | set(range(0x39, 0x3F)) | {0xA0, 0xA1, 0xA2}
        STRUCT = range(STRUCT_ADDR, STRUCT_ADDR + 240)
        LOW_OK = [(0x0100, 0x01FF, "stack"), (0x033C, 0x037F, "this test's trampolines + result bytes")]
        AREAS = [("slot", slot_start, slot_start + slot_size - 1),
                 ("$A000 tables", 0xA000, 0xA1FF), ("P-384 BSS $B100-$BA92", 0xB100, 0xBA92),
                 ("ring image $C000-$C179", 0xC000, 0xC000 + len(ring_img) - 1),
                 ("test struct", STRUCT_ADDR, STRUCT_ADDR + 239)]
        stray = [a for a in hi if not any(lo <= a <= h for _, lo, h in AREAS)]
        for label, lo, h in AREAS:
            log(f"  {label}: {sum(1 for a in hi if lo <= a <= h)} B changed")
        zp_stray = [a for a in zp if a not in ZP_OK]
        low_stray = [a for a in low if not any(lo <= a <= h for lo, h, _ in LOW_OK)]
        log(f"  zero page changed: {fmt_ranges(ranges(zp))}")
        log(f"  $0100-$07FF changed: {fmt_ranges(ranges(low, 0, 8))}")
        ram_changed = [0xD000 + i for i in diff_offsets(hi_b, hi_c)]
        res.check(not stray, "no byte changed outside the slot, $A000-$A1FF, $B100-$BA92, the ring image and the test struct",
                  fmt_ranges(ranges(stray, 0, 8)))
        res.check(not zp_stray, "zero page: only $22-$29, $39-$3E (module) and $A0-$A2 (jiffies) changed",
                  fmt_ranges(ranges(zp_stray)))
        res.check(not low_stray, "$0100-$07FF: only the stack and this test's trampolines changed",
                  fmt_ranges(ranges(low_stray, 0, 8)))
        res.check(not ram_changed, "RAM under I/O ($D000-$DFFF) and $E000-$FFFF unchanged (RAM bank read)",
                  fmt_ranges(ranges(ram_changed, 0, 8)))
        sq_changed = [a for a in hi if 0xBA93 <= a <= 0xBFFF]
        res.check(not sq_changed, "$BA93-$BFFF (rest of mul_dma, sqtab) untouched by the P-384 run",
                  fmt_ranges(ranges(sq_changed, 0, 8)))
        # What lived in the overwritten non-zero bytes: nearest labels + first values.
        lost = [a for a in hi if (0xA000 <= a <= 0xA1FF or 0xB100 <= a <= 0xBA92) and snap_b[a - 2] != 0]
        log(f"  non-zero bytes overwritten inside $A000-$A1FF / $B100-$BA92: {len(lost)}: "
            f"{fmt_ranges(ranges(lost, 0, 8))}")
        lab_tab = sorted((a, n) for n, a in (
            (m.group(2), int(m.group(1), 16)) for m in
            (re.match(r"al\s+(?:C:)?([0-9A-Fa-f]+)\s+\.(\S+)", ln) for ln in open(LABELS_PATH)) if m))
        for lo_, hi_ in ranges(lost, 0, 8):
            near = sorted({n for a, n in lab_tab if lo_ - 0x20 <= a <= hi_})[:8]
            log(f"    ${lo_:04X}-${hi_:04X} before: {snap_b[lo_ - 2:min(hi_, lo_ + 23) - 1].hex()}...  labels near: {near}")
        report.update(overwritten_nonzero=fmt_ranges(ranges(lost, 0, 8)),
                      overwritten_before_hex=snap_b[0xBA01 - 2:0xBA93 - 2].hex(),
                      changed_zp=fmt_ranges(ranges(zp)))

        # ---- [D] restore the pristine bytes -----------------------------
        log("\n[D] restore pristine P-256 bytes; P-256 KAT")
        wr(t, slot_start, pristine)
        back = rd(t, slot_start, slot_size)
        res.check(sha(back) == im["p256_pristine"]["sha256"],
                  "SHA-256(slot) equals the recorded pristine hash after the restore")
        for v in p256_all:
            c, wall, emu = p256(v)
            res.check(c == v["expect_carry"], f"P-256 after restore: {v['tag']}",
                      f"C={c}, {wall:.0f} s wall, {emu:.0f} s emulated")

        win_after = rd(t, 0xBA00, 0x200)
        redo = diff_offsets(snap_b[0xBA00 - 2:0xBC00 - 2], win_after)
        log(f"  $BA00-$BBFF (mul_dma_lo/hi, per-call multiply-row scratch) holds different bytes after the "
            f"P-256 KAT than before the P-384 run: {len(redo)} B. Expected: every P-256 multiply row rewrites it; "
            f"nothing reads its old contents.")
        report["mul_dma_scratch_bytes_different_after_kat"] = len(redo)

        # ---- [E] the latch keeps the resident verify out of the slot -----
        log("\n[E] the latch: no entry into the slot unless it says P256")
        v = p256_all[0]
        assert v["expect_carry"] == 0, "[E] needs a valid vector"
        latch = labels["p384_verifier_slot"]
        entry256 = labels["ecdsa_verify_256"]
        trap = bytes([0xEE, TRAP_MARK & 0xFF, TRAP_MARK >> 8, 0x18, 0x60])   # inc; clc; rts
        res.check(read_bytes(t, latch, 1)[0] == VSLOT_P256, "latch is P256 before [E]")
        for state, byte, enter in (("P256 (control)", VSLOT_P256, True),
                                   ("P384", VSLOT_P384, False), ("EMPTY", VSLOT_EMPTY, False)):
            wr(t, entry256, trap)
            wr(t, TRAP_MARK, b"\0")
            wr(t, latch, bytes([byte]))
            c, _, _ = p256(v, timeout=180.0)
            n = read_bytes(t, TRAP_MARK, 1)[0]
            res.check((c, n) == ((0, 1) if enter else (1, 0)),
                      f"latch {state}: ecdsa_verify {'enters the slot' if enter else 'refuses, slot not entered'}",
                      f"C={c}, entries={n}")
        wr(t, slot_start, slot_img)
        wr(t, latch, bytes([VSLOT_P384]))
        try:
            c, _, _ = p256(v, timeout=180.0)
            res.check(c == 1, "P-384 image in the slot, latch P384: a valid P-256 vector is refused", f"C={c}")
        except TimeoutError:
            res.check(False, "P-384 image in the slot, latch P384: a valid P-256 vector is refused",
                      "never returned within 180 s")

        mgr.release(inst)

    if report_dir:
        os.makedirs(report_dir, exist_ok=True)
        json.dump(report, open(os.path.join(report_dir, f"p384-module-{name}.json"), "w"),
                  indent=2, default=str)
    return res


def main():
    global VERBOSE
    os.chdir(PROJECT_ROOT)
    args = sys.argv[1:]
    VERBOSE = "--verbose" in args
    which = "both"
    if "--product" in args:
        which = args[args.index("--product") + 1]
    prods = ["onchip", "comb"] if which == "both" else [which]
    if which not in ("both", "onchip", "comb"):
        sys.exit("usage: --product onchip|comb|both")
    if os.environ.get("C64_SKIP_BUILD") and len(prods) != 1:
        sys.exit("C64_SKIP_BUILD reuses ONE build/: pass --product onchip or comb")
    quick = bool(os.environ.get("C64_P384_QUICK"))
    results = [run_product(p, os.environ.get("P384_REPORT_DIR"), quick) for p in prods]
    log(f"\n{'=' * 70}\nRESULTS")
    passed = failed = 0
    for r in results:
        log(f"  {r.name}: {r.passed} passed, {r.failed} failed")
        passed += r.passed
        failed += r.failed
    sys.exit(verdict(passed, failed, certifies="the P-384 module swap (onchip/comb)"))


if __name__ == "__main__":
    main()
