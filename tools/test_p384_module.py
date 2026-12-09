#!/usr/bin/env python3
"""test_p384_module.py - the P-384 verifier module, swapped over the P-256 slot.

Step 2 of the post-session chain check. Nothing here is linked into a PRG:
`make ... p384-module` links the libs/nistcurves P-384 verifier at the address
of LIB_NISTCURVES_P256_CODE (the slot) plus a small "ring image" at $C000, and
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
  [E] red evidence: with the P-384 image back in the slot and NO restore, a
      P-256 verify must not return "valid" (a hang or a wild jump counts).

The slot image is the P-384 code only (8,022 B); the bytes of the P-256 code
beyond it stay in the slot while the module runs. They are never executed.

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

PRODUCTS = {
    "onchip": ["BACKEND=uci", "USE_NISTCURVES_ONCHIP=1", "TRUST_STORE=1", "PQ_HYBRID=1"],
    "comb": ["BACKEND=uci", "USE_NISTCURVES_ONCHIP_COMB=1", "TRUST_STORE=1", "PQ_HYBRID=1"],
}

STRUCT_ADDR = 0xCE00     # 240 B BE r|s|h|Qx|Qy; inside the (dead) TCP ring, past the ring image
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


def p384_vectors(quick):
    recs = parse_rsp(RSP)
    out = []

    def mk(tag, rec_or_fields, expect=None, **over):
        f = dict(rec_or_fields)
        d = dict(h=f["h"], r=f["r"], s=f["s"], qx=f["qx"], qy=f["qy"])
        d.update(over)
        host = host_verdict(d["h"], d["r"], d["s"], d["qx"], d["qy"])
        if expect is not None and host != expect:
            raise SystemExit(f"FATAL: host oracle disagrees with expectation for {tag}: "
                             f"host C={host}, expected C={expect}")
        return dict(tag=tag, expect=host, **d)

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
    names = {"Message": "Msg", "R": "R", "S": "S", "Q": "Q"}
    assert len(valid) >= 2 and set(bad) == set(names), (len(valid), sorted(bad))

    out.append(mk("CAVP P-384/SHA-384 valid #1", fields(valid[0]), 0))
    out.append(mk("CAVP P-384/SHA-384 invalid (F: R changed)", fields(bad["R"]), 1))
    if not quick:
        out.append(mk("CAVP P-384/SHA-384 valid #2", fields(valid[1]), 0))
        out.append(mk("CAVP P-384/SHA-384 invalid (F: Message changed = wrong digest)",
                      fields(bad["Message"]), 1))
        out.append(mk("CAVP P-384/SHA-384 invalid (F: S changed = wrong signature)",
                      fields(bad["S"]), 1))
        out.append(mk("CAVP P-384/SHA-384 invalid (F: Q changed)", fields(bad["Q"]), 1))
    f0 = fields(valid[0])
    out.append(mk("valid #1 with ONE signature bit flipped (s)", f0, 1, s=flip(f0["s"], 0)))
    if not quick:
        out.append(mk("valid #1 with ONE digest bit flipped", f0, 1, h=flip(f0["h"], 0)))
        out.append(mk("valid #1 with Qy low bit flipped (off-curve key)", f0, 1,
                      qy=flip(f0["qy"], 0)))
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
            res.check(c == v["expect"], f"P-384: {v['tag']}",
                      f"C={c} want {v['expect']}, {wall:.0f} s wall, {emu:.0f} s emulated at 1 MHz")
        report["p384_timings"] = timings
        res.check(any(v["expect"] == 0 for v in vecs) and any(v["expect"] == 1 for v in vecs),
                  "the vector set has both accepts and rejects")

        # ---- [C] what the P-384 run changed ------------------------------
        log("\n[C] what the P-384 run changed (after - before, $0002-$CFFF)")
        snap_c = rd(t, 0x0002, 0xD000 - 0x0002)
        dd = diff_offsets(snap_b, snap_c)
        addrs = [i + 2 for i in dd]
        zp = [a for a in addrs if a < 0x100]
        low = [a for a in addrs if 0x100 <= a < 0x0800]
        hi = [a for a in addrs if a >= 0x0800]

        def in_(a, lo, hi_):
            return lo <= a <= hi_
        areas = [("slot (P-384 image over P-256 code)", slot_start, slot_start + slot_size - 1),
                 ("$A000 tables", 0xA000, 0xA1FF), ("$B100-$BBFF P-384 BSS window", 0xB100, 0xBBFF),
                 ("ring image + test struct ($C000-$CFFF)", 0xC000, 0xCFFF)]
        rest = list(hi)
        for label, lo, hi_ in areas:
            mine = [a for a in hi if in_(a, lo, hi_)]
            rest = [a for a in rest if not in_(a, lo, hi_)]
            log(f"  {label}: {len(mine)} B changed")
            report[f"changed_{label.split()[0]}"] = len(mine)
        zp_mod = [a for a in zp if a not in KERNAL_ZP_NOISE]
        zp_noise = [a for a in zp if a in KERNAL_ZP_NOISE]
        log(f"  zero page, module's own: {fmt_ranges(ranges(zp_mod))}")
        log(f"  zero page, KERNAL IRQ noise also seen: {fmt_ranges(ranges(zp_noise))}")
        log(f"  $0100-$07FF (stack/page 2-3; includes this test's trampolines at $033C-$037A): "
            f"{fmt_ranges(ranges(low, 0, 8))}")
        log(f"  OTHER changed bytes outside every area above: {len(rest)}: "
            f"{fmt_ranges(ranges(rest, 0, 8))}")
        # Which parts of the $A000-$BFFF window were non-zero before (live data lost)?
        lost = [a for a in hi if (0xA000 <= a <= 0xA1FF or 0xB100 <= a <= 0xBBFF)
                and snap_b[a - 2] != 0]
        log(f"  non-zero bytes overwritten inside $A000-$A1FF / $B100-$BBFF: {len(lost)}: "
            f"{fmt_ranges(ranges(lost, 0, 8))}")
        # What lived in the overwritten non-zero bytes: nearest labels + first values.
        lab_tab = sorted((a, n) for n, a in (
            (m.group(2), int(m.group(1), 16)) for m in
            (re.match(r"al\s+(?:C:)?([0-9A-Fa-f]+)\s+\.(\S+)", ln) for ln in open(LABELS_PATH)) if m))
        for lo_, hi_ in ranges(lost, 0, 8):
            near = [n for a, n in lab_tab if lo_ - 0x20 <= a <= hi_][:12]
            log(f"    ${lo_:04X}-${hi_:04X} before: {snap_b[lo_ - 2:min(hi_, lo_ + 23) - 1].hex()}...  labels near: {near}")
        report["overwritten_before_hex"] = snap_b[0xBA01 - 2:0xBA93 - 2].hex()
        # The module's tables region versus what lived there (labels):
        report.update(changed_zp=fmt_ranges(ranges(zp_mod)), changed_other=fmt_ranges(ranges(rest, 0, 8)),
                      overwritten_nonzero=fmt_ranges(ranges(lost, 0, 8)))
        sq_changed = [a for a in hi if 0xBC00 <= a <= 0xBFFF]
        res.check(not sq_changed, "sqtab ($BC00-$BFFF) untouched by the P-384 run",
                  fmt_ranges(ranges(sq_changed, 0, 8)))
        res.check(not rest, "no byte changed outside slot / $A000 tables / $B100-$BBFF / ring",
                  fmt_ranges(ranges(rest, 0, 8)))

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
        win_before = snap_b[0xBA00 - 2:0xBC00 - 2]
        redo = diff_offsets(win_before, win_after)
        log(f"  after the P-384 run + P-256 KAT, $BA00-$BBFF differs from its pre-P-384 state in "
            f"{len(redo)} B (i.e. the P-256 path did {'NOT ' if redo else ''}rebuild it)")
        report["ba00_bb ff_not_restored_by_p256".replace(" ", "")] = len(redo)

        # ---- [E] red: no restore ------------------------------------------
        log("\n[E] red evidence: P-384 image in the slot, NO restore, P-256 verify")
        wr(t, slot_start, slot_img)
        v = p256_all[0]
        verdict_txt = None
        try:
            c, wall, emu = p256(v, timeout=180.0)
            verdict_txt = f"returned C={c}"
            ok = c != 0
        except TimeoutError:
            verdict_txt = "never returned (hang/wild jump) within 180 s"
            ok = True
        res.check(ok, "P-256 valid vector does NOT verify while the slot holds P-384", verdict_txt)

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
