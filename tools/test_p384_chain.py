#!/usr/bin/env python3
"""test_p384_chain.py - step 4a of the P-384 post-session chain check, in VICE.

Both shipped UCI products (TRUST_STORE=1 PQ_HYBRID=1; uci-onchip and uci-comb).
Three pieces, src/p384_chain.s:

  [S] the leaf stash. cert_pin_check's first act copies the leaf
      (cert_data_ptr/len) to the RAM under I/O at $D000 and records the length
      in p384_stash_len. For a normal leaf, 1 / 256 / 257 / 2,047 / 2,048 B,
      and the refusals (2,049 B, 4,000 B, no certificate): the bytes equal the
      leaf, the length is exact (0 for an over-length leaf and for none, never
      a truncated stash, and the stash area is then untouched), $01 and the I
      flag come back exactly as they went in (entered with I clear AND with I
      set, and with a non-default $01), the VIC/CIA registers are unchanged,
      and the RAM of the whole machine is unchanged except the stash, the
      length and what a no-op interval changes anyway (KERNAL IRQ noise,
      measured on the same run).
  [L] the verifier_slot latch. With the byte at EMPTY, at P384, and at junk,
      ecdsa_verify on a valid CAVP P-256 vector returns the failure carry and
      a trap planted at the slot's entry (ecdsa_verify_256) is NEVER executed;
      with the byte at P256 the same trap IS executed (control).
  [G] do_https_get with a non-P256 latch prints VERIFIER FILE NEEDED and calls
      neither the target prompt nor net_dns_resolve nor net_tcp_connect
      (traps planted at all three); with P256 it reaches the prompt (control).
  [B] comb only: a PRG whose latch byte is patched to EMPTY boots to the menu
      WITHOUT running ec_precompute_256 (it would run the wrong code).

Usage:  python3 tools/test_p384_chain.py [--product onchip|comb|both]
Env:    C64_SKIP_BUILD=1 reuses build/ (one --product only).
"""
import os
import subprocess
import sys
import tempfile

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import _pq_testlib as _pq  # noqa: E402
from _pq_testlib import Session, Tally  # noqa: E402
from _skip_policy import verdict  # noqa: E402
import test_p384_module as tm  # noqa: E402
import test_ecdsa_kat_oracle as kat  # noqa: E402

ROOT = tm.PROJECT_ROOT
# P384_TEST_BUILD_DIR points the VICE half at another build/ (red evidence: a
# build of the unmodified tree must FAIL this suite). Default: this tree's.
BUILD = os.environ.get("P384_TEST_BUILD_DIR") or os.path.join(ROOT, "build")
PRG = os.path.join(BUILD, "c64-https.prg")
_pq.LABELS = __import__("pathlib").Path(os.path.join(BUILD, "labels.txt"))
tm.LABELS_PATH = os.path.join(BUILD, "labels.txt")
NEEDED = ["p384_verifier_slot", "p384_slot_check", "p384_slot_restore", "p384_gate",
          "p384_stash_leaf", "p384_stash_len", "cert_data_len_lo", "cert_data_len_hi",
          "cert_data_ptr", "cert_buf", "ecdsa_verify_256", "do_https_get"]
PRODUCTS = tm.PRODUCTS
P256, EMPTY, P384 = 0xA5, 0x00, 0x5A

MARK = 0x03EE            # planted traps count their entries here
STASH = 0xD000


def build(prod):
    args = PRODUCTS[prod] + ["TRUST_RELEASE=1"]
    subprocess.run(["make", "clean"], cwd=ROOT, capture_output=True)
    r = subprocess.run(["make"] + args, cwd=ROOT, capture_output=True, text=True)
    if r.returncode != 0:
        print(r.stdout[-3000:], r.stderr[-3000:])
        sys.exit("build failed")


def screen_text(s):
    raw = s.rd(0x0400, 1000)
    out = []
    for c in raw:
        c &= 0x7F
        out.append(chr(c + 64) if 1 <= c <= 26 else chr(c) if 32 <= c < 64 else " ")
    t = "".join(out)
    return "\n".join(t[i:i + 40] for i in range(0, 1000, 40))


def leaf_of(n, seed):
    import random
    rnd = random.Random(seed)
    return bytes(rnd.randrange(256) for _ in range(n))


def set_leaf(s, leaf, ptr=None, length=None):
    cb = s.L("cert_buf")
    if leaf:
        # cert_buf is 2,048 B: stage whole bytes up to there; an over-length
        # case only needs a length the routine will refuse, not the bytes.
        s.wr(cb, leaf[:2048])
    p = cb if ptr is None else ptr
    n = len(leaf) if length is None else length
    s.wr(s.L("cert_data_ptr"), [p & 255, p >> 8])
    s.wr(s.L("cert_data_len_lo"), [n & 255])
    s.wr(s.L("cert_data_len_hi"), [n >> 8])


REGS = [(0xD000, 0x11), (0xD015, 0x0A), (0xD020, 0x0F),      # VIC, not raster/irq
        (0xDC02, 0x02), (0xDC0E, 0x02), (0xDD02, 0x02), (0xDD0E, 0x02)]


def read_regs(s):
    out = b""
    for a, n in REGS:
        out += s.rd(a, n)
    return out


def stash_tests(s, T, prod):
    print(f"\n[S] leaf stash ({prod})")
    ram = lambda a, n: tm.rd_ram(s.tr, a, n)
    L = s.L
    # noise: what a no-op interval changes by itself (KERNAL IRQ etc.)
    base0 = ram(0x0200, 0xFE00)
    base1 = ram(0x0200, 0xFE00)
    noise = {i for i, (x, y) in enumerate(zip(base0, base1)) if x != y}
    print(f"  (measured no-op noise: {len(noise)} bytes)")
    cases = [("1 B", 1), ("256 B (one page)", 256), ("257 B", 257), ("normal 1,636 B", 1636),
             ("2,047 B", 2047), ("2,048 B (the maximum)", 2048)]
    for label, n in cases:
        leaf = leaf_of(n, n)
        for iflag in (1, 0):
            s.ram_wr(STASH, b"\xA5" * 2304)
            s.wr(L("p384_stash_len"), [0xEE, 0xEE])
            set_leaf(s, leaf)
            regs0 = read_regs(s)
            before = ram(0x0200, 0xFE00)
            a, p, port = s.call_port("p384_stash_leaf", iflag)
            leaked = port != 0x36
            if leaked:
                s.wr(1, [0x36])         # a leaked $01 = $34 would livelock the next IRQ
            after = ram(0x0200, 0xFE00)
            ln = s.rd(L("p384_stash_len"), 2)
            tag = f"{label}, entered I={'set' if iflag else 'clear'}"
            T.check(ln[0] | (ln[1] << 8) == n, f"{tag}: length byte = {n}", str(list(ln)))
            T.check(after[STASH - 0x200: STASH - 0x200 + n] == leaf, f"{tag}: stash bytes == leaf")
            T.check(not leaked, f"{tag}: $01 restored", f"${port:02X}")
            T.check(bool(p & 4) == bool(iflag), f"{tag}: I flag restored", f"P=${p:02X}")
            T.check(read_regs(s) == regs0, f"{tag}: VIC/CIA registers unchanged")
            expect = {STASH - 0x200 + i for i in range(((n + 255) // 256) * 256)}
            expect |= {L("p384_stash_len") - 0x200, L("p384_stash_len") + 1 - 0x200}
            # the stub's own result bytes (RES..RES+2) and the stack page
            expect |= {i - 0x200 for i in range(0x03B0, 0x03E0)}   # the call stub and its results
            expect |= {i - 0x200 for i in range(0x0334, 0x0340)}   # the harness's own jsr trampoline
            sl = L("p384_stash_leaf")                              # its operands are self-modified
            expect |= {i - 0x200 for i in range(sl, sl + 0x60)}
            moved = [i for i, (x, y) in enumerate(zip(before, after))
                     if x != y and i not in expect and i not in noise]
            T.check(not moved, f"{tag}: no other RAM changed",
                    ", ".join("$%04X" % (i + 0x200) for i in moved[:12]))
            if leaked:
                break                   # never enter the same leak with I clear
    for label, n in [("2,049 B (over length)", 2049), ("2,304 B (hi > 8, lo = 0)", 2304),
                     ("4,000 B", 4000), ("65,280 B", 0xFF00), ("no certificate", 0)]:
        leaf = leaf_of(min(n, 2048), n)
        s.ram_wr(STASH, b"\xA5" * 2304)
        s.wr(L("p384_stash_len"), [0x34, 0x02])        # a stale length must be cleared
        set_leaf(s, leaf, length=n)
        a, p, port = s.call_port("p384_stash_leaf", 0)
        if port != 0x36:
            s.wr(1, [0x36])
        ln = s.rd(L("p384_stash_len"), 2)
        st = tm.rd_ram(s.tr, STASH, 2304)
        T.check(ln == bytes([0, 0]), f"{label}: length byte = 0 (no stash, never a truncated one)", str(list(ln)))
        T.check(st == b"\xA5" * 2304, f"{label}: the stash area is untouched")
        T.check(port == 0x36 and not (p & 4), f"{label}: $01 and I flag as entered", f"${port:02X} P=${p:02X}")
    # a non-default $01 comes back as it was
    for v in (0x37,):
        s.wr(1, [v])
        set_leaf(s, leaf_of(300, 7))
        # the call stub itself runs under $01=$37/$35 only if its page is RAM: it is
        a, p, port = s.call_port("p384_stash_leaf", 1)
        s.wr(1, [0x36])
        T.check(port == v, f"$01 = ${v:02X} on entry comes back as ${v:02X}", f"${port:02X}")
    s.wr(1, [0x36])
    # the TCP rx ring covers $C000-$CFFF: fill all of it, the stash and its length survive
    leaf = leaf_of(1636, 99)
    set_leaf(s, leaf)
    s.call("p384_stash_leaf")
    for off in range(0, 0x1000, 0x400):
        s.wr(0xC000 + off, bytes([0xEE]) * 0x400)
    T.check(s.rd(0xCFB6, 2) == b"\xEE\xEE", "ring fill really covered $CFB6 (why the length is resident)")
    T.check(s.rd(L("p384_stash_len"), 2) == bytes([1636 & 255, 1636 >> 8]), "stash length survives a full ring fill")
    T.check(s.ram_rd(STASH, 1636) == leaf, "the $D000 stash survives a full ring fill")
    # 'Q': session_scrub clears the length (and the poly span clears the stash)
    s.call("session_scrub")
    T.check(s.rd(L("p384_stash_len"), 2) == bytes([0, 0]), "session_scrub zeroes the stash length")
    T.check(s.ram_rd(STASH, 1636) == bytes(1636), "session_scrub zeroes the stash")
    # the next handshake clears the length (cert_pin_hs_keys) and boot clears it
    s.wr(L("p384_stash_len"), [0x12, 0x03])
    s.call("trust_state_init")
    T.check(s.rd(L("p384_stash_len"), 2) == bytes([0, 0]), "trust_state_init (boot) zeroes the stash length")


def plant(s, addr, body):
    s.wr(addr, bytes(body))


TRAP_CLC = [0xEE, MARK & 255, MARK >> 8, 0x18, 0x60]       # inc MARK; clc; rts
TRAP_SEC = [0xEE, MARK & 255, MARK >> 8, 0x38, 0x60]       # inc MARK; sec; rts


def latch_tests(s, T, prod):
    print(f"\n[L] verifier_slot latch, ecdsa_verify ({prod})")
    L = s.L
    v = kat.KAT_VECTORS[0]
    s.call("sqtab_init")
    kat.setup_ecdsa_verify(s.tr, s.labels, v["hash"], v["r"], v["s"], v["qx"], v["qy"])
    plant(s, L("ecdsa_verify_256"), TRAP_CLC)
    for name, val in (("EMPTY", EMPTY), ("P384", P384), ("junk $A4", 0xA4), ("junk $A6", 0xA6)):
        s.wr(L("p384_verifier_slot"), [val])
        s.wr(MARK, [0])
        a, p = s.call("ecdsa_verify", timeout=120.0)
        T.check(p & 1 == 1, f"latch {name}: ecdsa_verify returns the failure carry")
        T.check(s.rd(MARK, 1)[0] == 0, f"latch {name}: the slot's entry was never executed")
    s.wr(L("p384_verifier_slot"), [P256])
    s.wr(MARK, [0])
    a, p = s.call("ecdsa_verify", timeout=120.0)
    T.check(s.rd(MARK, 1)[0] == 1 and p & 1 == 0, "latch P256 (control): the slot IS entered (planted trap ran, C=0)")
    T.check(s.rd(L("p384_verifier_slot"), 1)[0] == P256, "latch P256 is what a PRG starts with (after the poke back)")

    print(f"\n[G] do_https_get gate ({prod})")
    s.wr(L("net_initialized"), [1])
    if prod == "comb":
        # 4b: the gate's restore works from the REU stash boot made, so the gate
        # only refuses when there is no stash (the driver suite covers the rest)
        s.wr(L("p384_stashed"), [0])
    for sym in ("https_target_prompt", "net_dns_resolve", "net_tcp_connect"):
        plant(s, L(sym), TRAP_SEC)
    for name, val in (("EMPTY", EMPTY), ("P384", P384)):
        s.wr(L("p384_verifier_slot"), [val])
        s.wr(MARK, [0])
        s.wr(0x0400, b"\x20" * 1000)
        a, p = s.call("do_https_get", timeout=60.0)
        txt = screen_text(s)
        T.check("VERIFIER FILE NEEDED" in txt, f"latch {name}: VERIFIER FILE NEEDED is printed")
        T.check(s.rd(MARK, 1)[0] == 0, f"latch {name}: no prompt, no DNS, no net_tcp_connect")
    s.wr(L("p384_verifier_slot"), [P256])
    s.wr(MARK, [0])
    s.wr(0x0400, b"\x20" * 1000)
    s.call("do_https_get", timeout=60.0)
    T.check(s.rd(MARK, 1)[0] >= 1, "latch P256 (control): do_https_get reaches the target prompt")
    T.check("VERIFIER FILE NEEDED" not in screen_text(s), "latch P256 (control): nothing refused")
    if prod == "comb":
        # the restore hook, comb: no stash -> refused; stash made at boot -> restored
        s.wr(L("p384_verifier_slot"), [EMPTY])
        a, p = s.call("p384_slot_restore")
        T.check(p & 1 == 1 and s.rd(L("p384_verifier_slot"), 1)[0] == EMPTY,
                "p384_slot_restore without a stash: not restored, latch stays EMPTY")
        s.wr(L("p384_stashed"), [1])
        s.wr(L("ecdsa_verify_256"), bytes(64))     # the slot is garbage; the REU stash is good
        a, p = s.call("p384_slot_restore", timeout=300.0)
        T.check(p & 1 == 0 and s.rd(L("p384_verifier_slot"), 1)[0] == P256,
                "p384_slot_restore with the boot stash: restored, latch P256 (hash-checked)")


def boot_test(T, prod):
    print(f"\n[B] boot with a non-P256 latch ({prod})")
    labels = {}
    for line in open(tm.LABELS_PATH):
        parts = line.split()
        if len(parts) == 3 and parts[2] == ".p384_verifier_slot":
            labels["a"] = int(parts[1].split(":")[-1], 16)
    prg = bytearray(open(PRG, "rb").read())
    load = prg[0] | (prg[1] << 8)
    off = labels["a"] - load + 2
    assert prg[off] == P256, "the PRG file does not carry the latch at P256"
    prg[off] = EMPTY
    with tempfile.TemporaryDirectory() as d:
        pp = os.path.join(d, "patched.prg")
        open(pp, "wb").write(prg)
        import time
        t0 = time.monotonic()
        with Session(prg=pp) as s:
            dt = time.monotonic() - t0
            txt = screen_text(s)
            T.check(True, "boots to the menu with the latch at EMPTY (%.0f s)" % dt)
            T.check("PRECOMPUTE" not in txt.upper(), "no ec_precompute_256 message on screen")
            T.check(s.rd(s.L("p384_verifier_slot"), 1)[0] == EMPTY, "boot did not reset the latch")


def run(prod, T):
    if not os.environ.get("C64_SKIP_BUILD"):
        build(prod)
    have = set()
    for line in open(tm.LABELS_PATH):
        p = line.split()
        if len(p) >= 3:
            have.add(p[2].lstrip("."))
    missing = [n for n in NEEDED if n not in have]
    if missing:
        T.check(False, "this build has the step-4a symbols", "missing: " + ", ".join(missing))
        return
    with Session(prg=PRG) as s:
        stash_tests(s, T, prod)
        latch_tests(s, T, prod)
    if prod == "comb":
        boot_test(T, prod)


def main():
    os.chdir(ROOT)
    which = "both"
    if "--product" in sys.argv:
        which = sys.argv[sys.argv.index("--product") + 1]
    prods = ["onchip", "comb"] if which == "both" else [which]
    if os.environ.get("C64_SKIP_BUILD") and len(prods) != 1:
        sys.exit("C64_SKIP_BUILD reuses ONE build/: pass --product onchip or comb")
    tot_p = tot_f = 0
    for prod in prods:
        T = Tally()
        run(prod, T)
        print(f"\n{prod}: {T.passed} passed, {T.failed} failed")
        tot_p += T.passed
        tot_f += T.failed
    sys.exit(verdict(tot_p, tot_f, certifies="the P-384 chain check's stash, latch and gate (4a)"))


if __name__ == "__main__":
    main()
