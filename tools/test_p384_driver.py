#!/usr/bin/env python3
"""test_p384_driver.py - step 4b of the P-384 post-session chain check, in VICE.

The post-close driver (src/p384_driver.s): `p384_chain_check` loads the verifier
file, hashes the ring image before running it, runs phase A, and for a P-384
anchor swaps the module into the P-256 slot, verifies, and puts the pristine
slot back. Both shipped UCI products (TRUST_STORE=1 PQ_HYBRID=1; onchip, comb).

VICE has no UCI, so the DOS entry points (dos_open/close/seek/read/gettime) are
replaced by a stand-in (tools/p384_driver_test/dosstub.s, loaded into a dead hole
of the cold shadow, state in page 3) serving the REAL built verifier file from
REU bank 6. The driver, ring image, module, SHA-256 and the swap are the
shipped bytes. Where a full P-384 verify (~75 min emulated) is not the point, a
16-byte FAKE module (`clc/rts` or `sec/rts`) is served instead and the table
(p384_vf_table / p384_vf_entry, in RAM) is patched to describe it: that
exercises the whole swap, hash, latch and restore path in seconds.

  [A] boot: comb's pristine slot is in REU bank 2 and equals the PRG's bytes.
  [F] full: wikipedia leaves (Let's Encrypt YE2 and YE1, P-384) -> CHAIN OK through the
      real module; then the same leaves with one signature bit flipped -> CHAIN
      FAIL (P384_DRIVER_F_ITERS keeps only the first N of these four); YE2's key in the
      anchor extent changed and the table's record re-hashed -> CHAIN FAIL. After each
      leaf: latch, slot == pristine, file closed, $01/I/D, vectors, sqtab, TCP ring
      pointers, VIC/CIA registers (REG_MASK drops two self-changing bits); a P-256 KAT
      passes afterwards (comb: the comb path).
  [K] P-256 anchor (github, Sectigo E36): verdict from the resident verifier,
      the slot never written; the same with one signature bit flipped.
  [E] the anchor extent (a fourth file record at $A000, hashed before phase A): wrong
      bytes / poisoned RAM / short / missing / unreadable refuse (never fall back,
      phase A never runs); a module that wipes $A000-$A1FF still gives CHAIN OK
      <name> for YE2, YE1 and (constructed) YE3.
  [N] unknown issuer; no file; short file; ring image one bit off; P-256
      pristine one bit off (onchip); P-384 image one bit off; read error mid
      image; clock unreadable (dates skipped): the documented verdict, the
      latch, the slot, the closed file, and the NEXT ecdsa_verify (a planted trap
      at the slot's entry runs only when the latch says P256). Also the busy border,
      read WHILE the verify runs (stand-in verifiers, both arms) and the prior colour
      back afterwards.
  [R] the restore: a restore that cannot verify leaves the latch EMPTY (onchip:
      the file's pristine bytes corrupted on the restore read; comb: the REU
      stash corrupted); the gate then restores from a good file, or prints
      VERIFIER FILE NEEDED with no dial; a second complete check in the same
      boot gives the same result.

Usage:  python3 tools/test_p384_driver.py [--product onchip|comb|both] [--only A,N,E,S,G,P,K,F]
Env:    C64_SKIP_BUILD=1 reuses build/ (one product); P384_TEST_BUILD_DIR points
        at another build dir (mutant runs); P384_DRIVER_NO_FULL=1 skips [F]
        and all of [K] (every [K] check needs a real verify; parsed like the repo's other
        skip flags: empty/0/no/false/off = not set); C64_INIT_WAIT (comb boots precompute).
        P384_DRIVER_F_ITERS=n (integer >= 1, default 4) runs only the first n [F] leaves;
        below 4 the run is PARTIAL (named in the output and in the final verdict, exit
        still 0 if nothing failed); 0, negative or non-numeric exits 2 before VICE starts.
        The suite builds with P384_BUILD_DATE=BUILD_DATE (below); a reused build with another
        ring build date exits 2.
"""
import hashlib
import json
import os
import re
import pathlib
import subprocess
import sys
import tempfile

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import _pq_testlib as _pq  # noqa: E402
from _pq_testlib import Session, Tally  # noqa: E402
from _skip_policy import verdict, cannot_run, _print_block  # noqa: E402
import test_p384_module as tm  # noqa: E402
import test_ecdsa_kat_oracle as kat  # noqa: E402
import p384_ring_model as M  # noqa: E402
import p384_verifiers as PV  # noqa: E402
from c64_test_harness import jsr  # noqa: E402

ROOT = tm.PROJECT_ROOT
BUILD = os.environ.get("P384_TEST_BUILD_DIR") or os.path.join(ROOT, "build")
PRG = os.path.join(BUILD, "c64-https.prg")
MODDIR = os.path.join(BUILD, "p384")
FIX = os.path.join(ROOT, "tools", "p384_ring", "fixtures")
STUBDIR = os.path.join(ROOT, "tools", "p384_driver_test")
_pq.LABELS = pathlib.Path(os.path.join(BUILD, "labels.txt"))
tm.LABELS_PATH = os.path.join(BUILD, "labels.txt")
PRODUCTS = tm.PRODUCTS
VERSION = "0.8.0"

P256, EMPTY, P384L = 0xA5, 0x00, 0x5A
BORDER_PRIOR = 0x02     # must equal none of $D021 (KERNAL $06), the busy colour $0B, the boot default $0E: a
                        # driver that saves/restores from bg_color or hardcodes either colour must not pass
BUSY_COLOUR = 0x0B
PV_NONE, PV_OK, PV_FAIL, PV_NC = 0, 1, 2, 3
STUB_WANT_MAX = 64            # st_want: .res 64 (tools/p384_driver_test/*.s)
STUB_ADDR = 0xAF4A
STATE = 0x0340
REUX = 0x03D0                   # the REU helper's code
MARK = 0x03EE
# The suites' two dates, fixed together so no verdict depends on the day of the run or on HEAD's date (the
# ring's default build date). The ring reads a clock earlier than its build date as unset (CLOCK NOT SET), so
# BUILD_DATE is at most CLOCK_OK, and the fixtures are judged against these two dates only, never the wall
# clock. Re-captured fixtures must all be valid on CLOCK_OK.
BUILD_DATE = "20260101"
CLOCK_OK = b"2026/12/09 12:00:00"
FILE_REU_BANK = 6
SCRATCH = 0x4200                # cert_buf: dead while only the driver runs

NEEDED = ["p384_chain_check", "p384_verdict", "p384_reason", "p384_anchor", "p384_clockf",
          "p384_slot_restore", "p384_gate", "p384_stash_len", "p384_verifier_slot", "p384_vf_table",
          "p384_vf_entry", "p384_vf_slot", "p384_vf_name", "dos_open", "dos_close", "dos_seek",
          "dos_read", "dos_gettime", "dos_len", "dos_cnt", "cert_pin_status", "tp_got",
          "ecdsa_verify_256", "ecdsa_verify", "do_https_get", "sqtab_lo", "net_tcp_connect",
          "tls_reached_connected", "cert_pin_check", "cert_pin_hs_keys", "zp_ptr", "cert_data_ptr",
          "cert_data_len_lo", "cert_data_len_hi", "tls_hostname", "tls_hostname_len", "tp_mode",
          "tp_ovr_armed", "tp_override", "ts_rec", "ecdsa_curve_id", "trust_state_init"]


def sha(b):
    return hashlib.sha256(b).digest()


def leaf(host):
    return M.pem_to_der(os.path.join(FIX, f"leaf-{host}.pem"))


def unpinned_leaf():
    """A real YE1 leaf (letsencrypt.org) renamed to an issuer no anchor carries (YE4): NOT CHECKED 42."""
    d = leaf("letsencrypt.org")
    iss = M.cert_parts(d)["fields"]["issuer"]
    i = d.index(iss) + iss.index(b"YE1")
    return d[:i] + b"YE4" + d[i + 3:]


def renamed(der, old, new):
    """The leaf with the issuer's CN `old` replaced by `new` (same length): selects another anchor."""
    iss = M.cert_parts(der)["fields"]["issuer"]
    i = der.index(iss) + iss.index(old)
    return der[:i] + new + der[i + len(old):]


def flip_sig_bit(der):
    """One bit of the signature's last byte: still valid DER, wrong signature."""
    b = bytearray(der)
    b[-1] ^= 0x01
    return bytes(b)


def tp_of(entry):
    return M.tp_model(entry) or bytes(32)


F_ITERS_ALL = 4
F_ITERS = F_ITERS_ALL        # [F]: only the first N leaves (mutant runs use 1); set by main() via parse_f_iters()
PARTIAL = []                 # what this run did not cover; main() prints it in the verdict
_ENV_FALSE = frozenset({"", "0", "no", "false", "off"})   # same spellings as tools/uci/_reu_preflight.env_flag_enabled


def env_on(name):
    return os.environ.get(name, "").strip().lower() not in _ENV_FALSE


def parse_f_iters():
    """P384_DRIVER_F_ITERS as an int in 1..4, or a SystemExit(2) naming the value."""
    raw = os.environ.get("P384_DRIVER_F_ITERS")
    if raw is None or raw.strip() == "":
        return F_ITERS_ALL
    try:
        n = int(raw.strip())
    except ValueError:
        n = 0
    if n < 1:
        print(f"P384_DRIVER_F_ITERS={raw!r}: not an integer >= 1; refusing to run with fewer than one [F] leaf")
        sys.exit(2)
    return min(n, F_ITERS_ALL)

FAST_TIMEOUT = float(os.environ.get("P384_FAST_TIMEOUT", "900"))


class Abort(Exception):
    """The VICE session is no longer usable (a call never returned): end this product's run."""


class Rig:
    def __init__(self, s, T, prod):
        self.s, self.T, self.prod = s, T, prod
        self.L = s.L
        self.info = json.load(open(os.path.join(MODDIR, "p384-module.json")))
        self.slot = (self.info["slot"]["start"], self.info["slot"]["size"])
        im = self.info["images"]
        self.pristine = open(os.path.join(MODDIR, im["p256_pristine"]["file"]), "rb").read()
        self.fname = f"VERIFIERS-{'COMB' if prod == 'comb' else 'ONCHIP'}-{VERSION}.BIN"
        self.file = open(os.path.join(MODDIR, self.fname), "rb").read()
        self.table = self.rd(self.L("p384_vf_table"), 144)         # the PRG's own table
        self.entry = self.rd(self.L("p384_vf_entry"), 4)
        self.recs = [self._rec(i) for i in range(4)]       # ring, p256, p384, anchor extent
        self.info_slot_ok = self.rd(self.L("p384_vf_slot"), 4) == bytes(
            [self.slot[0] & 255, self.slot[0] >> 8, self.slot[1] & 255, self.slot[1] >> 8])
        self.fake = None
        self.setup_reu_helper()
        self.setup_stub()

    # ---- raw access ----
    def rd(self, a, n):
        return self.s.rd(a, n)

    def wr(self, a, d):
        self.s.wr(a, d)

    def _rec(self, i):
        r = self.table[i * 36:(i + 1) * 36]
        return dict(off=r[0] | r[1] << 8, len=r[2] | r[3] << 8, h=bytes(r[4:]))

    # ---- the REU helper (page 3): one DMA between RAM and REU ----
    def setup_reu_helper(self):
        pass

    def reu(self, direction, c64, reu_addr, n):
        """direction: 0x90 stash (RAM->REU), 0x91 fetch (REU->RAM); reu_addr 24 bit."""
        code = bytearray()
        for reg, v in ((0xDF02, c64 & 255), (0xDF03, c64 >> 8), (0xDF04, reu_addr & 255),
                       (0xDF05, (reu_addr >> 8) & 255), (0xDF06, reu_addr >> 16),
                       (0xDF07, n & 255), (0xDF08, n >> 8), (0xDF0A, 0)):
            code += bytes([0xA9, v, 0x8D, reg & 255, reg >> 8])
        code += bytes([0xA9, direction, 0x8D, 0x01, 0xDF, 0x60])
        assert REUX + len(code) <= 0x0400
        self.wr(REUX, bytes(code))
        jsr(self.s.tr, REUX, timeout=30.0)

    def reu_put(self, reu_addr, data):
        for i in range(0, len(data), 2048):
            part = data[i:i + 2048]
            tm.wr(self.s.tr, SCRATCH, part)
            self.reu(0x90, SCRATCH, reu_addr + i, len(part))

    def reu_get(self, reu_addr, n):
        out = bytearray()
        for i in range(0, n, 2048):
            m = min(2048, n - i)
            self.reu(0x91, SCRATCH, reu_addr + i, m)
            out += tm.rd(self.s.tr, SCRATCH, m)
        return bytes(out)

    # ---- the DOS stand-in ----
    def setup_stub(self):
        d = tempfile.mkdtemp(prefix="p384stub-")
        open(os.path.join(d, "dosstub_syms.inc"), "w").write(
            "dos_len = $%04X\ndos_cnt = $%04X\n" % (self.L("dos_len"), self.L("dos_cnt")))
        subprocess.run(["ca65", "-I", d, os.path.join(STUBDIR, "dosstub.s"), "-o", os.path.join(d, "s.o")],
                       check=True)
        subprocess.run(["ld65", "-C", os.path.join(STUBDIR, "dosstub.cfg"), os.path.join(d, "s.o"),
                        "-o", os.path.join(d, "s.bin"), "-Ln", os.path.join(d, "s.lbl")], check=True, cwd=d)
        code = open(os.path.join(d, "s.bin"), "rb").read()
        lab = {}
        for ln in open(os.path.join(d, "s.lbl")):
            p = ln.split()
            if len(p) == 3 and p[0] == "al":
                lab[p[2].lstrip(".")] = int(p[1], 16)
        assert STUB_ADDR + len(code) <= 0xB100 and STUB_ADDR >= 0xAF4A, "stub does not fit the dead hole"
        self.stub_len = len(code)
        self.st = {k: v for k, v in lab.items() if k.startswith("st_")}
        self.wr(STUB_ADDR, code)
        self.install_namecheck(d, lab)
        for real, mine in (("dos_open", "s_open"), ("dos_close", "s_close"), ("dos_seek", "s_seek"),
                           ("dos_read", "s_read"), ("dos_gettime", "s_time")):
            a = lab[mine]
            self.wr(self.L(real), bytes([0x4C, a & 255, a >> 8]))

    def want_path(self):
        """The ONE name the stand-in serves the verifier file for: the store folder the build gives
        TRUSTED-HOSTS.A/.B (build/https_host.inc, the string the store compiles) + '/' + the file name.
        Any other name is 'not found', as on the device (a bare name is looked up in the current dir)."""
        sd = re.search(r'TRUST_STORE_DIR_STR "([^"]*)"', open(os.path.join(BUILD, "https_host.inc")).read()).group(1)
        return (sd + "/" + self.fname).encode() + b"\x00"

    def install_namecheck(self, d, lab):
        """The stub's name check (CODE3: $0200, the BASIC input buffer) and the expected full path."""
        self.wr(0x0200, open(os.path.join(d, "s3.bin"), "rb").read())
        w = self.want_path()
        # Two different limits. The PRODUCT allows a name under 256 B (uci_dos.s dos_open) and checks it
        # at build time (tools/p384_verifiers.py check_name, NAME_LIMIT). This STUB holds the expected
        # path in the BASIC input buffer, 64 B (.res 64 in dosstub.s / policystub.s; the dead hole is
        # full), so a longer TRUST_STORE_DIR cannot be checked by it: say so by name, never silently.
        assert len(w) <= PV.NAME_LIMIT + 1, f"path {len(w)} B exceeds the product's own limit: {w!r}"
        assert len(w) <= STUB_WANT_MAX, (f"path {len(w) - 1} chars (TRUST_STORE_DIR + file name) is allowed by the "
                                         f"product but longer than this test stub's {STUB_WANT_MAX} B buffer: {w!r}")
        self.wr(lab["st_want"], w)

    def sget(self, name, n=1):
        v = self.rd(self.st[name], n)
        return v[0] if n == 1 else int.from_bytes(v, "little")

    def sset(self, name, val, n=1):
        self.wr(self.st[name], int(val).to_bytes(n, "little"))

    # ---- the file, in REU bank 6 ----
    def serve(self, blob):
        self.reu_put(FILE_REU_BANK << 16, blob)
        self.sset("st_flen", len(blob), 2)

    def use_file(self, blob=None):
        self.cur_file = bytes(self.file if blob is None else blob)
        self.serve(self.cur_file)

    # ---- patch the table for a fake P-384 module ----
    def fake_module(self, accept, poison=False, probe=False):
        """File = ring + extent [+ p256] + a 16-byte module; table + entry patched in RAM.
        poison: the module first fills $A000-$A1FF (the anchor extent's window, which the real
        module's own BSS also uses) with $EE, as a worst case of 'the extent is gone after phase A'."""
        # clc/sec + rts, then padding that is never executed (a flipped pad byte
        # must change the hash without changing what the module does)
        if poison:
            # ldx #0 / lda #$EE / L: sta $A000,x / sta $A100,x / inx / bne L / clc|sec / rts / nop
            img = bytes([0xA2, 0, 0xA9, 0xEE, 0x9D, 0, 0xA0, 0x9D, 0, 0xA1, 0xE8, 0xD0, 0xF7,
                         0x18 if accept else 0x38, 0x60, 0xEA])
            assert len(img) == 16
        elif probe:
            # lda $D020 / sta MARK / clc|sec / rts: the border as the verify runs, left in MARK
            img = bytes([0xAD, 0x20, 0xD0, 0x8D, MARK & 255, MARK >> 8,
                         0x18 if accept else 0x38, 0x60]) + b"\xEA" * 8
            assert len(img) == 16
        else:
            img = (bytes([0x18, 0x60]) if accept else bytes([0x38, 0x60])) + b"\xEA" * 14
        r = self.recs
        blob = self.file[:r[2]["off"]] + img
        t = bytearray(self.table)
        o = 72
        t[o + 2:o + 4] = len(img).to_bytes(2, "little")
        t[o + 4:o + 36] = sha(img)
        self.wr(self.L("p384_vf_table"), bytes(t))
        e = bytearray(self.entry)
        e[2:4] = self.slot[0].to_bytes(2, "little")
        self.wr(self.L("p384_vf_entry"), bytes(e))
        self.fake = img
        return blob

    def real_module(self):
        self.wr(self.L("p384_vf_table"), self.table)
        self.wr(self.L("p384_vf_entry"), self.entry)
        self.fake = None

    # ---- one case ----
    def reset(self, host_leaf, status=2, clk=CLOCK_OK, clk_mode=0, connected=1, name_ok=1):
        """connected = tls_reached_connected, name_ok = p384_name_ok (CHANGED's name verdict):
        the defaults are 'this dial completed and the name matched'."""
        s = self.s
        self.real_module()
        self.wr(self.slot[0], self.pristine)
        self.wr(self.L("p384_verifier_slot"), [P256])
        for n in ("st_open", "st_nopen", "st_nclose", "st_fail_open", "st_fail_seek", "st_fail_read", "st_flip_read",
                  "st_seeks", "st_reads", "st_slot_wr", "st_clk_mode", "st_badport"):
            self.sset(n, 0)
        self.sset("st_clk_mode", clk_mode)
        self.wr(self.st["st_clock"], clk)
        self.wr(self.st["st_slot_lo"], [0, self.slot[0] >> 8])
        end = self.slot[0] + self.slot[1]
        self.wr(self.st["st_slot_hi"], [0, (end + 255) >> 8])
        if self.prod == "comb":
            self.wr(self.L("p384_need_pre"), [0])
        self.use_file()
        s.wr(self.L("cert_pin_status"), [status])
        s.wr(self.L("tls_reached_connected"), [connected])
        if self.has("p384_name_ok"):
            s.wr(self.L("p384_name_ok"), [name_ok])
        self.stage(host_leaf)
        self.wr(0x0400, b"\x20" * 1000)
        self.wr(0xD020, [BORDER_PRIOR])   # a prior border that is not the busy colour ($0B); before any snapshot
        self.wr(self.L("p384_verdict"), [0x77, 0x77, 0x77, 0x77])

    def has(self, name):
        return name in self.s.labels

    def stage(self, der):
        n = len(der)
        self.s.ram_wr(0xD000, der + bytes((-n) % 256))
        self.wr(self.L("p384_stash_len"), [n & 255, n >> 8])
        self.wr(self.L("tp_got"), tp_of(der))

    def run(self, timeout=None):
        """One p384_chain_check. Fast cases get FAST_TIMEOUT (the real-verify cases pass their
        own): a call that does not return is a named failure, never an hours-long hang."""
        timeout = FAST_TIMEOUT if timeout is None else timeout
        try:
            a, p, port = self.s.call_port("p384_chain_check", 0, timeout=timeout)
        except Exception as e:                       # noqa: BLE001 - any harness timeout/transport error
            self.T.check(False, f"WATCHDOG: p384_chain_check returned within {timeout:.0f} s ({type(e).__name__})",
                         "a $01 left at $34 after phase A, or a lost return, hangs here")
            raise Abort()
        if self.has("p384_print_verdict"):
            self.s.call("p384_print_verdict", timeout=60.0)       # the policy's outcome line (trust_post calls it)
        v = self.rd(self.L("p384_verdict"), 4)
        return dict(verdict=v[0], reason=v[1], anchor=v[2], clockf=v[3], P=p, port=port,
                    screen=screen(self.s), border=self.rd(0xD020, 1)[0] & 15)

    def slot_ok(self):
        return sha(self.rd(self.slot[0], self.slot[1])) == sha(self.pristine)

    def latch(self):
        return self.rd(self.L("p384_verifier_slot"), 1)[0]

    def trap_check(self, expect_enter):
        """Plant a trap at the slot's entry; ecdsa_verify must enter it exactly when the latch is P256."""
        s = self.s
        v = kat.KAT_VECTORS[0]
        kat.setup_ecdsa_verify(s.tr, s.labels, v["hash"], v["r"], v["s"], v["qx"], v["qy"])
        s.wr(MARK, [0])
        s.wr(self.L("ecdsa_verify_256"), bytes([0xEE, MARK & 255, MARK >> 8, 0x18, 0x60]))
        a, p = s.call("ecdsa_verify", timeout=120.0)
        entered = s.rd(MARK, 1)[0]
        return (entered == 1 and p & 1 == 0) if expect_enter else (entered == 0 and p & 1 == 1)


def quiet(T, r, tag):
    """A path refused before any signature work prints no CHECKING line and leaves the border alone."""
    T.check("CHECKING" not in r["screen"], f"{tag}: no CHECKING line")
    T.check(r["border"] == BORDER_PRIOR, f"{tag}: the border is untouched", f"${r['border']:X}")


def screen(s):
    raw = s.rd(0x0400, 1000)
    out = []
    for c in raw:
        c &= 0x7F
        out.append(chr(c + 64) if 1 <= c <= 26 else chr(c) if 32 <= c < 64 else " ")
    t = "".join(out)
    return "\n".join(t[i:i + 40] for i in range(0, 1000, 40))


def check_after(R, T, tag, verdict_exp, reason_exp, *, latch_exp=P256, slot_clean=True, files_closed=True,
                res=None, expect_slot_wr=None, trap=True):
    """The common post-conditions of one case."""
    res = res or {}
    T.check(res.get("verdict") == verdict_exp,
            f"{tag}: verdict {['none', 'CHAIN OK', 'CHAIN FAIL', 'NOT CHECKED'][verdict_exp]}",
            f"got {res.get('verdict')}/{res.get('reason', 0):02X}")
    if reason_exp is not None:
        T.check(res.get("reason") == reason_exp, f"{tag}: reason ${reason_exp:02X}", f"${res.get('reason', 0):02X}")
    T.check(R.latch() == latch_exp, f"{tag}: latch ${latch_exp:02X}", f"${R.latch():02X}")
    if slot_clean:
        T.check(R.slot_ok(), f"{tag}: slot bytes hash to the pristine P-256 image")
    if files_closed:
        T.check(R.sget("st_open") == 0, f"{tag}: the file is closed")
        T.check(R.sget("st_nclose") == R.sget("st_nopen") - (1 if R.sget("st_fail_open") else 0),
                f"{tag}: every successful open was closed", f"{R.sget('st_nopen')} opens / {R.sget('st_nclose')} closes")
    if expect_slot_wr is not None:
        T.check(R.sget("st_slot_wr") == expect_slot_wr,
                f"{tag}: reads into the slot = {expect_slot_wr}", str(R.sget("st_slot_wr")))
    if res.get("port") is not None:
        T.check(R.sget("st_badport") == 0, f"{tag}: every DOS call ran under $01 = $36",
                f"a DOS entry saw $01 = ${R.sget('st_badport'):02X} (phase A did not restore $01)")
        T.check(res["port"] == 0x36 and not (res["P"] & 4) and not (res["P"] & 8),
                f"{tag}: $01, I and D as entered", f"$01=${res['port']:02X} P=${res['P']:02X}")
    if trap:
        ok = R.trap_check(latch_exp == P256)
        T.check(ok, f"{tag}: the next ecdsa_verify " + ("enters the slot" if latch_exp == P256 else "refuses (slot not entered)"))
        R.wr(R.slot[0], R.pristine)         # the trap overwrote the entry; the case is over


# =============================================================================
def onchip_reads(R):
    """DOS reads of a complete onchip P-384 check: ring + extent + the pristine image streamed in
    512 B parts (src/p384_driver.s PART; its length is the P-256 record) + module + restore."""
    return 2 + (R.recs[1]["len"] + 511) // 512 + 2


def boot_checks(R, T):
    print(f"\n[A] boot state ({R.prod})")
    T.check(R.info_slot_ok, "p384_vf_slot in the PRG names the linked slot")
    T.check(R.latch() == P256, "latch P256 after boot")
    T.check(R.slot[0] > 0 and R.slot[1] > 0, f"slot ${R.slot[0]:04X}+{R.slot[1]}")
    if R.prod == "comb":
        T.check(R.rd(R.L("p384_stashed"), 1)[0] == 1, "comb: p384_stashed = 1 after boot")
        T.check(R.rd(R.L("p384_need_pre"), 1)[0] == 0, "comb: precompute was not skipped")
        st = R.reu_get(0x02B000, R.slot[1])
        T.check(st == R.pristine, "comb: REU bank 2 $B000 holds exactly the PRG's pristine slot bytes",
                f"{sum(a != b for a, b in zip(st, R.pristine))} bytes differ")
        T.check(sha(R.pristine) == R.recs[1]["h"] and R.recs[1]["len"] == R.slot[1] and R.recs[1]["off"] == 0,
                "comb: the table's P-256 record is (0, slot size, SHA-256 of the pristine slot)")
    else:
        # (the slot's bytes after boot are deliberately not asserted onchip: boot never ran P-256 there)
        T.check(sha(R.file[R.recs[1]["off"]:R.recs[1]["off"] + R.recs[1]["len"]]) == R.recs[1]["h"],
                "onchip: the file's P-256 record hashes to the table's")
        T.check(R.file[R.recs[1]["off"]:R.recs[1]["off"] + R.recs[1]["len"]] == R.pristine,
                "onchip: the file's pristine image is the PRG's slot bytes")
    ring = R.file[R.recs[0]["off"]:R.recs[0]["off"] + R.recs[0]["len"]]
    T.check(sha(ring) == R.recs[0]["h"], "the file's ring image hashes to the table's")


def case_fast(R, T):
    """[N]: every refusal path, fast."""
    print(f"\n[N] refusals and degraded paths ({R.prod})")
    wiki = leaf("en.wikipedia.org")

    # unknown issuer
    R.reset(unpinned_leaf())
    r = R.run()
    check_after(R, T, "unknown issuer", PV_NC, 0x42, res=r, expect_slot_wr=0)
    T.check("CHAIN" not in r["screen"], "unknown issuer: no CHAIN line (the policy asks instead)")
    quiet(T, r, "unknown issuer")

    # no stash
    R.reset(wiki)
    R.wr(R.L("p384_stash_len"), [0, 0])
    r = R.run()
    check_after(R, T, "no stash", PV_NC, 0x41, res=r, expect_slot_wr=0)
    T.check(R.sget("st_nopen") == 0, "no stash: the file was never opened")

    # status not FIRST/ACCEPT/CHANGED: nothing runs, nothing printed
    R.reset(wiki, status=1)
    r = R.run()
    T.check(r["verdict"] == PV_NONE, "cert_pin_status MATCH: the check does not run (verdict stays 0)")
    T.check(R.sget("st_nopen") == 0 and "NOT CHECKED" not in r["screen"] and "CHAIN" not in r["screen"],
            "cert_pin_status MATCH: no file access, nothing printed")
    R.reset(unpinned_leaf(), status=3)
    r = R.run()
    T.check(r["verdict"] == PV_NONE and R.sget("st_nopen") == 0, "cert_pin_status ACCEPT: the check does not run (the accept was checked when offered)")
    R.reset(unpinned_leaf(), status=0x80)
    r = R.run()
    T.check(r["verdict"] == PV_NC and r["reason"] == 0x42, "cert_pin_status CHANGED: the check runs")

    # no file
    R.reset(wiki)
    R.sset("st_fail_open", 1)
    r = R.run()
    check_after(R, T, "no file", PV_NC, 0x60, res=r, expect_slot_wr=0)
    T.check("CHAIN" not in r["screen"], "no file: no CHAIN line (the policy asks instead)")
    quiet(T, r, "no file")

    # a P-256 anchor whose slot is not the verifier: refused (PR_SLOT) before any verify
    R.reset(leaf("github.com"))
    R.wr(R.L("p384_verifier_slot"), [EMPTY])
    r = R.run()
    check_after(R, T, "P-256 anchor, slot latch EMPTY", PV_NC, 0x65, res=r, expect_slot_wr=0, latch_exp=EMPTY, trap=False)
    quiet(T, r, "P-256 anchor, slot latch EMPTY")
    R.wr(R.L("p384_verifier_slot"), [P256])

    # short file: the ring image comes back short
    R.reset(wiki)
    R.serve(R.file[:R.recs[0]["len"] - 40])
    r = R.run()
    check_after(R, T, "short file (ring image cut)", PV_NC, 0x61, res=r, expect_slot_wr=0)

    # short file: the P-384 image missing (onchip: pristine ok, module cut) -> restore must still run
    R.reset(wiki)
    R.serve(R.file[:R.recs[2]["off"] + 100])
    r = R.run()
    check_after(R, T, "short file (P-384 image cut)", PV_NC, 0x61, res=r)

    # ring image one bit off: never run
    R.reset(wiki)
    bad = bytearray(R.file)
    bad[R.recs[0]["off"] + 700] ^= 0x10
    R.serve(bytes(bad))
    R.wr(0xCFB0, b"\x77" * 6)
    r = R.run()
    check_after(R, T, "ring image one bit off", PV_NC, 0x62, res=r, expect_slot_wr=0)
    T.check(R.rd(0xCFB0, 6) == b"\x77" * 6, "ring image one bit off: the ring never ran (its verdict bytes untouched)")

    if R.prod == "onchip":
        R.reset(wiki)
        bad = bytearray(R.file)
        bad[R.recs[1]["off"] + 1000] ^= 0x01
        R.serve(bytes(bad))
        r = R.run()
        check_after(R, T, "P-256 pristine one bit off", PV_NC, 0x63, res=r, expect_slot_wr=0)

    # P-384 image one bit off: restore, module never ran
    R.reset(wiki)
    blob = R.fake_module(True)
    bad = bytearray(blob)
    bad[R.recs[2]["off"] + 8] ^= 0x01             # a pad byte of the fake
    R.serve(bytes(bad))
    r = R.run()
    check_after(R, T, "P-384 image one bit off", PV_NC, 0x64, res=r, expect_slot_wr=1 + (R.prod == "onchip"))

    # read error mid-image (the P-384 image read: onchip the last but one of onchip_reads, comb read #3)
    R.reset(wiki)
    blob = R.fake_module(True)
    R.serve(blob)
    R.sset("st_fail_read", onchip_reads(R) - 1 if R.prod == "onchip" else 3)
    r = R.run()
    check_after(R, T, "read error mid-image (P-384 read)", PV_NC, 0x61, res=r, expect_slot_wr=1 + (R.prod == "onchip"))

    # clock unreadable / short: dates skipped, verdict otherwise unaffected
    for mode, nm in ((1, "fails"), (2, "short reply")):
        R.reset(wiki, clk_mode=mode)
        R.fake_module(True)
        R.serve(R.file[:R.recs[2]["off"]] + R.fake)
        r = R.run()
        check_after(R, T, f"clock {nm}", PV_OK, 0, res=r)
        T.check(r["clockf"] == 1 and "CLOCK NOT SET" in r["screen"], f"clock {nm}: CLOCK NOT SET shown, dates skipped")

    # an expired leaf (dates) must stop before any swap
    R.reset(wiki, clk=b"2027/06/01 12:00:00")
    r = R.run()
    check_after(R, T, "expired leaf", PV_FAIL, 9, res=r, expect_slot_wr=0)
    T.check("CHAIN FAIL" in r["screen"], "expired leaf: the screen says CHAIN FAIL")
    quiet(T, r, "expired leaf")
    case_border(R, T)


def case_border(R, T):
    """The busy border, observed WHILE the verify runs (fast: the verifiers are stand-ins), for
    both arms, and the prior colour back after it. The prior colour equals none of $D021, the busy
    colour or the boot default, so a save/restore from bg_color or a hardcoded colour fails."""
    print(f"\n[N] busy border during the verify ({R.prod})")
    T.check(R.rd(0xD021, 1)[0] & 15 not in (BORDER_PRIOR, BUSY_COLOUR, 0x0E),
            "the prior border colour differs from $D021, the busy colour and the boot default",
            f"$D021=${R.rd(0xD021, 1)[0]:02X}")
    wiki = leaf("en.wikipedia.org")
    gh = leaf("github.com")
    for accept in (True, False):
        tag = "P-384 arm, stand-in module " + ("accepts" if accept else "rejects")
        R.reset(wiki)
        R.wr(MARK, [0])
        R.serve(R.fake_module(accept, probe=True))
        r = R.run()
        T.check(R.rd(MARK, 1)[0] & 15 == BUSY_COLOUR, f"{tag}: the border is the busy colour while the verify runs",
                f"${R.rd(MARK, 1)[0] & 15:X}")
        T.check(r["border"] == BORDER_PRIOR, f"{tag}: the prior border is back afterwards", f"${r['border']:X}")
        T.check(r["verdict"] == (PV_OK if accept else PV_FAIL), f"{tag}: verdict")
    # P-256 arm: the resident ecdsa_verify is replaced by lda $D020 / sta MARK / clc|sec / rts (restored after)
    orig = R.rd(R.L("ecdsa_verify"), 8)
    try:
        for accept in (True, False):
            tag = "P-256 arm, stand-in verify " + ("accepts" if accept else "rejects")
            R.reset(gh)
            R.wr(MARK, [0])
            R.wr(R.L("ecdsa_verify"), bytes([0xAD, 0x20, 0xD0, 0x8D, MARK & 255, MARK >> 8, 0x18 if accept else 0x38, 0x60]))
            r = R.run()
            T.check(R.rd(MARK, 1)[0] & 15 == BUSY_COLOUR, f"{tag}: the border is the busy colour while the verify runs",
                    f"${R.rd(MARK, 1)[0] & 15:X}")
            T.check(r["border"] == BORDER_PRIOR, f"{tag}: the prior border is back afterwards", f"${r['border']:X}")
            T.check(r["verdict"] == (PV_OK if accept else PV_FAIL), f"{tag}: verdict")
    except BaseException:
        try:
            R.wr(R.L("ecdsa_verify"), orig)
        except Exception as e:                       # noqa: BLE001 - the session is gone; keep the original failure
            print(f"  (restoring ecdsa_verify after the failure also failed: {type(e).__name__}: {e})")
        raise
    else:
        R.wr(R.L("ecdsa_verify"), orig)


def case_extent(R, T):
    """[E]: the anchor extent (a fourth file record, loaded at $A000 = tls_rec_buf and hashed in
    place BEFORE phase A reads a byte of it): every way it can be wrong refuses, and nothing after
    phase A needs its bytes."""
    print(f"\n[E] anchor extent ({R.prod})")
    wiki = leaf("en.wikipedia.org")                       # issuer YE2: anchor 0, whose data is IN the extent
    ye1 = leaf("en.wikipedia.org-ye1")
    ring, ext = R.recs[0], R.recs[3]
    ring_json = json.load(open(os.path.join(MODDIR, "p384-ring.json")))["images"]["prod"]["extent"]
    T.check(ext["off"] == ring["off"] + ring["len"] and ext["len"] == ring_json["length"] > 0,
            "the table's extent record is the file's bytes right behind the ring image", f"{ext}")
    T.check(sha(R.file[ext["off"]:ext["off"] + ext["len"]]) == ext["h"], "the extent record hashes to the file's extent")
    trb = R.L("tls_rec_buf")
    T.check(ring_json["load"] == trb and ext["len"] <= R.L("tls_rec_buf_end") - trb,
            "the ring link's own extent address (RING_EXTDATA in its map) is the PRG's tls_rec_buf, and the extent fits it",
            f"ring ${ring_json['load']:04X}, PRG ${trb:04X}")

    def refused(tag, blob, want_reason, *, nreads=None, setup=None):
        R.reset(wiki)
        R.serve(blob)
        if setup:
            setup()
        R.wr(0xCFB0, b"\x77" * 6)
        r = R.run()
        check_after(R, T, tag, PV_NC, want_reason, res=r, expect_slot_wr=0)
        T.check(R.rd(0xCFB0, 6) == b"\x77" * 6, f"{tag}: phase A never ran (its verdict bytes untouched)")
        T.check("CHAIN OK" not in r["screen"], f"{tag}: no CHAIN OK")
        return r

    # wrong bytes: first, middle, last byte of the extent
    for where in (0, ext["len"] // 2, ext["len"] - 1):
        bad = bytearray(R.file)
        bad[ext["off"] + where] ^= 0x01
        refused(f"extent byte {where} one bit off", bytes(bad), 0x68)
    # RAM poisoned right after the load, before the hash (the stub flips a byte of the 2nd read)
    refused("extent poisoned in RAM after the read", R.file, 0x68, setup=lambda: R.sset("st_flip_read", 2))
    # short, missing, unreadable
    refused("extent short (file cut inside it)", R.file[:ext["off"] + ext["len"] - 100], 0x61)
    refused("extent missing (file ends after the ring)", R.file[:ext["off"]], 0x61)
    refused("extent read fails", R.file, 0x61, setup=lambda: R.sset("st_fail_read", 2))
    refused("extent seek fails", R.file, 0x61, setup=lambda: R.sset("st_fail_seek", 2))
    # a wrong ring image never reaches the extent
    bad = bytearray(R.file)
    bad[ring["off"] + 700] ^= 0x10
    R.reset(wiki)
    R.serve(bytes(bad))
    r = R.run()
    check_after(R, T, "ring one bit off (extent untouched)", PV_NC, 0x62, res=r, expect_slot_wr=0)
    T.check(R.sget("st_reads") == 1, "ring one bit off: the extent was never read", str(R.sget("st_reads")))

    # nothing after phase A needs the extent: the fake module wipes $A000-$A1FF first
    for tag, der, idx, name in (("YE2", wiki, 0, "LETSENCRYPT YE2"),
                                ("YE1", ye1, 2, "LETSENCRYPT YE1"),
                                ("YE3 (constructed: issuer renamed)", renamed(ye1, b"YE1", b"YE3"), 3, "LETSENCRYPT YE3")):
        R.reset(der)
        R.serve(R.fake_module(True, poison=True))
        r = R.run()
        check_after(R, T, f"{tag} leaf, extent wiped by the module", PV_OK, 0, res=r, expect_slot_wr=1 + (R.prod == "onchip"))
        T.check(r["anchor"] == idx, f"{tag}: anchor index {idx}", str(r["anchor"]))
        T.check(f"CHAIN OK {name}" in r["screen"], f"{tag}: the screen says CHAIN OK {name} (the name is resident, not read from the extent)")
        T.check(R.rd(0xA000, 0x200) == b"\xEE" * 0x200, f"{tag}: the window really was wiped by the module (the test bites)")
    # the same names with a REJECTING (poisoning) module: a wiped extent never turns a refusal into OK
    R.reset(ye1)
    R.serve(R.fake_module(False, poison=True))
    r = R.run()
    check_after(R, T, "YE1 leaf, rejecting module", PV_FAIL, 0x70, res=r, expect_slot_wr=1 + (R.prod == "onchip"))
    # an unpinned issuer is still NOT CHECKED 42 (the extent holds no fourth name)
    R.reset(unpinned_leaf())
    r = R.run()
    check_after(R, T, "unpinned issuer YE4", PV_NC, 0x42, res=r, expect_slot_wr=0)


SPKI_PREFIX = bytes.fromhex("3059301306072a8648ce3d020106082a8648ce3d030107034200" + "04")
TP_M_STORE, TP_M_FIRST = 1, 2
ST_FIRST, ST_ACCEPT, ST_CHANGED = 2, 3, 0x80
PR_NAME = 0x66


def run_hook(R, der, host, mode, *, override=None, stale_name_ok=1):
    """The REAL trust hook (cert_pin_check, with the real x509_verify_hostname) on a real
    leaf, as x509_extract_pubkey's success exit calls it. mode = TP_M_FIRST, or TP_M_STORE with
    an empty store record (a mismatch: CHANGED), or with `override` = the armed hash (ACCEPT).
    p384_name_ok starts at `stale_name_ok`, standing for the previous connection's value."""
    s, L = R.s, R.L
    i = der.find(SPKI_PREFIX)
    assert i >= 0, "no P-256 SPKI in the leaf"
    cb = L("cert_buf")
    s.wr(cb, der)
    s.wr(L("cert_data_ptr"), [cb & 255, cb >> 8])
    s.wr(L("cert_data_len_lo"), [len(der) & 255])
    s.wr(L("cert_data_len_hi"), [len(der) >> 8])
    q = cb + i + 59                                   # the extractor's pointer: Qy
    s.wr(L("zp_ptr"), [q & 255, q >> 8])
    h = host.encode()
    s.wr(L("tls_hostname"), h + b"\x00")
    s.wr(L("tls_hostname_len"), [len(h)])
    s.wr(L("ecdsa_curve_id"), [0])
    s.wr(L("tp_mode"), [mode])
    s.wr(L("ts_rec") + 16, bytes(32))                 # TS_REC_SPKI: the store's pin: all zero
    s.wr(L("tp_ovr_armed"), [1 if override else 0])
    if override:
        s.wr(L("tp_override"), override)
    s.wr(L("cert_pin_status"), [0])
    if R.has("p384_name_ok"):
        s.wr(L("p384_name_ok"), [stale_name_ok])
    a, p = s.call("cert_pin_check", timeout=600.0)
    return dict(carry=p & 1, status=s.rd(L("cert_pin_status"), 1)[0],
                name_ok=s.rd(L("p384_name_ok"), 1)[0] if R.has("p384_name_ok") else None,
                got=s.rd(L("tp_got"), 32))


def case_gate(R, T):
    """[G]: the chain check runs only for a certificate whose name was checked and whose handshake
    completed: FIRST needs (an armed ACCEPT never re-runs it) tls_reached_connected; CHANGED (refused before CertificateVerify,
    and before the name check unless cert_pin.s records one) needs p384_name_ok."""
    print(f"\n[G] gates: name checked, handshake completed ({R.prod})")
    wiki = leaf("en.wikipedia.org")
    T.check(R.has("p384_name_ok"), "p384_name_ok exists (CHANGED's recorded name verdict)")

    def silent(r, tag):
        T.check(r["verdict"] == PV_NONE and r["reason"] == 0 and r["anchor"] == 0 and r["clockf"] == 0,
                f"{tag}: verdict/reason/anchor/clockf all cleared (nothing carried from before)",
                f"{r['verdict']}/{r['reason']:02X}/{r['anchor']}/{r['clockf']}")
        T.check(R.sget("st_nopen") == 0, f"{tag}: the verifier file was never opened")
        T.check("CHAIN" not in r["screen"] and "NOT CHECKED" not in r["screen"], f"{tag}: nothing printed")

    # --- the driver alone, state injected ---
    R.reset(wiki, status=ST_ACCEPT, connected=1)          # an armed accept is not re-checked
    R.serve(R.fake_module(True))
    silent(R.run(), "ACCEPT, handshake completed")
    for st, nm in ((ST_FIRST, "FIRST"),):
        R.reset(wiki, status=st, connected=0)
        R.serve(R.fake_module(True))            # a leaking gate then fails fast, not in a 75 min real verify
        R.wr(R.L("p384_verdict"), [0x77] * 4)
        silent(R.run(), f"{nm}, handshake not completed")
        R.reset(wiki, status=st, connected=1)
        R.serve(R.fake_module(True))
        r = R.run()
        T.check(r["verdict"] == PV_OK, f"{nm}, handshake completed: the check runs")
        R.reset(wiki, status=st, connected=0, name_ok=1)           # name_ok is CHANGED's: it must not open this gate
        R.serve(R.fake_module(True))
        silent(R.run(), f"{nm}, not completed, name_ok set")
    R.reset(wiki, status=ST_CHANGED, connected=0, name_ok=0)
    R.serve(R.fake_module(True))
    r = R.run()
    T.check(r["verdict"] == PV_NC and r["reason"] == PR_NAME and R.sget("st_nopen") == 0 and "CERTIFICATE NOT FOR THIS HOST" in r["screen"],
            "CHANGED, name did not match: NOT CHECKED 66 (CERTIFICATE NOT FOR THIS HOST), the file never opened", f"{r['verdict']}/{r['reason']:02X}")
    R.reset(wiki, status=ST_CHANGED, connected=0, name_ok=1)
    R.serve(R.fake_module(True))
    r = R.run()
    T.check(r["verdict"] == PV_OK,
            "CHANGED, name matched: the check runs although the handshake was refused (connected = 0)")
    R.reset(wiki, status=ST_CHANGED, connected=1, name_ok=0)       # connected must not open CHANGED's gate
    R.serve(R.fake_module(True))
    r = R.run()
    T.check(r["verdict"] == PV_NC and r["reason"] == PR_NAME, "CHANGED, name did not match, connected set: still NOT CHECKED 66")

    # --- the real hook, then the driver (a fake accepting module: fast) ---
    def hooked(host, mode, status_exp, carry_exp, name_exp, connected, override=None, stale=1):
        R.reset(wiki, status=0, connected=connected)
        R.serve(R.fake_module(True))
        h = run_hook(R, wiki, host, mode, override=override, stale_name_ok=stale)
        T.check(h["status"] == status_exp and h["carry"] == carry_exp,
                f"{host!r} mode {mode}: hook status ${status_exp:02X}, carry {carry_exp}", f"${h['status']:02X} C={h['carry']}")
        if name_exp is not None and h["name_ok"] is not None:
            T.check(h["name_ok"] == name_exp, f"{host!r} mode {mode}: p384_name_ok = {name_exp}", str(h["name_ok"]))
        R.s.wr(R.L("tls_reached_connected"), [connected])
        return h, R.run()

    good, bad = "en.wikipedia.org", "bank.example"
    # CHANGED
    h, r = hooked(good, TP_M_STORE, ST_CHANGED, 1, 1, 0)
    T.check(r["verdict"] == PV_OK and "CHAIN OK" in r["screen"], "CHANGED + right name: the check runs, CHAIN OK (refusal unchanged: C=1)")
    h, r = hooked(bad, TP_M_STORE, ST_CHANGED, 1, 0, 0)
    T.check(r["verdict"] == PV_NC and r["reason"] == PR_NAME and "CHAIN OK" not in r["screen"] and R.sget("st_nopen") == 0,
            "CHANGED + WRONG name (stale name_ok = 1 from before): NOT CHECKED 66, never CHAIN OK")
    # FIRST
    h, r = hooked(good, TP_M_FIRST, ST_FIRST, 0, None, 1)
    T.check(r["verdict"] == PV_OK and "CHAIN OK" in r["screen"], "FIRST + right name + completed handshake: CHAIN OK")
    h, r = hooked(good, TP_M_FIRST, ST_FIRST, 0, None, 0)
    silent(r, "FIRST + right name, handshake NOT completed")
    h, r = hooked(bad, TP_M_FIRST, ST_FIRST, 1, None, 0)
    silent(r, "FIRST + WRONG name (the hook refused at the name check; status is still FIRST)")
    # ACCEPT: the operator armed exactly this leaf's hash
    got = run_hook(R, wiki, good, TP_M_STORE)["got"]
    h, r = hooked(good, TP_M_STORE, ST_ACCEPT, 0, None, 1, override=got)
    silent(r, "ACCEPT + right name + completed handshake (never re-checked)")
    h, r = hooked(bad, TP_M_STORE, ST_ACCEPT, 1, None, 0, override=got)
    silent(r, "ACCEPT + WRONG name")
    h, r = hooked(good, TP_M_STORE, ST_ACCEPT, 0, None, 0, override=got)
    silent(r, "ACCEPT + right name, handshake NOT completed")

    # --- per-connection latches ---
    s = R.s
    s.wr(R.L("p384_name_ok"), [1])
    s.wr(R.L("p384_stash_len"), [0x34, 0x02])
    s.call("cert_pin_hs_keys", timeout=900.0)
    T.check(s.rd(R.L("p384_name_ok"), 1)[0] == 0 and s.rd(R.L("p384_stash_len"), 2) == bytes(2),
            "cert_pin_hs_keys (every handshake) clears p384_name_ok and the stash length")
    s.wr(R.L("p384_name_ok"), [1])
    s.call("trust_state_init")
    T.check(s.rd(R.L("p384_name_ok"), 1)[0] == 0, "trust_state_init (boot) clears p384_name_ok")


def case_fake_swap(R, T):
    """[S]: the swap/restore path with a fake module, both verdicts, twice."""
    print(f"\n[S] swap, latch and restore with a fake module ({R.prod})")
    wiki = leaf("en.wikipedia.org")
    for accept in (True, False, True):
        R.reset(wiki)
        R.serve(R.fake_module(accept))
        r = R.run()
        tag = "fake accept" if accept else "fake reject"
        check_after(R, T, tag, PV_OK if accept else PV_FAIL, 0 if accept else 0x70, res=r, expect_slot_wr=1 + (R.prod == "onchip"))
        T.check(("CHAIN OK" if accept else "CHAIN FAIL") in r["screen"], f"{tag}: status line on screen")
        T.check("CHECKING CERTIFICATE" in r["screen"], f"{tag}: the 90 s notice is printed before the verify")
        # onchip: see onchip_reads; comb: ring + extent + module (the restore is the REU)
        T.check(R.sget("st_reads") == (onchip_reads(R) if R.prod == "onchip" else 3), f"{tag}: the expected number of DOS reads",
                str(R.sget("st_reads")))
    # twice in a row with no reset between: same result
    R.reset(wiki)
    R.serve(R.fake_module(True))
    r1 = R.run()
    R.wr(R.L("p384_verdict"), [0x77] * 4)
    R.sset("st_nopen", 0); R.sset("st_nclose", 0); R.sset("st_reads", 0); R.sset("st_seeks", 0)
    R.stage(wiki)                     # (the first check consumed the stash: a second check needs a second one)
    r2 = R.run()
    T.check((r1["verdict"], r1["reason"], r1["anchor"]) == (r2["verdict"], r2["reason"], r2["anchor"]) == (PV_OK, 0, 0),
            "a second complete check in the same boot gives the same result")
    T.check(R.latch() == P256 and R.slot_ok(), "after two checks: latch P256, slot pristine")

    # the restore that cannot verify
    if R.prod == "onchip":
        R.reset(wiki)
        R.serve(R.fake_module(True))
        r = R.run()
        nreads = R.sget("st_reads")
        R.reset(wiki)
        R.serve(R.fake_module(True))
        R.sset("st_flip_read", nreads)        # the restore's read comes back one byte off
        r = R.run()
        check_after(R, T, "restore read corrupted", PV_OK, 0, latch_exp=EMPTY, slot_clean=False, res=r, trap=False)
        T.check(not R.slot_ok(), "restore read corrupted: the slot really is not pristine (the hash caught it)")
        T.check(R.trap_check(False), "restore read corrupted: the next ecdsa_verify refuses")
    R.reset(wiki)
    R.serve(R.fake_module(True))
    if R.prod == "onchip":
        R.sset("st_fail_seek", 5)             # seeks: ring, extent, p256 stream, p384, the restore's is the 5th
        what = "seek failure at restore"
    else:
        st = bytearray(R.reu_get(0x02B000, R.slot[1]))
        st[1234] ^= 0x40
        R.reu_put(0x02B000, bytes(st))
        what = "REU stash corrupted"
    r = R.run()
    check_after(R, T, what, PV_OK, 0, latch_exp=EMPTY, slot_clean=False, res=r, trap=False)
    T.check(R.trap_check(False), f"{what}: the next ecdsa_verify refuses (latch EMPTY, slot not entered)")
    # the gate: no file -> VERIFIER FILE NEEDED, no dial
    R.wr(R.slot[0], R.pristine)
    R.wr(R.L("p384_verifier_slot"), [EMPTY])
    if R.prod == "comb":
        R.reu_put(0x02B000, R.pristine)             # a good stash again, to be restored from
    gate_traps(R, T, what)


def case_precompute(R, T):
    """[P] comb: boot skipped ec_precompute_256 (latch was not P256): the restore must run it."""
    if R.prod != "comb":
        return
    print(f"\n[P] comb restore after a skipped boot precompute ({R.prod})")
    s = R.s
    R.reu_put(0x020000, bytes(0x4000))                  # the P-256 comb anchors: gone
    v = kat.KAT_VECTORS[0]
    s.call("sqtab_init")
    R.wr(R.slot[0], R.pristine)
    R.wr(R.L("p384_verifier_slot"), [P256])
    kat.setup_ecdsa_verify(s.tr, s.labels, v["hash"], v["r"], v["s"], v["qx"], v["qy"])
    a, p = s.call("ecdsa_verify", timeout=3600.0)
    T.check((p & 1) != v["expect_carry"], "control: with the anchor table zeroed a valid P-256 vector does NOT verify",
            f"C={p & 1}")
    R.wr(R.slot[0], bytes(64))                          # a slot that is not a verifier
    R.wr(R.L("p384_verifier_slot"), [EMPTY])
    R.wr(R.L("p384_need_pre"), [1])
    a, p = s.call("p384_slot_restore", timeout=14400.0)
    # (the slot is NOT pristine afterwards: ec_precompute_256 runs from it and leaves it
    # data-dependent, which is why boot stashes it first; the restore hashed it before)
    T.check(p & 1 == 0 and R.latch() == P256, "restore: C=0, latch P256")
    T.check(R.rd(R.L("p384_need_pre"), 1)[0] == 0, "restore ran the skipped precompute (need_pre cleared)")
    for idx in (0, 3):
        v = kat.KAT_VECTORS[idx]
        s.call("sqtab_init")
        kat.setup_ecdsa_verify(s.tr, s.labels, v["hash"], v["r"], v["s"], v["qx"], v["qy"])
        a, p = s.call("ecdsa_verify", timeout=3600.0)
        T.check((p & 1) == v["expect_carry"], f"after the precompute: P-256 KAT '{v['tag']}' (C={p & 1})")


def gate_traps(R, T, tag):
    s = R.s
    s.wr(R.L("net_initialized"), [1])
    for sym in ("https_target_prompt", "net_dns_resolve", "net_tcp_connect"):
        s.wr(R.L(sym), bytes([0xEE, MARK & 255, MARK >> 8, 0x38, 0x60]))
    # onchip: with no file the gate cannot restore; comb: it restores from the REU
    R.wr(R.slot[0], R.pristine)
    R.wr(R.L("p384_verifier_slot"), [EMPTY])
    R.sset("st_fail_open", 1)
    R.use_file()
    R.sset("st_fail_open", 1)
    s.wr(MARK, [0])
    s.wr(0x0400, b"\x20" * 1000)
    if R.prod == "onchip":
        a, p = s.call("do_https_get", timeout=60.0)
        T.check("VERIFIER FILE NEEDED" in screen(s) and s.rd(MARK, 1)[0] == 0 and R.latch() == EMPTY,
                f"{tag}: EMPTY latch, no file -> VERIFIER FILE NEEDED, latch EMPTY, no prompt/DNS/connect")
        R.sset("st_fail_open", 0)
        s.wr(MARK, [0])
        s.wr(0x0400, b"\x20" * 1000)
        a, p = s.call("p384_slot_restore", timeout=300.0)
        T.check(p & 1 == 0 and R.latch() == P256 and R.slot_ok(),
                f"{tag}: with the file back, one restore attempt succeeds (latch P256, slot pristine)")
    else:
        R.wr(R.slot[0], bytes([0x00] * 64))      # the slot is garbage; the REU stash is good
        R.wr(R.L("p384_verifier_slot"), [EMPTY])
        a, p = s.call("p384_slot_restore", timeout=300.0)
        T.check(p & 1 == 0 and R.latch() == P256 and R.slot_ok(),
                f"{tag}: comb restore from the REU stash (latch P256, slot pristine)")
        st = bytearray(R.reu_get(0x02B000, R.slot[1]))
        st[7] ^= 1
        R.reu_put(0x02B000, bytes(st))
        R.wr(R.L("p384_verifier_slot"), [EMPTY])
        s.wr(MARK, [0])
        s.wr(0x0400, b"\x20" * 1000)
        a, p = s.call("do_https_get", timeout=60.0)
        T.check("VERIFIER FILE NEEDED" in screen(s) and s.rd(MARK, 1)[0] == 0 and R.latch() == EMPTY,
                f"{tag}: comb with a bad stash -> VERIFIER FILE NEEDED, no prompt/DNS/connect")
        R.reu_put(0x02B000, R.pristine)
    R.sset("st_fail_open", 0)


def case_kind1(R, T):
    print(f"\n[K] P-256 anchor, resident verifier ({R.prod})")
    gh = leaf("github.com")
    R.reset(gh)
    R.wr(R.L("p384_border"), [0x77])
    r = R.run(timeout=14400.0)
    T.check("CHECKING CERTIFICATE" in r["screen"], "github: the CHECKING notice is printed for a P-256 anchor too")
    T.check(R.rd(R.L("p384_border"), 1)[0] & 15 == BORDER_PRIOR, "github: the prior border colour was saved (the busy colour itself is [N]'s border case)")
    T.check(R.rd(0xD020, 1)[0] & 15 == BORDER_PRIOR, "github: the border is back to its prior value after the check")
    # the P-256 verify itself leaves the slot data-dependent (test_p384_module [A]): what is
    # asserted is that the DRIVER never wrote it (no read landed in the slot) and the latch
    check_after(R, T, "github (Sectigo E36)", PV_OK, 0, res=r, expect_slot_wr=0, trap=False, slot_clean=False)
    T.check(r["anchor"] == 1, "github: anchor index 1 (Sectigo)")
    T.check(R.sget("st_nopen") == 1 and R.sget("st_reads") == 2,
            "github: the file was read twice (ring image, anchor extent), no P-384 or pristine reads",
            f"{R.sget('st_reads')} reads")
    T.check("CHAIN OK SECTIGO E36" in r["screen"], "github: CHAIN OK SECTIGO E36 on screen")
    R.reset(flip_sig_bit(gh))
    r = R.run(timeout=14400.0)
    T.check("CHECKING CERTIFICATE" in r["screen"], "github flipped: the CHECKING notice is printed")
    T.check(R.rd(0xD020, 1)[0] & 15 == BORDER_PRIOR, "github flipped: the border is back after a REJECTED verify")
    check_after(R, T, "github, one signature bit flipped", PV_FAIL, 0x70, res=r, expect_slot_wr=0, trap=False, slot_clean=False)
    T.check("CHAIN FAIL" in r["screen"], "github flipped: CHAIN FAIL on screen")


REG_SPANS = ((0xD000, 0x12), (0xD015, 0x0A), (0xD020, 0x0F), (0xDC02, 2), (0xDC0E, 2), (0xDD02, 2), (0xDD0E, 2))
# Bits a before/after compare must not see:
#   $D019 bit 0  raster latch. Measured: clear from boot, set once the first vic_blank/vic_unblank
#                has run, and nothing clears it, so the compare is order-dependent. Probable
#                cause (not separately measured): the product's own $D011 read-modify-write moves
#                the raster compare, consistent with the KERNAL init table.
#   $D011 bit 7  reads the raster MSB (documented VIC-II behaviour); NOT observed to change
#                in any sample.
# $D011 is in the span so a driver that leaves the display blanked (DEN, bit 4) is caught.
REG_MASK = {0xD019: 0xFE, 0xD011: 0x7F}


def reg_diff(a, b):
    """The register addresses where two 'regs' snapshots differ, as text."""
    addrs = [x for st, n in REG_SPANS for x in range(st, st + n)]
    return ",".join("$%04X:%02X->%02X" % (ad, x, y) for ad, x, y in zip(addrs, a, b) if x != y)


def mask_regs(raw):
    """The 'regs' bytes with REG_MASK applied (the two bits above are dropped)."""
    addrs = [x for st, n in REG_SPANS for x in range(st, st + n)]
    return bytes(b & REG_MASK.get(a, 0xFF) for a, b in zip(addrs, raw))


def snapshot(R):
    s = R.s
    ram = lambda a, n: tm.rd_ram(s.tr, a, n)
    return dict(vec=ram(0xFFFA, 6), sq=s.rd(R.L("sqtab_lo"), 0x400), ring=s.rd(R.L("tcp_recv_head"), 4),
                regs=mask_regs(b"".join(s.rd(a, n) for a, n in REG_SPANS)),
                stash=ram(0xD000, 2048))


def case_full(R, T):
    print(f"\n[F] full checks through the real module ({R.prod})")
    wiki = leaf("en.wikipedia.org")
    ye1 = leaf("en.wikipedia.org-ye1")
    R.s.call("sqtab_init")
    if F_ITERS < F_ITERS_ALL:
        dropped = ("wikipedia (P-384 anchor)", "wikipedia, one signature bit flipped", "wikipedia YE1 (P-384 anchor 2)",
                   "wikipedia YE1, one signature bit flipped")[F_ITERS:]
        note = f"[F] P384_DRIVER_F_ITERS={F_ITERS}: not run: " + "; ".join(dropped)
        print(f"  PARTIAL: {note}")
        PARTIAL.append(note)
    for tag, der, want in (("wikipedia (P-384 anchor)", wiki, (PV_OK, 0)),
                           ("wikipedia, one signature bit flipped", flip_sig_bit(wiki), (PV_FAIL, 0x70)),
                           ("wikipedia YE1 (P-384 anchor 2)", ye1, (PV_OK, 0)),
                           ("wikipedia YE1, one signature bit flipped", flip_sig_bit(ye1), (PV_FAIL, 0x70)))[:F_ITERS]:
        R.reset(der)
        before = snapshot(R)
        t0 = jiffies(R.s)
        r = R.run(timeout=4 * 3600.0)
        emu = (jiffies(R.s) - t0) % (1 << 24) / 60.0
        print(f"  ({tag}: {emu:.0f} s emulated)")
        T.emu = getattr(T, "emu", []) + [(R.prod, tag, emu)]
        after = snapshot(R)
        check_after(R, T, tag, want[0], want[1], res=r, expect_slot_wr=1 + (R.prod == "onchip"), trap=False)
        for k, nm in (("vec", "RAM vectors $FFFA-$FFFF"), ("sq", "sqtab $BC00-$BFFF"),
                      ("ring", "TCP ring pointers"), ("regs", "VIC/CIA registers"),
                      ("stash", "the $D000 stash")):
            T.check(before[k] == after[k], f"{tag}: {nm} unchanged",
                    reg_diff(before[k], after[k]) if k == "regs" else "")
        # P-256 afterwards: a KAT (comb: the comb path)
        for idx in (0, 3):
            v = kat.KAT_VECTORS[idx]
            R.s.call("sqtab_init")
            kat.setup_ecdsa_verify(R.s.tr, R.s.labels, v["hash"], v["r"], v["s"], v["qx"], v["qy"])
            a, p = R.s.call("ecdsa_verify", timeout=14400.0)
            T.check((p & 1) == v["expect_carry"], f"{tag}: P-256 KAT '{v['tag']}' afterwards (C={p & 1})")
        x25519_after(R, T, tag)
        if der is ye1:
            T.check(r["anchor"] == 2 and "CHAIN OK LETSENCRYPT YE1" in r["screen"], f"{tag}: anchor 2, CHAIN OK LETSENCRYPT YE1 on screen")
    # the extent is trusted only through its hash: change YE2's KEY inside it AND re-hash the
    # table's record (a different PRG would carry that); the real module then rejects the leaf
    ext = R.recs[3]
    bad = bytearray(R.file)
    bad[ext["off"] + 53 + 10] ^= 0x01                    # anchor 0's key: after its 53 B Name
    t = bytearray(R.table)
    t[108 + 4:108 + 36] = sha(bytes(bad[ext["off"]:ext["off"] + ext["len"]]))
    R.reset(wiki)
    R.wr(R.L("p384_vf_table"), bytes(t))
    R.serve(bytes(bad))
    r = R.run(timeout=4 * 3600.0)
    check_after(R, T, "extent with another key, record re-hashed", PV_FAIL, 0x70, res=r, expect_slot_wr=1 + (R.prod == "onchip"), trap=False)


def x25519_after(R, T, tag):
    """The window the P-384 BSS borrowed ($B100-$BBFF) holds the X25519 tables:
    the next handshake's x25519_base_fresh must still be right (it rebuilds them)."""
    import test_x25519 as tx
    R.wr(R.L("x25_scalar"), tx.ISSUE_242_PRIV)
    jsr(R.s.tr, R.L("x25519_base_fresh"), timeout=14400.0)
    got = R.rd(R.L("x25_result"), 32)
    T.check(got == tx.ISSUE_242_GOOD_PUB, f"{tag}: x25519_base_fresh is right after the P-384 run")


def jiffies(s):
    j = s.rd(0xA0, 3)
    return (j[0] << 16) | (j[1] << 8) | j[2]


# =============================================================================
def build(prod):
    args = PRODUCTS[prod] + ["TRUST_RELEASE=1"]
    subprocess.run(["make", "clean"], cwd=ROOT, capture_output=True)
    env = dict(os.environ, P384_BUILD_DATE=BUILD_DATE)      # overrides an exported one
    r = subprocess.run(["make"] + args, cwd=ROOT, capture_output=True, text=True, env=env)
    if r.returncode != 0:
        print(r.stdout[-3000:], r.stderr[-3000:])
        sys.exit("build failed")


def check_build_date():
    """A reused build (C64_SKIP_BUILD, P384_TEST_BUILD_DIR) must carry BUILD_DATE: exit 2 if not."""
    try:
        with open(os.path.join(BUILD, "flags.stamp")) as fh:
            found = re.search(r"P384_BUILD_DATE=(\w+)", fh.read())
    except OSError:
        found = None
    found = found.group(1) if found else "unknown"
    if found != BUILD_DATE:
        sys.exit(cannot_run(f"{BUILD} has ring build date {found}; rebuild it with P384_BUILD_DATE={BUILD_DATE}",
                            certifies="the P-384 chain check"))


def run(prod, T, only):
    if not os.environ.get("C64_SKIP_BUILD") and not os.environ.get("P384_TEST_BUILD_DIR"):
        build(prod)
    check_build_date()
    have = set()
    for line in open(tm.LABELS_PATH):
        p = line.split()
        if len(p) >= 3:
            have.add(p[2].lstrip("."))
    need = NEEDED + (["p384_stashed", "p384_need_pre", "p384_stash_pristine"] if prod == "comb" else [])
    missing = [n for n in need if n not in have]
    if missing:
        T.check(False, "this build has the step-4b symbols", "missing: " + ", ".join(missing))
        return
    with Session(prg=PRG) as s:
      try:
        R = Rig(s, T, prod)
        s.call("sqtab_init")
        if "A" in only:
            boot_checks(R, T)
        if "N" in only:
            case_fast(R, T)
        if "E" in only:
            case_extent(R, T)
        if "S" in only:
            case_fake_swap(R, T)
        if "G" in only:
            case_gate(R, T)
        if "P" in only:
            case_precompute(R, T)
        for letter, fn in (("K", case_kind1), ("F", case_full)):
            if letter in only:
                if env_on("P384_DRIVER_NO_FULL"):
                    print(f"\n[{letter}] SKIPPED: P384_DRIVER_NO_FULL is set, so this case did not run and certifies nothing")
                    PARTIAL.append(f"[{letter}] skipped by P384_DRIVER_NO_FULL ({R.prod})")
                else:
                    fn(R, T)
      except Abort:
        print("  (the VICE session is unusable after a call that never returned; this product's run ends here)")


def main():
    global F_ITERS
    F_ITERS = parse_f_iters()
    os.chdir(ROOT)
    which = "both"
    if "--product" in sys.argv:
        which = sys.argv[sys.argv.index("--product") + 1]
    only = set("ANSGPKFE")
    if "--only" in sys.argv:
        only = set(sys.argv[sys.argv.index("--only") + 1].replace(",", ""))
    prods = ["onchip", "comb"] if which == "both" else [which]
    if (os.environ.get("C64_SKIP_BUILD") or os.environ.get("P384_TEST_BUILD_DIR")) and len(prods) != 1:
        sys.exit("a reused build is ONE product: pass --product onchip or comb")
    tp = tf = 0
    for prod in prods:
        T = Tally()
        run(prod, T, only)
        print(f"\n{prod}: {T.passed} passed, {T.failed} failed")
        for e in getattr(T, "emu", []):
            print("  emulated time: %s %s: %.0f s" % e)
        tp += T.passed
        tf += T.failed
    rc = verdict(tp, tf, certifies="the P-384 chain check's post-close driver (4b)")
    if rc == 0 and PARTIAL:
        _print_block("PARTIAL VERIFICATION", f"{len(PARTIAL)} part(s) of this suite did not run; the passes above do not cover them",
                     PARTIAL + ["exit 0 = nothing that ran failed, NOT that the whole suite passed"])
    sys.exit(rc)


if __name__ == "__main__":
    main()
