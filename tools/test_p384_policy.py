#!/usr/bin/env python3
"""test_p384_policy.py - step 5 of the P-384 post-session chain check, in VICE.

The policy half: what the trust policy does with the check's verdict. Real
bytes throughout: the real trust hook (cert_pin_check) on a real leaf, the real
trust_pre / https_finish (do_https_get's tail: p384_chain_check, trust_post,
show_body_gated), the real trust store on a DOS stand-in that also serves and
captures TRUSTED-HOSTS.A/.B (tools/p384_driver_test/policystub.s), the ring
image and the swap through a 16-byte fake P-384 module (`clc/rts` = accept,
`sec/rts` = reject; the real-module verify is test_p384_driver.py's [F]).
Keys come from a scripted GETIN. Both shipped UCI products (onchip, comb).

Each case reports the screen, the store file it left (None = untouched, else
the record for the host), whether the body reached the screen, the number of
scripted keys the policy consumed, and the latch.

  [F] first use      verdict {CHAIN OK, + clock not set, CHAIN FAIL, NOT CHECKED:
                     issuer not pinned / no file / bad ring hash / no stash}
                     x key {Y, N, RETURN, other} where a prompt exists
  [S] unreadable slot  the notice names it; older than the other slot: recovered; newer: TRUST FAIL 04
  [M] stored match   the check never runs (verifier file never opened), body shown,
                     nothing written; a FAIL before it leaves no verdict behind
  [C] key changed    verdict shown in the accept prompt; CHAIN FAIL and a name
                     mismatch offer no accept; default N
  [A] armed accept   the redial that records an accepted key: no second check
  [D] downgrade      a record written under CHAIN OK carries TS_F_CHAINED; its key change
                     offers accept only on CHAIN OK (NOT CHECKED: 'PREVIOUS KEY WAS CA-VERIFIED')
  [R] redial state   a redial / dial that fails before its ServerHello does not re-check a
                     consumed stash; the per-dial reset; UNPINNED is never checked
  [W] the way through the redial's own request: a first-use CHAIN FAIL answered Y, through the
                     REAL do_https_get tail (https_dial..https_finish..https_redial) with the network and
                     TLS calls stubbed: the response of the first fetch overwrites http_resp_buf, and the
                     redial's request is still `GET <typed path>` (byte for byte the first one's)
  [E] error exits    no response -> the typed path is never printed as a body;
                     the border colour is the one the screen had before the check
  [X] combined       (slow, ~13 min of warp per verify) the REAL P-384 module and the real
                     ring on the real wikipedia leaf -> the real policy: CHAIN OK LETSENCRYPT
                     YE2, recorded with the CA-verified flag; one signature bit flipped ->
                     CHAIN FAIL 70, nothing recorded. Part of the default set (the mutant
                     runs name their letters and never pay for it)

Usage:  python3 tools/test_p384_policy.py [--product onchip|comb|both] [--only F,S,M,C,A,D,R,E,W,X,O]
Env:    C64_SKIP_BUILD=1 reuses build/ (one product); P384_TEST_BUILD_DIR points at
        another build dir (mutant runs, tools/mutate_p384_policy.py).
        Builds with the driver suite's BUILD_DATE; a reused build with another ring build date
        exits 2 (the dates are fixed: nothing here depends on the day of the run or on HEAD's).
"""
import os
import subprocess
import sys
import tempfile

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import test_p384_driver as D  # noqa: E402
import trust_store as TS  # noqa: E402
from _pq_testlib import Session, Tally  # noqa: E402
from _skip_policy import verdict  # noqa: E402
from c64_test_harness import jsr  # noqa: E402

ROOT = D.ROOT
STUBDIR = D.STUBDIR
P256, EMPTY = D.P256, D.EMPTY
PV_NONE, PV_OK, PV_FAIL, PV_NC = D.PV_NONE, D.PV_OK, D.PV_FAIL, D.PV_NC
CHAINED = 1                      # TS_F_CHAINED (src/trust_store.inc)
BODY = b"BODYTEXT"
TYPED = b"/TYPEDPATH"
STORE_BANK = 7
KEYCODE, KEYIDX, KEYN, KEYOVER, KEYS = 0x0380, 0x03A0, 0x03A1, 0x03A2, 0x03A3   # stub 32 B; idx; count; overrun flag; up to 6 keys
CLRSCR = 0x03A9                                       # 6 B; $03B0.. is _pq_testlib's
BK_NONE, BK_PRINT = 0, 1
SENDS = 0x03AF                   # [W]: the tls_send stub's counter (page 3, between CLRSCR and _pq_testlib's $03B0)
FIRSTRESP, SECONDRESP = b"FIRSTRESPONSEBODYXXX", b"BODYTEXT"
HOST = "en.wikipedia.org"
OTHER_SPKI = bytes([0x5A]) * 32
Y, N, RET, OTHER = 0x59, 0x4E, 0x0D, 0x58          # PETSCII Y, N, RETURN, X

NEEDED = ["https_finish", "trust_pre", "trust_post", "show_body_gated", "http_resp_buf", "p384_body_kind",
          "p384_body_deny", "tp_ovr_armed", "tp_override", "tp_ovr_key", "ts_state", "dos_write",
          "p384_print_verdict", "p384_name_ok", "net_initialized", "https_dial", "http_req_len",
          "http_path_ptr", "http_host_ptr", "tls_send", "tls_connect"]


class PRig(D.Rig):
    """The driver suite's rig with the policy suite's DOS stand-in."""

    def setup_stub(self):
        d = tempfile.mkdtemp(prefix="p384pol-")
        open(os.path.join(d, "policystub_syms.inc"), "w").write(
            "dos_len = $%04X\ndos_cnt = $%04X\nuci_status_len = $%04X\nuci_status_buf = $%04X\n" % (
                self.L("dos_len"), self.L("dos_cnt"), self.L("uci_status_len"), self.L("uci_status_buf")))
        subprocess.run(["ca65", "-I", d, os.path.join(STUBDIR, "policystub.s"), "-o", os.path.join(d, "p.o")],
                       check=True)
        subprocess.run(["ld65", "-C", os.path.join(STUBDIR, "policystub.cfg"), os.path.join(d, "p.o"),
                        "-o", os.path.join(d, "p.bin"), "-Ln", os.path.join(d, "p.lbl")], check=True, cwd=d)
        lab = {}
        for ln in open(os.path.join(d, "p.lbl")):
            p = ln.split()
            if len(p) == 3 and p[0] == "al":
                lab[p[2].lstrip(".")] = int(p[1], 16)
        code = open(os.path.join(d, "p.bin"), "rb").read()
        code2 = open(os.path.join(d, "s2.bin"), "rb").read()
        base = lab["s_chr"]
        assert base + len(code) <= 0xB100 and base >= 0xAF4A, "stub does not fit the dead hole"
        self.st = {k: v for k, v in lab.items() if k.startswith("st_")}
        self.wr(base, code)
        self.wr(lab["s_write"], code2)
        self.install_namecheck(d, lab)
        for real, mine in (("dos_open", "s_open"), ("dos_close", "s_close"), ("dos_seek", "s_seek"),
                           ("dos_read", "s_read"), ("dos_write", "s_write"), ("dos_gettime", "s_time")):
            a = lab[mine]
            self.wr(self.L(real), bytes([0x4C, a & 255, a >> 8]))
        self.wr(self.L("dos_info"), [0x18, 0x60])     # CLC:RTS, see policystub.s @opened
        # GETIN: the REAL KERNAL keyboard buffer first ($E5B4 on NDX $C6, keys at $0277..), then the
        # script: ldx idx / cpx count / bcs over / inx / stx idx / lda keys-1,x / rts;
        # over: lda #1 / sta overrun / lda #'N' / rts. Once the script is spent a question is still asked,
        # but nothing past the script is ever read as a key (the old stub ran on into following memory and
        # could answer an unexpected prompt with a stray byte): it answers N, consumes nothing and sets the
        # overrun flag, which every play() checks. A type-ahead test types into the buffer; every other
        # case leaves it empty and sees only the script.
        self.wr(KEYCODE, bytes([0xA5, 0xC6, 0xF0, 0x04, 0x78, 0x4C, 0xB4, 0xE5,
                                0xAE, KEYIDX & 255, KEYIDX >> 8,
                                0xEC, KEYN & 255, KEYN >> 8, 0xB0, 0x08,
                                0xE8, 0x8E, KEYIDX & 255, KEYIDX >> 8,
                                0xBD, (KEYS - 1) & 255, (KEYS - 1) >> 8, 0x60,
                                0xA9, 0x01, 0x8D, KEYOVER & 255, KEYOVER >> 8, 0xA9, N, 0x60]))
        self.wr(0x032A, [KEYCODE & 255, KEYCODE >> 8])
        self.wr(CLRSCR, bytes([0xA9, 0x93, 0x20, 0xD2, 0xFF, 0x60]))

    # ---- store files ----
    def put_store(self, letter, data):
        i = ord(letter) - ord("A")
        if data is None:
            self.wr(self.st["st_slen"] + 2 * i, [0, 0])
            return
        self.reu_put((STORE_BANK << 16) + 0x1000 * i, data)
        self.wr(self.st["st_slen"] + 2 * i, [len(data) & 255, len(data) >> 8])

    def get_store(self, letter):
        i = ord(letter) - ord("A")
        n = int.from_bytes(self.rd(self.st["st_slen"] + 2 * i, 2), "little")
        return self.reu_get((STORE_BANK << 16) + 0x1000 * i, n) if n else None

    def keys(self, ks, typeahead=False):
        assert len(ks) <= 6
        self.wr(KEYIDX, [0])
        self.wr(KEYN, [len(ks)])
        self.wr(KEYOVER, [0])
        self.wr(KEYS, bytes(ks) + bytes(6 - len(ks)))
        if typeahead:                       # 'Y' typed before the question was shown
            self.wr(0x0277, [Y, Y, Y])
            self.wr(0x00C6, [3])
        else:
            self.wr(0x00C6, [0])

    def install_way(self):
        """[W]: the dial's network and TLS calls, stubbed in place (the product's own bytes, saved for
        remove_way): DNS, TCP, the handshake and the closes succeed; tls_send counts its calls and copies
        the FIRST request; http_recv_body 'receives' a response over http_resp_buf (the first dial's
        longer than the typed path, the redial's BODY). Everything else is the real do_https_get."""
        L = self.L
        saved = {}

        def patch(name, data):
            saved[name] = (L(name), bytes(self.rd(L(name), len(data))))
            self.wr(L(name), data)

        for nm in ("net_dns_resolve", "net_tcp_connect", "tls_connect", "tls_close", "net_tcp_close"):
            patch(nm, bytes([0x18, 0x60]))                      # clc / rts
        lab = lambda n: [L(n) & 255, L(n) >> 8]                 # noqa: E731
        # the receive stub, its two responses and the request capture ride in tls_connect's own body
        # (stubbed to clc/rts above, so its other 250+ bytes are dead for this call)
        base = L("tls_connect") + 2
        assert L("tls_send") - base >= 232, "tls_connect is too small to carry the stubs"
        tbl, cap = base + 40, base + 104
        rcv = bytes([0xAD, SENDS & 255, SENDS >> 8, 0x38, 0xE9, 0x01, 0x0A, 0x0A, 0x0A, 0x0A, 0x0A, 0xAA, 0xA0, 0x00,
                     0xBD, tbl & 255, tbl >> 8, 0x99] + lab("http_resp_buf") + [0xF0, 0x04, 0xE8, 0xC8, 0xD0, 0xF4,
                     0x8C] + lab("http_resp_len") + [0xA9, 0x00, 0x8D, (L("http_resp_len") + 1) & 255,
                     (L("http_resp_len") + 1) >> 8, 0x18, 0x60])
        assert len(rcv) <= 40, len(rcv)
        rcv = rcv.ljust(40, b"\xEA") + FIRSTRESP.ljust(32, b"\x00") + SECONDRESP.ljust(32, b"\x00")
        assert len(rcv) == 104
        snd = bytes([0xAD, SENDS & 255, SENDS >> 8, 0xD0, 0x0D, 0xA2, 0x00, 0xBD] + lab("http_req_buf") + [0x9D,
                     cap & 255, cap >> 8, 0xE8, 0xE0, 0x80, 0xD0, 0xF5, 0xEE, SENDS & 255, SENDS >> 8, 0x18, 0x60])
        self.wr(SENDS, [0])
        saved["recv"] = (base, bytes(self.rd(base, 104 + 128)))
        self.wr(base, rcv)
        patch("http_recv_body", bytes([0x4C, base & 255, base >> 8]))
        saved["send"] = (L("tls_send"), bytes(self.rd(L("tls_send"), len(snd))))
        self.wr(L("tls_send"), snd)
        saved["cap"] = cap
        return saved

    def remove_way(self, saved):
        for k, v in saved.items():
            if k == "cap":
                continue
            if isinstance(v, tuple) and k not in ("recv", "send"):
                self.wr(v[0], v[1])
        self.wr(*saved["recv"])
        self.wr(*saved["send"])

    def keys_used(self):
        return self.rd(KEYIDX, 1)[0]

    def key_overrun(self):
        return self.rd(KEYOVER, 1)[0]

    def clear(self):
        jsr(self.s.tr, CLRSCR, timeout=30.0)
        self.wr(0x0400, b"\x20" * 1000)


def text(s):
    """The screen as one string, rows trimmed and joined by '|'."""
    rows = D.screen(s).split("\n")
    return "|".join(r.rstrip() for r in rows).rstrip("|")


def rec_of(blob, host):
    if blob is None:
        return None
    _, recs = TS.decode(blob)
    for r in recs:
        if r.key == TS.host_key(host):
            return r
    return None


class Out:
    pass


def play(R, *, host=HOST, leaf=None, store=None, sflags=0, armed=False, module="ok", clk=0, file="good", stash=True,
         keys=(), connected=None, body=True, hook=True, status_hint=None, unpinned=False, dns_fail=False, typeahead=False,
         cold_refuse=False, slow=False, way=False, slots=None):
    """One dial's tail. store: None (absent) / 'match' / 'other' (a record for `host`);
    module: 'ok' / 'fail' (the fake P-384 module's verdict); file: good / missing / badring;
    connected: tls_reached_connected (default: 1 unless the store holds another key).
    Returns an Out."""
    s = R.s
    der = leaf if leaf is not None else D.leaf(HOST)
    want_got = D.tp_of(der)
    # ---- the machine ----
    R.real_module()
    R.wr(R.slot[0], R.pristine)
    R.wr(R.L("p384_verifier_slot"), [P256])
    for n in ("st_open", "st_nbin", "st_nclose", "st_fail_open", "st_swrites", "st_nmkdir", "st_nstore"):
        R.sset(n, 0)
    R.sset("st_fail_open", 1 if file == "missing" else 0)
    R.wr(R.st["st_clock"], D.CLOCK_OK)
    R.use_file()
    if module in ("ok", "fail"):
        blob = R.fake_module(module == "ok")
        if file == "badring":
            b = bytearray(blob)
            b[R.recs[0]["off"] + 700] ^= 0x10
            blob = bytes(b)
        R.serve(blob)
    elif file == "badring":
        b = bytearray(R.file)
        b[R.recs[0]["off"] + 700] ^= 0x10
        R.serve(bytes(b))
    if R.prod == "comb":
        R.wr(R.L("p384_need_pre"), [0])
    if store is None:
        R.put_store("A", None)
    else:
        spki = want_got if store == "match" else OTHER_SPKI
        R.put_store("A", TS.encode(1, [TS.Record.for_host(host, spki, mode=TS.MODE_TOFU, flags=sflags)]))
    R.put_store("B", None)
    if slots:                                   # the two store files as given
        R.put_store("A", slots[0])
        R.put_store("B", slots[1])
    h = host.encode()
    s.wr(R.L("tls_hostname"), h + b"\x00")
    s.wr(R.L("tls_hostname_len"), [len(h)])
    s.wr(R.L("tp_ovr_armed"), [int(armed)])        # 1: armed under NOT CHECKED, 2: under CHAIN OK
    if armed:
        s.wr(R.L("tp_override"), want_got)
        s.wr(R.L("tp_ovr_key"), TS.host_key(host))
    s.wr(R.L("net_initialized"), [1])
    s.wr(R.L("tls_reached_connected"), [0])
    s.wr(R.L("cert_pin_status"), [0])
    s.wr(R.L("p384_body_deny"), [0])
    s.wr(R.L("p384_body_kind"), [BK_NONE])
    s.wr(R.L("http_resp_buf"), TYPED + b"\x00")
    s.wr(R.L("http_resp_len"), [len(TYPED), 0])      # a stale length from an earlier fetch: the typed path must not print
    R.clear()
    R.keys(keys, typeahead)
    # ---- the dial: trust_pre, the hook, the response ----
    a, p = s.call("trust_pre", timeout=300.0)
    assert not (p & 1), "trust_pre refused to dial: " + text(s)
    if hook:
        h2 = D_hook(R, der, host)
    else:
        h2 = dict(status=s.rd(R.L("cert_pin_status"), 1)[0])
    status = h2["status"]
    s.wr(R.L("tls_reached_connected"), [1 if (connected if connected is not None else status != 0x80) else 0])
    if not stash:
        s.wr(R.L("p384_stash_len"), [0, 0])
    if clk:
        R.wr(R.st["st_clock"], b"2000/01/01 00:00:00")       # before the build date: dates skipped
    if body and not way:
        s.wr(R.L("http_resp_buf"), BODY + b"\x00")
        s.wr(R.L("http_resp_len"), [len(BODY), 0])
        s.wr(R.L("p384_body_kind"), [BK_PRINT])
    if unpinned:
        s.wr(R.L("tp_mode"), [4])                           # TP_M_UNPINNED, as the operator's override leaves it
    if dns_fail:                                            # the redial arm's DNS step fails: no network at all
        s.wr(R.L("net_dns_resolve"), bytes([0x38, 0x60]))   # sec / rts
    cold_saved = None
    if cold_refuse:                                         # comb: the cold bank refuses (nothing stashed this LOAD)
        cold_saved = s.rd(R.L("cold_stashed"), 1)
        s.wr(R.L("cold_stashed"), [0])
    border0 = 0x02
    s.wr(0xD020, [border0])
    t0 = text(s)
    s.wr(R.L("p384_verdict"), [0x77, 0x77, 0x77, 0x77])    # nothing may survive from an earlier case
    if way:                                                 # as https_target_prompt leaves the target
        s.wr(R.L("http_path_ptr"), [R.L("http_resp_buf") & 255, R.L("http_resp_buf") >> 8])
        s.wr(R.L("http_path_len"), [len(TYPED)])
        s.wr(R.L("http_host_ptr"), [R.L("tls_hostname") & 255, R.L("tls_hostname") >> 8])
        s.wr(R.L("http_host_len"), [len(h)])
        saved = R.install_way()
    try:
        a, p = s.call("https_dial" if way else "https_finish", timeout=4 * 3600.0 if slow else D.FAST_TIMEOUT)
    except Exception as e:                                  # noqa: BLE001
        R.T.check(False, f"WATCHDOG: the dial's tail returned ({type(e).__name__})", "a key the script did not supply?")
        raise D.Abort()
    o = Out()
    if way:
        o.sends = s.rd(SENDS, 1)[0]
        o.first_req = s.rd(saved["cap"], 128)
        n = int.from_bytes(s.rd(R.L("http_req_len"), 2), "little")
        o.last_req = s.rd(R.L("http_req_buf"), n)
        o.first_len = n
        R.remove_way(saved)
    if cold_saved is not None:
        s.wr(R.L("cold_stashed"), cold_saved)
    o.status = status
    o.screen = text(s)
    o.pre = t0
    o.carry = p & 1
    v = s.rd(R.L("p384_verdict"), 4)
    o.verdict, o.reason, o.anchor, o.clockf = v
    o.body = BODY.decode() in o.screen
    o.typed = TYPED.decode() in o.screen
    o.sa = R.get_store("A")
    o.sb = R.get_store("B")
    o.written = R.sget("st_swrites")
    o.rec = rec_of(o.sb if o.sb is not None else o.sa, host) if o.written else None
    o.keys_used = R.keys_used()
    o.overrun = R.key_overrun()
    if o.overrun:                               # a question nobody scripted an answer for
        R.T.check(False, "a key was asked for beyond the scripted ones", o.screen)
    o.armed = s.rd(R.L("tp_ovr_armed"), 1)[0]
    o.override = s.rd(R.L("tp_override"), 32)
    o.nbin = R.sget("st_nbin")
    o.latch = R.latch()
    o.slot_ok = R.slot_ok()
    o.border = s.rd(0xD020, 1)[0] & 0x0F        # (the high nibble reads back as 1s)
    o.deny = s.rd(R.L("p384_body_deny"), 1)[0]
    o.stash = s.rd(R.L("p384_stash_len"), 2)
    o.name_ok = s.rd(R.L("p384_name_ok"), 1)[0]
    o.want_got = want_got
    if os.environ.get("P384_POLICY_SHOW"):
        print("    | " + o.screen.replace("|", "\n    | "))
    return o


def D_hook(R, der, host):
    """The real trust hook, as x509_extract_pubkey's success exit calls it, with the state
    trust_pre left (tp_mode, ts_rec, tp_ovr_*): D.run_hook minus the parts it injects."""
    s, L = R.s, R.L
    i = der.find(D.SPKI_PREFIX)
    assert i >= 0
    cb = L("cert_buf")
    s.wr(cb, der)
    s.wr(L("cert_data_ptr"), [cb & 255, cb >> 8])
    s.wr(L("cert_data_len_lo"), [len(der) & 255])
    s.wr(L("cert_data_len_hi"), [len(der) >> 8])
    q = cb + i + 59
    s.wr(L("zp_ptr"), [q & 255, q >> 8])
    s.wr(L("ecdsa_curve_id"), [0])
    s.wr(L("p384_name_ok"), [1])                            # a stale value: the hook must reset it
    a, p = s.call("cert_pin_check", timeout=600.0)
    return dict(carry=p & 1, status=s.rd(L("cert_pin_status"), 1)[0])


def nv_has(o, needle):
    return needle in o.screen


def has(o, *needles):
    return all(n in o.screen for n in needles)


def post(R, T, tag, o, *, latch=True):
    if latch:
        T.check(o.latch == P256 and o.slot_ok, f"{tag}: latch P256 and the slot is the pristine P-256 image",
                f"latch ${o.latch:02X}, slot_ok {o.slot_ok}")


# =============================================================================
def case_first(R, T):
    print(f"\n[F] first use ({R.prod})")
    ACH = "CHAIN OK LETSENCRYPT YE2"

    # --- CHAIN OK ---
    for tag, kw, clock in (("CHAIN OK", {}, False), ("CHAIN OK + clock not set", dict(clk=1), True)):
        o = play(R, **kw)
        T.check(o.status == 2 and o.verdict == PV_OK, f"{tag}: first use, verdict OK", f"{o.status}/{o.verdict}")
        T.check((ACH + " CLOCK NOT SET" in o.screen) if clock else (ACH in o.screen and "CLOCK NOT SET" not in o.screen),
                f"{tag}: the screen says '{ACH}'" + (" + CLOCK NOT SET" if clock else ""), o.screen)
        T.check(o.keys_used == 0 and "Y/N" not in o.screen, f"{tag}: no question asked")
        T.check(o.rec is not None and o.rec.spki == o.want_got and o.rec.mode == TS.MODE_TOFU,
                f"{tag}: the key is recorded (TOFU, this leaf's SPKI hash)")
        T.check(o.rec is not None and o.rec.flags == CHAINED, f"{tag}: the record carries the CA-verified flag")
        T.check(o.body and o.deny == 0, f"{tag}: the body is shown")
        post(R, T, tag, o)

    # --- CHAIN FAIL ---
    o = play(R, module="fail", keys=[N])
    T.check(o.verdict == PV_FAIL and has(o, "CHAIN FAIL 70") and "CHAIN OK" not in o.screen,
            "CHAIN FAIL: the screen says CHAIN FAIL 70", o.screen)
    T.check(o.written == 0 and o.rec is None and o.sa is None and o.sb is None, "CHAIN FAIL: nothing recorded (no store write)")
    T.check(not o.body and o.deny == 1, "CHAIN FAIL: the body never appears")
    T.check(o.keys_used == 1 and "TRUST THIS KEY" not in o.screen and has(o, "KEY NOT RECORDED", "CONTINUE UNPINNED? Y/N"),
            "CHAIN FAIL: no trust question; 'KEY NOT RECORDED', then 'CONTINUE UNPINNED? Y/N' (answered N)", o.screen)
    T.check("** UNPINNED" not in o.screen, "CHAIN FAIL, N: no unpinned redial")
    post(R, T, "CHAIN FAIL", o)
    for kname, key in (("RETURN", RET), ("other key", OTHER)):
        o = play(R, module="fail", keys=[key])
        T.check(o.keys_used == 1 and "** UNPINNED" not in o.screen and o.written == 0 and not o.body and o.deny == 1,
                f"CHAIN FAIL, {kname}: default N: no redial, nothing recorded, no body", o.screen)
    # Y: one fetch without the check. Nothing recorded; the first dial's body never shown; the
    # redial arm runs (its DNS fails here: nothing dialled, so no verdict is left behind). The
    # redial's request and body are [W]'s.
    o = play(R, module="fail", keys=[Y], dns_fail=True)
    T.check(o.verdict == PV_NONE and has(o, "CHAIN FAIL 70", "** UNPINNED") and o.keys_used == 1,
            "CHAIN FAIL, Y: the unpinned redial arm ran (banner on the screen); the stale CHAIN FAIL verdict is gone", o.screen)
    T.check(o.written == 0 and o.rec is None and o.sa is None and o.sb is None and not o.body and o.armed == 0,
            "CHAIN FAIL, Y: nothing recorded, the first dial's body is never shown, nothing armed")
    post(R, T, "CHAIN FAIL, Y", o)
    # a first-use CHAIN FAIL entered with an armed accept spends it (the deny exit must not keep it)
    o = play(R, module="fail", armed=1, keys=[N])
    T.check(o.verdict == PV_FAIL and o.written == 0 and o.rec is None and o.deny == 1 and o.armed == 0,
            "CHAIN FAIL with an armed accept: nothing recorded, no body, and the armed accept is cleared",
            f"verdict {o.verdict} written {o.written} deny {o.deny} armed {o.armed}")

    # --- NOT CHECKED, every cause x every key ---
    causes = (("issuer not pinned", dict(leaf=D.unpinned_leaf(), host="letsencrypt.org", module=None), 0x42),
              ("no verifier file", dict(file="missing"), 0x60),
              ("bad ring hash", dict(file="badring"), 0x62),
              ("no stash", dict(stash=False), 0x41))
    for cname, kw, reason in causes:
        for kname, key in (("Y", Y), ("N", N), ("RETURN", RET), ("other key", OTHER)):
            tag = f"NOT CHECKED ({cname}), key {kname}"
            h = kw.get("host", HOST)
            o = play(R, keys=[key], **kw)
            T.check(o.verdict == PV_NC and o.reason == reason, f"{tag}: verdict NOT CHECKED, reason ${reason:02X}",
                    f"{o.verdict}/{o.reason:02X}")
            nv = f"CA NOT VERIFIED {reason:02X}|TRUST THIS KEY? Y/N"
            T.check(nv in o.screen and "CHAIN" not in o.screen, f"{tag}: the screen says '{nv}' (the reason, then the question)", o.screen)
            T.check(o.keys_used == 1, f"{tag}: one key consumed")
            if key == Y:
                T.check(o.rec is not None and o.rec.spki == o.want_got and o.rec.mode == TS.MODE_TOFU and o.body,
                        f"{tag}: recorded and the body is shown")
                T.check(o.rec.flags == 0, f"{tag}: recorded WITHOUT the CA-verified flag")
            else:
                T.check(o.written == 0 and o.rec is None and not o.body and o.deny == 1 and has(o, "KEY NOT RECORDED"),
                        f"{tag}: default N: nothing recorded, no body")
            post(R, T, tag, o)
    # a leftover verdict does not leak into the next dial: a FAIL, then an OK on the same boot
    o = play(R, module="fail", keys=[N])
    o2 = play(R)
    T.check(o.verdict == PV_FAIL and o2.verdict == PV_OK and o2.rec is not None and o2.body,
            "a CHAIN FAIL, then a redial that is OK: the second does not inherit the first's verdict, and records")


def case_slot(R, T):
    print(f"\n[S] an unreadable store slot ({R.prod})")
    mine = TS.Record.for_host(HOST, D.tp_of(D.leaf(HOST)), mode=TS.MODE_TOFU)
    # over-long (the stand-in serves what it is given): the header arrives, the size does not match
    older, newer = TS.encode(1, []) + bytes(2100), TS.encode(2, [mine])
    for name, slots in (("TRUSTED-HOSTS.A", (older, newer)), ("TRUSTED-HOSTS.B", (newer, older))):
        o = play(R, slots=slots)
        T.check(has(o, f"{name} UNREADABLE|TRUST: KNOWN KEY") and "TRUST FAIL" not in o.screen,
                f"older {name}: the notice, then the pin from the other slot", o.screen)
        T.check(o.status == 1 and o.body and o.written == 0, f"older {name}: MATCH, body shown, nothing written",
                f"status {o.status} written {o.written}")
    for name, i in (("TRUSTED-HOSTS.A", 0), ("TRUSTED-HOSTS.B", 1)):
        slots = [TS.encode(1, [mine]), TS.encode(1, [mine])]
        slots[i] = TS.encode(2, [mine]) + bytes(2100)            # the unreadable one is newer
        R.put_store("A", slots[0])
        R.put_store("B", slots[1])
        R.clear()
        R.keys([N])
        a, p = R.s.call("trust_pre", timeout=300.0)
        scr = text(R.s)
        T.check((p & 1) and f"{name} UNREADABLE|TRUST FAIL 04" in scr and "NOT DIALLED" in scr,
                f"newer {name}: the notice, TRUST FAIL 04, not dialled", scr)


def case_match(R, T):
    print(f"\n[M] stored key matches ({R.prod})")
    o = play(R, store="match", module="fail")        # a module that would FAIL: it must never be consulted
    T.check(o.status == 1 and o.verdict == PV_NONE, "stored match: hook MATCH, no verdict", f"{o.status}/{o.verdict}")
    T.check(o.nbin == 0, "stored match: the verifier file is never opened")
    T.check(o.written == 0 and o.sb is None, "stored match: nothing written")
    T.check(o.body and o.deny == 0 and o.keys_used == 0, "stored match: the body is shown, no question")
    T.check("CHAIN" not in o.screen and "CA NOT VERIFIED" not in o.screen, "stored match: no chain text on the screen", o.screen)
    T.check(has(o, "TRUST: KNOWN KEY"), "stored match: 'TRUST: KNOWN KEY' (unchanged from master)")
    post(R, T, "stored match", o)
    o = play(R, module="fail", keys=[N])                       # FAIL first ...
    o2 = play(R, store="match", module="fail")         # ... then a match: no leftover FAIL
    T.check(o.verdict == PV_FAIL and o2.verdict == PV_NONE and o2.body and "CHAIN FAIL" not in o2.screen,
            "a CHAIN FAIL, then a stored match: no verdict inherited, body shown")


def case_changed(R, T):
    print(f"\n[C] key changed ({R.prod})")
    AC = "NEW KEY IS CA-SIGNED. ACCEPT? Y/N"
    # CHAIN OK: the new key is CA-signed
    for kname, ks in (("Y", [Y]), ("N", [N, N]), ("RETURN", [RET, N]), ("other", [OTHER, N])):
        tag = f"CHANGED + CHAIN OK, key {kname}"
        o = play(R, store="other", keys=ks, body=False)
        T.check(o.status == 0x80 and o.verdict == PV_OK, f"{tag}: hook CHANGED, verdict OK", f"{o.status:02X}/{o.verdict}")
        T.check(has(o, "CHAIN OK LETSENCRYPT YE2", AC), f"{tag}: '{AC}' under the CHAIN OK line", o.screen)
        T.check("SERVER KEY" in o.screen, f"{tag}: the server's hash is shown (as on master)")
        if kname == "Y":
            T.check(o.armed == 2 and o.override == o.want_got and has(o, "ACCEPT ARMED: G, SAME HOST") and o.keys_used == 1,
                    f"{tag}: accept armed for exactly the shown hash; no further question")
        else:
            T.check(o.armed == 0 and has(o, "CONTINUE UNPINNED? Y/N") and o.keys_used == 2,
                    f"{tag}: default N: not armed; then CONTINUE UNPINNED? asked")
        T.check(o.written == 0 and o.sb is None and not o.body,
                f"{tag}: nothing recorded now (the redial records), no body")
        T.check("SERVER VERIFIED" not in o.screen and "VERIFIED" not in o.screen.replace("NOT VERIFIED", ""),
                f"{tag}: nothing claims the server was verified")
        post(R, T, tag, o)
    o = play(R, store="other", keys=[N, N], body=False, clk=1)
    T.check(has(o, "CHAIN OK LETSENCRYPT YE2 CLOCK NOT SET", AC), "CHANGED + CHAIN OK + clock not set: CLOCK NOT SET shown too", o.screen)
    # NOT CHECKED
    for cname, kw, reason in (("issuer not pinned", dict(leaf=D.unpinned_leaf(), host="letsencrypt.org", module=None), 0x42),
                              ("no verifier file", dict(file="missing"), 0x60),
                              ("bad ring hash", dict(file="badring"), 0x62),
                              ("no stash", dict(stash=False), 0x41)):
        for kname, ks in (("Y", [Y]), ("N", [N, N]), ("RETURN", [RET, N])):
            if cname != "issuer not pinned" and kname == "RETURN":
                continue
            tag = f"CHANGED + NOT CHECKED ({cname}), key {kname}"
            o = play(R, store="other", keys=ks, body=False, **kw)
            T.check(o.verdict == PV_NC and o.reason == reason, f"{tag}: verdict NOT CHECKED ${reason:02X}", f"{o.verdict}/{o.reason:02X}")
            nvq = f"CA NOT VERIFIED {reason:02X}|ACCEPT? Y/N"
            T.check(has(o, nvq) and "CHAIN" not in o.screen, f"{tag}: '{nvq}'", o.screen)
            if kname == "Y":
                T.check(o.armed == 1 and o.override == o.want_got, f"{tag}: armed (as NOT CHECKED: 1)")
            else:
                T.check(o.armed == 0 and has(o, "CONTINUE UNPINNED? Y/N"), f"{tag}: default N: not armed")
            post(R, T, tag, o)
    # CHAIN FAIL: no accept option
    o = play(R, store="other", module="fail", keys=[N], body=False)
    T.check(o.verdict == PV_FAIL and has(o, "CHAIN FAIL 70") and "ACCEPT?" not in o.screen and "ACCEPT ON RETRY" not in o.screen,
            "CHANGED + CHAIN FAIL: no accept question", o.screen)
    o2 = play(R, store="other", module="fail", keys=[Y], body=False, dns_fail=True)      # Y = continue unpinned
    T.check(o2.armed == 0 and "ACCEPT" not in o2.screen, "CHANGED + CHAIN FAIL: Y answers CONTINUE UNPINNED?, never an accept; nothing armed")
    T.check(o.armed == 0 and o.keys_used == 1 and has(o, "CONTINUE UNPINNED? Y/N"),
            "CHANGED + CHAIN FAIL: only CONTINUE UNPINNED? is asked; a Y typed at the next question (CONTINUE UNPINNED? ...) is not an accept; nothing armed")
    # name mismatch (the leaf is for another host)
    o = play(R, store="other", host="bank.example", keys=[N], body=False)
    T.check(o.verdict == PV_NC and o.reason == 0x66 and has(o, "CERTIFICATE NOT FOR THIS HOST") and "ACCEPT?" not in o.screen,
            "CHANGED + wrong name: 'CERTIFICATE NOT FOR THIS HOST', no accept question", o.screen)
    T.check(o.armed == 0 and o.nbin == 0, "CHANGED + wrong name: nothing armed, the verifier file never opened")
    post(R, T, "CHANGED + wrong name", o)


def case_accept(R, T):
    print(f"\n[A] armed accept: the redial that records ({R.prod})")
    for armed, tag, flag in ((1, "armed under NOT CHECKED", 0), (2, "armed under CHAIN OK", CHAINED)):
        o = play(R, store="other", armed=armed, module="fail")      # a failing module is never asked
        T.check(o.status == 3, f"{tag}: the hook says ACCEPT", f"{o.status:02X}")
        T.check(o.nbin == 0 and o.verdict == PV_NONE, f"{tag}: no second check (the verifier file is never opened)")
        T.check(o.rec is not None and o.rec.spki == o.want_got and o.rec.mode == TS.MODE_ACCEPTED and o.body,
                f"{tag}: recorded as on master (ACCEPTED), body shown")
        T.check(o.rec is not None and o.rec.flags == flag,
                f"{tag}: the record's CA-verified flag is {flag}", str(o.rec and o.rec.flags))
        T.check(o.keys_used == 0 and "CHAIN" not in o.screen, f"{tag}: no question, no chain text", o.screen)
        post(R, T, tag, o)


def case_downgrade(R, T):
    print(f"\n[D] a CA-verified record's key changes ({R.prod})")
    prev = "PREVIOUS KEY WAS CA-VERIFIED"
    # CHAIN OK: offered, as for any record
    o = play(R, store="other", sflags=CHAINED, keys=[Y], body=False)
    T.check(o.verdict == PV_OK and has(o, "NEW KEY IS CA-SIGNED. ACCEPT? Y/N") and o.armed == 2 and prev not in o.screen,
            "flagged record + CHAIN OK: the accept question, armed as CHAIN OK", o.screen)
    # NOT CHECKED, every cause: no accept option
    for cname, kw in (("issuer not pinned", dict(leaf=D.unpinned_leaf(), host="letsencrypt.org", module=None)),
                      ("no verifier file", dict(file="missing")), ("no stash", dict(stash=False))):
        tag = f"flagged record + NOT CHECKED ({cname})"
        o = play(R, store="other", sflags=CHAINED, keys=[N], body=False, **kw)
        T.check(o.verdict == PV_NC and has(o, prev) and "ACCEPT?" not in o.screen and "ACCEPT ON RETRY" not in o.screen,
                f"{tag}: '{prev}', no accept question", o.screen)
        T.check(o.armed == 0 and o.keys_used == 1 and has(o, "CONTINUE UNPINNED? Y/N"),
                f"{tag}: nothing armed; only CONTINUE UNPINNED? is asked")
        post(R, T, tag, o)
    # CHAIN FAIL: none either (as before)
    o = play(R, store="other", sflags=CHAINED, module="fail", keys=[N], body=False)
    T.check(o.verdict == PV_FAIL and "ACCEPT?" not in o.screen and o.armed == 0, "flagged record + CHAIN FAIL: no accept question")
    # an unflagged record (older file, or recorded unchecked) keeps the NOT CHECKED accept
    o = play(R, store="other", sflags=0, keys=[Y], file="missing", body=False)
    T.check(has(o, "CA NOT VERIFIED 60|ACCEPT? Y/N") and prev not in o.screen and o.armed == 1,
            "unflagged record + NOT CHECKED: the accept question, as before", o.screen)
    # first use under CHAIN OK writes the flag (the first-use case checks it too)
    o = play(R, keys=[])
    T.check(o.rec is not None and o.rec.flags == CHAINED, "first use under CHAIN OK writes the flagged record")


def redial_only(R):
    """The real https_redial arm with DNS failing: nothing dialled, so no ServerHello and no
    cert_pin_hs_keys; its tail is the real https_finish."""
    s = R.s
    s.wr(R.L("net_dns_resolve"), bytes([0x38, 0x60]))
    R.clear()
    R.keys([N])
    s.call("https_redial", timeout=D.FAST_TIMEOUT)
    return s.rd(R.L("p384_verdict"), 4)[0], text(s)


def case_redial(R, T):
    print(f"\n[R] per-dial state: a redial that fails before its ServerHello ({R.prod})")
    # KEY CHANGED + right name (the check runs, the policy asks), then N to the accept and Y to
    # CONTINUE UNPINNED: trust_post returns C=0 and the REAL boot.s redial arm runs; its DNS fails.
    o = play(R, store="other", keys=[N, Y], body=False, dns_fail=True)
    T.check(has(o, "UNPINNED"), "CHANGED, N, Y: the unpinned redial ran (its banner is on the screen)", o.screen)
    T.check(o.verdict == PV_NONE,
            "after the failed redial: no verdict (the stale CHANGED leaf was not checked a second time)",
            f"verdict {o.verdict} reason {o.reason:02X}")
    T.check(o.verdict == PV_NONE and "CHAIN" not in o.screen.split("UNPINNED", 1)[-1],
            "after the failed redial: no CHAIN text from a second check", o.screen)
    T.check(o.stash == bytes(2) and o.name_ok == 0, "the run consumed the stash length and the name verdict")
    # FIRST, recorded; then a dial that fails before its ServerHello
    o = play(R)
    T.check(o.rec is not None and o.stash == bytes(2) and o.name_ok == 0,
            "first use: the stash length and the name verdict are consumed by the check")
    v, scr = redial_only(R)
    T.check(v == PV_NONE and "CHAIN" not in scr and "CA NOT VERIFIED" not in scr,
            "FIRST, then a redial that fails before its ServerHello: no check, no verdict", f"verdict {v}: {scr}")
    # The redial arm's own `jsr p384_dial_reset`. The case above cannot see it: the arm also clears the
    # latch, which alone stops a FIRST check. CHANGED does not read the latch, so plant what a CHANGED
    # attempt leaves before the check consumes it, and redial.
    s = R.s
    n = len(D.leaf(HOST))
    s.wr(R.L("p384_stash_len"), [n & 255, n >> 8])
    s.wr(R.L("p384_name_ok"), [1])
    s.wr(R.L("cert_pin_status"), [0x80])
    assert s.rd(R.L("tp_mode"), 1)[0] != 4, "precondition: not TP_M_UNPINNED, which is never checked"
    R.sset("st_nbin", 0)
    v, scr = redial_only(R)
    T.check(v == PV_NONE and R.sget("st_nbin") == 0 and s.rd(R.L("cert_pin_status"), 1)[0] == 0,
            "a redial resets the failed attempt's CHANGED state: no check of its stash, verifier file unopened",
            f"verdict {v}, file reads {R.sget('st_nbin')}: {scr}")
    # the reset itself, on a dirty state
    s = R.s
    s.wr(R.L("p384_stash_len"), [0x34, 0x02])
    s.wr(R.L("p384_name_ok"), [1])
    s.wr(R.L("cert_pin_status"), [0x80])
    s.wr(R.L("p384_verdict"), [3, 0x42, 1, 1])
    s.call("p384_dial_reset")
    T.check(s.rd(R.L("p384_stash_len"), 2) == bytes(2) and s.rd(R.L("p384_name_ok"), 1)[0] == 0
            and s.rd(R.L("cert_pin_status"), 1)[0] == 0 and s.rd(R.L("p384_verdict"), 4) == bytes(4),
            "p384_dial_reset clears the stash length, name verdict, hook status and the outputs")
    tc = s.rd(R.L("tls_connect"), 40)
    j = bytes([0x20, R.L("p384_dial_reset") & 255, R.L("p384_dial_reset") >> 8])
    T.check(j in tc, "tls_connect (the trampolines' entry) runs the reset before any network activity")
    # an operator override is never checked
    o = play(R, unpinned=True)
    T.check(o.verdict == PV_NONE and o.nbin == 0 and o.written == 0 and "CHAIN" not in o.screen and o.body,
            "UNPINNED: the check never runs (verifier file untouched), nothing recorded, body shown", o.screen)


def case_way(R, T):
    print(f"\n[W] first use + CHAIN FAIL + Y: the redial's own request and body ({R.prod})")
    head = b"GET " + TYPED + b" HTTP/1.1\r\nHost: " + HOST.encode() + b"\r\n"
    # N: one fetch, whose response (longer than the typed path) overwrote http_resp_buf; no redial
    o = play(R, module="fail", keys=[N], way=True)
    T.check(o.sends == 1 and o.first_req[:len(head)] == head,
            "CHAIN FAIL, N: one request went out, `GET <typed path>`", f"sends {o.sends}: {bytes(o.first_req[:60])!r}")
    T.check("** UNPINNED" not in o.screen and not o.body and FIRSTRESP.decode() not in o.screen and o.deny == 1
            and o.written == 0 and o.rec is None,
            "CHAIN FAIL, N: no redial, no body (the first response is withheld), nothing recorded", o.screen)
    # Y: the first fetch's response overwrote the typed path in http_resp_buf; the redial must still ask for it
    o = play(R, module="fail", keys=[Y], way=True)
    T.check(o.sends == 2, "CHAIN FAIL, Y: two requests went out (the fetch and the redial)", f"sends {o.sends}: {o.screen}")
    T.check(o.first_req[:len(head)] == head, "the first request is `GET <typed path>` with the typed host",
            repr(bytes(o.first_req[:70])))
    T.check(o.last_req[:len(head)] == head,
            "the REDIAL's request is `GET <typed path>` with the typed host (not what the first response left in http_resp_buf)",
            repr(bytes(o.last_req[:70])))
    T.check(o.last_req == bytes(o.first_req[:o.first_len]), "the redial's request is the first request, byte for byte",
            repr(bytes(o.last_req)))
    T.check(has(o, "CHAIN FAIL 70", "KEY NOT RECORDED", "CONTINUE UNPINNED? Y/N", "** UNPINNED"),
            "the screen: CHAIN FAIL 70, KEY NOT RECORDED, CONTINUE UNPINNED? Y/N, the UNPINNED banner", o.screen)
    T.check(o.body and FIRSTRESP.decode() not in o.screen and o.deny == 0,
            "the redial's body is shown; the failed attempt's response never is", o.screen)
    T.check(o.written == 0 and o.rec is None and o.sa is None and o.sb is None and o.armed == 0 and o.verdict == PV_NONE,
            "nothing recorded, nothing armed, no verdict left over")
    post(R, T, "way", o)


def case_errors(R, T):
    print(f"\n[E] error exits and the border ({R.prod})")
    # a dial that never got a response: the typed path sits in http_resp_buf
    o = play(R, body=False, connected=0, hook=False)
    T.check(not o.typed and not o.body, "no response (handshake never ran): the typed path is not printed as a body", o.screen)
    o = play(R, body=False)                                    # handshake completed, request failed: no response
    T.check(o.verdict == PV_OK and o.rec is not None and not o.typed and not o.body,
            "handshake completed, no response: the key is recorded, the typed path is not printed as a body", o.screen)
    o = play(R, body=False, module="fail", keys=[N])
    T.check(not o.typed and not o.body, "CHAIN FAIL with no response: nothing printed as a body")
    # the border colour the screen had before the check is the one after it
    for tag, kw in (("CHAIN OK", {}), ("CHAIN FAIL", dict(module="fail", keys=[N]))):
        o = play(R, **kw)
        T.check(o.border == 0x02, f"{tag}: the border is back to the colour it had before the check ($02, not the constant)",
                f"${o.border:02X}")
    o = play(R, store="match")
    T.check(o.border == 0x02, "stored match: the border is untouched")

    # --- the handshake never completed: nothing is written, whatever the hook saw ---
    o = play(R, body=False, connected=0)                       # hook said FIRST, but no Finished exchange
    T.check(o.status == 2 and o.written == 0 and o.rec is None and o.sa is None and o.sb is None
            and o.keys_used == 0 and not o.overrun and "Y/N" not in o.screen and "A=YES" not in o.screen,
            "status FIRST, handshake not completed: no store write, no prompt shown, no key consumed",
            f"status {o.status} written {o.written} keys {o.keys_used} overrun {o.overrun}: {o.screen}")
    o = play(R, store="other", armed=2, body=False, connected=0)   # the armed-accept redial that died early
    T.check(o.status == 3 and o.written == 0 and o.rec is None and o.sb is None,
            "armed accept, handshake not completed: no store write", f"status {o.status} written {o.written}")
    T.check(o.armed == 0, "armed accept, handshake not completed: the armed state is spent", f"armed {o.armed}")

    # --- type-ahead: a key typed before a question was shown never answers it ---
    o = play(R, file="missing", keys=[N], typeahead=True)
    T.check(o.verdict == PV_NC and nv_has(o, "TRUST THIS KEY? Y/N") and o.keys_used == 1,
            "type-ahead (Y typed before TRUST THIS KEY?): the scripted key answered, not the buffer", f"keys {o.keys_used}: {o.screen}")
    T.check(o.written == 0 and o.rec is None and not o.body and o.deny == 1,
            "type-ahead: the buffered Y did not record the key or show the body")
    o = play(R, store="other", keys=[N, N], body=False, typeahead=True)
    T.check(has(o, "ACCEPT? Y/N") and o.keys_used == 2 and o.armed == 0 and has(o, "CONTINUE UNPINNED? Y/N"),
            "type-ahead (ACCEPT? then CONTINUE UNPINNED?): neither is answered by the buffer; nothing armed",
            f"keys {o.keys_used} armed {o.armed}: {o.screen}")
    T.check(o.written == 0 and not o.body, "type-ahead: nothing written, no body")

    # --- a withheld body must not linger; a later short body prints alone ---
    sx = R.s
    for tag, kw in (("CHAIN FAIL", dict(module="fail", keys=[N])), ("shown body", {})):
        o = play(R, **kw)
        withheld = tag == "CHAIN FAIL"
        buf0 = sx.rd(R.L("http_resp_buf"), 1)[0]
        ln = int.from_bytes(sx.rd(R.L("http_resp_len"), 2), "little")
        kind = sx.rd(R.L("p384_body_kind"), 1)[0]
        if withheld:
            T.check(o.deny == 1 and buf0 == 0 and ln == 0 and kind == BK_NONE,
                    "denied body: the buffer start is NUL, the length 0 and the kind spent",
                    f"buf[0] ${buf0:02X} len {ln} kind {kind}")
        sx.wr(R.L("http_resp_buf"), b"NEW")                  # a short plain-HTTP body over what is left of the old one
        sx.wr(R.L("http_resp_len"), [3, 0])
        R.clear()
        sx.call("print_resp_body", timeout=60.0)
        scr = text(sx)
        T.check("NEW" in scr and "YTEXT" not in scr and "BODY" not in scr,
                f"{tag}, then a short body: only the new body is printed", scr)

    # --- comb: the cold bank refuses trust_post ---
    if R.prod == "comb":
        o = play(R, cold_refuse=True)
        T.check(has(o, "COLD BANK FAIL"), "cold bank refusal: COLD BANK FAIL reported", o.screen)
        T.check(not o.body and o.deny == 1, "cold bank refusal: the body stays withheld (boot's fail-closed preset)",
                f"body {o.body} deny {o.deny}")
        T.check(o.written == 0 and o.rec is None and o.sa is None and o.sb is None,
                "cold bank refusal: nothing is recorded")


def case_combined(R, T):
    print(f"\n[X] first use through the real P-384 module and the real policy ({R.prod})")
    o = play(R, module=None, keys=[N], slow=True)
    T.check(o.status == 2 and o.verdict == PV_OK and o.reason == 0 and has(o, "CHAIN OK LETSENCRYPT YE2"),
            "real wikipedia leaf: the real module says CHAIN OK LETSENCRYPT YE2", f"{o.status}/{o.verdict}/{o.reason:02X}: {o.screen}")
    T.check(o.keys_used == 0 and "Y/N" not in o.screen, "no question asked")
    T.check(o.rec is not None and o.rec.spki == o.want_got and o.rec.mode == TS.MODE_TOFU and o.rec.flags == CHAINED,
            "the key is recorded (TOFU) WITH the CA-verified flag")
    T.check(o.body and o.deny == 0, "the body is shown")
    post(R, T, "combined CHAIN OK", o)
    ye1 = D.leaf("en.wikipedia.org-ye1")        # today's wikipedia leaf: issuer Let's Encrypt YE1 (anchor 2)
    o = play(R, module=None, leaf=ye1, keys=[N], slow=True)
    T.check(o.status == 2 and o.verdict == PV_OK and o.reason == 0 and has(o, "CHAIN OK LETSENCRYPT YE1"),
            "real wikipedia YE1 leaf: the real module says CHAIN OK LETSENCRYPT YE1", f"{o.status}/{o.verdict}/{o.reason:02X}: {o.screen}")
    T.check(o.rec is not None and o.rec.flags == CHAINED, "YE1: the key is recorded WITH the CA-verified flag")
    post(R, T, "combined CHAIN OK (YE1)", o)
    o = play(R, module=None, leaf=D.flip_sig_bit(D.leaf(HOST)), keys=[N], slow=True)
    T.check(o.verdict == PV_FAIL and has(o, "CHAIN FAIL 70") and "CHAIN OK" not in o.screen,
            "one signature bit flipped: the real module says CHAIN FAIL 70", f"{o.verdict}/{o.reason:02X}: {o.screen}")
    T.check(o.written == 0 and o.rec is None and not o.body and o.deny == 1, "...nothing recorded, no body")
    post(R, T, "combined CHAIN FAIL", o)


# =============================================================================
def check_anchor_order(T):
    """The resident name table (src/p384_driver.s) names the ring's anchors in the ring's table order
    (tools/integration/build_p384_ring.sh): index i of the table is name i, P_ANCHORS is their count,
    and each name ends in the CN of the anchor certificate (YE2, E36, YE1, YE3). Host-only."""
    import re
    from cryptography import x509
    from cryptography.x509.oid import NameOID
    src = open(os.path.join(ROOT, "src", "p384_driver.s")).read()
    names = re.findall(r'^p_anchor\d*:\s*\n\s*\.byte "([^"]+)", 0|^p_anchor_names:\s*\n\s*\.byte "([^"]+)", 0', src, re.M)
    names = [a or b for a, b in names]
    count = int(re.search(r"^P_ANCHORS = (\d+)", src, re.M).group(1))
    sh = open(os.path.join(ROOT, "tools", "integration", "build_p384_ring.sh")).read()
    order = re.findall(r'(?:ext:)?\$AN/([a-z0-9-]+)\.pem', re.search(r'^ANCHORS="([^"]*)"', sh, re.M).group(1))
    T.check(order == ["letsencrypt-ye2", "sectigo-dv-e36", "letsencrypt-ye1", "letsencrypt-ye3"],
            "ring anchor order: YE2 = 0, Sectigo E36 = 1, YE1 = 2, YE3 = 3 (earlier indices never move)", str(order))
    T.check(count == len(order) == len(names), f"P_ANCHORS = {count} = the ring's {len(order)} anchors = {len(names)} resident names", str(names))
    want = {"letsencrypt-ye2": "LETSENCRYPT YE2", "sectigo-dv-e36": "SECTIGO E36",
            "letsencrypt-ye1": "LETSENCRYPT YE1", "letsencrypt-ye3": "LETSENCRYPT YE3"}
    for i, (stem, nm) in enumerate(zip(order, names)):
        c = x509.load_pem_x509_certificate(open(os.path.join(ROOT, "tools", "p384_ring", "anchors", stem + ".pem"), "rb").read())
        cn = c.subject.get_attributes_for_oid(NameOID.COMMON_NAME)[0].value
        T.check(nm == want[stem] and nm.endswith(" " + cn.split()[-1]),
                f"resident name {i} '{nm}' is anchor certificate {stem} (subject CN={cn})")


def run(prod, T, only):
    if "O" in only:
        check_anchor_order(T)
    if not os.environ.get("C64_SKIP_BUILD") and not os.environ.get("P384_TEST_BUILD_DIR"):
        D.build(prod)
    D.check_build_date()
    have = set()
    for line in open(D.tm.LABELS_PATH):
        p = line.split()
        if len(p) >= 3:
            have.add(p[2].lstrip("."))
    need = D.NEEDED + NEEDED + (["p384_stashed", "p384_need_pre", "p384_stash_pristine"] if prod == "comb" else [])
    missing = [n for n in need if n not in have]
    if missing:
        T.check(False, "this build has the step-5 symbols", "missing: " + ", ".join(missing))
        return
    with Session(prg=D.PRG) as s:
        try:
            R = PRig(s, T, prod)
            s.call("sqtab_init")
            if "F" in only:
                case_first(R, T)
            if "S" in only:
                case_slot(R, T)
            if "M" in only:
                case_match(R, T)
            if "C" in only:
                case_changed(R, T)
            if "A" in only:
                case_accept(R, T)
            if "D" in only:
                case_downgrade(R, T)
            if "R" in only:
                case_redial(R, T)
            if "W" in only:
                case_way(R, T)
            if "E" in only:
                case_errors(R, T)
            if "X" in only:
                case_combined(R, T)
        except D.Abort:
            print("  (the VICE session is unusable after a call that never returned; this product's run ends here)")


def main():
    os.chdir(ROOT)
    which = "both"
    if "--product" in sys.argv:
        which = sys.argv[sys.argv.index("--product") + 1]
    only = set("FSMCADREWXO")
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
        tp += T.passed
        tf += T.failed
    sys.exit(verdict(tp, tf, certifies="the P-384 chain check's trust policy (step 5)"))


if __name__ == "__main__":
    main()
