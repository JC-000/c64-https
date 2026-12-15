#!/usr/bin/env python3
"""test_p384_ring.py - phase A of the post-session chain check (the ring image).

Step 3 of the chain check. Nothing here is linked into a PRG: `make ...
p384-ring` links src/ring/ring.s (strict DER walk, binding, anchors, dates,
SHA-384, signature parse) behind the P-384 module's own bytes at $C000. This
test loads that image into a VICE session of a built uci product (TRUST_STORE=1
PQ_HYBRID=1, onchip AND comb), stages a leaf in the stash ($D000, read with
$01=$34), calls `ring_phase_a`, and reads the verdict and the verify struct.
Every verdict asserted comes from the 6502 code; every expectation is written
by hand in the case table AND computed by tools/p384_ring_model.py, and the
digest / r / s of real leaves come from `cryptography`, an independent oracle.

  [R]  real leaves (production image): wikipedia (YE2 fixture), lwn,
       browserleaks -> Let's Encrypt YE2 (anchor 0, P-384), github -> Sectigo DV
       E36 (anchor 1, P-256), wikipedia's current leaf -> Let's Encrypt YE1
       (anchor 2), letsencrypt.org -> YE1 too, a YE1 leaf renamed to the unpinned
       YE4 -> NOT CHECKED. Anchor 3 is YE3 (no server issues from it yet; selection is
       tested on a constructed leaf in [I]). Dates on and off. The three P-384
       anchors' Names and keys live in the anchor extent (loaded at $A000 by
       `Ring.load`, as the driver does), E36's in the image.
  [H]  the trailing-SPKI proof of concept and the 20 hostile variants the walk
       was specified against, plus DER hostility beyond them (test image: it
       carries one extra anchor, the public TEST CA "TYE2").
  [D]  dates, table-driven: notBefore/notAfter +-1 and 2 days, month / year /
       leap-day / century rollovers, UTCTime pivot, malformed dates, clock
       before the build date, malformed clock replies.
  [T]  tp_got: the 6502 key scanner's hash equals the model's scanner window on
       every real leaf and hostile variant (the binding input is real).
  [I]  integration: phase A's digest, r, s and anchor key -> step 2's P-384
       module in the same session -> ACCEPTED for a genuine leaf; one tbs byte
       flipped -> phase A still CONTINUE, verify REJECTS; then the pristine
       P-256 slot is restored and its hash checked.

Run it red first: P384_RING_IMAGE / P384_RING_TEST_IMAGE / P384_RING_ENTRY
point the suite at another image (a stub that always says CONTINUE).

Usage:  python3 tools/test_p384_ring.py [--product onchip|comb|both]
Environment: C64_SKIP_BUILD=1 reuses build/ + build/p384 (one product);
             P384_RING_NO_VERIFY=1 skips [I]'s ~90 s verify runs.
"""
import datetime
import hashlib
import json
import os
import subprocess
import sys
import time

from c64_test_harness import (
    Labels, ViceInstanceManager, read_bytes, write_bytes, jsr, wait_for_text, goto,
)

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from _vice_helpers import default_vice_config, menu_wait  # noqa: E402
from _skip_policy import verdict  # noqa: E402
import test_ecdsa_kat_oracle as kat  # noqa: E402
import test_curve_refusal as curve_refusal  # noqa: E402
import p384_ring_model as M  # noqa: E402
from p384_ring_model import (  # noqa: E402
    tlv, oid, name, rdn, ALG384, ALG256, IF, ring_model, tp_model, pem_to_der, cert_parts,
    der_name_of, scanner_window,
)

from cryptography import x509  # noqa: E402
from cryptography.hazmat.primitives import hashes, serialization  # noqa: E402
from cryptography.hazmat.primitives.asymmetric import ec  # noqa: E402
from cryptography.hazmat.primitives.asymmetric.utils import decode_dss_signature  # noqa: E402

ROOT = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..")
PRG_PATH = os.path.join(ROOT, "build", "c64-https.prg")
LABELS_PATH = os.path.join(ROOT, "build", "labels.txt")
MOD_DIR = os.environ.get("P384_MOD_DIR") or os.path.join(ROOT, "build", "p384")   # (mutant runs point this at a scratch copy)
RING_DIR = os.path.join(ROOT, "tools", "p384_ring")
BUILD_DATE = datetime.date(2026, 1, 1)          # forced into the build (P384_BUILD_DATE)
CLOCK_OK = "2026/12/09 12:00:00"

PRODUCTS = {
    "onchip": ["BACKEND=uci", "USE_NISTCURVES_ONCHIP=1", "TRUST_STORE=1", "PQ_HYBRID=1"],
    "comb": ["BACKEND=uci", "USE_NISTCURVES_ONCHIP_COMB=1", "TRUST_STORE=1", "PQ_HYBRID=1"],
}
TRAMP, FLAG, TODPRE, TODPOST = 0x0334, 0x03A8, 0x03A0, 0x03A4
TEST_DATA_ADDR = 0xE000
EXT_ADDR = 0xA000                   # the anchor extent (tls_rec_buf): cfg/p384-ring.cfg EXT
NTSC_JIFFY_HZ = 60.0


def log(msg=""):
    print(msg, flush=True)


class Counter:
    def __init__(self, name):
        self.name, self.passed, self.failed = name, 0, 0
        self.fails = []
        self.host_passed = self.host_failed = 0     # checks that never touch the 6502

    def check(self, ok, what, detail="", host=False):
        if ok:
            self.passed += 1
            self.host_passed += host
        else:
            self.failed += 1
            self.host_failed += host
            self.fails.append(what)
        log(f"  [{'PASS' if ok else 'FAIL'}] {what}" + (f"  ({detail})" if detail else ""))
        return ok


# ---------------------------------------------------------------------------
# Certificate construction (synthetic leaves signed by the public TEST CA)
# ---------------------------------------------------------------------------
TEST_CA = ec.derive_private_key(0xCA384, ec.SECP384R1())
OTHER_CA = ec.derive_private_key(0xBADCA, ec.SECP384R1())
VICTIM256 = ec.derive_private_key(0x51C72, ec.SECP256R1())
VICTIM384 = ec.derive_private_key(0x51C71, ec.SECP384R1())
ATTACKER = ec.derive_private_key(0xA77AC, ec.SECP256R1())
VICTIM, EVIL = "www.foo.invalid", "evil.example"
ANCHOR_NAME = der_name_of(os.path.join(RING_DIR, "test", "test-anchor.pem"), "subject")


def spki_der(k):
    return k.public_key().public_bytes(serialization.Encoding.DER,
                                       serialization.PublicFormat.SubjectPublicKeyInfo)


def utc(s):
    return tlv(0x17, s.encode())


def gen(s):
    return tlv(0x18, s.encode())


VALID_DEFAULT = tlv(0x30, utc("260601000000Z") + utc("270601000000Z"))
san = lambda *hosts: tlv(0x30, oid("551d11") + tlv(0x04, tlv(0x30, b"".join(tlv(0x82, h.encode()) for h in hosts))))
unk_ext = lambda payload: tlv(0x30, oid("2b0601040182e75a01") + tlv(0x04, payload))


def tbs_der(cn, spki, exts, *, issuer=None, version=True, sigalg=ALG384, validity=VALID_DEFAULT,
            subject=None, uids=b"", serial=None, extra=b""):
    body = (tlv(0xA0, tlv(0x02, b"\x02")) if version else b"")
    body += serial if serial is not None else tlv(0x02, bytes.fromhex("0123456789abcdef0123456789abcdef"))
    body += sigalg + (issuer if issuer is not None else ANCHOR_NAME) + validity
    body += subject if subject is not None else name(rdn("550403", cn))
    body += spki + uids
    if exts is not None:
        body += tlv(0xA3, tlv(0x30, b"".join(exts)))
    return tlv(0x30, body + extra)


def sig_der(tbs, ca=TEST_CA, h=hashes.SHA384()):
    return decode_dss_signature(ca.sign(tbs, ec.ECDSA(h, deterministic_signing=True)))


def int_enc(v, *, pad=0, longform=False):
    b = v.to_bytes((v.bit_length() + 8) // 8 or 1, "big")
    b = b"\x00" * pad + b
    return (bytes([0x02, 0x81, len(b)]) + b) if longform else tlv(0x02, b)


def cert(tbs, *, ca=TEST_CA, outer_alg=ALG384, h=hashes.SHA384(), sig_junk=b"", fourth=b"",
         pad=0, longform=False, outer_hdr=None, sigseq=None, bitstring=None):
    r, s = sig_der(tbs, ca, h)
    seq = sigseq if sigseq is not None else tlv(0x30, int_enc(r, pad=pad, longform=longform)
                                                + int_enc(s, pad=pad, longform=longform))
    bs = bitstring if bitstring is not None else tlv(0x03, b"\x00" + seq + sig_junk)
    body = tbs + outer_alg + bs + fourth
    if outer_hdr == "83":
        return bytes([0x30, 0x83, 0, len(body) >> 8, len(body) & 0xFF]) + body
    if outer_hdr == "indef":
        return bytes([0x30, 0x80]) + body + b"\x00\x00"
    return tlv(0x30, body)


def leaf256(**kw):
    return cert(tbs_der(VICTIM, spki_der(VICTIM256), [san(VICTIM)], **kw))


# ---------------------------------------------------------------------------
# The VICE side
# ---------------------------------------------------------------------------
def tod_seconds(b):
    h, m, s = (b[0] & 0x1F) // 16 * 10 + (b[0] & 0x0F), (b[1] >> 4) * 10 + (b[1] & 15), (b[2] >> 4) * 10 + (b[2] & 15)
    return ((h % 12) * 60 + m) * 60 + s + (b[3] & 15) / 10.0


class Ring:
    """One VICE session: run phase A on staged stashes."""

    def __init__(self, t, labels, entry, cpu01):
        self.t, self.labels, self.entry, self.cpu01 = t, labels, entry, cpu01
        self.stage = labels["cert_buf"]

    def load(self, image, data=None, ext=None):
        for i in range(0, len(image), 0x400):
            write_bytes(self.t, 0xC000 + i, image[i:i + 0x400])
        if ext:
            write_bytes(self.t, EXT_ADDR, ext)
        if data:
            write_bytes(self.t, TEST_DATA_ADDR, data)

    def run(self, stash, tp, clock, length=None, timeout=900.0, decimal=False):
        t = self.t
        ln = len(stash) if length is None else length
        buf = bytes(stash[:2048]) + b"\xEE" * max(0, 2048 - len(stash))
        write_bytes(t, self.stage, buf)
        ck = clock.encode() if isinstance(clock, str) else clock
        block = bytes([ln & 0xFF, ln >> 8, 0 if ck is None else 1]) + (ck.ljust(19, b"\x00")[:19] if ck is not None else b"\x00" * 19)
        assert len(block) == 22
        write_bytes(t, IF["RING_LEN"], block + tp)
        write_bytes(t, IF["RING_VERDICT"], b"\x77" * 6)
        write_bytes(t, IF["RING_R"], b"\xA5" * 240)
        s = self.stage
        code = bytearray()
        for i, a in enumerate((0xDC0B, 0xDC0A, 0xDC09, 0xDC08)):
            code += bytes([0xAD, a & 0xFF, a >> 8, 0x8D, (TODPRE + i) & 0xFF, TODPRE >> 8])
        code += bytes([0x78, 0xF8 if decimal else 0xD8, 0xA9, 0x34, 0x85, 0x01,
                       0xA9, s & 0xFF, 0x85, 0xFB, 0xA9, s >> 8, 0x85, 0xFC,
                       0xA9, 0x00, 0x85, 0xFD, 0xA9, 0xD0, 0x85, 0xFE, 0xA2, 0x08,
                       0xA0, 0x00, 0xB1, 0xFB, 0x91, 0xFD, 0xC8, 0xD0, 0xF9,
                       0xE6, 0xFC, 0xE6, 0xFE, 0xCA, 0xD0, 0xF0,
                       0x20, self.entry & 0xFF, self.entry >> 8,
                       0xA9, self.cpu01, 0x85, 0x01, 0xD8, 0x58])
        for i, a in enumerate((0xDC0B, 0xDC0A, 0xDC09, 0xDC08)):
            code += bytes([0xAD, a & 0xFF, a >> 8, 0x8D, (TODPOST + i) & 0xFF, TODPOST >> 8])
        here = TRAMP + len(code)
        code += bytes([0xA9, 0xFF, 0x8D, FLAG & 0xFF, FLAG >> 8, 0x4C, (here + 5) & 0xFF, (here + 5) >> 8])
        assert TRAMP + len(code) < TODPRE
        write_bytes(t, TRAMP, bytes(code))
        write_bytes(t, FLAG, b"\x00")
        goto(t, TRAMP)
        deadline = time.time() + timeout
        while time.time() < deadline:
            time.sleep(0.15)
            try:
                if read_bytes(t, FLAG, 1)[0] == 0xFF:
                    break
                t.resume()
            except Exception:
                continue
        else:
            raise TimeoutError("phase A did not return (hang): emulated-time bound exceeded")
        pre, post = read_bytes(t, TODPRE, 4), read_bytes(t, TODPOST, 4)
        res = read_bytes(t, IF["RING_VERDICT"], 6)
        out = dict(verdict=M.RV_NAME.get(res[0], "?%02X" % res[0]), reason=res[1], anchor=res[2],
                   clockf=res[3], diglen=res[4], kind=res[5],
                   emu=(tod_seconds(post) - tod_seconds(pre)) % (12 * 3600))
        out["reason_name"] = M.REASON_NAME.get(res[1])
        out["r"] = int.from_bytes(read_bytes(t, IF["RING_R"], 48), "big")
        out["s"] = int.from_bytes(read_bytes(t, IF["RING_S"], 48), "big")
        out["digest"] = bytes(read_bytes(t, IF["RING_H"], res[4])) if res[4] in (32, 48) else None
        return out


# ---------------------------------------------------------------------------
# Expectations
# ---------------------------------------------------------------------------
def load_anchor(path):
    der = pem_to_der(path)
    parts = cert_parts(der)
    c = x509.load_der_x509_certificate(der)
    pub = c.public_key()
    nums = pub.public_numbers()
    size = (pub.curve.key_size + 7) // 8
    key = nums.x.to_bytes(size, "big") + nums.y.to_bytes(size, "big")
    return parts["fields"]["subject"], (0 if pub.curve.name == "secp384r1" else 1), key


def model_anchors(with_test):
    out = [load_anchor(os.path.join(RING_DIR, "anchors", "letsencrypt-ye2.pem")),
           load_anchor(os.path.join(RING_DIR, "anchors", "sectigo-dv-e36.pem")),
           load_anchor(os.path.join(RING_DIR, "anchors", "letsencrypt-ye1.pem")),
           load_anchor(os.path.join(RING_DIR, "anchors", "letsencrypt-ye3.pem"))]
    if with_test:
        out.append(load_anchor(os.path.join(RING_DIR, "test", "test-anchor.pem")))
    return out


def tp_for(entry):
    return tp_model(entry) or b"\x00" * 32


class Case:
    def __init__(self, id, desc, entry, expect, clock=None, tp=None, length=None, anchor=None):
        self.id, self.desc, self.entry, self.expect = id, desc, entry, expect
        self.clock, self.tp, self.length, self.anchor = clock, tp, length, anchor


def run_case(res, ring, c, anchors, show_time=False):
    tp = c.tp if c.tp is not None else tp_for(c.entry)
    got = ring.run(c.entry, tp, c.clock, c.length)
    ev, er = c.expect
    model = ring_model(c.entry[:c.length] if c.length is not None and c.length < len(c.entry) else c.entry,
                       tp, anchors, c.clock, BUILD_DATE, stash_len=c.length if (c.length == 0 or (c.length or 0) > 2048) else None)
    ok = got["verdict"] == ev and (er is None or got["reason_name"] == er)
    mok = model["verdict"] == ev and (er is None or model["reason"] == er)
    detail = f"{got['verdict']}" + (f"/{got['reason_name']}" if got["reason"] else "") + (
        f", {got['emu']:.1f} s emu" if show_time else "")
    res.check(ok, f"{c.id}: {c.desc}", detail + ("" if ok else f"; wanted {ev}/{er}"))
    res.check(mok, f"{c.id}: model agrees with the hand-written expectation",
              "" if mok else f"model {model['verdict']}/{model['reason']} vs {ev}/{er}", host=True)
    if ev == "CONTINUE" and ok:
        want_anchor = model["anchor"]
        res.check(got["anchor"] == want_anchor and got["clockf"] == model["clockf"],
                  f"{c.id}: anchor index {got['anchor']}, clock flag {got['clockf']}")
        res.check(got["digest"] == model["digest"] and got["r"] == model["r"] and got["s"] == model["s"],
                  f"{c.id}: digest, r, s equal the model's (host hashlib / DER parse)")
    elif got["verdict"] == "CHAIN FAIL" or got["verdict"] == "NOT CHECKED":
        res.check(got["anchor"] == model["anchor"],
                  f"{c.id}: anchor index on {got['verdict']} = {got['anchor']} (model {model['anchor']})")
    return got


# ---------------------------------------------------------------------------
# Case tables
# ---------------------------------------------------------------------------
def real_cases():
    cases = []
    fx = os.path.join(RING_DIR, "fixtures")
    for host, exp in (("en.wikipedia.org", ("CONTINUE", None)), ("lwn.net", ("CONTINUE", None)),
                      ("browserleaks.com", ("CONTINUE", None)), ("github.com", ("CONTINUE", None)),
                      ("letsencrypt.org", ("CONTINUE", None))):       # issuer YE1: anchor 2
        der = pem_to_der(os.path.join(fx, f"leaf-{host}.pem"))
        cases.append(Case(f"R {host}", "real leaf, clock set", der, exp, clock=CLOCK_OK))
        cases.append(Case(f"R {host} (no clock)", "real leaf, no clock", der, exp, clock=None))
    ye1 = pem_to_der(os.path.join(fx, "leaf-en.wikipedia.org-ye1.pem"))   # valid 2026-12-03 .. 2027-03-03
    cases += [Case("R en.wikipedia.org YE1", "real leaf, issuer Let's Encrypt YE1 (anchor 2), clock set", ye1,
                   ("CONTINUE", None), clock=CLOCK_OK),
              Case("R en.wikipedia.org YE1 (no clock)", "same, no clock", ye1, ("CONTINUE", None), clock=None)]
    cases.append(Case("R en.wikipedia.org YE4", "real YE1 leaf renamed to the unpinned issuer YE4", 
                      patch_issuer(ye1, b"YE1", b"YE4"), ("NOT CHECKED", "RN_NOANCHOR"), clock=CLOCK_OK))
    wiki = pem_to_der(os.path.join(fx, "leaf-en.wikipedia.org.pem"))     # valid 2026-10-04 .. 2027-01-02
    cases += [
        Case("R wiki +0", "clock on notAfter day", wiki, ("CONTINUE", None), clock="2027/01/02 23:59:59"),
        Case("R wiki +1", "clock one day after notAfter (zone slack)", wiki, ("CONTINUE", None), clock="2027/01/03 00:00:01"),
        Case("R wiki +2", "clock two days after notAfter", wiki, ("CHAIN FAIL", "RR_EXPIRED"), clock="2027/01/04 00:00:00"),
        Case("R wiki skipped", "clock before the build date: today = build date, CLOCK NOT SET",
             wiki, ("CONTINUE", None), clock="2025/12/31 23:59:59"),
    ]
    return cases


def p256_cases():
    """Kind 1 (Sectigo E36, P-256 / SHA-256), built from the real github.com leaf."""
    gh = pem_to_der(os.path.join(RING_DIR, "fixtures", "leaf-github.com.pem"))
    gcp = cert_parts(gh)
    gtp = hashlib.sha256(gcp["fields"]["spki"]).digest()
    tbs = gcp["tbs"]
    r0, s0 = decode_dss_signature(x509.load_der_x509_certificate(gh).signature)

    def with_sig(seq):
        return tlv(0x30, tbs + gcp["outer_alg"] + tlv(0x03, b"\x00" + seq))
    r33 = bytes([0x01]) + r0.to_bytes(32, "big")
    cases = [
        Case("P256 r33", "kind 1: r of 33 bytes without a leading zero (positive, too long for P-256)",
             with_sig(tlv(0x30, tlv(0x02, r33) + int_enc(s0))), ("CHAIN FAIL", "RR_INT"), tp=gtp),
        Case("P256 s48", "kind 1: s of 48 bytes (fits P-384, not P-256)",
             with_sig(tlv(0x30, int_enc(r0) + tlv(0x02, b"\x7f" + bytes(47)))), ("CHAIN FAIL", "RR_INT"), tp=gtp),
        Case("P256 alg384", "kind 1: ecdsa-with-SHA384 (both TLVs) under the Sectigo P-256 anchor",
             tlv(0x30, tbs.replace(ALG256, ALG384, 1) + ALG384 + gcp["sig"]), ("CHAIN FAIL", "RR_ALGTYPE"), tp=gtp),
        Case("P256 bind", "kind 1: tp_got one bit off", gh, ("CHAIN FAIL", "RR_BIND"),
             tp=bytes([gtp[0] ^ 1]) + gtp[1:]),
    ]
    for clock, v in (("2026/10/28", ("CHAIN FAIL", "RR_NOTYET")), ("2026/10/29", ("CONTINUE", None)),
                     ("2027/01/28", ("CONTINUE", None)), ("2027/01/29", ("CHAIN FAIL", "RR_EXPIRED"))):
        cases.append(Case(f"P256 date {clock}", f"kind 1: github leaf valid 2026-10-30..2027-01-27, clock {clock}",
                          gh, v, clock=clock + " 12:00:00", tp=gtp))
    return cases


def bind_cases():
    """tp_got with ONE byte flipped, each of the 32 positions, on a real leaf."""
    wiki = pem_to_der(os.path.join(RING_DIR, "fixtures", "leaf-en.wikipedia.org.pem"))
    good = hashlib.sha256(cert_parts(wiki)["fields"]["spki"]).digest()
    out = []
    for i in range(32):
        tp = good[:i] + bytes([good[i] ^ 0x80]) + good[i + 1:]
        out.append(Case(f"BIND byte {i}", f"wikipedia leaf, tp_got byte {i} flipped", wiki, ("CHAIN FAIL", "RR_BIND"), tp=tp))
    return out


def hostile_cases():
    cases = []
    A_SPKI, V256, V384 = spki_der(ATTACKER), spki_der(VICTIM256), spki_der(VICTIM384)
    fake_san = tlv(0xA3, tlv(0x30, san(VICTIM)))
    g256 = tbs_der(VICTIM, V256, [san(VICTIM)])
    g384 = tbs_der(VICTIM, V384, [san(VICTIM)])
    evil = tbs_der(EVIL, A_SPKI, [san(EVIL)])
    add = lambda i, d, e, v, r=None: cases.append(Case(i, d, e, (v, r)))
    add("0a", "control: honest anchor-signed P-256 leaf", cert(g256), "CONTINUE")
    add("0b", "control: honest leaf, issuer not pinned (other CA)",
        cert(tbs_der(VICTIM, V256, [san(VICTIM)], issuer=name(rdn("550403", "Other CA"))), ca=OTHER_CA),
        "NOT CHECKED", "RN_NOANCHOR")
    add("PoC", "trailing-SPKI proof of concept: genuine P-384 leaf + attacker SPKI after the outer SEQUENCE",
        cert(g384) + A_SPKI, "CHAIN FAIL", "RR_OUTER")
    add("1b", "attacker SPKI as a 4th element INSIDE the outer SEQUENCE", cert(g384, fourth=A_SPKI), "CHAIN FAIL", "RR_TOP")
    add("1c", "attacker SPKI as junk after the Sig-Value inside the BIT STRING", cert(g384, sig_junk=A_SPKI),
        "CHAIN FAIL", "RR_BIND")
    add("1d", "attacker SPKI as parameters inside the outer signatureAlgorithm",
        cert(g384, outer_alg=tlv(0x30, oid("2a8648ce3d040303") + A_SPKI)), "CHAIN FAIL", "RR_ALG")
    add("1e", "genuine P-256 leaf, attacker SPKI as 4th element", cert(g256, fourth=A_SPKI), "CHAIN FAIL", "RR_TOP")
    add("2a", "attacker's own anchor-signed cert, fake SAN=victim as 4th outer element",
        cert(evil, fourth=fake_san), "CHAIN FAIL", "RR_TOP")
    add("2b", "same, fake SAN after the Sig-Value inside the BIT STRING", cert(evil, sig_junk=fake_san),
        "CHAIN FAIL", "RR_SIG")
    add("2c", "same, fake SAN inside the outer signatureAlgorithm",
        cert(evil, outer_alg=tlv(0x30, oid("2a8648ce3d040303") + fake_san)), "CHAIN FAIL", "RR_ALG")
    add("2d", "attacker's own anchor-signed cert, unmodified (name check is the resident code's job)",
        cert(evil), "CONTINUE")
    add("3a", "victim leaf with a duplicate attacker SPKI in an extension AFTER the real SPKI",
        cert(tbs_der(VICTIM, V256, [san(VICTIM), unk_ext(A_SPKI)])), "CONTINUE")
    add("3b", "attacker SPKI planted BEFORE the real one (subject O)",
        cert(tbs_der(VICTIM, V256, [san(VICTIM)],
                     subject=name(tlv(0x31, tlv(0x30, oid("55040a") + tlv(0x0C, A_SPKI))), rdn("550403", VICTIM)))),
        "CHAIN FAIL", "RR_BIND")
    add("3c", "victim P-384 leaf with an attacker P-256 SPKI in an extension",
        cert(tbs_der(VICTIM, V384, [san(VICTIM), unk_ext(A_SPKI)])), "CHAIN FAIL", "RR_BIND")
    add("4a", "outer SEQUENCE length in 4-byte long form (30 83 00 hi lo)", cert(g256, outer_hdr="83"),
        "CHAIN FAIL", "RR_OUTER")
    add("4b", "outer SEQUENCE indefinite length", cert(g256, outer_hdr="indef"), "CHAIN FAIL", "RR_OUTER")
    add("4c", "signature INTEGERs re-encoded with long-form lengths (02 81 nn)", cert(g256, longform=True),
        "CHAIN FAIL", "RR_INT")
    add("4d", "signature INTEGERs with ONE extra leading zero", cert(g256, pad=1), "CHAIN FAIL", "RR_INT")
    add("4e", "signature INTEGERs with THREE extra leading zeros", cert(g256, pad=3), "CHAIN FAIL", "RR_INT")
    nm = V256[:23] + b"\x03\x81\x42" + V256[25:]
    nm = bytes([0x30, len(nm) - 2]) + nm[2:]
    add("4f", "SPKI BIT STRING length in long form (03 81 42): the scanner's window is not the SPKI TLV",
        cert(tbs_der(VICTIM, nm, [san(VICTIM)])), "CHAIN FAIL", "RR_BIND")
    add("5a", "outer signatureAlgorithm rewritten to ecdsa-with-SHA256", cert(g256, outer_alg=ALG256),
        "CHAIN FAIL", "RR_ALG")
    add("5b", "outer ecdsa-with-SHA384 with explicit NULL parameters",
        cert(g256, outer_alg=tlv(0x30, oid("2a8648ce3d040303") + b"\x05\x00")), "CHAIN FAIL", "RR_ALG")
    add("5c", "both algorithms ecdsa-with-SHA256 under a P-384 anchor",
        cert(tbs_der(VICTIM, V256, [san(VICTIM)], sigalg=ALG256), outer_alg=ALG256, h=hashes.SHA256()),
        "CHAIN FAIL", "RR_ALGTYPE")
    add("6a", "issuer Name with PrintableString where the anchor has UTF8String",
        cert(tbs_der(VICTIM, V256, [san(VICTIM)],
                     issuer=name(rdn("550406", "US"), rdn("55040a", "Test Encrypt", 0x13), rdn("550403", "TYE2", 0x13)))),
        "NOT CHECKED", "RN_NOANCHOR")
    add("6b", "attacker self-signed for the victim, issuer unpinned",
        cert(tbs_der(VICTIM, A_SPKI, [san(VICTIM)], issuer=name(rdn("550403", VICTIM))), ca=OTHER_CA),
        "NOT CHECKED", "RN_NOANCHOR")
    add("6c", "attacker cert, issuer bytes = the anchor's Name, signed by the attacker's CA (phase B must reject)",
        cert(tbs_der(VICTIM, A_SPKI, [san(VICTIM)]), ca=OTHER_CA), "CONTINUE")
    add("7a", "anchor-signed X.509 v1 (no version, no extensions)",
        cert(tbs_der(VICTIM, V256, None, version=False)), "CONTINUE")
    add("7b", "v3 with issuerUniqueID + subjectUniqueID before the extensions",
        cert(tbs_der(VICTIM, V256, [san(VICTIM)], uids=tlv(0x81, b"\x00\x01\x02") + tlv(0x82, b"\x00\x03\x04"))),
        "CONTINUE")
    return cases


def der_cases():
    """DER hostility beyond the 20 variants. Each ends in a verdict, never a hang."""
    cases = []
    V256 = spki_der(VICTIM256)
    g = tbs_der(VICTIM, V256, [san(VICTIM)])
    good = cert(g)
    add = lambda i, d, e, v, r=None, **kw: cases.append(Case("DER " + i, d, e, (v, r), **kw))

    # tbs content (header stripped), for header surgery
    hl = 2 if g[1] < 0x80 else 2 + (g[1] & 0x7F)
    tbs_body = g[hl:]
    r, s = sig_der(g)
    tail = ALG384 + tlv(0x03, b"\x00" + tlv(0x30, int_enc(r) + int_enc(s)))

    def outer(tbs_tlv, rest=tail, hdr=None):
        b = tbs_tlv + rest
        return (hdr(b) if hdr else tlv(0x30, b))

    add("a", "tbsCertificate with indefinite length", outer(bytes([0x30, 0x80]) + tbs_body + b"\x00\x00"),
        "CHAIN FAIL", "RR_TOP")
    add("b", "tbsCertificate (>= 256 B) length in 4-byte form 83 00 hh ll",
        outer(bytes([0x30, 0x82, 0x00, len(tbs_body) & 0xFF]) + tbs_body) if len(tbs_body) < 256 else
        outer(bytes([0x30, 0x83, 0x00, len(tbs_body) >> 8, len(tbs_body) & 0xFF]) + tbs_body), "CHAIN FAIL", "RR_TOP")
    add("8200", "serial INTEGER with length 82 00 10 (would fit in one byte): non-minimal",
        cert(tbs_der(VICTIM, V256, [san(VICTIM)], serial=bytes([0x02, 0x82, 0x00, 0x10]) + bytes.fromhex("0123456789abcdef0123456789abcdef"))),
        "CHAIN FAIL", "RR_TBS")
    add("c", "tbsCertificate length 81 xx where xx < 128 (non-minimal) -- on a short tbs",
        outer(bytes([0x30, 0x81, 0x7F]) + b"\x00" * 0x7F), "CHAIN FAIL", "RR_TOP")
    add("d", "tbsCertificate length runs past the entry end",
        outer(bytes([0x30, 0x82, 0x0F, 0xFF]) + tbs_body), "CHAIN FAIL", "RR_TOP")
    assert good[1] == 0x82
    add("e", "outer SEQUENCE length one more than the entry", good[:2] + (int.from_bytes(good[2:4], "big") + 1).to_bytes(2, "big") + good[4:],
        "CHAIN FAIL", "RR_OUTER")
    add("f", "outer SEQUENCE length one less than the entry (a trailing byte)", good + b"\x00", "CHAIN FAIL", "RR_OUTER")
    add("g", "only two outer elements (no signatureValue)", tlv(0x30, g + ALG384), "CHAIN FAIL", "RR_TOP")
    add("h", "four outer elements (a second signatureValue)", good[:0] + tlv(0x30, g + tail[:] + tlv(0x03, b"\x00")),
        "CHAIN FAIL", "RR_TOP")
    add("i", "outer SEQUENCE empty (30 00), stash length 2", b"\x30\x00", "CHAIN FAIL", "RR_TOP")
    add("j", "stash of one byte", b"\x30", "CHAIN FAIL", "RR_OUTER")
    add("k", "stash length 0: no stash", b"", "NOT CHECKED", "RN_NOSTASH")
    add("l", "tbsCertificate empty (30 00): no serial", outer(b"\x30\x00"), "CHAIN FAIL", "RR_TBS")
    add("m", "serial is a zero-length INTEGER: signed content, not validated here",
        cert(tbs_der(VICTIM, V256, [san(VICTIM)], serial=b"\x02\x00")), "CONTINUE")
    add("n", "empty issuer Name (30 00): matches no anchor", cert(tbs_der(VICTIM, V256, [san(VICTIM)], issuer=b"\x30\x00")),
        "NOT CHECKED", "RN_NOANCHOR")
    add("o", "empty SPKI (30 00): hash is not tp_got", cert(tbs_der(VICTIM, b"\x30\x00", [san(VICTIM)])),
        "CHAIN FAIL", "RR_BIND", tp=hashlib.sha256(V256).digest())
    add("p", "validity is not a SEQUENCE (tag 31)", cert(tbs_der(VICTIM, V256, [san(VICTIM)], validity=tlv(0x31, b""))),
        "CHAIN FAIL", "RR_TBS")
    add("q", "empty signatureValue BIT STRING (03 00)", cert(g, bitstring=tlv(0x03, b"")), "CHAIN FAIL", "RR_SIG")
    add("r", "BIT STRING with unused bits (first byte 01)", cert(g, bitstring=tlv(0x03, b"\x01" + tlv(0x30, int_enc(r) + int_enc(s)))),
        "CHAIN FAIL", "RR_SIG")
    add("s", "Ecdsa-Sig-Value is an OCTET STRING (04) not a SEQUENCE", cert(g, bitstring=tlv(0x03, b"\x00" + tlv(0x04, int_enc(r) + int_enc(s)))),
        "CHAIN FAIL", "RR_SIG")
    add("t", "Ecdsa-Sig-Value with an empty r INTEGER (02 00)", cert(g, sigseq=tlv(0x30, b"\x02\x00" + int_enc(s))),
        "CHAIN FAIL", "RR_INT")
    add("u", "one INTEGER only", cert(g, sigseq=tlv(0x30, int_enc(r))), "CHAIN FAIL", "RR_INT")
    add("v", "three INTEGERs", cert(g, sigseq=tlv(0x30, int_enc(r) + int_enc(s) + int_enc(1))), "CHAIN FAIL", "RR_INT")
    r48 = int.from_bytes(bytes([0xC1]) + bytes(range(1, 48)), "big")
    r48b = int.from_bytes(bytes([0x41]) + bytes(range(1, 48)), "big")
    add("w", "r is 49 bytes: 00 + 48 with the top bit set (canonical, fits P-384)",
        cert(g, sigseq=tlv(0x30, tlv(0x02, b"\x00" + r48.to_bytes(48, "big")) + int_enc(s))), "CONTINUE")
    add("x", "r is 49 bytes without a leading zero (a 49-byte value)",
        cert(g, sigseq=tlv(0x30, tlv(0x02, b"\x41" + bytes(range(1, 49))) + int_enc(s))), "CHAIN FAIL", "RR_INT")
    add("y", "r is 48 bytes, top bit set, no leading zero (negative)",
        cert(g, sigseq=tlv(0x30, tlv(0x02, r48.to_bytes(48, "big")) + int_enc(s))), "CHAIN FAIL", "RR_INT")
    add("z", "r is 48 bytes, top bit clear (canonical)",
        cert(g, sigseq=tlv(0x30, tlv(0x02, r48b.to_bytes(48, "big")) + int_enc(s))), "CONTINUE")
    add("zero-s", "s is the value zero (02 01 00)", cert(g, sigseq=tlv(0x30, int_enc(r) + b"\x02\x01\x00")),
        "CHAIN FAIL", "RR_INT")
    add("pad-zero", "s is 00 00 80 (a needless leading zero)", cert(g, sigseq=tlv(0x30, int_enc(r) + tlv(0x02, b"\x00\x00\x80"))),
        "CHAIN FAIL", "RR_INT")
    add("one", "r = 1 and s = 1 (shortest canonical values)", cert(g, sigseq=tlv(0x30, b"\x02\x01\x01\x02\x01\x01")),
        "CONTINUE")
    # exact stash size and truncation
    def padded(total):
        ext = [san(VICTIM)]
        base = cert(tbs_der(VICTIM, V256, ext, extra=b""))
        # grow with an unknown extension payload (inside the tbs) until the entry is `total` bytes
        need = total - len(base)
        for fill in range(max(0, need - 80), need + 4):   # signatures are deterministic (RFC 6979)
            c = cert(tbs_der(VICTIM, V256, ext + [unk_ext(b"\x00" * fill)]))
            if len(c) == total:
                return c
        raise SystemExit("cannot pad to %d" % total)
    big = padded(2048)
    add("2048", "entry of exactly 2,048 bytes", big, "CONTINUE")
    over = cert(tbs_der(VICTIM, V256, [san(VICTIM), unk_ext(b"\x00" * 2000)]))
    add("trunc", "a longer certificate clamped to the first 2,048 bytes (outer length exceeds the stash)",
        over[:2048], "CHAIN FAIL", "RR_OUTER")
    add("2049", "stash length 2,049 (above the clamp)", big + b"\x00", "CHAIN FAIL", "RR_LEN", length=2049)
    add("short", "stash length one byte short of the certificate", good[:-1], "CHAIN FAIL", "RR_OUTER")
    return cases


def date_cases():
    cases = []
    V256 = spki_der(VICTIM256)

    def leaf(nb, na):
        return cert(tbs_der(VICTIM, V256, [san(VICTIM)], validity=tlv(0x30, nb + na)))

    def table(prefix, nb, na, rows):
        c = leaf(nb, na)
        for clock, v, r in rows:
            cases.append(Case(f"{prefix} {clock[:10]}", f"{prefix}: clock {clock}", c, (v, r), clock=clock + " 12:00:00"))
    OK, EX, NY = ("CONTINUE", None), ("CHAIN FAIL", "RR_EXPIRED"), ("CHAIN FAIL", "RR_NOTYET")
    table("utc 03/10-06/20", utc("270310000000Z"), utc("270620235959Z"), [
        ("2027/03/08", *NY), ("2027/03/09", *OK), ("2027/03/10", *OK), ("2027/06/20", *OK),
        ("2027/06/21", *OK), ("2027/06/22", *EX)])
    table("leap 2028-02-28", utc("260101000000Z"), utc("280228000000Z"), [
        ("2028/02/28", *OK), ("2028/02/29", *OK), ("2028/03/01", *EX)])
    table("leap 2028-02-29", utc("260101000000Z"), utc("280229000000Z"), [
        ("2028/03/01", *OK), ("2028/03/02", *EX)])
    table("nonleap 2027-02-28", utc("260101000000Z"), utc("270228000000Z"), [
        ("2027/03/01", *OK), ("2027/03/02", *EX)])
    table("year end", utc("260101000000Z"), utc("271231000000Z"), [
        ("2028/01/01", *OK), ("2028/01/02", *EX)])
    table("month end 30", utc("260101000000Z"), utc("270430000000Z"), [
        ("2027/05/01", *OK), ("2027/05/02", *EX)])
    table("nb leap", utc("280301000000Z"), utc("290101000000Z"), [
        ("2028/02/28", *NY), ("2028/02/29", *OK), ("2028/03/01", *OK)])
    table("nb year", utc("280101000000Z"), utc("290101000000Z"), [
        ("2027/12/30", *NY), ("2027/12/31", *OK)])
    table("gen 2100 not leap", gen("20990101000000Z"), gen("21000228000000Z"), [
        ("2100/03/01", *OK), ("2100/03/02", *EX), ("2100/02/28", *OK)])
    table("gen 2099 end", gen("20990101000000Z"), gen("20991231235959Z"), [
        ("2100/01/01", *OK), ("2100/01/02", *EX)])
    table("gen 2400 leap", gen("23990101000000Z"), gen("24000228000000Z"), [
        ("2400/02/29", *OK), ("2400/03/01", *EX)])
    table("gen 2200 not leap nb", gen("22000301000000Z"), gen("22010101000000Z"), [
        ("2200/02/27", *NY), ("2200/02/28", *OK)])
    table("utc pivot 49", utc("260101000000Z"), utc("491231000000Z"), [
        ("2050/01/01", *OK), ("2050/01/02", *EX)])
    table("utc pivot 50 = 1950", utc("500101000000Z"), utc("500102000000Z"), [("2026/12/09", *EX)])
    table("utc pivot nb 49", utc("491231000000Z"), utc("491231235959Z"), [
        ("2049/12/29", *NY), ("2049/12/30", *OK)])
    table("utc pivot nb 99", utc("990101000000Z"), utc("991231000000Z"), [("2026/12/09", *EX)])
    # clock unusable: today = the BUILD DATE for the expiry test, notBefore untested, CLOCK NOT SET
    exp = leaf(utc("250101000000Z"), utc("251230000000Z"))              # expired before the build date (2026-01-01)
    skip = lambda i, d, clock: cases.append(Case(f"clock {i}", d, exp, ("CHAIN FAIL", "RR_EXPIRED"), clock=clock))
    skip("before build", "clock the day before the build date, notAfter before the build date: FAIL", "2025/12/31 23:59:59")
    cases.append(Case("clock = build", "clock ON the build date: checked (expired -> FAIL)", exp,
                      ("CHAIN FAIL", "RR_EXPIRED"), clock="2026/01/01 00:00:00"))
    cases.append(Case("clock = build+2", "clock two days after notAfter (checked)", exp, ("CHAIN FAIL", "RR_EXPIRED"),
                      clock="2026/01/04 00:00:00"))
    for i, bad in (("sep1", "2026-12-09 12:00:00"), ("sep2", "2026/12/09T12:00:00"), ("sep3", "2026/12/09 12-00-00"),
                   ("letters", "2026/12/0X 12:00:00"), ("short", "2026/12/09 12:00:0"), ("month13", "2026/13/09 12:00:00"),
                   ("month0", "2026/00/09 12:00:00"), ("day0", "2026/12/00 12:00:00"), ("day32", "2026/12/32 12:00:00"),
                   ("feb30", "2028/02/30 12:00:00"), ("feb29-27", "2027/02/29 12:00:00"),
                   ("spaces", "                   "), ("nuls", "\x00" * 19), ("tod-letters", "2026/12/09 1a:00:00")):
        skip(i, f"malformed clock reply {bad!r}: today = build date, expired -> FAIL", bad.encode("latin1"))
    cases.append(Case("clock none", "no clock at all, notAfter before the build date: FAIL", exp,
                      ("CHAIN FAIL", "RR_EXPIRED"), clock=None))
    # no clock x notAfter / notBefore around the build date
    slack = leaf(utc("250101000000Z"), utc("251231000000Z"))            # notAfter + 1 day = the build date: still valid
    cases.append(Case("clock none, na = build-1", "no clock, notAfter the day before the build date (slack): OK + CLOCK NOT SET",
                      slack, ("CONTINUE", None), clock=None))
    ok_na = leaf(utc("250101000000Z"), utc("270101000000Z"))
    cases.append(Case("clock none, na after build", "no clock, notAfter after the build date: OK + CLOCK NOT SET",
                      ok_na, ("CONTINUE", None), clock=None))
    cases.append(Case("clock early, na after build", "clock before the build date, notAfter after it: OK + CLOCK NOT SET",
                      ok_na, ("CONTINUE", None), clock="2025/06/01 00:00:00"))
    future_nb = leaf(utc("260601000000Z"), utc("270101000000Z"))        # notBefore after the build date
    cases.append(Case("clock none, nb after build", "no clock, notBefore after the build date: OK (notBefore untested)",
                      future_nb, ("CONTINUE", None), clock=None))
    cases.append(Case("clock set, nb after clock", "clock set (2026-12-09), notBefore 2027-06: NOT YET",
                      leaf(utc("270601000000Z"), utc("280101000000Z")), ("CHAIN FAIL", "RR_NOTYET"), clock=CLOCK_OK))
    # malformed validity -> CHAIN FAIL, clock set or not
    good_time = utc("270101000000Z")
    for i, (nb, na) in (("len12", (utc("26010100000Z"), good_time)), ("noZ", (utc("260101000000X"), good_time)),
                        ("digit", (utc("26010100a000Z"), good_time)), ("month13", (utc("261301000000Z"), good_time)),
                        ("day32", (utc("260132000000Z"), good_time)), ("feb30", (utc("280230000000Z"), good_time)),
                        ("gen-frac", (gen("20260101000000.0Z"), good_time)), ("tag", (tlv(0x0C, b"260101000000Z"), good_time)),
                        ("one-time", (good_time, b"")), ("three", (good_time, good_time + good_time)),
                        ("gen14", (gen("2026010100000Z"), good_time)), ("offset", (utc("260101000000+0100"), good_time))):
        c = leaf(nb, na)
        cases.append(Case(f"validity {i}", f"malformed validity ({i}), clock set", c, ("CHAIN FAIL", "RR_DATE"), clock=CLOCK_OK))
        cases.append(Case(f"validity {i} (no clock)", f"same, no clock: the validity is still parsed", c, ("CHAIN FAIL", "RR_DATE"), clock=None))
    return cases


# ---------------------------------------------------------------------------
def flip_last_sig_bit(der):
    """One bit of the signature's last byte (the end of s) flipped: structure unchanged."""
    d = bytearray(der)
    d[-1] ^= 0x01
    return bytes(d)


def patch_issuer(der, old, new):
    """The leaf with the CN in its issuer Name replaced (same length): `YE1` -> `YE2` etc."""
    assert len(old) == len(new)
    iss = cert_parts(der)["fields"]["issuer"]
    i = der.index(iss)
    j = iss.index(old)
    return der[:i + j] + new + der[i + j + len(old):]


def integ_cases(wiki, anchors):
    """[I]: (label, leaf, expected anchor index, expect the P-384 verify to ACCEPT)."""
    fx = os.path.join(RING_DIR, "fixtures")
    ye1 = pem_to_der(os.path.join(fx, "leaf-en.wikipedia.org-ye1.pem"))
    lwn = pem_to_der(os.path.join(fx, "leaf-lwn.net.pem"))
    parts = cert_parts(wiki)["fields"]
    ser = wiki.index(parts["serial"])
    tbs_flip = bytearray(wiki)
    tbs_flip[ser + len(parts["serial"]) - 1] ^= 0x01     # inside the tbs, outside issuer/validity/SPKI
    return [
        ("genuine wikipedia leaf (YE2)", wiki, 0, True),
        ("one tbs byte flipped", bytes(tbs_flip), 0, False),
        ("genuine wikipedia leaf (YE1)", ye1, 2, True),
        ("YE1 leaf, one signature bit flipped", flip_last_sig_bit(ye1), 2, False),
        ("YE2 leaf (lwn.net)", lwn, 0, True),
        # name and key are one pair: a leaf naming the OTHER intermediate gets that one's key
        # (QX is checked above) and its signature, made by the real issuer, must not verify
        ("lwn.net (YE2) leaf renamed to issuer YE1", patch_issuer(lwn, b"YE2", b"YE1"), 2, False),
        ("wikipedia (YE1) leaf renamed to issuer YE2", patch_issuer(ye1, b"YE1", b"YE2"), 0, False),
        # YE3 issues nothing yet: only the SELECTION is testable (index 3, YE3's key, bad signature)
        ("YE1 leaf renamed to issuer YE3 (selection only)", patch_issuer(ye1, b"YE1", b"YE3"), 3, False),
    ]


def run_product(name, quick=False):
    res = Counter(name)
    make_args = PRODUCTS[name]
    log(f"\n{'=' * 70}\nPRODUCT {name}: make {' '.join(make_args)} p384-ring\n{'=' * 70}")
    if os.environ.get("C64_SKIP_BUILD"):
        log("  build skipped (C64_SKIP_BUILD): reusing build/ and build/p384")
    else:
        subprocess.run(["make", "clean"], cwd=ROOT, capture_output=True)
        env = dict(os.environ, P384_BUILD_DATE=BUILD_DATE.strftime("%Y%m%d"))
        r = subprocess.run(["make"] + make_args + ["p384-ring"], cwd=ROOT, capture_output=True, text=True, env=env)
        if r.returncode != 0:
            log(r.stdout[-3000:] + r.stderr[-3000:])
            res.check(False, "build + ring link")
            return res
    info = json.load(open(os.path.join(MOD_DIR, "p384-ring.json")))
    mod = json.load(open(os.path.join(MOD_DIR, "p384-module.json")))
    prg_hash = hashlib.sha256(open(PRG_PATH, "rb").read()).hexdigest()
    for nm, js in (("p384-ring.json", info), ("p384-module.json", mod)):
        if js.get("prg_sha256") != prg_hash:
            log(f"FATAL: build/p384/{nm} belongs to another PRG (json says {str(js.get('prg_sha256'))[:12]}..., "
                f"build/c64-https.prg is {prg_hash[:12]}...). Rebuild with `make ... p384-ring`.")
            res.check(False, f"build/p384/{nm} matches the PRG being booted")
            return res
    res.check(True, "build/p384 matches the PRG being booted", prg_hash[:12])
    prod, test = info["images"]["prod"], info["images"]["test"]
    ring_prod = open(os.path.join(MOD_DIR, prod["file"]), "rb").read()
    ring_test = open(os.path.join(MOD_DIR, test["file"]), "rb").read()
    ext_prod = open(os.path.join(MOD_DIR, prod["extent"]["file"]), "rb").read()
    ext_test = open(os.path.join(MOD_DIR, test["extent"]["file"]), "rb").read()
    res.check(hashlib.sha256(ext_prod).hexdigest() == prod["extent"]["sha256"] and prod["extent"]["load"] == EXT_ADDR
              and len(ext_prod) == prod["extent"]["length"], "anchor extent matches its recorded hash, length and address", host=True)
    test_data = open(os.path.join(MOD_DIR, "p384-ring-test.data"), "rb").read()
    entry_prod = int(os.environ.get("P384_RING_ENTRY", "0"), 0) or prod["symbols"]["ring_phase_a"]
    entry_test = int(os.environ.get("P384_RING_ENTRY", "0"), 0) or test["symbols"]["ring_phase_a"]
    if os.environ.get("P384_RING_IMAGE"):
        ring_prod = open(os.environ["P384_RING_IMAGE"], "rb").read()
        ring_test = open(os.environ.get("P384_RING_TEST_IMAGE", os.environ["P384_RING_IMAGE"]), "rb").read()
        log("  RED-EVIDENCE MODE: ring image overridden by P384_RING_IMAGE")
    res.check(hashlib.sha256(ring_prod).hexdigest() == prod["sha256"] or os.environ.get("P384_RING_IMAGE"),
              "production ring image matches its recorded hash", host=True)
    assert info["build_date"] == BUILD_DATE.strftime("%Y%m%d"), info["build_date"]
    log(f"  ring: production {prod['length']} B, test {test['length']} B (+{len(test_data)} B test data at ${TEST_DATA_ADDR:04X}); "
        f"entry ${prod['symbols']['ring_phase_a']:04X}; free {prod['free']} / {test['free']} B")
    labels = Labels.from_file(LABELS_PATH)
    anchors_prod, anchors_test = model_anchors(False), model_anchors(True)
    slot_start = mod["slot"]["start"]
    slot_img = open(os.path.join(MOD_DIR, mod["images"]["p384_slot"]["file"]), "rb").read()
    pristine = open(os.path.join(MOD_DIR, mod["images"]["p256_pristine"]["file"]), "rb").read()
    verify_entry = mod["symbols"]["ecdsa_verify_384"]

    config = default_vice_config(prg_path=PRG_PATH, warp=True, ntsc=True, sound=False)
    with ViceInstanceManager(config=config) as mgr:
        inst = mgr.acquire()
        t = inst.transport
        log(f"  VICE pid={inst.pid} port={inst.port}")
        if wait_for_text(t, "Q=QUIT", timeout=menu_wait(1800 if name == "comb" else 120), verbose=False) is None:
            res.check(False, "main menu appeared")
            return res
        cpu01 = read_bytes(t, 0x01, 1)[0]
        jsr(t, labels["sqtab_init"], timeout=60.0)
        ring = Ring(t, labels, entry_prod, cpu01)
        tod0 = tod_seconds(read_bytes(t, 0xDC0B, 1) + read_bytes(t, 0xDC0A, 1) + read_bytes(t, 0xDC09, 1) + read_bytes(t, 0xDC08, 1))
        t.resume()
        time.sleep(1.5)
        tod1 = tod_seconds(read_bytes(t, 0xDC0B, 1) + read_bytes(t, 0xDC0A, 1) + read_bytes(t, 0xDC09, 1) + read_bytes(t, 0xDC08, 1))
        t.resume()
        res.check(tod1 != tod0, "CIA1 TOD is running (phase A emulated time is read from it)", f"{tod0} -> {tod1}")

        # ---- [R] real leaves, production image -------------------------------------
        log("\n[R] real leaves (production image)")
        ring.load(ring_prod, ext=ext_prod)
        ring.entry = entry_prod
        timings = {}
        for c in real_cases() + p256_cases() + bind_cases():
            got = run_case(res, ring, c, anchors_prod, show_time=c.id.startswith("R ") and "(" not in c.id)
            timings[c.id] = got["emu"]
            if c.expect[0] == "CONTINUE" and got["verdict"] == "CONTINUE":
                real = x509.load_der_x509_certificate(c.entry)
                h = hashes.SHA384() if real.signature_hash_algorithm.name == "sha384" else hashes.SHA256()
                d = hashlib.new(h.name, real.tbs_certificate_bytes).digest()
                r, s = decode_dss_signature(real.signature)
                res.check(got["digest"] == d and got["r"] == r and got["s"] == s,
                          f"{c.id}: digest, r, s equal `cryptography`'s tbs hash and parsed signature")
                kind = 0 if h.name == "sha384" else 1
                res.check(got["kind"] == kind, f"{c.id}: kind {got['kind']} = {'P-384/SHA-384' if kind == 0 else 'P-256/SHA-256'}")
                qlen = 96 if kind == 0 else 64
                q = bytes(read_bytes(t, IF["RING_QX"], qlen))
                want_q = anchors_prod[got["anchor"]][2]
                res.check(q == want_q, f"{c.id}: anchor key at RING_QX equals the pinned CA key")
        log("  phase A emulated seconds at 1 MHz (TOD): " + ", ".join(
            f"{k.split()[1]}={v:.1f}" for k, v in timings.items() if k.startswith("R ") and "(" not in k and "wiki" not in k))
        res.timings = timings

        # ---- [C] the caller contract: D must be clear -------------------------------
        log("\n[C] phase A entered with the decimal flag SET (documented caller obligation: D clear)")
        wiki = pem_to_der(os.path.join(RING_DIR, "fixtures", "leaf-en.wikipedia.org.pem"))
        wtp = hashlib.sha256(cert_parts(wiki)["fields"]["spki"]).digest()
        try:
            g = ring.run(wiki, wtp, CLOCK_OK, timeout=240.0, decimal=True)
            good = ring_model(wiki, wtp, anchors_prod, CLOCK_OK, BUILD_DATE)
            same = g["verdict"] == good["verdict"] and g["digest"] == good["digest"] and g["r"] == good["r"]
            obs = f"returned {g['verdict']}/{g['reason_name']}, result {'identical to' if same else 'DIFFERENT from'} the D-clear run"
        except TimeoutError:
            obs = "did not return within 240 s (hang)"
        log(f"  OBSERVED with D set: {obs}")
        res.check(True, "D set: the run is bounded and its outcome recorded (this is why `D clear` is in the contract)", obs)

        # ---- [T] the binding input is the real scanner's -----------------------------
        log("\n[T] tp_got: 6502 key scanner vs the model's scanner window")
        from test_cert_pin import point  # noqa: F401
        host_cases = real_cases()[::2] + hostile_cases()
        seen = 0
        for c in host_cases:
            if c.id.endswith("(no clock)"):
                continue
            leaf = c.entry
            cb = labels["cert_buf"]
            write_bytes(t, cb, leaf + b"\xEE" * 8)
            write_bytes(t, labels["cert_data_ptr"], bytes([cb & 0xFF, cb >> 8]))
            write_bytes(t, labels["cert_data_len_lo"], bytes([len(leaf) & 0xFF]))
            write_bytes(t, labels["cert_data_len_hi"], bytes([len(leaf) >> 8]))
            hostname = c.id.split()[1] if c.id.startswith("R ") else VICTIM
            write_bytes(t, labels["tls_hostname"], hostname.encode() + b"\x00")
            write_bytes(t, labels["tls_hostname_len"], bytes([len(hostname)]))
            write_bytes(t, labels["ecdsa_curve_id"], bytes([0xFF]))
            write_bytes(t, labels["tp_got"], b"\x5A" * 32)
            write_bytes(t, labels["cert_pin_status"], b"\x00")
            curve_refusal._arm_trust_hook(t, labels)
            curve_refusal.jsr_with_carry(t, labels["x509_extract_pubkey"], timeout=60.0)
            got = bytes(read_bytes(t, labels["tp_got"], 32))
            pin = read_bytes(t, labels["cert_pin_status"], 1)[0]
            if scanner_window(leaf) is None:
                res.check(pin == 0 and got == b"\x5A" * 32,
                          f"{c.id}: no P-256 SPKI window: the 6502 scanner set no hash either", f"pin status ${pin:02X}")
            else:
                res.check(got == tp_for(leaf), f"{c.id}: tp_got (6502 extractor) == SHA-256(model scanner window)")
            seen += 1
        res.check(seen >= 20, f"tp_got compared on {seen} leaves", host=True)

        # ---- [H] [DER] [D] test image ----------------------------------------------
        log("\n[H] hostile variants (test image: + TEST CA anchor)")
        ring.load(ring_test, test_data, ext_test)
        ring.entry = entry_test
        for c in hostile_cases():
            run_case(res, ring, c, anchors_test)
        log("\n[DER] DER hostility beyond the variants")
        for c in der_cases():
            run_case(res, ring, c, anchors_test)
        log("\n[D] dates")
        dc = date_cases()
        for c in dc:
            run_case(res, ring, c, anchors_test)
        res.counts = dict(real=len(real_cases()) + len(p256_cases()) + len(bind_cases()), hostile=len(hostile_cases()), der=len(der_cases()), dates=len(dc))

        # ---- [I] integration: phase A -> the P-384 module ---------------------------
        log("\n[I] integration: phase A -> P-384 module (production image)")
        ring.load(ring_prod, ext=ext_prod)
        ring.entry = entry_prod
        wiki = pem_to_der(os.path.join(RING_DIR, "fixtures", "leaf-en.wikipedia.org.pem"))
        for label, leaf, want_anchor, want_accept in integ_cases(wiki, anchors_prod):
            tp = hashlib.sha256(cert_parts(leaf)["fields"]["spki"]).digest()
            # the verify before this one swapped the P-384 module in, and ITS bss lives at
            # $A000: the extent is dead after phase A and the driver loads it afresh on every check
            write_bytes(t, EXT_ADDR, ext_prod)
            got = ring.run(leaf, tp, CLOCK_OK)
            res.check(got["verdict"] == "CONTINUE", f"[I] {label}: phase A says CONTINUE", got["verdict"])
            res.check(got["anchor"] == want_anchor, f"[I] {label}: anchor index {got['anchor']} == {want_anchor}")
            if got["verdict"] == "CONTINUE":
                qn = 96 if got["kind"] == 0 else 64
                res.check(bytes(read_bytes(t, IF["RING_QX"], qn)) == anchors_prod[want_anchor][2],
                          f"[I] {label}: RING_QX holds anchor {want_anchor}'s key (name and key bound together)")
            if got["verdict"] != "CONTINUE":
                continue
            if os.environ.get("P384_RING_NO_VERIFY"):
                continue
            struct = bytes(read_bytes(t, IF["RING_R"], 240))
            for i in range(0, len(slot_img), 0x400):
                write_bytes(t, slot_start + i, slot_img[i:i + 0x400])
            # the struct phase A left, handed to the module exactly as `ecdsa_verify_384` wants it
            j0 = time.time()
            try:
                c = kat.jsr_ax_with_carry(t, verify_entry, IF["RING_R"] & 0xFF, IF["RING_R"] >> 8,
                                          timeout=3 * 3600, poll_interval=5.0)
            except TimeoutError as e:
                res.check(False, f"[I] {label}: P-384 verify returned", str(e))
                continue
            want = 0 if want_accept else 1
            res.check(c == want, f"[I] {label}: ecdsa_verify_384 {'ACCEPTS' if want == 0 else 'REJECTS'} (C={c})",
                      f"{time.time() - j0:.0f} s wall")
            # an independent host check of the same struct
            r_, s_, h_ = (int.from_bytes(struct[i:i + 48], "big") for i in (0, 48, 96))
            qx, qy = (int.from_bytes(struct[i:i + 48], "big") for i in (144, 192))
            pub = ec.EllipticCurvePublicNumbers(qx, qy, ec.SECP384R1()).public_key()
            from cryptography.hazmat.primitives.asymmetric.utils import Prehashed, encode_dss_signature
            try:
                pub.verify(encode_dss_signature(r_, s_), struct[96:144], ec.ECDSA(Prehashed(hashes.SHA384())))
                host = 0
            except Exception:
                host = 1
            res.check(host == want, f"[I] {label}: host `cryptography` agrees on the same struct (C={host})", host=True)
        # restore the pristine P-256 slot and prove it
        for i in range(0, len(pristine), 0x400):
            write_bytes(t, slot_start + i, pristine[i:i + 0x400])
        back = b"".join(bytes(read_bytes(t, slot_start + i, min(0x400, len(pristine) - i)))
                        for i in range(0, len(pristine), 0x400))
        res.check(hashlib.sha256(back).hexdigest() == mod["images"]["p256_pristine"]["sha256"],
                  "pristine P-256 slot restored: SHA-256 equals the recorded hash")
        mgr.release(inst)
    return res


def main():
    os.chdir(ROOT)
    args = sys.argv[1:]
    which = args[args.index("--product") + 1] if "--product" in args else "both"
    prods = ["onchip", "comb"] if which == "both" else [which]
    if which not in ("both", "onchip", "comb"):
        sys.exit("usage: --product onchip|comb|both")
    if os.environ.get("C64_SKIP_BUILD") and len(prods) != 1:
        sys.exit("C64_SKIP_BUILD reuses ONE build/: pass --product onchip or comb")
    results = [run_product(p) for p in prods]
    log(f"\n{'=' * 70}\nRESULTS")
    passed = failed = 0
    for r in results:
        log(f"  {r.name}: {r.passed} passed, {r.failed} failed = 6502 output checks {r.passed - r.host_passed} passed / "
            f"{r.failed - r.host_failed} failed + host-model self-checks {r.host_passed} / {r.host_failed}"
            + (f"  counts {r.counts}" if hasattr(r, "counts") else ""))
        for f in r.fails[:40]:
            log(f"      FAILED: {f}")
        passed += r.passed
        failed += r.failed
    sys.exit(verdict(passed, failed, certifies="the chain check's phase A (ring image), onchip/comb"))


if __name__ == "__main__":
    main()
