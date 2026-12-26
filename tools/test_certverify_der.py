#!/usr/bin/env python3
"""test_certverify_der.py - the CertificateVerify signature is parsed as
strict DER (X.690) by tls_handle_cert_verify / ecdsa_parse_der_sig.

  [A] real P-256 signatures (host `cryptography`, fixed key, fixed
      transcript), one per encoding shape, through the handler and the real
      verifier: C=0, progress $27, ecdsa_sig_r/s = the right-aligned values.
  [B] r = 0, s = 0, r >= n, s >= n in valid DER: the parser passes them on
      and the VERIFIER (libs/nistcurves, r,s in [1, n-1]) refuses.
  [C] every value length 1..32, top bit clear and set, for r and for s
      (ecdsa_verify stubbed): accepted, right-aligned.
  [D] every encoding that is not DER, or whose lengths disagree: C=1 at the
      parse (progress $23) or at the message-length check ($22); the public
      key behind the signature buffers is untouched.
  [E] UCI only: through tls_deframe_pump, the message behind another one in
      the record and split across two records (accepted), and a lenient
      encoding at an offset (refused).

    python3 tools/test_certverify_der.py          # everything (~10 verifies)
    python3 tools/test_certverify_der.py parse    # [C], [D] and [E] only

Both backends: BACKEND=uci python3 tools/test_certverify_der.py. The runner
dispatches [C], [D], [E] and two of the real signatures.
"""

import hashlib
import os
import subprocess
import sys

PROJECT_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(PROJECT_ROOT, "tools"))

from cryptography.hazmat.primitives import hashes, serialization  # noqa: E402
from cryptography.hazmat.primitives.asymmetric import ec  # noqa: E402
from c64_test_harness import (  # noqa: E402
    Labels, ViceInstanceManager, jsr, read_bytes, wait_for_text, write_bytes,
)
from _vice_helpers import default_vice_config, menu_wait  # noqa: E402
from _skip_policy import cannot_run, verdict  # noqa: E402
import test_aead_fail_closed as A  # noqa: E402
import test_tls_deframe as D  # noqa: E402

PRG_PATH = os.path.join(PROJECT_ROOT, "build", "c64-https.prg")
LABELS_PATH = os.path.join(PROJECT_ROOT, "build", "labels.txt")

N = 0xFFFFFFFF00000000FFFFFFFFFFFFFFFFBCE6FAADA7179E84F3B9CAC2FC632551
KEY = ec.derive_private_key(0x5EC0DE0FCE27B0F, ec.SECP256R1())
TRANSCRIPT = hashlib.sha256(b"certverify der vectors").digest()
SIGNED = b" " * 64 + b"TLS 1.3, server CertificateVerify\x00" + TRANSCRIPT

# Real signatures by KEY over SIGNED, kept verbatim (ECDSA signing is
# randomised). Each is the first of its shape in one run of key.sign(); the
# number is how many signatures that took. "value N" = significant bytes of
# the integer, "encoded N" = the DER INTEGER length.
REAL = [
    ("r 33 / s 33 encoded (7 signatures)",
     "3046022100ea0fea1e2620c6824f9663c6a0e2e2d2367e0c2d213f35b361338ade264f"
     "1c1602210082fcaa5f049b5488ed9e109496aa716610c58a34c71e61555610b39a70b51f83"),
    ("r 32 / s 32 encoded, top bits clear (2)",
     "304402200d883dcc33db76d65eb1d9842853da16f69555aea58cd23108bb74467cc645"
     "2602205ef145248b12dc1f932a18bef01c865200e020ff21329f1bd4ff55d001cad28f"),
    ("r 33 / s 32 (1)",
     "3045022100feabb1039047b01f54ed94bba2b657b2326b5570d48750db7d7fb9206b5f"
     "12f002200d9698179f2c0c6d1537401145b454f012fbd11d52d4b82bbdb9f4c9726c5f43"),
    ("r 32 / s 33 (3)",
     "3045022020956943bb614117de66a3c1bd574207c4ed5fa207a0cf65b5636ca4cff5bd"
     "37022100fa5a9f94ac8ffbf386de7fed4077c068e9bce2e3bfae1f763151b22d4b258056"),
    ("r value 31, encoded 31 (1001)",
     "3044021f761b3cea6d40cb23b2141320239d22da66afbbeebab50265c7061296a277f1"
     "022100f4c2b24103cfa385b6d3a8ffa81ab71c2a4f49b0e5f06d1f002b003ba9abb9e2"),
    ("s value 31, encoded 31 (520)",
     "30440221008ed4f0c5ad6a2e834efdb81fa0ec7893c8732731564ff3153217762e1afe"
     "7956021f2715922f5832a9ece4287a1b3bdd01ef9f62f7cf3314555bd65fac2139c957"),
    ("r value 31, encoded 32 = 00 80+ (102)",
     "3045022000e9e5b28fa094e73228c80c78652390289dd368f8e701e8aed3629c486f95"
     "36022100c48ab03193b7f4bbf87c5533c86bfe610ae372f5216abb97d2db4b5fa3116ee0"),
    ("s value 31, encoded 32 = 00 80+ (153)",
     "3045022100ae8f7fc1f50ad6ca0d4206a993e107cd86388d0ab3b582b1ad4b02e9791d"
     "e6c0022000eda19e07a404fcf3879b7caaeff80ffc01a4495bc988fd0b9fcab3228e4300"),
    ("r value 30, encoded 31 = 00 80+ (204792)",
     "3043021f00e197c762a7bafea6d0cd5216c60f7473a47a1b3d23201d3f6a9fbb080184"
     "02204cfc11ef9061371c4f19aad821d31336e7ecafbd1d25b16c7fd00c0577e56010"),
    ("s value 30, encoded 31 = 00 80+ (37239)",
     "3044022100eb1bcc71ea3406f0217d57e00a1b8e7a139c5c67d1eb643b4b5d48655a3f"
     "ce14021f00ee03868129ff064f8612a6b9afdc40be7c7646fc084eefd23887f3df5ae8"),
]
RUNNER_REAL = (0, 8)


def tlv(tag: int, content: bytes, length: bytes | None = None) -> bytes:
    return bytes([tag]) + (bytes([len(content)]) if length is None else length) + content


def integer(v: int) -> bytes:
    """The DER INTEGER of a non-negative value."""
    return tlv(0x02, v.to_bytes(v.bit_length() // 8 + 1, "big"))


def seq(body: bytes, length: bytes | None = None) -> bytes:
    return tlv(0x30, body, length)


def decode(sig: bytes) -> tuple[int, int]:
    n = sig[3]
    r = int.from_bytes(sig[4:4 + n], "big")
    s = int.from_bytes(sig[6 + n:], "big")
    assert seq(integer(r) + integer(s)) == sig
    return r, s


def cv_msg(sig: bytes, *, sig_len=None, msg_len=None, extra=b"") -> bytes:
    """CertificateVerify, ecdsa_secp256r1_sha256. *extra* is inside the
    handshake message but beyond the declared signature length."""
    body = (b"\x04\x03"
            + (len(sig) if sig_len is None else sig_len).to_bytes(2, "big")
            + sig + extra)
    ml = len(body) if msg_len is None else msg_len
    return b"\x0f" + ml.to_bytes(3, "big") + body


class Rig:
    def __init__(self, transport, labels):
        self.t, self.labels = transport, labels
        q = KEY.public_key().public_bytes(
            serialization.Encoding.X962,
            serialization.PublicFormat.UncompressedPoint)[1:]
        self.q = q
        self.passed = self.failed = 0

    def run(self, msg: bytes, rec_len=None):
        t, lb = self.t, self.labels
        rl = len(msg) if rec_len is None else rec_len
        write_bytes(t, lb["tls_rec_buf"], bytes(320))
        write_bytes(t, lb["tls_rec_buf"], msg)
        write_bytes(t, lb["tls_rec_len"], bytes([rl & 0xFF, rl >> 8]))
        write_bytes(t, lb["tls_transcript"], TRANSCRIPT)
        write_bytes(t, lb["ecdsa_pubkey_x"], self.q[:32])
        write_bytes(t, lb["ecdsa_pubkey_y"], self.q[32:])
        write_bytes(t, lb["ecdsa_sig_r"], b"\x5a" * 64)
        write_bytes(t, lb["tls_recv_sub_progress"], bytes([0]))
        write_bytes(t, A.DRIVER_ADDR, A.build_driver(
            lb["tls_handle_cert_verify"], lb["tls_hs_ptr_reset"]))
        write_bytes(t, A.LATCH_ADDR, bytes([A.POISON]))
        jsr(t, A.DRIVER_ADDR, timeout=1500.0, recover_on_timeout=True)
        c = read_bytes(t, A.LATCH_ADDR, 1)[0]
        prog = read_bytes(t, lb["tls_recv_sub_progress"], 1)[0]
        rs = bytes(read_bytes(t, lb["ecdsa_sig_r"], 64))
        q = bytes(read_bytes(t, lb["ecdsa_pubkey_x"], 32)) + \
            bytes(read_bytes(t, lb["ecdsa_pubkey_y"], 32))
        return c, prog, rs, q == self.q

    def check(self, name, ok, detail):
        print(f"       {'PASS' if ok else 'FAIL'} {name}: {detail}", flush=True)
        self.passed += bool(ok)
        self.failed += not ok

    def accept(self, name, msg, r, s):
        c, prog, rs, _ = self.run(msg)
        want = r.to_bytes(32, "big") + s.to_bytes(32, "big")
        self.check(name, c == 0 and prog == 0x27 and rs == want,
                   f"C={c} (want 0), progress ${prog:02X} (want $27), "
                   f"r|s {'right-aligned' if rs == want else 'WRONG'}")

    def refuse(self, name, msg, want_prog=0x23, rec_len=None):
        c, prog, _, q_ok = self.run(msg, rec_len)
        self.check(f"refuse {name}", c == 1 and prog == want_prog and q_ok,
                   f"C={c} (want 1), progress ${prog:02X} (want ${want_prog:02X}), "
                   f"pubkey {'intact' if q_ok else 'OVERWRITTEN'}")


def real_signatures(rig, which):
    print("\n  [A] real signatures, real verifier: accepted and verify TRUE")
    for i in which:
        name, hexsig = REAL[i]
        sig = bytes.fromhex(hexsig)
        KEY.public_key().verify(sig, SIGNED, ec.ECDSA(hashes.SHA256()))
        rig.accept(name, cv_msg(sig), *decode(sig))


def range_is_the_verifiers(rig):
    print("\n  [B] r, s outside [1, n-1] in valid DER: the verifier refuses")
    r, s = decode(bytes.fromhex(REAL[1][1]))
    for name, a, b in (("r = 0 (02 01 00)", 0, s), ("s = 0 (02 01 00)", r, 0),
                       ("r = n", N, s), ("s = 2^256 - 1", r, 2 ** 256 - 1)):
        c, prog, rs, _ = rig.run(cv_msg(seq(integer(a) + integer(b))))
        want = a.to_bytes(32, "big") + b.to_bytes(32, "big")
        rig.check(name, c == 1 and prog == 0x27 and rs == want,
                  f"C={c} (want 1), progress ${prog:02X} (want $27: parsed, "
                  f"refused by ecdsa_verify), r|s {'as sent' if rs == want else 'WRONG'}")


def every_length(rig):
    print("\n  [C] every value length, top bit clear and set (verify stubbed)")
    other = int.from_bytes(bytes(range(0x41, 0x61)), "big")
    values = [0]
    for n in range(1, 33):
        tail = bytes((0x11 + 7 * i) & 0xFF for i in range(n - 1))
        for top in (0x01, 0x7F, 0x80, 0xFF):
            values.append(int.from_bytes(bytes([top]) + tail, "big"))
    for field in ("r", "s"):
        bad = []
        for v in values:
            r, s = (v, other) if field == "r" else (other, v)
            c, prog, rs, _ = rig.run(cv_msg(seq(integer(r) + integer(s))))
            if not (c == 0 and prog == 0x27
                    and rs == r.to_bytes(32, "big") + s.to_bytes(32, "big")):
                bad.append(f"{len(integer(v)) - 2} B {v:#x}: C={c} ${prog:02X}")
        rig.check(f"{field}: {len(values)} values, encoded 1..33 B",
                  not bad, "all accepted, right-aligned" if not bad
                  else f"{len(bad)} rejected or wrong, first {bad[:3]}")
    one = seq(integer(1) + integer(1))
    rig.accept("shortest signature (8 B)", cv_msg(one), 1, 1)
    big = 2 ** 256 - 1
    rig.accept("longest signature (72 B)", cv_msg(seq(integer(big) + integer(big))),
               big, big)


def refusals(rig, ip65):
    print("\n  [D] refusals (verify stubbed: C=0 means the parser accepted)")
    # r32/s32 with top bits clear; r33/s33
    r, s = decode(bytes.fromhex(REAL[1][1]))
    R, S = decode(bytes.fromhex(REAL[0][1]))
    ri, si, Ri, Si = integer(r), integer(s), integer(R), integer(S)
    good = seq(ri + si)
    n = len(ri + si)
    ref = rig.refuse

    # SEQUENCE
    ref("SEQUENCE length +1", cv_msg(seq(ri + si, bytes([n + 1]))))
    ref("SEQUENCE length -1", cv_msg(seq(ri + si, bytes([n - 1]))))
    ref("SEQUENCE length 0", cv_msg(seq(ri + si, b"\x00")))
    ref("SEQUENCE length long form 81 nn", cv_msg(seq(ri + si, bytes([0x81, n]))))
    ref("SEQUENCE indefinite length 80", cv_msg(seq(ri + si + b"\0\0", b"\x80")))
    ref("SEQUENCE tag 31", cv_msg(b"\x31" + good[1:]))
    # trailing bytes
    ref("trailing byte inside the signature, after the SEQUENCE", cv_msg(good + b"\0"))
    ref("trailing byte inside the SEQUENCE, after s", cv_msg(seq(ri + si + b"\0")))
    ref("a third INTEGER inside the SEQUENCE", cv_msg(seq(ri + si + integer(1))))
    ref("trailing byte beyond the signature length", cv_msg(good, extra=b"\0"), 0x22)
    # signature length field / handshake length
    m = cv_msg(good, sig_len=len(good) + 1, msg_len=len(good) + 5)
    ref("signature length one more than the SEQUENCE", m, rec_len=len(m) + 1)
    ref("signature length one less than the SEQUENCE",
        cv_msg(good, sig_len=len(good) - 1, msg_len=len(good) + 3))
    ref("signature length +1, message length honest",
        cv_msg(good, sig_len=len(good) + 1), 0x22)
    ref("message length +1", cv_msg(good, msg_len=len(good) + 5), 0x22)
    ref("message length -1", cv_msg(good, msg_len=len(good) + 3), 0x22)
    ref("message length +$100", cv_msg(good, msg_len=len(good) + 4 + 0x100), 0x22)
    ref("message length +$10000", cv_msg(good, msg_len=len(good) + 4 + 0x10000), 0x22)
    ref("signature length high byte 1", cv_msg(good, sig_len=0x100 + len(good)), 0x22)
    if ip65:
        m = cv_msg(good)
        ref("record one byte short of the message (ip65)", m, 0x22, rec_len=len(m) - 1)
        ref("record of 4 bytes (ip65)", m, 0x22, rec_len=4)
        c, prog, _, _ = rig.run(m, rec_len=0x100)
        rig.check("accept a record longer than the message, rec_len $0100 (ip65)",
                  c == 0 and prog == 0x27, f"C={c} (want 0), progress ${prog:02X}")
    # INTEGERs: both positions
    for f, a, b, A33 in (("r", ri, si, Ri), ("s", si, ri, Si)):
        def put(x, other=b, f=f):
            return cv_msg(seq(x + other if f == "r" else other + x))
        v = a[2:]          # 32 bytes, top bit clear
        w = A33[2:]        # 00 + 32 bytes, top bit set
        ref(f"{f}: extra 00 before a 32-byte value", put(tlv(0x02, b"\0" + v)))
        ref(f"{f}: extra 00 on a 33-byte integer (34)", put(tlv(0x02, b"\0" + w)))
        ref(f"{f}: two 00 before a short value", put(tlv(0x02, b"\0\0\x90\x01")))
        ref(f"{f}: 00 00", put(tlv(0x02, b"\0\0")))
        ref(f"{f}: 00 7F", put(tlv(0x02, b"\0\x7f")))
        ref(f"{f}: required 00 missing (negative, 32 B)", put(tlv(0x02, w[1:])))
        ref(f"{f}: negative one-byte 80", put(tlv(0x02, b"\x80")))
        ref(f"{f}: FF FF sign-extended", put(tlv(0x02, b"\xff\xff")))
        ref(f"{f}: 33 bytes, first 01", put(tlv(0x02, b"\x01" + w[1:])))
        ref(f"{f}: 34 bytes, first 01", put(tlv(0x02, b"\x01\x02" + w[1:])))
        ref(f"{f}: length 0", put(tlv(0x02, b"")))
        ref(f"{f}: tag 03", put(b"\x03" + a[1:]))
        ref(f"{f}: tag 22 (constructed)", put(b"\x22" + a[1:]))
        ref(f"{f}: long-form length 81 20", put(tlv(0x02, v, b"\x81\x20")))
        ref(f"{f}: indefinite length 80", put(tlv(0x02, v + b"\0\0", b"\x80")))
        ref(f"{f}: length FF", put(tlv(0x02, v, b"\xff")))
    ref("s runs one past the SEQUENCE", cv_msg(seq(ri + tlv(0x02, s.to_bytes(32, "big"), b"\x21"))))
    ref("s ends one short of the SEQUENCE", cv_msg(seq(ri + tlv(0x02, s.to_bytes(32, "big"), b"\x1f"))))
    ref("r swallows the s header", cv_msg(seq(tlv(0x02, r.to_bytes(32, "big"), b"\x21") + si)))
    ref("no s", cv_msg(seq(ri)))
    ref("empty SEQUENCE", cv_msg(seq(b"")))
    ref("empty signature", cv_msg(b""))
    ref("one byte 30", cv_msg(b"\x30"))


def through_the_deframer(rig):
    """[E] The route a UCI handshake takes: tls_hs_ptr is wherever the
    deframer left it, not tls_rec_buf (verify stubbed)."""
    print("\n  [E] CertificateVerify through tls_deframe_pump, not at tls_rec_buf")
    t, lb = rig.t, rig.labels
    d = D.Rig(t, lb)
    D.install_stub(t, lb["tls_deframe_pump"])
    r, s = decode(bytes.fromhex(REAL[1][1]))
    good = seq(integer(r) + integer(s))
    want = r.to_bytes(32, "big") + s.to_bytes(32, "big")
    ee = D.hs_msg(D.HS_EE, b"\0\0")
    m = cv_msg(good)
    state = bytes(read_bytes(t, lb["tls_state"], 1))

    def drive(records, states):
        d.reset()
        write_bytes(t, lb["ecdsa_pubkey_x"], rig.q[:32])
        write_bytes(t, lb["ecdsa_pubkey_y"], rig.q[32:])
        write_bytes(t, lb["ecdsa_sig_r"], b"\x5a" * 64)
        write_bytes(t, lb["tls_recv_sub_progress"], b"\0")
        ev = d.drive(records, states)
        prog = read_bytes(t, lb["tls_recv_sub_progress"], 1)[0]
        rs = bytes(read_bytes(t, lb["ecdsa_sig_r"], 64))
        return ev, prog, rs, d.hs_ptr()

    try:
        behind = [D.TLS_STATE_ENCRYPTED_EXT, D.TLS_STATE_CERT_VERIFY]
        for name, records, states, at in (
                ("accept behind EncryptedExtensions in one record",
                 [ee + m], behind, lb["tls_rec_buf"] + len(ee)),
                ("accept split across two records",
                 [m[:20], m[20:]], [D.TLS_STATE_CERT_VERIFY],
                 lb["df_carry_buf"])):
            ev, prog, rs, ptr = drive(records, states)
            rig.check(name, ev == ["msg"] * len(states) and prog == 0x27
                      and rs == want and ptr == at,
                      f"events={ev}, progress ${prog:02X} (want $27), r|s "
                      f"{'right-aligned' if rs == want else 'WRONG'}, "
                      f"message at ${ptr:04X} (want ${at:04X})")
        lenient = cv_msg(seq(integer(r) + integer(s) + b"\0"))
        ev, prog, _, ptr = drive([ee + lenient], behind)
        at = lb["tls_rec_buf"] + len(ee)
        rig.check("refuse a trailing byte inside the SEQUENCE, behind "
                  "EncryptedExtensions",
                  ev == ["msg", ("err", D.ERR_DISPATCH)] and prog == 0x23
                  and ptr == at,
                  f"events={ev}, progress ${prog:02X} (want $23), "
                  f"message at ${ptr:04X} (want ${at:04X})")
    finally:
        write_bytes(t, lb["tls_state"], state)


def run_tests(transport, labels, real=RUNNER_REAL) -> tuple[int, int]:
    print("\n  CertificateVerify: strict DER")
    need = ["tls_handle_cert_verify", "tls_hs_ptr_reset", "tls_rec_buf",
            "tls_rec_len", "tls_transcript", "ecdsa_verify", "ecdsa_sig_r",
            "ecdsa_pubkey_x", "ecdsa_pubkey_y", "tls_recv_sub_progress",
            "sqtab_init"]
    missing = [n for n in need if labels.address(n) is None]
    if missing:
        print(f"       FAIL: missing labels {missing}")
        return 0, 1
    jsr(transport, labels["sqtab_init"], timeout=60.0)
    rig = Rig(transport, labels)
    saved = bytes(read_bytes(transport, labels["tls_rec_buf"], 320))
    try:
        if real:
            real_signatures(rig, real)
            range_is_the_verifiers(rig)
        p = A.Patcher(transport)
        try:
            p.patch(labels["ecdsa_verify"], b"\x18\x60", "ecdsa_verify CLC/RTS")
            every_length(rig)
            refusals(rig, labels.address("tls_deframe_pump") is None)
            if labels.address("tls_deframe_pump") is not None:
                through_the_deframer(rig)
        finally:
            p.restore()
    finally:
        write_bytes(transport, labels["tls_rec_buf"], saved)
    return rig.passed, rig.failed


def main() -> int:
    os.chdir(PROJECT_ROOT)
    if sys.argv[1:] not in ([], ["parse"]):
        print("usage: test_certverify_der.py [parse]")
        return 2
    real = () if sys.argv[1:] else tuple(range(len(REAL)))
    make_args = [f"BACKEND={os.environ['BACKEND']}"] if os.environ.get("BACKEND") else []
    if not os.environ.get("C64_SKIP_BUILD"):
        subprocess.run(["make", "clean"], capture_output=True)
        r = subprocess.run(["make", *make_args], capture_output=True, text=True)
        if r.returncode != 0:
            print(f"Build failed:\n{r.stderr}")
            return 1
    if not os.path.exists(PRG_PATH):
        return cannot_run(f"{PRG_PATH} not found", executed=0, total=None,
                          certifies="strict DER CertificateVerify parsing")
    labels = Labels.from_file(LABELS_PATH)
    config = default_vice_config(prg_path=PRG_PATH, warp=True, ntsc=True, sound=False)
    with ViceInstanceManager(config=config) as mgr:
        inst = mgr.acquire()
        t = inst.transport
        try:
            if wait_for_text(t, "Q=QUIT", timeout=menu_wait(120), verbose=False) is None:
                print("FATAL: main menu did not appear")
                return 1
            passed, failed = run_tests(t, labels, real)
        finally:
            mgr.release(inst)
    print("\n" + "=" * 60)
    print(f"  Passed: {passed}/{passed + failed}")
    return verdict(passed, failed, certifies="strict DER CertificateVerify parsing")


if __name__ == "__main__":
    sys.exit(main())
