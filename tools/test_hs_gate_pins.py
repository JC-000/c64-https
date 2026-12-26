#!/usr/bin/env python3
"""test_hs_gate_pins.py - two TLS security gates that no other suite reaches
(audit 2026-12-22 findings X01-1 and T01-8). VICE, no network, no listener.

  [1] The ip65 arm of the #152 handshake-SEQUENCE gate (T01-8 / X01-2).
      ``tls_recv_encrypted`` on a non-deframer build dispatches on the type
      byte of a decrypted handshake record; ``TLS_HS_SEQ_CHECK`` (src/tls13.s)
      is what stops four EncryptedExtensions from satisfying the four
      unconditional receives of ``tls_connect``. tools/test_hs_sequence.py
      covers only the UCI deframer arm. Here real ChaCha20-Poly1305 records
      (sealed on the host) go through the real TCP ring and the real record
      layer, for every (tls_state, message type) pair of the four gated
      states x four types. The three handlers are replaced in RAM by
      witnesses (INC counter; SEC; RTS), so "a handler was entered" is
      observed directly rather than inferred from a later failure:

        due type, presented   -> reaches its route (EE: C=0; others: the
                                 handler witness fires; this is the control
                                 that a gate rejecting everything fails)
        any other type        -> C=1, NO handler entered, a handful of polls

      Skipped (0 checks, said so) on a TLS_STREAM_DEFRAME build: there the
      same macro sits in the deframer and test_hs_sequence.py owns it.

  [2] The #153 all-zero X25519 abort at its ONLY enforcement point (X01-1).
      ``tls_ecdh_compute_shared`` only returns C=1 for an all-zero secret;
      the abort is the ``bcs @sh_error`` after the call in
      ``tls_recv_server_hello`` (tools/test_ecdh_zero_check.py drives the
      callee, never the caller). The real ``tls_connect`` runs with key
      generation and ClientHello sending stubbed and
      ``tls_derive_handshake_keys`` replaced by a witness; a real
      ServerHello (001D share) arrives through the ring. A share of 32 zero
      bytes, and the small-order point u=1, must end the connection at
      SERVER_HELLO (C=1, tls_last_state = 2) with the key schedule never
      entered; the honest base-point share (u=9) is the control: the key
      schedule IS entered and tls_shared_secret equals the host's X25519.
      The PQ_HYBRID call site is pinned in tools/test_pq_kem.py [9].

  [3] (batch-4a review G-2) tls_handle_cert_verify returns ecdsa_verify's
      verdict: a signature valid for another transcript is refused after the
      verify ran; the right one is accepted.

  [4] (X01-3, review G-3; certlist review D-1/G-1) the in-place
      tls_handle_certificate binds msg_len, list_len, data_len (and on ip65
      the record length) to each other, with a well-formed stale entry after
      the message; legitimate chains with awkward lengths are still accepted.
  [4b] the same through the real ip65 record path (ring, AEAD, dispatch).

Backend-agnostic (ip65 or BACKEND=uci, non-PQ). Mutants:
tools/mutate_hs_gate_pins.py.

    python3 tools/test_hs_gate_pins.py            # builds bare `make`
    C64_SKIP_BUILD=1 python3 tools/test_hs_gate_pins.py
"""

import os
import secrets
import struct
import subprocess
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from c64_test_harness import (  # noqa: E402
    Labels, ViceInstanceManager, read_bytes, write_bytes, jsr, wait_for_text,
)
from _vice_helpers import default_vice_config, menu_wait  # noqa: E402
from _skip_policy import cannot_run, verdict  # noqa: E402
import test_aead_fail_closed as A  # noqa: E402

PROJECT_ROOT = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..")
PRG_PATH = os.path.join(PROJECT_ROOT, "build", "c64-https.prg")
LABELS_PATH = os.path.join(PROJECT_ROOT, "build", "labels.txt")

# src/constants.inc handshake message types
HS_EE, HS_CERT, HS_CV, HS_FIN = 8, 11, 15, 20
HS_NAMES = {HS_EE: "EncryptedExtensions", HS_CERT: "Certificate",
            HS_CV: "CertificateVerify", HS_FIN: "Finished"}
# tls_state -> the one type due in it
DUE = {A.TLS_STATE_ENCRYPTED_EXT: HS_EE, A.TLS_STATE_CERTIFICATE: HS_CERT,
       A.TLS_STATE_CERT_VERIFY: HS_CV, A.TLS_STATE_FINISHED: HS_FIN}
STATE_NAMES = {3: "ENCRYPTED_EXT", 4: "CERTIFICATE", 5: "CERT_VERIFY",
               6: "FINISHED"}

WITNESS = 0x03C0          # 3 B: certificate, cert_verify, finished entries
WITNESS_FOR = {HS_CERT: ("tls_handle_certificate", 0),
               HS_CV: ("tls_handle_cert_verify", 1),
               HS_FIN: ("tls_verify_finished", 2)}
CONN_WITNESS = 0x03C8     # tls_derive_handshake_keys entered
MAX_POLLS = 8

P25519 = (1 << 255) - 19


def witness_stub(addr: int) -> bytes:
    """INC addr; SEC; RTS."""
    return bytes([0xEE, addr & 0xFF, addr >> 8, 0x38, 0x60])


def hs_record(typ: int, body: bytes = b"\xAA" * 4) -> bytes:
    return bytes([typ]) + len(body).to_bytes(3, "big") + body


# --------------------------------------------------------------------------
# [1] ip65 arm of the #152 sequence gate
# --------------------------------------------------------------------------

def test_ip65_sequence_gate(transport, labels) -> tuple[int, int]:
    print("\n  [1] ip65 arm of the #152 handshake-sequence gate")
    need = ["tls_recv_encrypted", "tls_hs_read_key", "tls_hs_read_iv",
            "tls_app_read_key", "tls_app_read_iv",
            "tls_handle_certificate", "tls_handle_cert_verify",
            "tls_verify_finished"]
    missing = [n for n in need if labels.address(n) is None]
    if missing:
        print(f"       FAIL: missing labels {missing}")
        return 0, 1
    if labels.address("tls_deframe_pump") is not None:
        print("       (TLS_STREAM_DEFRAME build: the gate is the deframer's, "
              "owned by tools/test_hs_sequence.py; 0 checks here)")
        return 0, 0
    key, iv = secrets.token_bytes(32), secrets.token_bytes(12)
    passed = failed = 0
    for state in (3, 4, 5, 6):
        for typ in (HS_EE, HS_CERT, HS_CV, HS_FIN):
            due = DUE[state] == typ
            p = A.Patcher(transport)
            try:
                p.patch(WITNESS, bytes(3), "witness")
                for _, (lbl, idx) in WITNESS_FOR.items():
                    p.patch(labels[lbl], witness_stub(WITNESS + idx),
                            f"{lbl} witness")
                r = A.run_receive(
                    transport, labels,
                    stream=A.seal(key, iv, 0, A.TLS_CT_HANDSHAKE,
                                  hs_record(typ)),
                    state=state, keys=("tls_hs_read_key", "tls_hs_read_iv"),
                    key=key, iv=iv, target="tls_recv_encrypted")
                w = read_bytes(transport, WITNESS, 3)
            finally:
                p.restore()
            entered = [i for i in range(3) if w[i]]
            if due and typ == HS_EE:
                ok = r["carry"] == 0 and not entered
                want = "due EE: C=0, no handler"
            elif due:
                ok = (entered == [WITNESS_FOR[typ][1]] and w[WITNESS_FOR[typ][1]] == 1
                      and r["carry"] == 1)
                want = "due type: its handler entered once (witness C=1)"
            else:
                ok = (r["carry"] == 1 and not entered
                      and r["polls"] <= MAX_POLLS and not r["timed_out"])
                want = "wrong type: C=1, no handler, <= 8 polls"
            print(f"       {'PASS' if ok else 'FAIL'} state {STATE_NAMES[state]:<13}"
                  f" <- {HS_NAMES[typ]:<20} [{want}] C={r['carry']} "
                  f"handlers={w.hex()} polls={r['polls']}")
            passed += ok
            failed += not ok

    # The gate's HIGH range bound (batch-4a review G-4). Above the window the
    # table index would run off the end, so the byte just past the table is
    # overwritten in RAM with the EE type: with the bound removed the compare
    # then MATCHES and EE is accepted. Only state 7 is pinned: a `bcs` ->
    # `beq` mutant that admits states 8..$FF survives.
    # The LOW bound is not pinned. Its mutant is equivalent in the shipped
    # image: the bytes below tls_hs_allowed are not accepted message types,
    # and states 0-2 are unreachable from tls_connect. A pin exists (state 0
    # with a forged table byte) but it detects by hanging, at ~180 s, so it
    # is left out.
    if labels.address("tls_hs_allowed") is None:
        print("       FAIL: label tls_hs_allowed missing")
        return passed, failed + 1
    table = labels["tls_hs_allowed"]
    # The record layer picks the read key from tls_state: state 7 is fed a
    # record sealed under the app key.
    for state, addr, side in ((7, table + 4, "above"),):
        stream = A.seal(key, iv, 0, A.TLS_CT_HANDSHAKE, hs_record(HS_EE))
        kl = ("tls_app_read_key", "tls_app_read_iv")
        p = A.Patcher(transport)
        try:
            p.patch(addr, bytes([HS_EE]), "table neighbour")
            p.patch(WITNESS, bytes(3), "witness")
            for _, (lbl, idx) in WITNESS_FOR.items():
                p.patch(labels[lbl], witness_stub(WITNESS + idx), f"{lbl} witness")
            r = A.run_receive(
                transport, labels,
                stream=stream, state=state, keys=kl,
                key=key, iv=iv, target="tls_recv_encrypted")
            w = read_bytes(transport, WITNESS, 3)
        finally:
            p.restore()
        ok = r["carry"] == 1 and not any(w) and not r["timed_out"]
        print(f"       {'PASS' if ok else 'FAIL'} tls_state {state} ({side} the window) "
              f"<- EncryptedExtensions, neighbour byte forged to EE "
              f"[range bound: C=1] C={r['carry']} handlers={w.hex()}")
        passed += ok
        failed += not ok
    return passed, failed


# --------------------------------------------------------------------------
# [3] CertificateVerify honours the verifier's verdict
# --------------------------------------------------------------------------

def test_cert_verify_verdict(transport, labels) -> tuple[int, int]:
    """tls_handle_cert_verify must return the verdict of ecdsa_verify. A
    well-formed 0x0403 message whose signature is valid for another
    transcript must be refused AFTER the verify ran (tls_recv_sub_progress
    $27, C=1); the same message signed over the right transcript must be
    accepted (C=0, $27), which keeps a parser or verifier that refuses
    everything from passing. Two real P-256 verifies (~1 min each under
    VICE on the default image). Review G-2: the only other pin, kat_oracle
    3n, is not dispatched and runs on streaming (UCI) builds only."""
    print("\n  [3] CertificateVerify returns the verifier's verdict")
    need = ["tls_handle_cert_verify", "tls_hs_ptr_reset", "tls_rec_buf",
            "tls_transcript", "ecdsa_pubkey_x", "ecdsa_pubkey_y",
            "tls_recv_sub_progress"]
    missing = [n for n in need if labels.address(n) is None]
    if missing:
        print(f"       FAIL: missing labels {missing}")
        return 0, 1
    import hashlib
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import ec
    key = ec.derive_private_key(0x5EC0DE0FCE27B0F, ec.SECP256R1())
    xy = key.public_key().public_bytes(
        serialization.Encoding.X962,
        serialization.PublicFormat.UncompressedPoint)[1:]
    good_t = hashlib.sha256(b"hs gate pins: the real transcript").digest()
    bad_t = hashlib.sha256(b"hs gate pins: some other transcript").digest()
    signed = b" " * 64 + b"TLS 1.3, server CertificateVerify" + b"\x00"
    sig_der = key.sign(signed + bad_t, ec.ECDSA(hashes.SHA256()))
    sig_good = key.sign(signed + good_t, ec.ECDSA(hashes.SHA256()))
    passed = failed = 0
    for name, sig, want_c in (("signature over THIS transcript", sig_good, 0),
                              ("signature over ANOTHER transcript", sig_der, 1)):
        body = b"\x04\x03" + len(sig).to_bytes(2, "big") + sig
        msg = bytes([0x0F]) + len(body).to_bytes(3, "big") + body
        write_bytes(transport, labels["tls_rec_buf"], bytes(256))
        write_bytes(transport, labels["tls_rec_buf"], msg)
        write_bytes(transport, labels["tls_transcript"], good_t)
        write_bytes(transport, labels["ecdsa_pubkey_x"], xy[:32])
        write_bytes(transport, labels["ecdsa_pubkey_y"], xy[32:])
        write_bytes(transport, labels["tls_recv_sub_progress"], bytes([0]))
        write_bytes(transport, A.DRIVER_ADDR, A.build_driver(
            labels["tls_handle_cert_verify"], labels["tls_hs_ptr_reset"]))
        write_bytes(transport, A.LATCH_ADDR, bytes([A.POISON]))
        timed_out = False
        try:
            jsr(transport, A.DRIVER_ADDR, timeout=1500.0, recover_on_timeout=True)
        except Exception as e:  # noqa: BLE001
            timed_out = True
            print(f"        JSR did not return: {e}")
        c = read_bytes(transport, A.LATCH_ADDR, 1)[0]
        prog = read_bytes(transport, labels["tls_recv_sub_progress"], 1)[0]
        ok = c == want_c and prog == 0x27 and not timed_out
        print(f"       {'PASS' if ok else 'FAIL'} {name}: C={c} (want {want_c}), "
              f"progress ${prog:02X} (want $27: the verify ran)")
        passed += ok
        failed += not ok
    return passed, failed


# --------------------------------------------------------------------------
# [4] in-place Certificate: an empty / too-short certificate_list is refused
# --------------------------------------------------------------------------

def test_inplace_empty_cert_list(transport, labels) -> tuple[int, int]:
    """tls_handle_certificate (the whole-record route: ip65, and the UCI
    deframer's in-place dispatch) must bind every server-chosen length to
    what was received (X01-3, batch-4a review G-3, certlist review D-1/G-1):

      msg_len == list_len + 4           (RFC 8446 4.4.2, ctx length 0)
      list_len >= 3 + data_len + 2      (the entry is inside the list)
      ip65 only: msg_len + 4 <= tls_rec_len (inside the decrypted record;
                 UCI's deframer routes here only for a message wholly inside
                 its record, so there is no record length to compare)

    Each case rewrites tls_rec_buf (and tls_rec_len) itself; bytes AFTER the
    message are a real leaf entry, so a handler that reads past the message
    takes the leaf's key. Accept cases prove the rig reaches key extraction
    and that no length check falsely refuses a legitimate chain: lengths
    chosen to cross 256 in both directions, a list - data difference of
    exactly $100 (low byte < 5), and a multi-KB second entry. Reject cases
    include a lying list_len on an empty message, every off-by-one of
    msg_len, and entry/list differences whose LOW byte alone would pass."""
    print("\n  [4] in-place Certificate: every length bound to what was received")
    need = ["tls_handle_certificate", "tls_hs_ptr_reset", "tls_rec_buf",
            "tls_rec_len", "ecdsa_pubkey_x", "ecdsa_pubkey_y"]
    missing = [n for n in need if labels.address(n) is None]
    if missing:
        print(f"       FAIL: missing labels {missing}")
        return 0, 1
    ip65 = labels.address("tls_deframe_pump") is None
    import test_tls_deframe as D
    if labels.address("tls_hostname_len") is not None:
        D.install_hostname(transport, labels)   # UCI: name check needs it
    leaf, px, py = D.generate_p256_cert()
    want_key = px + py
    L = len(leaf)

    def entry(data_len=None, ext=b"\x00\x00", pad=0):
        d = leaf + bytes(pad)
        return len(d).to_bytes(3, "big") + d + ext

    def cert(lst: bytes, *, list_len=None, msg_len=None, b1=0, ctx=b""):
        """Certificate message; list_len/msg_len override the honest values."""
        ll = len(lst) if list_len is None else list_len
        body_len = 1 + len(ctx) + 3 + len(lst)
        ml = body_len if msg_len is None else msg_len
        return (bytes([0x0B, b1]) + (ml & 0xFFFF).to_bytes(2, "big")
                + bytes([len(ctx)]) + ctx + ll.to_bytes(3, "big") + lst)

    e1 = entry()                                    # 3 + L + 2
    second = lambda n: len(bytes(n)).to_bytes(3, "big") + bytes(n) + b"\x00\x00"
    honest = cert(e1)
    # (name, message, bytes after it in the buffer, rec_len or None = len(msg),
    #  want carry, ip65-only)
    cases = [
        ("control: one real entry", honest, b"", None, 0, False),
        ("accept: leaf + 5 B extensions + a second entry",
         cert(entry(ext=b"\x00\x03\x00\x0b\x00") + second(200)), b"", None, 0, False),
        ("accept: two entries, list - data = $0100 exactly (low byte 0 < 5)",
         cert(e1 + second(246)), b"", None, 0, False),
        ("accept: multi-KB chain, second entry 2400 B",
         cert(e1 + second(2400)), b"", None, 0, False),
        ("accept: page-crossing, data_len $01FE, list = data + 5 ($0203)",
         cert(entry(pad=0x1FE - L)), b"", None, 0, False),
        ("accept: record longer than the message by $F8 (rec - list = $0100)",
         honest, b"", len(honest) + 0xF8, 0, True),
        ("empty list, stale well-formed entry after the message",
         cert(b""), e1, None, 1, False),
        ("empty message (len 4), list_len LIES = len(entry), entry in the same record",
         cert(b"", list_len=len(e1)), e1, None, 1, False),
        ("empty message, list_len $FFFF, entry after",
         cert(b"", list_len=0xFFFF), e1, None, 1, False),
        ("message holds only the entry header, list_len honest-looking, cert past the end",
         cert(e1[:3], list_len=len(e1), msg_len=4 + 3), e1[3:], None, 1, False),
        ("msg_len 0, list_len $FFFC (list_len + 4 carries to 0), entry after",
         cert(b"", list_len=0xFFFC, msg_len=0), e1, None, 1, False),
        ("msg_len = list_len + 3", cert(e1, msg_len=len(e1) + 3), b"", None, 1, False),
        ("msg_len = list_len + 5", cert(e1, msg_len=len(e1) + 5), b"", None, 1, False),
        ("msg_len high byte non-zero (bytes 2-3 consistent)",
         cert(e1, b1=1), b"", None, 1, False),
        ("msg_len off by $0100 only in its high half",
         cert(e1, msg_len=len(e1) + 4 + 0x100), b"", None, 1, False),
        ("non-empty certificate_request_context", cert(e1, ctx=b"\x01"), b"", None, 1, False),
        ("list shorter than the entry header (2), entry contiguous",
         cert(e1[:2]), e1[2:], None, 1, False),
        ("list one short of the entry it holds",
         cert(e1[:-1]), e1[-1:], None, 1, False),
        ("list < data_len by $0100 - 6, low bytes alone would pass (diff 6 >= 5)",
         cert(e1[:(L & 0xFF) + 6]), e1[(L & 0xFF) + 6:], None, 1, False),
        ("page-crossing, data_len $01FE, list = data + 4 ($0202)",
         cert(entry(pad=0x1FE - L)[:-1]), b"\x00", None, 1, False),
        ("consistent lengths but the record is one byte short of the message",
         honest, b"", len(honest) - 1, 1, True),
        ("consistent lengths, record 11 B, entry bytes after it",
         honest, b"", 11, 1, True),
    ]
    passed = failed = 0
    window = 3072 + 64
    saved = read_bytes(transport, labels["tls_rec_buf"], window)
    try:
        for name, m, after, rec_len, want_c, ip65_only in cases:
            if ip65_only and not ip65:
                continue
            # default: the record holds the message AND whatever follows it
            # (so a record bound cannot mask the length binding under test)
            rl = len(m) + len(after) if rec_len is None else rec_len
            write_bytes(transport, labels["tls_rec_buf"], bytes(window))
            write_bytes(transport, labels["tls_rec_buf"], m + after)
            write_bytes(transport, labels["tls_rec_len"],
                        bytes([rl & 0xFF, rl >> 8]))
            write_bytes(transport, labels["ecdsa_pubkey_x"], bytes(64))
            write_bytes(transport, A.DRIVER_ADDR, A.build_driver(
                labels["tls_handle_certificate"], labels["tls_hs_ptr_reset"]))
            write_bytes(transport, A.LATCH_ADDR, bytes([A.POISON]))
            timed_out = False
            try:
                jsr(transport, A.DRIVER_ADDR, timeout=120.0, recover_on_timeout=True)
            except Exception as e:  # noqa: BLE001
                timed_out = True
                print(f"        JSR did not return: {e}")
            c = read_bytes(transport, A.LATCH_ADDR, 1)[0]
            key = bytes(read_bytes(transport, labels["ecdsa_pubkey_x"], 32)) + \
                bytes(read_bytes(transport, labels["ecdsa_pubkey_y"], 32))
            if want_c == 0:
                ok = c == 0 and key == want_key
            else:
                ok = c == 1 and key == bytes(64)
            ok = ok and not timed_out
            print(f"       {'PASS' if ok else 'FAIL'} {name}: C={c} (want {want_c}), "
                  f"pubkey {'= LEAF KEY' if key == want_key else ('empty' if key == bytes(64) else 'other')}")
            passed += ok
            failed += not ok
    finally:
        write_bytes(transport, labels["tls_rec_buf"], bytes(saved))
    return passed, failed


def test_inplace_cert_full_record(transport, labels) -> tuple[int, int]:
    """[4b] ip65 only: the same bounds through the real record path (TCP ring,
    ChaCha20-Poly1305, tls_recv_encrypted dispatch). An EncryptedExtensions
    record leaves a leaf at tls_rec_buf+64 in its (ignored) body; a Certificate
    record that holds no certificate must not take its key from there."""
    print("\n  [4b] ip65 full record path: a Certificate record that holds no "
          "certificate takes no key from earlier plaintext")
    if labels.address("tls_deframe_pump") is not None:
        print("       (TLS_STREAM_DEFRAME build: no record-length route; 0 checks)")
        return 0, 0
    import test_tls_deframe as D
    leaf, px, py = D.generate_p256_cert()
    want = px + py
    entry = len(leaf).to_bytes(3, "big") + leaf + b"\x00\x00"
    OFF = 64

    def hs(t, body):
        return bytes([t]) + len(body).to_bytes(3, "big") + body

    ee = hs(8, bytes(OFF - 4) + leaf)
    d_at_leaf = OFF - 11 + len(leaf)
    cases = [
        ("control: honest one-entry list", hs(11, b"\x00" + len(entry).to_bytes(3, "big") + entry), 0),
        ("7-byte message, list_len $0200, data_len reaches the stale leaf",
         hs(11, b"\x00" + (0x200).to_bytes(3, "big") + d_at_leaf.to_bytes(3, "big")), 1),
        ("empty message, list_len $0200, data_len in the 3 bytes after it",
         hs(11, b"\x00" + (0x200).to_bytes(3, "big")) + d_at_leaf.to_bytes(3, "big"), 1),
        ("msg_len = list_len + 4 consistent, record only 11 B, data_len reaches the stale leaf",
         bytes([11]) + (d_at_leaf + 5 + 4).to_bytes(3, "big") + b"\x00"
         + (d_at_leaf + 5).to_bytes(3, "big") + d_at_leaf.to_bytes(3, "big")[:3], 1),
    ]
    passed = failed = 0
    for name, content, want_c in cases:
        key, iv = secrets.token_bytes(32), secrets.token_bytes(12)
        write_bytes(transport, labels["tls_rec_buf"], bytes(548))
        r1 = A.run_receive(transport, labels,
                           stream=A.seal(key, iv, 0, A.TLS_CT_HANDSHAKE, ee),
                           state=3, keys=("tls_hs_read_key", "tls_hs_read_iv"),
                           key=key, iv=iv, target="tls_recv_encrypted")
        stale = bytes(read_bytes(transport, labels["tls_rec_buf"] + OFF, len(leaf))) == leaf
        write_bytes(transport, labels["ecdsa_pubkey_x"], bytes(64))
        r2 = A.run_receive(transport, labels,
                           stream=A.seal(key, iv, 0, A.TLS_CT_HANDSHAKE, content),
                           state=4, keys=("tls_hs_read_key", "tls_hs_read_iv"),
                           key=key, iv=iv, target="tls_recv_encrypted")
        k = bytes(read_bytes(transport, labels["ecdsa_pubkey_x"], 32)) + \
            bytes(read_bytes(transport, labels["ecdsa_pubkey_y"], 32))
        if want_c == 0:
            ok = r2["carry"] == 0 and k == want
        else:
            ok = r2["carry"] == 1 and k == bytes(64)
        ok = ok and r1["carry"] == 0 and stale and not r2["timed_out"]
        print(f"       {'PASS' if ok else 'FAIL'} {name}: EE C={r1['carry']} "
              f"stale-leaf-in-buf={stale}; Certificate record ({len(content)} B) "
              f"C={r2['carry']} (want {want_c}) key="
              f"{'LEAF' if k == want else ('empty' if k == bytes(64) else 'other')}")
        passed += ok
        failed += not ok
    return passed, failed


# --------------------------------------------------------------------------
# [2] #153 all-zero ECDH abort through tls_recv_server_hello
# --------------------------------------------------------------------------

def _ext(t: int, d: bytes) -> bytes:
    return struct.pack(">HH", t, len(d)) + d


def server_hello(share: bytes) -> bytes:
    exts = _ext(0x2B, b"\x03\x04") + _ext(0x33, struct.pack(">HH", 0x1D, len(share)) + share)
    body = (b"\x03\x03" + bytes((7 * i + 3) & 255 for i in range(32)) + b"\x00"
            + b"\x13\x03" + b"\x00" + struct.pack(">H", len(exts)) + exts)
    return bytes([2]) + len(body).to_bytes(3, "big") + body


def run_connect_share(transport, labels, share: bytes, priv: bytes) -> dict:
    """The real tls_connect, network faked, receiving a ServerHello whose
    key_share is *share*. Returns carry, tls_last_state, parse progress,
    key-schedule witness and the secret."""
    sh = server_hello(share)
    rec = b"\x16\x03\x03" + struct.pack(">H", len(sh)) + sh
    p = A.Patcher(transport)
    try:
        p.patch(A.STUB_ADDR, A.build_tail_setter(labels, len(rec)),
                "tail-setter net_poll")
        p.patch(labels["net_poll"], bytes([0x4C, *A._lohi(A.STUB_ADDR)]),
                "net_poll JMP")
        p.patch(labels["drbg_fill_bytes"], bytes([0x60]), "drbg RTS")
        p.patch(labels["tls_ecdh_generate_keypair"], bytes([0x60]), "keypair RTS")
        p.patch(labels["tls_send_client_hello"], bytes([0x18, 0x60]), "CH CLC/RTS")
        p.patch(labels["tls_ecdhe_privkey"], priv, "privkey")
        p.patch(CONN_WITNESS, bytes([0]), "derive witness")
        # entered => C=0 and the connect goes on to (fail) receive EE
        p.patch(labels["tls_derive_handshake_keys"],
                bytes([0xEE, CONN_WITNESS & 0xFF, CONN_WITNESS >> 8, 0x18, 0x60]),
                "derive witness stub")
        p.patch(A.DRIVER_ADDR, A.build_driver(labels["tls_connect"]), "driver")
        p.patch(A.LATCH_ADDR, bytes([A.POISON]), "carry latch")
        p.patch(A.COUNTER_ADDR, bytes(3), "poll counter")
        p.patch(labels["tls_recv_progress"], bytes([0]), "tls_recv_progress")
        p.patch(labels["tls_sh_err"], bytes([0]), "tls_sh_err")
        p.patch(labels["tls_shared_secret"], bytes([0xA5]) * 32, "shared secret")
        p.patch(labels["tcp_recv_buf"], rec, "tcp_recv_buf")
        p.patch(labels["tcp_recv_head"], bytes(2), "tcp_recv_head")
        p.patch(labels["tcp_recv_tail"], bytes(2), "tcp_recv_tail")
        timed_out = False
        try:
            jsr(transport, A.DRIVER_ADDR, timeout=900.0, recover_on_timeout=True)
        except Exception as e:  # noqa: BLE001
            timed_out = True
            print(f"        JSR did not return within 900 s: {e}")
        return {
            "timed_out": timed_out,
            "carry": read_bytes(transport, A.LATCH_ADDR, 1)[0],
            "last_state": read_bytes(transport, labels["tls_last_state"], 1)[0],
            "progress": read_bytes(transport, labels["tls_recv_progress"], 1)[0],
            "sh_err": read_bytes(transport, labels["tls_sh_err"], 1)[0],
            "derived": read_bytes(transport, CONN_WITNESS, 1)[0],
            "secret": bytes(read_bytes(transport, labels["tls_shared_secret"], 32)),
        }
    finally:
        p.restore()


def test_zero_ecdh_abort(transport, labels) -> tuple[int, int]:
    print("\n  [2] #153: an all-zero X25519 secret aborts tls_recv_server_hello")
    need = ["tls_connect", "tls_recv_server_hello", "tls_ecdhe_privkey",
            "tls_ecdh_generate_keypair", "tls_send_client_hello",
            "drbg_fill_bytes", "tls_derive_handshake_keys", "tls_recv_progress",
            "tls_sh_err", "tls_shared_secret", "tls_last_state", "tcp_recv_buf",
            "tcp_recv_head", "tcp_recv_tail", "net_poll"]
    missing = [n for n in need if labels.address(n) is None]
    if missing:
        print(f"       FAIL: missing labels {missing}")
        return 0, 1
    if labels.address("pq_sh_feed") is not None:
        print("       FAIL: a PQ_HYBRID image: this suite drives the classic "
              "ServerHello reader; the PQ call site is tools/test_pq_kem.py [9]")
        return 0, 1
    from cryptography.hazmat.primitives.asymmetric import x25519
    priv = bytes(range(0x40, 0x60))
    base = (9).to_bytes(32, "little")
    expect = x25519.X25519PrivateKey.from_private_bytes(priv).exchange(
        x25519.X25519PublicKey.from_public_bytes(base))
    passed = failed = 0

    def tally(ok, msg):
        nonlocal passed, failed
        print(f"       {'PASS' if ok else 'FAIL'}: {msg}")
        passed += bool(ok)
        failed += not ok

    # control first: proves the rig reaches the key schedule at all
    r = run_connect_share(transport, labels, base, priv)
    tally(r["progress"] == 5 and r["sh_err"] == 0,
          f"control (u=9): the ServerHello parsed (progress ${r['progress']:02X}, "
          f"sh_err ${r['sh_err']:02X})")
    tally(r["derived"] == 1,
          "control: tls_derive_handshake_keys WAS entered (witness)")
    tally(r["secret"] == expect,
          "control: tls_shared_secret == the host's X25519(priv, 9)")
    for name, share in (("32 zero bytes", bytes(32)),
                        ("the small-order point u=1", (1).to_bytes(32, "little"))):
        r = run_connect_share(transport, labels, share, priv)
        tally(r["progress"] == 5 and r["sh_err"] == 0,
              f"{name}: the ServerHello parsed, so the refusal is the ECDH "
              f"check's (progress ${r['progress']:02X}, sh_err ${r['sh_err']:02X})")
        tally(r["carry"] == 1 and not r["timed_out"],
              f"{name}: tls_connect fails (C={r['carry']})")
        tally(r["last_state"] == 2,
              f"{name}: it failed AT SERVER_HELLO (tls_last_state "
              f"${r['last_state']:02X})")
        tally(r["derived"] == 0,
              f"{name}: tls_derive_handshake_keys was NEVER entered "
              f"(witness {r['derived']})")
    return passed, failed


def run_tests(transport, labels) -> tuple[int, int]:
    if A.ChaCha20Poly1305 is None:
        raise RuntimeError("python 'cryptography' package missing: cannot "
                           "seal the TLS records this suite feeds")
    A.assert_shadow_ram_readable(transport, labels)
    print("  shadow RAM readable (positive control OK)")
    jsr(transport, labels["sqtab_init"], timeout=60.0)
    passed = failed = 0
    for fn in (test_ip65_sequence_gate, test_zero_ecdh_abort,
               test_cert_verify_verdict, test_inplace_empty_cert_list,
               test_inplace_cert_full_record):
        try:
            p, f = fn(transport, labels)
        except Exception as e:  # noqa: BLE001
            print(f"       FAIL: {fn.__name__} raised {e!r}")
            p, f = 0, 1
        passed += p
        failed += f
    return passed, failed


def main() -> int:
    os.chdir(PROJECT_ROOT)
    if A.ChaCha20Poly1305 is None:
        return cannot_run("python 'cryptography' package not importable",
                          executed=0, total=None,
                          certifies="the ip65 #152 sequence gate and the #153 zero-ECDH abort")
    if os.environ.get("C64_SKIP_BUILD"):
        print("\n=== Building (skipped: C64_SKIP_BUILD set) ===")
    else:
        print("\n=== Building: make ===")
        subprocess.run(["make", "clean"], capture_output=True, cwd=PROJECT_ROOT)
        r = subprocess.run(["make"], capture_output=True, text=True, cwd=PROJECT_ROOT)
        if r.returncode != 0:
            print(f"Build failed:\n{r.stderr}")
            return 1
    if not os.path.exists(PRG_PATH):
        print(f"FATAL: {PRG_PATH} not found")
        return 1
    labels = Labels.from_file(LABELS_PATH)
    config = default_vice_config(prg_path=PRG_PATH, warp=True, ntsc=True, sound=False)
    with ViceInstanceManager(config=config) as mgr:
        inst = mgr.acquire()
        t = inst.transport
        try:
            if wait_for_text(t, "Q=QUIT", timeout=menu_wait(120), verbose=False) is None:
                print("FATAL: main menu did not appear")
                return 1
            passed, failed = run_tests(t, labels)
        finally:
            mgr.release(inst)
    print("\n" + "=" * 60)
    print(f"  Passed: {passed}/{passed + failed}")
    print(f"  [{'+' if failed == 0 else '-'}] hs gate pins: "
          + ("ALL PASSED" if failed == 0 else f"{failed} FAILED"))
    return verdict(passed, failed,
                   certifies="the ip65 #152 sequence gate and the #153 zero-ECDH abort")


if __name__ == "__main__":
    sys.exit(main())
