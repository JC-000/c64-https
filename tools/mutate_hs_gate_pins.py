#!/usr/bin/env python3
"""mutate_hs_gate_pins.py - break each security gate that the batch-4a pins
cover (audit 2026-12-22: X01-1, F04-1, T01-8, X01-3, X03-2) and prove the
NEW check goes red.

For every mutant the source edit must match exactly once, the image is
rebuilt from clean (make clean deletes every .o and the PRG: make 3.81's
same-second mtime trap cannot leave a stale link), and the named suite runs
with C64_SKIP_BUILD=1. A mutant is KILLED only if the suite exits non-zero
AND prints a FAIL line containing the mutant's marker, i.e. the specific new
check named it; a mutant that builds and passes is SURVIVED, one that does
not build is BUILD-FAIL, and a non-zero exit with no marker line (crash,
hang, a different check) is NOT-A-KILL. Every edited file is restored in a
finally block; a control run of each (build, suite) pair on the unmodified
tree goes first, because a suite that is red unmodified kills everything.

    python3 tools/mutate_hs_gate_pins.py                 # all mutants
    python3 tools/mutate_hs_gate_pins.py G2 K1           # some
    python3 tools/mutate_hs_gate_pins.py --list
    python3 tools/mutate_hs_gate_pins.py --no-control ...

Builds in THIS checkout (overwrites build/): run it in a scratch worktree.
"""

import os
import subprocess
import sys
import time
from pathlib import Path

REPO = Path(__file__).resolve().parent.parent
IP65 = []
UCI = ["BACKEND=uci"]
PQ = ["BACKEND=uci", "USE_NISTCURVES_ONCHIP=1", "PQ_HYBRID=1"]

T13 = "src/tls13.s"
CERT = "src/tls_cert.s"
ECDSA = "src/crypto/ecdsa_verify.s"
DEF = "src/tls_deframe.s"
KSF = "src/tls_keyschedule.s"

PINS = ["tools/test_hs_gate_pins.py"]
CURVE = ["tools/test_curve_refusal.py"]
DEFRAME = ["tools/test_tls_deframe.py"]
HANDSHAKE = ["tools/test_tls_handshake.py"]
PQKEM = ["tools/test_pq_kem.py", "zero"]


def nop(n):
    return "        nop\n" * n


# (id, what, file, old, new, build args, suite, marker in a FAIL line)
MUTANTS = [
    ("Z1", "X01-1: tls_recv_server_hello ignores the all-zero ECDH abort (bcs -> nop nop), ip65",
     T13, "        jsr tls_ecdh_compute_shared\n        bcs @sh_error\n",
     "        jsr tls_ecdh_compute_shared\n" + nop(2), IP65, PINS,
     "tls_derive_handshake_keys was NEVER entered"),
    ("Z2", "X01-1: the same on the uci non-PQ build",
     T13, "        jsr tls_ecdh_compute_shared\n        bcs @sh_error\n",
     "        jsr tls_ecdh_compute_shared\n" + nop(2), UCI, PINS,
     "tls_derive_handshake_keys was NEVER entered"),
    ("Z3", "X01-1: the same on the PQ_HYBRID build",
     T13, "        jsr tls_ecdh_compute_shared\n        bcs @sh_error\n",
     "        jsr tls_ecdh_compute_shared\n" + nop(2), PQ, PQKEM,
     "tls_derive_handshake_keys never ran"),
    ("S1", "T01-8: the ip65 #152 sequence gate deleted (tls13.s TLS_HS_SEQ_CHECK)",
     T13, "        TLS_HS_SEQ_CHECK @enc_error\n        cmp #TLS_HS_ENCRYPTED_EXT\n",
     "        cmp #TLS_HS_ENCRYPTED_EXT\n", IP65, PINS, "[wrong type"),
    ("D1", "F04-1: a failed DER parse in tls_handle_cert_verify returns C=0 (jmp @cv_error -> clc/rts)",
     CERT, "        jmp @cv_error               ; DER parse failed\n",
     "        clc\n        rts\n        nop\n", IP65, CURVE, "FAIL SEQUENCE tag"),
    ("D2", "F04-1/X01-7: signature length > 255 no longer refused",
     CERT, "        jmp @cv_error               ; signature > 255 bytes\n",
     nop(3), IP65, CURVE, "FAIL signature length"),
    ("D3", "X01-7: the SEQUENCE tag check of ecdsa_parse_der_sig removed",
     ECDSA, "        lda (zp_ptr),y\n        cmp #$30\n        beq :+\n        jmp @der_error\n:       iny\n",
     "        lda (zp_ptr),y\n        cmp #$30\n" + nop(5) + "        iny\n", IP65, CURVE,
     "FAIL SEQUENCE tag"),
    ("D4", "X01-7: the INTEGER r tag check removed",
     ECDSA, "        lda (zp_ptr),y\n        cmp #$02\n        beq :+\n        jmp @der_error\n:       iny\n\n        lda (zp_ptr),y\n        sta ev_der_int_len\n",
     "        lda (zp_ptr),y\n        cmp #$02\n" + nop(5) + "        iny\n\n        lda (zp_ptr),y\n        sta ev_der_int_len\n",
     IP65, CURVE, "FAIL r tag"),
    ("D5", "X01-7: the INTEGER s tag check removed",
     ECDSA, "@parse_s_tag:\n        lda (zp_ptr),y\n        cmp #$02\n        bne @der_error\n",
     "@parse_s_tag:\n        lda (zp_ptr),y\n        cmp #$02\n" + nop(2), IP65, CURVE,
     "FAIL s tag"),
    ("E1", "X01-3: the empty certificate_list guard (df_cs_entry == 0) removed",
     DEF, "        lda df_cs_entry\n        beq @cert_fmt_err\n        lda #$34\n",
     "        lda df_cs_entry\n" + nop(2) + "        lda #$34\n", UCI, DEFRAME,
     "empty certificate_list rejected"),
    ("K1", "X03-2: client/server handshake traffic labels swapped",
     KSF, 'lbl_c_hs_traffic:   .byte "c hs traffic"\nlbl_s_hs_traffic:   .byte "s hs traffic"\n',
     'lbl_c_hs_traffic:   .byte "s hs traffic"\nlbl_s_hs_traffic:   .byte "c hs traffic"\n',
     IP65, HANDSHAKE, "FAIL: hs client write key"),
    ("K2", "X03-2: client/server application traffic labels swapped",
     KSF, 'lbl_c_ap_traffic:   .byte "c ap traffic"\nlbl_s_ap_traffic:   .byte "s ap traffic"\n',
     'lbl_c_ap_traffic:   .byte "s ap traffic"\nlbl_s_ap_traffic:   .byte "c ap traffic"\n',
     IP65, HANDSHAKE, "FAIL: app client write key"),
]


def run(cmd, timeout=7200):
    e = dict(os.environ, C64_SKIP_BUILD="1")
    r = subprocess.run([sys.executable] + cmd, cwd=REPO, env=e,
                       capture_output=True, text=True, timeout=timeout)
    return r.returncode, r.stdout + r.stderr


def build(args):
    subprocess.run(["make", "clean"], cwd=REPO, capture_output=True)
    r = subprocess.run(["make"] + args, cwd=REPO, capture_output=True, text=True)
    return r.returncode, r.stdout + r.stderr


def main():
    args = [a for a in sys.argv[1:] if not a.startswith("-")]
    if "--list" in sys.argv:
        for m in MUTANTS:
            print(f"{m[0]}  {m[1]}  [{m[2]}]  -> {' '.join(m[6])}  marker={m[7]!r}")
        return 0
    want = [m for m in MUTANTS if not args or m[0] in args]
    results = []
    if "--no-control" not in sys.argv:
        seen = set()
        for m in want:
            key = (tuple(m[5]), tuple(m[6]))
            if key in seen:
                continue
            seen.add(key)
            rc, out = build(m[5])
            if rc:
                print(out[-2000:])
                return 2
            crc, cout = run(m[6])
            print(f"control {' '.join(m[5]) or 'ip65'} / {' '.join(m[6])}: rc={crc}", flush=True)
            if crc:
                print(cout[-2500:])
                return 2
    for mid, what, f, old, new, bargs, suite, marker in want:
        p = REPO / f
        orig = p.read_text()
        if orig.count(old) != 1:
            print(f"{mid}: pattern matches {orig.count(old)} times in {f}: FIX THE MUTANT")
            results.append((mid, what, "BAD-PATTERN"))
            continue
        t0 = time.monotonic()
        try:
            p.write_text(orig.replace(old, new, 1))
            rc, out = build(bargs)
            if rc:
                verdict = "BUILD-FAIL"
                print(out[-600:])
            else:
                rc, out = run(suite)
                fails = [ln.strip() for ln in out.splitlines() if "FAIL" in ln]
                hit = [ln for ln in fails if marker in ln]
                if rc == 0:
                    verdict = "SURVIVED"
                elif hit:
                    verdict = f"KILLED by: {hit[0][:150]}"
                else:
                    verdict = (f"NOT-A-KILL (rc={rc}, no FAIL line with {marker!r}); "
                               f"first FAIL: {fails[0][:100] if fails else out.strip()[-100:]!r}")
        finally:
            p.write_text(orig)
        print(f"{mid} {what}: {verdict} ({time.monotonic() - t0:.0f} s)", flush=True)
        results.append((mid, what, verdict))
    bad = [r for r in results if not r[2].startswith("KILLED")]
    print(f"\n{len(results) - len(bad)}/{len(results)} mutants killed")
    for r in bad:
        print("  NOT KILLED:", r)
    # leave the tree built from the unmodified source
    build(want[-1][5] if want else IP65)
    return 0 if not bad else 1


if __name__ == "__main__":
    sys.exit(main())
