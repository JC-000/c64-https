#!/usr/bin/env python3
"""mutate_hs_gate_pins.py - break each security gate that the batch-4a pins
cover (audit 2026-12-22: X01-1, F04-1, T01-8, X01-3, X03-2, C01-1, C01-2,
C01-5, X01-5) and prove the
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

import hashlib
import os
import signal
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
SEQINC = "src/tls_hs_seq.inc"

PINS = ["tools/test_hs_gate_pins.py"]
CERTDER = ["tools/test_certverify_der.py", "parse"]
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
    ("D1", "F04-1 (the one real auth bypass of D1-D5): a failed DER parse in tls_handle_cert_verify returns C=0 (jmp @cv_error -> clc/rts)",
     CERT, "        jmp @cv_error               ; DER parse failed\n",
     "        clc\n        rts\n        nop\n", IP65, CURVE, "FAIL SEQUENCE tag"),
    ("D2", "X01-7: signature length > 255 no longer refused (the DER parser sees the low byte only)",
     CERT, "        jmp @cv_error               ; signature > 255 bytes\n",
     nop(3), IP65, CERTDER, "signature length high byte 1"),
    ("D3", "X01-7: the SEQUENCE tag check of ecdsa_parse_der_sig removed",
     ECDSA, "        cmp #$30\n        bne @der_error\n",
     "        cmp #$30\n" + nop(2), IP65, CURVE, "FAIL SEQUENCE tag"),
    ("D4", "X01-7: the INTEGER tag check (shared by r and s) removed",
     ECDSA, "        cmp #$02\n        bne @der_error\n",
     "        cmp #$02\n" + nop(2), IP65, CURVE, "FAIL r tag"),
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
    ("Z4", "review G-1: the zero-ECDH abort skipped ONLY for tls_kex_group = $EC (11EC arm), PQ",
     T13, "        jsr tls_ecdh_compute_shared\n        bcs @sh_error\n",
     ".import tls_kex_group\n        jsr tls_ecdh_compute_shared\n        bcc @zk_ok\n        lda tls_kex_group\n"
     "        cmp #$EC\n        beq @zk_ok\n        jmp @sh_error\n@zk_ok:\n", PQ, PQKEM,
     "tls_derive_handshake_keys never ran"),
    ("V1", "review G-2: tls_handle_cert_verify ignores ecdsa_verify's verdict (clc before the return)",
     CERT, "        jsr ecdsa_verify\n        ; Carry flag already set/clear by ecdsa_verify\n        php\n",
     "        jsr ecdsa_verify\n        clc\n        php\n", IP65, PINS,
     "FAIL signature over ANOTHER transcript"),
    ("V2", "review P-1: ecdsa_parse_der_sig refuses EVERY signature (success exit clc -> sec)",
     ECDSA, "        bne @der_error\n        clc\n        rts\n@der_error:\n",
     "        bne @der_error\n        sec\n        rts\n@der_error:\n",
     IP65, PINS, "FAIL signature over THIS transcript"),
    ("S3", "review G-4: the HIGH range bound of TLS_HS_SEQ_CHECK removed",
     SEQINC, "        cpx     #TLS_STATE_FINISHED+1\n        bcs     reject_label\n",
     "", IP65, PINS, "above the window"),
    ("C1", "X01-3 in-place: the whole list-length check in tls_handle_certificate deleted, ip65",
     CERT, '        lda cert_list_len_lo\n        sec\n        sbc cert_data_len_lo\n        tax\n        lda cert_list_len_hi\n        sbc cert_data_len_hi\n        bcc @cert_error\n        bne @list_fits\n        cpx #5\n        bcc @cert_error\n@list_fits:\n', "", IP65, PINS, "empty list, stale well-formed entry"),
    ("C2", "X01-3 in-place: the same on the uci build (the deframer's in-place dispatch)",
     CERT, '        lda cert_list_len_lo\n        sec\n        sbc cert_data_len_lo\n        tax\n        lda cert_list_len_hi\n        sbc cert_data_len_hi\n        bcc @cert_error\n        bne @list_fits\n        cpx #5\n        bcc @cert_error\n@list_fits:\n', "", UCI, PINS, "empty list, stale well-formed entry"),
    ("C3", "X01-3 in-place: the list-shorter-than-entry borrow test removed (bcc after sbc)",
     CERT, '        lda cert_list_len_lo\n        sec\n        sbc cert_data_len_lo\n        tax\n        lda cert_list_len_hi\n        sbc cert_data_len_hi\n        bcc @cert_error\n        bne @list_fits\n        cpx #5\n        bcc @cert_error\n@list_fits:\n', '        lda cert_list_len_lo\n        sec\n        sbc cert_data_len_lo\n        tax\n        lda cert_list_len_hi\n        sbc cert_data_len_hi\n        bne @list_fits\n        cpx #5\n        bcc @cert_error\n@list_fits:\n', IP65, PINS, "list shorter than the entry header"),
    ("C4", "X01-3 in-place: the 5-byte remainder test (3 header + 2 ext length) removed",
     CERT, '        lda cert_list_len_lo\n        sec\n        sbc cert_data_len_lo\n        tax\n        lda cert_list_len_hi\n        sbc cert_data_len_hi\n        bcc @cert_error\n        bne @list_fits\n        cpx #5\n        bcc @cert_error\n@list_fits:\n', '        lda cert_list_len_lo\n        sec\n        sbc cert_data_len_lo\n        tax\n        lda cert_list_len_hi\n        sbc cert_data_len_hi\n        bcc @cert_error\n        bne @list_fits\n@list_fits:\n', IP65, PINS, "one short of the entry"),
    ("B1", "D-1: the msg_len == list_len + 4 binding deleted, ip65",
     CERT, '        ldy #3\n        clc\n        lda cert_list_len_lo\n        adc #4\n        tax                         ; X = low of list_len + 4\n        lda cert_list_len_hi\n        adc #0\n        bcs @cert_error             ; list_len + 4 > $FFFF\n        dey                         ; Y=2\n        cmp (tls_hs_ptr),y          ; msg_len high\n        bne @cert_error\n        iny                         ; Y=3\n        txa\n        cmp (tls_hs_ptr),y          ; msg_len low\n        bne @cert_error\n', '', IP65, PINS, 'empty message (len 4), list_len LIES'),
    ("B2", "D-1: the msg_len binding deleted, uci",
     CERT, '        ldy #3\n        clc\n        lda cert_list_len_lo\n        adc #4\n        tax                         ; X = low of list_len + 4\n        lda cert_list_len_hi\n        adc #0\n        bcs @cert_error             ; list_len + 4 > $FFFF\n        dey                         ; Y=2\n        cmp (tls_hs_ptr),y          ; msg_len high\n        bne @cert_error\n        iny                         ; Y=3\n        txa\n        cmp (tls_hs_ptr),y          ; msg_len low\n        bne @cert_error\n', '', UCI, PINS, 'empty message (len 4), list_len LIES'),
    ("B7", "G-1: the list_len + 4 carry-out refusal deleted, uci (ip65: the record bound covers it)",
     CERT, '        bcs @cert_error             ; list_len + 4 > $FFFF\n', '', UCI, PINS, 'list_len + 4 carries'),
    ("B3", "D-1: msg_len HIGH byte compare removed (low byte only)",
     CERT, '        dey                         ; Y=2\n        cmp (tls_hs_ptr),y          ; msg_len high\n        bne @cert_error\n        iny                         ; Y=3\n', '', IP65, PINS, 'msg_len off by $0100'),
    ("B4", "D-1: msg_len byte-1 (top) == 0 check removed",
     CERT, '        lda (tls_hs_ptr),y\n        bne @cert_error\n        iny                         ; Y=2\n', '        iny                         ; Y=2\n', IP65, PINS, 'msg_len high byte non-zero'),
    ("B5", "D-1: the ip65 record-length bound deleted",
     CERT, '        lda tls_rec_len\n        sec\n        sbc cert_list_len_lo\n        tax\n        lda tls_rec_len+1\n        sbc cert_list_len_hi\n        bcc @cert_error\n        bne @rec_fits\n        cpx #8\n        bcc @cert_error\n@rec_fits:\n', '', IP65, PINS, 'record is one byte short'),
    ("B6", "G-1: record bound high-byte shortcut (bne @rec_fits) deleted: falsely refuses a long record",
     CERT, '        lda tls_rec_len\n        sec\n        sbc cert_list_len_lo\n        tax\n        lda tls_rec_len+1\n        sbc cert_list_len_hi\n        bcc @cert_error\n        bne @rec_fits\n        cpx #8\n        bcc @cert_error\n@rec_fits:\n', '        lda tls_rec_len\n        sec\n        sbc cert_list_len_lo\n        tax\n        lda tls_rec_len+1\n        sbc cert_list_len_hi\n        bcc @cert_error\n        cpx #8\n        bcc @cert_error\n@rec_fits:\n', IP65, PINS, 'record longer than the message'),
    ("C5", "G-1/R3: borrow dropped between the two bytes of list - data (sec before the high sbc)",
     CERT, '        tax\n        lda cert_list_len_hi\n        sbc cert_data_len_hi\n', '        tax\n        lda cert_list_len_hi\n        sec\n        sbc cert_data_len_hi\n', IP65, PINS, 'list = data + 4'),
    ("C6", "G-1/R4: bne @list_fits deleted: falsely refuses a legitimate chain",
     CERT, '        sbc cert_data_len_hi\n        bcc @cert_error\n        bne @list_fits\n', '        sbc cert_data_len_hi\n        bcc @cert_error\n', IP65, PINS, 'two entries, list - data = $0100'),
    ("C7", "G-1/R5: high byte of list - data never compared (low byte only)",
     CERT, '        sbc cert_data_len_hi\n        bcc @cert_error\n        bne @list_fits\n', '        sbc cert_list_len_hi\n        bcc @cert_error\n        bne @list_fits\n', IP65, PINS, 'low bytes alone would pass'),
    # --- strict DER CertificateVerify (tools/test_certverify_der.py) ---
    ("Q1", "DER: SEQUENCE length == signature length - 2 not compared",
     ECDSA, "        cmp zp_count\n        bne @der_error\n        iny                     ; Y=2\n",
     "        cmp zp_count\n" + nop(2) + "        iny                     ; Y=2\n",
     IP65, CERTDER, "SEQUENCE length +1"),
    ("Q2", "DER: the INTEGERs need not end at the signature end (trailing bytes)",
     ECDSA, "        cpy zp_count            ; the two INTEGERs fill the SEQUENCE exactly\n        bne @der_error\n",
     "        cpy zp_count\n" + nop(2), IP65, CERTDER, "trailing byte inside the SEQUENCE"),
    ("Q3", "DER: zero-length INTEGER not refused",
     ECDSA, "        beq @der_error          ; no empty INTEGER (would copy 256 bytes)\n", "",
     IP65, CERTDER, "r: length 0"),
    ("Q4", "DER: negative INTEGER not refused",
     ECDSA, "        bmi @der_error          ; negative\n", "",
     IP65, CERTDER, "required 00 missing"),
    ("Q5", "DER: non-minimal leading 00 not refused",
     ECDSA, "        bpl @der_error          ; not minimal\n", "",
     IP65, CERTDER, "r: 00 7F"),
    ("Q6", "DER: the value zero (02 01 00) falsely refused at the parser",
     ECDSA, "        beq @sized              ; the value zero, 02 01 00\n", "",
     IP65, CERTDER, "values, encoded"),
    ("Q7", "DER: 33 significant bytes accepted",
     ECDSA, "        cmp #33\n        bcs @der_error\n", "        cmp #34\n        bcs @der_error\n",
     IP65, CERTDER, "33 bytes, first 01"),
    ("Q8", "DER: short values left-aligned (no right-alignment into 32 B)",
     ECDSA, "        adc #32                 ; C=0 from the bcs\n        sec\n        sbc ev_der_int_len\n",
     nop(5), IP65, CERTDER, "values, encoded"),
    ("Q9", "FALSE REJECT: any value shorter than 32 bytes refused",
     ECDSA, "        cmp #33\n        bcs @der_error\n",
     "        cmp #33\n        bcs @der_error\n        cmp #32\n        bcc @der_error\n        clc\n",
     IP65, CERTDER, "values, encoded"),
    ("Q10", "FALSE REJECT: a 32-byte INTEGER starting 00 80+ refused",
     ECDSA, "        iny\n        lda (zp_ptr),y\n        bpl @der_error          ; not minimal\n",
     "        cmp #32\n        beq @der_error\n        iny\n        lda (zp_ptr),y\n        bpl @der_error          ; not minimal\n",
     IP65, CERTDER, "values, encoded"),
    ("Q11", "FALSE REJECT: a 33-byte INTEGER (00 + 32) refused",
     ECDSA, "        dec ev_der_int_len      ; the required pad is not part of the value\n",
     nop(3), IP65, CERTDER, "values, encoded"),
    ("Q12", "DER: handshake length low byte not compared with signature length + 4",
     CERT, "        cmp (tls_hs_ptr),y\n        bne @cv_bad_length\n        dey                         ; Y=2\n",
     "        cmp (tls_hs_ptr),y\n" + nop(2) + "        dey                         ; Y=2\n",
     IP65, CERTDER, "message length +1"),
    ("Q13", "DER: handshake length high bytes not checked, ip65",
     CERT, "        bne @cv_bad_length\n        ; ip65: the message", "        ; ip65: the message",
     IP65, CERTDER, "message length +$100"),
    ("Q14", "DER: handshake length high bytes not checked, uci",
     CERT, "        beq @cv_length_ok\n.else\n", "        jmp @cv_length_ok\n.else\n",
     UCI, CERTDER, "message length +$100"),
    ("Q15", "DER: ip65 message-inside-the-record bound removed",
     CERT, "        cmp tls_rec_len\n        bcc @cv_length_ok\n", "        cmp tls_rec_len\n        jmp @cv_length_ok\n",
     IP65, CERTDER, "record one byte short"),
    ("Q16", "FALSE REJECT: ip65 record bound off by one (message == record refused)",
     CERT, "        adc #7                      ; a wrap here: the DER parser refuses\n",
     "        adc #8                      ; a wrap here: the DER parser refuses\n",
     IP65, CERTDER, "values, encoded"),
    ("Q17", "DER: r and s not zero-filled before a short value is written",
     ECDSA, "@clr:   sta ecdsa_sig_r,x\n", "@clr:   nop\n        nop\n        nop\n",
     IP65, CERTDER, "values, encoded"),
    ("Q18", "FALSE REJECT: ip65 record bound ignores rec_len's high byte",
     CERT, "        lda tls_rec_len+1\n        bne @cv_length_ok\n", "",
     IP65, CERTDER, "record longer than the message"),
    ("R7", "review G1: handshake length read from tls_rec_buf, not through tls_hs_ptr (uci: message at an offset or carried)",
     CERT, "        cmp (tls_hs_ptr),y\n        bne @cv_bad_length\n        dey                         ; Y=2\n",
     "        cmp tls_rec_buf+3\n        bne @cv_bad_length\n        dey                         ; Y=2\n",
     UCI, CERTDER, "behind EncryptedExtensions"),
]

HSK = "src/tls_handshake.s"


def _sh(mid, what, old, new, marker, f=HSK):
    return (mid, "audit C01-1/C01-2/X01-5: " + what, f, old, new, IP65, HANDSHAKE, marker)


FAILB = "        bne sh_fail\n"
MUTANTS += [
    _sh("P01", "handshake type not checked",
        "        cmp #TLS_HS_SERVER_HELLO\n" + FAILB,
        "        cmp #TLS_HS_SERVER_HELLO\n" + nop(2), "[3r handshake type 1]"),
    _sh("P02", "record length not checked",
        "        eor #SH_CLASSIC_LEN\n", "        and #0\n",
        "[3r record one byte longer"),
    _sh("P03", "record length high byte not checked",
        "        ora tls_rec_len+1\n", nop(3), "[3r record length high byte set]"),
    _sh("P04", "handshake length bits 16-23 not checked",
        "        ora tls_rec_buf+1\n", nop(3), "[3r handshake length bit 16]"),
    _sh("P05", "handshake length bits 8-15 not checked",
        "        ora tls_rec_buf+2\n", nop(3), "[3r handshake length bit 8]"),
    _sh("P06", "handshake length low byte not checked",
        "        cmp #SH_CLASSIC_LEN-4\n" + FAILB,
        "        cmp #SH_CLASSIC_LEN-4\n" + nop(2), "[3r handshake length 85]"),
    _sh("P07", "legacy_version high byte not checked",
        "        lda tls_rec_buf+4\n        cmp #$03\n" + FAILB,
        "        lda tls_rec_buf+4\n        cmp #$03\n        lda #$03\n",
        "[3r legacy_version high]"),
    _sh("P08", "legacy_version low byte not checked",
        "        eor tls_rec_buf+5\n", "        lda #0\n        nop\n",
        "[3r legacy_version low]"),
    _sh("P09", "session id echo length not checked",
        "        ora tls_rec_buf+38\n", nop(3), "[3r session id echo length 1"),
    _sh("P10", "compression method not checked",
        "        ora tls_rec_buf+41\n", nop(3), "[3r compression method 1]"),
    _sh("P11", "cipher suite high byte not checked",
        "        cmp #$13\n" + FAILB, "        cmp #$13\n" + nop(2),
        "[3r cipher suite high byte]"),
    _sh("P12", "cipher suite low byte not checked",
        "        lda tls_rec_buf+40\n        cmp #$03\n" + FAILB,
        "        lda tls_rec_buf+40\n        cmp #$03\n" + nop(2),
        "[3r cipher suite low byte]"),
    _sh("P13", "extensions_length high byte not checked",
        "        lda tls_rec_buf+42\n" + FAILB,
        "        lda tls_rec_buf+42\n" + nop(2), "[3r extensions_length high byte]"),
    _sh("P14", "extensions_length low byte not checked",
        "        cmp #SH_EXTS_LEN\n" + FAILB, "        cmp #SH_EXTS_LEN\n" + nop(2),
        "[3r extensions_length one short]"),
    _sh("P15", "extension bytes not compared",
        "        bne @mismatch\n", nop(2), "[3r supported_versions 0x0303]"),
    _sh("P16", "match stops before the key_exchange length",
        ":       cpx #SH_SV_LEN+SH_KS_HDR\n", ":       cpx #SH_SV_LEN+SH_KS_HDR-2\n",
        "[3r key_exchange length"),
    _sh("P17", "extension order fixed to key_share first",
        "        cmp #$33\n        bne @ordered\n", "        cmp #$33\n" + nop(2),
        "[3r accept: supported_versions, key_share]"),
    _sh("P18", "extension order fixed to supported_versions first",
        "        bne @ordered\n", "        jmp @ordered\n",
        "[3r accept: key_share, supported_versions]"),
    _sh("P19", "HelloRetryRequest check ignored",
        "        bcs sh_ret\n", nop(2), "[3r HelloRetryRequest"),
    _sh("P20", "parser leaves an earlier tls_sh_err",
        "        sta tls_sh_err                  ; no stale code from an earlier parse\n",
        nop(3), "[3r accept: supported_versions, key_share]"),
    _sh("P21", "C01-5: the ServerHello wait keeps an earlier attempt's code",
        "        sta tls_sh_err          ; a timeout must not report an earlier code\n",
        nop(3), "[3r timeout clears a stale tls_sh_err]", f=T13),
    _sh("P22", "one refusal code wrong (EXTLEN reported as FIXED)",
        "        ldx #SH_ERR_EXTLEN\n", "        ldx #SH_ERR_FIXED\n",
        "[3r extensions_length one long]"),
    _sh("P23", "supported_versions length high byte not compared",
        "        bne @mismatch\n",
        "        beq @p23\n        cpx #2\n        bne @mismatch\n@p23:\n",
        "[3r supported_versions length high byte]"),
    _sh("P24", "key_share length high byte not compared",
        "        bne @mismatch\n",
        "        beq @p24\n        cpx #SH_SV_LEN+2\n        bne @mismatch\n@p24:\n",
        "[3r key_share length high byte]"),
    _sh("P25", "record content type not checked before the parser",
        "        cmp #TLS_CT_HANDSHAKE\n        bne @sh_error\n        lda #$03\n",
        "        cmp #TLS_CT_HANDSHAKE\n" + nop(2) + "        lda #$03\n",
        "[3r ServerHello in a type-23 record]", f=T13),
]


FLAGS = {"--list", "--no-control"}


def run(cmd, timeout=7200):
    e = dict(os.environ, C64_SKIP_BUILD="1")
    r = subprocess.run([sys.executable] + cmd, cwd=REPO, env=e,
                       capture_output=True, text=True, timeout=timeout)
    return r.returncode, r.stdout + r.stderr


def build(args):
    subprocess.run(["make", "clean"], cwd=REPO, capture_output=True)
    r = subprocess.run(["make"] + args, cwd=REPO, capture_output=True, text=True)
    return r.returncode, r.stdout + r.stderr


def prg_sha():
    return hashlib.sha256((REPO / "build" / "c64-https.prg").read_bytes()).hexdigest()


def _term(signum, frame):
    # SIGTERM must unwind through the finally blocks that restore the source
    raise SystemExit(128 + signum)


def main():
    flags = [a for a in sys.argv[1:] if a.startswith("-")]
    args = [a for a in sys.argv[1:] if not a.startswith("-")]
    bad_flags = [f for f in flags if f not in FLAGS]
    ids = {m[0] for m in MUTANTS}
    bad_ids = [a for a in args if a not in ids]
    if bad_flags or bad_ids:
        print(f"error: unknown flag(s) {bad_flags} / mutant id(s) {bad_ids}; "
              f"ids are case-sensitive: {' '.join(sorted(ids))}; flags: {' '.join(sorted(FLAGS))}")
        return 2
    if "--list" in flags:
        for m in MUTANTS:
            print(f"{m[0]}  {m[1]}  [{m[2]}]  -> {' '.join(m[6])}  marker={m[7]!r}")
        return 0
    want = [m for m in MUTANTS if not args or m[0] in args]
    if not want:
        print("error: no mutants selected")
        return 2
    dirty = subprocess.run(["git", "diff", "--quiet", "--", "src", "cfg", "Makefile"],
                           cwd=REPO).returncode
    if dirty:
        print("error: src/, cfg/ or Makefile has uncommitted changes (a killed earlier "
              "campaign?): refusing to build mutants on top of them")
        return 2
    signal.signal(signal.SIGTERM, _term)
    results = []
    base = {}
    try:
        for bargs in sorted({tuple(m[5]) for m in want}):
            rc, out = build(list(bargs))
            if rc:
                print(out[-2000:])
                return 2
            base[bargs] = prg_sha()
            print(f"baseline {' '.join(bargs) or 'ip65'}: PRG sha256 {base[bargs]}", flush=True)
        if "--no-control" not in flags:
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
                    sha = prg_sha()
                    print(f"{mid} PRG sha256 {sha}", flush=True)
                    try:
                        rc, out = run(suite)
                    except subprocess.TimeoutExpired:
                        rc, out = None, ""
                    fails = [ln.strip() for ln in out.splitlines() if "FAIL" in ln]
                    hit = [ln for ln in fails if marker in ln]
                    if sha == base[tuple(bargs)]:
                        verdict = "NO-OP (PRG equals the baseline; NOT a kill)"
                    elif rc is None:
                        verdict = "HUNG (suite bound exceeded; NOT a kill)"
                    elif rc == 0:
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
    finally:
        # never leave build/ holding a mutant PRG (interrupt, hang, SIGTERM)
        for bargs, sha in base.items():
            rc, _ = build(list(bargs))
            same = not rc and prg_sha() == sha
            print(f"restored {' '.join(bargs) or 'ip65'}: PRG "
                  f"{'== baseline' if same else 'DIFFERS FROM BASELINE'}", flush=True)
            if not same:
                results.append(("RESTORE", " ".join(bargs), "restored PRG differs"))
    bad = [r for r in results if not r[2].startswith("KILLED")]
    print(f"\n{len(results) - len(bad)}/{len(results)} mutants killed")
    for r in bad:
        print("  NOT KILLED:", r)
    return 0 if results and not bad else 1


if __name__ == "__main__":
    sys.exit(main())
