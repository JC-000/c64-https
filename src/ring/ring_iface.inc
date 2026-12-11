; src/ring/ring_iface.inc -- the ring image's phase-A interface.
;
; The ring image is NOT part of any PRG. It is loaded at $C000 after a TLS
; session (the TCP ring is dead by then) together with the P-384 module's own
; 378 B (MUL_CODE + P-384 rodata), and is entered once per check:
;
;   preconditions SEI, CLD (decimal clear: the bounds arithmetic is ADC/SBC
;                   and the ring does not clear D itself; with D set the result
;                   is wrong or the call fails -- tools/test_p384_ring.py [C]),
;                   $01 = $34 (RAM under I/O and ROMs: the stash at $D000 is
;                   readable), the resident SHA-256 present, the input fields
;                   below filled. RAM vectors at $FFFA-$FFFF must point at an
;                   RTI-safe handler: with $01 = $34 the KERNAL is out. That is
;                   true only under PQ_HYBRID=1 (the ML-KEM copy at $E000 puts
;                   RAM vectors there); on any other build SEI is the only
;                   protection and NMI must not fire. Stack: the JSR plus a few
;                   nested calls.
;   caller duties   * the stash must be byte-identical to the certificate the
;                     key scanner hashed, written after Decaps (the stash is in
;                     $D000; nothing may re-use it before phase A);
;                   * tp_got must be this connection's (the scanner's hash of
;                     the same bytes), not a stored one;
;                   * nothing may have set up the P-384 module's BSS in $B100
;                     before phase A (the compact SHA-384 lives there), and
;                     the loader must not buffer anything in $C000-$CFFF;
;                   * read r / s / H / Qx||Qy ONLY on RV_CONTINUE: on any other
;                     verdict they hold stale or partial bytes;
;                   * kind 1 (P-256 anchor) feeds the resident ecdsa_verify_256,
;                     which wants the LAST 32 B of r and of s, the 32 B digest
;                     and the 64 B Qx||Qy at RING_QX: it is not the module's
;                     struct layout.
;   entry           ring_phase_a   (first byte of the code that follows the
;                                   module's bytes; address in p384-ring.json)
;   postconditions  RING_VERDICT / RING_REASON set. On CONTINUE the verify
;                   struct below is complete: `ecdsa_verify_384` can be called
;                   with A/X = <RING_R/>RING_R.
;
; Verify struct, exactly the module's layout (big endian, 48 B each):
;     RING_R   r      RING_S   s      RING_H   digest (SHA-384 of the tbs)
;     RING_QX  Qx     RING_QY  Qy     (the matched anchor's public key)
; For a P-256 anchor (kind 1) the digest is SHA-256 (32 B, at RING_H),
; r and s are still left-padded to 48 B (the value is the last 32), and
; Qx||Qy is 64 contiguous bytes at RING_QX (not split at 48).

; RULE: the whole $CEC0-$CFFF block is valid ONLY after the connection is closed
; and this image is loaded ($C000-$CFFF is the TCP rx ring while a session runs).
; Nothing writes it during a session: the loader fills the stash length (from the
; resident p384_stash_len), the clock fields etc. from resident state.

RING_STASH   = $D000        ; the leaf's CertificateEntry, read with $01 = $34

RING_R       = $CEC0
RING_S       = $CEF0
RING_H       = $CF20
RING_QX      = $CF50
RING_QY      = $CF80

; outputs
RING_VERDICT = $CFB0        ; RV_*
RING_REASON  = $CFB1        ; RR_* (CHAIN FAIL) / RN_* (NOT CHECKED), 0 on CONTINUE
RING_ANCHOR  = $CFB2        ; index of the matched anchor, $FF = none
RING_CLOCKF  = $CFB3        ; 1 = dates were skipped (CLOCK NOT SET), else 0
RING_DIGLEN  = $CFB4        ; 48 or 32 (0 until the hash is taken)
RING_KIND    = $CFB5        ; 0 = P-384 / SHA-384, 1 = P-256 / SHA-256 (valid once RING_ANCHOR != $FF)

; inputs
RING_LEN     = $CFB6        ; word: stash length (0 = no stash; max 2,048)
RING_CLKIN   = $CFB8        ; 0 = no clock; else RING_CLOCK holds the reply
RING_CLOCK   = $CFB9        ; 19 B ASCII "YYYY/MM/DD HH:MM:SS"
RING_TP      = $CFCC        ; 32 B: tp_got (SHA-256 of the key scanner's window)

; scratch (not part of the interface)
RING_DT      = $CFF0        ; 4 date records of 4 B: today, notBefore, notAfter, build

RING_IFACE   = RING_R       ; the image must end below this ($CEC0): 320 B of interface

; verdicts
RV_CONTINUE  = 0            ; CONTINUE-TO-VERIFY
RV_FAIL      = 1            ; CHAIN FAIL
RV_NOTCHECKED = 2           ; NOT CHECKED

; CHAIN FAIL reasons
RR_LEN       = 1            ; stash length above 2,048
RR_OUTER     = 2            ; outer SEQUENCE: bad header/length, or != entry length
RR_TOP       = 3            ; not exactly tbs, signatureAlgorithm, signatureValue
RR_TBS       = 4            ; tbsCertificate fields malformed before the SPKI
RR_ALG       = 5            ; outer signatureAlgorithm TLV != tbs.signature TLV
RR_BIND      = 6            ; SHA-256(SPKI TLV) != tp_got
RR_ALGTYPE   = 7            ; algorithm is not the matched anchor type's
RR_DATE      = 8            ; validity malformed
RR_EXPIRED   = 9            ; today > notAfter + 1 day
RR_NOTYET    = 10           ; today + 1 day < notBefore
RR_SIG       = 11           ; signatureValue structure
RR_INT       = 12           ; r or s INTEGER: size / sign / minimality / zero

; NOT CHECKED reasons
RN_NOSTASH   = $41          ; RING_LEN = 0
RN_NOANCHOR  = $42          ; issuer Name matches no anchor
