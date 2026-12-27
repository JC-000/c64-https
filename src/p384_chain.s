; =============================================================================
; src/p384_chain.s -- P-384 post-session chain check, step 4a: the verifier-slot
; latch, the leaf stash and the "verifier file needed" gate.
;
; Assembled into every build (src/*.s is a wildcard) and EMPTY unless the
; Makefile defines P384_CHAIN: TRUST_STORE=1 and PQ_HYBRID=1 on a uci
; onchip/comb build, i.e. the two shipped UCI products. Every other PRG is
; byte-identical to one built without this file.
;
; The slot is LIB_NISTCURVES_P256_CODE plus, where that is shorter than the
; P-384 module, a reserved tail of $00 behind it (tools/p384_slot.py).
; verifier_slot -- what the slot holds right now. It is
; initialised DATA in the PRG (not BSS: boot zeroes $A000-$BFFF, and a reloaded
; PRG must come up as P-256). Values: VSLOT_P256 (the resident verifier, the
; only state in which ecdsa_verify may be entered), VSLOT_EMPTY (the slot's
; bytes are not a verifier), VSLOT_P384 (the P-384 module is in it). Anything
; else is refused too. Boot does NOT reset it: it describes the slot's bytes,
; not the session, so a 'Q' + SYS re-entry keeps whatever is true of the slot
; (resetting it to P-256 over a P-384 module would run the wrong code).
; Only a PRG reload (bytes from the file) or the step-4b restore sets it back.
;
; p384_slot_check  C=0 slot is P-256; C=1 refuse. Clobbers A. Every caller
;                  treats C=1 as its own failure: ecdsa_verify (returns the
;                  failure carry without entering the slot), boot (comb: no
;                  ec_precompute_256), p384_gate (do_https_get: no dial).
; p384_slot_restore  one restore attempt (src/p384_driver.s: p384_do_restore):
;                  C=0 restored (the latch is P256 again), C=1 not restored.
;                  The slot is rewritten from the pristine bytes (the verifier
;                  file onchip, the REU stash on comb) and hashed against the
;                  compiled value before the latch says P256.
; p384_gate        do_https_get's entry gate: C=0 go ahead; C=1 refused, with
;                  VERIFIER FILE NEEDED printed.
; p384_stash_leaf  cert_pin_check's first act (before the match/mismatch
;                  branch, so the KEY CHANGED path has it too): copy the leaf
;                  DER (cert_data_ptr/len) to the RAM under I/O at $D000 and
;                  record the length in p384_stash_len (src/cert_pin.s; the
;                  ring interface's stash length is RING_LEN, written from it
;                  by the step-4b loader: $C000-$CFFF is the TCP rx ring and is
;                  overwritten while the session runs).
;                  p384_stash_len = 0 if there is no certificate or it is over
;                  2,048 B (never a truncated stash). Whole 256 B pages are
;                  copied, so up to 255 bytes past the length are copied too:
;                  the length is the authority. Runs under sei with $01 = $34,
;                  both restored exactly. Uses no zero page (cert_pin_check
;                  still needs zp_ptr).
; =============================================================================

.ifdef P384_CHAIN

.include "constants.inc"

.ifndef TRUST_STORE
.error "P384_CHAIN needs TRUST_STORE=1"
.endif

.export p384_verifier_slot
.export p384_slot_check
.export p384_slot_restore
.export p384_gate
.export p384_stash_leaf

.import p384_stash_len
.import p384_do_restore
.import cert_data_len_lo, cert_data_len_hi, cert_data_ptr
.import print_string

VSLOT_EMPTY     = $00           ; zeroed RAM reads as "not a verifier": fail closed
VSLOT_P256      = $A5
VSLOT_P384      = $5A

STASH_BASE      = $D000
STASH_MAX       = 2048

.segment "TRUST_HOOK_CODE"

p384_verifier_slot:
        .byte VSLOT_P256

p384_slot_check:
        lda p384_verifier_slot
        eor #VSLOT_P256
        cmp #1                  ; C=1 iff nonzero, i.e. not P-256
        rts

p384_slot_restore:
        jmp p384_do_restore     ; one attempt (src/p384_driver.s): C=0 restored, C=1 not

p384_gate:
        jsr p384_slot_check
        bcc @ok
        jsr p384_slot_restore
        bcc @ok
        lda #<@msg
        ldy #>@msg
        jsr print_string
        sec
@ok:    rts
@msg:   .byte "VERIFIER FILE NEEDED", $0d, 0

p384_stash_leaf:
        lda #0
        sta p384_stash_len
        sta p384_stash_len+1
        lda cert_data_len_lo
        ora cert_data_len_hi
        beq @rts                ; no certificate
        lda cert_data_len_hi
        cmp #>STASH_MAX         ; < 2,048: fine; == 2,048 only with lo = 0
        bcc @go
        bne @rts                ; over length: no stash at all
        lda cert_data_len_lo
        bne @rts
@go:    php
        sei
        lda $01
        pha
        lda #$34                ; all RAM: $D000-$DFFF is reachable
        sta $01
        lda cert_data_ptr
        sta @ld+1
        lda cert_data_ptr+1
        sta @ld+2
        lda #<STASH_BASE
        sta @st+1
        lda #>STASH_BASE
        sta @st+2
        lda cert_data_len_lo    ; pages = hi + (lo != 0)
        cmp #1
        lda cert_data_len_hi
        adc #0
        tax
@page:  ldy #0
@ld:    lda $FFFF,y
@st:    sta $FFFF,y
        iny
        bne @ld
        inc @ld+2
        inc @st+2
        dex
        bne @page
        pla
        sta $01                 ; exactly the caller's banking...
        plp                     ; ...and I flag
        lda cert_data_len_lo
        sta p384_stash_len
        lda cert_data_len_hi
        sta p384_stash_len+1
@rts:   rts

.endif ; P384_CHAIN
