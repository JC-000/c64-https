; =============================================================================
; src/p384_driver.s -- P-384 post-session chain check, step 4b: the driver.
;
; Assembled only under P384_CHAIN (TRUST_STORE=1 PQ_HYBRID=1 on the two shipped
; UCI products). RESIDENT on both: segment P384_DRV_CODE lives in NET_BSS_TAIL's
; unused tail. On comb the cold bank's TRUST group is full, so uci_dos.s moves
; to resident NET_CODE (TRUST_DOS_CODE) and this driver never runs from
; cert_buf (ecdsa_verify_256 and ec_precompute_256 use it as scratch).
;
; p384_chain_check   boot.s calls it right before trust_post, after the socket
;                    is closed. It runs only when the trust hook just saw a key
;                    the policy may RECORD and the leaf names the typed host:
;                      FIRST           and tls_reached_connected (this dial's
;                                      handshake completed: name, signature and
;                                      Finished all passed; the latch is cleared
;                                      per dial by https_target_prompt/tls_connect)
;                      CHANGED         and p384_name_ok (cert_pin.s @changed runs
;                                      the name check before it refuses). There
;                                      the server's possession of the key is NOT
;                                      proven: no CertificateVerify ran.
;                    and the stash holds the leaf. Otherwise it does
;                    nothing and prints nothing (CHANGED with a wrong name prints
;                    NOT CHECKED 66). Result, resident:
;                      p384_verdict  PV_OK / PV_FAIL / PV_NC (0 = did not run)
;                      p384_reason   the ring's RR_/RN_ code or one of ours (PR_*)
;                      p384_anchor, p384_clockf   (PV_OK)
;                    It prints only CHECKING CERTIFICATE (both anchor
;                    kinds). The outcome line is the policy's
;                    (p384_print_verdict, called from trust_post); a matched
;                    store record (MATCH) and an armed ACCEPT never run the
;                    check: the accept's key was checked when it was offered.
;
; Sequence (design 7): GET_TIME into the ring's clock field; open the verifier
; file; read the ring image to $C000 and SHA-256 it against the compiled hash
; BEFORE any of it runs; fill the interface block (stash length, tp_got);
; phase A under its contract (SEI, D clear, $01 = $34, restored after); then
;   CONTINUE, kind 1 (P-256 anchor): resident ecdsa_verify, no swap;
;   CONTINUE, kind 0 (P-384 anchor): swap the P-384 module into the slot
;     (latch EMPTY, image read in and hashed IN PLACE, latch P384), run
;     ecdsa_verify_384, restore the pristine P-256 slot (latch EMPTY, bytes
;     back, hashed against the compiled value, latch P256);
; and every path closes the file. Before the slot is touched the way back is
; proven: onchip streams the pristine image from the file through $A000 and
; hashes it; comb checks that boot stashed a hashed copy in REU bank 2.
;
; PR_* reasons are ours ($60+); the ring's own (RR_ $01-$0C, RN_ $41/$42) pass
; through unchanged.
; =============================================================================

.ifdef P384_CHAIN

.include "constants.inc"
.include "trust_policy.inc"
.include "ring/ring_iface.inc"
.ifdef USE_NISTCURVES_COMB
.include "cold_bank.inc"
.endif

.export p384_chain_check, p384_do_restore, p384_dial_reset
.export p384_verdict, p384_reason, p384_anchor, p384_clockf, p384_print_verdict
.export p384_body_kind, p384_body_deny, p384_chained
.ifdef USE_NISTCURVES_COMB
.export p384_stash_pristine, p384_note_skip, p384_stashed, p384_need_pre
.endif

.import dos_open, dos_close, dos_read, dos_seek, dos_gettime, dos_len, dos_cnt
.import p384_vf_name, p384_vf_slot, p384_vf_entry, p384_vf_table
.import tls_rec_buf, tls_rec_buf_end
.import p384_verifier_slot, p384_slot_check, p384_stash_len
.import sha256_init, sha256_update, sha256_final, sha256_digest
.import ecdsa_verify, ecdsa_curve_id
.import ecdsa_sig_r, ecdsa_sig_s, ecdsa_hash, ecdsa_pubkey_x, ecdsa_pubkey_y
.import vic_blank, vic_unblank, print_string, print_hexn
.import cert_pin_status, tp_got, p384_name_ok, tls_reached_connected, tp_mode
.importzp sha2_src, sha2_len
.ifdef USE_NISTCURVES_COMB
.import reu_execute, reu_dma_timeout, ec_precompute_256
.endif

VSLOT_EMPTY     = $00           ; = src/p384_chain.s
VSLOT_P256      = $A5
VSLOT_P384      = $5A

PR_NOFILE       = $60           ; open failed (no file, or the volume is gone)
PR_IO           = $61           ; seek / read error, or a short read
PR_RING_HASH    = $62           ; ring image != its compiled SHA-256
PR_P256_HASH    = $63           ; pristine P-256 image != its compiled SHA-256
PR_P384_HASH    = $64           ; P-384 slot image != its compiled SHA-256
PR_SLOT         = $65           ; the slot does not hold the P-256 verifier
PR_ANCH_HASH    = $68           ; anchor extent != its compiled SHA-256 (or unreadable: PR_IO)
PR_NOSTASH      = $67           ; comb: no hashed pristine copy in the REU
PR_VERIFY       = $70           ; signature did not verify

REC_RING        = 0             ; table records, 36 B each (src/p384/verifiers.s)
REC_P256        = 36
REC_P384        = 72
REC_ANCH        = 108           ; the anchor extent (4th record; file order differs)
ANCH_DST        = $A000         ; tls_rec_buf: dead after the session (cfg/p384-ring.cfg EXT)

SCRATCH         = $A000         ; tls_rec_buf: dead after the session
; the extent (cfg/p384-ring.cfg EXT: $A000, 548 B) and the stream scratch ARE tls_rec_buf: a layout
; change that moves or shrinks it fails the link, not a run
.assert tls_rec_buf = ANCH_DST, lderror, "anchor extent address != tls_rec_buf"
.assert tls_rec_buf = SCRATCH, lderror, "SCRATCH != tls_rec_buf"
.assert tls_rec_buf_end - tls_rec_buf >= $0224, lderror, "tls_rec_buf is smaller than the anchor extent window ($0224)"
PART            = 512           ; streamed part

BUSY_BORDER     = $0B           ; as the comb precompute (boot.s)

.ifdef USE_NISTCURVES_COMB
REU_STASH       = $90           ; = src/net/uci/cold_bank.s: execute, C64 -> REU
REU_FETCH       = $91
P384_PRISTINE_REU = $02B000     ; bank 2 past the cold bank ($02A000-$02AFFF)
.assert P384_PRISTINE_REU = COLD_REU + COLD_IMAGE_MAX, error, "pristine slot stash: must start where the cold bank ends"
; the comb tables: P-256 at $0000-$3FFF, P-384 at $4000-$9FFF (libs/nistcurves
; reu_config.s); the stash runs to bank 2's end at most (tools/p384_verifiers.py
; refuses a slot that does not fit)
.endif

.segment "P384_DRV_CODE"

; =============================================================================
; p384_chain_check -- see the header.
; =============================================================================
p384_chain_check:
        jsr p384_check_body
        lda #0                  ; the stash and the name verdict are consumed: one
        sta p384_stash_len      ;  stash is never checked twice, and nothing the policy
        sta p384_stash_len+1    ;  does afterwards (ML-KEM KeyGen overwrites $D000 at the
        sta p384_name_ok        ;  next dial) can find them
        rts

; p384_dial_reset -- the per-dial reset: boot.s runs it at https_redial (the menu
; dial and every redial arm, before any DNS/TCP) and tls_connect runs it first
; (the trampolines the rigs use): no stash, name verdict, outputs or hook status
; of an earlier dial can reach a check after a dial that failed before its own
; ServerHello (cert_pin_hs_keys only runs after one). cert_pin_status is cleared
; too: trust_pre zeroed it before the first dial, and no redial arm reads it.
p384_dial_reset:
        lda #0
        sta p384_stash_len
        sta p384_stash_len+1
        sta p384_name_ok
        sta p384_verdict
        sta p384_reason
        sta p384_anchor
        sta p384_clockf
        sta cert_pin_status
        rts

p384_check_body:
        lda #PV_NONE            ; every output cleared: no earlier run's values
        sta p384_verdict        ;  survive into a NOT CHECKED / FAIL
        sta p384_reason
        sta p384_anchor
        sta p384_clockf
        lda tp_mode             ; an operator override: never recorded, never checked
        cmp #TP_M_UNPINNED
        beq @out
        lda cert_pin_status
        cmp #TP_ST_CHANGED
        beq @chg
        cmp #TP_ST_FIRST
        bne @out
@conn:  lda tls_reached_connected ; FIRST/ACCEPT are set BEFORE the name check,
        bne @go                 ;  CertificateVerify and Finished: only a
        rts                     ;  handshake that completed is checked
@chg:   lda p384_name_ok        ; CHANGED refuses before CertificateVerify, so the
        bne @go                 ;  key is not proven held; the name must at least match
        lda #PR_NAME
        sta p384_reason
        lda #PV_NC
        sta p384_verdict
        rts
@go:    lda #PV_NC
        sta p384_verdict
        lda #RN_NOSTASH
        sta p384_reason
        lda p384_stash_len
        ora p384_stash_len+1
        beq @out
        jmp p384_run
@out:   rts

; p384_run -- clock, open, body, close. The verdict is set on every path.
p384_run:
        jsr dos_close           ; a handle an earlier reset left open (C ignored)
        lda #0
        sta RING_CLKIN
        lda #<RING_CLOCK        ; the clock never fails the check: an unreadable one
        ldx #>RING_CLOCK        ;  only drops notBefore (today = the build date)
        jsr dos_gettime
        bcs @nock
        lda dos_cnt
        cmp #19
        bne @nock
        inc RING_CLKIN
@nock:  lda #<p384_vf_name
        ldx #>p384_vf_name
        ldy #1                  ; FA_READ
        jsr dos_open
        bcc @open
        lda #PR_NOFILE
        jmp p_nc
@open:  jsr p384_body
        jmp dos_close           ; every path

; p384_body -- everything between open and close.
p384_body:
        ldx #REC_RING
        lda #<$C000
        ldy #>$C000
        jsr p_load
        bcc :+
        jmp p_nc                ; A = reason
:       ldx #REC_ANCH           ; the anchor extent, hashed in place BEFORE phase A reads
        lda #<ANCH_DST          ;  a byte of it (never falls back to in-ring data)
        ldy #>ANCH_DST
        jsr p_load
        bcc :+
        jmp p_nc                ; A = reason
:       lda p384_stash_len      ; the interface block: filled from resident state
        sta RING_LEN
        lda p384_stash_len+1
        sta RING_LEN+1
        ldx #31
@tp:    lda tp_got,x
        sta RING_TP,x
        dex
        bpl @tp
        jsr p_phase_a
        lda RING_VERDICT
        beq @cont
        pha
        lda RING_REASON
        sta p384_reason
        pla
        cmp #RV_FAIL
        bne @nc
        lda #PV_FAIL
        .byte $2C               ; bit abs: skips the lda below
@nc:    lda #PV_NC
        sta p384_verdict
        rts

@cont:  lda RING_ANCHOR         ; outputs are valid only on CONTINUE
        sta p384_anchor
        lda RING_CLOCKF
        sta p384_clockf
        lda RING_KIND
        bne @kind1
        jmp p_swap

@kind1: jsr p384_slot_check     ; the resident verifier is in its slot
        bcc :+
        lda #PR_SLOT
        bne p_nc                ; always
:       ldx #31
@cp:    lda RING_R+16,x         ; last 32 B of r, s; the 32 B digest; Qx||Qy
        sta ecdsa_sig_r,x
        lda RING_S+16,x
        sta ecdsa_sig_s,x
        lda RING_H,x
        sta ecdsa_hash,x
        lda RING_QX,x
        sta ecdsa_pubkey_x,x
        lda RING_QX+32,x
        sta ecdsa_pubkey_y,x
        dex
        bpl @cp
        lda #0
        sta ecdsa_curve_id      ; P-256
        jsr p_notice            ; ecdsa_verify blanks the screen itself
        jsr ecdsa_verify
        php
        jsr p_unbusy
        plp
        bcs p_vbad
p_vok:  lda #PV_OK
        sta p384_verdict
        lda #0
        sta p384_reason
        rts
p_vbad: lda #PV_FAIL
        sta p384_verdict
        lda #PR_VERIFY
        sta p384_reason
        rts

; p_nc -- A = reason: NOT CHECKED.
p_nc:   sta p384_reason
        lda #PV_NC
        sta p384_verdict
        rts

; =============================================================================
; p_swap -- the P-384 module in, the verify, the pristine slot back.
; =============================================================================
p_swap:
.ifdef USE_NISTCURVES_COMB
        lda p384_stashed        ; the way back: boot's hashed copy in the REU
        bne :+
        lda #PR_NOSTASH
        bne p_nc                ; always
:
.else
        jsr p_stream            ; the way back: the file's pristine image, hashed
        bcs p_nc                ;  while the slot is still intact (A = reason)
.endif
        lda #VSLOT_EMPTY        ; the slot stops being a verifier here
        sta p384_verifier_slot
        ldx #REC_P384
        lda p384_vf_slot
        ldy p384_vf_slot+1
        jsr p_load              ; read in, hashed in place
        bcc @run
        jsr p_nc                ; the P-384 image is bad (or unreadable):
        jmp p_restore           ;  put the slot back, verdict NOT CHECKED
@run:   lda #VSLOT_P384
        sta p384_verifier_slot
        lda #PV_FAIL            ; preset: only a returning, accepting verify
        sta p384_verdict        ;  turns it into OK
        lda #PR_VERIFY
        sta p384_reason
        jsr p_notice
        jsr vic_blank
        lda p384_vf_entry+2     ; ecdsa_verify_384, I/O banked in ($01 = $36)
        sta @call+1
        lda p384_vf_entry+3
        sta @call+2
        lda #<RING_R
        ldx #>RING_R
@call:  jsr $FFFF
        php
        jsr vic_unblank
        jsr p_unbusy
        plp
        bcs :+                  ; C=1: rejected, the preset stands
        jsr p_vok
:       ; falls into the restore, whose result does not change the verdict

; p_restore -- the pristine P-256 bytes back into the slot. Out: C=0 restored
; (latch P256), C=1 not (latch EMPTY). onchip: the file must be open.
p_restore:
        lda #VSLOT_EMPTY
        sta p384_verifier_slot
.ifdef USE_NISTCURVES_COMB
        lda p384_stashed
        beq @bad
        lda #REU_FETCH
        jsr p_reu_dma
        bcs @bad
        ldx #REC_P256
        stx p384_rec
        jsr p_setslot
        jsr p_hash
.else
        ldx #REC_P256
        lda p384_vf_slot
        ldy p384_vf_slot+1
        jsr p_load
.endif
        bcs @bad
        lda #VSLOT_P256
        sta p384_verifier_slot
.ifdef USE_NISTCURVES_COMB
        lda p384_need_pre       ; boot skipped the comb precompute: do it now
        beq @ok
        jsr vic_blank
        jsr p_busy
        jsr ec_precompute_256
        jsr vic_unblank
        jsr p_unbusy
        lda #0
        sta p384_need_pre
@ok:
.endif
        clc
        rts
@bad:   sec
        rts

; p384_do_restore -- p384_slot_restore's body (src/p384_chain.s): one attempt
; from a closed state. C=0 restored, C=1 not.
p384_do_restore:
.ifdef USE_NISTCURVES_COMB
        jmp p_restore
.else
        jsr dos_close
        lda #<p384_vf_name
        ldx #>p384_vf_name
        ldy #1
        jsr dos_open
        bcs @out
        jsr p_restore
        php
        jsr dos_close
        plp
@out:   rts
.endif

; =============================================================================
; helpers
; =============================================================================

; p_phase_a -- phase A under its contract: SEI, D clear, $01 = $34; everything
; restored after (the I and D flags exactly as they were).
p_phase_a:
        lda p384_vf_entry
        sta @call+1
        lda p384_vf_entry+1
        sta @call+2
        php
        sei
        cld
        lda $01
        pha
        lda #$34
        sta $01
@call:  jsr $FFFF
        pla
        sta $01
        plp
        rts

; p_load -- X = record, A/Y = destination: seek to the record's offset, read
; its length there, require all of it, then SHA-256 it IN PLACE against the
; record. C=0 ok. C=1: A = PR_IO, or the record's hash-mismatch reason.
p_load:
        stx p384_rec
        sta p384_dst
        sty p384_dst+1
        lda p384_vf_table,x
        pha
        lda p384_vf_table+1,x
        tax
        pla
        jsr dos_seek
        bcs p_io
        ldx p384_rec
        lda p384_vf_table+2,x
        sta dos_len
        lda p384_vf_table+3,x
        sta dos_len+1
        lda p384_dst
        ldx p384_dst+1
        jsr dos_read
        bcs p_io
        lda dos_cnt
        cmp dos_len
        bne p_io
        lda dos_cnt+1
        cmp dos_len+1
        bne p_io
        ; falls into the hash

; p_hash -- SHA-256 of p384_dst, dos_len bytes, against record p384_rec.
; C=0 equal; C=1 not, A = that record's hash-mismatch reason.
p_hash:
        jsr sha256_init
        lda p384_dst
        sta sha2_src
        lda p384_dst+1
        sta sha2_src+1
        lda dos_len
        sta sha2_len
        lda dos_len+1
        sta sha2_len+1
        jsr sha256_update
        jsr sha256_final
p_cmp:  ldx p384_rec
        ldy #0
@l:     lda sha256_digest,y
        cmp p384_vf_table+4,x
        bne p_hbad
        inx
        iny
        cpy #32
        bne @l
        clc
        rts
p_hbad: ldx p384_rec            ; PR_RING_HASH + record index
        lda #PR_RING_HASH
        cpx #REC_RING
        beq @r
        lda #PR_P256_HASH
        cpx #REC_P256
        beq @r
        lda #PR_P384_HASH
        cpx #REC_P384
        beq @r
        lda #PR_ANCH_HASH
@r:     sec
        rts
p_io:   lda #PR_IO
        sec
        rts

.ifndef USE_NISTCURVES_COMB
; p_stream -- onchip: SHA-256 of the file's pristine P-256 image, read through
; $A000 in 512 B parts, against its record. C=0 ok; C=1 A = reason.
p_stream:
        ldx #REC_P256
        stx p384_rec
        lda p384_vf_table,x
        pha
        lda p384_vf_table+1,x
        tax
        pla
        jsr dos_seek
        bcs p_io
        ldx p384_rec
        lda p384_vf_table+2,x
        sta p384_rem
        lda p384_vf_table+3,x
        sta p384_rem+1
        jsr sha256_init
@next:  lda p384_rem            ; this part: min(512, rem)
        sta dos_len
        lda p384_rem+1
        sta dos_len+1
        cmp #>PART
        bcc @sized
        lda #<PART
        sta dos_len
        lda #>PART
        sta dos_len+1
@sized: lda dos_len
        ora dos_len+1
        beq @done
        lda #<SCRATCH
        ldx #>SCRATCH
        jsr dos_read
        bcs p_io
        lda dos_cnt
        cmp dos_len
        bne p_io
        lda dos_cnt+1
        cmp dos_len+1
        bne p_io
        lda #<SCRATCH
        sta sha2_src
        lda #>SCRATCH
        sta sha2_src+1
        lda dos_len
        sta sha2_len
        lda dos_len+1
        sta sha2_len+1
        jsr sha256_update
        sec
        lda p384_rem
        sbc dos_len
        sta p384_rem
        lda p384_rem+1
        sbc dos_len+1
        sta p384_rem+1
        jmp @next
@done:  jsr sha256_final
        jmp p_cmp
.endif

.ifdef USE_NISTCURVES_COMB
; p_setslot -- p384_dst = the slot's start, dos_len = record p384_rec's length.
p_setslot:
        lda p384_vf_slot
        sta p384_dst
        lda p384_vf_slot+1
        sta p384_dst+1
        ldx p384_rec
        lda p384_vf_table+2,x
        sta dos_len
        lda p384_vf_table+3,x
        sta dos_len+1
        rts

; p_reu_dma -- A = REU_STASH / REU_FETCH: the slot <-> REU bank 2 $B000.
; C=1 if the confirm expired (reu_dma_timeout is sticky).
p_reu_dma:
        pha
        lda p384_vf_slot
        sta reu_c64_lo
        lda p384_vf_slot+1
        sta reu_c64_hi
        lda #<P384_PRISTINE_REU
        sta reu_reu_lo
        lda #>P384_PRISTINE_REU
        sta reu_reu_hi
        lda #^P384_PRISTINE_REU
        sta reu_reu_bank
        lda p384_vf_slot+2
        sta reu_len_lo
        lda p384_vf_slot+3
        sta reu_len_hi
        lda #0
        sta reu_addr_ctrl
        pla
        jsr reu_execute
        lda reu_dma_timeout
        cmp #1                  ; C=1 iff it is not 0
        rts

; p384_stash_pristine -- boot, BEFORE ec_precompute_256 (which makes the slot
; data-dependent): hash the slot against the compiled pristine value, and only
; if it matches stash it in the REU. Once per LOAD (p384_stashed is PRG data).
p384_stash_pristine:
        lda p384_stashed
        bne @out
        jsr p384_slot_check
        bcs @out                ; not the P-256 verifier in the slot: not pristine
        lda #REC_P256
        sta p384_rec
        jsr p_setslot
        jsr p_hash
        bcs @out
        lda #REU_STASH
        jsr p_reu_dma
        bcs @out
        inc p384_stashed
@out:   rts

; p384_note_skip -- boot skipped ec_precompute_256 (latch not P256): the
; restore must run it before any P-256 verify.
p384_note_skip:
        lda #1
        sta p384_need_pre
        rts
.endif

; p_notice -- the CHECKING line, then falls into p_busy (both anchor kinds).
p_notice:
        lda #<p_checking_msg
        ldy #>p_checking_msg
        jsr print_string
; p_busy / p_unbusy -- the "working" border and back to what it was before.
p_busy: lda border_color
        sta p384_border
        lda #BUSY_BORDER
        sta border_color
        rts
p_unbusy:
        lda p384_border
        sta border_color
        rts

; p384_print_verdict -- the outcome line of the verdict just computed:
;   CHAIN OK <anchor>[ CLOCK NOT SET]   CHAIN FAIL <reason hex>
;   CERTIFICATE NOT FOR THIS HOST        (NOT CHECKED, reason PR_NAME)
; and nothing for any other NOT CHECKED (the policy's prompt is its line).
; Called by trust_post (cold on comb): resident, so the strings stay out of the
; cold group. Out: A = p384_verdict.
p384_print_verdict:
        lda p384_verdict
        cmp #PV_OK
        beq @ok
        cmp #PV_FAIL
        beq @fail
        lda p384_reason
        cmp #PR_NAME
        bne @none
        lda #<p_name_msg
        ldy #>p_name_msg
        jsr print_string
@none:  lda p384_verdict
        rts
@fail:  lda #<p_fail_msg
        ldy #>p_fail_msg
        jsr print_string
        lda #<p384_reason
        ldy #>p384_reason
        ldx #1
        jsr print_hexn
        jmp @cr
@ok:    lda #<p_ok_msg
        ldy #>p_ok_msg
        jsr print_string
        ldx p384_anchor
        cpx #P_ANCHORS
        bcs @clk                ; no name for an anchor this table lacks
        lda p_anchor_off,x
        clc
        adc #<p_anchor_names
        ldy #>p_anchor_names
        bcc :+
        iny
:       jsr print_string
@clk:   lda p384_clockf
        beq @cr
        lda #<p_clock_msg
        ldy #>p_clock_msg
        jsr print_string
@cr:    lda #$0d
        jsr chrout
        lda p384_verdict
        rts

p_ok_msg:       .byte "CHAIN OK ", 0
p_clock_msg:    .byte " CLOCK NOT SET", 0
p_fail_msg:     .byte "CHAIN FAIL ", 0
p_name_msg:     .byte "CERTIFICATE NOT FOR THIS HOST", $0d, 0
p_checking_msg: .byte "CHECKING CERTIFICATE (UP TO 2 MIN)", $0d, 0
; the ring's anchors in its table order (tools/integration/build_p384_ring.sh);
; tools/test_p384_policy.py pins the count and the order against the ring's
P_ANCHORS = 4
p_anchor_off:   .byte 0, p_anchor1 - p_anchor_names, p_anchor2 - p_anchor_names, p_anchor3 - p_anchor_names
p_anchor_names:
        .byte "LETSENCRYPT YE2", 0
p_anchor1:
        .byte "SECTIGO E36", 0
p_anchor2:
        .byte "LETSENCRYPT YE1", 0
p_anchor3:
        .byte "LETSENCRYPT YE3", 0

; Initialised data (PRG bytes, not BSS) in NET_CODE beside the slot latch: they
; describe the machine, not the session, so boot and 'Q' leave them alone.
.ifdef USE_NISTCURVES_COMB
.segment "TRUST_HOOK_CODE"
p384_stashed:   .byte 0         ; 1 once this LOAD's pristine slot is in the REU
p384_need_pre:  .byte 0         ; boot skipped the comb precompute
.endif

.segment "P384_DRV_BSS"
p384_verdict:   .res 1
p384_reason:    .res 1
p384_anchor:    .res 1
p384_clockf:    .res 1
p384_border:    .res 1
p384_body_kind: .res 1          ; boot.s: what the response holds (BK_*), per dial
p384_body_deny: .res 1          ; != 0: the policy withholds the body (trust_post)
p384_chained:   .res 1          ; 1: the key trust_post records was CHAIN OK (the store's TS_F_CHAINED)
p384_rec:       .res 1
p384_dst:       .res 2
p384_rem:       .res 2

.endif ; P384_CHAIN
