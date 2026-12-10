; tools/p384_driver_test/dosstub.s -- TEST ONLY: a stand-in for uci_dos.s's entry
; points (dos_open / dos_close / dos_seek / dos_read / dos_gettime), served from
; a file image the test stored in REU bank 6. VICE has no UCI, so the real
; routines cannot run there; the register-level protocol is the 6502 model's
; business (tools/test_trust_store_6502.py), the driver's DOS CALLS are this
; suite's. The test writes `jmp s_*` over each real entry and loads this at
; STUB_ADDR (a dead hole in the cold shadow); its state is page 3.
;
; Symbols from the generated dosstub_syms.inc: dos_len, dos_cnt.
.include "dosstub_syms.inc"

REU_CMD  = $DF01
REU_C64  = $DF02
REU_REU  = $DF04
REU_BANK = $DF06
REU_LEN  = $DF07
REU_ACTL = $DF0A
FILE_BANK = 6

; A DOS entry runs only under the driver's own $01 = $36. One entered with any
; other value means phase A's caller left $01 = $34 (the contract says restore):
; on real code that is a hang of hours, here it is recorded in st_badport and
; $01 is put back, so the suite ends with a NAMED failure.
.macro CHKPORT
        pha
        lda $01
        cmp #$36
        beq :+
        sta st_badport
        lda #$36
        sta $01
:       pla
.endmacro

.export st_want, s_namecheck, s_open, s_close, s_seek, s_read, s_time
.export st_badport, st_open, st_nopen, st_nclose, st_fail_open, st_fail_seek, st_fail_read, st_flip_read, st_seeks, st_reads, st_clk_mode, st_flen, st_pos, st_slot_lo, st_slot_hi, st_slot_wr, st_dst, st_name, st_n, st_clock
.segment "STATE"
st_open:      .res 1      ; a handle is open
st_nopen:     .res 1      ; dos_open calls
st_nclose:    .res 1      ; dos_close calls that closed something
st_fail_open: .res 1      ; nonzero: dos_open fails
st_fail_seek: .res 1      ; fail the Nth dos_seek (1 based), 0 = never
st_fail_read: .res 1      ; the Nth dos_read delivers half and fails, 0 = never
st_flip_read: .res 1      ; the Nth dos_read delivers a byte flipped (offset 5), 0 = never
st_seeks:     .res 1
st_reads:     .res 1
st_clk_mode:  .res 1      ; 0 = the clock string, 1 = fail, 2 = short reply
st_flen:      .res 2      ; file length: a read past it comes back short
st_pos:       .res 2
st_slot_lo:   .res 2      ; the slot: reads that land in it are counted
st_slot_hi:   .res 2      ; (one past its last byte)
st_slot_wr:   .res 1
st_dst:       .res 2
st_name:      .res 2      ; the name pointer dos_open was last given
st_n:         .res 2
st_clock:     .res 19
st_badport:   .res 1      ; the $01 a DOS entry saw when it was not $36 (0 = always $36)

.segment "CODE"
s_open:
        CHKPORT
        sta st_name
        stx st_name+1
        sta s_nm+1
        stx s_nm+2
        inc st_nopen
        jsr s_namecheck
        bcs @fail
        lda st_fail_open
        bne @fail
        lda #1
        sta st_open
        lda #0
        sta st_pos
        sta st_pos+1
        clc
        rts
@fail:  sec
        rts
s_nm:   lda $FFFF,y             ; (the name pointer is patched in)
        rts

s_close:
        lda st_open
        beq @none
        inc st_nclose
        lda #0
        sta st_open
        clc
        rts
@none:  sec
        rts

s_seek:
        CHKPORT
        sta st_pos
        stx st_pos+1
        inc st_seeks
        lda st_open
        beq @fail
        lda st_fail_seek
        cmp st_seeks
        beq @fail
        clc
        rts
@fail:  sec
        rts

s_read:
        CHKPORT
        sta st_dst
        stx st_dst+1
        inc st_reads
        lda #0
        sta dos_cnt
        sta dos_cnt+1
        lda st_open
        bne :+
        sec
        rts
:       lda dos_len             ; n = dos_len
        sta st_n
        lda dos_len+1
        sta st_n+1
        ; clip to the file: n = min(n, flen - pos); a position past the end reads 0
        sec
        lda st_flen
        sbc st_pos
        tay
        lda st_flen+1
        sbc st_pos+1
        bcc @zero               ; pos > flen
        cmp st_n+1
        bcc @clip
        bne @noclip
        cpy st_n
        bcs @noclip
@clip:  sta st_n+1
        sty st_n
@noclip:
        ; destination in the slot? (the bounds are page granular)
        lda st_dst+1
        cmp st_slot_lo+1
        bcc @nslot
        cmp st_slot_hi+1
        bcs @nslot
        inc st_slot_wr
@nslot: lda st_fail_read        ; the Nth read: half the bytes, then an error
        beq @deliver
        cmp st_reads
        bne @deliver
        lsr st_n+1
        ror st_n
        jsr s_dma
        sec
        rts
@deliver:
        jsr s_dma
        lda st_flip_read        ; the Nth read comes back with one byte flipped
        beq @ok
        cmp st_reads
        bne @ok
        lda st_dst
        clc
        adc #5
        sta @f+1
        lda st_dst+1
        adc #0
        sta @f+2
@f:     inc $FFFF
@ok:    clc
        rts
@zero:  lda #0                  ; a position past the end: an empty read
        sta st_n
        sta st_n+1
        clc
        rts
@fail:  sec
        rts

; s_dma -- st_n bytes of the file at st_pos to st_dst; dos_cnt = st_n; pos += n
s_dma:
        lda st_n
        ora st_n+1
        beq @done
        lda st_dst
        sta REU_C64
        lda st_dst+1
        sta REU_C64+1
        lda st_pos
        sta REU_REU
        lda st_pos+1
        sta REU_REU+1
        lda #FILE_BANK
        sta REU_BANK
        lda st_n
        sta REU_LEN
        lda st_n+1
        sta REU_LEN+1
        lda #0
        sta REU_ACTL
        lda #$91                ; execute, REU -> C64
        sta REU_CMD
@done:  lda st_n
        sta dos_cnt
        lda st_n+1
        sta dos_cnt+1
        clc
        lda st_pos
        adc st_n
        sta st_pos
        lda st_pos+1
        adc st_n+1
        sta st_pos+1
        rts

s_time:
        sta @d+1
        stx @d+2
        lda st_clk_mode
        cmp #1
        beq @fail
        ldx #18
@c:     lda st_clock,x
@d:     sta $FFFF,x
        dex
        bpl @c
        lda #19
        ldx st_clk_mode
        cpx #2
        bne :+
        lda #10
:       sta dos_cnt
        lda #0
        sta dos_cnt+1
        clc
        rts
@fail:  sec
        rts

; The check lives in the BASIC input buffer ($0200-$0257, unused by this PRG): the dead hole is full.
.segment "CODE3"
st_want: .res 64                ; the full path the verifier file must be opened by (zero-terminated)
; s_namecheck -- C=0 iff the name dos_open was given equals the zero-terminated string at st_want
; (the test writes the exact full path the real store folder gives: TRUST_STORE_DIR/VERIFIERS-...BIN).
; Any other name is "not found", as on the device.
s_namecheck:
        ldy #0
@c:     jsr s_nm
        cmp st_want,y
        bne @no
        iny
        cmp #0
        bne @c
        clc
        rts
@no:    sec
        rts
