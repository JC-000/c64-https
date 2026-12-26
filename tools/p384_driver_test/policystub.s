; tools/p384_driver_test/policystub.s -- TEST ONLY: the policy suite's stand-in for
; uci_dos.s (dos_open / dos_close / dos_seek / dos_read / dos_write /
; dos_gettime; dos_info is a CLC:RTS, a store open having put the file's size
; where the FILE_INFO reply would land, $C900 = TS_BUF + TS_INFO_OFF). Smaller than dosstub.s (no fault injection: the policy suite
; breaks the verifier file by serving different bytes) and it also serves the
; trust store: letter L of TRUSTED-HOSTS.L lives in REU bank 7 at $1000 *
; (L - 'A'), its length in st_slen[2 * (L - 'A')] (letters A and B only; 0 =
; absent: a read open fails with "FILE DOESN'T EXIST"; a write open empties it;
; dos_write stores the bytes; CREATE_DIR succeeds). A name ending in "N"
; (VERIFIERS-...BIN) is the verifier file, REU bank 6, length st_flen.
; Loaded in the dead hole below the P-384 module's BSS; state in page 3.
;
; Symbols from the generated policystub_syms.inc: dos_len, dos_cnt,
; uci_status_len, uci_status_buf.
.include "policystub_syms.inc"

REU_CMD  = $DF01
REU_C64  = $DF02
REU_REU  = $DF04
REU_BANK = $DF06
REU_LEN  = $DF07
REU_ACTL = $DF0A

.export st_want, s_namecheck, s_chr, s_open, s_close, s_seek, s_read, s_write, s_time
.export st_open, st_nbin, st_nclose, st_fail_open, st_flen, st_slen, st_swrites, st_nmkdir, st_nstore, st_clock
.segment "STATE"
st_open:      .res 1      ; a handle is open
st_nbin:      .res 1      ; verifier-file opens
st_nclose:    .res 1      ; verifier-file closes
st_fail_open: .res 1      ; nonzero: opening the verifier file fails
st_flen:      .res 2      ; the verifier file's length
st_slen:      .res 4      ; the store files' lengths (A, B)
st_swrites:   .res 1      ; dos_write calls
st_nmkdir:    .res 1      ; CREATE_DIR calls
st_nstore:    .res 1      ; store file opens
st_clock:     .res 19
bank:         .res 1
isbin:        .res 1
flen:         .res 2      ; the open file's length
base:         .res 1      ; its offset in the bank (page)
pos:          .res 2
widx:         .res 1      ; 2 * the store letter's index, for dos_write
mode:         .res 1
n:            .res 2
dst:          .res 2

.segment "CODE"
s_chr:  lda $FFFF,y             ; (the name pointer is patched in)
s_nm = s_chr
        rts

s_open:
        sta s_chr+1
        stx s_chr+2
        cpy #0
        bne :+
        inc st_nmkdir           ; CREATE_DIR: created
        clc
        rts
:       sty mode
        ldy #$FF
@w:     iny
        jsr s_chr
        bne @w
        dey
        jsr s_chr
        cmp #'N'
        beq @bin
        sec                     ; a store file: letter A or B
        sbc #'A'
        cmp #2
        bcc :+
        jmp @absent
:
        asl
        sta widx
        tax
        inc st_nstore
        lda #7
        sta bank
        lda #0
        sta isbin
        lda widx                ; A: offset 0; B: page $10 (offset $1000)
        beq :+
        lda #$10
:       sta base
        lda mode
        cmp #1
        beq @rd
        lda #0                  ; a write open empties the file
        sta st_slen,x
        sta st_slen+1,x
        beq @opened             ; always
@rd:    lda st_slen,x
        ora st_slen+1,x
        beq @absent
@opened:
        lda st_slen,x
        sta flen
        sta $C900               ; FILE_INFO's size, low two bytes
        lda st_slen+1,x
        sta flen+1
        sta $C901
@ok:    lda #1
        sta st_open
        lda #0
        sta pos
        sta pos+1
        clc
        rts
@bin:   inc st_nbin
        jsr s_namecheck         ; only the exact full path is the verifier file
        bcs @absent
        lda st_fail_open
        bne @fail
        lda #6
        sta bank
        lda #1
        sta isbin
        lda #0
        sta base
        lda st_flen
        sta flen
        lda st_flen+1
        sta flen+1
        jmp @ok
@absent:
        lda #19                 ; "FILE DOESN'T EXIST": [0] = F, [5] = D
        sta uci_status_len
        lda #'F'
        sta uci_status_buf
        lda #'D'
        sta uci_status_buf+5
@fail:  sec
        rts

s_close:
        lda st_open
        beq @none
        lda isbin
        beq :+
        inc st_nclose
:       lda #0
        sta st_open
        clc
        rts
@none:  sec
        rts

s_seek:
        sta pos
        stx pos+1
        lda st_open
        beq @bad
        clc
        rts
@bad:   sec
        rts

s_read:
        sta dst
        stx dst+1
        lda #0
        sta dos_cnt
        sta dos_cnt+1
        lda st_open
        bne :+
        sec
        rts
:       lda dos_len             ; n = min(dos_len, flen - pos)
        sta n
        lda dos_len+1
        sta n+1
        sec
        lda flen
        sbc pos
        tay
        lda flen+1
        sbc pos+1
        bcs @fit
        jmp @zero
@fit:   cmp n+1
        bcc @clip
        bne @go
        cpy n
        bcs @go
@clip:  sta n+1
        sty n
@go:    lda n
        ora n+1
        beq @done
        lda dst
        sta REU_C64
        lda dst+1
        sta REU_C64+1
        clc
        lda pos
        sta REU_REU
        lda pos+1
        adc base
        sta REU_REU+1
        lda bank
        sta REU_BANK
        lda n
        sta REU_LEN
        lda n+1
        sta REU_LEN+1
        lda #0
        sta REU_ACTL
        lda #$91                ; execute, REU -> C64
        sta REU_CMD
@done:  lda n
        sta dos_cnt
        lda n+1
        sta dos_cnt+1
        clc
        lda pos
        adc n
        sta pos
        lda pos+1
        adc n+1
        sta pos+1
        clc
        rts
@zero:  lda #0
        sta n
        sta n+1
        beq @done               ; always

; s_write lives in page 2's unused tail ($02A7-$02FF): the hole below the module's
; BSS is full
.segment "CODE2"
s_write:
        sta REU_C64
        stx REU_C64+1
        lda st_open
        beq @bad
        lda isbin
        bne @bad
        inc st_swrites
        lda #0
        sta REU_REU
        lda base
        sta REU_REU+1
        lda #7
        sta REU_BANK
        lda dos_len
        sta REU_LEN
        lda dos_len+1
        sta REU_LEN+1
        lda #0
        sta REU_ACTL
        lda #$90                ; execute, C64 -> REU
        sta REU_CMD
        lda base                ; the length, for the letter this base names
        beq :+
        lda #2
:       tax
        lda dos_len
        sta st_slen,x
        lda dos_len+1
        sta st_slen+1,x
        clc
        rts
@bad:   sec
        rts

.segment "CODE"
s_time:
        sta @d+1
        stx @d+2
        ldx #18
@c:     lda st_clock,x
@d:     sta $FFFF,x
        dex
        bpl @c
        lda #19
        sta dos_cnt
        lda #0
        sta dos_cnt+1
        clc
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
