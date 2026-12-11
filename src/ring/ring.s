; =============================================================================
; src/ring/ring.s -- the post-session chain check, phase A (the "ring image")
;
; Not linked into any PRG. tools/integration/build_p384_ring.sh links this at
; $C000 behind the P-384 module's own bytes. See ring_iface.inc for the
; interface (inputs, outputs, the verify struct).
;
; Phase A walks the stashed leaf as strict DER and decides, in this order:
;   1. outer SEQUENCE length == entry length; exactly three elements
;      (tbsCertificate, signatureAlgorithm, signatureValue)          RR_OUTER/TOP
;   2. outer signatureAlgorithm TLV == tbs.signature TLV, byte for byte  RR_ALG
;   3. SHA-256 of the SPKI TLV (as the TBS structure delivers it, not as a
;      scanner would find it) == tp_got                                RR_BIND
;   4. issuer Name TLV compared exactly with each anchor's subject Name;
;      no match = NOT CHECKED. A match fixes the anchor type, and the
;      algorithm TLV must be that type's own                        RR_ALGTYPE
;   5. dates: expiry always (no usable clock: today = the build date), notBefore
;      only with a usable clock                                 RR_EXPIRED/NOTYET
;   6. hash of the tbs TLV (SHA-384, or SHA-256 for a P-256 anchor); the
;      signature parsed as two canonical INTEGERs into r and s     RR_SIG/INT
; Nothing past the SPKI inside the tbs is parsed: it is signed content.
;
; Zero page. Everything here runs after the TLS session is closed:
;   $0A-$0D  sha2_src / sha2_len. The resident SHA-256 keeps its slots here
;            (labels.txt), so one setting serves both hashes; asserted below.
;   $40      sha2_kptr (2 B): the compact SHA-384's own pointer. X25519
;            fe_wide ($40-$7F) is dead after the session; ML-KEM's $40-$4F
;            likewise.
;   $46-$73  this file's variables. Same region, same reason.
; The P-384 module's slots ($22-$3E) are not touched, and phase A never runs
; while the module does.
;
; Elements the walk remembers are "records": start and end address of a TLV,
; four bytes in zero page, handled by index (rdrec / reccmp / h256 / h384).
; Every helper that finds a fault jumps to `fail` itself, whatever the stack
; depth: the entry saved S and finish restores it.
; =============================================================================

.setcpu "6502"
.include "ring_iface.inc"
.include "ring_resident.inc"            ; generated: RES_SHA256_*, RES_SHA2_SRC/LEN
.include "ring_build.inc"               ; generated: BUILD_CC/YY/MM/DD

.importzp sha2_src, sha2_len
.import   sha384_init, sha384_update, sha384_final, sha384_digest
.export   ring_phase_a

.assert RES_SHA2_SRC = sha2_src, lderror, "ring: resident SHA-256 and ring SHA-384 disagree on sha2_src"
.assert RES_SHA2_LEN = sha2_len, lderror, "ring: resident SHA-256 and ring SHA-384 disagree on sha2_len"
.assert RING_IFACE >= $C400, error, "ring: interface block too low"

; ---- zero page -------------------------------------------------------------
zp_p     = $46          ; cursor
zp_lim   = $48          ; limit (exclusive)
zp_v     = $4A          ; rdtlv: value start
zp_e     = $4C          ; rdtlv: value end
zp_n     = $4E          ; length scratch
zp_a     = $50          ; pointer scratch
zp_b     = $52          ; pointer scratch
zp_tag   = $54
zp_x     = $55
zp_r     = $56          ; reason for the next fault
zp_sp    = $57          ; stack pointer at entry
zp_k     = $58          ; matched anchor type
zp_t     = $5B
zp_slot  = $5C
zp_ai    = $5D          ; anchor index
zp_anc   = $5E          ; anchor table cursor
rec_tbs  = $60          ; records: start lo/hi, end lo/hi
rec_alg2 = $64          ; the outer signatureAlgorithm TLV
rec_alg1 = $68          ; tbs.signature TLV
rec_iss  = $6C          ; issuer Name TLV
rec_tmp  = $70          ; SPKI, then a table entry under comparison

.macro setr n
        lda #n
        sta zp_r
.endmacro

; Conditional branch to `fail`, any distance.
.macro jne_fail
        beq *+5
        jmp fail
.endmacro
.macro jeq_fail
        bne *+5
        jmp fail
.endmacro
.macro jcs_fail
        bcc *+5
        jmp fail
.endmacro
.macro jcc_fail
        bcs *+5
        jmp fail
.endmacro
.macro jmi_fail
        bpl *+5
        jmp fail
.endmacro
.macro jpl_fail
        bmi *+5
        jmp fail
.endmacro

.segment "RING_CODE"

; ---------------------------------------------------------------------------
ring_phase_a:
        tsx
        stx zp_sp
        lda #0
        sta RING_CLOCKF
        sta RING_DIGLEN
        sta zp_ai
        lda #$FF
        sta RING_ANCHOR
        ldx #3
:       lda build_date,x
        sta RING_DT+12,x
        dex
        bpl :-
        ; --- the stash: 1..2,048 bytes ---
        lda RING_LEN
        ora RING_LEN+1
        bne @has
        setr RN_NOSTASH
        jmp nc
@has:   setr RR_LEN
        lda RING_LEN+1
        cmp #>2048
        bcc @lenok
        bne @lenbad
        lda RING_LEN
        beq @lenok
@lenbad:
        jmp fail
@lenok: lda #<RING_STASH
        sta zp_p
        lda #>RING_STASH
        sta zp_p+1
        jsr limcert
        ; --- 1. outer SEQUENCE, exactly three elements ---
        setr RR_OUTER
        ldx #$30
        jsr rdexp
        jsr chk_end                     ; outer length == entry length
        jsr setp_v
        setr RR_TOP
        lda #$30
        ldx #rec_tbs
        jsr rdrec                       ; tbsCertificate
        lda #$30
        ldx #rec_alg2
        jsr rdrec                       ; signatureAlgorithm
        ldx #$03
        jsr rdexp                       ; signatureValue
        jsr chk_end                     ; ...and nothing after it
        ; --- the tbs: version?, serial, signature ---
        lda rec_tbs
        sta zp_p
        lda rec_tbs+1
        sta zp_p+1
        ldx #$30
        jsr rdexp
        jsr setp_v
        lda rec_tbs+2
        sta zp_lim
        lda rec_tbs+3
        sta zp_lim+1                    ; the tbs is the whole world now
        setr RR_TBS
        ldy #0
        lda (zp_p),y
        cmp #$A0
        bne @nover
        ldx #$A0
        jsr rdnext                      ; [0] version
@nover: ldx #$02
        jsr rdnext                      ; serial
        lda #$30
        ldx #rec_alg1
        jsr rdrec                       ; tbs.signature
        ; --- 2. outer == inner, byte for byte ---
        setr RR_ALG
        ldx #rec_alg2
        ldy #rec_alg1
        jsr reccmpf
        setr RR_TBS
        lda #$30
        ldx #rec_iss
        jsr rdrec                       ; issuer
        ldx #$30
        jsr rdnext                      ; validity (read again after the anchor)
        ldx #$30
        jsr rdnext                      ; subject
        lda #$30
        ldx #rec_tmp
        jsr rdrec                       ; SubjectPublicKeyInfo
        ; --- 3. binding: SHA-256(SPKI TLV) == tp_got ---
        ldx #rec_tmp
        jsr h256
        setr RR_BIND
        ldx #31
:       lda RES_SHA256_DIGEST,x
        cmp RING_TP,x
        jne_fail
        dex
        bpl :-
        ; --- 4. issuer against the anchors ---
        lda #<anchors
        sta zp_anc
        lda #>anchors
        sta zp_anc+1
@next:  ldy #1
        lda (zp_anc),y
        beq @noanc
        dey
        jsr ldrec                       ; rec_tmp = this anchor's Name
        ldx #rec_iss
        ldy #rec_tmp
        jsr reccmp
        beq @found
        clc
        lda zp_anc
        adc #11
        sta zp_anc
        bcc :+
        inc zp_anc+1
:       inc zp_ai
        bne @next                       ; (never wraps: the table is tiny)
@noanc: setr RN_NOANCHOR
        jmp nc
@found: lda zp_ai
        sta RING_ANCHOR
        ldy #10
        lda (zp_anc),y
        sta zp_k
        sta RING_KIND
        tax
        lda keylen,x
        sta zp_t
        ldy #8
        lda (zp_anc),y
        sta zp_a
        iny
        lda (zp_anc),y
        sta zp_a+1
        ldy #0
:       lda (zp_a),y                    ; the anchor's key -> Qx||Qy
        sta RING_QX,y
        iny
        cpy zp_t
        bne :-
        ; the algorithm must be this anchor type's own (12 B TLV)
        setr RR_ALGTYPE
        ldy #4
        jsr ldrec
        ldx #rec_alg1
        ldy #rec_tmp
        jsr reccmpf
        ; --- 5. dates ---
        jsr dates
        ; --- 6. the digest of the tbs, then the signature ---
        ldx #rec_tbs
        lda zp_k
        bne @h256
        jsr h384
        lda #<sha384_digest
        sta zp_a
        lda #>sha384_digest
        sta zp_a+1
        lda #48
        bne @hcopy
@h256:  jsr h256
        lda #<RES_SHA256_DIGEST
        sta zp_a
        lda #>RES_SHA256_DIGEST
        sta zp_a+1
        lda #32
@hcopy: sta RING_DIGLEN
        tax
        ldy #0
:       lda (zp_a),y
        sta RING_H,y
        iny
        dex
        bne :-
        setr RR_SIG
        jsr limcert
        lda rec_alg2+2
        sta zp_p
        lda rec_alg2+3
        sta zp_p+1
        ldx #$03
        jsr rdexp                       ; signatureValue (read again)
        jsr setpl_v
        ldy #0
        lda (zp_p),y                    ; unused-bits byte
        jne_fail
        inc zp_p
        bne :+
        inc zp_p+1
:       ldx #$30
        jsr rdexp                       ; Ecdsa-Sig-Value
        jsr chk_end                     ; ...fills the BIT STRING exactly
        jsr setpl_v
        lda #<RING_R
        jsr getint
        lda #<RING_S
        jsr getint
        jsr chk_end                     ; ...and nothing after s
        lda #RV_CONTINUE
        sta zp_r                        ; no reason
        beq finish
; ---------------------------------------------------------------------------
fail:   lda #RV_FAIL
        bne finish
nc:     lda #RV_NOTCHECKED
finish: sta RING_VERDICT
        lda zp_r
        sta RING_REASON
        ldx zp_sp
        txs
        rts

; ---------------------------------------------------------------------------
; rdexp: X = expected tag. Fault or wrong tag = CHAIN FAIL (reason in zp_r).
rdexp:  stx zp_x
        jsr rdtlv
        bcs fail
        cmp zp_x
        bne fail
        rts

; chk_end: the last element read must end exactly at the limit.
chk_end:
        lda zp_e
        cmp zp_lim
        bne fail
        lda zp_e+1
        cmp zp_lim+1
        bne fail
        rts

reccmpf:
        jsr reccmp
        bne fail
        rts

; ldrec: rec_tmp = the four bytes at (zp_anc)+Y.
ldrec:  ldx #0
:       lda (zp_anc),y
        sta rec_tmp,x
        iny
        inx
        cpx #4
        bne :-
        rts

; limcert: lim = end of the stash (= end of the certificate once checked).
limcert:
        lda RING_LEN
        sta zp_lim
        lda RING_LEN+1
        clc
        adc #>RING_STASH
        sta zp_lim+1
        rts

; rdtlv: the TLV header at (zp_p). Strict: short form, or 81 nn (nn >= $80),
; or 82 hh ll (hh != 0); anything else is a fault. The value must lie inside
; [p, lim). Out: A = tag, zp_v = value start, zp_e = value end, C = 0.
;      Fault: C = 1.
rdtlv:  ldy #0
        lda (zp_p),y
        sta zp_tag
        iny
        lda (zp_p),y
        bmi @long
        sta zp_n
        lda #0
        sta zp_n+1
        ldx #2
        bne @hdr
@long:  cmp #$81
        beq @l81
        cmp #$82
        bne @bad                        ; 80 = indefinite, 83.. = too long
        iny
        lda (zp_p),y
        beq @bad                        ; 82 00 ll would fit in one byte
        sta zp_n+1
        iny
        lda (zp_p),y
        sta zp_n
        ldx #4
        bne @hdr
@l81:   iny
        lda (zp_p),y
        bpl @bad                        ; 81 nn with nn < $80 is non-minimal
        sta zp_n
        lda #0
        sta zp_n+1
        ldx #3
@hdr:   txa
        clc
        adc zp_p
        sta zp_v
        lda zp_p+1
        adc #0
        sta zp_v+1
        clc
        lda zp_v
        adc zp_n
        sta zp_e
        lda zp_v+1
        adc zp_n+1
        sta zp_e+1
        bcs @bad                        ; wrapped past $FFFF
        lda zp_lim
        cmp zp_e
        lda zp_lim+1
        sbc zp_e+1
        bcc @bad                        ; value end beyond the limit
        lda zp_tag
        clc
        rts
@bad:   sec
        rts

; rdnext: rdexp, then the cursor moves past the element.
rdnext: jsr rdexp
setp_e: lda zp_e
        sta zp_p
        lda zp_e+1
        sta zp_p+1
        rts

; setpl_v: the cursor = the value start AND the limit = the value end (the
; last TLV read becomes the whole world); setp_v alone moves only the cursor.
setpl_v: lda zp_e
        sta zp_lim
        lda zp_e+1
        sta zp_lim+1
setp_v: lda zp_v
        sta zp_p
        lda zp_v+1
        sta zp_p+1
        rts

; rdrec: A = tag, X = record. Reads the element at the cursor, stores its
; start and end in the record, moves the cursor past it. zp_v = value start.
rdrec:  ldy zp_p
        sty 0,x
        ldy zp_p+1
        sty 1,x
        stx zp_t
        tax
        jsr rdnext
        ldx zp_t
        lda zp_e
        sta 2,x
        lda zp_e+1
        sta 3,x
        rts

; reccmp: records X and Y: Z = 1 if the TLVs are the same length and bytes.
reccmp: lda 0,x
        sta zp_a
        lda 1,x
        sta zp_a+1
        lda 0,y
        sta zp_b
        lda 1,y
        sta zp_b+1
        sec
        lda 2,x
        sbc 0,x
        sta zp_n
        lda 3,x
        sbc 1,x
        sta zp_n+1
        sec
        lda 2,y
        sbc 0,y
        sta zp_t
        lda 3,y
        sbc 1,y
        cmp zp_n+1
        bne @ret
        lda zp_t
        cmp zp_n
        bne @ret
        ldy #0                          ; same length: compare zp_n bytes
@lp:    lda zp_n
        ora zp_n+1
        beq @ret                        ; Z = 1
        lda (zp_a),y
        cmp (zp_b),y
        bne @ret                        ; Z = 0
        iny
        bne :+
        inc zp_a+1
        inc zp_b+1
:       lda zp_n
        bne :+
        dec zp_n+1
:       dec zp_n
        jmp @lp
@ret:   rts

; hash record X: h256 = the resident SHA-256 -> RES_SHA256_DIGEST,
; h384 = the ring's own compact SHA-384 -> sha384_digest.
h256:   stx zp_t
        jsr RES_SHA256_INIT
        jsr hrec
        jsr RES_SHA256_UPDATE
        jmp RES_SHA256_FINAL
h384:   stx zp_t
        jsr sha384_init
        jsr hrec
        jsr sha384_update
        jmp sha384_final
hrec:   ldx zp_t
        lda 0,x
        sta sha2_src
        lda 1,x
        sta sha2_src+1
        sec
        lda 2,x
        sbc 0,x
        sta sha2_len
        lda 3,x
        sbc 1,x
        sta sha2_len+1
        rts

; ---------------------------------------------------------------------------
; getint: one canonical positive INTEGER at the cursor, <= 48 (P-384) / 32
; (P-256) bytes after at most one leading zero, written right-aligned into the
; 48-byte field whose low address byte is in A (high byte = >RING_R).
getint: sta zp_b
        lda #>RING_R
        sta zp_b+1
        setr RR_INT
        ldx #$02
        jsr rdexp
        jsr sub16_ve
        ora zp_n
        beq @f                        ; empty
        lda zp_n+1
        bne @f                        ; > 255 bytes
        ldy #0
        lda (zp_v),y
        bmi @f                        ; negative
        bne @nz
        lda zp_n
        cmp #1
        beq @f                        ; the value zero
        iny
        lda (zp_v),y
        bpl @f                        ; leading zero that was not needed
        inc zp_v
        bne :+
        inc zp_v+1
:       dec zp_n
@nz:    lda #48
        ldx zp_k
        beq :+
        lda #32
:       cmp zp_n
        bcc @f                        ; longer than the anchor's curve
        ldy #47
        lda #0
:       sta (zp_b),y
        dey
        bpl :-
        sec
        lda #48
        sbc zp_n
        clc
        adc zp_b
        sta zp_b
        lda zp_b+1
        adc #0                          ; (RING_S + 16 crosses a page)
        sta zp_b+1
        ldy #0
:       lda (zp_v),y
        sta (zp_b),y
        iny
        cpy zp_n
        bne :-
        jmp setp_e
@f:     jmp fail

sub16_ve:                               ; zp_n = e - v, A = high byte
        sec
        lda zp_e
        sbc zp_v
        sta zp_n
        lda zp_e+1
        sbc zp_v+1
        sta zp_n+1
        rts

; ---------------------------------------------------------------------------
; Dates. Records are 4 binary bytes (century, year, month, day) in RING_DT:
; +0 today, +4 notBefore, +8 notAfter, +12 build date. Day granularity, one
; day of slack either way (the clock is local time): expired iff today >
; next_day(notAfter); not yet valid iff next_day(today) < notBefore.
; No usable clock (none, a malformed reply, or one earlier than the build
; date): RING_CLOCKF = 1, "today" for the expiry test is the BUILD DATE (a
; certificate that expired before this image was made is still refused), and
; notBefore is not tested.
dates:  lda RING_CLKIN
        beq @nc
        jsr parse_clock
        bcs @nc                         ; malformed reply
        ldx #0
        ldy #12
        jsr cmp4
        bcs @go
@nc:    inc RING_CLOCKF                 ; (0 from ring_phase_a)
@go:    setr RR_DATE
        lda rec_iss+2
        sta zp_p
        lda rec_iss+3
        sta zp_p+1
        lda rec_tbs+2
        sta zp_lim
        lda rec_tbs+3
        sta zp_lim+1
        ldx #$30
        jsr rdexp                       ; Validity
        jsr setpl_v
        ldx #4
        jsr ptime
        ldx #8
        jsr ptime
        jsr chk_end                     ; exactly two Times
        ldx #8
        jsr nextday
        ldx #0
        lda RING_CLOCKF
        beq :+
        ldx #12                         ; no clock: the build date is today
:       ldy #8
        jsr cmp4
        bcc @ok1
        beq @ok1
        setr RR_EXPIRED
        jmp fail
@ok1:   lda RING_CLOCKF
        bne @ok2                        ; no clock: notBefore stays untested
        ldx #0
        jsr nextday
        ldy #4                          ; (nextday leaves X = 0)
        jsr cmp4
        bcs @ok2
        setr RR_NOTYET
        jmp fail
@ok2:   rts

; cmp4: big-endian compare of the records at RING_DT+X and RING_DT+Y.
; C = 1 if X-record >= Y-record, Z = 1 if equal.
cmp4:   lda #4
        sta zp_t
@lp:    lda RING_DT,x
        cmp RING_DT,y
        bne @ret
        inx
        iny
        dec zp_t
        bne @lp
@ret:   rts

; dim: A = days in the month of the record at X (leap rule by century/year).
dim:    ldy RING_DT+2,x
        lda dimtab-1,y
        cpy #2
        bne @r
        lda RING_DT+1,x
        and #3
        bne @feb
        lda RING_DT+1,x
        bne @leap                       ; ..04..96: leap unless a century year
        lda RING_DT+0,x
        and #3
        bne @feb                        ; 1900, 2100: not leap; 2000, 2400: leap
@leap:  lda #29
        rts
@feb:   lda #28
@r:     rts

; valid: C = 1 if the record at X has an impossible month/day.
valid:  lda RING_DT+2,x
        beq @bad
        cmp #13
        bcs @bad
        lda RING_DT+3,x
        beq @bad
        jsr dim
        cmp RING_DT+3,x
        bcc @bad
        clc
        rts
@bad:   sec
        rts

; nextday: advance the record at X by one day.
nextday:
        inc RING_DT+3,x
        jsr dim
        cmp RING_DT+3,x
        bcs @done
        lda #1
        sta RING_DT+3,x
        inc RING_DT+2,x
        lda RING_DT+2,x
        cmp #13
        bcc @done
        lda #1
        sta RING_DT+2,x
        inc RING_DT+1,x
        lda RING_DT+1,x
        cmp #100
        bcc @done
        lda #0
        sta RING_DT+1,x
        inc RING_DT+0,x
@done:  rts

; d2: two ASCII digits at (zp_v),y -> A (binary), y += 2. Digits are
; checked by the callers.
d2:     lda (zp_v),y
        iny
        sec
        sbc #'0'
        sta zp_t
        asl
        asl
        adc zp_t
        asl
        adc (zp_v),y
        iny
        sec
        sbc #'0'
        rts

; parse_clock: RING_CLOCK -> record 0. C = 1 if malformed.
parse_clock:
        ldy #18
@pc:    lda RING_CLOCK,y
        ldx clkpat,y
        beq @dig
        stx zp_t
        cmp zp_t
        bne @bad
        beq @nx
@dig:   sec
        sbc #'0'
        cmp #10
        bcs @bad
@nx:    dey
        bpl @pc
        lda #<RING_CLOCK
        sta zp_v
        lda #>RING_CLOCK
        sta zp_v+1
        ldx #0
        ldy #0
        jsr d2
        sta RING_DT+0
        jsr d2
        sta RING_DT+1
        iny
        jsr d2
        sta RING_DT+2
        iny
        jsr d2
        sta RING_DT+3
        jmp valid                       ; X = 0
@bad:   sec
        rts

; ptime: one Time (UTCTime 13 B / GeneralizedTime 15 B, ...Z) at the cursor
; -> the record at X; the cursor moves past it.
ptime:  stx zp_slot
        jsr rdtlv
        bcs @bad
        ldx #13
        cmp #$17
        beq @len
        ldx #15
        cmp #$18
        bne @bad
@len:   stx zp_x
        jsr sub16_ve
        lda zp_n+1
        bne @bad
        lda zp_n
        cmp zp_x
        bne @bad
        ldy zp_x
        dey
        lda (zp_v),y
        cmp #'Z'
        bne @bad
@dl:    dey
        bmi @conv
        lda (zp_v),y
        sec
        sbc #'0'
        cmp #10
        bcc @dl
@bad:   jmp fail
@conv:  ldx zp_slot
        ldy #0
        lda zp_x
        cmp #15
        beq @gen
        jsr d2                          ; UTCTime: YY, pivot 50
        sta RING_DT+1,x
        cmp #50
        lda #20
        bcc :+
        lda #19
:       sta RING_DT+0,x
        bne @md                         ; (always)
@gen:   jsr d2
        sta RING_DT+0,x
        jsr d2
        sta RING_DT+1,x
@md:    jsr d2
        sta RING_DT+2,x
        jsr d2
        sta RING_DT+3,x
        jsr valid
        bcs @bad
        jmp setp_e

; ---------------------------------------------------------------------------
.segment "RING_RODATA"

clkpat: .byte 0,0,0,0,'/',0,0,'/',0,0,' ',0,0,':',0,0,':',0,0
dimtab: .byte 31,28,31,30,31,30,31,31,30,31,30,31
keylen: .byte 96, 64                    ; by anchor type
; ecdsa-with-SHA384, ecdsa-with-SHA256: the only algorithm TLVs accepted
alg384: .byte $30,$0A,$06,$08,$2A,$86,$48,$CE,$3D,$04,$03,$03
alg256: .byte $30,$0A,$06,$08,$2A,$86,$48,$CE,$3D,$04,$03,$02
build_date: .byte BUILD_CC, BUILD_YY, BUILD_MM, BUILD_DD

anchors:
.include "ring_anchors.inc"
