; tls_handshake.s — TLS 1.3 handshake messages
; Converted from ACME to ca65 in Phase 3 Batch C.
;
; Builds ClientHello, parses ServerHello and EncryptedExtensions.

.include "constants.inc"


; --- Externals (data.asm BSS / scratch) ---
.import tls_rec_buf
.import tls_rec_len
.import tls_client_random
.import tls_ecdhe_pubkey
.import tls_server_random
.import tls_server_pubkey

; --- Exports ---
.export tls_build_client_hello
.ifndef PQ_HYBRID
.export tls_parse_server_hello
.endif
.export tls_parse_encrypted_extensions
.export tls_hostname
.export tls_hostname_len
.ifdef CH_SECTIONED
.export tls_ch_ks_ptr
.export tls_ch_ks_len
.export tls_ch_split
.endif
.export tls_sh_err
.export tls_sh_chk_hrr

; x25519 named group is defined in constants.inc; no local equate needed.

.segment "CODE"

; =============================================================================
; tls_build_client_hello - construct ClientHello message (sectioned, #P3)
;
; Input:  tls_client_random (32 bytes) already filled
;         tls_ecdhe_pubkey (32 bytes) already computed (x25519)
;         tls_hostname / tls_hostname_len set (for SNI)
;         tls_ch_ks_ptr / tls_ch_ks_len: OPTIONAL bulk key-share section
;           (16-bit length; 0 = none = the classic X25519-only ClientHello,
;           byte-identical to the pre-sectioned builder).
; Output: tls_rec_buf = the STAGED bytes of the handshake message;
;         tls_rec_len = number of staged bytes (16-bit).
;         With tls_ch_ks_len = 0 the staged bytes ARE the whole message.
;         With tls_ch_ks_len = B != 0 the message on the wire is
;             tls_rec_buf[0 .. tls_ch_split)   head, through the 11EC entry
;                                              header (group, 16-bit length)
;             B bytes at (tls_ch_ks_ptr)       bulk (the ML-KEM ek)
;             tls_rec_buf[tls_ch_split .. tls_rec_len)  tail: the x25519
;                                              share that completes the 11EC
;                                              entry, the 001D entry, SNI, MFL
;         i.e. wire length = tls_rec_len + B, and every length field in the
;         message (extensions_length, handshake length, key_share ext, list
;         and 11EC entry) already carries B. The staging buffer never holds
;         more than ~230 B, so the 8-bit Y cursor is safe for the STAGED
;         bytes; only the lengths are 16-bit.
; Clobbers: A, X, Y, zp_tmp1, zp_count
; =============================================================================
tls_build_client_hello:
        ldy #0
        ldx #CHT_HEAD                   ; 01 00 00 00 03 03
        jsr ch_put
        ldx #0
@copy_random:
        lda tls_client_random,x
        sta tls_rec_buf,y
        iny
        inx
        cpx #32
        bne @copy_random                ; Y=38

        ; sid_len 0, cipher_suites (1303), compression (null),
        ; extensions_length placeholder [45-46], supported_versions
        ldx #CHT_MID
        jsr ch_put                      ; Y=54

        ; --- supported_groups (0x000A) ---
        ldx #CHT_GROUPS
.ifdef CH_SECTIONED
        lda tls_ch_ks_len
        ora tls_ch_ks_len+1
        beq :+
        ldx #CHT_GROUPS_H               ; 11EC, 001D
:
.endif
        jsr ch_put

        ; --- signature_algorithms (one scheme, 0x0403) ---
        ldx #CHT_SIGALGS
        jsr ch_put

        ; --- key_share (0x0033) ---
.ifdef CH_SECTIONED
        lda tls_ch_ks_len
        ora tls_ch_ks_len+1
        bne @ks_hybrid
.endif
        ldx #CHT_KS
        jsr ch_put                      ; 00 33 00 26 00 24 00 1d 00 20
.ifdef CH_SECTIONED
        jmp @ks_pub
@ks_hybrid:
        ldx #CHT_KS_H                   ; 00 33
        jsr ch_put
        lda #74                         ; ext data  = B + 2 + 4 + 32 + 4 + 32
        jsr ch_put_sum
        lda #72                         ; list      = B + 4 + 32 + 4 + 32
        jsr ch_put_sum
        ldx #CHT_GRP11EC                ; 11 ec
        jsr ch_put
        lda #32                         ; entry     = B + 32
        jsr ch_put_sum
        sty tls_ch_split                ; bulk goes here
@ks_pub:
.endif
        jsr ch_put_pub                  ; x25519 share (completes 11EC entry)
.ifdef CH_SECTIONED
        lda tls_ch_ks_len
        ora tls_ch_ks_len+1
        beq @sni
        ldx #CHT_ENT1D                  ; 00 1d 00 20
        jsr ch_put
        jsr ch_put_pub
.endif

@sni:
        ; --- server_name / SNI (0x0000), only if tls_hostname_len > 0 ---
        ldx tls_hostname_len
        beq @skip_sni
        stx zp_tmp1
        ldx #CHT_SNI0                   ; 00 00 00
        jsr ch_put
        lda zp_tmp1
        clc
        adc #5                          ; ext data length
        jsr ch_put_a
        lda #0
        jsr ch_put_a
        lda zp_tmp1
        clc
        adc #3                          ; server name list length
        jsr ch_put_a
        ldx #CHT_SNI1                   ; 00 (host_name) 00 (len hi)
        jsr ch_put
        lda zp_tmp1
        jsr ch_put_a
        ldx #0
@copy_hostname:
        lda tls_hostname,x
        sta tls_rec_buf,y
        iny
        inx
        cpx zp_tmp1
        bne @copy_hostname
@skip_sni:
        ldx #CHT_MFL                    ; max_fragment_length = 512
        jsr ch_put

        ; =================================================================
        ; Fill in length fields. Y = staged bytes; B = tls_ch_ks_len.
        ; =================================================================
.ifdef CH_SECTIONED
        ; extensions_length at [45-46] = (Y - 47) + B
        tya
        sec
        sbc #47
        clc
        adc tls_ch_ks_len
        sta tls_rec_buf+46
        lda tls_ch_ks_len+1
        adc #0
        sta tls_rec_buf+45

        ; handshake length at [1-3] = (Y - 4) + B (24-bit big-endian)
        tya
        sec
        sbc #4
        clc
        adc tls_ch_ks_len
        sta tls_rec_buf+3
        lda tls_ch_ks_len+1
        adc #0
        sta tls_rec_buf+2
        lda #0
        adc #0
        sta tls_rec_buf+1
.else
        ; no bulk section: the whole message is < 256 B; the high bytes
        ; [45], [1], [2] are already 0 from the templates
        tya
        sec
        sbc #47
        sta tls_rec_buf+46              ; extensions_length
        tya
        sec
        sbc #4
        sta tls_rec_buf+3               ; handshake length
.endif

        ; tls_rec_len = Y (staged bytes, 16-bit)
        sty tls_rec_len
        lda #0
        sta tls_rec_len+1
        rts

; ch_put - append template at ch_tmpl+X (length-prefixed) at tls_rec_buf+Y.
; Out: Y advanced. Clobbers A, X, zp_count (NOT zp_tmp1: SNI keeps its
; hostname length there).
ch_put:
        lda ch_tmpl,x
        sta zp_count
:       inx
        lda ch_tmpl,x
        sta tls_rec_buf,y
        iny
        dec zp_count
        bne :-
        rts

; ch_put_a - append A at tls_rec_buf+Y.
ch_put_a:
        sta tls_rec_buf,y
        iny
        rts

.ifdef CH_SECTIONED
; ch_put_sum - append the big-endian 16-bit value (tls_ch_ks_len + A).
ch_put_sum:
        clc
        adc tls_ch_ks_len
        pha
        lda tls_ch_ks_len+1
        adc #0
        jsr ch_put_a
        pla
        jmp ch_put_a
.endif

; ch_put_pub - append the 32-byte x25519 public key.
ch_put_pub:
        ldx #0
:       lda tls_ecdhe_pubkey,x
        sta tls_rec_buf,y
        iny
        inx
        cpx #32
        bne :-
        rts



; PQ_HYBRID: the single-record parser below is replaced by the streaming
; reader in src/crypto/pq_hybrid.s (a hybrid ServerHello is ~1.2 KB and
; arrives in several records), so it is assembled out there: the LOADER bytes
; go to the glue that calls the reader.
.ifndef PQ_HYBRID
; =============================================================================
; tls_parse_server_hello - parse ServerHello message
;
; Input:  tls_rec_buf = the whole plaintext handshake record
;         tls_rec_len = its length
; Output: C=0 success, C=1 refused, tls_sh_err = SH_ERR_*
;         tls_server_random (32 bytes) filled
;         tls_server_pubkey (32 bytes) filled from key_share
; Clobbers: A, X, Y, zp_tmp1
;
; NO EXTENSION WALK, on purpose. We send an empty session id, one suite and
; one x25519 share, so a conformant ServerHello message (RFC 8446 4.1.3, 4.2)
; has one shape: SH_CLASSIC_LEN bytes holding exactly supported_versions and
; key_share in either order. We also require it to fill ONE record; RFC 8446
; 5.1 allows a split, which is refused (SH_ERR_HDR). Everything is compared at
; a fixed offset, so no peer-supplied length steers the cursor and there is no
; loop it can prolong (the walk this replaced could be made to spin forever).
; =============================================================================
SH_EXTS         = 44                    ; record offset of the extensions
SH_SV_LEN       = 6                     ; supported_versions, whole
SH_KS_HDR       = 8                     ; key_share up to the public key
SH_EXTS_LEN     = SH_SV_LEN + SH_KS_HDR + 32
SH_CLASSIC_LEN  = SH_EXTS + SH_EXTS_LEN ; 90: header + body

sh_fail:                                ; X = SH_ERR_*
        stx tls_sh_err
sh_ret:                                 ; entered with C=1
        sec
        rts

tls_parse_server_hello:
        lda #0
        sta tls_sh_err                  ; no stale code from an earlier parse

        ldx #SH_ERR_HDR
        lda tls_rec_buf
        cmp #TLS_HS_SERVER_HELLO
        bne sh_fail

        ; server_random [6-37]. Before the length check: a HelloRetryRequest
        ; has its own length and must be reported as one. A short record
        ; only copies stale buffer bytes here.
        ldy #31
@copy_server_random:
        lda tls_rec_buf+6,y
        sta tls_server_random,y
        dey
        bpl @copy_server_random

        ; HelloRetryRequest is a ServerHello whose random is a fixed magic
        ; (RFC 8446 4.1.3). We never send a second ClientHello, so it is a
        ; clean refusal (tls_sh_err = SH_ERR_HRR), not a misparse.
        jsr tls_sh_chk_hrr              ; clobbers A, X
        bcs sh_ret

        ; record length, and the handshake length that fills it
        ldx #SH_ERR_HDR
        lda tls_rec_len
        eor #SH_CLASSIC_LEN
        ora tls_rec_len+1
        ora tls_rec_buf+1
        ora tls_rec_buf+2
        bne sh_fail
        lda tls_rec_buf+3
        cmp #SH_CLASSIC_LEN-4
        bne sh_fail

        ; legacy_version 0303, empty session id echo, suite 1303, no compression
        ldx #SH_ERR_FIXED
        lda tls_rec_buf+4
        cmp #$03
        bne sh_fail
        eor tls_rec_buf+5
        ora tls_rec_buf+38
        ora tls_rec_buf+41
        bne sh_fail
        lda tls_rec_buf+39
        cmp #$13
        bne sh_fail
        lda tls_rec_buf+40
        cmp #$03
        bne sh_fail

        ldx #SH_ERR_EXTLEN
        lda tls_rec_buf+42
        bne sh_fail
        lda tls_rec_buf+43
        cmp #SH_EXTS_LEN
        bne sh_fail

        ; Order: Y = offset of supported_versions, zp_tmp1 = of key_share.
        ldy #0
        ldx #SH_SV_LEN
        lda tls_rec_buf+SH_EXTS+1       ; first extension type, low byte
        cmp #$33
        bne @ordered
        ldy #SH_KS_HDR+32
        ldx #0
@ordered:
        stx zp_tmp1

        ; match both extensions against sh_pat (X runs through it)
        ldx #0
@match:
        lda tls_rec_buf+SH_EXTS,y
        cmp sh_pat,x
        bne @mismatch
        iny
        inx
        cpx #SH_SV_LEN
        bne :+
        ldy zp_tmp1
:       cpx #SH_SV_LEN+SH_KS_HDR
        bne @match

        ldx #0                          ; Y is at the public key
@copy_server_key:
        lda tls_rec_buf+SH_EXTS,y
        sta tls_server_pubkey,x
        iny
        inx
        cpx #32
        bne @copy_server_key
        clc
        rts

@mismatch:
        txa                             ; one code per byte pair of sh_pat
        lsr
        tax
        lda sh_pat_err,x
        sta tls_sh_err
        sec
        rts

sh_pat:
        .byte $00,$2b, $00,$02, $03,$04                 ; supported_versions
        .byte $00,$33, $00,$24, $00,$1d, $00,$20        ; key_share, x25519
sh_pat_err:
        .byte SH_ERR_EXT, SH_ERR_EXTLEN, SH_ERR_VERSION
        .byte SH_ERR_EXT, SH_ERR_KSLEN, SH_ERR_GROUP, SH_ERR_KSLEN


.endif ; !PQ_HYBRID

; =============================================================================
; tls_sh_chk_hrr - is tls_server_random the HelloRetryRequest magic?
; Out: C=1 and tls_sh_err = SH_ERR_HRR if so, else C=0 (tls_sh_err is
; cleared by tls_parse_server_hello on entry). Preserves Y. Clobbers A, X.
; ip65: CODE (LOADER has room, the CRYPTO_OVERLAY pool does not); UCI:
; TLS_CODE (uci-comb-demo-store's LOADER would be left with 5 B).
; =============================================================================
.ifdef TLS_STREAM_DEFRAME
.segment "TLS_CODE"
.endif
tls_sh_chk_hrr:
        ldx #31
:       lda tls_server_random,x
        cmp hrr_magic,x
        bne @not_hrr
        dex
        bpl :-
        lda #SH_ERR_HRR
        sta tls_sh_err
        sec
        rts
@not_hrr:
        clc
        rts
.segment "CODE"

; =============================================================================
; tls_parse_encrypted_extensions - parse EncryptedExtensions
;
; Input:  tls_rec_buf contains decrypted handshake message
; Output: C=0 success (MVP: accept any), C=1 wrong type
; =============================================================================
tls_parse_encrypted_extensions:
        ; Verify handshake type byte
        lda tls_rec_buf
        cmp #TLS_HS_ENCRYPTED_EXT
        bne @ee_error
        clc
        rts
@ee_error:
        sec
        rts


; =============================================================================
; Module BSS.
; =============================================================================
.segment "BSS"

; Optional bulk key-share section for the ClientHello (see
; tls_build_client_hello). BSS is zeroed at boot, so the default is
; "none" = X25519-only. tls_send_client_hello clears the length after one
; use: a caller that wants a hybrid hello sets ptr/len before EACH connect.
.ifdef CH_SECTIONED
tls_ch_ks_ptr: .res 2
tls_ch_ks_len: .res 2
tls_ch_split:  .res 1                   ; staged offset where the bulk goes
.endif
tls_sh_err:    .res 1                   ; SH_ERR_* of the last SH parse (0 = none)


; =============================================================================
; Inline data: hostname for SNI extension
; =============================================================================
.segment "BSS"

tls_hostname:      .res 64
tls_hostname_len:  .res 1


; =============================================================================
; ClientHello templates: length-prefixed byte runs, copied by ch_put. RODATA
; keeps LOADER small (a table + one copy loop is far cheaper than the
; LDA/STA/INY triple per byte the builder used to spend).
; signature_algorithms offers ONE scheme, ecdsa_secp256r1_sha256 (0x0403):
; only P-256 is verified (P-384 is retired) and tls_handle_cert_verify
; refuses any other. Every length field is derived from the staged byte
; count, so the tables need no companion edit.
; =============================================================================
; The tables ride CODE (LOADER) on every backend: the crypto pools are the
; scarcer ones (ip65's CRYPTO_OVERLAY+RESIDENT are one tight pool,
; uci-comb-demo-store has little CRYPTO_HOT). Margins: tools/measure_margins.py.
.segment "CODE"

; SHA-256("HelloRetryRequest"), RFC 8446 4.1.3
hrr_magic:
        .byte $cf, $21, $ad, $74, $e5, $9a, $61, $11, $be, $1d, $8c, $02, $1e, $65, $b8, $91
        .byte $c2, $a2, $11, $16, $7a, $bb, $8c, $5e, $07, $9e, $09, $e2, $c8, $a8, $33, $9c

ch_tmpl:
CHT_HEAD     = * - ch_tmpl
        .byte 6, $01, $00, $00, $00, $03, $03   ; type, len24 (patched), legacy_version
CHT_MID      = * - ch_tmpl
        .byte 16
        .byte $00                               ; session_id_length
        .byte $00, $02, $13, $03                ; cipher_suites: CHACHA20_POLY1305
        .byte $01, $00                          ; compression: null
        .byte $00, $00                          ; extensions_length (patched)
        .byte $00, $2b, $00, $03, $02, $03, $04 ; supported_versions: TLS 1.3
CHT_GROUPS   = * - ch_tmpl
        .byte 8, $00, $0a, $00, $04, $00, $02, $00, $1d
.ifdef CH_SECTIONED
CHT_GROUPS_H = * - ch_tmpl
        .byte 10, $00, $0a, $00, $06, $00, $04, $11, $ec, $00, $1d
.endif
CHT_SIGALGS  = * - ch_tmpl
        .byte 8, $00, $0d, $00, $04, $00, $02, $04, $03
CHT_KS       = * - ch_tmpl
        .byte 10, $00, $33, $00, $26, $00, $24, $00, $1d, $00, $20
.ifdef CH_SECTIONED
CHT_KS_H     = * - ch_tmpl
        .byte 2, $00, $33
CHT_GRP11EC  = * - ch_tmpl
        .byte 2, $11, $ec
CHT_ENT1D    = * - ch_tmpl
        .byte 4, $00, $1d, $00, $20
.endif
CHT_SNI0     = * - ch_tmpl
        .byte 3, $00, $00, $00
CHT_SNI1     = * - ch_tmpl
        .byte 2, $00, $00
CHT_MFL      = * - ch_tmpl
        .byte 5, $00, $01, $00, $01, $01        ; max_fragment_length = 512
