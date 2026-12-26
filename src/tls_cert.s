; tls_cert.s — TLS 1.3 certificate chain validation
; Converted from ACME to ca65 in Phase 3 Batch C.
;
; Processes the server's Certificate message (extracts leaf cert and
; public key) and CertificateVerify message (verifies the server's
; signature over the transcript hash).
;
; External dependencies:
;   libs/sha2:      sha256_init/compress/update/final,
;                   sha256_digest, sha256_block
;   ecdsa_verify.s: ecdsa_verify, ecdsa_parse_der_sig, ecdsa_curve_id,
;                   ecdsa_hash, ecdsa_hash_len, ecdsa_sig_r, ecdsa_sig_s,
;                   ecdsa_sig_len, ecdsa_pubkey_x, ecdsa_pubkey_y
;   tls_transcript.s: tls_transcript (32-byte current hash)
;   data.asm:       tls_rec_buf, tls_rec_len
;                   (formerly tls_hs_buf/tls_hs_len — the staging buffer
;                    was removed.  Handshake records are parsed directly
;                    out of tls_rec_buf to avoid the 8-bit copy loop that
;                    truncated records >=256 B like the 352 B Certificate.)
;   constants.inc:  TLS_HS_CERTIFICATE, TLS_HS_CERT_VERIFY,
;                   zp_ptr, zp_count, zp_tmp1, zp_tmp2, tls_hs_ptr
;
; ZP usage: zp_ptr ($FB-$FC), zp_count ($FE), zp_tmp1 ($02), zp_tmp2 ($03),
;           tls_hs_ptr ($3E-$3F) — base pointer to the current handshake
;           message.  Both handlers reset it to tls_rec_buf at entry via
;           tls_hs_ptr_reset (W1: the streaming deframer will set it to
;           an arbitrary base instead and the resets become conditional).

        .include "constants.inc"

        .export tls_handle_certificate
        .export x509_extract_pubkey
        .export tls_handle_cert_verify
        .export tls_hs_ptr_reset
.ifdef X509_VERIFY_NAME
        ; #135: x509_name.s walks the same leaf both entry paths stage here,
        ; rather than assuming cert_buf — the non-streaming path points this
        ; into tls_rec_buf instead.
        .export cert_data_ptr
.endif
.ifdef P384_CHAIN
        .export cert_data_len_lo, cert_data_len_hi
.endif

.if .defined(HTTPS_PIN_SPKI) .or .defined(TRUST_STORE) ; #155: the pin / trust hook
.import cert_pin_check
.endif
        .ifdef X509_VERIFY_NAME
.import x509_verify_hostname
.endif
.import tls_rec_buf
        .import tls_rec_len
        .import tls_transcript
        .import sha256_init
        .import sha256_compress, sha256_update
        .import sha256_final
        .import sha256_block
        .import sha256_digest
        .importzp sha2_src, sha2_len
        .import ecdsa_verify
        .import ecdsa_parse_der_sig
        .import ecdsa_curve_id
        .import ecdsa_hash
        .import ecdsa_hash_len
        .import ecdsa_sig_r
        .import ecdsa_sig_s
        .import ecdsa_sig_len
        .import ecdsa_pubkey_x
        .import ecdsa_pubkey_y

        ; Debug progress byte repurposed from tls_record_io.s's existing label.
        ; Used by tls_handle_cert_verify to mark which stage we reached so a
        ; post-mortem DMA read of tls_recv_sub_progress reveals where a
        ; failure happened.
        .import tls_recv_sub_progress

; =============================================================================
; tls_hs_ptr_reset - point tls_hs_ptr at tls_rec_buf
;
; The pre-deframer contract: every handshake message starts at
; tls_rec_buf[0].  Handlers call this at entry ONLY on a non-streaming
; build (.ifndef TLS_STREAM_DEFRAME); under BACKEND=uci the deframer owns
; tls_hs_ptr and the resets are compiled out.  A direct caller that drives
; a handler over DMA with no dispatcher in the loop must therefore call
; this itself rather than assume the handler did — see issue #161, and
; tools/test_finished_verify.py's carry stub, which jsr's here first.
; Lives in CRYPTO_CODE, not TLS_CODE: the NET_CODE region that hosts
; TLS_CODE under UCI is treated as full (#149 overflowed it).
; Clobbers: A
; =============================================================================
        .segment "CRYPTO_CODE"
tls_hs_ptr_reset:
        lda #<tls_rec_buf
        sta tls_hs_ptr
        lda #>tls_rec_buf
        sta tls_hs_ptr+1
        rts

.ifdef TLS_STREAM_DEFRAME
; =============================================================================
; tls_cert_stream_finish - finalize the W2 streaming Certificate path
;
; The deframer (tls_deframe.s) has copied the complete leaf certificate
; into cert_buf. Run the same public-key extraction the in-place
; tls_handle_certificate path uses, against the staged copy.
;
; Input:  A/X = leaf certificate length (lo/hi); leaf DER in cert_buf
; Output: C=0 pubkey extracted to ecdsa_pubkey_x/y (+ curve id set),
;         C=1 extraction failed (no EC pubkey / unsupported curve)
;         cert_buf_len = leaf length
; =============================================================================
        .import cert_buf
        .import cert_buf_len

        .export tls_cert_stream_finish

        .segment "TLS_DEFRAME_CODE"
tls_cert_stream_finish:
        sta cert_data_len_lo
        sta cert_buf_len
        stx cert_data_len_hi
        stx cert_buf_len+1
        lda #<cert_buf
        sta cert_data_ptr
        lda #>cert_buf
        sta cert_data_ptr+1
        jmp x509_extract_pubkey         ; carry propagates as our result
.endif

        .segment "TLS_CODE"

; =============================================================================
; tls_handle_certificate - Process TLS 1.3 Certificate message
;
; Input: (tls_hs_ptr) points at the Certificate handshake message
;        (reset to tls_rec_buf at entry — see tls_hs_ptr_reset)
;        tls_rec_len = message length
; Output: C=0 success (leaf cert pubkey extracted to ecdsa_pubkey_x/y)
;         C=1 error (bad format, unsupported key type)
; =============================================================================
tls_handle_certificate:
.ifndef TLS_STREAM_DEFRAME
        ; Non-streaming build: every message starts at tls_rec_buf.
        ; Under TLS_STREAM_DEFRAME the deframer sets tls_hs_ptr before
        ; dispatch (in-place offset or carry buffer) — do not reset it.
        jsr tls_hs_ptr_reset
.endif
        ldy #0

        ; --- Verify handshake type = 11 (Certificate) ---
        lda (tls_hs_ptr),y
        cmp #TLS_HS_CERTIFICATE
        beq @cert_type_ok
@cert_error:                        ; shared refusal: C=1 (kept up here so
        sec                         ; every branch below reaches it)
        rts
@cert_type_ok:
        iny                         ; Y=1

        ; --- 24-bit handshake length [1-3]: high byte must be 0; [2-3] are
        ; bound to certificate_list's length below ---
        lda (tls_hs_ptr),y
        bne @cert_error
        iny                         ; Y=2
        iny                         ; Y=3
        iny                         ; Y=4

        ; --- certificate_request_context length [4] ---
        ; For server Certificate, this is always 0
        lda (tls_hs_ptr),y
        bne @cert_error             ; non-zero context length = unexpected
        iny                         ; Y=5

        ; --- certificate_list length [5-7] (24-bit, skip high byte) ---
        ; High byte must be 0 (certs < 64K)
        lda (tls_hs_ptr),y
        bne @cert_error             ; cert list > 65535 bytes
        iny                         ; Y=6
        lda (tls_hs_ptr),y           ; cert_list_len high byte (of 16-bit)
        sta cert_list_len_hi
        iny                         ; Y=7
        lda (tls_hs_ptr),y           ; cert_list_len low byte
        sta cert_list_len_lo

        ; The message is exactly ctx_len(1)=0 + list_len(3) + list: msg_len
        ; == list_len + 4 (RFC 8446 4.4.2). Both lengths are the server's, so
        ; this ties list_len to what the message really holds; with the entry
        ; bound below the entry header and cert stay inside the message.
        ldy #3
        clc
        lda cert_list_len_lo
        adc #4
        tax                         ; X = low of list_len + 4
        lda cert_list_len_hi
        adc #0
        bcs @cert_error             ; list_len + 4 > $FFFF
        dey                         ; Y=2
        cmp (tls_hs_ptr),y          ; msg_len high
        bne @cert_error
        iny                         ; Y=3
        txa
        cmp (tls_hs_ptr),y          ; msg_len low
        bne @cert_error
.ifndef TLS_STREAM_DEFRAME
        ; ip65: tls_hs_ptr = tls_rec_buf and the record layer never checks
        ; the message length, so the message (msg_len + 4 = list_len + 8)
        ; must fit in the decrypted record. (UCI: the deframer dispatches
        ; here only for a message wholly inside the record.)
        lda tls_rec_len
        sec
        sbc cert_list_len_lo
        tax
        lda tls_rec_len+1
        sbc cert_list_len_hi
        bcc @cert_error
        bne @rec_fits
        cpx #8
        bcc @cert_error
@rec_fits:
.endif
        ldy #8                      ; Y=8

        ; --- First CertificateEntry ---
        ; cert_data length [8-10] (24-bit)
        lda (tls_hs_ptr),y           ; high byte (must be 0)
        bne @cert_error
        iny                         ; Y=9
        lda (tls_hs_ptr),y
        sta cert_data_len_hi
        iny                         ; Y=10
        lda (tls_hs_ptr),y
        sta cert_data_len_lo
        iny                         ; Y=11

        ; certificate_list must be non-empty (RFC 8446 4.4.2) and hold this
        ; entry: list_len >= 3 + data_len + 2. Same refusal as the streamed
        ; route (df_cs_entry==0): a list that is empty or too short would
        ; otherwise read the entry from bytes past the message.
        lda cert_list_len_lo
        sec
        sbc cert_data_len_lo
        tax
        lda cert_list_len_hi
        sbc cert_data_len_hi
        bcc @cert_error
        bne @list_fits
        cpx #5
        bcc @cert_error
@list_fits:

        ; cert_data starts at (tls_hs_ptr) + Y
        ; Store pointer to cert data
        tya
        clc
        adc tls_hs_ptr
        sta cert_data_ptr
        lda #0
        adc tls_hs_ptr+1
        sta cert_data_ptr+1

        ; Parse X.509 certificate to extract the ECDSA public key. Its carry
        ; is this handler's result (C=0 key found). Only the leaf matters;
        ; the extensions after it are not read.
        jmp x509_extract_pubkey

; =============================================================================
; x509_extract_pubkey - Extract ECDSA public key from DER certificate
;
; Input: cert_data_ptr = pointer to DER certificate
;        cert_data_len_hi/lo = certificate length
; Output: ecdsa_pubkey_x/y filled (32 bytes each: P-256 only)
;         C=0 success, C=1 not found / unsupported
; =============================================================================
x509_extract_pubkey:
        ; Set up pointer to scan through cert data
        lda cert_data_ptr
        sta zp_ptr
        lda cert_data_ptr+1
        sta zp_ptr+1

        ; Compute end address = cert_data_ptr + cert_data_len
        lda cert_data_ptr
        clc
        adc cert_data_len_lo
        sta cert_end_lo
        lda cert_data_ptr+1
        adc cert_data_len_hi
        sta cert_end_hi

        ; Scan for ecPublicKey OID: 06 07 2A 86 48 CE 3D 02 01
@scan_loop:
        ; Check if we've reached the end
        lda zp_ptr+1
        cmp cert_end_hi
        bcc @scan_continue
        beq :+
        jmp @scan_not_found
:
        lda zp_ptr
        cmp cert_end_lo
        bcc :+
        jmp @scan_not_found
:

@scan_continue:
        ldy #0
        lda (zp_ptr),y
        cmp #$06                    ; ASN.1 OID tag
        beq :+
        jmp @scan_next
:

        ; Check if this is ecPublicKey OID
        iny
        lda (zp_ptr),y
        cmp #$07                    ; OID length = 7
        beq :+
        jmp @scan_next
:

        ; Compare remaining OID bytes: 2A 86 48 CE 3D 02 01
        iny
        lda (zp_ptr),y
        cmp #$2a
        beq :+
        jmp @scan_next
:
        iny
        lda (zp_ptr),y
        cmp #$86
        beq :+
        jmp @scan_next
:
        iny
        lda (zp_ptr),y
        cmp #$48
        beq :+
        jmp @scan_next
:
        iny
        lda (zp_ptr),y
        cmp #$ce
        beq :+
        jmp @scan_next
:
        iny
        lda (zp_ptr),y
        cmp #$3d
        beq :+
        jmp @scan_next
:
        iny
        lda (zp_ptr),y
        cmp #$02
        beq :+
        jmp @scan_next
:
        iny
        lda (zp_ptr),y
        cmp #$01
        beq :+
        jmp @scan_next
:

        ; Found ecPublicKey OID! Now check curve OID that follows.
        iny                         ; Y = 9, pointing to next byte

        ; Check for curve OID tag
        lda (zp_ptr),y
        cmp #$06                    ; OID tag
        beq :+
        jmp @scan_next
:

        iny
        lda (zp_ptr),y              ; OID length
        cmp #$08                    ; P-256 curve OID length
        beq @check_p256_oid
        ; Only P-256 is verified (P-384 is retired), so any other curve OID
        ; is just another OID and the scan moves on. A plain P-384 leaf then
        ; holds no supported key and the Certificate is refused here (C=1),
        ; before any CertificateVerify. NOT for every P-384 leaf: one that
        ; carries a P-256 SPKI byte pattern later (an unknown extension,
        ; say) has THAT key extracted (C=0) -- the extractor scans, it does
        ; not parse; RSA leaves behave the same on master -- and
        ; CertificateVerify is then checked against the extracted key.
        jmp @scan_next

@check_p256_oid:
        ; P-256 OID: 2A 86 48 CE 3D 03 01 07
        iny
        lda (zp_ptr),y
        cmp #$2a
        bne @scan_next
        iny
        lda (zp_ptr),y
        cmp #$86
        bne @scan_next
        iny
        lda (zp_ptr),y
        cmp #$48
        bne @scan_next
        iny
        lda (zp_ptr),y
        cmp #$ce
        bne @scan_next
        iny
        lda (zp_ptr),y
        cmp #$3d
        bne @scan_next
        iny
        lda (zp_ptr),y
        cmp #$03
        bne @scan_next
        iny
        lda (zp_ptr),y
        cmp #$01
        bne @scan_next
        iny
        lda (zp_ptr),y
        cmp #$07
        bne @scan_next

        ; P-256 curve confirmed
        lda #0
        sta ecdsa_curve_id
        lda #32
        sta ecdsa_sig_len
        sta ecdsa_hash_len
        iny                         ; past curve OID
        jmp @find_bitstring


@scan_next:
        ; Advance pointer by 1 and continue scanning
        inc zp_ptr
        bne :+
        inc zp_ptr+1
:       jmp @scan_loop

@scan_not_found:
        sec
        rts

@find_bitstring:
        ; After the algorithm identifier, we need the BIT STRING
        ; containing the uncompressed EC point.

        ; Advance zp_ptr by Y to current position
        tya
        clc
        adc zp_ptr
        sta zp_ptr
        lda #0
        adc zp_ptr+1
        sta zp_ptr+1

        ; Scan forward for BIT STRING tag (0x03)
        ldy #0
@bs_scan:
        ; Safety: don't scan past cert end
        lda zp_ptr+1
        cmp cert_end_hi
        bcc @bs_check
        bne @scan_not_found
        lda zp_ptr
        cmp cert_end_lo
        bcs @scan_not_found

@bs_check:
        lda (zp_ptr),y
        cmp #$03                    ; BIT STRING tag
        beq @bs_found
        ; Advance
        inc zp_ptr
        bne @bs_scan
        inc zp_ptr+1
        jmp @bs_scan

@bs_found:
        ; Skip BIT STRING tag
        iny                         ; past tag

        ; Read length (may be 1 or 2 byte DER length)
        lda (zp_ptr),y
        cmp #$81                    ; long form (1 extra length byte)?
        beq @bs_long_len
        cmp #$82                    ; long form (2 extra length bytes)?
        beq @bs_long2_len
        ; Short form: length is this byte
        sta cert_bs_len
        iny
        jmp @bs_skip_unused

@bs_long_len:
        iny
        lda (zp_ptr),y
        sta cert_bs_len
        iny
        jmp @bs_skip_unused

@bs_long2_len:
        iny                         ; skip high byte (assume 0 for certs < 256)
        iny
        lda (zp_ptr),y
        sta cert_bs_len
        iny

@bs_skip_unused:
        ; Next byte should be 0x00 (unused bits count)
        lda (zp_ptr),y
        cmp #$00
        bne @scan_not_found
        iny

        ; Next byte should be 0x04 (uncompressed point)
        lda (zp_ptr),y
        cmp #$04
        bne @scan_not_found
        iny

        ; Advance zp_ptr to point at X coordinate
        tya
        clc
        adc zp_ptr
        sta zp_ptr
        lda #0
        adc zp_ptr+1
        sta zp_ptr+1

        ; Copy X coordinate: P-256 only, so 32 B into ecdsa_pubkey_x.
        lda ecdsa_sig_len           ; 32 (set by the P-256 OID branch)
        sta zp_count
        ldy #0
@copy_x_p256_loop:
        lda (zp_ptr),y
        sta ecdsa_pubkey_x,y
        iny
        cpy zp_count
        bne @copy_x_p256_loop

@advance_past_x:
        ; Advance zp_ptr past X
        lda zp_count
        clc
        adc zp_ptr
        sta zp_ptr
        lda #0
        adc zp_ptr+1
        sta zp_ptr+1

        ; Copy Y coordinate.  Same dispatch as X.
        ldy #0
@copy_y_p256_loop:
        lda (zp_ptr),y
        sta ecdsa_pubkey_y,y
        iny
        cpy zp_count
        bne @copy_y_p256_loop

@copy_y_done:
        ; --- Issue #135: the key is extracted; now check the NAME ---
        ; Single choke point on purpose: both the streaming path
        ; (tls_cert_stream_finish) and the non-streaming path reach the leaf
        ; through here, so one call covers both. A mismatch must fail the
        ; handshake exactly like a bad key would — the carry we return is the
        ; caller's success/failure, so falling through to its `clc` would
        ; silently accept a certificate for the wrong host.
.if .defined(HTTPS_PIN_SPKI) .or .defined(TRUST_STORE) ; #155: the pin / trust hook
        ; Issue #155: the SPKI pin runs first, so a pin failure reports as
        ; one; it tail-calls the name check itself on success.
        jmp cert_pin_check              ; tail call: its carry IS our result
.elseif .defined(X509_VERIFY_NAME)
        jmp x509_verify_hostname        ; tail call: its carry IS our result
.else
        clc
        rts
.endif


; =============================================================================
; tls_handle_cert_verify - Process TLS 1.3 CertificateVerify message
;
; Input: (tls_hs_ptr) points at the CertificateVerify handshake message
;        (reset to tls_rec_buf at entry — see tls_hs_ptr_reset)
;        tls_transcript (32 bytes) = current transcript hash
;        Server's public key already in ecdsa_pubkey_x/y
; Output: C=0 signature valid, C=1 invalid
; =============================================================================
tls_handle_cert_verify:
.ifndef TLS_STREAM_DEFRAME
        ; Non-streaming build: every message starts at tls_rec_buf.
        ; Under TLS_STREAM_DEFRAME the deframer sets tls_hs_ptr before
        ; dispatch (in-place offset or carry buffer) — do not reset it.
        jsr tls_hs_ptr_reset
.endif
        ; stage marker: entered handler
        lda #$20
        sta tls_recv_sub_progress

        ; --- Verify handshake type = 15 (CertificateVerify) ---
        ldy #0
        lda (tls_hs_ptr),y
        cmp #TLS_HS_CERT_VERIFY
        beq @cv_type_ok
        jmp @cv_error
@cv_type_ok:
        lda #$21
        sta tls_recv_sub_progress

        ; --- Read signature algorithm [4-5] ---
        ; Only 0x0403 (ecdsa_secp256r1_sha256): the one scheme the
        ; ClientHello offers and the only curve this client verifies.
        ; Anything else, 0x0503 included, is refused here.
        ldy #4
        lda (tls_hs_ptr),y
        cmp #$04
        bne @cv_bad_scheme
        iny                         ; Y=5
        lda (tls_hs_ptr),y
        cmp #$03
        beq :+
@cv_bad_scheme:
        jmp @cv_error
:
        lda #$22
        sta tls_recv_sub_progress

        ; --- Read signature length [6-7] (big-endian) ---
        ldy #6
        lda (tls_hs_ptr),y           ; high byte (expect 0)
        beq :+
        jmp @cv_error               ; signature > 255 bytes
:
        iny                         ; Y=7
        lda (tls_hs_ptr),y           ; low byte
        sta cv_sig_len

        ; --- The handshake length [1-3] is exactly scheme + length + sig ---
        ; (a sum that wraps leaves a signature the DER parser refuses)
        clc
        adc #4
        ldy #3
        cmp (tls_hs_ptr),y
        bne @cv_bad_length
        dey                         ; Y=2
        lda (tls_hs_ptr),y
        dey                         ; Y=1
        ora (tls_hs_ptr),y
.ifdef TLS_STREAM_DEFRAME
        beq @cv_length_ok
.else
        bne @cv_bad_length
        ; ip65: the message (sig_len + 8 bytes) must lie inside the
        ; decrypted record; the record layer never checks the handshake
        ; length. (UCI: the deframer dispatches only a complete message.)
        lda tls_rec_len+1
        bne @cv_length_ok
        lda cv_sig_len
        clc
        adc #7                      ; a wrap here: the DER parser refuses
        cmp tls_rec_len
        bcc @cv_length_ok
.endif
@cv_bad_length:
        jmp @cv_error
@cv_length_ok:

        ; --- Parse DER signature into ecdsa_sig_r/s ---
        ; Signature data starts at (tls_hs_ptr)+8
        lda tls_hs_ptr
        clc
        adc #8
        sta zp_ptr
        lda tls_hs_ptr+1
        adc #0
        sta zp_ptr+1
        lda cv_sig_len
        sta zp_count

        lda #$23
        sta tls_recv_sub_progress
        jsr ecdsa_parse_der_sig
        bcc @cv_sig_parsed
        jmp @cv_error               ; DER parse failed

@cv_sig_parsed:
        lda #$24
        sta tls_recv_sub_progress
        ; ---------------------------------------------------------------
        ; Build the signed content and hash it with SHA-256
        ;
        ; Content (130 bytes):
        ;   [0-63]   64 x 0x20 (spaces)
        ;   [64-96]  "TLS 1.3, server CertificateVerify" (33 bytes)
        ;   [97]     0x00 (separator)
        ;   [98-129] transcript_hash (32 bytes)
        ; ---------------------------------------------------------------

        ; Initialize SHA-256
        jsr sha256_init

        ; --- Block 1: 64 spaces ---
        ldx #63
        lda #$20
@fill_spaces:
        sta sha256_block,x
        dex
        bpl @fill_spaces

        jsr sha256_compress     ; stream is empty after init: cannot refuse
        bcc :+
        jmp @cv_error
:
        ; --- Block 2: label (33 bytes) + separator (1 byte) + hash[0..29] ---
        ldx #0
@copy_label:
        lda cv_label,x
        sta sha256_block,x
        inx
        cpx #33
        bne @copy_label

        ; Separator byte
        lda #$00
        sta sha256_block+33

        ; Copy first 30 bytes of transcript hash
        ldx #0
@copy_hash1:
        lda tls_transcript,x
        sta sha256_block+34,x
        inx
        cpx #30
        bne @copy_hash1

        jsr sha256_compress     ; 64 bytes absorbed since init: still aligned
        bcc :+
        jmp @cv_error
:
        ; --- Tail: hash[30..31] (the library pads) ---
        lda #<(tls_transcript+30)
        sta sha2_src
        lda #>(tls_transcript+30)
        sta sha2_src+1
        lda #2
        sta sha2_len
        lda #0
        sta sha2_len+1
        jsr sha256_update
        jsr sha256_final

        lda #$25
        sta tls_recv_sub_progress

        ; --- Copy hash to ecdsa_hash ---
        ldx #31
@copy_ecdsa_hash:
        lda sha256_digest,x
        sta ecdsa_hash,x
        dex
        bpl @copy_ecdsa_hash

        ; --- Set up verification parameters ---
        lda #0
        sta ecdsa_curve_id          ; P-256
        lda #32
        sta ecdsa_hash_len

        ; ecdsa_pubkey_x/y already set by tls_handle_certificate

        lda #$26
        sta tls_recv_sub_progress

        ; --- Verify signature ---
        jsr ecdsa_verify
        ; Carry flag already set/clear by ecdsa_verify
        php
        lda #$27
        sta tls_recv_sub_progress
        plp
        rts

@cv_error:
        ; Note: do NOT overwrite tls_recv_sub_progress here.  We want the
        ; post-mortem read to reveal the LAST stage marker we successfully
        ; passed, so a wrapper/setter at each stage is enough.
        sec
        rts


; =============================================================================
; Signed content constant data
; =============================================================================

        .segment "RODATA"

; The CertificateVerify context string
; (The 64 spaces are generated dynamically in Block 1 above)
cv_label:
        .byte "TLS 1.3, server CertificateVerify"
        ; 33 bytes (no null terminator needed — length is fixed)


; =============================================================================
; Inline data — certificate parsing state
; =============================================================================

        .segment "BSS"

cert_list_len_hi:   .res 1
cert_list_len_lo:   .res 1
cert_data_len_hi:   .res 1
cert_data_len_lo:   .res 1
cert_data_ptr:      .res 2          ; pointer to DER cert data in tls_rec_buf
cert_end_lo:        .res 1          ; end address of cert data (low)
cert_end_hi:        .res 1          ; end address of cert data (high)
cert_bs_len:        .res 1          ; BIT STRING content length

; CertificateVerify parsing state
cv_sig_len:         .res 1          ; DER signature length
