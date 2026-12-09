; tls_transcript.s — TLS 1.3 handshake transcript hash
; =============================================================================
; Streaming SHA-256 over the handshake messages, on the libs/sha2 sibling.
;
; The library holds ONE stream, and HMAC / HKDF / the DRBG / the cert and pin
; hashes all init it between handshake messages. So the running transcript
; lives in tls_transcript_ctx, a saved copy of the library's stream state
; (sha256_ctx, SHA256_CTX_SIZE bytes: chain, bit count, buffered bytes, block):
;
;   update  restore, sha256_update, save
;   hash    restore, sha256_final, copy sha256_digest out. The saved copy is
;           not touched, so the stream continues. Never save after a final
;           (API.md §0, §2.1).
;
; Every other user of the library calls sha256_init before its first update,
; so what a transcript call leaves in the library is dead on return.
;
; ZP: zp_ptr ($FB-$FC) = source, zp_count ($FE-$FF) = length (16-bit LE) in;
;     on return zp_ptr is advanced past the data and zp_count = 0, as before.
;     sha2_src / sha2_len are the library's own slots.
; =============================================================================

.include "constants.inc"

.import sha256_init, sha256_update, sha256_final
.import sha256_ctx, sha256_digest, SHA256_CTX_SIZE
.importzp sha2_src, sha2_len
.import tls_transcript

.export tls_transcript_init
.export tls_transcript_update
.export tls_transcript_hash
.export tls_transcript_ctx

TRANSCRIPT_CTX_MAX = 105
.assert SHA256_CTX_SIZE <= TRANSCRIPT_CTX_MAX, lderror, "SHA256_CTX_SIZE grew: enlarge tls_transcript_ctx"
.assert TRANSCRIPT_CTX_MAX <= 128, error, "the copy loops end on BPL"

.segment "BSS"

tls_transcript_ctx:     .res TRANSCRIPT_CTX_MAX   ; scrubbed: session_scrub.s

.segment "CODE"

; tls_transcript_init - start a new transcript. Clobbers A, X.
tls_transcript_init:
    jsr sha256_init
    jmp ctx_save

; tls_transcript_update - feed zp_count bytes at zp_ptr. Clobbers A, X, Y.
tls_transcript_update:
    jsr ctx_restore
    lda zp_ptr
    sta sha2_src
    lda zp_ptr+1
    sta sha2_src+1
    lda zp_count
    sta sha2_len
    lda zp_count+1
    sta sha2_len+1
    jsr sha256_update
    lda sha2_src                ; the library advanced it; mirror the old contract
    sta zp_ptr
    lda sha2_src+1
    sta zp_ptr+1
    lda #0
    sta zp_count
    sta zp_count+1
    ; fall through: save

; library -> tls_transcript_ctx
ctx_save:
    ldx #<(SHA256_CTX_SIZE - 1)
:   lda sha256_ctx,x
    sta tls_transcript_ctx,x
    dex
    bpl :-
    rts

; tls_transcript_hash - SHA-256 of everything fed so far -> tls_transcript,
; without disturbing the running state. Clobbers A, X, Y.
tls_transcript_hash:
    jsr ctx_restore
    jsr sha256_final
    ldx #31
:   lda sha256_digest,x
    sta tls_transcript,x
    dex
    bpl :-
    rts

; tls_transcript_ctx -> library
ctx_restore:
    ldx #<(SHA256_CTX_SIZE - 1)
:   lda tls_transcript_ctx,x
    sta sha256_ctx,x
    dex
    bpl :-
    rts
