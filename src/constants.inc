; =============================================================================
; constants.inc - System equates, zero page, hardware addresses
;
; Converted from constants.asm (ACME, since removed) to ca65 include file.
; Pure equates, no code or data — included by every .s module that needs
; the symbols.
; ACME `=` assignments are syntactically identical in ca65.
; =============================================================================

; =============================================================================
; C64 system addresses
; =============================================================================
chrout          = $ffd2         ; KERNAL character output
chrin           = $ffcf         ; KERNAL character input
getin           = $ffe4         ; KERNAL get key
setlfs          = $ffba         ; KERNAL set file params
setnam          = $ffbd         ; KERNAL set filename
open            = $ffc0         ; KERNAL open file
close           = $ffc3         ; KERNAL close file
chkin           = $ffc6         ; KERNAL set input channel
chkout          = $ffc9         ; KERNAL set output channel
clrchn          = $ffcc         ; KERNAL clear channels
readst          = $ffb7         ; KERNAL read status
load            = $ffd5         ; KERNAL load

screen_ram      = $0400         ; screen memory
color_ram       = $d800         ; color memory
border_color    = $d020
bg_color        = $d021

; CIA / SID for entropy
sid_osc3        = $d41b         ; SID oscillator 3 output
cia1_ta_lo      = $dc04         ; CIA1 timer A low
cia1_ta_hi      = $dc05         ; CIA1 timer A high
cia1_cra        = $dc0e         ; CIA1 control register A

; =============================================================================
; Zero page assignments — time-shared with ip65 ($02-$1B)
;
; ip65 uses $02-$1B (cc65 standard ZP) during ip65_process / tcp_send / etc.
; Crypto modules use overlapping ranges. Before calling ip65, save $02-$1B
; to zp_save_buf. After ip65 returns, restore. This costs ~60 cycles per
; ip65 call — negligible vs. network latency.
; =============================================================================

; --- Shared tmp (used by both crypto and general code) ---
zp_tmp1         = $02           ; general temp
zp_tmp2         = $03           ; general temp

; --- word32 pointers (ChaCha20 / Poly1305 via wireguard) ---
w32_src1        = $04           ; 2 bytes ($04-$05)
w32_src2        = $06           ; 2 bytes ($06-$07)
w32_dst         = $08           ; 2 bytes ($08-$09)

; --- $0A-$12: free. libs/sha2 claims sha2_src=$0A / sha2_len=$0C (the
;     -D pair in tools/integration/build_sha2.sh); the old in-tree SHA-256
;     accumulators lived here. ---

; --- ChaCha20 state / mult66 pointers (time-shared: fe25519 and ChaCha20 never run simultaneously) ---
cc20_round      = $14           ; 1 byte
cc20_qr_idx     = $15           ; 1 byte
cc20_data_ptr   = $16           ; 2 bytes ($16-$17)
cc20_remain     = $18           ; low byte of 16-bit ChaCha20/AEAD length
                                ; (high byte = cc20_remain_hi in data.asm)
cc20_buf_pos    = $19           ; 1 byte

; --- mult66 indirect-indexed multiply pointers (time-shared with ChaCha20) ---
lmul0           = $14           ; 2 bytes ($14-$15) — sqtab lookup pointer
lmul1           = $16           ; 2 bytes ($16-$17) — sqtab_hi lookup pointer

; --- Poly1305 state ---
poly_i          = $1a           ; 1 byte
poly_j          = $1b           ; 1 byte
poly_carry      = $1c           ; 1 byte
poly_tmp        = $1d           ; 1 byte

; --- TLS record layer ---
tls_rec_ptr     = $1e           ; 2 bytes ($1E-$1F) — pointer to record data
tls_rec_idx     = $20           ; 1 byte — index during record read/write
tls_direction   = $21           ; 1 byte — 0=write, 1=read (key/IV/seq select)

; --- ECDSA P-256/P-384 bignum arithmetic (from c64-aes256-ecdsa) ---
; These overlap the X25519 sibling at $22-$2F but never run simultaneously.
fp_src1         = $22           ; 2 bytes ($22-$23) — operand 1 pointer
fp_src2         = $24           ; 2 bytes ($24-$25) — operand 2 pointer
fp_dst          = $26           ; 2 bytes ($26-$27) — destination pointer
fp_misc         = $28           ; 2 bytes ($28-$29) — modulus pointer
fp_carry        = $2a           ; 1 byte
fp_loop         = $2b           ; 1 byte
fp_mul_i        = $39           ; 1 byte
fp_mul_j        = $3a           ; 1 byte
ec_scalar_ptr   = $3b           ; 2 bytes ($3B-$3C) — scalar for point multiply

; --- X25519 (libs/x25519 sibling, its own zp_config.s defaults) ---
; $14-$16, $1C, $1E-$2F and ZP_WIDE $40-$7F, time-shared with the per-call
; slots above; see the ZP table in tools/integration/build_x25519.sh.

; --- TLS handshake-message base pointer (W1 streaming deframer) ---
; Points at the current handshake message; the message handlers in
; tls_cert.s / tls_keyschedule.s read the message through this pointer
; instead of hardcoding tls_rec_buf, so the streaming deframer can
; dispatch a message at any offset (tls_rec_buf + N, or a carry buffer).
; $3E-$3F is inside ZP_CRYPTO ($22-$3F) and past the ECDSA bignum claim
; ($22-$3C), but it is NOT free of ECDSA: nistcurves_zp_ptr2 is a two-byte
; pointer at $3D-$3E, and ecdsa_verify_256 stores its input pointer there, so
; ecdsa_verify overwrites the low byte of tls_hs_ptr.  No stale read is
; reachable today: tls_handle_cert_verify does not read the pointer after
; the verify, and the next handler dispatch sets it again.  Code added after
; a verify must not rely on it.  Do NOT relocate to $36-$37: that pair looks
; free but sits inside fe25519's declared $2C-$37 claim.
tls_hs_ptr      = $3e           ; 2 bytes ($3E-$3F)

; --- General pointers (shared, save/restore around ip65) ---
zp_ptr          = $fb           ; 2 bytes ($FB-$FC)
zp_temp         = $fd           ; 1 byte
zp_count        = $fe           ; 2 bytes ($FE-$FF) — 16-bit count
                                ; (tls_transcript_update reads both bytes;
                                ; single-byte users still write only $FE
                                ; and implicitly leave $FF untouched — OK
                                ; because those call sites don't read $FF)

; --- Quarter-square multiply table (shared by Poly1305 and ECDSA) ---
; sqtab_lo/sqtab_hi now defined as labels in data.asm — moved out of $7800 to free code space

; --- REU (Ram Expansion Unit) registers ---
reu_status      = $df00         ; status register
reu_command     = $df01         ; command register
reu_c64_lo      = $df02         ; C64 base address low
reu_c64_hi      = $df03         ; C64 base address high
reu_reu_lo      = $df04         ; REU base address low
reu_reu_hi      = $df05         ; REU base address high
reu_reu_bank    = $df06         ; REU bank
reu_len_lo      = $df07         ; transfer length low
reu_len_hi      = $df08         ; transfer length high
reu_addr_ctrl   = $df0a         ; address control

; --- W4 REU body sink ---
; Default REU destination for a streamed HTTP response body: bank 16
; ($10:0000) — clear of the mul-table banks 0-1, the comb profile's
; Lim-Lee bank 2 and the cold bank.  The
; shipped default therefore needs a 16 MB REU (the stretch-goal
; config).  Build-time override: `make HTTP_REU_BODY_BASE=196608`
; (decimal; ca65 -D takes no 0x and $ needs shell quoting) puts it at
; bank 3 for a 512 KB VICE REU.  The runtime copy lives in src/http.s
; (`http_reu_body_base`, 3 bytes LE in RODATA — RAM at runtime), so
; tests and rigs can also retarget it by DMA without a rebuild.
.ifndef HTTP_REU_BODY_BASE
HTTP_REU_BODY_BASE = $100000
.endif

; --- SID voice 3 setup for noise (entropy collection) ---
sid_base        = $d400
sid_v3_freq_lo  = $d40e
sid_v3_freq_hi  = $d40f
sid_v3_ctrl     = $d412
sid_v3_ad       = $d413
sid_v3_sr       = $d414

; --- ip65 ZP overlap zone + jump table ---
; Moved to src/net/ip65/ip65_symbols.inc (single source of truth). Files
; that need ip65_* symbols must `.include "ip65_symbols.inc"` directly.

; =============================================================================
; TLS 1.3 constants
; =============================================================================
TLS_VERSION_12          = $0303 ; legacy version in ClientHello
TLS_VERSION_13          = $0304 ; actual TLS 1.3

; content types
TLS_CT_CHANGE_CIPHER    = 20
TLS_CT_ALERT            = 21
TLS_CT_HANDSHAKE        = 22
TLS_CT_APPLICATION      = 23

; handshake types
TLS_HS_CLIENT_HELLO     = 1
TLS_HS_SERVER_HELLO     = 2
TLS_HS_ENCRYPTED_EXT    = 8
TLS_HS_CERTIFICATE      = 11
TLS_HS_CERT_VERIFY      = 15
TLS_HS_FINISHED         = 20

; cipher suite
TLS_CHACHA20_POLY1305_SHA256 = $1303

; named groups
TLS_GROUP_SECP256R1     = $0017
TLS_GROUP_X25519        = $001d

; signature algorithm
TLS_SIG_ECDSA_SECP256R1_SHA256 = $0403

; extensions
TLS_EXT_SERVER_NAME     = $0000
TLS_EXT_MAX_FRAG_LEN    = $0001
TLS_EXT_SUPPORTED_GROUPS = $000a
TLS_EXT_SIG_ALGORITHMS  = $000d
TLS_EXT_SUPPORTED_VERSIONS = $002b
TLS_EXT_KEY_SHARE       = $0033

; max_fragment_length values (RFC 6066)
TLS_MAX_FRAG_512        = 1
TLS_MAX_FRAG_1024       = 2
TLS_MAX_FRAG_2048       = 3
TLS_MAX_FRAG_4096       = 4

; TLS state machine states
TLS_STATE_IDLE          = 0
TLS_STATE_CLIENT_HELLO  = 1
TLS_STATE_SERVER_HELLO  = 2
TLS_STATE_ENCRYPTED_EXT = 3
TLS_STATE_CERTIFICATE   = 4
TLS_STATE_CERT_VERIFY   = 5
TLS_STATE_FINISHED      = 6
TLS_STATE_CONNECTED     = 7
TLS_STATE_ERROR         = $ff

; alert levels
TLS_ALERT_WARNING       = 1
TLS_ALERT_FATAL         = 2

; =============================================================================
; Buffer sizes
; =============================================================================
TLS_RECORD_MAX          = 512   ; negotiated via max_fragment_length
TCP_RECV_BUF_SIZE       = 4096  ; ring buffer for ip65 callback data (masked wrap)
TCP_RECV_MASK           = $0fff ; 12-bit mask for 16-bit head/tail wrap
HTTP_BUF_SIZE           = 256   ; HTTP request/response line buffer

; TCP receive ring buffer lives at $C000-$CFFF (4KB always-RAM region between
; BASIC ROM shadow and I/O). Declared here as an equate rather than in
; data.asm so the PRG/BSS stays small — the RAM exists regardless.
tcp_recv_buf            = $c000

; CH_SECTIONED: the sectioned/hybrid ClientHello (16-bit bulk key-share
; section, supported_groups 11EC,001D). Build-time switch, NOT a Makefile
; knob: it follows TLS_STREAM_DEFRAME (UCI only). ip65 has no bytes to
; spare and is excluded from PQ. Without CH_SECTIONED the builder still uses
; the same templates and emits the X25519-only hello, byte-identical. Under
; PQ_HYBRID=1 tls_connect arms it (pq_connect_prep) and the ~1.2 KB hybrid
; ServerHello, which a server fragments under MFL=512, is read by the streaming
; reader in src/crypto/pq_hybrid.s.
.ifdef TLS_STREAM_DEFRAME
CH_SECTIONED = 1
.endif

; ML-KEM-768 dk scratch (PQ_HYBRID=1, libs/mlkem). mlkem_keygen writes a
; 2,400 B dk that is discarded: Decaps uses only the 64 B seed
; (mlkem_decaps_seed). It lives in the TCP ring. ORDERING RULE, enforced
; where KeyGen is called (a later phase, not this one): KeyGen runs after
; trust_pre/TS_BUF/TB_BUF have finished with the ring (the trust store and
; bundle stage their files here, outside a connection) and BEFORE any
; server byte enters it (net_tcp_connect empties it, head = tail = 0), and
; the 2,400 B are zeroed immediately after KeyGen returns, before the first
; net_poll. Size >= 2,400 and the polys above it: src/crypto/mlkem_link.s.
; Comb: COLD_IMAGE is staged at $C000 but cold_bank_init stashes it to the
; REU once at boot and never reads it again, so the ring is dead by then.
; The caller is pq_connect_prep (src/crypto/pq_hybrid.s), from tls_connect: it
; zeroes the dk at once. The 64 B d||z seed lives in NET_BSS_TAIL (tls_pq_seed,
; with tls_mlkem_ss after it; one session_scrub span). ML-KEM never
; interleaves with X25519 or fp_mul (the BSS window is X25519_TABLES +
; mul_dma): call it only through pq_mlkem_keygen / pq_mlkem_decaps_seed
; (src/crypto/mlkem_link.s).
mlkem_dk_scratch        = tcp_recv_buf
MLKEM_DK_SIZE           = 2400
MLKEM_EK_SIZE           = 1184          ; ML-KEM-768 encapsulation key
MLKEM_CT_SIZE           = 1088          ; ML-KEM-768 ciphertext
MLKEM_HYB_SH_KEY        = 1120          ; 11EC ServerHello key_exchange: ct || x25519
MLKEM_SEED_SIZE         = 64            ; d || z
MLKEM_SS_SIZE           = 32

; ServerHello refusal codes, tls_sh_err (0 = none). PQ_HYBRID's streaming
; reader (src/crypto/pq_hybrid.s) uses $01-$0E; the classic parser
; (src/tls_handshake.s) uses $01, $03-$08 and $0D.
SH_ERR_HRR      = $01   ; HelloRetryRequest random
SH_ERR_RECTYPE  = $02   ; non-handshake or empty record mid-message
SH_ERR_HDR      = $03   ; not a ServerHello, or message length out of range
SH_ERR_FIXED    = $04   ; legacy_version / session id / suite / compression
SH_ERR_EXTLEN   = $05   ; extension framing
SH_ERR_VERSION  = $06   ; supported_versions wrong or duplicated
SH_ERR_GROUP    = $07   ; key_share group unknown or not offered
SH_ERR_KSLEN    = $08   ; key_share length wrong for its group, or duplicate
SH_ERR_TRAIL    = $09   ; bytes after the ServerHello
SH_ERR_MISSING  = $0A   ; supported_versions or key_share absent
SH_ERR_PQ_DECAPS = $0B  ; ML-KEM Decaps refused
SH_ERR_PQ_KEYGEN = $0C  ; ML-KEM KeyGen refused (set before the ClientHello)
SH_ERR_EXT      = $0D   ; an extension we did not request (RFC 8446 4.2)
SH_ERR_RECORD   = $0E   ; malformed/oversize record header while waiting for the SH
