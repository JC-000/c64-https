; src/net/uci/trust_store.s — the TOFU trust store's on-disk I/O
;
; Issue #155 phase 2, lane L2. This is the storage layer only: it loads,
; validates, looks up, stages and saves records. What to DO with a record
; (first use, key changed, accept) is the trust policy's job, not this
; file's. Format, slot scheme and result codes: src/trust_store.inc.
;
; API (A/X = pointer lo/hi; every entry returns C=1 on failure):
;
;   trust_store_load    A/X = host, zero-terminated ASCII (< 256 B).
;                       Hashes the lowercased host into ts_key, validates
;                       both slots and keeps the record for ts_key, if any.
;                       Out: A = ts_state. C=0 VALID or EMPTY; C=1 FAIL
;                       (ts_reason; ts_slot_st holds each slot's result).
;   trust_store_lookup  Out: C=0 and A/X = ts_rec (64 B) if the loaded
;                       store holds the host; C=1 otherwise. "First use"
;                       is exactly: ts_state = VALID or EMPTY, and C=1.
;   trust_store_stage   A/X = a 64 B record. Copied to ts_rec, with its
;                       host key forced to ts_key. No disk access. It
;                       consumes the load: lookup answers C=1 and
;                       ts_state reads NONE until the next load.
;   trust_store_save    Writes the staged record into a new generation in
;                       the slot NOT loaded, closes it, reads it back and
;                       checks it. Refuses (C=1, ts_reason) unless a load
;                       returned VALID or EMPTY, a record is staged, and
;                       the store on disk is still the one loaded.
;                       Every attempt, saved or refused, leaves ts_state
;                       NONE and nothing staged: load (and stage) again
;                       before the next lookup or save.
;
; Fail-closed (S3 §4.3): the store is usable only if one slot validates or
; BOTH slots are FILE DOESN'T EXIST (EMPTY), or both are PATH DOESN'T EXIST
; and a CREATE_DIR of the store folder, issued right there in the load,
; answers plain OK (EMPTY: we made it, so it is empty and the volume is
; there). PATH DOESN'T EXIST also means "no volume", so any other answer
; (PATH DOESN'T EXIST, FILE EXISTS, a timeout) is FAIL NOPATH, and a mixed
; ABSENT + NOPATH is FAIL. A save never creates the folder. One valid slot is VALID only
; beside a slot that is damaged the way a torn save damages it (FORMAT, CHECKSUM),
; which is the one the next save overwrites -- or, only when the valid slot
; is A at generation 1, a slot B that is absent. Everything else is FAIL: no
; medium, a DOS or read error on either slot, an unknown version, a
; generation tie, two bad slots.
;
; "FILE DOESN'T EXIST" is not proof of absence: the firmware's directory walk
; answers it for a disk error too. But saves keep odd generations in A and
; even ones in B, starting with A = 1, so a first save is the only save that
; leaves one slot missing. Beside any other valid slot the missing one is
; marked TS_R_IO (named on screen) and the store fails closed. Not covered:
; B = 2 unreadable this way beside A = 1, and both slots at once (EMPTY).
;
; One exception: a slot that read SHORT of its size on disk (or is over-long)
; is passed over, and the other, valid, slot loaded, when it is provably the
; OLDER one (ts_tolerable). ts_slot_st keeps TS_R_IO for it, the policy names
; it on screen, and the next save rewrites it like a torn slot.
;
; TIMING, and the one thing the caller must get right: the file image is
; built in the TCP receive ring at $C000, which holds nothing while no
; socket is open. So call load BEFORE net_tcp_connect and save AFTER
; net_tcp_close. Both refuse with TS_R_BUSY while net_tcp_state is
; CONNECTED. The store costs no resident buffer; lookup works from ts_rec,
; which load fills before the ring is reused.
;
; Both also use the transcript hash state (tls_transcript_*) for SHA-256,
; which is equally dead outside a handshake, and zp_ptr/zp_count. That
; state and net_tcp_state live under the BASIC ROM: call with $01 = $36,
; as the program always runs (a rig calling in from BASIC must bank).
; ts_reason is meaningful only after C=1; a success leaves it stale.

.include "constants.inc"        ; zp_ptr, zp_count, tcp_recv_buf, TCP_RECV_MASK
.include "net_states.inc"
.include "trust_store.inc"
.include "https_host.inc"       ; TRUST_STORE_PATH_STR

; The firmware's command buffer is 896 B; far below it, but a path is not
; a place to spend RAM. The Makefile enforces the character set.
.assert .strlen(TRUST_STORE_PATH_STR) <= 48, error, "TRUST_STORE_DIR too long"

.import dos_open, dos_close, dos_read, dos_write, dos_info, dos_len, dos_cnt
.import uci_status_buf, uci_status_len, uci_tod_start
.import net_tcp_state
.import tls_transcript_init, tls_transcript_update, tls_transcript_hash
.import tls_transcript

.export trust_store_load, trust_store_lookup
.export trust_store_stage, trust_store_save
.export ts_state, ts_reason, ts_slot, ts_gen, ts_slot_st, ts_sgen
.export ts_key, ts_rec, ts_found, ts_staged
.export ts_read_file

TS_BUF          = tcp_recv_buf
TS_INFO         = TS_BUF + TS_INFO_OFF
; A successful dos_* returns A=0, which is both buffers' low byte.
.assert <TS_BUF = 0 && <TS_INFO = 0, error, "ts_read_file / ts_put load only the high bytes"
TS_DIR_LEN      = .strlen(TRUST_STORE_DIR_STR)  ; ts_name[TS_DIR_LEN] is the '/'
.assert .strlen(TRUST_STORE_PATH_STR) > TS_DIR_LEN && .strat(TRUST_STORE_PATH_STR, TS_DIR_LEN) = '/', error, "TRUST_STORE_PATH_STR must be TRUST_STORE_DIR_STR + '/' + name"
FA_READ         = $01
FA_WRITE_NEW    = $0A           ; FA_WRITE | FA_CREATE_ALWAYS: empties it

.assert TS_FILE_MAX + 1 <= TS_INFO_OFF, error, "store image reaches the FILE_INFO reply"
.assert TS_INFO_OFF + 256 <= TCP_RECV_MASK + 1, error, "FILE_INFO reply > TCP ring"
; ts_body_len computes 8 + 64 * N with shifts; these are what it assumes.
.assert TS_HDR_SIZE = 8 && TS_SUM_SIZE = 8 && TS_REC_SIZE = 64, error, "ts_body_len"

.ifdef COLD_BANK
; uci-comb: TRUST_STORE_CODE runs from the REU through cert_buf
; (src/net/uci/cold_bank.s). The public entries are resident stubs; lookup
; only reads resident state, and stays resident so that it answers from
; ts_found even when the bank refuses.
.include "cold_bank.inc"
.import cold_call
.export cold_ts_load, cold_ts_stage, cold_ts_save

.segment "CODE"
trust_store_load:
        ldy #COLD_E_TS_LOAD
        jmp cold_call
trust_store_stage:
        ldy #COLD_E_TS_STAGE
        jmp cold_call
trust_store_save:
        ldy #COLD_E_TS_SAVE
        jmp cold_call
.endif

.segment "TRUST_STORE_CODE"

.ifdef COLD_BANK
cold_ts_load:
.else
trust_store_load:
.endif
        sta @host+1
        stx @host+2
        lda #$00
        sta ts_found
        sta ts_staged
        jsr ts_guard
        bcc :+
        jmp ts_fail
:       ldx #$00                ; length, high byte
        ldy #$00
@char:
@host:  lda $FFFF,y
        beq @hashed
        cmp #'A'
        bcc @keep
        cmp #'Z'+1
        bcs @keep
        ora #$20                ; lowercase: the key must not depend on case
@keep:  sta TS_BUF,y            ; the ring is free: hash a lowercased copy
        iny
        bne @char
        inx                     ; 256 characters: hash them all, as before
@hashed:
        sty zp_count
        stx zp_count+1
        jsr tls_transcript_init
        lda #<TS_BUF
        sta zp_ptr
        lda #>TS_BUF
        sta zp_ptr+1
        jsr tls_transcript_update
        jsr tls_transcript_hash
        ldx #TS_KEY_SIZE-1
:       lda tls_transcript,x
        sta ts_key,x
        dex
        bpl :-
        jsr ts_scan
        bcs @out
        cmp #TS_ST_VALID
        bne @absent             ; EMPTY: nothing to look up
        jsr ts_find
        bcs @absent
        jsr ts_rec_in
        inc ts_found
@absent:
        lda ts_state
        clc
@out:   rts

; ts_rec_in — copy the 64 B record at zp_ptr into ts_rec.
ts_rec_in:
        ldy #TS_REC_SIZE-1
:       lda (zp_ptr),y
        sta ts_rec,y
        dey
        bpl :-
        rts

.ifdef COLD_BANK
.segment "CODE"
.endif
trust_store_lookup:
        lda ts_found            ; 0 or 1
        eor #$01
        lsr                     ; C=0 iff found
        lda #<ts_rec
        ldx #>ts_rec
        rts
.ifdef COLD_BANK
.segment "TRUST_STORE_CODE"
cold_ts_stage:
.else
trust_store_stage:
.endif
        sta zp_ptr
        stx zp_ptr+1
        jsr ts_rec_in
        ldy #TS_KEY_SIZE-1
:       lda ts_key,y
        sta ts_rec+TS_REC_KEY,y
        dey
        bpl :-
        ; ts_rec is no longer the loaded record, so the load is consumed:
        ; lookup answers C=1 and ts_state reads NONE from here on. The
        ; load's state moves to ts_staged, which save requires.
        lda ts_state
        sta ts_staged
        lda #TS_ST_NONE
        sta ts_state
        sta ts_found
        rts

.ifdef COLD_BANK
cold_ts_save:
.else
trust_store_save:
.endif
        jsr ts_guard
        bcs ts_refuse
        lda ts_staged           ; the state of the load that was staged
        cmp #TS_ST_VALID
        beq @go
        cmp #TS_ST_EMPTY
        beq @go
        lda #TS_R_NOTREADY
        bne ts_refuse
@go:
        ; Re-read the store and insist it is the one the load saw: the
        ; image is rebuilt from disk, and a store that moved in between
        ; (another save, a swapped stick) must not be overwritten blind.
        sta ts_snap             ; ts_state as loaded, then ts_slot, ts_gen
        ldx #3
:       lda ts_state,x
        sta ts_snap,x
        dex
        bne :-
        jsr ts_scan
        ldx #3
:       lda ts_state,x
        cmp ts_snap,x
        bne @changed
        dex
        bpl :-
        lda ts_state
        cmp #TS_ST_EMPTY
        bne @have
        ldx #TS_HDR_SIZE-1      ; a fresh store: generation 0, no records
:       lda ts_hdr0,x
        sta TS_BUF,x
        dex
        bpl :-
@have:  jsr ts_find             ; zp_ptr -> the host's record, or slot N
        bcc ts_put
        lda TS_BUF+TS_HDR_N
        cmp #TS_MAX_RECS
        bcs @full
        inc TS_BUF+TS_HDR_N
        bcc ts_put              ; always (C=0 from the cmp)
@changed:
        lda #TS_R_CHANGED
        .byte $2C               ; bit abs: skips the lda below
@full:
        lda #TS_R_FULL
ts_refuse:
        sta ts_reason
        sec
; ts_consume — a save attempt, whatever its outcome, uses up the load and
; the staged record: load (and stage) again before the next lookup or
; save. C is preserved.
ts_consume:
        lda #TS_ST_NONE
        sta ts_state
        sta ts_found
        sta ts_staged
        rts

; ts_put — zp_ptr -> the record's place in TS_BUF: fill it, bump the
; generation, checksum, write the other slot, close, read back, commit.
ts_put:
        ldy #TS_REC_SIZE-1
:       lda ts_rec,y
        sta (zp_ptr),y
        dey
        bpl :-
        inc TS_BUF+TS_HDR_GEN   ; wraps: load compares serially
        bne :+
        inc TS_BUF+TS_HDR_GEN+1
:       lda TS_BUF+TS_HDR_GEN
        sta ts_snap+2           ; the generation being written
        lda TS_BUF+TS_HDR_GEN+1
        sta ts_snap+3
        jsr ts_checksum         ; zp_ptr -> trailer, dos_len = file size
        ldy #TS_SUM_SIZE-1
:       lda tls_transcript,y
        sta (zp_ptr),y
        dey
        bpl :-
        lda ts_slot
        eor #$01                ; the slot NOT loaded
        sta ts_target
        tax
        jsr ts_set_name
        lda #<ts_name
        ldx #>ts_name
        ldy #FA_WRITE_NEW
        jsr dos_open
        bcs @write_err
        ldx #>TS_BUF            ; A = 0 = <TS_BUF
        jsr dos_write
        ror ts_tmp              ; bit 7 = the write failed
        jsr dos_close           ; always: nothing is durable until close
        bcs @write_err
        bit ts_tmp
        bmi @write_err
        ldx ts_target           ; read it back: a fresh open, a full check
        jsr ts_read_slot
        bne @verify
        lda TS_BUF+TS_HDR_GEN
        cmp ts_snap+2
        bne @verify
        lda TS_BUF+TS_HDR_GEN+1
        cmp ts_snap+3
        bne @verify
        clc                     ; saved
        bcc ts_consume          ; always
@write_err:
        lda #TS_R_WRITE
        .byte $2C               ; bit abs: skips the lda below
@verify:
        lda #TS_R_VERIFY
        jmp ts_refuse

; ts_guard — C=1, A = TS_R_BUSY while a socket owns the ring. Starts the
; CIA1 TOD, which every bounded UCI wait measures (net_init does too, but
; the store does not rely on having been called after it).
ts_guard:
        jsr uci_tod_start
        lda net_tcp_state
        cmp #NET_TCP_CONNECTED
        clc
        bne @free
        lda #TS_R_BUSY
        sec
@free:  rts

; ts_fail — A = reason: ts_state = FAIL. Out: A = TS_ST_FAIL, C=1.
ts_fail:
        sta ts_reason
        lda #TS_ST_FAIL
        sta ts_state
        sec
        rts

; ts_scan — read and validate both slots; leave the chosen one in TS_BUF.
; Out: ts_state, ts_slot, ts_gen, ts_slot_st, ts_reason; A = ts_state;
; C=1 iff FAIL. EMPTY sets ts_slot = 1 and ts_gen = 0, so a save of an
; empty store writes slot A with generation 1.
ts_scan:
        jsr dos_close           ; a handle a C64 reset left open; result moot
        ldx #0
        jsr ts_read_slot
        sta ts_slot_st
        ldx #1
        jsr ts_read_slot
        sta ts_slot_st+1
        lda ts_slot_st
        bne @a_bad
        lda ts_slot_st+1
        beq @both
        jsr ts_tolerable        ; A valid, B not: may A be used?
        bcs ts_fail
        bcc @take_a
@both:  sec                     ; both valid: d = gen(B) - gen(A), serial
        lda ts_sgen+2
        sbc ts_sgen
        sta ts_tmp
        lda ts_sgen+3
        sbc ts_sgen+1
        tax
        and #$7F
        ora ts_tmp
        bne @order              ; d = 0 or $8000: neither is newer
        lda #TS_R_TIE
        bne ts_fail
@order: txa
        bmi @take_a             ; d < 0: A is newer
@take_b:
        ldx #1                  ; TS_BUF holds B already
        bne @valid
@a_bad: lda ts_slot_st+1
        bne @neither
        lda ts_slot_st          ; B valid, A not: may B be used?
        jsr ts_tolerable
        bcs ts_fail
        bcc @take_b
@neither:
        lda ts_slot_st          ; neither valid: EMPTY only if both absent
        cmp #TS_SLOT_ABSENT
        bne @nopath
        lda ts_slot_st+1
        cmp #TS_SLOT_ABSENT
        bne ts_fail
@empty:
        lda #$00
        sta ts_gen
        sta ts_gen+1
        lda #$01
        sta ts_slot
        lda #TS_ST_EMPTY
        sta ts_state
        clc
        rts
@nopath:
        cmp #TS_R_NOPATH        ; both slots NOPATH: no folder, or no volume
        bne @jf
        lda ts_slot_st+1
        cmp #TS_R_NOPATH
        bne @np_fail            ; mixed: NOPATH, as master
        lda ts_staged           ; a save's re-scan never creates the folder
        bne @np_fail
        jsr ts_mkdir            ; only a plain OK proves the volume is there
        bcc @empty
@np_fail:
        lda #TS_R_NOPATH
        .byte $2C               ; bit abs: skips the lda below
@moved:
        lda #TS_R_CHANGED       ; A was valid a moment ago, not so now
@jf:    jmp ts_fail
@take_a:                        ; TS_BUF holds B's attempt: read A again.
        ldx #0                  ; ts_forget keeps the generation the order was
        jsr ts_read_slot        ; decided on, where B's was (no longer needed)
        bne @moved
        ldx #1                  ; valid, and still the same generation
:       lda ts_sgen,x
        cmp ts_sgen+2,x
        bne @moved
        dex
        bpl :-
        inx                     ; X = 0: slot A
@valid: stx ts_slot
        txa
        asl
        tay
        lda ts_sgen,y
        sta ts_gen
        lda ts_sgen+1,y
        sta ts_gen+1
        lda #TS_ST_VALID
        sta ts_state
        clc
        rts

; ts_read_slot — X = slot. Reads the slot into TS_BUF and validates it.
; Out: A = TS_SLOT_OK / TS_SLOT_ABSENT / TS_R_* with Z set iff OK;
; ts_sgen[slot] = its generation when OK.
ts_read_slot:
        jsr ts_forget           ; what ts_peek reads must be THIS read's
        lda #<(TS_FILE_MAX + 1) ; one more than fits: a bigger file shows
        ldy #>(TS_FILE_MAX + 1)
        jsr ts_read_file
        bne ts_bad              ; it did not open or did not read
        ldx #3                  ; a file shorter than the header leaves
                                ; stale bytes here: never OK (the size check
                                ; below), and FORMAT, not VERSION (ts_forget
                                ; presets the version byte)
:       lda TS_BUF,x
        cmp ts_hdr0,x
        bne @format
        dex
        bpl :-
        lda TS_BUF+TS_HDR_VER
        cmp #TS_VERSION
        bne @version
        jsr ts_body_len         ; the size check comes before any hashing:
        lda dos_cnt             ; N is unchecked here, and 64 * N from $C000
        cmp dos_len             ; would reach the I/O area
        bne @format
        lda dos_cnt+1
        cmp dos_len+1
        bne @format
        jsr ts_checksum
        ldy #TS_SUM_SIZE-1
:       lda tls_transcript,y
        cmp (zp_ptr),y
        bne @checksum
        dey
        bpl :-
        ldy ts_cur2
        lda TS_BUF+TS_HDR_GEN
        sta ts_sgen,y
        lda TS_BUF+TS_HDR_GEN+1
        sta ts_sgen+1,y
        lda #TS_SLOT_OK
        rts
@format:
        lda #TS_R_FORMAT
        rts
@version:
        lda #TS_R_VERSION
        rts
@checksum:
        lda #TS_R_CHECKSUM
        rts
ts_bad: jmp ts_peek

; ts_read_file — X = the file's letter - 'A' (a slot, or the trust
; bundle's TRUSTED-HOSTS.P), A/Y = the most bytes to read. Reads the file into
; TS_BUF, dos_cnt = the bytes read. Out: A = TS_SLOT_OK with Z set, or
; TS_SLOT_ABSENT / TS_R_NOPATH / TS_R_DOS / TS_R_IO with Z clear.
; On 1.1.0 and 3.14d/3.15a firmware (upstream fixed it later, #1124) a failed
; READ_DATA assigns no status line: it looks like a short file. So
; the size on disk is asked first (FILE_INFO), and a read short of it is IO,
; never a torn slot (which would let the other, older, slot be used).
ts_read_file:
        sta dos_len             ; dos_open keeps it
        sty dos_len+1
        jsr ts_set_name
        lda #<ts_name
        ldx #>ts_name
        ldy #FA_READ
        jsr dos_open
        bcs ts_open_err
        ldx #>TS_INFO           ; A = 0 = <TS_INFO
        jsr dos_info
        bcs @done
        ldx #>TS_BUF            ; and again
        jsr dos_read
        bcs @done
        lda TS_INFO             ; C=0: size - dos_cnt - 1, so C=1 iff the
        sbc dos_cnt             ; read is short of the size
        lda TS_INFO+1
        sbc dos_cnt+1
@done:  ror ts_tmp              ; bit 7 = failed
        jsr dos_close
        bcs @io
        bit ts_tmp
        bmi @io
        lda #TS_SLOT_OK
        rts
@io:    lda #TS_R_IO
        rts
; ts_open_err — a dos_open just failed. A = TS_SLOT_ABSENT / TS_R_NOPATH /
; TS_R_DOS (never zero).
ts_open_err:
        ; "FILE DOESN'T EXIST" / "PATH DOESN'T EXIST": [0] and [5] tell
        ; them apart from each other and from every other string in
        ; FileSystem::get_error_string(). No line at all is a timeout.
        lda uci_status_len
        beq @dos
        lda uci_status_buf+5
        cmp #'D'
        bne @dos
        lda uci_status_buf
        cmp #'F'
        beq @absent
        cmp #'P'
        bne @dos
        lda #TS_R_NOPATH
        rts
@absent:
        lda #TS_SLOT_ABSENT
        rts
@dos:   lda #TS_R_DOS
        rts

; ts_mkdir — CREATE_DIR for the store folder: ts_name cut at the '/' before
; the file name for the call (dos_open, mode 0). Out: C=0 only for plain
; "00,OK" (created). C=1: "FILE EXISTS", "PATH DOESN'T EXIST", a timeout.
ts_mkdir:
        lda #$00
        sta ts_name+TS_DIR_LEN
        tay                     ; mode 0
        lda #<ts_name
        ldx #>ts_name
        jsr dos_open
        lda #'/'                ; (C is untouched)
        sta ts_name+TS_DIR_LEN
        rts

; ts_set_name — X = slot: name the file, ts_cur2 = 2 * slot.
ts_set_name:
        txa
        clc
        adc #'A'
        sta ts_letter
        txa
        asl
        sta ts_cur2
        rts

; ts_body_len — from TS_BUF's N: zp_count = 8 + 64 * N (the checksummed
; body) and dos_len = zp_count + 8 (the whole file).
ts_body_len:
        lda TS_BUF+TS_HDR_N
        lsr
        lsr
        sta zp_count+1
        sta dos_len+1
        lda TS_BUF+TS_HDR_N
        lsr
        ror
        ror
        and #$C0                ; (N & 3) << 6
        tax
        ora #TS_HDR_SIZE
        sta zp_count
        txa
        ora #TS_HDR_SIZE + TS_SUM_SIZE
        sta dos_len
        rts

; ts_checksum — SHA-256 of TS_BUF's header and records into tls_transcript.
; Out: zp_ptr -> the trailer; dos_len = file size.
ts_checksum:
        jsr tls_transcript_init
        jsr ts_body_len
        lda #<TS_BUF
        sta zp_ptr
        lda #>TS_BUF
        sta zp_ptr+1
        jsr tls_transcript_update
        jmp tls_transcript_hash

; ts_find — look ts_key up in TS_BUF. Out: C=0 found, zp_ptr -> the
; record; C=1 absent, zp_ptr -> where record N would go.
ts_find:
        lda #<(TS_BUF + TS_HDR_SIZE)
        sta zp_ptr
        lda #>(TS_BUF + TS_HDR_SIZE)
        sta zp_ptr+1
        ldx TS_BUF+TS_HDR_N
        inx
@rec:   dex
        beq @absent
        ldy #TS_KEY_SIZE-1
@cmp:   lda (zp_ptr),y
        cmp ts_key,y
        bne @skip
        dey
        bpl @cmp
        clc
        rts
@skip:  lda zp_ptr
        clc
        adc #TS_REC_SIZE
        sta zp_ptr
        bcc @rec
        inc zp_ptr+1
        bcs @rec                ; always
@absent:
        sec
        rts

; A fresh store's header; its first four bytes are also the magic.
ts_hdr0:
        .byte TS_MAGIC_0, TS_MAGIC_1, TS_MAGIC_2, TS_MAGIC_3
        .byte TS_VERSION, $00, $00, $00
; The slot's file name; ts_set_name writes the letter.
ts_name:
        .byte TRUST_STORE_PATH_STR
ts_letter:
        .byte 'A', $00

; Resident (LOADER), not in the TRUST group: the group has no room. These read
; and write only resident state and the ring, and call nothing.
.segment "TRUST_RECOVER_CODE"

; ts_forget — before a slot is read: no bytes of an earlier read may pass for
; this one's in ts_peek. The version byte is preset to ours, so that a read
; too short to reach it is never an unknown VERSION. It also copies slot A's
; generation over slot B's: before A is read the second time that is the one
; the order was decided on, and ts_scan compares with it (kept here, resident:
; comb's cold TRUST group has no room). At the other reads the copy is unused:
; a valid B overwrites it, and ts_older_ok guards an unreadable one. X is kept.
ts_forget:
        lda ts_sgen
        sta ts_sgen+2
        lda ts_sgen+1
        sta ts_sgen+3
        lda #TS_VERSION
        sta TS_BUF+TS_HDR_VER
        lda #$00
        sta TS_BUF              ; the magic's first byte
        sta dos_cnt
        sta dos_cnt+1
        rts

; ts_peek — a slot's read failed (A = the reason; ts_cur2 = 2 * slot). Sets
; ts_older_ok, and ts_sgen for the slot, iff its generation can be read:
;   * this read delivered at least the first 7 bytes (magic, version, and both
;     generation bytes), and they are a C6TS version-1 header, and
;   * it delivered fewer bytes than the file has on disk (FILE_INFO, which
;     succeeded, or nothing was read). An over-long file qualifies: the read
;     stops at TS_FILE_MAX + 1.
; A close that failed after a full read is neither. Out: A kept, Z clear.
ts_peek:
        pha
        ldy #$00
        sty ts_older_ok
        cmp #TS_R_IO
        bne @out
        ldx #TS_HDR_VER
@hdr:   lda TS_BUF,x
        cmp ts_ident,x
        bne @out
        dex
        bpl @hdr
        lda dos_cnt+1
        bne @short
        lda dos_cnt
        cmp #TS_HDR_GEN+2
        bcc @out
@short: lda dos_cnt
        cmp TS_INFO
        lda dos_cnt+1
        sbc TS_INFO+1
        bcs @out                ; all of it arrived
        ldx ts_cur2
        lda TS_BUF+TS_HDR_GEN
        sta ts_sgen,x
        lda TS_BUF+TS_HDR_GEN+1
        sta ts_sgen+1,x
        inc ts_older_ok
@out:   pla
        rts

; ts_tolerable — A = the result of the slot beside a valid one. C=0 if the
; valid one may be used; C=1 otherwise, A = the reason.
;   * FORMAT, CHECKSUM (a torn save: a partial file).
;   * ABSENT, only if the valid slot is A at generation 1 (a first save). Else
;     C=1, A = TS_R_IO, and the missing slot's ts_slot_st says IO too.
;   * IO, only if ts_peek read that slot's generation and it is strictly older
;     than the valid slot's in serial order: 1 <= valid - it <= $7FFF. Equal,
;     newer, $8000 apart or unread: fail closed.
; Anything else (NOPATH, DOS, an unknown VERSION) is not a torn write, and that
; slot may be the NEWER one: using the other would roll the store back (S3
; §4.3). The IO case trusts the generation bytes of a read that failed later,
; so "provably older" means "its header says older". One power loss can make a
; NEWER slot say so: on a drive that reorders writes, with clusters smaller
; than the file, the new directory entry may land but not the new first sector
; or cluster chain, leaving this slot's own earlier header on a short file. The
; newer data is lost by then either way.
ts_tolerable:
        cmp #TS_SLOT_ABSENT
        beq @absent
        cmp #TS_R_FORMAT
        beq @ok
        cmp #TS_R_CHECKSUM
        beq @ok
        cmp #TS_R_IO
        bne @no
        ldy ts_older_ok
        beq @no
        ldx #2                  ; X = 2 * the unreadable slot, Y = the valid one
        ldy #0
        lda ts_slot_st
        beq :+
        ldx #0
        ldy #2
:       sec
        lda ts_sgen,y
        sbc ts_sgen,x
        sta ts_tmp
        lda ts_sgen+1,y
        sbc ts_sgen+1,x
        bmi @newer
        ora ts_tmp
        beq @newer              ; equal
@ok:    clc
        rts
@absent:
        lda ts_slot_st          ; 0: A is the valid one, so B is the missing
        ora ts_sgen+1
        bne @gone
        lda ts_sgen
        cmp #1
        beq @ok
@gone:  lda ts_slot_st          ; 0 or ABSENT (1): name the missing slot
        eor #$01
        tax
        lda #TS_R_IO
        sta ts_slot_st,x
@newer: lda #TS_R_IO
@no:    sec
        rts

ts_ident:
        .byte TS_MAGIC_0, TS_MAGIC_1, TS_MAGIC_2, TS_MAGIC_3, TS_VERSION
.assert TS_HDR_VER = 4 && TS_HDR_GEN = 5, error, "ts_peek: header layout"

.segment "TRUST_STORE_BSS"
ts_state:   .res 1              ; TS_ST_*          } contiguous, in this
ts_slot:    .res 1              ; the loaded slot  } order: save
ts_gen:     .res 2              ; its generation   } snapshots all four
ts_reason:  .res 1              ; TS_R_*, valid when FAIL or a call C=1
ts_slot_st: .res 2              ; each slot's TS_SLOT_* / TS_R_* result
ts_sgen:    .res 4              ; each slot's generation, when it was OK
ts_snap:    .res 4
ts_tmp:     .res 1
ts_cur2:    .res 1
ts_target:  .res 1
ts_found:   .res 1              ; 1: ts_rec is the loaded host's record
ts_staged:  .res 1              ; the load's ts_state when ts_rec was staged
ts_older_ok: .res 1             ; 1: the unreadable slot's generation was read
ts_key:     .res TS_KEY_SIZE
ts_rec:     .res TS_REC_SIZE
