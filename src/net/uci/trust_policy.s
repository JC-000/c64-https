; src/net/uci/trust_policy.s — the trust policy's no-connection halves
;
; Issue #155 phase 2, lane L3 (UCI, TRUST_STORE=1). Precedence: build pin
; (only for HTTPS_HOST) > signed bundle > trust on first use. The store's
; I/O is src/net/uci/trust_store.s; the resident hook that runs inside the
; handshake is src/cert_pin.s; the bundle is src/net/uci/trust_bundle.s.
; Modes and verdicts: src/trust_policy.inc.
;
; do_https_get (src/boot.s) calls, in order:
;
;   trust_pre     after the target prompt, BEFORE net_tcp_connect.
;                 Out: C=0 dial, tp_mode set; C=1 do not dial (reported).
;   trust_bundle  (TRUST_BUNDLE=1) checks the bundle trust_pre read.
;   ...           the dial and the handshake; the hook sets cert_pin_status
;   trust_post    after net_tcp_close, on EVERY exit after the dial.
;                 Out: C=0 dial this fetch again, unpinned (tp_mode =
;                 TP_M_UNPINNED); C=1 done. The carry is inverted on
;                 purpose: a cold-bank refusal returns C=1, which must not
;                 read as "redial".
;
; Every keyboard read in the policy is in this file, so none can happen
; while a socket is open: trust_pre returns before the dial and trust_post
; runs after the close (on comb the cold bank refuses both otherwise).
; Each question flushes the key buffer first: an answer typed before the
; question was shown does not count.
;
; trust_pre:
;   * typed host == HTTPS_HOST in a pinned build: TP_M_PIN. No store, no
;     bundle, no prompt, never recorded, never overridden (DECISIONS 11, Q2
;     and Q5): an enforcing pin stays enforcing.
;   * else trust_store_load(tls_hostname):
;       FAIL   "TRUST FAIL nn", then "CONTINUE UNPINNED? Y/N" (Q5). Y:
;              TP_M_UNPINNED for this one fetch, with the UNPINNED banner;
;              anything else: NOT DIALLED. The armed accept is dropped.
;       EMPTY  "TRUST STORE EMPTY" on every GET, then first use.
;       VALID  the host's record: TP_M_STORE. None: TP_M_FIRST.
;     An armed accept survives only if it was armed for THIS host key.
;     Under TRUST_BUNDLE, TRUSTED-HOSTS.P is then read into the ring.
;
; trust_post (only what this attempt earned; tp_mode is cleared on exit):
;   * TP_M_UNPINNED: the banner again, below the result. Never records.
;   * handshake completed (tls_reached_connected: server Finished verified,
;     the name check passed, client Finished sent) with
;       TP_ST_FIRST   (P384_CHAIN: the check's verdict decides first; CHAIN FAIL
;                     records nothing and asks "CONTINUE UNPINNED? Y/N")
;                     record tp_got as TOFU — unless the bundle pin
;                     disagreed (tp_bwarn): then "RECORD KEY? A=YES" (Q3)
;                     and, on A, record it as ACCEPTED;
;       TP_ST_ACCEPT  record tp_got as ACCEPTED (it equals the armed hash);
;       anything else (MATCH, PINWARN) writes nothing.
;   * TP_ST_CHANGED (the store's key differs, no matching accept): print
;     the server's whole 32 B hash, then
;       "ACCEPT ON RETRY? A=YES": arm tp_override = exactly that hash for
;          this host key; the NEXT 'G' for the same host records it only
;          if the server presents that hash again;
;       otherwise "CONTINUE UNPINNED? Y/N" (Q5): Y redials this fetch with
;          TP_M_UNPINNED, which never records.
;   * The armed accept is consumed by every attempt that reaches here,
;     except the one that just armed it.
;
; Placement: TRUST_POLICY_CODE + TRUST_POLICY_RODATA. Resident on uci /
; uci-onchip; on comb they are linked into the cold bank's TRUST group
; beside the store, so the policy calls the store's cold_ts_* bodies
; directly (a cold tenant must never call cold_call: the fetch would
; overwrite it). TRUST_PROMPT_CODE (the shared question, the key reader,
; the hex helpers) rides the same group on comb; under TRUST_BUNDLE the
; group is full, so it is TRUST_PROMPT_RES, resident; under P384_CHAIN (which
; wins over TRUST_BUNDLE) it is TRUST_PROMPT_CRES, resident too. The policy's state is
; resident: TRUST_POLICY_BSS (_RES under TRUST_BUNDLE), in src/cert_pin.s.

.include "constants.inc"
.include "trust_store.inc"
.include "trust_policy.inc"

.import print_string, print_hex4, print_hexn
.import tls_hostname, tls_reached_connected
.import cert_pin_status
.import tp_mode, tp_bwarn, tp_ovr_armed, tp_got, tp_override, tp_ovr_key
.import ts_slot_st, ts_state, ts_reason, ts_key, ts_rec
.import trust_store_lookup
.ifdef P384_CHAIN
.import p384_verdict, p384_reason, p384_print_verdict, p384_body_deny, p384_chained
.endif
.ifdef HTTPS_PIN_SPKI
.import http_host_target
.endif
.ifdef TRUST_BUNDLE
.import ts_read_file
.import tb_found, tb_loaded, tb_noted, TB_FILE_MAX
.endif

.export trust_pre, trust_post

TB_LETTER       = 'P' - 'A'     ; TRUSTED-HOSTS.P, beside the store's TRUSTED-HOSTS.A/.B
KEY_A           = $41           ; PETSCII 'A' / 'Y', unshifted
KEY_Y           = $59
NDX             = $c6           ; KERNAL keyboard buffer count
DISPLAY_LEN     = 12

.ifdef COLD_BANK
; uci-comb: the bodies run from the cold bank's TRUST group. These stubs
; are the public names; cold_call_ui reports a refusal ("COLD BANK FAIL")
; and returns C=1, which both callers read as "stop". A refusal by the
; bank itself (cold_err != 0: a socket in ERROR, a latched DMA timeout)
; skips the body's own clears, so the stub makes the one that must not be
; skipped: the attempt consumes the armed accept and the mode, resident.
.include "cold_bank.inc"
.import cold_call_ui, cold_err
.import cold_ts_load, cold_ts_stage, cold_ts_save
.export cold_tp_pre, cold_tp_post

.segment "CODE"
trust_pre:
        ldy #COLD_E_TP_PRE
        .byte $2C               ; bit abs: skips the ldy below
trust_post:
        ldy #COLD_E_TP_POST
        jsr cold_call_ui
        bcc @out                ; the body ran and said C=0
        lda cold_err
        beq @stop               ; the body ran: its clears are done
        lda #TP_M_NONE
        sta tp_mode
        sta tp_ovr_armed
@stop:  sec
@out:   rts
.assert TP_M_NONE = 0, error, "the refusal clears tp_ovr_armed with TP_M_NONE"

TP_TS_LOAD  = cold_ts_load
TP_TS_STAGE = cold_ts_stage
TP_TS_SAVE  = cold_ts_save
.else
.import trust_store_load, trust_store_stage, trust_store_save
TP_TS_LOAD  = trust_store_load
TP_TS_STAGE = trust_store_stage
TP_TS_SAVE  = trust_store_save
.endif

.segment "TRUST_POLICY_CODE"

; =============================================================================
; trust_pre — see the header.
; =============================================================================
.ifdef COLD_BANK
cold_tp_pre:
.else
trust_pre:
.endif
        lda #0
        sta cert_pin_status
        sta tp_bwarn
        sta tp_mode             ; refuse, until a mode is chosen below
.ifdef TRUST_BUNDLE
        sta tb_found
        sta tb_loaded
.endif
.ifdef HTTPS_PIN_SPKI
        jsr tp_is_build_host
        bne @store
        sta tp_ovr_armed        ; A = 0: an accept never reaches a pin
        lda #TP_M_PIN
        sta tp_mode
        lda #<tp_pin_msg
        ldy #>tp_pin_msg
        jsr print_string
        clc
        rts
@store:
.endif
        lda #<tls_hostname
        ldx #>tls_hostname
        jsr TP_TS_LOAD
        jsr tp_slot_notice      ; keeps C
        bcc @loaded
        ; Fail closed (S3 §4.3) unless the operator overrides this one
        ; fetch (DECISIONS 11, Q5). Either way the armed accept is gone.
        lda #0
        sta tp_ovr_armed
        lda #<tp_fail_msg       ; "TRUST FAIL nn"
        ldy #>tp_fail_msg
        jsr tp_msg_reason
        jsr tp_ask_unpinned
        bcc @ret                ; Y: dial this one fetch, unpinned
        lda #<tp_nodial_msg
        ldy #>tp_nodial_msg
        jsr print_string
        sec
@ret:   rts
@loaded:
        ; An armed accept belongs to one host key: any other host drops it.
        ldx #TS_KEY_SIZE-1
@ovr:   lda ts_key,x
        cmp tp_ovr_key,x
        bne @disarm
        dex
        bpl @ovr
        bmi @armed_ok           ; always
@disarm:
        lda #0
        sta tp_ovr_armed
@armed_ok:
        lda ts_state
        cmp #TS_ST_EMPTY
        bne @lookup
        lda #<tp_empty_msg      ; every GET: a deleted store stays visible
        ldy #>tp_empty_msg
        jsr print_string
@lookup:
        jsr trust_store_lookup
        bcc @known
        lda #TP_M_FIRST
        sta tp_mode
        lda #<tp_new_msg
        ldy #>tp_new_msg
        jsr print_string
        jmp @bundle
@known:
        lda #TP_M_STORE
        sta tp_mode
        lda #<tp_known_msg
        ldy #>tp_known_msg
        jsr print_string
        lda #<(ts_rec + TS_REC_SPKI)
        ldy #>(ts_rec + TS_REC_SPKI)
        jsr tp_hex4_cr
        lda tp_ovr_armed
        beq @bundle
        lda #<tp_armed_msg      ; "ACCEPT ARMED xxxxxxxx"
        ldy #>tp_armed_msg
        jsr print_string
        lda #<tp_override
        ldy #>tp_override
        jsr tp_hex4_cr
@bundle:
.ifdef TRUST_BUNDLE
        ; TRUSTED-HOSTS.P into the ring, for trust_bundle. The store image the
        ; ring held is already consumed into ts_rec.
        ldx #TB_LETTER
        lda #<(TB_FILE_MAX + 1) ; one more than fits: a bigger file shows
        ldy #>(TB_FILE_MAX + 1)
        jsr ts_read_file
        bne @no_bundle
        inc tb_loaded
        bne @dial               ; always
@no_bundle:
        cmp #TS_SLOT_ABSENT
        bne @bundle_err
        lda tb_noted            ; absent: say so once per boot
        bne @dial
        inc tb_noted
        lda #<tp_nobundle_msg
        ldy #>tp_nobundle_msg
        jsr print_string
        jmp @dial
@bundle_err:
        sta tp_tmp
        lda #<tp_bundle_rd_msg  ; "BUNDLE READ FAIL nn"
        ldy #>tp_bundle_rd_msg
        jsr print_string
        lda #<tp_tmp
        ldy #>tp_tmp
        jsr tp_hex1_cr
.endif
@dial:
        clc
        rts

; =============================================================================
; trust_post — see the header.
; =============================================================================
.ifdef COLD_BANK
cold_tp_post:
.else
trust_post:
.endif
.ifdef P384_CHAIN
        lda #0                  ; this run decides; boot set 1 in case it never runs
        sta p384_body_deny
        sta p384_chained
.endif
        lda tp_mode
        cmp #TP_M_UNPINNED
        bne @not_unpinned
        jsr tp_unpinned_banner  ; below the result, where it is read
@done:
        lda #0                  ; the armed accept was this attempt's
        sta tp_ovr_armed
@keep_armed:
        lda #TP_M_NONE
        sta tp_mode             ; nothing is sticky
        sec
        rts
@not_unpinned:
        lda tls_reached_connected
        beq @refused
        lda cert_pin_status
        cmp #TP_ST_ACCEPT
.ifdef P384_CHAIN
        beq @acc_chain
.else
        beq @accepted
.endif
        cmp #TP_ST_FIRST
        bne @done               ; MATCH / PINWARN: nothing to write
.ifdef P384_CHAIN
        jsr tp_chain_gate       ; the check's verdict decides whether to record
        bcc @allowed
        jsr tp_first_denied     ; no record, no body; CHAIN FAIL may continue unpinned
        bcs @done
        rts                     ; C=0: redial, unpinned
@allowed:
.endif
.ifdef TRUST_BUNDLE
        lda tp_bwarn
        beq @tofu
        lda #<tp_record_q_msg   ; Q3: the bundle disagreed at first use
        ldy #>tp_record_q_msg
        jsr print_string
        jsr tp_getkey
        cmp #KEY_A
        beq @accepted
        lda #<tp_notrec_msg
        ldy #>tp_notrec_msg
        jsr print_string
        jmp @done
@tofu:
.endif
        lda #TS_MODE_TOFU
        .byte $2C               ; bit abs: skips the lda below
@accepted:
        lda #TS_MODE_ACCEPTED
        jsr tp_record
        jmp @done

.ifdef P384_CHAIN
@acc_chain:                     ; armed under CHAIN OK (2) records as CA-verified
        lda tp_ovr_armed
        and #2
        lsr
        sta p384_chained
        jmp @accepted
.endif

@refused:
        lda cert_pin_status
        cmp #TP_ST_CHANGED      ; only the store mode sets it
        bne @done
        jsr tp_changed          ; shows, asks, arms
        bcs @keep_armed         ; as the operator left it
        rts                     ; C=0: redial, unpinned

; tp_changed — after a KEY CHANGED refusal: show the server's whole hash
; (32 bits of it is grindable), then "ACCEPT ON RETRY? A=YES"; on A arm
; tp_override = exactly that hash for exactly this host key. Otherwise
; "CONTINUE UNPINNED? Y/N". Out: C=0 redial unpinned (tp_mode set); C=1
; done, tp_ovr_armed != 0 only if armed here.
tp_changed:
        lda tp_ovr_armed
        beq @show
        lda #<tp_notseen_msg    ; armed, and the server sent another key
        ldy #>tp_notseen_msg
        jsr print_string
@show:  lda #0                  ; the old accept is spent either way
        sta tp_ovr_armed
        lda #<tp_server_msg
        ldy #>tp_server_msg
        jsr print_string
        lda #<tp_got
        ldy #>tp_got
        jsr @half
        lda #<(tp_got + TP_HASH_LEN/2)
        ldy #>(tp_got + TP_HASH_LEN/2)
        jsr @half
.ifdef P384_CHAIN
        jsr tp_chain_offer      ; the verdict, and the accept question if it allows one
        bcc :+                  ; C=0: Y
.else
        lda #<tp_accept_q_msg   ; "ACCEPT ON RETRY? A=YES"
        ldy #>tp_accept_q_msg
        jsr print_string
        jsr tp_getkey
        cmp #KEY_A
        beq :+
.endif
        jmp tp_ask_unpinned
:
        ldx #TP_HASH_LEN-1      ; arm: exactly the hash just shown...
@arm:   lda tp_got,x
        sta tp_override,x
        dex
        bpl @arm
        ldx #TS_KEY_SIZE-1      ; ...for exactly this host key
@armk:  lda ts_key,x
        sta tp_ovr_key,x
        dex
        bpl @armk
        inc tp_ovr_armed
.ifdef P384_CHAIN
        lda p384_verdict        ; armed under CHAIN OK: 2, so the redial records it as such
        cmp #PV_OK
        bne :+
        inc tp_ovr_armed
:
.endif
        lda #<tp_armed_ok_msg
        ldy #>tp_armed_ok_msg
        jsr print_string
        sec
        rts
@half:  ldx #TP_HASH_LEN/2
        jmp tp_hexn_cr

.ifdef P384_CHAIN
.segment "TRUST_CHAIN_CODE"
; tp_chain_gate — first use, handshake completed: print the check's outcome and
; decide. C=0 record the key; C=1 do not. CHAIN OK records; CHAIN FAIL never
; does; NOT CHECKED (anything else, a check that did not run included) asks,
; and only Y records: RETURN or any other key is N.
tp_chain_gate:
        jsr p384_print_verdict  ; A = verdict
        cmp #PV_OK
        beq @yes
        cmp #PV_FAIL
        beq @no
        jsr tp_nv_head
        lda #<tp_trust_q_msg
        ldy #>tp_trust_q_msg
        bne tp_ask_yn           ; always
@yes:   inc p384_chained        ; recorded as CA-verified
        clc
        rts
@no:    sec
        rts

; tp_first_denied — first use, the check said no (CHAIN FAIL, or N to NOT CHECKED):
; the body stays withheld and nothing is recorded. After a CHAIN FAIL the
; operator is not left at a dead end (a wrong clock, or a certificate this strict
; parser refuses, would make the host unreachable): "CONTINUE UNPINNED? Y/N",
; default N. Out: C=0 redial unpinned (tp_mode set; nothing recorded; the
; withheld body of THIS dial is never shown, the redial's is); C=1 done.
tp_first_denied:
        inc p384_body_deny
        lda #<tp_notrec_msg
        ldy #>tp_notrec_msg
        jsr print_string
        lda p384_verdict
        cmp #PV_FAIL
        bne @n
        jmp tp_ask_unpinned
@n:     sec
        rts

; tp_chain_offer — KEY CHANGED: print the outcome and, where one is allowed,
; ask whether to accept. C=0 Y; C=1 no question was asked, or not Y. CHAIN OK
; here means only that a CA-signed certificate for this name carries the new
; key: the handshake stopped at the pin check, so the server has not proven it
; holds it. The redial does.
tp_chain_offer:
        jsr p384_print_verdict
        cmp #PV_OK
        beq @ok
        cmp #PV_FAIL
        beq @no                 ; a failed check offers no accept
        lda p384_reason
        cmp #PR_NAME
        beq @no                 ; neither does a certificate for another host
        ; the stored key was CA-verified: an unchecked replacement is a downgrade
        lda ts_rec + TS_REC_FLAGS
        and #TS_F_CHAINED
        beq @plain
        lda #<tp_prevca_msg
        ldy #>tp_prevca_msg
        jsr print_string
        sec
        rts
@plain: jsr tp_nv_head
        lda #<tp_acc_q_msg
        ldy #>tp_acc_q_msg
        bne tp_ask_yn           ; always
@ok:    lda #<tp_signed_msg
        ldy #>tp_signed_msg
        bne tp_ask_yn           ; always
@no:    sec
        rts

; tp_nv_head — "CA NOT VERIFIED nn" and RETURN, nn = why it was not (RN_*, as
; "CHAIN FAIL nn" shows RR_*: a missing file, a bad ring hash and an unpinned
; issuer must not look alike). The question follows on its own line.
tp_nv_head:
        lda #<tp_nv_msg
        ldy #>tp_nv_msg
        jsr print_string
        lda #<p384_reason
        ldy #>p384_reason
        jmp tp_hex1_cr

; tp_ask_yn — A/Y = the question: ask it, one key. C=0 only for Y.
tp_ask_yn:
        jsr print_string
        jsr tp_getkey
        cmp #KEY_Y
        beq @y
        sec
        rts
@y:     clc
        rts
.segment "TRUST_POLICY_CODE"
.endif

; tp_record — A = TS_MODE_*: build ts_rec for this host from tp_got, stage
; it and save it; report the outcome. The store's load from trust_pre is
; still the current one: nothing touches the store in between.
tp_record:
        sta ts_rec + TS_REC_MODE
        ldx #TP_HASH_LEN-1
@spki:  lda tp_got,x
        sta ts_rec + TS_REC_SPKI,x
        dex
        bpl @spki
        lda #0
.ifndef P384_CHAIN
        sta ts_rec + TS_REC_FLAGS
.endif
        sta ts_rec + TS_REC_USES
        sta ts_rec + TS_REC_USES+1
.ifdef P384_CHAIN
        lda p384_chained        ; TS_F_CHAINED iff recorded under CHAIN OK
        sta ts_rec + TS_REC_FLAGS
.endif
        ldx #0                  ; display: the host's first 12 bytes,
        ldy #$FF                ;  zero-padded (Y = 0 once it ends)
@disp:  lda tls_hostname,x
        bne :+
        tay
:       cpy #0
        bne :+
        tya
:       sta ts_rec + TS_REC_DISPLAY,x
        inx
        cpx #DISPLAY_LEN
        bne @disp
        lda #<ts_rec            ; the store forces the host key to ts_key
        ldx #>ts_rec
        jsr TP_TS_STAGE
        jsr TP_TS_SAVE
        bcs @fail
        lda #<tp_recorded_msg
        ldy #>tp_recorded_msg
        jsr print_string
        lda #<tp_got
        ldy #>tp_got
        jmp tp_hex4_cr
@fail:
        lda ts_reason
        cmp #TS_R_FULL
        bne @err
        lda #<tp_full_msg       ; no eviction: the operator decides
        ldy #>tp_full_msg
        jmp print_string
@err:
        lda #<tp_savefail_msg
        ldy #>tp_savefail_msg
tp_msg_reason:                  ; A/Y = a message ending in the store's reason
        jsr print_string
        lda #<ts_reason
        ldy #>ts_reason
        jmp tp_hex1_cr

tp_tmp:         .byte 0         ; written before it is read, every call

; The messages: their own segment, so the uci cfg can put them where the
; room is. On comb they ride the TRUST group with the code (cfg).
.segment "TRUST_POLICY_RODATA"

tp_empty_msg:   .byte "TRUST STORE EMPTY", $0d, 0
tp_new_msg:     .byte "TRUST: NEW HOST", $0d, 0
tp_known_msg:   .byte "TRUST: KNOWN KEY ", 0
tp_armed_msg:   .byte "ACCEPT ARMED ", 0
tp_fail_msg:    .byte "TRUST FAIL ", 0
tp_nodial_msg:  .byte "NOT DIALLED", $0d, 0
tp_recorded_msg: .byte "KEY RECORDED ", 0
tp_full_msg:    .byte "TRUST STORE FULL", $0d, 0
tp_savefail_msg: .byte "TRUST SAVE FAIL ", 0
tp_notseen_msg: .byte "ACCEPTED KEY NOT SEEN", $0d, 0
tp_server_msg:  .byte "SERVER KEY:", $0d, 0
tp_accept_q_msg: .byte "ACCEPT ON RETRY? A=YES ", 0
tp_armed_ok_msg: .byte "ACCEPT ARMED: G, SAME HOST", $0d, 0
.ifdef TRUST_BUNDLE
tp_record_q_msg: .byte "RECORD KEY? A=YES ", 0
tp_notrec_msg:  .byte "KEY NOT RECORDED", $0d, 0
tp_nobundle_msg: .byte "NO BUNDLE", $0d, 0
tp_bundle_rd_msg: .byte "BUNDLE READ FAIL ", 0
.endif
.ifdef P384_CHAIN
tp_nv_msg:      .byte "CA NOT VERIFIED ", 0
tp_trust_q_msg: .byte "TRUST THIS KEY? Y/N ", 0
tp_acc_q_msg:   .byte "ACCEPT? Y/N ", 0
tp_prevca_msg:  .byte "PREVIOUS KEY WAS CA-VERIFIED", $0d, 0
tp_signed_msg:  .byte "NEW KEY IS CA-SIGNED. ACCEPT? Y/N ", 0
.ifndef TRUST_BUNDLE
tp_notrec_msg:  .byte "KEY NOT RECORDED", $0d, 0
.endif
.endif

; =============================================================================
; TRUST_PROMPT_CODE: the shared question, the key reader and the hex
; helpers. Called only from trust_pre / trust_post, so on comb they can
; ride the cold TRUST group with them; under TRUST_BUNDLE that group is
; full and they are TRUST_PROMPT_RES, resident; under P384_CHAIN they are
; TRUST_PROMPT_CRES instead (the cfgs place all three).
; =============================================================================
.ifdef P384_CHAIN
.segment "TRUST_PROMPT_CRES"
.elseif .defined(TRUST_BUNDLE)
.segment "TRUST_PROMPT_RES"
.else
.segment "TRUST_PROMPT_CODE"
.endif

; tp_ask_unpinned — "CONTINUE UNPINNED? Y/N". C=0 and tp_mode =
; TP_M_UNPINNED (banner shown) on Y; C=1 otherwise.
tp_ask_unpinned:
        lda #<tp_unpinned_q_msg
        ldy #>tp_unpinned_q_msg
        jsr print_string
        jsr tp_getkey
        cmp #KEY_Y
        sec
        bne @no
        lda #TP_M_UNPINNED
        sta tp_mode
        jsr tp_unpinned_banner
        clc
@no:    rts

tp_unpinned_banner:
        lda #<tp_unpinned_msg
        ldy #>tp_unpinned_msg
        jmp print_string

; tp_getkey — flush the key buffer, wait for one key, echo it and a
; RETURN. Out: A = the key (PETSCII).
tp_getkey:
        lda #0
        sta NDX                 ; only a key typed after the question
@wait:  jsr getin
        beq @wait
        pha
        cmp #$20                ; echo printable keys only: a CLR or a
        bcc @cr                 ;  colour key must not wipe the evidence
        cmp #$60
        bcs @cr
        jsr chrout
@cr:    jsr tp_cr
        pla
        rts

; tp_hex4_cr / tp_hex1_cr — 4 bytes / 1 byte at A/Y in hex, then RETURN.
tp_hex4_cr:
        jsr print_hex4
        jmp tp_cr
tp_hex1_cr:
        ldx #1
tp_hexn_cr:
        jsr print_hexn
tp_cr:  lda #$0d
        jmp chrout

.ifdef HTTPS_PIN_SPKI
; tp_is_build_host — Z=1 iff tls_hostname is HTTPS_HOST, A-Z folded on
; both sides (the RETURN default copies the build string verbatim).
; Out: A = 0 when Z=1.
tp_is_build_host:
        ldy #$FF
@c:     iny
        lda http_host_target,y
        jsr @fold
        sta tp_fold_tmp
        lda tls_hostname,y
        jsr @fold
        cmp tp_fold_tmp
        bne @out
        cmp #0
        bne @c
@out:   rts
@fold:  cmp #'A'
        bcc :+
        cmp #'Z'+1
        bcs :+
        ora #$20
:       rts

tp_fold_tmp:    .byte 0         ; written before it is read
tp_pin_msg:     .byte "TRUST: BUILD PIN", $0d, 0
.endif

tp_unpinned_q_msg: .byte "CONTINUE UNPINNED? Y/N ", 0
tp_unpinned_msg:   .byte "** UNPINNED: KEY NOT CHECKED **", $0d, 0

; tp_slot_notice — name each slot the load found unreadable (TS_R_IO), whether
; it then failed or passed it over. Keeps the flags. Resident (NET_CODE): the
; TRUST group has no room.
.segment "TRUST_NOTICE_CODE"
tp_slot_notice:
        php
        bcc @say
        lda ts_reason           ; BUSY: no slot was read, ts_slot_st is stale
        cmp #TS_R_BUSY
        beq @out
@say:   lda ts_slot_st
        ldx #'A'
        jsr @one
        lda ts_slot_st+1
        ldx #'B'
        jsr @one
@out:   plp
        rts
@one:   cmp #TS_R_IO
        bne @skip
        stx tp_slot_letter
        lda #<tp_slot_msg
        ldy #>tp_slot_msg
        jmp print_string
@skip:  rts
tp_slot_msg:    .byte "TRUSTED-HOSTS."
tp_slot_letter: .byte "A UNREADABLE", $0d, 0
