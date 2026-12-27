#!/usr/bin/env python3
"""tools/mutate_trust_policy.py — break the trust policy on purpose (#155, L3).

tools/test_trust_policy_6502.py claims to catch each way the policy could
quietly stop protecting anyone. This checks that claim: it applies one
plausible weakening at a time to the 6502 source, rebuilds, runs the
scenarios that should notice, and requires them to go RED. A mutant that
survives is a guarantee the suite does not actually make.

The source is edited in place in this checkout and restored afterwards
(also on error or Ctrl-C), so run it on a clean tree you own:

    python3 tools/mutate_trust_policy.py            # every mutant
    python3 tools/mutate_trust_policy.py 3 7        # just these (1-based)

Exit 0 every mutant killed (and the unmutated baseline passed), 1 otherwise.
"""
from __future__ import annotations

import hashlib
import os
import subprocess
import sys
from pathlib import Path

REPO = Path(__file__).resolve().parent.parent
TEST = "tools/test_trust_policy_6502.py"
STORE_TEST = "tools/test_trust_store_6502.py"  # run for scenario "store"
IMAGE = os.environ.get("C64_MUT_IMAGE", "onchip-pinned")  # pin + bundle + store
HOOK = "src/cert_pin.s"
POLICY = "src/net/uci/trust_policy.s"
BUNDLE = "src/net/uci/trust_bundle.s"
STORE = "src/net/uci/trust_store.s"
DOS = "src/net/uci/uci_dos.s"
CMD = "src/net/uci/uci_cmd.s"

#: (what the weaker policy does, scenarios that must go red,
#:  [(file, find, replace)][, image -- default IMAGE])
MUTANTS = [
    ("RUN after Q keeps an armed accept", "sc_restart",
     [("src/boot.s", "        jsr trust_state_init    ; RUN after 'Q' must not inherit an accept\n", "")]),
    ("a cold-bank refusal of trust_post leaves the accept armed", "sc_bank_refuses_post",
     [(POLICY, "        lda #TP_M_NONE\n        sta tp_mode\n        sta tp_ovr_armed\n@stop:",
               "        lda #TP_M_NONE\n        nop\n        nop\n        nop\n        nop\n        nop\n        nop\n@stop:")],
     "comb"),
    ("a resident stub calls into the cold TRUST group (the prompt)", "sc_bank_refuses_post",
     [(POLICY, "        sta tp_ovr_armed\n@stop:  sec",
               "        sta tp_ovr_armed\n        jsr tp_unpinned_banner\n@stop:  sec")],
     "comb"),
    ("a bundle mismatch is flagged with A, which may be $00", "sc_bundle",
     [(HOOK, "        lda #1                          ; NOT A: on a mismatch tp_cmp_got\n",
             "        nop\n        nop\n")]),
    ("an armed accept takes ANY key, not the armed hash", "sc_accept_exact",
     [(HOOK, "        jsr tp_cmp_got\n        bne @changed\n",
             "        jsr tp_cmp_got\n        nop\n        nop\n")]),
    ("hash compares check only the first 4 bytes", "sc_near_collision",
     [(HOOK, "        ldy #TP_HASH_LEN-1\n@c:", "        ldy #3\n@c:")]),
    ("hash compares stop after the last 4 bytes", "sc_near_collision",
     [(HOOK, "        dey\n        bpl @c\n        lda #0                          ; Z=1",
             "        dey\n        cpy #28\n        bcs @c\n        lda #0                          ; Z=1")]),
    ("cert_pin_require lets a refused verdict send Finished", "sc_interlock",
     [(HOOK, "        bmi :+                          ; refused (TP_ST_CHANGED/_REFUSED)\n",
             "        nop\n        nop\n")]),
    ("the hook accepts a connection trust_pre never prepared", "sc_no_trust_pre",
     [(HOOK, "@refuse:                                ; TP_M_NONE, or not a P-256 window\n"
             "        lda #TP_ST_REFUSED",
             "@refuse:\n        lda #TP_ST_FIRST")]),
    ("a changed key is recorded anyway", "sc_changed_refused",
     [(POLICY, "        jsr tp_changed          ; shows, asks, arms",
               "        lda #TS_MODE_TOFU\n        jsr tp_record\n        jsr tp_changed")]),
    ("an accept armed for one host survives a GET for another", "sc_accept_other_host",
     [(POLICY, "        cmp tp_ovr_key,x\n        bne @disarm",
               "        cmp tp_ovr_key,x\n        nop\n        nop")]),
    ("an UNPINNED fetch records the key", "sc_store_fail,sc_changed_unpinned",
     [(POLICY, "        cmp #TP_M_UNPINNED\n        bne @not_unpinned",
               "        cmp #$FF\n        bne @not_unpinned"),
      (POLICY, "        cmp #TP_ST_FIRST\n        bne @done",
               "        cmp #TP_ST_UNPINNED+1\n        bcs @done")]),
    ("a key typed ahead answers the question", "sc_type_ahead",
     [(POLICY, "        sta NDX                 ; only", "        bit NDX                 ; only")]),
    ("the build pin's host goes to the store", "sc_build_pin",
     [(POLICY, "        jsr tp_is_build_host\n        bne @store",
               "        jsr tp_is_build_host\n        jmp @store")]),
    ("a failed name check still records", "sc_name_fail",
     [(POLICY, "        lda tls_reached_connected\n        beq @refused",
               "        lda #1\n        beq @refused")]),
    ("a store failure dials without the operator's Y", "sc_store_fail",
     [(POLICY, "        jsr tp_ask_unpinned\n        bcc @ret",
               "        jsr tp_ask_unpinned\n        clc\n        bcc @ret")]),
    ("a bundle mismatch at first use is recorded without asking", "sc_bundle",
     [(POLICY, "        lda tp_bwarn\n        beq @tofu", "        lda #0\n        beq @tofu")]),
    ("a bundle whose signature fails is used", "sc_bundle",
     [(BUNDLE, "        bcc :+\n        lda #TB_V_BAD", "        bcc :+\n        lda #TB_V_GOOD")]),
    ("the generation floor is not checked", "sc_bundle",
     [(BUNDLE, "        sbc #>TRUST_BUNDLE_GEN_FLOOR\n        bcs @lookup",
               "        sbc #>TRUST_BUNDLE_GEN_FLOOR\n        jmp @lookup")]),
    ("the bundle's exact size is not checked", "sc_bundle",
     [(BUNDLE, "        cpx dos_cnt             ; exactly: no slack either way\n        bne @bad_format",
               "        cpx dos_cnt\n        nop\n        nop")]),
    ("the bundle's keys need not ascend", "sc_bundle",
     [(BUNDLE, "        bcc @bad_format         ; descending", "        bcc @next")]),
    ("a cached verdict is reused for a different file", "sc_bundle",
     [(BUNDLE, "        cmp tb_digest,x\n        bne @fresh", "        cmp tb_digest,x\n        nop\n        nop")]),
    ("a store FAIL leaves the accept armed", "sc_store_fail_disarms",
     [(POLICY, "        lda #0\n        sta tp_ovr_armed\n        lda #<tp_fail_msg",
               "        lda #0\n        nop\n        nop\n        nop\n        lda #<tp_fail_msg")]),
    ("a read short of the file's size is accepted", "store",
     [(STORE, "        sbc dos_cnt+1\n@done:", "        sbc dos_cnt+1\n        clc\n@done:")]),
    ("a failed size query is ignored", "store",
     [(STORE, "        jsr dos_info\n        bcs @done", "        jsr dos_info\n        nop\n        nop")]),
    ("a complete read is called short", "store",
     [(STORE, "        sbc dos_cnt             ; read", "        sbc #$00                ; read")]),
    ("the size compare ignores the count's high byte", "store",
     [(STORE, "        sbc dos_cnt+1\n@done:", "        sbc #$00\n@done:")]),
    ("a stale status force reaches the next DOS command", "store",
     [(DOS, "        sta uci_status_force    ; a force", "        ; (dropped)             ; a force")]),
    ("a failed close after a read is ignored", "store",
     [(STORE, "        jsr dos_close\n        bcs @io\n        bit ts_tmp", "        jsr dos_close\n        bit ts_tmp")]),
    ("a failed re-read of slot A is ignored", "store",
     [(STORE, "where B's was (no longer needed)\n        bne @moved\n", "where B's was (no longer needed)\n")]),
    ("the re-read's generation is not compared", "store",
     [(STORE, "        cmp ts_sgen+2,x\n        bne @moved\n", "        cmp ts_sgen+2,x\n")]),
    ("only the low byte of the re-read's generation is compared", "store",
     [(STORE, "        ldx #1                  ; valid, and still", "        ldx #0                  ; valid, and still")]),
    ("only the high byte of the re-read's generation is compared", "store",
     [(STORE, "        dex\n        bpl :-\n        inx                     ; X = 0: slot A\n",
              "        ldx #0\n")]),
    ("a missing slot is believed beside any generation", "store",
     [(STORE, "@absent:\n        lda ts_slot_st", "@absent:\n        jmp @ok\n        lda ts_slot_st")]),
    ("the generation's high byte is ignored for a missing slot", "store",
     [(STORE, "        ora ts_sgen+1\n        bne @gone", "        bne @gone")]),
    ("a missing slot A is believed beside B at generation 1", "store",
     [(STORE, "        lda ts_slot_st          ; 0: A is the valid one", "        lda #0                  ; 0: A is the valid one")]),
    ("a missing slot is not named", "sc_slot_notice",
     [(STORE, "        sta ts_slot_st,x\n", "")]),
    ("a short slot's stale version byte is believed", "store",
     [(STORE, "        sta TS_BUF+TS_HDR_VER\n        lda #$00\n", "        lda #$00\n")]),
    ("an empty status drain leaves the force armed", "store",
     [(CMD, "        beq @dst_disarm             ; A = 0\n", "        beq @dst_commit_done\n")]),
    ("the re-read's generation is not compared beside an unusable B", "store",
     [(STORE, "        ldx #1                  ; valid, and still",
              "        lda ts_slot_st+1\n        beq *+7\n        ldx #0\n        jmp @valid\n"
              "        ldx #1                  ; valid, and still")]),
    ("the low byte of A's generation is not kept for the re-read", "store",
     [(STORE, "        sta ts_sgen+2\n        lda ts_sgen+1\n", "        lda ts_sgen+1\n")]),
    ("the high byte of A's generation is not kept for the re-read", "store",
     [(STORE, "        sta ts_sgen+3\n        lda #TS_VERSION", "        lda #TS_VERSION")]),
    ("an empty status drain drops the held line", "store",
     [(CMD, "        sta uci_status_force        ; the force was for this drain: drop it\n",
            "        sta uci_status_force        ; the force was for this drain: drop it\n        sta uci_status_len\n")]),
    ("an equal generation counts as older", "store",
     [(STORE, "        beq @newer              ; equal\n", "")]),
    ("a newer unreadable slot is passed over", "store",
     [(STORE, "        bmi @newer\n        ora ts_tmp", "        nop\n        nop\n        ora ts_tmp")]),
    ("the generation bytes need not have arrived", "store",
     [(STORE, "        cmp #TS_HDR_GEN+2\n        bcc @out\n", "")]),
    ("a fully read slot is passed over", "store",
     [(STORE, "        bcs @out                ; all of it arrived\n", "")]),
    ("an unreadable slot's header is not checked", "store",
     [(STORE, "        cmp ts_ident,x\n        bne @out", "        cmp ts_ident,x\n        nop\n        nop")]),
    ("no valid other slot is required", "store",
     [(STORE, "        bne @neither\n        lda ts_slot_st          ; B valid", "        nop\n        nop\n        lda ts_slot_st          ; B valid")]),
    ("the unreadable slot is not named", "sc_slot_notice",
     [(POLICY, "        jsr tp_slot_notice      ; keeps C\n", "")]),
    ("the evidence of an earlier load is kept", "store",
     [(STORE, "        sty ts_older_ok\n", "")]),
    ("a torn slot is named as unreadable", "sc_slot_notice",
     [(POLICY, "@one:   cmp #TS_R_IO\n        bne @skip",
               "@one:   cmp #TS_R_FORMAT+1\n        bcs @skip\n        cmp #TS_R_IO\n        bcc @skip")]),
]


def run_test(scenarios: str, image: str = IMAGE) -> int:
    env = dict(os.environ, C64_TP_IMAGES=image, C64_TP_SCENARIOS=scenarios,
               PYTHONDONTWRITEBYTECODE="1")
    test = STORE_TEST if scenarios == "store" else TEST
    p = subprocess.run([sys.executable, test], cwd=REPO, env=env,
                       capture_output=True, text=True)
    return p.returncode


def main(argv) -> int:
    picks = [int(a) for a in argv] or list(range(1, len(MUTANTS) + 1))
    files = {f for m in MUTANTS for f, _, _ in m[2]}
    original = {f: (REPO / f).read_text() for f in files}
    every = ",".join(sorted({s for m in MUTANTS for s in m[1].split(",")} - {"store"}))
    rc = max([run_test(every, im) for im in sorted({IMAGE} | {m[3] for m in MUTANTS if len(m) > 3})]
             + [run_test("store")])
    print(f"baseline (unmutated, {every}): exit {rc}")
    if rc != 0:
        print("baseline is not green: nothing below would mean anything")
        return 1
    survived = []
    try:
        for i in picks:
            what, scen, edits = MUTANTS[i - 1][:3]
            image = MUTANTS[i - 1][3] if len(MUTANTS[i - 1]) > 3 else IMAGE
            for f in files:
                (REPO / f).write_text(original[f])
            for f, find, repl in edits:
                text = (REPO / f).read_text()
                if text.count(find) != 1:
                    print(f"  [{i}] STALE: {find!r} found {text.count(find)}x in {f}")
                    survived.append(i)
                    break
                (REPO / f).write_text(text.replace(find, repl))
            else:
                rc = run_test(scen, image)
                verdict = {1: "killed", 0: "SURVIVED", 2: "DID NOT BUILD"}.get(rc, f"exit {rc}")
                prg = REPO / "build" / "c64-https.prg"   # the last image built
                sha = hashlib.sha256(prg.read_bytes()).hexdigest()[:16] if prg.is_file() else "-"
                print(f"  [{i}] {verdict:13} {what}  ({scen})  prg {sha}")
                if rc != 1:
                    survived.append(i)
    finally:
        for f in files:
            (REPO / f).write_text(original[f])
    print(f"{len(picks) - len(survived)}/{len(picks)} mutants killed")
    return 1 if survived else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
