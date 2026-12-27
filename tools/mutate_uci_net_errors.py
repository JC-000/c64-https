#!/usr/bin/env python3
"""mutate_uci_net_errors.py - undo each UCI net error-path fix, prove a test notices.

Each mutant edits src/net/uci/net.s (every edit must match exactly once),
rebuilds the uci onchip image from clean and runs
tools/test_uci_abort_recovery.py (or the suite the mutant names). A mutant is KILLED only if the NAMED test
fails; any other failure, a pass, or a failed build is reported and makes the
tool exit 1. The source is restored in a finally block and the control is
rebuilt and re-run at the end.

    python3 tools/mutate_uci_net_errors.py            # all mutants
    python3 tools/mutate_uci_net_errors.py N03 N11    # some
    python3 tools/mutate_uci_net_errors.py --list

Needs a toolchain, no VICE. Builds in THIS checkout (overwrites build/): run
it in a scratch worktree. `make clean` before every build, so a same-second
edit cannot link a stale object.
"""

import hashlib
import subprocess
import sys
from pathlib import Path

REPO = Path(__file__).resolve().parent.parent
NET = REPO / "src/net/uci/net.s"
PRG = REPO / "build/c64-https.prg"
BUILD = ["make", "BACKEND=uci", "USE_NISTCURVES_ONCHIP=1"]
SUITE = "tools/test_uci_abort_recovery.py"   # unless a mutant names another

ACK = "        jsr uci_drain_resp\n        jsr uci_drain_status\n        jsr uci_ack\n"


def nops(n):
    return "        nop\n" * n


# (id, what it undoes, [(old, new), ...], test that must fail[, its suite])
MUTANTS = [
    ("N01", "F03-1: rejected poll push ends in DATA_ACC",
     [("        jsr uci_drain_status\n        jmp uci_txn_bail\n",
       ACK + "        rts\n")],
     "test_rejected_poll_does_not_prefix_the_close"),
    ("N02", "F03-1: rejected send push ends in DATA_ACC",
     [("        jsr uci_drain_status    ; keep the line, then abort: see net_poll\n",
       ACK + "        sec\n        rts\n")],
     "test_rejected_send_does_not_prefix_the_close"),
    ("N03", "F03-1: rejected connect push ends in DATA_ACC",
     [("        jmp @tc_fail_bail           ; command buffer, which DATA_ACC does not\n",
       "        lda #NET_TCP_CONNECT_FAIL\n        sta net_tcp_state\n"
       "        jsr uci_drain_resp\n        jsr uci_ack\n        sec\n"
       "        rts\n")],
     "test_rejected_connect_does_not_prefix_the_next_command"),
    ("N04", "C09-9: rejected connect leaves net_tcp_state",
     [("        jmp @tc_fail_bail           ; command buffer, which DATA_ACC does not\n",
       "        jmp uci_txn_bail\n")],
     "test_rejected_connect_does_not_prefix_the_next_command"),
    ("N05", "F03-1: rejected DHCP probe ends in DATA_ACC",
     [("        jsr uci_abort               ; not DATA_ACC: rewind the command buffer\n"
       "        bcs @dhcp_wait_to\n",
       "        jsr uci_drain_resp\n        jsr uci_ack\n")],
     "test_rejected_dhcp_probe_does_not_prefix_the_next_probe"),
    ("N06", "F03-1: a rejected close push is ignored",
     [("        bcc @cl_sent\n", "        jmp @cl_sent\n")],
     "test_rejected_close_is_reported_and_leaves_no_bytes"),
    ("N07", "C09-3: a response drain timeout does not close",
     [("        bcs @tc_drain_to            ; drain wedged — surface as CONNECT_FAIL\n",
       "        bcs @tc_fail_bail\n")],
     "test_connect_drain_timeout_closes_the_socket"),
    ("N08", "C09-3: a status drain timeout does not close",
     [("        jsr uci_drain_status\n        bcs @tc_drain_to\n",
       "        jsr uci_drain_status\n        bcs @tc_fail_bail\n")],
     "test_connect_status_drain_timeout_closes_the_socket"),
    ("N09", "C09-3: socket id 0 is closed",
     [("        lda uci_socket_id\n        beq @tc_fail_bail\n        jsr net_tcp_close\n",
       "        lda uci_socket_id\n        jsr net_tcp_close\n")],
     "test_connect_drain_timeout_without_an_id_closes_nothing"),
    ("N10", "C09-6: net_poll waits for CMD_BUSY only",
     [(".import uci_wait_idle\n", ".import uci_wait_idle\n.import uci_wait_not_busy\n"),
      ("        ; while an ABORT is still pending is rewound under it (#230).\n"
       "        jsr uci_wait_idle\n",
       "        ; while an ABORT is still pending is rewound under it (#230).\n"
       "        jsr uci_wait_not_busy\n")],
     "test_poll_waits_out_a_pending_abort"),
    ("N11", "C09-4: zero written is success",
     [("        ora uci_write_resp+1\n        bne @sb_had_write\n",
       "        ora uci_write_resp+1\n        jmp @sb_had_write\n")],
     "test_send_zero_written_is_a_failed_send"),
    ("N12", "C09-5: the written count is not bounded",
     [("        bcc @sb_no_count\n", nops(2))],
     "test_send_count_above_the_chunk_is_a_failed_send"),
    ("N13", "C09-5: the chunk length's high byte is not restored",
     [("        sbc uci_send_ptr_hi\n        sta uci_chunk_len+1\n",
       "        sbc uci_send_ptr_hi\n")],
     "test_send_counts_up_to_the_chunk_are_accepted"),
    ("N14", "C09-5: the chunk length's low byte is not restored",
     [("        sty uci_chunk_len+0\n", "")],
     "test_send_counts_up_to_the_chunk_are_accepted"),
    ("N15", "F03-2: the count read stops at 2 bytes",
     [("        lda #$03                    ; one more than a count",
       "        lda #$02                    ; one more than a count")],
     "test_send_long_write_reply_is_a_failed_send"),
    ("N16", "T06-1: the request is a fixed 512",
     [("        bcc @len_clamped            ; req < MAX -> keep\n", nops(2))],
     "test_poll_request_is_clamped_to_ring_free_space"),
    ("N17", "T06-1: no 512-byte cap",
     [("        bcc @len_clamped            ; req < MAX -> keep\n",
       "        jmp @len_clamped\n")],
     "test_poll_request_is_clamped_to_ring_free_space"),
    ("N18", "T06-1: a full ring still issues a read",
     [("        rts                     ; ring effectively full",
       "        nop                     ; ring effectively full")],
     "test_poll_request_is_clamped_to_ring_free_space"),
    ("N19", "T06-2: $FFFF leaves the breadcrumb",
     [("        beq @len_cap                ; $FFFF sentinel", nops(2) + "        ;")],
     "test_poll_header_above_the_request"),
    ("N20", "T06-2: no breadcrumb",
     [("        lda #UCI_ERR_BAD_READ_HDR\n        sta net_last_error\n", "")],
     "test_poll_header_above_the_request"),
    ("N21", "T06-2: only the low byte is tested for $FFFF",
     [("        and uci_poll_rem+1\n        cmp #$FF\n        beq @len_cap",
       "        cmp #$FF\n        beq @len_cap")],
     "test_poll_header_above_the_request"),
    ("N22", "a rejected close drops its status line",
     [("        jsr uci_drain_status        ; keep the line (the slot is armed)\n",
       "")],
     "test_rejected_close_keeps_its_status_line"),
    ("N23", "a rejected close sets no net_last_error",
     [("        lda #UCI_ERR_CMD_FAILED     ; rejected: not closed\n"
       "        sta net_last_error\n", "")],
     "test_rejected_close_is_reported_and_leaves_no_bytes"),
    ("N24", "a rejected poll drops its status line",
     [("        jsr uci_drain_status\n        jmp uci_txn_bail\n",
       "        jmp uci_txn_bail\n")],
     "test_rejected_poll_keeps_its_status_line"),
    ("N25", "a rejected send drops its status line",
     [("        jsr uci_drain_status    ; keep the line, then abort: see net_poll\n",
       "")],
     "test_rejected_send_keeps_its_status_line"),
    ("N26", "a rejected connect drops its status line",
     [("        jsr uci_drain_status        ; keep the line; the abort rewinds the\n",
       "")],
     "test_rejected_connect_keeps_its_status_line"),
    ("N27", "a rejected DHCP probe drops its status line",
     [("        jsr uci_drain_status\n        jsr uci_abort               ; not DATA_ACC",
       "        jsr uci_abort               ; not DATA_ACC")],
     "test_rejected_dhcp_probe_keeps_its_status_line"),
    ("N28", "a stuck abort after a rejected probe is ignored",
     [("        bcs @dhcp_wait_to\n        jmp @advance\n",
       "        jmp @advance\n")],
     "test_dhcp_probe_stops_when_its_abort_times_out"),
    ("N29", "net_poll ignores its entry timeout",
     [("        bcc :+\n        ; FPGA wedged before we could push SOCKET_READ",
       "        jmp :+\n        ; FPGA wedged before we could push SOCKET_READ")],
     "test_poll_entry_timeout_is_an_error"),
    ("N30", "net_poll's entry timeout leaves CONNECTED",
     [("        ; HTTP/TLS layer stops polling on this socket.\n"
       "        lda #NET_TCP_ERROR\n        sta net_tcp_state\n        rts\n"
       ":\n\n        lda #UCI_TARGET_NETWORK",
       "        ; HTTP/TLS layer stops polling on this socket.\n"
       "        rts\n:\n\n        lda #UCI_TARGET_NETWORK")],
     "test_poll_entry_timeout_is_an_error"),
    ("N31", "C09-3: the drain exit does not abort before the close",
     [("@tc_drain_to:\n        jsr uci_abort\n        bcs @tc_fail_bail",
       "@tc_drain_to:\n        clc\n        bcs @tc_fail_bail")],
     "test_connect_drain_timeout_aborts_before_it_closes"),
    ("N32", "C09-3: a stuck abort still tries the close",
     [("        bcs @tc_fail_bail           ; stuck task: a close cannot run either\n",
       "")],
     "test_connect_drain_abort_that_times_out_does_not_close"),
    ("N33", "C09-3: a one-byte id of 0 is closed",
     [("        lda uci_socket_id\n        beq @tc_fail_bail\n        jsr net_tcp_close\n",
       "        lda uci_resp_count\n        beq @tc_fail_bail\n        jsr net_tcp_close\n")],
     "test_connect_drain_timeout_without_an_id_closes_nothing"),
    ("N34", "T06-2: the header is bounded by the cap, not the request",
     [("        lda uci_req_len+0\n        cmp uci_poll_rem+0\n"
       "        lda uci_req_len+1\n",
       "        lda #<UCI_READ_CHUNK_MAX\n        cmp uci_poll_rem+0\n"
       "        lda #>UCI_READ_CHUNK_MAX\n")],
     "test_poll_header_against_a_smaller_request"),
    ("N35", "T06-2: a header equal to the request leaves $8B",
     [("        lda uci_req_len+0\n        cmp uci_poll_rem+0\n",
       "        clc\n        lda uci_req_len+0\n        sbc uci_poll_rem+0\n")],
     "test_poll_header_against_a_smaller_request"),
    ("N36", "F03-2: the count buffer has no third byte",
     [("uci_write_resp:       .res 3", "uci_write_resp:       .res 2")],
     "test_send_long_write_reply_stays_in_its_buffer"),
    ("N37", "#194: a send bail leaves the transaction open",
     [("@sb_bail:\n        jmp uci_txn_bail            ; abort the transaction, C=1 (#194)\n",
       "@sb_bail:\n        sec\n        rts\n")],
     "test_a_send_timeout_does_not_get_the_next_poll_rejected",
     "tools/test_uci_timeout_recovery.py"),
]


def build():
    subprocess.run(["make", "clean"], cwd=REPO, check=True,
                   capture_output=True)
    r = subprocess.run(BUILD, cwd=REPO, capture_output=True, text=True)
    if r.returncode or not PRG.is_file():
        return None, r.stdout + r.stderr
    return hashlib.sha256(PRG.read_bytes()).hexdigest(), ""


def suite(path=SUITE):
    r = subprocess.run([sys.executable, path], cwd=REPO, capture_output=True,
                       text=True)
    return r.returncode, r.stdout + r.stderr


def main(argv):
    if "--list" in argv:
        for m in MUTANTS:
            print("%s  %s  -> %s" % (m[0], m[1], m[3]))
        return 0
    chosen = [m for m in MUTANTS if not argv or m[0] in argv]
    if not chosen:
        print("no such mutant: %s" % " ".join(argv))
        return 2
    control, out = build()
    suites = sorted({SUITE} | {m[4] for m in chosen if len(m) > 4})
    if control is None or any(suite(p)[0] != 0 for p in suites):
        print("CONTROL FAILED before any mutant\n" + out)
        return 2
    print("control PRG %s: suite passes" % control)
    original = NET.read_text()
    bad = 0
    for mid, what, edits, test, *other in chosen:
        try:
            text = original
            for old, new in edits:
                if text.count(old) != 1:
                    raise SystemExit("%s: anchor matches %d times: %r"
                                     % (mid, text.count(old), old))
                text = text.replace(old, new)
            NET.write_text(text)
            sha, out = build()
            if sha is None:
                print("BUILD-FAIL %s %s\n%s" % (mid, what, out[-800:]))
                bad += 1
                continue
            rc, out = suite(*other)
            lines = out.splitlines()
            # the two suites print "FAIL name: why" and "FAIL name\n why"
            line = next((l for l in lines
                         if l.startswith("FAIL %s:" % test)), None)
            if line is None and "FAIL %s" % test in lines:
                i = lines.index("FAIL %s" % test)
                line = " ".join(x.strip() for x in lines[i:i + 2])
            if sha != control and rc == 1 and line:
                print("KILLED   %s %s [PRG %s]\n         %s"
                      % (mid, what, sha, line[:200]))
            else:
                bad += 1
                print("SURVIVED %s %s [PRG %s rc=%d, %s did not fail]"
                      % (mid, what, sha, rc, test))
        finally:
            NET.write_text(original)
    after, _ = build()
    if after != control or any(suite(p)[0] != 0 for p in suites):
        print("CONTROL FAILED after the mutants")
        return 2
    print("%d/%d killed; control PRG restored" % (len(chosen) - bad,
                                                  len(chosen)))
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
