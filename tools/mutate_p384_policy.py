#!/usr/bin/env python3
"""mutate_p384_policy.py - does tools/test_p384_policy.py notice each defect?

One-edit mutants of the P-384 chain check's policy (src/net/uci/trust_policy.s,
src/boot.s, src/p384_driver.s), each built in a PRIVATE COPY of the working tree
and run through the policy suite; every one must turn it red through a
BEHAVIOURAL check (a screen, a store write, a body on the screen), and the
unmutated copy (control) must stay green. A mutant that hangs the suite is a
PROBLEM, not a kill (same rule as mutate_p384_driver.py).

  record-on-fail     CHAIN FAIL still records the key
  body-on-fail       the withheld body is shown anyway (the deny flag is never set)
  deny-keeps-armed   a first-use CHAIN FAIL leaves an armed accept armed
  default-yes        RETURN / any other key answers the prompts as Y
  accept-on-fail     KEY CHANGED + CHAIN FAIL still offers the accept question
  accept-on-name     KEY CHANGED + certificate for another host still offers it
  check-on-match     a stored match runs the check
  check-on-accept    an armed accept runs the check again
  body-no-flag       the body is printed whatever the response flag says
  border-constant    the border returns to the constant, not to what it was
  no-dial-reset      boot.s's redial arm does not run the per-dial reset
  no-consume         the check leaves the stash length / name verdict in place
  unpinned-checks    an operator override (UNPINNED) is checked
  chain-on-refused   a handshake that never completed still reaches the record path
  no-connected-guard trust_post does not test tls_reached_connected (a failed handshake can record)
  no-ndx-clear       a question does not flush the key buffer (type-ahead answers it)
  cold-preset        (comb only) boot no longer withholds the body before a refusable trust_post
  print-unbounded    print_resp_body ignores the body's length (an earlier body's tail prints)
  no-wipe            a denied body leaves its length and kind in place
  no-fail-offer      first use + CHAIN FAIL is a dead end again (no CONTINUE UNPINNED? question)
  offer-on-nc        first use + NOT CHECKED, N also asks CONTINUE UNPINNED?
  path-from-resp     the redial builds its request from http_resp_buf (the first attempt's defect:
                     the first response has overwritten the typed path by then)
  bare-name          the verifier file is opened by its bare name, not TRUST_STORE_DIR/<name>
  (downgrade rule, commit 6:)
  downgrade-nc       a CA-verified record's key change offers accept on NOT CHECKED
  flag-not-set       a CHAIN OK record is stored without the CA-verified flag

Usage:  python3 tools/mutate_p384_policy.py [--product onchip|comb] [--only name,name]
"""
import os
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import _private_uci_build as pb  # noqa: E402
import mutate_p384_driver as MD  # noqa: E402

REPO = HERE.parent
TP = "src/net/uci/trust_policy.s"
PD = "src/p384_driver.s"
BO = "src/boot.s"
ARGS = {
    "onchip": ["BACKEND=uci", "USE_NISTCURVES_ONCHIP=1", "TRUST_STORE=1", "TRUST_RELEASE=1", "PQ_HYBRID=1"],
    "comb": ["BACKEND=uci", "USE_NISTCURVES_ONCHIP_COMB=1", "TRUST_STORE=1", "TRUST_RELEASE=1", "PQ_HYBRID=1"],
}
COMB_ONLY = {"cold-preset"}          # the cold bank exists on comb only
MUTANTS = {
    "record-on-fail": (
        "        cmp #PV_FAIL\n        beq @no\n        jsr tp_nv_head\n        lda #<tp_trust_q_msg",
        "        cmp #PV_FAIL\n        beq @yes\n        jsr tp_nv_head\n        lda #<tp_trust_q_msg",
        "F", TP),
    "body-on-fail": (
        "tp_first_denied:\n        inc p384_body_deny\n",
        "tp_first_denied:\n        nop\n        nop\n        nop\n",
        "F", TP),
    "deny-keeps-armed": (
        "        jsr tp_first_denied     ; no record, no body; CHAIN FAIL may continue unpinned\n        bcs @done\n",
        "        jsr tp_first_denied     ; no record, no body; CHAIN FAIL may continue unpinned\n        bcs @keep_armed\n",
        "F", TP),
    "default-yes": (
        "        cmp #KEY_Y\n        beq @y\n        sec\n        rts\n@y:     clc",
        "        cmp #$4E\n        bne @y\n        sec\n        rts\n@y:     clc",
        "F", TP),
    "accept-on-fail": (
        "        cmp #PV_FAIL\n        beq @no                 ; a failed check offers no accept\n",
        "        cmp #PV_FAIL\n        nop\n        nop\n",
        "C", TP),
    "accept-on-name": (
        "        cmp #PR_NAME\n        beq @no                 ; neither does a certificate for another host\n",
        "        cmp #PR_NAME\n        nop\n        nop\n",
        "C", TP),
    "check-on-match": (
        "        cmp #TP_ST_FIRST\n        bne @out\n@conn:",
        "        cmp #TP_ST_FIRST\n        nop\n        nop\n@conn:",
        "M", PD),
    "check-on-accept": (
        "        cmp #TP_ST_FIRST\n        bne @out\n@conn:",
        "        cmp #TP_ST_FIRST\n        beq @conn\n        cmp #TP_ST_ACCEPT\n        bne @out\n@conn:",
        "A", PD),
    "body-no-flag": (
        "        lda p384_body_kind\n        cmp #BK_PRINT\n        beq print_resp_body\n",
        "        jmp print_resp_body\n",
        "E", BO),
    "border-constant": (
        "p_unbusy:\n        lda p384_border\n        sta border_color\n        rts\n",
        "p_unbusy:\n        lda #$0E\n        sta border_color\n        rts\n",
        "E", PD),
    "no-dial-reset": (
        "        jsr p384_dial_reset     ; and no stash / verdict of an earlier dial\n",
        "",
        "R", BO),
    "no-consume": (
        "p384_chain_check:\n        jsr p384_check_body\n",
        "p384_chain_check:\n        jmp p384_check_body\n",
        "R", PD),
    "unpinned-checks": (
        "        cmp #TP_M_UNPINNED\n        beq @out\n",
        "        cmp #TP_M_UNPINNED\n        nop\n        nop\n",
        "R", PD),
    "chain-on-refused": (
        "        cmp #TP_ST_CHANGED      ; only the store mode sets it\n        bne @done\n",
        "        cmp #TP_ST_CHANGED      ; only the store mode sets it\n        bne @acc_chain\n",
        "E", TP),
    "no-connected-guard": (
        "        lda tls_reached_connected\n        beq @refused\n        lda cert_pin_status\n",
        "        lda tls_reached_connected\n        nop\n        nop\n        lda cert_pin_status\n",
        "E", TP),
    "no-ndx-clear": (
        "        lda #0\n        sta NDX                 ; only a key typed after the question\n",
        "        nop\n        nop\n        nop\n        nop\n",
        "E", TP),
    "cold-preset": (
        "        lda #1                  ; fail closed: a policy that never ran (a cold\n        sta p384_body_deny      ;  bank refusal) shows nothing; trust_post clears it\n",
        "",
        "E", BO),
    "print-unbounded": (
        "        cpx http_resp_len       ;  body's length, not at an earlier body's tail\n        beq @done\n",
        "        nop\n        nop\n        nop\n        nop\n        nop\n",
        "E", BO),
    "no-wipe": (
        "        sta http_resp_len       ;  (print_resp_body), and the kind is spent\n        sta http_resp_len+1\n        sta p384_body_kind\n",
        "        nop\n        nop\n        nop\n        nop\n        nop\n        nop\n        nop\n        nop\n        nop\n",
        "E", BO),
    "no-fail-offer": (
        "        bne @n\n        jmp tp_ask_unpinned\n@n:     sec\n",
        "        jmp @n\n        jmp tp_ask_unpinned\n@n:     sec\n",
        "F", TP),
    "offer-on-nc": (
        "        bne @n\n        jmp tp_ask_unpinned\n@n:     sec\n",
        "        nop\n        nop\n        jmp tp_ask_unpinned\n@n:     sec\n",
        "F", TP),
    "path-from-resp": (
        "        lda #<(http_req_buf+4)\n        sta http_path_ptr\n        lda #>(http_req_buf+4)\n        sta http_path_ptr+1\n",
        "        nop\n" * 10,
        "W", BO),
    "bare-name": (
        '    return store_dir.rstrip("/") + "/" + name\n',
        '    return name\n',
        "F", "tools/p384_verifiers.py"),
    "downgrade-nc": (
        "        and #TS_F_CHAINED\n        beq @plain\n",
        "        and #TS_F_CHAINED\n        bne @plain\n",
        "D", TP),
    "flag-not-set": (
        "        lda p384_chained        ; TS_F_CHAINED iff recorded under CHAIN OK\n        sta ts_rec + TS_REC_FLAGS\n",
        "        lda #0\n        sta ts_rec + TS_REC_FLAGS\n",
        "D", TP),
}


def suite(root, only, product):
    env = MD.suite_env(dict(os.environ), product)
    env["P384_TEST_BUILD_DIR"] = str(root / "build")
    env["P384_BUILD_DATE"] = "20260101"       # the suite accepts no other (D.BUILD_DATE)
    env.setdefault("P384_FAST_TIMEOUT", "300")
    try:
        r = subprocess.run([sys.executable, str(REPO / "tools/test_p384_policy.py"), "--product", product,
                            "--only", only], env=env, capture_output=True, text=True, timeout=MD.SUITE_BOUND)
    except subprocess.TimeoutExpired as e:
        out = e.stdout or b""
        out = out.decode(errors="replace") if isinstance(out, bytes) else out
        return None, [], out + "\nHUNG: the suite exceeded %.0f s" % MD.SUITE_BOUND
    fails = [ln.strip() for ln in r.stdout.splitlines() if ln.strip().startswith("FAIL")]
    return r.returncode, fails, r.stdout + r.stderr


def main():
    product = "onchip"
    if "--product" in sys.argv:
        product = sys.argv[sys.argv.index("--product") + 1]
    MD.ARGS = ARGS[product]
    want = set(MUTANTS)
    if "--only" in sys.argv:
        want = set(sys.argv[sys.argv.index("--only") + 1].split(","))
    work = Path(tempfile.mkdtemp(prefix="p384-pol-mutate-"))
    bad = 0
    try:
        base_hash = None
        for name in ["control"] + [m for m in MUTANTS if m in want]:
            if name in COMB_ONLY and product != "comb":
                print("%-15s (comb only: not run on %s)" % (name, product))
                continue
            root = work / name
            root.mkdir()
            pb._sync(root)
            if name != "control":
                old, new, _, mfile = MUTANTS[name]
                src = root / mfile
                text = src.read_text()
                if text.count(old) != 1:
                    print("mutant %s: pattern occurs %d times: PROBLEM (the mutant did not run)" % (name, text.count(old)),
                          flush=True)
                    bad += 1
                    continue
                src.write_text(text.replace(old, new))
            h = MD.build(root)
            print("%-15s PRG %s" % (name, h[:16]), flush=True)
            if name == "control":
                base_hash = h
            else:
                assert h != base_hash, "the mutant built the control's bytes (stale link?)"
            only = "FMCADREW" if name == "control" else MUTANTS[name][2]
            if name != "control" and only == "D" and "D" not in open(REPO / "tools/test_p384_policy.py").read():
                continue
            rc, fails, out = suite(root, only, product)
            if os.environ.get("MUT_OUT_DIR"):          # keep each suite's full output for inspection
                Path(os.environ["MUT_OUT_DIR"], "%s-%s.log" % (product, name)).write_text(out)
            hung = rc is None or "HUNG" in out
            if hung and name != "control":
                print("  %s: HUNG: NOT counted as a kill" % name, flush=True)
                bad += 1
            elif name == "control":
                print("  control: suite %s" % ("GREEN" if rc == 0 else "RED (%d fails)" % len(fails)), flush=True)
                if rc != 0:
                    print("  control is not green: PROBLEM (every verdict below is void)")
                    print("\n".join(fails[:10]))
                    bad += 1
            else:
                v = MD.verdict(rc, fails, out)
                ok = v == "kill"
                if v == "problem":
                    print("  %s: RED with zero FAIL lines: PROBLEM, NOT a kill" % name, flush=True)
                how = fails[0] if fails else (out.strip().splitlines() or ["-"])[-1][:140]
                print("  %s: suite %s, %d failed checks; first: %s" % (
                    name, "RED (killed)" if ok else "GREEN (SURVIVED)", len(fails), how), flush=True)
                if not ok:
                    bad += 1
            shutil.rmtree(root / "build", ignore_errors=True)
    finally:
        shutil.rmtree(work, ignore_errors=True)
    print("\nmutants: %s" % ("all killed, control green" if not bad else "%d PROBLEM(S)" % bad))
    sys.exit(1 if bad else 0)


if __name__ == "__main__":
    main()
