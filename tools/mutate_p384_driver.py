#!/usr/bin/env python3
"""mutate_p384_driver.py - does tools/test_p384_driver.py notice each defect?

Mutants (one edit each; ext-hash-late has two) of src/p384_driver.s and src/cert_pin.s, each built in a PRIVATE COPY of the
working tree (uci-onchip) and run through the driver suite; every one must turn
the suite red, and the unmutated copy (control) must stay green:

  bare-name     the verifier file is opened by its bare name, not TRUST_STORE_DIR/<name>
  ring-hash     the ring image is not hashed before it runs
  p384-hash     the P-384 slot image is not hashed in place
  restore-hash  the restored slot is not hashed
  latch-nohash  the latch goes to P256 without the restore ever reading the slot
  phase-a       phase A's outputs are used whatever its verdict
  ext-hash      the anchor extent is not hashed before phase A
  ext-hash-late the extent is hashed only after phase A used it
  ext-short     a short read of the extent is accepted
  anchor-count  the resident name table stops at two anchors (P_ANCHORS)
  anchor-name   YE1's name is printed for the wrong index
  no-connected  FIRST/ACCEPT run although the handshake never completed
  no-name-gate  CHANGED runs although the leaf's name did not match
  name-always   cert_pin.s records "name matched" without running the check
  p256-moved    the P-256 arm prints CHECKING / sets the busy border before the slot check
  p256-nounbusy the P-256 arm never restores the border (runs [K] with its real verifies, a few minutes)
  unbusy-bg     the border is restored from $D021 (bg_color), not the saved colour
  busy-save-bg  the prior colour is saved from $D021, not the border
  busy-nowrite  the busy colour is never written (save/restore look right, nothing visible)
  unblank-skipped  the P-384 path never unblanks (only [F]'s $D011 compare sees it)
  reg-left      p_unbusy leaves $D021 changed (only [F]'s register compare sees it)
  port-left     phase A's caller does not restore $01 (left at $34): caught by the DOS
                stand-in (every entry must see $01 = $36) or, on a path with no DOS call
                after phase A, by the suite's call watchdog (P384_FAST_TIMEOUT)

A mutant run that exceeds the suite bound (P384_MUTANT_TIMEOUT) is reported HUNG and
counted as a PROBLEM, not as a kill. A single call that never returns is different: the
suite's own watchdog (P384_FAST_TIMEOUT) names it and the suite exits red, which verdict()
counts as a kill (port-left depends on it) unless the output shows a lost VICE
(ConnectionError, ConnectionResetError, BrokenPipeError, EOFError, ...), which is a PROBLEM. Only a suite that goes red AND exits is a kill.

Same-second relink precaution (make 3.81, 1 s mtime): the copy is cold-built,
the objects and the PRG are unlinked before every build, and each mutant's PRG
sha256 must differ from the control's. Usage:
    python3 tools/mutate_p384_driver.py [--product onchip|comb] [--only name,name] [--cases ANK]  (needs ca65/ld65, VICE)
"""
import hashlib
import os
import re
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import _private_uci_build as pb  # noqa: E402

REPO = HERE.parent
PRODUCT_ARGS = {
    "onchip": ["BACKEND=uci", "USE_NISTCURVES_ONCHIP=1", "TRUST_STORE=1", "TRUST_RELEASE=1", "PQ_HYBRID=1"],
    "comb": ["BACKEND=uci", "USE_NISTCURVES_ONCHIP_COMB=1", "TRUST_STORE=1", "TRUST_RELEASE=1", "PQ_HYBRID=1"],
}
ARGS = PRODUCT_ARGS["onchip"]
COMB_INIT_WAIT = "3600"        # the comb boot runs the precompute: without this the menu never appears

PD = "src/p384_driver.s"
CP = "src/cert_pin.s"
MUTANTS = {
    "ring-hash": (
        "        ; falls into the hash\n",
        "        lda p384_rec\n        bne p_hash\n        clc\n        rts\n        ; falls into the hash\n",
        "N", PD),
    "p384-hash": (
        "        ; falls into the hash\n",
        "        lda p384_rec\n        cmp #REC_P384\n        bne p_hash\n        clc\n        rts\n        ; falls into the hash\n",
        "N", PD),
    "restore-hash": (
        "        ; falls into the hash\n",
        "        lda p384_rec\n        cmp #REC_P256\n        bne p_hash\n        clc\n        rts\n        ; falls into the hash\n",
        "S", PD),
    "latch-nohash": (
        "        ldy p384_vf_slot+1\n        jsr p_load\n.endif\n        bcs @bad\n",
        "        ldy p384_vf_slot+1\n        clc\n.endif\n        bcs @bad\n",
        "S", PD),
    "phase-a": (
        "        lda RING_VERDICT\n        beq @cont\n",
        "        lda RING_VERDICT\n        jmp @cont\n",
        "N", PD),
    "no-connected": (
        "        rts                     ;  handshake that completed is checked\n",
        "        jmp @go\n",
        "G", PD),
    "no-name-gate": (
        "        bne @go                 ;  key is not proven held; the name must at least match\n",
        "        jmp @go                 ;  key is not proven held; the name must at least match\n",
        "G", PD),
    "name-always": (
        "        jsr x509_verify_hostname        ; C=0 matched; clobbers A,X,Y,zp_ptr,der_len and\n",
        "        clc\n",
        "G", CP),
    "ext-hash": (        # the anchor extent is not hashed before phase A reads it
        "        ; falls into the hash\n",
        "        lda p384_rec\n        cmp #REC_ANCH\n        bne p_hash\n        clc\n        rts\n        ; falls into the hash\n",
        "E", PD),
    "ext-hash-late": (   # ... or only after phase A has used it
        ["        ; falls into the hash\n", "        jsr p_phase_a\n        lda RING_VERDICT\n"],
        ["        lda p384_rec\n        cmp #REC_ANCH\n        bne p_hash\n        clc\n        rts\n        ; falls into the hash\n",
         "        jsr p_phase_a\n        jsr p_hash\n        bcc :+\n        jmp p_nc\n:       lda RING_VERDICT\n"],
        "E", PD),
    "ext-short": (       # a short read of the extent is accepted
        "        jsr dos_read\n        bcs p_io\n        lda dos_cnt\n        cmp dos_len\n        bne p_io\n        lda dos_cnt+1\n        cmp dos_len+1\n        bne p_io\n        ; falls into the hash\n",
        "        jsr dos_read\n        bcs p_io\n        lda p384_rec\n        cmp #REC_ANCH\n        beq p_hash\n        lda dos_cnt\n        cmp dos_len\n        bne p_io\n        lda dos_cnt+1\n        cmp dos_len+1\n        bne p_io\n        ; falls into the hash\n",
        "E", PD),
    "anchor-count": (    # the name table stops at the two original anchors
        "P_ANCHORS = 4\n", "P_ANCHORS = 2\n", "E", PD),
    "anchor-name": (     # YE1's name printed for another index
        '        .byte "LETSENCRYPT YE1", 0\n', '        .byte "LETSENCRYPT YE3", 0\n', "E", PD),
    "bare-name": (
        '    return store_dir.rstrip("/") + "/" + name\n',
        '    return name\n',
        "N", "tools/p384_verifiers.py"),
    "restore-nohash-comb": (
        "        jsr p_setslot\n        jsr p_hash\n.else\n        ldx #REC_P256\n",
        "        jsr p_setslot\n        clc\n.else\n        ldx #REC_P256\n",
        "S", PD),
    "p256-moved": (      # the P-256 arm's CHECKING line/border before the slot check: printed on a PR_SLOT refusal
        ["        jsr p_notice            ; ecdsa_verify blanks the screen itself\n", "@kind1: jsr p384_slot_check"],
        ["", "@kind1: jsr p_notice\n        jsr p384_slot_check"],
        "N", PD),
    "p256-nounbusy": (   # the P-256 arm never restores the border (needs the real verify: runs [K] in full)
        "        jsr ecdsa_verify\n        php\n        jsr p_unbusy\n        plp\n",
        "        jsr ecdsa_verify\n",
        "K", PD),
    "unblank-skipped": (  # the P-384 path never unblanks: DEN ($D011 bit 4) left clear; only [F]'s register compare sees it
        "        jsr vic_unblank\n        jsr p_unbusy\n        plp\n        bcs :+ ",
        "        jsr p_unbusy\n        plp\n        bcs :+ ",
        "F", PD),
    "reg-left": (        # p_unbusy also leaves $D021 changed: a span register that check_after (border only) does not read
        "p_unbusy:\n        lda p384_border\n        sta border_color\n        rts\n",
        "p_unbusy:\n        lda p384_border\n        sta border_color\n        lda #$01\n        sta $d021\n        rts\n",
        "F", PD),
    "unbusy-bg": (       # the border restored from $D021 (the KERNAL's $06) instead of the saved colour
        "p_unbusy:\n        lda p384_border\n        sta border_color\n        rts\n",
        "p_unbusy:\n        lda bg_color\n        sta border_color\n        rts\n",
        "N", PD),
    "busy-save-bg": (    # the prior colour saved from $D021 instead of the border
        "p_busy: lda border_color\n        sta p384_border\n",
        "p_busy: lda bg_color\n        sta p384_border\n",
        "N", PD),
    "busy-nowrite": (    # the busy colour is never written: the saved/restored border looks right, nothing is visible
        "        lda #BUSY_BORDER\n        sta border_color\n        rts\np_unbusy:",
        "        rts\np_unbusy:",
        "N", PD),
    "port-left": (
        "        pla\n        sta $01\n        plp\n        rts\n",
        "        pla\n        plp\n        rts\n",
        "N", PD),
}


# Mutants that only exist on one product: the other product's PRG would be byte-identical
# (the code is under .ifdef USE_NISTCURVES_COMB), or the mutated text is not on that
# product's restore path (comb restores from the REU copy through p_restore's own p_hash,
# never through p_load's tail).
ONCHIP_ONLY = {"restore-hash", "latch-nohash"}
COMB_ONLY = {"restore-nohash-comb"}


def sha(p):
    return hashlib.sha256(Path(p).read_bytes()).hexdigest()


def build(root):
    for o in (root / "build").rglob("*.o") if (root / "build").exists() else []:
        o.unlink()
    prg = root / "build" / "c64-https.prg"
    if prg.exists():
        prg.unlink()
    env = dict(os.environ)
    env["P384_BUILD_DATE"] = "20260101"       # the suite accepts no other (D.BUILD_DATE)
    for k in ("BACKEND", "MAKEFLAGS", "MFLAGS", "MAKELEVEL"):
        env.pop(k, None)
    r = subprocess.run(["make"] + ARGS, cwd=root, env=env, capture_output=True, text=True)
    if r.returncode != 0 or not prg.exists():
        print((r.stdout + r.stderr)[-2500:])
        sys.exit("build failed in %s" % root)
    return sha(prg)


SUITE_BOUND = float(os.environ.get("P384_MUTANT_TIMEOUT", "2400"))   # s; well under an hour


def suite_env(env, product):
    if product == "comb":
        env.setdefault("C64_INIT_WAIT", COMB_INIT_WAIT)
    return env


LOST_VICE = re.compile(r"Connection(?:Reset|Aborted|Refused)?Error|BrokenPipeError|EOFError")


def verdict(rc, fails, out):
    """'kill' | 'survived' | 'problem'. A red run with no FAIL line is not a kill
    (the menu never appeared, the build is wrong): only failed checks, or the
    suite's own call watchdog, count."""
    if rc == 0:
        return "survived"
    real = [f for f in fails if "WATCHDOG" not in f]
    if real:
        return "kill"
    if "WATCHDOG" in out and not LOST_VICE.search(out):
        return "kill"           # the call never returned (a hang the suite's watchdog named)
    return "problem"            # no failed check: a lost VICE connection or a broken build is not a kill


def suite(root, only, product="onchip"):
    env = suite_env(dict(os.environ), product)
    env["P384_TEST_BUILD_DIR"] = str(root / "build")
    env["P384_BUILD_DATE"] = "20260101"       # the suite accepts no other (D.BUILD_DATE)
    if "K" not in only and "F" not in only:   # [K]'s and [F]'s real verifies are skipped by NO_FULL
        env["P384_DRIVER_NO_FULL"] = "1"
    else:
        env.pop("P384_DRIVER_NO_FULL", None)     # an inherited NO_FULL would silently drop [K]/[F] from the control
    env.setdefault("P384_DRIVER_F_ITERS", "1")   # [F] in a mutant run: the first leaf only
    env.setdefault("P384_FAST_TIMEOUT", "300")
    try:
        r = subprocess.run([sys.executable, str(REPO / "tools/test_p384_driver.py"), "--product", product,
                            "--only", only], env=env, capture_output=True, text=True, timeout=SUITE_BOUND)
    except subprocess.TimeoutExpired as e:
        out = (e.stdout or b"")
        out = out.decode(errors="replace") if isinstance(out, bytes) else out
        return None, [], out + "\nHUNG: the suite exceeded %.0f s" % SUITE_BOUND
    fails = [ln.strip() for ln in r.stdout.splitlines() if ln.strip().startswith("FAIL")]
    return r.returncode, fails, r.stdout + r.stderr


def main():
    global ARGS
    product = "onchip"
    if "--product" in sys.argv:
        product = sys.argv[sys.argv.index("--product") + 1]
    ARGS = PRODUCT_ARGS[product]
    want = set(MUTANTS)
    if "--only" in sys.argv:
        want = set(sys.argv[sys.argv.index("--only") + 1].split(","))
        unknown = sorted(want - set(MUTANTS) - {"control"})   # "control" alone runs only the control
        if unknown:
            sys.exit("unknown mutant name(s): %s (known: %s)" % (", ".join(unknown), ", ".join(MUTANTS)))
    cases = sys.argv[sys.argv.index("--cases") + 1] if "--cases" in sys.argv else None   # override every mutant's case letters
    work = Path(tempfile.mkdtemp(prefix="p384-mutate-"))
    bad = 0
    try:
        base_hash = None
        for name in ["control"] + [m for m in MUTANTS if m in want]:
            if (name in ONCHIP_ONLY and product != "onchip") or (name in COMB_ONLY and product != "comb"):
                print("%-13s (not applicable on %s: not run)" % (name, product), flush=True)
                continue
            root = work / name
            root.mkdir()
            pb._sync(root)
            if name != "control":
                old, new, _, mfile = MUTANTS[name]
                src = root / mfile
                text = src.read_text()
                for o, n in (zip(old, new) if isinstance(old, list) else [(old, new)]):
                    if text.count(o) != 1:
                        sys.exit("mutant %s: pattern occurs %d times" % (name, text.count(o)))
                    text = text.replace(o, n)
                src.write_text(text)
            h = build(root)
            print("%-13s PRG %s" % (name, h[:16]), flush=True)
            if name == "control":
                base_hash = h
            else:
                assert h != base_hash, "the mutant built the control's bytes (stale link?)"
            ksel = any(MUTANTS[m][2] == "K" for m in MUTANTS if m in want)
            fsel = any(MUTANTS[m][2] == "F" for m in MUTANTS if m in want)
            only = (("ANSGE" + ("K" if ksel else "") + ("F" if fsel else "")) if name == "control"
                    else {"N": "AN", "S": "ANS", "G": "AG", "E": "AE", "K": "AK", "F": "AF"}[MUTANTS[name][2]])
            if cases:
                only = "".join(sorted(set("ANSGE") | set(cases))) if name == "control" else cases
            rc, fails, out = suite(root, only, product)
            hung = rc is None or "HUNG" in out
            if hung and name != "control":
                print("  %s: HUNG (a call or the suite did not finish): NOT counted as a kill" % name, flush=True)
                bad += 1
            elif name == "control":
                ok = rc == 0 and "FAIL" not in "\n".join(fails)
                print("  control: suite %s" % ("GREEN" if ok else "RED (%d fails)" % len(fails)), flush=True)
                if not ok:
                    print("\n".join(fails[:10]))
                    bad += 1
            else:
                v = verdict(rc, fails, out)
                ok = v == "kill"
                if v == "problem":
                    print("  %s: RED with zero FAIL lines: PROBLEM, NOT a kill" % name, flush=True)
                how = fails[0] if fails else (out.strip().splitlines() or ["-"])[-1][:140]
                if "WATCHDOG" in out:
                    how = "(call watchdog) " + how
                print("  %s: suite %s, %d failed checks; first: %s" % (
                    name, "RED (killed)" if ok else "GREEN (SURVIVED)", len(fails), how), flush=True)
                if not ok:
                    bad += 1
            shutil.rmtree(root / "build", ignore_errors=True) if False else None
    finally:
        shutil.rmtree(work, ignore_errors=True)
    print("\nmutants: %s" % ("all killed, control green" if not bad else "%d PROBLEM(S)" % bad))
    sys.exit(1 if bad else 0)


if __name__ == "__main__":
    main()
