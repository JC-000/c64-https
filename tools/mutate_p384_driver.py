#!/usr/bin/env python3
"""mutate_p384_driver.py - does tools/test_p384_driver.py notice each defect?

Five one-edit mutants of src/p384_driver.s, each built in a PRIVATE COPY of the
working tree (uci-onchip) and run through the driver suite; every one must turn
the suite red, and the unmutated copy (control) must stay green:

  ring-hash     the ring image is not hashed before it runs
  p384-hash     the P-384 slot image is not hashed in place
  restore-hash  the restored slot is not hashed
  latch-nohash  the latch goes to P256 without the restore ever reading the slot
  phase-a       phase A's outputs are used whatever its verdict

Same-second relink precaution (make 3.81, 1 s mtime): the copy is cold-built,
the objects and the PRG are unlinked before every build, and each mutant's PRG
sha256 must differ from the control's. Usage:
    python3 tools/mutate_p384_driver.py [--only name,name]  (needs ca65/ld65, VICE)
"""
import hashlib
import os
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import _private_uci_build as pb  # noqa: E402

REPO = HERE.parent
ARGS = ["BACKEND=uci", "USE_NISTCURVES_ONCHIP=1", "TRUST_STORE=1", "TRUST_RELEASE=1", "PQ_HYBRID=1"]

MUTANTS = {
    "ring-hash": (
        "        ; falls into the hash\n",
        "        lda p384_rec\n        bne p_hash\n        clc\n        rts\n        ; falls into the hash\n",
        "N"),
    "p384-hash": (
        "        ; falls into the hash\n",
        "        lda p384_rec\n        cmp #REC_P384\n        bne p_hash\n        clc\n        rts\n        ; falls into the hash\n",
        "N"),
    "restore-hash": (
        "        ; falls into the hash\n",
        "        lda p384_rec\n        cmp #REC_P256\n        bne p_hash\n        clc\n        rts\n        ; falls into the hash\n",
        "S"),
    "latch-nohash": (
        "        ldy p384_vf_slot+1\n        jsr p_load\n.endif\n        bcs @bad\n",
        "        ldy p384_vf_slot+1\n        clc\n.endif\n        bcs @bad\n",
        "S"),
    "phase-a": (
        "        lda RING_VERDICT\n        beq @cont\n",
        "        lda RING_VERDICT\n        jmp @cont\n",
        "N"),
}


def sha(p):
    return hashlib.sha256(Path(p).read_bytes()).hexdigest()


def build(root):
    for o in (root / "build").rglob("*.o") if (root / "build").exists() else []:
        o.unlink()
    prg = root / "build" / "c64-https.prg"
    if prg.exists():
        prg.unlink()
    env = dict(os.environ)
    env.setdefault("P384_BUILD_DATE", "20260101")
    for k in ("BACKEND", "MAKEFLAGS", "MFLAGS", "MAKELEVEL"):
        env.pop(k, None)
    r = subprocess.run(["make"] + ARGS, cwd=root, env=env, capture_output=True, text=True)
    if r.returncode != 0 or not prg.exists():
        print((r.stdout + r.stderr)[-2500:])
        sys.exit("build failed in %s" % root)
    return sha(prg)


def suite(root, only):
    env = dict(os.environ)
    env["P384_TEST_BUILD_DIR"] = str(root / "build")
    env.setdefault("P384_BUILD_DATE", "20260101")
    env["P384_DRIVER_NO_FULL"] = "1"
    r = subprocess.run([sys.executable, str(REPO / "tools/test_p384_driver.py"), "--product", "onchip",
                        "--only", only], env=env, capture_output=True, text=True)
    fails = [ln.strip() for ln in r.stdout.splitlines() if ln.strip().startswith("FAIL")]
    return r.returncode, fails, r.stdout + r.stderr


def main():
    want = set(MUTANTS)
    if "--only" in sys.argv:
        want = set(sys.argv[sys.argv.index("--only") + 1].split(","))
    work = Path(tempfile.mkdtemp(prefix="p384-mutate-"))
    bad = 0
    try:
        base_hash = None
        for name in ["control"] + [m for m in MUTANTS if m in want]:
            root = work / name
            root.mkdir()
            pb._sync(root)
            src = root / "src" / "p384_driver.s"
            if name != "control":
                old, new, _ = MUTANTS[name]
                text = src.read_text()
                if text.count(old) != 1:
                    sys.exit("mutant %s: pattern occurs %d times" % (name, text.count(old)))
                src.write_text(text.replace(old, new))
            h = build(root)
            print("%-13s PRG %s" % (name, h[:16]), flush=True)
            if name == "control":
                base_hash = h
            else:
                assert h != base_hash, "the mutant built the control's bytes (stale link?)"
            only = "ANS" if name == "control" else {"N": "AN", "S": "ANS"}[MUTANTS[name][2]]
            rc, fails, out = suite(root, only)
            if name == "control":
                ok = rc == 0
                print("  control: suite %s" % ("GREEN" if ok else "RED (%d fails)" % len(fails)), flush=True)
                if not ok:
                    print("\n".join(fails[:10]))
                    bad += 1
            else:
                ok = rc != 0                   # failed checks, or the CPU jammed / hung (also a kill)
                how = fails[0] if fails else (out.strip().splitlines() or ["-"])[-1][:140]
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
