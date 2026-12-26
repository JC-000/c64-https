#!/usr/bin/env python3
"""test_p384_verifiers.py - the verifier file and the two-pass link (step 4a).

No VICE. Builds the two shipped swapping products (BACKEND=uci TRUST_STORE=1
PQ_HYBRID=1, onchip and comb) in a PRIVATE COPY of the working tree and checks,
for each, from the bytes alone (own parser, own hashlib; not the build's check):

  - the table compiled into the final PRG (p384_vf_name/slot/table, read at the
    addresses labels.txt gives) names VERIFIERS-<PRODUCT>-<ver>.BIN, whose four
    slices hash to the table's SHA-256s and whose offsets/lengths are the table's;
    the file is exactly [ring][anchor extent][P-256 pristine (onchip only)][P-384 slot image]
    (table order: ring, P-256, P-384, extent);
  - the P-256 pristine image is the FINAL PRG's own slot bytes, and the table
    lies outside the slot (it holds the hash of the slot it would otherwise be in);
  - p384-module.json and p384-ring.json name the FINAL PRG's sha256, and the slot
    in them is the one in the map; no build/p384/pass1 is left behind;
  - a PRG with the first-pass PLACEHOLDER table, with one table hash bit flipped,
    or with a different file behind the table, is refused by `check`;
  - flipping one byte of the ring source (after unlinking the PRG and the
    objects: same-second relinks are a known make 3.81 trap) changes the ring
    hash in the table and the PRG, and the new build is self-consistent again;
  - VERIFIERS_VERSION changes the compiled name and the file's name, and the old
    file is gone;
  - make -n / -q write nothing under build/;
  - the effective build date (P384_BUILD_DATE, else HEAD's commit date) is part of
    build/flags.stamp: a new date relinks without make clean, the same date builds
    nothing, make -n/-q on a new date write nothing; with no date and no git the
    build fails loudly and says what to set;
  - a failing build_verifiers.sh removes the PRG it was asked to produce;
  - the name limit (uci_dos.s: a name under 256 B) is enforced.

Usage: python3 tools/test_p384_verifiers.py [--product onchip|comb|both]
"""
import hashlib
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import _private_uci_build as pb  # noqa: E402
from _pq_testlib import Tally  # noqa: E402
from _skip_policy import verdict  # noqa: E402

REPO = Path(__file__).resolve().parent.parent
ARGS = {
    "onchip": ["BACKEND=uci", "USE_NISTCURVES_ONCHIP=1", "TRUST_STORE=1", "TRUST_RELEASE=1", "PQ_HYBRID=1"],
    "comb": ["BACKEND=uci", "USE_NISTCURVES_ONCHIP_COMB=1", "TRUST_STORE=1", "TRUST_RELEASE=1", "PQ_HYBRID=1"],
}
VER = "0.7.1"
REC = 36


def sha(b):
    return hashlib.sha256(b).hexdigest()


def make(root, args, *extra, check=True, date="20260101"):
    # the private copy has no .git: the ring's build date must be given (date=None: not given)
    env = dict(os.environ)
    env.pop("P384_BUILD_DATE", None)
    if date:
        env["P384_BUILD_DATE"] = date
    r = subprocess.run(["make"] + args + list(extra), cwd=root, capture_output=True, text=True, env=env)
    if check and r.returncode != 0:
        print(r.stdout[-2500:], r.stderr[-2500:])
        raise SystemExit("build failed in %s" % root)
    return r


def labels(root):
    out = {}
    for line in open(root / "build" / "labels.txt"):
        m = re.match(r"al\s+(?:C:)?([0-9A-Fa-f]+)\s+\.(\S+)", line)
        if m:
            out[m.group(2)] = int(m.group(1), 16)
    return out


def table(root):
    """(name, (slot_start, slot_size), [(off, len, sha32)] x4), parsed here."""
    prg = (root / "build" / "c64-https.prg").read_bytes()
    lab = labels(root)
    load = prg[0] | prg[1] << 8
    at = lambda sym, n: prg[lab[sym] - load + 2: lab[sym] - load + 2 + n]
    name = at("p384_vf_name", 96).split(b"\0")[0].decode()
    sl = at("p384_vf_slot", 8)         # slot start/size, then the two entry points
    tb = at("p384_vf_table", 4 * REC)
    recs = [(tb[i * REC] | tb[i * REC + 1] << 8, tb[i * REC + 2] | tb[i * REC + 3] << 8,
             bytes(tb[i * REC + 4:(i + 1) * REC])) for i in range(4)]
    table.entry = (sl[4] | sl[5] << 8, sl[6] | sl[7] << 8)
    return name, (sl[0] | sl[1] << 8, sl[2] | sl[3] << 8), recs, prg, lab, load


def map_slot(root):
    for line in open(root / "build" / "c64-https.map"):
        f = line.split()
        if len(f) == 5 and f[0] == "LIB_NISTCURVES_P256_CODE" and re.fullmatch(r"[0-9A-F]{6}", f[1]):
            return int(f[1], 16), int(f[3], 16)


def consistent(T, root, prod, tag, ver=VER):
    path, slot, recs, prg, lab, load = table(root)
    # the folder is the one TRUSTED-HOSTS.A/.B are opened in: the store's own string (build/https_host.inc)
    sd = re.search(r'TRUST_STORE_DIR_STR "([^"]*)"', (root / "build" / "https_host.inc").read_text()).group(1)
    name = "VERIFIERS-%s-%s.BIN" % (prod.upper(), ver)
    T.check(path == sd + "/" + name, f"{tag}: the file is opened by its FULL path {path} (store folder {sd})")
    bin_ = root / "build" / "p384" / name
    T.check(bin_.exists(), f"{tag}: {name} exists")
    blob = bin_.read_bytes()
    T.check(slot == map_slot(root), f"{tag}: slot words {slot[0]:04X}/{slot[1]} == the map's")
    rj = json.load(open(root / "build/p384/p384-ring.json"))
    mj = json.load(open(root / "build/p384/p384-module.json"))
    T.check(table.entry == (rj["images"]["prod"]["symbols"]["ring_phase_a"], mj["symbols"]["ecdsa_verify_384"]),
            f"{tag}: p384_vf_entry == (ring_phase_a, ecdsa_verify_384) of the final json files",
            f"${table.entry[0]:04X}/${table.entry[1]:04X}")
    ts = lab["p384_vf_table"]
    T.check(not (ts < slot[0] + slot[1] and ts + 4 * REC > slot[0]), f"{tag}: the table (${ts:04X}) lies outside the slot")
    ok = True
    for (off, ln, h), n in zip(recs, ("ring", "p256", "p384", "anchors")):
        if n == "p256" and prod == "comb":
            cutc = prg[slot[0] - load + 2: slot[0] - load + 2 + slot[1]]
            T.check((off, ln, h) == (0, slot[1], bytes.fromhex(sha(cutc))),
                    f"{tag}: comb's P-256 record is (0, slot size, SHA-256 of the PRG's slot bytes)")
            continue
        T.check(sha(blob[off:off + ln]).encode() == h.hex().encode() and off + ln <= len(blob),
                f"{tag}: {n} record (off {off}, len {ln}) hashes to the file's slice")
    T.check(recs[0][0] == 0 and recs[0][0] + recs[0][1] == recs[3][0]
            and recs[3][0] + recs[3][1] == (recs[1][0] if prod == "onchip" else recs[2][0]),
            f"{tag}: the file is [ring][anchor extent][...] back to back")
    T.check(blob[recs[3][0]:recs[3][0] + recs[3][1]] == (root / "build/p384/p384-anchors.bin").read_bytes()
            and recs[3][1] == rj["images"]["prod"]["extent"]["length"]
            and rj["images"]["prod"]["extent"]["sha256"] == recs[3][2].hex(),
            f"{tag}: the extent slice == p384-anchors.bin == the ring json's extent")
    T.check(recs[2][0] + recs[2][1] == len(blob), f"{tag}: the file ends where the P-384 image ends ({len(blob)} B)")
    cut = prg[slot[0] - load + 2: slot[0] - load + 2 + slot[1]]
    if prod == "onchip":
        T.check(blob[recs[1][0]:recs[1][0] + recs[1][1]] == cut, f"{tag}: the P-256 pristine image == the final PRG's slot bytes")
    final = sha(prg)
    j1 = json.load(open(root / "build/p384/p384-module.json"))
    j2 = json.load(open(root / "build/p384/p384-ring.json"))
    T.check(j1["prg_sha256"] == final and j2["prg_sha256"] == final, f"{tag}: both json files name the FINAL PRG")
    T.check(not (root / "build/p384/pass1").exists(), f"{tag}: no pass-1 directory is left")
    T.check(blob[:recs[0][1]] == (root / "build/p384/p384-ring.bin").read_bytes(), f"{tag}: ring slice == p384-ring.bin")
    return name, recs, final


def run_check(root, prod, prg=None, ver=VER):
    prg = prg or (root / "build" / "c64-https.prg")
    r = subprocess.run([sys.executable, str(root / "tools/p384_verifiers.py"), "check", "--prg", str(prg),
                        "--labels", str(root / "build/labels.txt"), "--map", str(root / "build/c64-https.map"),
                        "--dir", str(root / "build/p384"), "--product", prod.upper(), "--version", ver],
                       capture_output=True, text=True)
    return r.returncode, r.stdout + r.stderr


def tree_state(root):
    out = {}
    for d, _, fs in os.walk(root / "build"):
        for f in fs:
            p = os.path.join(d, f)
            st = os.stat(p)
            out[p] = (st.st_mtime_ns, st.st_size)
    return out


def run_product(prod, T):
    print(f"\n=== {prod} ===")
    root = Path(tempfile.mkdtemp(prefix="c64-https-p384vf-"))
    try:
        pb._sync(root)
        make(root, ARGS[prod])
        name, recs, final = consistent(T, root, prod, "fresh build")
        rc, out = run_check(root, prod)
        T.check(rc == 0, "tools/p384_verifiers.py check accepts the final PRG", out.strip()[-200:])

        # a first-pass / tampered PRG must not pass for a finished one
        n, slot, rs, prg, lab, load = table(root)
        tb = lab["p384_vf_table"] - load + 2
        for what, mut in (
                ("placeholder table", lambda b: [b.__setitem__(slice(tb + 4 + i * REC, tb + (i + 1) * REC), b"\xEE" * 32) for i in range(3)]),
                ("one table hash bit flipped", lambda b: b.__setitem__(tb + 4 + REC + 7, b[tb + 4 + REC + 7] ^ 1)),
                ("table length word changed", lambda b: b.__setitem__(tb + 2, (b[tb + 2] + 1) & 255)),
                ("name changed", lambda b: b.__setitem__(lab["p384_vf_name"] - load + 2, ord("X")))):
            b = bytearray(prg)
            mut(b)
            if prod == "comb" and "P-256" in what:
                pass
            p = root / "bad.prg"
            p.write_bytes(bytes(b))
            rc, out = run_check(root, prod, p)
            T.check(rc != 0, f"check refuses a PRG with {what}", out.strip()[-120:])
        # the file behind the table changed
        f = root / "build/p384" / name
        orig = f.read_bytes()
        f.write_bytes(orig[:-1] + bytes([orig[-1] ^ 0xFF]))
        rc, out = run_check(root, prod)
        T.check(rc != 0, "check refuses when the file behind the table changed")
        f.write_bytes(orig)

        # -n / -q / -t write nothing
        before = tree_state(root)
        for flag in ("-n", "-q"):
            make(root, ARGS[prod], flag, check=False)
        T.check(tree_state(root) == before, "make -n / -q write nothing under build/")
        r = make(root, ARGS[prod])
        T.check("build_verifiers" not in r.stdout, "a second make has nothing to do")

        # the build date is in flags.stamp: a new date relinks with no make clean
        prgp = root / "build/c64-https.prg"
        h0 = sha(prgp.read_bytes())
        stamp0 = (root / "build/flags.stamp").read_text()
        T.check("P384_BUILD_DATE=20260101" in stamp0, "flags.stamp carries the effective build date")
        before = tree_state(root)
        for flag in ("-n", "-q"):
            make(root, ARGS[prod], flag, "P384_BUILD_DATE=20991231", check=False)
        T.check(tree_state(root) == before, "make -n / -q on a NEW date write nothing under build/")
        r = make(root, ARGS[prod], "P384_BUILD_DATE=20991231")
        h1 = sha(prgp.read_bytes())
        T.check("Nothing to be done" not in r.stdout and h1 != h0, "a new P384_BUILD_DATE relinks without make clean: the PRG hash moves")
        T.check(json.load(open(root / "build/p384/p384-ring.json"))["build_date"] == "20991231", "the new date is in the ring")
        r = make(root, ARGS[prod], "P384_BUILD_DATE=20991231")
        T.check("build_verifiers" not in r.stdout and sha(prgp.read_bytes()) == h1, "the same date again: nothing rebuilds, same PRG")
        make(root, ARGS[prod])
        T.check(sha(prgp.read_bytes()) == h0, "back to the first date: the first PRG, byte for byte")
        # no date and no git (this copy has no .git): a loud failure that says what to set
        r = make(root, ARGS[prod], check=False, date=None)
        T.check(r.returncode != 0 and "P384_BUILD_DATE=YYYYMMDD" in (r.stdout + r.stderr) and not prgp.exists(),
                "no P384_BUILD_DATE and no git: the build fails, names P384_BUILD_DATE=YYYYMMDD, leaves no PRG",
                (r.stdout + r.stderr)[-200:])
        make(root, ARGS[prod])
        T.check(sha(prgp.read_bytes()) == h0, "with the date given again: the first PRG again")

        # one byte of the ring source: unlink the PRG and the objects, rebuild
        ring = root / "src/ring/ring.s"
        orig_src = ring.read_text()
        assert "dimtab: .byte 31,28" in orig_src
        ring.write_text(orig_src.replace("dimtab: .byte 31,28", "dimtab: .byte 30,28"))   # one byte of the ring image
        (root / "build/c64-https.prg").unlink()
        for o in (root / "build").rglob("*.o"):
            if "p384" not in str(o) and "nc-build" not in str(o):
                o.unlink()
        make(root, ARGS[prod])
        name2, recs2, final2 = consistent(T, root, prod, "after a ring-source byte")
        T.check(recs2[0][2] != recs[0][2] and final2 != final, "the compiled ring hash and the PRG changed")
        T.check(recs2[0][1] == recs[0][1], "the ring image is the same length (one byte flipped, none added)")
        ring.write_text(orig_src)

        # the version names the file
        (root / "build/c64-https.prg").unlink()
        make(root, ARGS[prod], "VERIFIERS_VERSION=0.6.2")
        name3, _, final3 = consistent(T, root, prod, "VERIFIERS_VERSION=0.6.2", ver="0.6.2")
        T.check(not (root / "build/p384" / name).exists(), "the old version's file is gone")
        T.check(name3 != name and final3 != final2, "the version changes the compiled name and the PRG")

        # a long store folder must still LINK (every character of TRUST_STORE_DIR lands in the store's
        # path string; the hardware rigs use /USB1/c64https-test, the Makefile allows 33 chars of dir)
        (root / "build/c64-https.prg").unlink()
        longdir = "/USB1/" + "c64https-test-" + "x" * (33 - len("/USB1/c64https-test-"))
        assert len(longdir) == 33, longdir
        r = make(root, ARGS[prod], f"TRUST_STORE_DIR={longdir}", check=False)
        T.check(r.returncode == 0 and (root / "build/c64-https.prg").exists(),
                f"links with a {len(longdir)}-character TRUST_STORE_DIR", (r.stdout + r.stderr)[-300:])
        if r.returncode == 0:
            consistent(T, root, prod, f"TRUST_STORE_DIR={longdir}", ver=VER)
    finally:
        shutil.rmtree(root, ignore_errors=True)


def unit(T):
    print("\n=== unit ===")
    tool = REPO / "tools/p384_verifiers.py"
    d = Path(tempfile.mkdtemp(prefix="c64-https-p384vf-u-"))
    try:
        ph = d / "ph.inc"
        r = subprocess.run([sys.executable, str(tool), "inc", "--placeholder", "--product", "ONCHIP",
                            "--version", VER, "--store-dir", "/USB1/C64-HTTPS", "--out-inc", str(ph)],
                           capture_output=True, text=True)
        T.check(r.returncode == 0 and "$EE" in ph.read_text(), "placeholder inc is written with $EE hashes")
        long_dir = "/" + "a" * 240
        r = subprocess.run([sys.executable, str(tool), "inc", "--placeholder", "--product", "ONCHIP",
                            "--version", VER, "--store-dir", long_dir, "--out-inc", str(d / "x.inc")],
                           capture_output=True, text=True)
        T.check(r.returncode != 0 and "256" in r.stderr, "a path of 270 chars is refused (dos_open: name < 256 B)")
        edge = "/" + "a" * (254 - len("/VERIFIERS-ONCHIP-%s.BIN" % VER) - 1)
        r = subprocess.run([sys.executable, str(tool), "inc", "--placeholder", "--product", "ONCHIP",
                            "--version", VER, "--store-dir", edge, "--out-inc", str(d / "y.inc")],
                           capture_output=True, text=True)
        T.check(r.returncode == 0, "a path of exactly 254 chars is accepted")
        # a failing build_verifiers.sh removes the PRG it was asked for
        prg = d / "c64-https.prg"
        prg.write_bytes(b"x")
        env = dict(os.environ, CA65="ca65", LD65="ld65", PRG=str(prg), LABELS=str(d / "l"), LINK_MAP=str(d / "m"),
                   PRODUCT="BOGUS", VERSION=VER, STORE_DIR="/USB1/C64-HTTPS", CA65FLAGS="", LD65_BASE="",
                   LD65FLAGS="", OBJS="", LIBS="")
        r = subprocess.run(["bash", str(REPO / "tools/integration/build_verifiers.sh")], cwd=REPO, env=env,
                           capture_output=True, text=True)
        T.check(r.returncode != 0 and not prg.exists(), "a failing build_verifiers.sh leaves no PRG behind")
        shutil.rmtree(REPO / "build/p384/pass1", ignore_errors=True)
    finally:
        shutil.rmtree(d, ignore_errors=True)


def main():
    which = "both"
    if "--product" in sys.argv:
        which = sys.argv[sys.argv.index("--product") + 1]
    prods = ["onchip", "comb"] if which == "both" else [which]
    T = Tally()
    unit(T)
    for p in prods:
        run_product(p, T)
    print(f"\n{T.passed} passed, {T.failed} failed")
    sys.exit(verdict(T.passed, T.failed, certifies="the P-384 verifier file and two-pass link"))


if __name__ == "__main__":
    main()
