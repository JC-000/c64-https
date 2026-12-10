#!/usr/bin/env python3
"""tools/package/verify_release.py — acceptance gate for the release artifacts.

Run after `make package`. Measures three things and prints the evidence; it
does not assert anything it has not just observed.

  1. REPRODUCIBILITY. Rebuilds every PRG variant a second time from clean and
     compares **PRG** sha256 against dist/build-info.txt. Object hashes are
     deliberately not compared: ca65 stamps wall-clock time into every .o
     header, so nobody can reproduce their own object hash twice. ld65 does
     not propagate that field, which is exactly what makes the PRG comparable.

  2. DISK IMAGES. Extracts each .d64's contents with c1541 and byte-compares
     them to the dist PRGs, then boots every image in VICE and asserts the
     banner. ip65 images will print NETWORK INIT FAILED without a network —
     that is expected and is NOT part of the pass criteria; the banner is.

  3. LISTENER. Runs the built single-file listener's own --selftest from a
     clean temp directory with no venv, which mints a cert and drives the
     server with a Python ssl client.

Environment:
  SKIP_REBUILD=1   skip check 1 (it costs four full builds)
  SKIP_VICE=1      skip the VICE boots (keeps the c1541 byte-compare)
  SKIP_LISTENER=1  skip check 3
  VICE_BOOT_TIMEOUT  seconds to wait for the banner (default 600: a loaded
                     host took 90 s for ip65-onchip and up to 150 s for uci)
"""
from __future__ import annotations

import os
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent.parent
DIST = REPO_ROOT / "dist"
BUILD_INFO = DIST / "build-info.txt"
BUILT_PRG = REPO_ROOT / "build" / "c64-https.prg"

sys.path.insert(0, str(REPO_ROOT / "tools"))

COMMON_BANNER = "C64-HTTPS CLIENT V0.1"
MENU_MARKER = "Q=QUIT"
# src/net/ip65/net_banner.s and src/net/uci/net.s respectively.
BACKEND_BANNERS = {"uci": "UCI NETWORKING", "ip65": "RR-NET (CS8900A) ETHERNET"}

results: list[tuple[str, bool, str]] = []

# The boot gate's drive setup (#288): a real serial LOAD under true drive
# emulation, never the KERNAL traps. The flags are what VICE is told; the
# resources are what it ended up with, read back from the running instance
# so a reverted or overridden flag fails the gate instead of quietly
# loading through the traps again.
TDE_ARGS = ("-drive8truedrive", "+trapdevice8", "+autostart-handle-tde")
TDE_RESOURCES = {"Drive8TrueEmulation": 1, "TrapDevice8": 0,
                 "AutostartHandleTrueDriveEmulation": 0}


def tde_resource_problems(resource_get) -> list[str]:
    """Each TDE_RESOURCES entry the instance does not hold, as text."""
    out = []
    for name, want in TDE_RESOURCES.items():
        try:
            got = resource_get(name)
        except Exception as exc:                            # noqa: BLE001
            out.append(f"{name}: unreadable ({type(exc).__name__})")
            continue
        if got != want:
            out.append(f"{name}={got!r}, want {want}")
    return out


def record(name: str, ok: bool, detail: str = "") -> bool:
    results.append((name, ok, detail))
    print(f"  [{'PASS' if ok else 'FAIL'}] {name}" + (f" — {detail}" if detail else ""))
    return ok


def sha256_of(path: Path) -> str:
    import hashlib
    return hashlib.sha256(path.read_bytes()).hexdigest()


def parse_build_info() -> list[dict]:
    """Return the per-variant records build_prgs.sh left behind."""
    if not BUILD_INFO.is_file():
        sys.exit(f"ERROR: {BUILD_INFO} missing — run `make package` first.")
    variants = []
    for line in BUILD_INFO.read_text().splitlines():
        if not line.startswith("variant="):
            continue
        rec: dict = {}
        # args= holds spaces, so peel the fixed keys off either end.
        head, _, rest = line.partition(" prg=")
        rec["key"] = head[len("variant="):]
        prg, _, rest = rest.partition(" args=")
        rec["prg"] = prg
        args, _, rest = rest.partition(" result=")
        rec["args"] = args
        # rest is "<result> [bytes=N sha256=H]" — the result value is bare.
        fields = rest.split()
        rec["result"] = fields[0] if fields else ""
        for kv in fields[1:]:
            k, _, v = kv.partition("=")
            rec[k] = v
        variants.append(rec)
    return variants


# ---------------------------------------------------------------------------
# 1. PRG reproducibility
# ---------------------------------------------------------------------------

def check_reproducible(variants: list[dict]) -> None:
    print("\n=== 1. PRG byte-reproducibility (second build from clean) ===")
    for rec in variants:
        if rec.get("result") != "OK":
            # Not a reproducibility failure — there is nothing to reproduce.
            # Reported once, up front, by report_missing_variants().
            print(f"  [n/a ] {rec['key']} — did not build; see the blocker above")
            continue
        subprocess.run(["make", "clean"], cwd=REPO_ROOT, check=True,
                       stdout=subprocess.DEVNULL)
        proc = subprocess.run(["make"] + rec["args"].split(), cwd=REPO_ROOT,
                              capture_output=True, text=True)
        if proc.returncode != 0:
            record(f"{rec['key']} rebuild", False,
                   f"make failed: {proc.stderr.strip().splitlines()[-1:]}")
            continue
        again = sha256_of(BUILT_PRG)
        record(f"{rec['key']} reproduces",
               again == rec["sha256"],
               f"{again[:16]}… vs {rec['sha256'][:16]}…")
        if rec.get("verifiers_file"):
            # The P-384 verifier file is a build product too: rebuilt from
            # the same pinned date and version it must be the same bytes, and
            # the table of hashes compiled into the rebuilt PRG must describe it.
            vf = REPO_ROOT / "build" / "p384" / rec["verifiers_file"]
            got = sha256_of(vf) if vf.is_file() else "(absent)"
            record(f"{rec['key']} verifier file reproduces", got == rec["verifiers_sha256"],
                   f"{rec['verifiers_file']} {got[:16]}… vs {rec['verifiers_sha256'][:16]}…")
            chk = subprocess.run(["make"] + rec["args"].split() + ["verifiers"],
                                 cwd=REPO_ROOT, capture_output=True, text=True)
            record(f"{rec['key']} PRG's compiled verifier table matches the file",
                   chk.returncode == 0,
                   "make verifiers: exit 0" if chk.returncode == 0
                   else f"make verifiers failed: {chk.stderr.strip().splitlines()[-1:]}")


def check_verifier_files(variants: list[dict]) -> None:
    """Every chain-check product ships its verifier file, byte-for-byte what was built."""
    print("\n=== 1c. P-384 verifier files in dist/ ===")
    chain = [r for r in variants if r.get("result") == "OK" and "TRUST_STORE=1" in r["args"].split()
             and "PQ_HYBRID=1" in r["args"].split()]
    if not chain:
        print("  [n/a ] no chain-check variant built")
        return
    seen = set()
    for rec in chain:
        name = rec.get("verifiers_file")
        if not name:
            record(f"{rec['key']} records a verifier file", False,
                   "build-info has no verifiers_file for a TRUST_STORE=1 PQ_HYBRID=1 product")
            continue
        seen.add(name)
        path = DIST / name
        if not path.is_file():
            record(f"{name} in dist/", False, "absent")
            continue
        got = sha256_of(path)
        record(f"{name} in dist/", got == rec.get("verifiers_sha256"),
               f"{path.stat().st_size} B, {got[:16]}… vs {str(rec.get('verifiers_sha256'))[:16]}…")
    stray = sorted(p.name for p in DIST.glob("VERIFIERS-*.BIN") if p.name not in seen)
    if stray:
        record("no unexpected verifier files", False, f"dist/ carries {stray}")


def check_prg_ranges(variants: list[dict]) -> None:
    """No dist PRG may load into the $D000-$DFFF I/O page (#288)."""
    print("\n=== 1b. PRG load ranges stay off the I/O page ===")
    from check_prg_io_range import prg_io_violation, prg_range
    prgs = [DIST / rec["prg"] for rec in variants if rec.get("result") == "OK"]
    if not prgs:
        record("dist PRGs to range-check", False,
               "no variant built, so nothing was checked")
        return
    for prg in prgs:
        if not prg.is_file():
            record(f"{prg.name} load range", False, "absent from dist/")
            continue
        data = prg.read_bytes()
        lo, hi = prg_range(data)
        bad = prg_io_violation(data)
        record(f"{prg.name} load range", bad is None,
               bad or f"${lo:04X}-${hi:04X}")


# ---------------------------------------------------------------------------
# 2. Disk images
# ---------------------------------------------------------------------------

def d64_images() -> list[Path]:
    return sorted(DIST.glob("*.d64"))


def expected_d64_images(variants: list[dict]) -> list[Path]:
    """The disk images that MUST exist, given which variants built.

    This is the antidote to a vacuous pass. Both disk checks used to iterate
    whatever `*.d64` happened to be in dist/, so an empty dist/ meant zero
    checks ran, zero failed, and the run reported RELEASE ARTIFACTS VERIFIED —
    a green light over a release with no disks in it at all. Deriving the
    expected set from the build record instead means an absent image is a
    failed check rather than a check nobody ran.
    """
    ok = [r for r in variants if r.get("result") == "OK"]
    # One image per variant, and ONLY that. The per-backend combo disks were
    # retired when the UCI lineup reached three variants: 3 x 248 = 744
    # blocks does not fit a .d64's 664, so a combo image would have had to
    # silently omit a product. Every disk now carries exactly the one
    # variant named on its label.
    images = [DIST / f"c64-https-{r['key']}.d64" for r in ok]
    return sorted(set(images))


def check_d64_contents(variants: list[dict]) -> None:
    """Read each PRG back out of each disk and byte-compare it."""
    print("\n=== 2a. D64 contents (c1541 read-back, byte-compare) ===")
    c1541 = os.environ.get("C1541", "c1541")
    if not shutil.which(c1541):
        record("c1541 available", False, "not on PATH")
        return
    expected = expected_d64_images(variants)
    if not expected:
        record("disk images expected", False,
               "no variant built, so no disk image could be expected — "
               "nothing here was verified")
        return
    present = set(d64_images())
    for image in expected:
        if image not in present:
            record(f"{image.name} exists", False,
                   "expected from the build record but absent from dist/ — "
                   "did build_d64.sh run?")
    stray = sorted(p.name for p in present - set(expected))
    if stray:
        record("no unexpected disk images", False,
               f"dist/ carries images no variant accounts for: {stray}")
    by_prg = {r["prg"]: r for r in variants}
    for image in [i for i in expected if i in present]:
        listing = subprocess.run([c1541, "-attach", str(image), "-list"],
                                 capture_output=True, text=True).stdout
        names = [ln.split('"')[1] for ln in listing.splitlines()
                 if ln.count('"') >= 2 and " prg " in ln.lower()]
        if not names:
            record(f"{image.name} has files", False, "no PRG entries in directory")
            continue
        with tempfile.TemporaryDirectory() as tmp:
            ok = True
            detail = []
            for name in names:
                out = Path(tmp) / f"{name}.prg"
                subprocess.run([c1541, "-attach", str(image),
                                "-read", f"{name},p", str(out)],
                               capture_output=True, text=True)
                if not out.is_file():
                    ok = False
                    detail.append(f"{name}: unreadable")
                    continue
                # Match it against whichever dist PRG has the same bytes.
                got = sha256_of(out)
                match = [p for p, r in by_prg.items()
                         if r.get("sha256") == got]
                if match:
                    detail.append(f"{name} == {match[0]}")
                else:
                    ok = False
                    detail.append(f"{name}: {got[:12]}… matches no dist PRG")
            record(f"{image.name} carries the built PRGs", ok, "; ".join(detail))
            # A chain-check product's disk also carries the verifier file
            # (SEQ "verifiers"; distribution copy only).
            key = image.stem[len("c64-https-"):]
            want = next((r for r in variants if r["key"] == key and r.get("verifiers_file")), None)
            if want:
                out = Path(tmp) / "verifiers.seq"
                subprocess.run([c1541, "-attach", str(image), "-read", "verifiers,s", str(out)],
                               capture_output=True, text=True)
                got = sha256_of(out) if out.is_file() else "(unreadable)"
                record(f"{image.name} carries {want['verifiers_file']}",
                       got == want["verifiers_sha256"], f"{got[:16]}…")


def check_d64_boots(variants: list[dict]) -> None:
    """Autostart every disk image in VICE and assert the boot banner.

    The load is a real KERNAL serial LOAD under true drive emulation
    (-drive8truedrive, +trapdevice8, +autostart-handle-tde), which is what
    a .d64 on a real 1541 does: every byte is a CPU store, so an image that
    reaches the I/O page writes the chip registers (#288; the build-side
    guard is tools/test_prg_io_range.py). It used to load through the
    KERNAL traps because "the TDE load never finishes". Two causes, both
    measured for #288: the poll below halted the machine for its whole
    sleep (every binary-monitor command halts the 6510 until resume(), and
    the loop read AFTER resuming), and the UCI images then ran to $DFFF and
    froze the load with its pointer in CIA1's page ($DC06, $DC09 and
    $DC0A observed). With the loop resuming after the read and the pad gone,
    each image loads under TDE in ~20 s. The drive setup is read back from
    the instance (TDE_RESOURCES) and a mismatch fails the image.

    What this gate can and cannot see: it catches an image whose I/O writes
    HANG the load. One that writes the registers and still loads would pass
    here; the PRG load-range check (check_prg_ranges, and the Makefile's
    post-link check, both tools/check_prg_io_range.py) is what catches that.

    The pass criterion is the BANNER, not the menu. Two reasons, both
    measured. The ip65 images print NETWORK INIT FAILED with no network
    attached, which is expected and says nothing about the image. And the menu
    is not reachable in a test-shaped budget: boot's table init runs at
    emulated 1 MHz because VICE 3.10 has no usable warp, and a 900 s probe on
    c64-https-uci-reu.d64 saw the banner at 6.0 s and never reached Q=QUIT.
    Whether the menu appeared is reported as extra information, never as the
    verdict.
    """
    print("\n=== 2b. D64 boots to the banner in VICE ===")
    try:
        from c64_test_harness import ViceInstanceManager
        from c64_test_harness.screen import ScreenGrid
        from _vice_helpers import default_vice_config
    except Exception as exc:                                # noqa: BLE001
        record("c64_test_harness importable", False, f"{type(exc).__name__}: {exc}")
        return
    timeout = float(os.environ.get("VICE_BOOT_TIMEOUT", "600"))
    import time
    expected = expected_d64_images(variants)
    present = set(d64_images())
    if not expected:
        record("disk images to boot", False,
               "no variant built, so nothing was booted — "
               "nothing here was verified")
        return
    for image in expected:
        if image not in present:
            record(f"{image.name} bootable", False, "image absent from dist/")
    for image in [i for i in expected if i in present]:
        # Backend is in the filename by construction (see _common.sh); the
        # per-backend disks autostart their first file, which is that
        # backend's REU profile.
        backend = "uci" if "-uci" in image.name else "ip65"
        expected = BACKEND_BANNERS[backend]
        foreign_banners = {k: v for k, v in BACKEND_BANNERS.items()
                           if k != backend}
        # -autostart on a .d64 loads and runs the first program on the disk.
        config = default_vice_config(prg_path=str(image), warp=True,
                                     ntsc=True, sound=False,
                                     extra_args=list(TDE_ARGS))
        seen: dict[str, float] = {}
        needles = [COMMON_BANNER, expected, MENU_MARKER] + list(foreign_banners.values())
        try:
            with ViceInstanceManager(config=config) as mgr:
                inst = mgr.acquire()
                bad_drive = tde_resource_problems(inst.transport.resource_get)
                if bad_drive:
                    mgr.release(inst)
                    record(f"{image.name} boots under true drive emulation",
                           False, "; ".join(bad_drive))
                    continue
                start = time.monotonic()
                inst.transport.resume()
                while time.monotonic() - start < timeout:
                    time.sleep(5.0)
                    # Read, THEN resume: the read halts the 6510, and the
                    # machine must run through the next sleep.
                    try:
                        text = ScreenGrid.from_transport(
                            inst.transport).continuous_text().upper()
                    except Exception:                       # noqa: BLE001
                        continue
                    finally:
                        try:
                            inst.transport.resume()
                        except Exception:                   # noqa: BLE001
                            pass
                    for needle in needles:
                        if needle in text and needle not in seen:
                            seen[needle] = time.monotonic() - start
                    # Stop as soon as the verdict is decided. The banner is
                    # printed in one pass, so a foreign backend line cannot
                    # appear after the expected one; waiting on for the menu
                    # would add minutes of emulated table-init per image
                    # without changing the answer.
                    if COMMON_BANNER in seen and expected in seen:
                        break
                    if MENU_MARKER in seen:
                        break
                mgr.release(inst)
        except Exception as exc:                            # noqa: BLE001
            record(f"{image.name} boots", False, f"{type(exc).__name__}: {exc}")
            continue
        foreign = [v for v in foreign_banners.values() if v in seen]
        ok = COMMON_BANNER in seen and expected in seen and not foreign
        detail = ", ".join(f"{n!r} at {t:.0f}s" for n, t in sorted(
            seen.items(), key=lambda kv: kv[1]))
        if not detail:
            detail = f"nothing recognisable on screen within {timeout:.0f}s"
        if foreign:
            detail += f"; UNEXPECTED foreign banner {foreign}"
        if not ok:
            detail += f" (boot budget {timeout:.0f}s; VICE_BOOT_TIMEOUT to change)"
        record(f"{image.name} boots to the banner", ok, detail)


# ---------------------------------------------------------------------------
# 3. Listener
# ---------------------------------------------------------------------------

def check_listener() -> None:
    print("\n=== 3. Single-file listener selftest (clean temp dir, no venv) ===")
    bundle = DIST / "c64-https-listener.py"
    if not bundle.is_file():
        record("listener bundle present", False, f"{bundle} missing")
        return
    import ssl
    if not getattr(ssl, "HAS_TLSv1_3", False):
        record("listener selftest", False,
               f"this interpreter has no TLS 1.3 ({ssl.OPENSSL_VERSION}); "
               "re-run with PACKAGE_PYTHON=<a python built on OpenSSL 1.1.1+>")
        return
    with tempfile.TemporaryDirectory(prefix="c64-listener-verify-") as tmp:
        proc = subprocess.run([sys.executable, str(bundle), "--selftest"],
                              cwd=tmp, capture_output=True, text=True)
        for ln in proc.stdout.splitlines():
            print(f"      {ln}")
        record("listener selftest", proc.returncode == 0,
               f"exit {proc.returncode}")
        # The bundle must not have left anything behind in the working dir.
        leftovers = sorted(p.name for p in Path(tmp).iterdir())
        record("selftest leaves no droppings", not leftovers,
               f"found {leftovers}" if leftovers else "clean")


def summarize(results: list, missing: int, skipped: list) -> tuple:
    """Turn the recorded checks into a verdict. Pure — see test_package_verify.py.

    Split out of main() precisely because this is where the pressure to say
    something reassuring lands. The ordering below is the whole contract:

      1. zero checks   -> failure. A gate that ran nothing is not a gate that
                          passed, and this is not hypothetical: the glob-driven
                          disk checks used to record nothing on an empty dist/
                          and the run reported RELEASE ARTIFACTS VERIFIED.
      2. any failure   -> failure.
      3. any missing   -> RELEASE INCOMPLETE. What is present may verify fine;
                          the matrix is still not releasable.
      4. any skip      -> PARTIAL VERIFICATION, exit 0 so SKIP_* stays usable
                          for narrowing, but never the word VERIFIED — a run
                          that skipped sections is evidence about what ran, not
                          about the release.
      5. otherwise     -> RELEASE ARTIFACTS VERIFIED.

    Rule 1 is checked before rule 4 on purpose: skipping every section must
    not launder an empty run into a cheerful PARTIAL.
    """
    failed = [n for n, ok, _ in results if not ok]
    lines = ["\n" + "=" * 60,
             f"{len(results) - len(failed)}/{len(results)} checks passed"]
    if not results:
        lines.append("NOTHING WAS VERIFIED — no check ran. This is a failure, "
                     "not a pass.")
        return 1, lines
    if failed:
        lines.append("FAILED:")
        lines += [f"  - {name}" for name in failed]
        return 1, lines
    if missing:
        lines.append(f"Everything present verifies, but {missing} variant(s) "
                     f"are MISSING — see the blocker above.")
        lines.append("RELEASE INCOMPLETE")
        return 1, lines
    if skipped:
        lines.append(f"PARTIAL VERIFICATION — everything that ran passed, but "
                     f"these were SKIPPED: {', '.join(skipped)}.")
        lines.append("Not a release gate. Re-run without SKIP_* before tagging.")
        return 0, lines
    lines.append("RELEASE ARTIFACTS VERIFIED")
    return 0, lines


def report_missing_variants(variants: list[dict]) -> int:
    """Surface variants that never built, with the toolchain's own reason.

    These are release blockers, but they are not verification failures: there
    is no artifact to verify. Counting them as failed checks would bury the
    one line that says what to fix under a pile of consequential noise, so
    they get their own section and their own exit path.
    """
    missing = [r for r in variants if r.get("result") != "OK"]
    if not missing:
        return 0
    reasons = {}
    if BUILD_INFO.is_file():
        for line in BUILD_INFO.read_text().splitlines():
            if line.startswith("failreason="):
                key, _, why = line[len("failreason="):].partition(" ")
                reasons[key] = why
    print("\n" + "=" * 78)
    print(f" BLOCKER — {len(missing)} of {len(variants)} variants did not build")
    print("=" * 78)
    for rec in missing:
        print(f"\n  {rec['prg']}   (make {rec['args']})")
        print(f"    {reasons.get(rec['key'], 'no reason recorded')}")
    print("\n  dist/ holds only the variants that did build. This is not a"
          "\n  releasable matrix; fix the build before tagging.")
    return len(missing)


def main() -> int:
    variants = parse_build_info()
    print(f"Verifying {len(variants)} PRG variants and "
          f"{len(d64_images())} disk images in {DIST}")
    missing = report_missing_variants(variants)

    skipped: list[str] = []
    if os.environ.get("SKIP_REBUILD") != "1":
        check_reproducible(variants)
    else:
        print("\n=== 1. PRG reproducibility SKIPPED (SKIP_REBUILD=1) ===")
        skipped.append("reproducibility")

    check_prg_ranges(variants)
    check_verifier_files(variants)
    check_d64_contents(variants)
    if os.environ.get("SKIP_VICE") != "1":
        check_d64_boots(variants)
    else:
        print("\n=== 2b. VICE boots SKIPPED (SKIP_VICE=1) ===")
        skipped.append("VICE boots")

    if os.environ.get("SKIP_LISTENER") != "1":
        check_listener()
    else:
        print("\n=== 3. Listener SKIPPED (SKIP_LISTENER=1) ===")
        skipped.append("listener")

    code, lines = summarize(results, missing, skipped)
    for line in lines:
        print(line)
    return code


if __name__ == "__main__":
    sys.exit(main())
