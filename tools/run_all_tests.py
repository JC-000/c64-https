#!/usr/bin/env python3
"""Run all c64-https test suites in parallel using ViceInstanceManager.

Usage:
    python3 tools/run_all_tests.py [--workers N] [--seed S] [--skip-slow]
"""

import os
import random
import subprocess
import sys
import time
from concurrent.futures import ThreadPoolExecutor, as_completed

os.chdir(os.path.join(os.path.dirname(os.path.abspath(__file__)), ".."))

from c64_test_harness import (
    Labels, ViceConfig, ViceInstanceManager,
    read_bytes, write_bytes, jsr, wait_for_text,
)
from _vice_helpers import menu_wait, require_menu_wait_env  # noqa: E402

PRG_PATH = os.path.join("build", "c64-https.prg")
LABELS_PATH = os.path.join("build", "labels.txt")
FLAGS_STAMP = os.path.join("build", "flags.stamp")

# Import each test module's run function
sys.path.insert(0, "tools")

from _skip_policy import cannot_run, verdict  # noqa: E402


# The suites this runner covers, in launch order, and the single source of
# truth for that set: main() schedules exactly these and run_test_suite()
# must carry an arm for each. Ordering is a scheduling hint, not policy —
# x509 is by far the slowest (~5 min for the ECDSA verify) so it goes first,
# and entropy uses manual breakpoints sensitive to CPU state so it wants an
# early, fresh worker. The rest fill in around them.
#
# tools/test_runner_coverage.py asserts by AST that this list, plus
# UNDISPATCHED_SUITES below, accounts for every tools/test_*.py defining a
# module-level run_tests() — the interface this runner dispatches through.
# Adding a suite and forgetting to wire it here is a test failure, not a
# silently smaller TOTAL (issue #169).
SUITE_ORDER = (
    "x25519_pin",
    "x509",
    "entropy",
    "net",
    "sha256",
    "tls_transcript",
    "crypto",
    "hkdf",
    "keyschedule",
    "http",
    "tls_record",
    "tls_handshake",
    "x25519",
    "finished_verify",
    "ecdh_zero_check",
    "hs_sequence",
    "reu_row_abi",
    "body_truncation",
    "aead_fail_closed",
    "tls_connected_latch",
    "server_closed_msg",
    "resp_display",
    "drbg_isolation",
    "curve_refusal",
    "hs_gate_pins",
    "certverify_der",
)

# PQ_HYBRID=1 suites. They are standalone main() programs (no run_tests()), so
# the coverage guard below does not reach them, and this runner builds the
# default ip65 image, which they cannot run on. Run them directly, each builds
# (or with C64_SKIP_BUILD=1 reuses) the BACKEND=uci USE_NISTCURVES_ONCHIP=1
# PQ_HYBRID=1 image:
#   tools/test_mlkem_placement.py   link-time placement + mutants   (#313)
#   tools/test_mlkem_linked.py      the image runs: copy, KeyGen, Decaps (#313)
#   tools/test_pq_sh.py             the streaming ServerHello reader    (P4)
#   tools/test_pq_kem.py            KeyGen / CH / Decaps / tls_connect  (P4)
#   tools/test_pq_keyschedule.py    hybrid IKM mlkem_ss || x25519_ss + zeroing (P5)
#   tools/mutate_pq_sh.py           breaks each P4 check, expects red   (P4)
#   tools/test_pq_keylog_check.py   the hardware oracle (pytest, no VICE)
# P384_CHAIN suites (TRUST_STORE=1 PQ_HYBRID=1; onchip and comb; same reason):
#   tools/test_p384_chain.py        slot latch, stash, gate
#   tools/test_p384_verifiers.py    the verifier file's build
#   tools/test_p384_driver.py       the post-close driver (--product onchip|comb)
#   tools/test_p384_policy.py       the trust policy's use of the verdict (step 5)
#   tools/mutate_p384_driver.py, tools/mutate_p384_policy.py   break each, expect red

# Suites that define run_tests() but are deliberately NOT dispatched here,
# as {module: why}. Anything absent from both this and SUITE_ORDER fails
# tools/test_runner_coverage.py.
UNDISPATCHED_SUITES = {
    "test_tls_deframer": (
        "does not speak this runner's interface: run_tests() takes "
        "(transport, labels, cert_der, pubkey_xy, wiki_leaf) and returns a "
        "4-tuple (plumb_pass, plumb_fail, defr_pass, defr_fail), not "
        "(passed, failed). It also needs minted cert fixtures and a "
        "BACKEND=uci build -- its deframer scenarios are an acceptance gate "
        "that xfails by design on the ip65 build this runner produces, so "
        "folding it into the TOTAL would report expected xfails as "
        "regressions. Run it directly: python3 tools/test_tls_deframer.py"
    ),
    "test_ecdsa_kat_oracle": (
        "speaks this runner's interface, but its six CAVP vectors are "
        "each a full P-256 verify under VICE -- a 2400 s per-vector "
        "budget, tens of minutes for the set. Folding that into an "
        "aggregate people run for a quick verdict would make the "
        "aggregate one nobody runs. run_tests() exists so a future "
        "long-form runner can dispatch it; today, run it directly: "
        "python3 tools/test_ecdsa_kat_oracle.py (see C64_MAKE_ARGS in "
        "its docstring to point it at a shipped profile)"
    ),
    "test_quit_basic_exit": (
        "ends the program: it presses 'Q', which zeroes the session "
        "secrets and ZP, NEWs the BASIC program and banks BASIC ROM back "
        "over $A000-$BFFF. Every suite after it in this runner's shared "
        "VICE instance would read ROM where its buffers are. It also runs "
        "two X25519 and two P-256 verifies (~3-4 min). Run it directly: "
        "python3 tools/test_quit_basic_exit.py"
    ),
}


def _stamp_value(key):
    """`key=` from build/flags.stamp, or None if the stamp cannot say."""
    try:
        with open(FLAGS_STAMP) as fh:
            for line in fh:
                if line.startswith(key + "="):
                    return line.split("=", 1)[1].strip()
    except OSError:
        pass
    return None


def build():
    print("=== Building ===")
    subprocess.run(["make", "clean"], capture_output=True)
    result = subprocess.run(["make"], capture_output=True, text=True)
    if result.returncode != 0:
        print(f"  Build FAILED:\n{result.stderr}")
        sys.exit(1)
    print("  Build OK")
    return Labels.from_file(LABELS_PATH)


def run_test_suite(name, transport, labels, seed):
    """Run a single test suite, return (name, passed, failed, duration)."""
    # Ensure CPU is running before each suite (previous suite leaves it paused
    # after jsr() returns at a breakpoint)
    transport.resume()
    start = time.time()
    passed = failed = 0

    try:
        if name == "x25519_pin":
            # Host-side only: reads libs/x25519/src/lib_version.s off disk.
            # No transport, no labels, no seed -- run_tests accepts them to
            # match this runner's uniform signature and ignores all three.
            # First in SUITE_ORDER because it is the cheapest suite here by
            # orders of magnitude (milliseconds, no VICE round-trip) and
            # because a submodule checkout that is not the reviewed pin is
            # something to learn before spending half an hour on crypto.
            from test_x25519_pin import run_tests as x25519_pin_run
            passed, failed = x25519_pin_run(transport, labels, seed)

        elif name == "net":
            from test_net import run_tests as net_run
            passed, failed = net_run(transport, labels)

        elif name == "sha256":
            from test_sha256 import run_tests as sha256_run
            passed, failed = sha256_run(transport, labels, iterations=5)

        elif name == "tls_transcript":
            from test_tls_transcript import run_tests as transcript_run
            passed, failed = transcript_run(transport, labels, seed=seed)

        elif name == "crypto":
            from test_crypto import run_tests as crypto_run
            passed, failed = crypto_run(transport, labels, seed=seed)

        elif name == "hkdf":
            from test_hkdf import run_tests as hkdf_run
            passed, failed = hkdf_run(transport, labels)

        elif name == "tls_record":
            from test_tls_record import run_tests as record_run
            passed, failed = record_run(transport, labels, seed=seed)

        elif name == "tls_handshake":
            from test_tls_handshake import run_tests as handshake_run
            passed, failed = handshake_run(transport, labels, seed=seed)

        elif name == "keyschedule":
            from test_keyschedule_steps import run_tests as ks_run
            passed, failed = ks_run(transport, labels)

        elif name == "entropy":
            from test_entropy import run_tests as entropy_run
            passed, failed = entropy_run(transport, labels)

        elif name == "http":
            from test_http import run_tests as http_run
            passed, failed = http_run(transport, labels)

        elif name == "x509":
            from test_x509 import run_tests as x509_run
            passed, failed = x509_run(transport, labels)

        elif name == "finished_verify":
            # Known off-profile result, found while wiring this in and NOT
            # caused by it: on a BACKEND=uci build the two `positive` cases
            # fail while all 16 rejects pass. tls_verify_finished compares
            # against (tls_hs_ptr)+4 and skips tls_hs_ptr_reset under
            # TLS_STREAM_DEFRAME (src/tls_keyschedule.s), because the
            # deframer is meant to have set the pointer; this suite drives
            # the routine over DMA with no deframer in the loop, so the
            # comparison reads a stale pointer. The computed verify_data is
            # byte-correct, so it is the rig's contract with the streaming
            # build that is broken, not the crypto. Measured both ways at
            # this commit: 18/18 on ip65, 16/18 on uci -- and build() below
            # produces the ip65 (non-streaming) PRG, so dispatching it here
            # is safe. Tracked under issue #161, whose first item is the
            # same tls_hs_ptr defect seen from the other side (the 16
            # negatives passing vacuously on UCI).
            from test_finished_verify import run_tests as finished_run
            passed, failed = finished_run(transport, labels)

        elif name == "ecdh_zero_check":
            from test_ecdh_zero_check import run_tests as ecdh_zero_run
            passed, failed = ecdh_zero_run(transport, labels)

        elif name == "body_truncation":
            # Issue #211. Backend-agnostic: it patches net_poll to RTS and
            # replaces tls_recv with a host-written stub, so no transport
            # is in the loop and the ip65 build that build() produces is a valid
            # subject -- measured red on ip65 AND on uci before the fix,
            # green on both after. It carries a control case that is green
            # in both directions, so a run where the rig silently stopped
            # driving the parser cannot read as a pass, and its cases are
            # proved distinct by mutation rather than by inspection.
            from test_body_truncation import run_tests as body_trunc_run
            passed, failed = body_trunc_run(transport, labels)

        elif name == "aead_fail_closed":
            # Issue #239. Real ChaCha20-Poly1305 records (sealed on the host)
            # in the real TCP ring, net_poll replaced by a call counter.
            # Backend-agnostic (measured both ways). Its discriminator is the
            # poll count and the latched tls_state, not the carry alone: an
            # unfixed build also ends at C=1, 65,536 idle ticks later.
            from test_aead_fail_closed import run_tests as aead_fail_run
            passed, failed = aead_fail_run(transport, labels)

        elif name == "tls_connected_latch":
            # Issue #204. Backend-agnostic: stubs every tls_connect callee
            # in RAM and restores them, so no transport is in the loop.
            from test_tls_connected_latch import run_tests as latch_run
            passed, failed = latch_run(transport, labels)

        elif name == "server_closed_msg":
            # do_https_get with a failing tls_connect: the socket CLOSED (peer
            # FIN/RST) names the close, any other state keeps the old message.
            # Backend-agnostic; stubs are restored.
            from test_server_closed_msg import run_tests as srv_closed_run
            passed, failed = srv_closed_run(transport, labels)

        elif name == "resp_display":
            # The menu shows only this fetch's body; a failed re-init clears
            # net_initialized; a TRUST_STORE redial starts a new attempt.
            # Backend-agnostic; stubs are restored.
            from test_resp_display import run_tests as resp_display_run
            passed, failed = resp_display_run(transport, labels)

        elif name == "drbg_isolation":
            # The DRBG's K is drbg_k, not hmac_key: the key schedule must not
            # reach the next tls_connect's draws. Backend-agnostic, no
            # transport; patches it makes are restored.
            from test_drbg_isolation import run_tests as drbg_iso_run
            passed, failed = drbg_iso_run(transport, labels)

        elif name == "curve_refusal":
            # P-384 is retired: only P-256 is accepted. Cheap (no verify
            # runs), and valid on the ip65 build this runner produces.
            from test_curve_refusal import run_tests as curve_refusal_run
            passed, failed = curve_refusal_run(transport, labels, seed)

        elif name == "hs_gate_pins":
            # Audit X01-1 / T01-8: the ip65 arm of the #152 sequence gate and
            # the #153 zero-ECDH abort at tls_recv_server_hello. Backend-
            # agnostic (the sequence half reports 0 checks on a deframer
            # build, whose gate test_hs_sequence owns); patches are restored.
            from test_hs_gate_pins import run_tests as hs_gate_pins_run
            passed, failed = hs_gate_pins_run(transport, labels)

        elif name == "certverify_der":
            # CertificateVerify strict DER: every value length, every refusal,
            # and two real signatures (the standalone run does all ten).
            from test_certverify_der import run_tests as certverify_der_run
            passed, failed = certverify_der_run(transport, labels)

        elif name == "reu_row_abi":
            from test_reu_row_abi import run_tests as reu_row_abi_run
            passed, failed = reu_row_abi_run(transport, labels)

        elif name == "hs_sequence":
            # Needs a TLS_STREAM_DEFRAME build; main() drops it from the
            # schedule (as an accounted SKIP) when tls_deframe_pump is
            # absent, so reaching here means the label exists.
            from test_hs_sequence import run_tests as hs_sequence_run
            passed, failed = hs_sequence_run(transport, labels)

        elif name == "x25519":
            from test_x25519 import run_tests as x25519_run
            # run_tests also reports groups it skipped. This caller never
            # sets test_x25519.FAST, so the scalarmult groups always run
            # here (~15 s per mult) and the list is empty; assert it
            # rather than dropping it, so a future gate cannot silently
            # remove coverage from the aggregate verdict.
            passed, failed, x25519_skipped = x25519_run(
                transport, labels, seed=seed)
            if x25519_skipped:
                raise AssertionError(
                    "x25519 suite skipped groups in the aggregate run: "
                    + ", ".join(x25519_skipped))

        else:
            # Never fall through. Without this, a SUITE_ORDER name with no
            # arm returns 0 passed / 0 failed and lands in the summary as a
            # clean PASS that ran nothing.
            raise ValueError(
                f"no dispatch arm for suite {name!r}; add one here or "
                "remove it from SUITE_ORDER")

    except Exception as e:
        import traceback
        print(f"  [{name}] EXCEPTION: {e}")
        traceback.print_exc()
        failed += 1

    duration = time.time() - start
    return name, passed, failed, duration


def main():
    workers = 4
    seed = random.randint(0, 2**32 - 1)
    skip_slow = False

    args = sys.argv[1:]
    i = 0
    while i < len(args):
        if args[i] == "--workers":
            workers = int(args[i + 1])
            i += 2
        elif args[i] == "--seed":
            seed = int(args[i + 1])
            i += 2
        elif args[i] == "--skip-slow":
            skip_slow = True
            i += 1
        else:
            i += 1

    print(f"Random seed: {seed} (reproduce with --seed {seed})")

    labels = build()

    suites = list(SUITE_ORDER)

    # Suites deliberately not run this session, as (name, reason). --skip-slow
    # used to drop x509 by simply never adding it to the list, so the aggregate
    # printed a TOTAL and exited 0 with no trace that the entire X.509/ECDSA
    # suite had not run. That is audit finding F3's shape one level up: the
    # skipped assertions left the denominator instead of being accounted for.
    # An explicit operator flag is a legitimate reason to skip; it is not a
    # licence to report an unqualified clean pass.
    skipped_suites = []
    if skip_slow:
        suites.remove("x509")
        skipped_suites.append(
            ("x509", "--skip-slow (X.509 DER parsing + ECDSA P-256 verify)"))

    # The handshake-sequence gate (#152) drives tls_deframe_pump, which only
    # exists under TLS_STREAM_DEFRAME -- ON for BACKEND=uci, compiled out for
    # the ip65 build() produces by default. Reported as an accounted SKIP
    # rather than dropped silently: the ip65 arm carries the same gate inline
    # in tls_recv_encrypted, and it is genuinely uncovered by this run.
    # Cover it with `BACKEND=uci python3 tools/run_all_tests.py`, which
    # build()'s bare `make` picks up from the environment (Makefile: BACKEND ?=).
    if labels.address("tls_deframe_pump") is None:
        suites.remove("hs_sequence")
        skipped_suites.append((
            "hs_sequence",
            "tls_deframe_pump absent -- not a TLS_STREAM_DEFRAME build "
            "(rerun with BACKEND=uci)"))

    # Same shape for the two suites bound to the default profile. build()'s
    # bare `make` honours BACKEND / USE_NISTCURVES_ONCHIP* from the
    # environment, so this runner does not always build the ip65 REU image
    # these two were written against, and dispatching them anyway reports a
    # wrong-profile build as a regression: net drives the ip65 adapter (the
    # blob's jump table at $2000, net_save_zp, the TCP callback), and
    # reu_row_abi refuses any on-chip build (its profile_problem(), the
    # same CA65FLAGS test). Both decide from build/flags.stamp and skip only
    # on positive evidence: an unreadable stamp dispatches the suite, which
    # then fails and says why.
    backend = _stamp_value("BACKEND")
    if backend is not None and backend != "ip65":
        suites.remove("net")
        skipped_suites.append((
            "net",
            f"BACKEND={backend} build -- net tests the ip65 adapter "
            "(rerun with BACKEND=ip65)"))
    if "USE_NISTCURVES_ONCHIP" in (_stamp_value("CA65FLAGS") or ""):
        suites.remove("reu_row_abi")
        skipped_suites.append((
            "reu_row_abi",
            "on-chip build -- reu_fetch_mul_row is dead code here "
            "(rerun without USE_NISTCURVES_ONCHIP*)"))

    require_menu_wait_env()
    config = ViceConfig(prg_path=PRG_PATH, warp=True, ntsc=True, sound=False,
                        extra_args=["-reu", "-reusize", "512"])
    num_instances = min(workers, len(suites))

    print(f"\n=== Launching {len(suites)} suites across "
          f"{num_instances} concurrent VICE instances ===")

    def run_suite_in_own_instance(mgr, suite_name):
        """Acquire a fresh VICE instance, run one suite, release."""
        inst = mgr.acquire()
        try:
            grid = wait_for_text(inst.transport, "Q=QUIT", timeout=menu_wait(120),
                                 verbose=False)
            if grid is None:
                return suite_name, 0, 1, 0.0
            # Safety loop: JMP $0339 prevents crash when BASIC ROM banked out
            write_bytes(inst.transport, 0x0339, bytes([0x4C, 0x39, 0x03]))

            return run_test_suite(suite_name, inst.transport, labels, seed)
        finally:
            mgr.release(inst)

    results = []

    with ViceInstanceManager(config=config) as mgr:
        with ThreadPoolExecutor(max_workers=num_instances) as pool:
            futures = {
                pool.submit(run_suite_in_own_instance, mgr, suite): suite
                for suite in suites
            }

            for fut in as_completed(futures):
                name, passed, failed, duration = fut.result()
                status = _suite_status(passed, failed)
                results.append((name, passed, failed, duration))
                print(f"  [{status}] {name}: {passed}/{passed+failed} "
                      f"({duration:.1f}s)")

    host_side_gates(backend, results, skipped_suites)

    # Summary
    total_passed = sum(r[1] for r in results)
    total_failed = sum(r[2] for r in results)
    total_tests = total_passed + total_failed

    skipped_note = ""
    if skipped_suites:
        skipped_note = (f" -- {len(skipped_suites)} suite(s) SKIPPED: "
                        + ", ".join(n for n, _ in skipped_suites))

    print(f"\n{'='*60}")
    print(f"TOTAL: {total_passed}/{total_tests} passed, "
          f"{total_failed} failed{skipped_note}")
    for name, passed, failed, duration in sorted(results):
        status = {"PASS": "OK"}.get(_suite_status(passed, failed),
                                    _suite_status(passed, failed))
        print(f"  {status:4s} {name:20s} {passed:3d}/{passed+failed:3d} "
              f"({duration:.1f}s)")
    for name, reason in skipped_suites:
        print(f"  SKIP {name:20s}   ---   did not run: {reason}")
    if skipped_suites:
        print("\n  WARNING: the suite(s) above did not run. This aggregate "
              "result does not")
        print("           certify them, and their assertions are absent from "
              "the TOTAL.")
    print(f"{'='*60}")

    sys.exit(aggregate_exit(results))


def host_side_gates(backend, results, skipped_suites, check=None):
    """Non-VICE gates (was a pytest case until #302), appended to `results`.

    The ip65 build's labels.txt exports what the RR-Net rig reads. A UCI
    build, or a 0 that came from the C64_ALLOW_NO_BUILD opt-out, is an
    accounted SKIP and never a 1/1 pass (#178). `check` is a seam for tests.
    """
    if backend is not None and backend != "ip65":
        skipped_suites.append((
            "ip65_exports",
            f"BACKEND={backend} build -- the rig's exports are ip65's "
            "(rerun with BACKEND=ip65)"))
        return
    if check is None:
        import check_ip65_build_exports
        check = check_ip65_build_exports.run
    t0 = time.time()
    rc, executed = check()
    if rc == 0 and not executed:
        skipped_suites.append((
            "ip65_exports", "opted out (C64_ALLOW_NO_BUILD=1): not verified"))
        return
    results.append(("ip65_exports", int(rc == 0), int(rc != 0),
                    time.time() - t0))


def aggregate_exit(results):
    """The runner's exit code from its (name, passed, failed, secs) rows.

    A suite that reported 0 passed / 0 failed ran no assertion. Its "0
    failed" used to read as [PASS] and fold into an exit-0 aggregate --
    #178's shape one level up. It is not a pass, and it outranks a clean
    TOTAL: the aggregate cannot certify a suite that executed nothing.
    A failure anywhere still outranks both (exit 1).
    """
    total_passed = sum(r[1] for r in results)
    total_failed = sum(r[2] for r in results)
    empty = sorted(r[0] for r in results if r[1] + r[2] == 0)
    if total_failed:
        return verdict(total_passed, total_failed)
    if empty:
        return cannot_run(
            "suite(s) executed no assertion: " + ", ".join(empty),
            executed=len(results) - len(empty), total=len(results),
            certifies=", ".join(empty))
    return verdict(total_passed, total_failed,
                   certifies="the aggregate VICE suites")


def _suite_status(passed, failed):
    """PASS only when something passed and nothing failed; 0/0 is EMPTY."""
    if failed:
        return "FAIL"
    return "PASS" if passed else "EMPTY"


if __name__ == "__main__":
    main()
