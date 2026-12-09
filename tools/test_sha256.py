#!/usr/bin/env python3
"""test_sha256.py - Direct-Memory SHA-256 Test Suite for c64-https.

Tests the C64 SHA-256 (libs/sha2, c64-sha2 v0.2.0) by calling sha256_init,
sha256_update, sha256_compress and sha256_final directly via jsr() -- writing
input data and the library's sha2_src/sha2_len slots and reading the digest
through memory, bypassing the menu UI entirely.

Usage:
    python3 tools/test_sha256.py [--iterations N] [--seed S] [--verbose]

Requires: Python 3.10+, c64_test_harness, VICE x64sc
"""

import hashlib
import os
import random
import struct
import subprocess
import sys
from c64_test_harness import (
    Labels,
    ViceConfig,
    ViceInstanceManager,
    read_bytes,
    write_bytes,
    jsr,
    wait_for_text,
)
from _vice_helpers import menu_wait, require_menu_wait_env  # noqa: E402
from _skip_policy import verdict  # noqa: E402

# ---------------------------------------------------------------------------
# Constants
# ---------------------------------------------------------------------------

PROJECT_ROOT = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..")
PRG_PATH = os.path.join(PROJECT_ROOT, "build", "c64-https.prg")
LABELS_PATH = os.path.join(PROJECT_ROOT, "build", "labels.txt")

MAX_INPUT_LEN = 63
DEFAULT_ITERATIONS = 10

SAFE_CHARS = "ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789"

# SHA-256 initial hash values (FIPS 180-4, Section 5.3.3)
SHA256_IV = bytes.fromhex(
    "6a09e667" "bb67ae85" "3c6ef372" "a54ff53a"
    "510e527f" "9b05688c" "1f83d9ab" "5be0cd19"
)

# NIST "abc" test vector (SHA-256 of 0x61 0x62 0x63)
NIST_ABC_HASH = bytes.fromhex(
    "ba7816bf" "8f01cfea" "414140de" "5dae2223"
    "b00361a3" "96177a9c" "b410ff61" "f20015ad"
)


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

def generate_random_string(min_len, max_len):
    """Generate a random string of safe characters with random length."""
    length = random.randint(min_len, max_len)
    return "".join(random.choice(SAFE_CHARS) for _ in range(length))


def sha256_direct(transport, labels, message):
    """Hash message via direct memory writes + jsr() calls.

    Returns the 32-byte SHA-256 digest.
    """
    write_bytes(transport, labels["input_buffer"], message)
    set_src(transport, labels, labels["input_buffer"], len(message))
    jsr(transport, labels["sha256_init"], timeout=5.0)
    jsr(transport, labels["sha256_update"], timeout=10.0)
    jsr(transport, labels["sha256_final"], timeout=5.0)
    return read_bytes(transport, labels["sha256_digest"], 32)


def set_src(transport, labels, addr, length):
    """Load the library's input slots (sha2_src, sha2_len; ZP, 16-bit LE)."""
    write_bytes(transport, labels["sha2_src"], struct.pack("<H", addr))
    write_bytes(transport, labels["sha2_len"], struct.pack("<H", length))


# ---------------------------------------------------------------------------
# Individual test functions
# ---------------------------------------------------------------------------

def test_sha256_compress(transport, labels):
    """sha256_compress: a 64-byte block absorbed straight from sha256_block.

    The library absorbs the block as if update had been given it, so the
    message is 64 bytes and final pads it (no hand-padding). Then the same
    stream continues with an update, and the C=1 refusal with a partial
    block buffered is checked.
    """
    print("\n--- Compress: 64-byte block, then update ---")
    block = bytes(range(64))
    tail = b"abc"
    try:
        write_bytes(transport, labels["sha256_block"], block)
        jsr(transport, labels["sha256_init"], timeout=5.0)
        # sha256_init leaves the block alone, but write again to be explicit
        write_bytes(transport, labels["sha256_block"], block)
        r = jsr(transport, labels["sha256_compress"], timeout=10.0)
        carry = r["FL"] & 1
        write_bytes(transport, labels["input_buffer"], tail)
        set_src(transport, labels, labels["input_buffer"], len(tail))
        jsr(transport, labels["sha256_update"], timeout=10.0)
        jsr(transport, labels["sha256_final"], timeout=5.0)
    except Exception as e:
        print(f"  FAIL: jsr() raised {e}")
        return False
    got = read_bytes(transport, labels["sha256_digest"], 32)
    expected = hashlib.sha256(block + tail).digest()
    ok = got == expected
    if carry:
        print(f"  FAIL: compress refused on a block-aligned stream (carry={carry})")
        ok = False
    # partial block buffered -> compress must refuse (C=1)
    try:
        jsr(transport, labels["sha256_init"], timeout=5.0)
        write_bytes(transport, labels["input_buffer"], tail)
        set_src(transport, labels, labels["input_buffer"], len(tail))
        jsr(transport, labels["sha256_update"], timeout=10.0)
        r = jsr(transport, labels["sha256_compress"], timeout=10.0)
        carry2 = r["FL"] & 1
    except Exception as e:
        print(f"  FAIL: jsr() raised {e}")
        return False
    if not carry2:
        print("  FAIL: compress ran with a partial block buffered (expected C=1)")
        ok = False
    if got != expected:
        print(f"  FAIL: digest mismatch\n    Expected: {expected.hex()}\n    Got:      {got.hex()}")
    if ok:
        print("  PASS")
    return ok


def test_sha256_empty(transport, labels):
    """Test SHA-256 of empty input (0 bytes)."""
    print("\n--- Empty input (0 bytes) ---")

    expected = hashlib.sha256(b"").digest()

    try:
        set_src(transport, labels, labels["input_buffer"], 0)
        jsr(transport, labels["sha256_init"], timeout=5.0)
        jsr(transport, labels["sha256_update"], timeout=10.0)
        jsr(transport, labels["sha256_final"], timeout=5.0)
    except Exception as e:
        print(f"  FAIL: jsr() raised {e}")
        return False

    c64_hash = read_bytes(transport, labels["sha256_digest"], 32)

    if c64_hash == expected:
        print(f"  PASS: hash matches {expected[:4].hex()}...")
        return True
    else:
        print(f"  FAIL: hash mismatch")
        print(f"    Expected: {expected.hex()}")
        print(f"    Got:      {c64_hash.hex()}")
        return False


def test_sha256_pipeline(transport, labels, message, label):
    """Test full sha256_init/update/final pipeline for a given message.

    Returns True on pass, False on fail.
    """
    input_bytes = message.encode("ascii")
    input_len = len(input_bytes)
    block_type = "single-block" if input_len <= 55 else "two-block"
    print(f"\n--- {label}: {input_len} bytes ({block_type}) ---")

    expected = hashlib.sha256(input_bytes).digest()

    try:
        c64_hash = sha256_direct(transport, labels, input_bytes)
    except Exception as e:
        print(f"  FAIL: jsr() raised {e}")
        return False

    if c64_hash == expected:
        print("  PASS")
        return True
    else:
        print(f"  FAIL: hash mismatch")
        print(f"    Input:    \"{message}\"")
        print(f"    Expected: {expected.hex()}")
        print(f"    Got:      {c64_hash.hex()}")
        return False


# ---------------------------------------------------------------------------
# Orchestrator
# ---------------------------------------------------------------------------

def run_tests(transport, labels, iterations, verbose=False):
    """Run all SHA-256 direct tests. Returns (passed, failed)."""
    passed = 0
    failed = 0

    # 1. Compress entry (sha256_block -> stream, C=1 refusal)
    if test_sha256_compress(transport, labels):
        passed += 1
    else:
        failed += 1

    # 3. Empty input
    if test_sha256_empty(transport, labels):
        passed += 1
    else:
        failed += 1

    # 4. Boundary cases
    boundary_cases = [
        (generate_random_string(1, 1), "Boundary: 1 byte"),
        (generate_random_string(55, 55), "Boundary: 55 bytes"),
        (generate_random_string(56, 56), "Boundary: 56 bytes"),
        (generate_random_string(63, 63), "Boundary: 63 bytes"),
    ]

    for message, label in boundary_cases:
        if test_sha256_pipeline(transport, labels, message, label):
            passed += 1
        else:
            failed += 1

    # 5. Random pipeline tests -- fill remaining iterations
    fixed_count = 2 + len(boundary_cases)  # compress + empty + boundaries
    random_count = max(0, iterations - fixed_count)

    for i in range(random_count):
        message = generate_random_string(1, MAX_INPUT_LEN)
        label = f"Random test {i + 1}/{random_count}"
        if test_sha256_pipeline(transport, labels, message, label):
            passed += 1
        else:
            failed += 1

    return passed, failed


# ---------------------------------------------------------------------------
# Main
# ---------------------------------------------------------------------------

def main():
    os.chdir(PROJECT_ROOT)

    # Parse args
    iterations = DEFAULT_ITERATIONS
    if "--iterations" in sys.argv:
        idx = sys.argv.index("--iterations")
        if idx + 1 < len(sys.argv):
            iterations = int(sys.argv[idx + 1])

    seed = random.randint(0, 2**32 - 1)
    if "--seed" in sys.argv:
        idx = sys.argv.index("--seed")
        if idx + 1 < len(sys.argv):
            seed = int(sys.argv[idx + 1])
    random.seed(seed)
    print(f"Random seed: {seed} (reproduce with --seed {seed})")

    verbose = "--verbose" in sys.argv

    # Build
    print("\n=== Building ===")
    subprocess.run(["make", "clean"], capture_output=True)
    result = subprocess.run(["make"], capture_output=True, text=True)
    if result.returncode != 0:
        print(f"Build failed:\n{result.stderr}")
        sys.exit(1)
    print("  Build OK")

    if not os.path.exists(PRG_PATH):
        print(f"FATAL: {PRG_PATH} not found")
        sys.exit(1)

    # Load labels
    labels = Labels.from_file(LABELS_PATH)
    required_labels = [
        "sha256_digest", "sha256_init", "sha256_update", "sha256_final",
        "sha256_block", "sha256_compress", "sha2_src", "sha2_len",
        "input_buffer",
    ]
    for name in required_labels:
        if labels.address(name) is None:
            print(f"FATAL: '{name}' label not found")
            sys.exit(1)
    print(f"  Labels loaded, sha256_digest at ${labels['sha256_digest']:04X}")

    # Start VICE
    print("\n=== Starting VICE ===")
    require_menu_wait_env()
    config = ViceConfig(
        prg_path=PRG_PATH,
        warp=True,
        ntsc=True,
        sound=False,
    )

    with ViceInstanceManager(config=config) as mgr:
        inst = mgr.acquire()
        transport = inst.transport
        print(f"  VICE PID={inst.pid}, port={inst.port}")

        # Wait for main menu
        print("  Waiting for main menu...")
        grid = wait_for_text(transport, "Q=QUIT", timeout=menu_wait(60), verbose=False)
        if grid is None:
            print("FATAL: Main menu did not appear")
            sys.exit(1)
        print("  Main menu ready")

        # Run tests
        print(f"\n=== SHA-256 Direct Tests ({iterations} iterations) ===")

        passed, failed = run_tests(transport, labels, iterations, verbose)

        mgr.release(inst)

    # Summary
    total = passed + failed
    print("\n" + "=" * 60)
    print("RESULTS")
    print("=" * 60)
    print(f"  Passed: {passed}/{total}")
    print(f"  Failed: {failed}/{total}")
    if failed == 0:
        print(f"\n  [+] SHA-256 Direct: ALL {total} TESTS PASSED")
    else:
        print(f"\n  [-] SHA-256 Direct: {failed} TEST(S) FAILED")
    print("=" * 60)

    sys.exit(verdict(passed, failed, certifies="SHA-256"))


if __name__ == "__main__":
    main()
