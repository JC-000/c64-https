#!/usr/bin/env python3
"""test_tls_transcript.py - the transcript hash keeps its stream across HMAC.

tls_transcript.s keeps the running handshake hash as a saved copy of the
libs/sha2 stream (tls_transcript_ctx): update = restore, sha256_update,
save; hash = restore, sha256_final, copy the digest out. The library holds
ONE stream, and HMAC / HKDF / the DRBG / plain hashes all init it between
handshake messages, so a wrong save or restore shows up as a wrong digest.

One multi-update stream (chunk sizes straddling the 55/56/63/64 padding
edges and 0) is fed in order. After every chunk the digest-so-far is taken
(twice: it must not disturb the stream) and compared with hashlib over the
prefix, and between chunks the library is used for something else: an
HMAC-SHA256 (compared with hmac.new) and an unrelated sha256 init/update/
final. Three seeds' worth of streams are run per call.

Usage: python3 tools/test_tls_transcript.py [--seed S]
Requires: c64_test_harness, VICE x64sc (through the harness only).
"""

import hashlib
import hmac
import os
import random
import struct
import subprocess
import sys

from c64_test_harness import (Labels, ViceConfig, ViceInstanceManager,
                              read_bytes, write_bytes, jsr, wait_for_text)
from _vice_helpers import menu_wait, require_menu_wait_env  # noqa: E402
from _skip_policy import verdict  # noqa: E402

PROJECT_ROOT = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..")
PRG_PATH = os.path.join(PROJECT_ROOT, "build", "c64-https.prg")
LABELS_PATH = os.path.join(PROJECT_ROOT, "build", "labels.txt")

ZP_PTR, ZP_COUNT = 0xFB, 0xFE          # constants.inc
CHUNKS = [1, 0, 55, 56, 63, 64, 65, 120, 7, 200, 64, 3]


def put(transport, addr, data):
    write_bytes(transport, addr, bytes(data))


def feed(transport, labels, data):
    """tls_transcript_update over `data` (<= 250 B) staged in input_buffer."""
    put(transport, labels["input_buffer"], data)
    put(transport, ZP_PTR, struct.pack("<H", labels["input_buffer"]))
    put(transport, ZP_COUNT, struct.pack("<H", len(data)))
    jsr(transport, labels["tls_transcript_update"], timeout=20.0)
    # the contract: zp_ptr advanced past the data, zp_count = 0
    ptr = struct.unpack("<H", read_bytes(transport, ZP_PTR, 2))[0]
    cnt = struct.unpack("<H", read_bytes(transport, ZP_COUNT, 2))[0]
    return ptr == labels["input_buffer"] + len(data) and cnt == 0


def digest(transport, labels):
    jsr(transport, labels["tls_transcript_hash"], timeout=20.0)
    return read_bytes(transport, labels["tls_transcript"], 32)


def other_hmac(transport, labels, rng):
    key = bytes(rng.randrange(256) for _ in range(32))
    msg = bytes(rng.randrange(256) for _ in range(rng.choice([0, 32, 55, 56, 97])))
    put(transport, labels["hmac_key"], key)
    put(transport, labels["hmac_data_buf"], msg)
    put(transport, labels["hmac_data_len"], bytes([len(msg)]))
    jsr(transport, labels["hmac_sha256"], timeout=30.0)
    got = read_bytes(transport, labels["hmac_result"], 32)
    return got == hmac.new(key, msg, hashlib.sha256).digest()


def other_hash(transport, labels, rng):
    msg = bytes(rng.randrange(256) for _ in range(rng.choice([1, 40, 130])))
    put(transport, labels["input_buffer"], msg)
    put(transport, labels["sha2_src"], struct.pack("<H", labels["input_buffer"]))
    put(transport, labels["sha2_len"], struct.pack("<H", len(msg)))
    jsr(transport, labels["sha256_init"], timeout=5.0)
    jsr(transport, labels["sha256_update"], timeout=20.0)
    jsr(transport, labels["sha256_final"], timeout=5.0)
    return read_bytes(transport, labels["sha256_digest"], 32) == hashlib.sha256(msg).digest()


def run_tests(transport, labels, seed=1, streams=3):
    rng = random.Random(seed)
    passed = failed = 0

    def check(ok, what):
        nonlocal passed, failed
        if ok:
            passed += 1
        else:
            failed += 1
            print(f"  FAIL: {what}")

    for s in range(streams):
        print(f"\n--- transcript stream {s + 1}/{streams} ---")
        jsr(transport, labels["tls_transcript_init"], timeout=5.0)
        sent = b""
        # an empty transcript hashes like b""
        check(digest(transport, labels) == hashlib.sha256(b"").digest(),
              "empty transcript digest")
        chunks = CHUNKS[:]
        rng.shuffle(chunks)
        for n, size in enumerate(chunks):
            data = bytes(rng.randrange(256) for _ in range(size))
            check(feed(transport, labels, data), f"chunk {n} ({size} B): zp_ptr/zp_count contract")
            sent += data
            want = hashlib.sha256(sent).digest()
            check(digest(transport, labels) == want,
                  f"digest-so-far after chunk {n} ({size} B, total {len(sent)} B)")
            check(digest(transport, labels) == want,
                  f"digest-so-far repeated, chunk {n} (the hash must not disturb the stream)")
            # the library does other work before the next transcript call
            check(other_hmac(transport, labels, rng), f"HMAC between chunks (after {n})")
            if n % 2:
                check(other_hash(transport, labels, rng), f"plain hash between chunks (after {n})")
        print(f"  stream of {len(sent)} B: done")
    return passed, failed


def main():
    os.chdir(PROJECT_ROOT)
    seed = random.randint(0, 2**32 - 1)
    if "--seed" in sys.argv:
        seed = int(sys.argv[sys.argv.index("--seed") + 1])
    print(f"Random seed: {seed} (reproduce with --seed {seed})")
    if os.environ.get("C64_SKIP_BUILD") != "1":
        subprocess.run(["make", "clean"], capture_output=True)
        r = subprocess.run(["make"], capture_output=True, text=True)
        if r.returncode != 0:
            print(f"Build failed:\n{r.stderr}")
            sys.exit(1)
    labels = Labels.from_file(LABELS_PATH)
    for n in ("tls_transcript_init", "tls_transcript_update", "tls_transcript_hash",
              "tls_transcript", "hmac_sha256", "hmac_key", "hmac_data_buf",
              "hmac_data_len", "hmac_result", "sha256_init", "sha256_update",
              "sha256_final", "sha256_digest", "sha2_src", "sha2_len", "input_buffer"):
        if labels.address(n) is None:
            print(f"FATAL: '{n}' label not found")
            sys.exit(1)
    require_menu_wait_env()
    config = ViceConfig(prg_path=PRG_PATH, warp=True, ntsc=True, sound=False)
    with ViceInstanceManager(config=config) as mgr:
        inst = mgr.acquire()
        transport = inst.transport
        if wait_for_text(transport, "Q=QUIT", timeout=menu_wait(60), verbose=False) is None:
            print("FATAL: Main menu did not appear")
            sys.exit(1)
        passed, failed = run_tests(transport, labels, seed=seed)
        mgr.release(inst)
    print(f"\n  Passed {passed}/{passed + failed}")
    sys.exit(verdict(passed, failed, certifies="the transcript save/restore"))


if __name__ == "__main__":
    main()
