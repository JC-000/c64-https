#!/usr/bin/env python3
"""rig_chain_check.py -- the P-384 post-session chain check, end to end, on a real Ultimate.

Walks the MENU (the only path that runs do_https_get -> p384_chain_check ->
trust_post), types the target, answers the policy's questions, and records
when each stage appeared on the screen, so the check's wall time is measured
on shipped code with a real certificate.

    BUILD (the image's store directory must be the test directory; the image opens
    its verifier file by the FULL path TRUST_STORE_DIR/VERIFIERS-<PRODUCT>-<ver>.BIN,
    and this rig uploads the file to exactly that directory under exactly that name,
    refusing to run if the path compiled into the PRG is anywhere else):

      make clean && make BACKEND=uci USE_NISTCURVES_ONCHIP=1 TRUST_STORE=1 PQ_HYBRID=1 \\
          TRUST_STORE_DIR=/USB1/c64https-test P384_BUILD_DATE=<YYYYMMDD> [HTTPS_PORT=4433]
      (comb: USE_NISTCURVES_ONCHIP_COMB=1 instead)

    RUN:   U64_HOST=<device> TURBO_MHZ=48 BUILD_LINE='<the make line>' \\
           python3 tools/uci/rig_chain_check.py \\
           SCENARIO [--host NAME] [--answer y|n] [--path /] [--leaf FILE]

SCENARIOS (the verifier file of the image under test is uploaded to the test
directory first, its sha256 read back, except where a scenario removes or
damages it; every scenario ends with a follow-up fetch that must complete a
handshake, which proves the P-256 slot was restored, and reads the
`p384_verifier_slot` latch):

  first-use        empty store. Expect CHAIN OK LETSENCRYPT YE2 for lwn.net,
                   LETSENCRYPT YE1 for en.wikipedia.org, browserleaks.com (P-384 anchors: slot swap) and CHAIN OK
                   under any built-in anchor for github.com, which changes CA and serves more than one
                   leaf key: if its follow-up meets KEY CHANGED, the rig refuses the key and fetches
                   unpinned (second-use and the key-change scenarios do not allow for that). Any other host
                   (letsencrypt.org at 2026-12-14) expects the NOT CHECKED prompt
                   "CA NOT VERIFIED nn" (nn = the reason, hex; recorded as p384_reason) then
                   "TRUST THIS KEY? Y/N", answered by --answer (default n). A CHAIN FAIL nn
                   on first use prints KEY NOT RECORDED and asks "CONTINUE UNPINNED? Y/N",
                   answered by --unpinned (default n: nothing recorded, no body; y: one more
                   fetch with no key check, the UNPINNED banner, the body shown, nothing
                   recorded). The way to get one is a wrong clock: --clock 2040-01-01.
                   A listed host whose verdict is NOT CHECKED is INCONCLUSIVE (exit 78):
                   the issuer is fetched with openssl and reported, never called a fail.
  second-use       a first use (answered y) as setup, then the measured fetch: a stored
                   key matches, no check, no prompt, body shown.
  key-change       a store record for the host with another key is seeded, then a real
                   fetch: the verdict is in the accept prompt (CHAIN OK -> NEW KEY IS
                   CA-SIGNED. ACCEPT? Y/N; NOT CHECKED -> "CA NOT VERIFIED nn" then
                   "ACCEPT? Y/N"); --answer (default y) answers it; Y arms the
                   accept, the next fetch records it (CA-verified), the one after matches.
  key-change-downgrade  the seeded record is CA-verified: an unchecked key change offers
                   no accept (PREVIOUS KEY WAS CA-VERIFIED); run with the file removed.
  key-change-local the KEY CHANGED path against a local listener presenting a captured
                   REAL leaf (openssl, at run time), so the check runs on a real
                   certificate even at 1 MHz, where no real server waits for the
                   handshake. NAMES: the menu path uses ONE name for the dial, the SNI,
                   the hostname check and the store key (tls_hostname), and the
                   firmware resolves it. So the rig types the Mac's LAN address (that is
                   the dial AND the store key: the seeded record is for it) and, once
                   TCP CONNECTED is on the screen, DMAs the real host name over
                   tls_hostname/tls_hostname_len: the hostname check (and the check's
                   name gate) then see the real name, the store key stays the address.
                   The listener signs CertificateVerify with a throwaway key; the client
                   stops at the pin check, before it is verified. Port: $HTTPS_PORT
                   (default 4433, the build's). --host names the real leaf.
                   --leaf FILE presents a saved PEM leaf instead, and expects the anchor its
                   issuer names. No live host with a P-256 anchor is known, so this is how that
                   path (no slot swap) is run:  key-change-local --host github.com
                   --leaf tools/p384_ring/fixtures/leaf-github.com.pem  (Sectigo E36; expired
                   after 2027-01-27, when the right verdict is CHAIN FAIL 09 and this run fails).
  no-file          the verifier file is absent: NOT CHECKED prompt on first use, then a
                   second-use fetch succeeds.
  (VERIFIER_ALSO_AT=<dir> also places a copy of the file in another directory of the
  volume, deleted at the end: a diagnostic only. The image opens the full path, so the
  copy is never read.)

  bad-file         four damaged copies in turn (first byte flipped: the ring's hash;
                   a byte in the middle of the anchor extent flipped: reason 68, before
                   phase A; last byte flipped: the P-384 slot image, after the swap;
                   truncated to half): each first use must stop at the NOT CHECKED prompt, and the
                   next fetch must complete.

CLOCK (--clock as-is|correct|YYYY-MM-DD[ HH:MM[:SS]]): the device clock is read through the UCI DOS
GET_TIME the product itself uses (the REST API has no clock item; see _device_clock.py) and
recorded at the start of EVERY run, next to the verdict and p384_clockf. `as-is` (default) leaves
it; `correct` sets it to the host's UTC plus the device's own offset (learned from the lock-time
read); a timestamp is a device-local value to set (a deliberately wrong clock). A clock the rig
changed is put back at exit, in the finally, and read back: more than 60 s from the host is a
non-zero exit (6). On a first-use run of a listed host the rig derives, from the leaf's dates
(openssl at run time), the build date (P384_BUILD_DATE in BUILD_LINE) and the clock it set, the
verdict src/ring/ring.s must give (_clock_model.expected_verdict), and checks the screen and
p384_clockf against it. Where the clock stands in for "now" is the device's GET_TIME value
(local time; the date part only).

Output: result.json under build/rig_chain_check/<time>/ and a one-line summary.
TIMING: every time is when a screen poll first SAW the text, so it is late by up to
one poll gap; the largest gap seen is reported as the uncertainty.

A clock this rig set is read back at the end; one that did not keep running (the Ultimate's SNTP
client resyncing the RTC mid-run) makes the run INCONCLUSIVE (78) when it would otherwise exit 0; a failed check still exits 1.

Exit: 0 pass, 1 a check failed, 2 could not run, 3 lock timeout, 4 device
prep/preflight/load refused, 78 inconclusive (a listed host's issuer rotated).
"""
from __future__ import annotations

import argparse
import datetime as dt
import hashlib
import json
import os
import re
import socket
import subprocess
import sys
import tempfile
import threading
import time
from pathlib import Path

HERE = Path(__file__).resolve().parent
REPO = HERE.parents[1]
sys.path.insert(0, str(HERE))
sys.path.insert(0, str(REPO / "tools"))
sys.path.insert(0, str(REPO / "tools" / "https_e2e"))

from c64_test_harness.backends.device_lock import DeviceLock, DeviceLockTimeout   # noqa: E402
from c64_test_harness.backends.ultimate64_client import Ultimate64Client, Ultimate64TimeoutError           # noqa: E402
from c64_test_harness.uci_network import disable_uci, enable_uci                   # noqa: E402
from c64_test_harness import Ultimate64StorageError                                # noqa: E402

import _chain_screen as cs                                                         # noqa: E402
import _clock_model as cm                                                          # noqa: E402
from _device_clock import (ClockStubError, DeviceClock, NEED as CLOCK_NEEDED, boot_to_basic,   # noqa: E402
                           read_labels)
from _memory_policy import build_policy_and_low_ram_arbiter                        # noqa: E402
from _device_lock_helper import LockTimeoutConfigError, acquire_device_lock        # noqa: E402
from _device_prep import (DevicePrepError, format_state, prepare_device,           # noqa: E402
                          read_device_state)
from _device_restore import restore_device_state                                   # noqa: E402
from _petscii_keys import push_keys, target_keys                                   # noqa: E402
from _prg_load import PrgLoadError, load_verified_and_run                          # noqa: E402
from _reu_preflight import ReuPreflightError, preflight_reu                        # noqa: E402
from _rig_lifecycle import guard_socket_teardown                                   # noqa: E402
from _skip_policy import cannot_run, verdict                                                # noqa: E402
from _trust_storage import (CANNOT_RUN_ERRORS, StoreUnavailable, TrustFiles,       # noqa: E402
                            clean_up, final_exit, image_dir, select_store_dir)
from boot_check import decode_screen                                               # noqa: E402
from rig_trust_store import image_store_path                                       # noqa: E402
import trust_store as ts                                                           # noqa: E402

HOST = os.environ.get("U64_HOST", "192.168.1.81")
TURBO_MHZ = int(os.environ.get("TURBO_MHZ", "48"))
SCALE = max(1.0, 48.0 / TURBO_MHZ)
INIT_WAIT = float(os.environ.get("C64_INIT_WAIT", str(75 * SCALE)))
FETCH_TIMEOUT = float(os.environ.get("FETCH_TIMEOUT", str(300 * SCALE)))
CHECK_TIMEOUT = float(os.environ.get("CHECK_TIMEOUT", str(400 * SCALE)))
POLL = float(os.environ.get("POLL", "0.25"))
PRG_PATH = REPO / "build" / "c64-https.prg"
LABELS_PATH = REPO / "build" / "labels.txt"
CERTIFIES = "the P-384 post-session chain check on the U64E"
NET_CONNECTED = 1
EXIT_INCONCLUSIVE = 78

#: labels this rig reads (test_rig_scratch gates on it)
NEEDED = ("p384_chain_check", "p384_vf_name", "p384_verifier_slot", "p384_verdict", "tp_mode", "tls_hostname",
            "tls_hostname_len", "http_resp_buf", "net_tcp_state", "tls_state", "tls_reached_connected") + tuple(CLOCK_NEEDED)

#: host -> the anchors its verdict may name (issuers rotate). github.com moved from Sectigo E36
#: to Let's Encrypt on 2026-12-27, so any built-in anchor passes for it: no scenario tests
#: which CA github uses. The P-256 anchor path is key-change-local --leaf.
EXPECT_ANCHOR = {
    "en.wikipedia.org": ("LETSENCRYPT YE1",),
    "lwn.net": ("LETSENCRYPT YE2",),
    "browserleaks.com": ("LETSENCRYPT YE2",),
    "github.com": cs.ANCHORS,
}
#: hosts seen serving more than one leaf key: a follow-up may meet KEY CHANGED
MULTI_KEY_HOSTS = ("github.com",)
PR_NAMES = {0x60: "no file", 0x61: "io", 0x62: "ring hash", 0x63: "p256 hash", 0x64: "p384 hash",
            0x65: "slot", 0x66: "not checked (name)", 0x67: "no stash", 0x68: "anchor extent hash", 0x70: "verify"}
VSLOT_P256 = 0xA5
SCENARIOS = ("first-use", "second-use", "key-change", "key-change-downgrade", "key-change-local",
             "no-file", "bad-file")


# --- helpers ----------------------------------------------------------------------

def issuer_of(host: str) -> str:
    """The leaf's issuer as openssl on this Mac sees it (informational)."""
    try:
        p = subprocess.run(
            f"echo | openssl s_client -connect {host}:443 -servername {host} 2>/dev/null"
            " | openssl x509 -noout -issuer -subject -dates",
            shell=True, capture_output=True, text=True, timeout=30)
        return " | ".join(p.stdout.split("\n")).strip(" |")
    except Exception as exc:                                    # noqa: BLE001
        return f"unavailable: {exc}"


def leaf_pem(host: str) -> bytes:
    """The leaf certificate `host` presents now, as PEM (public)."""
    p = subprocess.run(
        f"echo | openssl s_client -connect {host}:443 -servername {host} -showcerts 2>/dev/null",
        shell=True, capture_output=True, text=True, timeout=30)
    m = re.search(r"-----BEGIN CERTIFICATE-----.*?-----END CERTIFICATE-----", p.stdout, re.S)
    if not m:
        raise RuntimeError(f"no certificate from {host}")
    return (m.group(0) + "\n").encode()


def body_needle(raw: bytes) -> str | None:
    """What print_resp_body will draw: the first line of http_resp_buf through
    ascii_chrout (case folded, controls dropped), the first 24 characters."""
    out = []
    for b in raw:
        if b == 0:
            break
        if b in (0x0A, 0x0D):
            if out:
                break
            continue
        if 0x20 <= b < 0x7F and not (0x7B <= b <= 0x7E):
            out.append(chr(b - 0x20 if 0x61 <= b <= 0x7A else b))
    s = "".join(out).strip()
    return s[:24] if len(s) >= 6 else None


class Run:
    def __init__(self, client, L, prg_sha):
        self.client, self.L, self.sha = client, L, prg_sha
        self.passed, self.failed, self.notes, self.fetches = 0, [], {}, []
        self.inconclusive: list[str] = []
        self.clock_expect = None
        self.unpinned = "n"

    def check(self, cond, what):
        if cond:
            self.passed += 1
            print(f"  ok    {what}")
        else:
            self.failed.append(what)
            print(f"  FAIL  {what}")

    def rd(self, addr, n):
        """read_mem, retried: one unanswered REST read (a WiFi hiccup, seen after ~36 min
        of a 1 MHz run) must not end a multi-hour run. Read-only; a persistent failure raises."""
        last = None
        for attempt in range(6):
            try:
                return bytes(self.client.read_mem(addr, n))
            except (OSError, Ultimate64TimeoutError) as exc:
                last = exc
                print(f"  [read_mem ${addr:04X} retry {attempt + 1}: {exc!r}]", flush=True)
                time.sleep(5)
        raise last

    def r8(self, name):
        return self.rd(self.L[name], 1)[0]

    def diag(self):
        """Read-only: the UCI status line the last DOS command left, and the compiled name."""
        out = {}
        try:
            n = self.r8("uci_status_len") if "uci_status_len" in self.L else 0
            out["uci_status_len"] = n
            if "uci_status_buf" in self.L:
                out["uci_status_buf"] = bytes(self.client.read_mem(self.L["uci_status_buf"], 48)).hex()
            out["vf_name"] = bytes(self.client.read_mem(self.L["p384_vf_name"], 48)).hex()
        except Exception as e:  # diagnostic only
            out["error"] = repr(e)
        return out

    def lines(self):
        return decode_screen(self.rd(0x0400, 1000))

    def keys(self, text):
        push_keys(self.client, target_keys(text))

    def settled(self):
        return (self.r8("net_tcp_state") != NET_CONNECTED and self.r8("tp_mode") == 0
                and self.r8("tls_state") in (0, 0xFF))


def store_record(store, host):
    return ts.lookup(ts.select(store.get(store.a), store.get(store.b)), host)


def seed_record(store, host, spki: bytes, flags=0):
    """Write the store with ONE record for `host` (the other slot removed)."""
    store.delete_store_files()
    slot, data = ts.save(None, None, host, ts.Record.for_host(host, spki, flags=flags))
    store.put(store.a if slot == 0 else store.b, data)


# --- one fetch ---------------------------------------------------------------------

def spec(typed_host, path, answers, *, label, patch=None):
    """One fetch to do (what a scenario yields to main(), which presses 'G')."""
    return {"typed_host": typed_host, "path": path, "answers": answers, "label": label, "patch": patch}


def fetch(run, store, typed_host, path, answers, *, label, patch=None):
    """'G', type the target, walk the screen to the end of the policy. Returns the record."""
    run.client.write_mem(0x0400, bytes([0x20]) * 1000)
    tl = cs.Timeline()
    st = {"active": False, "settled_at": None, "needle": None, "patched": False}

    def read_lines():
        lines = run.lines()
        if patch and not st["patched"] and cs.contains(lines, "TCP CONNECTED"):
            patch()
            st["patched"] = True
        if "closed" not in tl.t and cs.contains(lines, cs.CLOSED):
            st["needle"] = body_needle(bytes(run.client.read_mem(run.L["http_resp_buf"], 200)))
            walker.body_needle = st["needle"]
        return lines

    walker = cs.ChainWalker(read_lines, lambda k: run.keys(k), answers, poll=POLL)
    walker.tl = tl
    t_g = time.monotonic()
    run.client.send_text("G", finish_with_return=False)
    tl.mark("g", t_g)
    # the HOST prompt, then the typed target
    end = time.monotonic() + 30
    while time.monotonic() < end and not cs.contains(run.lines(), "HOST ["):
        time.sleep(0.1)
    run.keys(f"{typed_host}\r{path}\r")
    tl.mark("typed", time.monotonic())

    def done(t):
        lines = walker.last_lines
        if cs.contains(lines, cs.VERIFIER_NEEDED) or cs.contains(lines, "NOT DIALLED") \
                or cs.contains(lines, "INVALID TARGET"):
            return True
        if run.r8("tp_mode") != 0:                 # trust_pre ran: the policy is live
            st["active"] = True
        if not st["active"]:
            return False
        if not run.settled():                      # socket open, or trust_post not finished
            st["settled_at"] = None
            return False
        now = time.monotonic()
        st["settled_at"] = st["settled_at"] or now
        # the body prints right after trust_post returns; give it a few seconds
        return "body" in t.t or now - st["settled_at"] > 5

    ok = walker.run(done, FETCH_TIMEOUT + CHECK_TIMEOUT)
    tl.mark("done", time.monotonic())          # the policy finished (and any body had its few seconds)
    time.sleep(0.5)
    final = [r for r in cs.rows(run.lines()) if r.strip()]
    rec = {
        "label": label, "typed_host": typed_host, "path": path, "finished": ok,
        "t_rel": {k: round(v - t_g, 2) for k, v in tl.t.items()},
        "durations": {k: (None if v is None else round(v, 2)) for k, v in tl.durations().items()},
        "poll_gap_max_s": round(tl.max_gap(), 2), "polls": len(tl.polls),
        "verdict_text": tl.texts.get("verdict"),
        "prompts": [(pid, round(t - t_g, 2)) for pid, t in tl.prompts],
        "answers": [(pid, k, round(t - t_g, 2)) for pid, k, t in tl.answers],
        "after_close_rows": walker.seen_rows[next((i for i, r in enumerate(walker.seen_rows)
                                                  if cs.CLOSED in r), 0):][:30],
        "final_screen": final,
        "latch_p384_verifier_slot": run.r8("p384_verifier_slot"),
        "border_color_after": run.client.read_mem(0xD020, 1)[0] & 15,   # asserted in fetch(): the busy border ($0B) must be gone
        "p384_verdict": run.r8("p384_verdict"), "p384_reason": run.r8("p384_reason"),
        "diag": run.diag(),
        "p384_anchor": run.r8("p384_anchor"), "p384_clockf": run.r8("p384_clockf"),
        "device_clock_before_run": run.notes.get("clock", {}).get("before_run"),
        "tls_reached_connected": run.r8("tls_reached_connected"),
        "body_needle": st["needle"], "tls_hostname_patched": st["patched"],
    }
    rec["verdict"] = cs.verdict_of(walker.last_lines) or cs.verdict_of(
        [r.lower() for r in walker.seen_rows])
    r = store_record(store, typed_host) if typed_host else None
    rec["store_record"] = None if r is None else {
        "mode": r.mode, "flags": r.flags, "spki4": r.spki[:4].hex().upper()}
    run.fetches.append(rec)
    d = rec["durations"]
    run.check(rec["border_color_after"] != 0x0B,
              f"{label}: the busy border ($0B) is gone after the fetch (${rec['border_color_after']:X})")
    print(f"  [{label}] {typed_host}: verdict={rec['verdict_text']!r} prompts={rec['prompts']} "
          f"handshake+GET={d['handshake_get']}s check={d['check']}s total={d['total']}s "
          f"(poll gap max {rec['poll_gap_max_s']}s)")
    return rec


def followup(run, host, path, answers, why):
    """The next fetch must complete a handshake: P-256 verify ran, so the slot is back."""
    multi = host in MULTI_KEY_HOSTS
    if multi:       # another leaf key: refuse it, then fetch unpinned so a handshake still completes
        answers = {**answers, "signed": "n", "nv_accept": "n", "unpinned": "y"}
    rec = yield spec(host, path, answers, label="follow-up")
    if multi and any(p[0] == "unpinned" for p in rec["prompts"]):
        faults = cs.refused_key_faults(rec["after_close_rows"] + rec["final_screen"], rec["verdict"],
                                       rec["tls_reached_connected"] != 0, EXPECT_ANCHOR[host])
        run.check(not faults, f"{why}: {host} served another key: refused, then fetched unpinned {faults or ''}")
    run.check(rec["latch_p384_verifier_slot"] == VSLOT_P256,
              f"{why}: the verifier-slot latch reads P256 (${rec['latch_p384_verifier_slot']:02X})")
    run.check(rec["tls_reached_connected"] != 0 or "CONNECTION CLOSED" in " ".join(rec["final_screen"]),
              f"{why}: the follow-up fetch completed a handshake (P-256 verify works)")
    return rec


def checking_shown(rec):
    return "CHECKING CERTIFICATE" in " ".join(rec["after_close_rows"] + rec["final_screen"])


def expect_verdict(run, rec, host, *, label, allowed=None):
    allowed = EXPECT_ANCHOR.get(host) if allowed is None else allowed
    v = rec["verdict"]
    if not allowed:
        run.check(v is not None and v["kind"] == "not_checked",
                  f"{label}: {host} issuer is not pinned -> NOT CHECKED prompt (got {rec['verdict_text']!r})")
        return
    if v and v["kind"] == "not_checked":
        msg = (f"{label}: {host} came back NOT CHECKED; reason byte "
               f"${rec['p384_reason']:02X} ({PR_NAMES.get(rec['p384_reason'], '?')}). "
               f"Issuer on the wire now: {issuer_of(host)}")
        print(f"  INCONCLUSIVE  {msg}")
        run.inconclusive.append(msg)
        return
    run.check(cs.anchor_ok(v, allowed),
              f"{label}: CHAIN OK {' | '.join(allowed)} (got {rec['verdict_text']!r})")
    run.check(checking_shown(rec), f"{label}: CHECKING CERTIFICATE was printed (a verify ran)")


def expect_clock_verdict(run, rec, host, exp):
    """The verdict the date rules give for the clock this run set (see _clock_model)."""
    v, label = rec["verdict"], "first use (clock)"
    print(f"  expected from the date rules: {cm.format_expected(exp)}")
    run.notes["clock_expected"] = cm.format_expected(exp)
    if exp.kind == "ok":
        allowed = EXPECT_ANCHOR[host]
        run.check(cs.anchor_ok(v, allowed) and bool(v.get("clock_not_set")) == bool(exp.suffix),
                  f"{label}: CHAIN OK {' | '.join(allowed)}{exp.suffix} (got {rec['verdict_text']!r})")
        run.check(checking_shown(rec), f"{label}: CHECKING CERTIFICATE was printed (a verify ran)")
        run.check(rec["p384_clockf"] == exp.clockf, f"{label}: p384_clockf == {exp.clockf} (got {rec['p384_clockf']})")
    else:
        run.check(v is not None and v["kind"] == "fail" and v["reason"].upper() == f"{exp.reason:02X}",
                  f"{label}: CHAIN FAIL {exp.reason:02X} (got {rec['verdict_text']!r}, "
                  f"p384_reason ${rec['p384_reason']:02X})")
        run.check(rec["store_record"] is None, f"{label}: the key is not recorded ({rec['store_record']})")
        shown = " ".join(rec["final_screen"])
        asked = [x for x in rec["answers"] if x[0] == "unpinned"]
        run.check(asked and asked[0][1] == run.unpinned,
                  f"{label}: CONTINUE UNPINNED? Y/N was asked and answered {run.unpinned.upper()} ({rec['answers']})")
        run.check("KEY NOT RECORDED" in " ".join(rec["after_close_rows"]),
                  f"{label}: KEY NOT RECORDED is on the screen")
        if run.unpinned == "y":
            run.check("** UNPINNED: KEY NOT CHECKED **" in shown,
                      f"{label}, Y: the redial ran under the UNPINNED banner")
            run.check("body" in rec["t_rel"], f"{label}, Y: the redial's body is shown (t_rel {sorted(rec['t_rel'])})")
        else:
            run.check("** UNPINNED" not in shown, f"{label}, N: no redial (no UNPINNED banner)")
            run.check("body" not in rec["t_rel"], f"{label}, N: no body shown (t_rel {sorted(rec['t_rel'])})")


# --- scenarios ----------------------------------------------------------------------

def sc_first_use(run, store, a):
    store.delete_store_files()
    rec = (yield spec(a.host, a.path, {"nv_trust": a.answer, "unpinned": a.unpinned}, label="first use"))
    run.unpinned = a.unpinned
    exp = run.clock_expect
    if exp is not None and a.host in EXPECT_ANCHOR:
        expect_clock_verdict(run, rec, a.host, exp)
        if exp.kind == "fail":
            yield from followup(run, a.host, a.path, {"nv_trust": "y"}, "after first use")
            return
    else:
        expect_verdict(run, rec, a.host, label="first use")
    ok = rec["verdict"] and rec["verdict"]["kind"] == "ok"
    if ok:
        r = rec["store_record"]
        run.check(r is not None and r["flags"] & 1, f"first use: the key is recorded CA-verified ({r})")
    elif a.answer == "y":
        run.check(rec["store_record"] is not None, "first use: answered Y -> recorded")
    else:
        run.check(rec["store_record"] is None, "first use: answered N -> nothing recorded")
    yield from followup(run, a.host, a.path, {"nv_trust": "y"}, "after first use")


def sc_second_use(run, store, a):
    store.delete_store_files()
    setup = (yield spec(a.host, a.path, {"nv_trust": "y"}, label="setup first use"))
    run.check(setup["store_record"] is not None, "setup: the key is recorded")
    rec = (yield spec(a.host, a.path, {}, label="second use"))
    run.check(rec["verdict_text"] is None and not rec["prompts"],
              f"second use: no check, no prompt (verdict {rec['verdict_text']!r}, prompts {rec['prompts']})")
    run.check("TRUST: KNOWN KEY" in " ".join(rec["final_screen"]) or rec["tls_reached_connected"] != 0,
              "second use: KNOWN KEY, handshake completed")
    run.check(rec["latch_p384_verifier_slot"] == VSLOT_P256, "second use: latch P256")


def sc_key_change(run, store, a, *, chained=False):
    fake = hashlib.sha256(b"not the server's key").digest()
    seed_record(store, a.host, fake, flags=1 if chained else 0)
    ans = {"signed": a.answer, "nv_accept": a.answer, "unpinned": "n"}
    rec = (yield spec(a.host, a.path, ans, label="key change"))
    v = rec["verdict"]
    if chained:
        run.check(cs.PREV_CA in " ".join(rec["final_screen"] + rec["after_close_rows"]),
                  "downgrade: PREVIOUS KEY WAS CA-VERIFIED shown (no accept offered)")
        run.check(not any(p[0] in ("signed", "nv_accept") for p in rec["prompts"]),
                  "downgrade: no accept question")
        store.delete_store_files()        # the CA-verified record would refuse the follow-up again
        yield from followup(run, a.host, a.path, {"nv_trust": "y"}, "after downgrade refusal")
        return
    expect_verdict(run, rec, a.host, label="key change")
    if v and v["kind"] == "ok":
        run.check(any(p[0] == "signed" for p in rec["prompts"]), "key change: NEW KEY IS CA-SIGNED. ACCEPT? Y/N asked")
    if a.answer == "y" and rec["prompts"]:
        run.check(cs.ARMED in " ".join(rec["final_screen"] + rec["after_close_rows"]), "key change: ACCEPT ARMED")
        rec2 = (yield spec(a.host, a.path, {}, label="redial (records)"))
        r = rec2["store_record"]
        run.check(r is not None and r["spki4"] != fake[:4].hex().upper(), f"redial: the new key is recorded ({r})")
        if v and v["kind"] == "ok":
            run.check(r is not None and r["flags"] & 1, "redial: recorded CA-verified")
    yield from followup(run, a.host, a.path, {"nv_trust": "y"}, "after key change")


def sc_key_change_local(run, store, a):
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric import ec
    from evil_listener import serve_one_connection

    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.connect((HOST, 80))
    ip = s.getsockname()[0]
    s.close()
    port = int(os.environ.get("HTTPS_PORT", "4433"))
    work = Path(tempfile.mkdtemp(prefix="chain-local-"))
    allowed = None
    if a.leaf:                      # a saved leaf: its own issuer fixes the anchor
        from cryptography import x509
        from cryptography.x509.oid import NameOID
        pem = Path(a.leaf).read_bytes()
        cn = x509.load_pem_x509_certificate(pem).issuer.get_attributes_for_oid(NameOID.COMMON_NAME)[0].value
        allowed = tuple(filter(None, [cs.ANCHOR_BY_ISSUER_CN.get(cn)]))
        source = f"{Path(a.leaf).name}, issuer {cn}"
    else:
        pem = leaf_pem(a.host)
        source = issuer_of(a.host)
    (work / "leaf.pem").write_bytes(pem)
    key = ec.generate_private_key(ec.SECP256R1())
    (work / "throwaway.key").write_bytes(key.private_bytes(
        serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()))
    print(f"  listener {ip}:{port} presents {a.host}'s real leaf ({source})")
    fake = hashlib.sha256(b"the key the store remembers").digest()
    seed_record(store, ip, fake)
    patience = float(os.environ.get("LISTENER_PATIENCE", str(150 * SCALE + 300)))
    results = {}

    srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    srv.bind((ip, port))
    th = threading.Thread(target=serve_one_connection, daemon=True, args=(
        srv, str(work / "leaf.pem"), str(work / "throwaway.key")),
        kwargs={"mode": "good", "body": "x", "timeout": patience, "result": results,
                # the client offers max_fragment_length 512 (tls_rec_buf is 548 B): a real
                # certificate is far over one record, so cut the flight like a real server does
                "record_frame": "mfl512"})
    th.start()
    name = a.host.encode("ascii") + b"\0"

    def patch():
        run.client.write_mem(run.L["tls_hostname"], name)
        run.client.write_mem(run.L["tls_hostname_len"], bytes([len(name) - 1]))

    ans = {"signed": a.answer, "nv_accept": a.answer, "unpinned": "n"}
    rec = (yield spec(ip, a.path, ans, label="key change (local)", patch=patch))
    th.join(timeout=5)
    rec["listener"] = {k: results.get(k) for k in ("listening", "client_hello_seen", "server_flight_sent",
                                                   "error", "client_alert")}
    print(f"  listener saw: {rec['listener']}")
    run.check(rec["tls_hostname_patched"], f"the name was patched to {a.host} after TCP CONNECTED")
    run.check(rec["listener"]["client_hello_seen"], "the client sent its ClientHello to the listener")
    run.check(not run.r8("tls_reached_connected"), "the handshake was refused at the pin check (never completed)")
    expect_verdict(run, rec, a.host, label="key change (local)", allowed=allowed)
    # the client was refused before any request: nothing to follow up on this listener


def sc_no_file(run, store, a):
    store.delete_ours()
    rec = (yield spec(a.host, a.path, {"nv_trust": "y"}, label="first use, no file"))
    run.check(rec["verdict"] is not None and rec["verdict"]["kind"] == "not_checked",
              f"no file: the NOT CHECKED prompt (got {rec['verdict_text']!r})")
    run.check(rec["p384_reason"] == 0x60, f"no file: reason $60 (got ${rec['p384_reason']:02X})")
    run.check(rec["verdict"] is not None and rec["verdict"].get("reason") == "60",
              f"no file: the screen says CA NOT VERIFIED 60 (got {rec['verdict']})")
    rec2 = (yield spec(a.host, a.path, {}, label="second use"))
    run.check(rec2["tls_reached_connected"] != 0 or "CONNECTION CLOSED" in " ".join(rec2["final_screen"]),
              "no file: a second-use fetch completes")
    run.check(rec2["latch_p384_verifier_slot"] == VSLOT_P256, "no file: latch P256")


def sc_bad_file(run, store, a, good: bytes, name: str):
    rj = json.load(open(REPO / "build" / "p384" / "p384-ring.json"))["images"]["prod"]
    mid = rj["length"] + rj["extent"]["length"] // 2        # the extent sits right behind the ring image
    variants = [("first byte flipped (ring hash)", bytes([good[0] ^ 1]) + good[1:], 0x62),
                ("a byte inside the anchor extent flipped (extent hash)", good[:mid] + bytes([good[mid] ^ 1]) + good[mid + 1:], 0x68),
                ("last byte flipped (P-384 slot, after the swap)", good[:-1] + bytes([good[-1] ^ 1]), 0x64),
                ("truncated to half", good[: len(good) // 2], 0x61)]
    for what, data, want in variants:
        store.delete_ours()
        store.put_verifier(name, data)
        rec = (yield spec(a.host, a.path, {"nv_trust": "y"}, label=f"bad file: {what}"))
        run.check(rec["verdict"] is not None and rec["verdict"]["kind"] == "not_checked",
                  f"bad file ({what}): NOT CHECKED prompt (got {rec['verdict_text']!r})")
        run.check(rec["p384_reason"] == want,
                  f"bad file ({what}): reason ${want:02X} (got ${rec['p384_reason']:02X}, "
                  f"{PR_NAMES.get(rec['p384_reason'], '?')})")
        run.check(rec["verdict"] is not None and rec["verdict"].get("reason") == f"{want:02X}",
                  f"bad file ({what}): the screen says CA NOT VERIFIED {want:02X} (got {rec['verdict']})")
        sr = rec.get("store_record")
        run.check(sr is None or sr.get("flags") == 0,
                  f"bad file ({what}): nothing is recorded as CA-verified ({sr})")
        run.check(rec["verdict"] is None or rec["verdict"]["kind"] != "ok", f"bad file ({what}): no CHAIN OK")
        yield from followup(run, a.host, a.path, {}, f"after bad file ({what})")


# --- main ----------------------------------------------------------------------------

class CannotRun(Exception):
    pass


def load_image_files(prg: bytes, L: dict):
    """-> (store path, verifier path in the image, verifier file name, verifier bytes); CannotRun if the
    image and its files do not fit this rig."""
    load = prg[0] | prg[1] << 8
    off = L["p384_vf_name"] - load + 2
    vf_full = prg[off:prg.index(b"\0", off)].decode("ascii")      # TRUST_STORE_DIR/VERIFIERS-...BIN
    vf_dir, _, vf_name = vf_full.rpartition("/")
    vf_path = REPO / "build" / "p384" / vf_name
    if not vf_path.is_file():
        raise CannotRun(f"{vf_path} missing: build with TRUST_STORE=1 PQ_HYBRID=1 (it is written by the link)")
    vf_bytes = vf_path.read_bytes()
    path = image_store_path(prg, L)
    try:
        image_dir(path)
    except StoreUnavailable as exc:
        raise CannotRun(f"{exc} -- rebuild with TRUST_STORE_DIR=/USB1/c64https-test (never the real folder)")
    if vf_dir.casefold() != image_dir(path).casefold():
        raise CannotRun(f"the image opens its verifier file at {vf_full!r} but stores TRUSTED-HOSTS in "
                        f"{image_dir(path)!r}: the file would be uploaded where the image does not look")
    return path, vf_full, vf_name, vf_bytes


def utc_now() -> dt.datetime:
    return dt.datetime.now(dt.timezone.utc).replace(tzinfo=None, microsecond=0)


def leaf_dates(host: str):
    """(notBefore, notAfter) of the leaf `host` presents now (openssl, UTC)."""
    p = subprocess.run(["openssl", "x509", "-noout", "-dates"], input=leaf_pem(host), capture_output=True,
                       timeout=30)
    return cm.parse_openssl_dates(p.stdout.decode())


def clock_phase(client, clk, prg, a, clock, product) -> None:
    """Read the device clock (UCI GET_TIME), learn its offset from UTC, and set it if asked.
    `clock` is filled in place and lands in result.json. The C64 is booted to BASIC for this
    (no socket is open) and reset again by the caller."""
    boot_to_basic(client, prg)
    clk.install()
    t_host = utc_now()
    t_dev = clk.get()
    clock["lock_time"] = {"device": str(t_dev), "host_utc": str(t_host)}
    off = dt.timedelta(minutes=a.device_offset_minutes) if a.device_offset_minutes is not None else None
    if off is None:
        try:
            off = cm.derive_offset(t_dev, t_host)
        except cm.ClockError as exc:
            clock["offset_error"] = str(exc)
    clock["offset_s"] = None if off is None else int(off.total_seconds())
    print(f"device clock at lock time: {t_dev} (host UTC {t_host}; offset {off})")
    mode = a.clock_mode
    if mode != "as-is":
        if off is None:
            raise cm.ClockError(f"cannot set the clock: {clock['offset_error']}")
        target = utc_now() + off if mode == "correct" else mode
        clock["changed"] = True                 # from here a restore is owed, even if the set fails
        got = clk.set_reads_as(target)
        clock["set"] = {"target": str(target), "read_back": str(got)}
        clock["set_at"] = time.monotonic()
        clock["set_value"] = got
        print(f"device clock set to {target}; GET_TIME reads {got}")
        t_dev = got
    clock["before_run"] = str(t_dev)
    if mode != "as-is" and a.scenario == "first-use" and a.host in EXPECT_ANCHOR:
        m = re.search(r"P384_BUILD_DATE=(\d{8})", os.environ.get("BUILD_LINE", ""))
        if m:
            b = m.group(1)
            nb, na = leaf_dates(a.host)
            clock["leaf_dates"] = [str(nb), str(na)]
            clock["expect"] = cm.expected_verdict(t_dev.date(), nb.date(), na.date(),
                                                  dt.date(int(b[:4]), int(b[4:6]), int(b[6:])))
            clock["build_date"] = b
        else:
            print("NOTE: BUILD_LINE has no P384_BUILD_DATE=: no expectation derived from the date rules")


def clock_restore(client, clk, prg, clock, inconclusive) -> None:
    """Put the clock back to what the device showed at lock time (host UTC + its offset) and read
    it back. Fills clock["restore"]; ok only when within 60 s of the host. A clock this run set
    that did not keep running adds an item to `inconclusive`."""
    boot_to_basic(client, prg)
    clk.install()
    at_end = clk.get()
    clock["at_end"] = str(at_end)
    if "set_value" in clock:                  # the SNTP guard: did the clock this run set keep running?
        clock["held"] = cm.clock_held(clock["set_value"], at_end, time.monotonic() - clock["set_at"])
        if not clock["held"]:
            print(f"CLOCK MOVED: set to {clock['set_value']}, {time.monotonic() - clock['set_at']:.0f} s later it "
                  f"reads {at_end}: the Ultimate resynced its clock mid-run (SNTP?), so a date case proves nothing")
            inconclusive.append("the device clock moved during the run (it was set to "
                                f"{clock['set_value']}, read {at_end} at the end): "
                                "the verdicts above were taken on an unknown date")
    off = dt.timedelta(seconds=clock["offset_s"])
    got = clk.set_reads_as(utc_now() + off)
    err = cm.clock_error_s(got, utc_now(), off)
    ok = cm.restore_ok(got, utc_now(), off)
    clock["restore"] = {"read_back": str(got), "error_s": err, "ok": ok}
    print(f"RESTORE clock: at end {clock['at_end']}; set host UTC + {off}; read back {got} "
          f"({err:+.0f} s from host) {'ok' if ok else 'FAILED'}")


def write_result(run, out) -> None:
    """result.json as the run stands now. A write that fails is a failure of the run."""
    try:
        (out / "result.json").write_text(json.dumps(
            {"passed": run.passed, "failed": run.failed, "inconclusive": run.inconclusive,
             "notes": run.notes, "fetches": run.fetches}, indent=1, default=str))
    except Exception as exc:                          # noqa: BLE001
        print(f"WARNING: result.json: {exc}")
        run.failed.append(f"result.json not written: {exc!r}")


def wind_down(client, uci_on, before, run, out, clk, prg, clock, store, teardown):
    """End of run, under the lock: clean the store, put the clock and the device config back
    (`teardown` = disable_uci, between the two). Each step runs whatever an earlier one raised.
    A step that could not put the shared device back is a FAILURE of the run (run.failed), never
    just a warning. The caller releases the lock in its own `finally` (the #234 guard reads it
    there). Nothing before the restores can raise out of here: the latch read (it must come first,
    the clock restore resets the C64) and the result writes record a failure instead; the final
    result.json is written last, so it agrees with the exit code. Returns the store cleanup result."""
    if run is not None:
        try:
            run.notes["latch_end"] = run.r8("p384_verifier_slot")
            run.notes["read_retries"] = cs.ReadRetries.count
            print(f"read retries (transient REST read failures survived): {cs.ReadRetries.count}")
        except Exception as exc:                      # noqa: BLE001
            print(f"WARNING: latch read: {exc}")
            run.failed.append(f"the verifier-slot latch could not be read at the end: {exc!r}")
        write_result(run, out)
        print(f"\nartifacts: {out}")
    cleanup = clean_up(store)
    print(cleanup[1])
    if clk is not None and clock.get("changed"):
        try:
            clock_restore(client, clk, prg, clock, run.inconclusive if run is not None else [])
        except Exception as exc:                      # noqa: BLE001
            clock["restore"] = {"ok": False, "error": repr(exc)}
            print(f"CLOCK RESTORE FAILED: {exc!r}", file=sys.stderr)
        if run is not None:
            run.notes["clock"] = clock
            if not clock["restore"]["ok"]:
                run.failed.append("device clock not restored (within 60 s of the host)")
    if client is not None:
        try:
            if uci_on:
                teardown()
        except Exception as exc:                      # noqa: BLE001
            print(f"WARNING: teardown: {exc}")
            if run is not None:
                run.failed.append(f"teardown raised, the UCI interface may be left on: {exc!r}")
        if before is not None:
            try:
                ok, restore = restore_device_state(client, before)
                if run is not None:
                    run.notes["device_restore"] = restore
                if not ok and run is not None:
                    run.failed.append("device config not restored to the lock-time state")
            except Exception as exc:                  # noqa: BLE001
                print(f"WARNING: restore: {exc}")
                if run is not None:
                    run.failed.append(f"device config restore raised, the device may be left changed: {exc!r}")
    if run is not None:
        write_result(run, out)
    return cleanup


def exit_code(run, cleanup) -> int:
    """The run's exit code: the checks' verdict, the store cleanup, then INCONCLUSIVE (78) only
    for a run that would otherwise exit 0."""
    rc = final_exit(verdict(run.passed, len(run.failed), certifies=CERTIFIES), cleanup)
    return cm.decide_exit(rc, len(run.failed), len(run.inconclusive), EXIT_INCONCLUSIVE)


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("scenario", choices=SCENARIOS)
    ap.add_argument("--host", default=os.environ.get("TARGET_HOST", "lwn.net"))
    ap.add_argument("--leaf", help="key-change-local only: present this PEM leaf instead of --host's current one")
    ap.add_argument("--path", default=os.environ.get("TARGET_PATH", "/"))
    ap.add_argument("--answer", choices=("y", "n"), default=None)
    ap.add_argument("--unpinned", choices=("y", "n"), default="n",
                    help="first-use CHAIN FAIL: the answer to CONTINUE UNPINNED? Y/N")
    ap.add_argument("--clock", default="as-is", help="as-is | correct | device-local YYYY-MM-DD[ HH:MM[:SS]]")
    ap.add_argument("--device-offset-minutes", type=int, default=None,
                    help="the device clock's offset from UTC, when it cannot be learned from the lock-time read")
    a = ap.parse_args()
    try:
        a.clock_mode = cm.parse_clock_arg(a.clock)
    except cm.ClockError as exc:
        print(f"[fatal] {exc}", file=sys.stderr)
        return 2
    if a.leaf and a.scenario != "key-change-local":
        print("[fatal] --leaf is for key-change-local only", file=sys.stderr)
        return 2
    if a.answer is None:
        a.answer = "n" if a.scenario == "first-use" else "y"

    if not PRG_PATH.is_file() or not LABELS_PATH.is_file():
        return cannot_run("build/c64-https.prg or labels.txt missing (see the docstring)", certifies=CERTIFIES)
    L = read_labels(LABELS_PATH)
    missing = [n for n in NEEDED if n not in L]
    if missing:
        return cannot_run(f"not a P384_CHAIN build (missing {missing})", certifies=CERTIFIES)
    prg = PRG_PATH.read_bytes()
    try:
        path, vf_full, vf_name, vf_bytes = load_image_files(prg, L)
    except CannotRun as exc:
        return cannot_run(str(exc), certifies=CERTIFIES)
    # the clock stub's scratch: page 3 (and nothing else), allocated here, before the lock
    _, arbiter = build_policy_and_low_ram_arbiter(LABELS_PATH, PRG_PATH)
    clk = DeviceClock(None, L, arbiter.alloc)
    sha = hashlib.sha256(prg).hexdigest()
    product = "comb" if "ec_precompute_256" in L else "onchip"
    print(f"PRG sha256 {sha}\nmake line: {os.environ.get('BUILD_LINE', '(set BUILD_LINE to record it)')}\n"
          f"product {product}; verifier file {vf_full} ({len(vf_bytes)} B, sha256 "
          f"{hashlib.sha256(vf_bytes).hexdigest()}); store {path}\n"
          f"scenario {a.scenario} host {a.host} path {a.path} answer {a.answer}; device {HOST}; "
          f"{TURBO_MHZ} MHz; poll {POLL}s")
    if a.host == "browserleaks.com" and product == "onchip" and TURBO_MHZ < 64:
        print("NOTE: browserleaks.com closes a handshake at 45 s; uci-onchip below 64 MHz misses it "
              "(use comb or 64 MHz)")

    lock = DeviceLock(HOST)
    try:
        acquire_device_lock(lock)
    except LockTimeoutConfigError as exc:
        print(f"[fatal] {exc}", file=sys.stderr)
        return 2
    except DeviceLockTimeout as exc:
        print(f"[fatal] DeviceLock({HOST}): {exc}", file=sys.stderr)
        return 3
    out = REPO / "build" / "rig_chain_check" / time.strftime("%Y%m%d-%H%M%S")
    out.mkdir(parents=True, exist_ok=True)
    client = run = store = None
    uci_on = False
    fetch_in_flight = False
    before = None
    restore = None
    clock = {"mode": a.clock, "changed": False}
    clock_rc = 0
    try:
        try:
            store = TrustFiles(HOST, select_store_dir(HOST, path, os.environ.get("TRUST_STORE_DIR")))
            store.prepare()
        except CANNOT_RUN_ERRORS as exc:
            store = None
            return cannot_run(f"trust store unavailable on {HOST}: {exc}", certifies=CERTIFIES)
        except Ultimate64StorageError as exc:
            store = None
            print(f"[fatal] storage on {HOST}: {exc}", file=sys.stderr)
            return 1
        print(f"store {store.dir} on {HOST}")
        client = Ultimate64Client(host=HOST, timeout=20.0)
        cs.retry_reads(client)          # a transient REST timeout in a multi-hour wait must not end the run
        info = client.get_info()
        print(f"device /v1/info: {json.dumps(info)}")
        enable_uci(client)
        uci_on = True
        before = read_device_state(client)
        print(f"device state at lock time: {format_state(before)}")
        try:
            prepare_device(client, LABELS_PATH, turbo_mhz=TURBO_MHZ, artifact_dir=out)
            preflight_reu(client, LABELS_PATH)
        except (DevicePrepError, ReuPreflightError) as exc:
            print(str(exc), file=sys.stderr)
            return 4
        try:
            clk.client = client
            clock_phase(client, clk, prg, a, clock, product)
        except (ClockStubError, cm.ClockError, PrgLoadError) as exc:
            print(f"[fatal] device clock: {exc}", file=sys.stderr)
            clock_rc = 4
            return 4
        client.reset()
        time.sleep(2.5)
        try:
            load_verified_and_run(client, prg)
        except PrgLoadError as exc:
            print(f"[fatal] {exc}", file=sys.stderr)
            return 4
        run = Run(client, L, sha)
        run.notes.update(prg_sha256=sha, firmware=info, product=product, scenario=a.scenario, host=a.host,
                         turbo_mhz=TURBO_MHZ, poll_s=POLL, verifier_file=vf_name, verifier_path_in_image=vf_full,
                         verifier_sha256=hashlib.sha256(vf_bytes).hexdigest(),
                         build_line=os.environ.get("BUILD_LINE"), device_before=before, clock=clock)
        run.clock_expect = clock.get("expect")
        t0 = time.monotonic()
        end = t0 + INIT_WAIT + 30
        while time.monotonic() < end and "Q=QUIT" not in " ".join(cs.rows(run.lines())):
            time.sleep(0.5)
        if "Q=QUIT" not in " ".join(cs.rows(run.lines())):
            run.failed.append("the menu never appeared")
            return 1
        client.send_text("I", finish_with_return=False)
        end = time.monotonic() + 90 * SCALE
        while time.monotonic() < end and "DHCP OK" not in " ".join(cs.rows(run.lines())):
            time.sleep(0.5)
        if "DHCP OK" not in " ".join(cs.rows(run.lines())):
            run.failed.append("no DHCP")
            return 1
        print(f"latch after boot: ${run.r8('p384_verifier_slot'):02X} (P256 = ${VSLOT_P256:02X})")
        # the verifier file for the image under test, verified after upload,
        # except where the scenario removes or damages it
        if a.scenario not in ("no-file", "bad-file"):
            store.put_verifier(vf_name, vf_bytes)
            also = os.environ.get("VERIFIER_ALSO_AT")
            if also:                                # diagnostic copy elsewhere (never read by the image)
                print(f"  DIAGNOSTIC copy of the verifier file at {store.put_verifier_at(also, vf_name, vf_bytes)}")
            got = store.get_verifier(vf_name)
            run.check(f"{store.dir}/{vf_name}".casefold() == vf_full.casefold(),
                      f"uploaded to {store.dir}/{vf_name}, the path the image opens ({vf_full})")
            run.check(got is not None and hashlib.sha256(got).hexdigest() == hashlib.sha256(vf_bytes).hexdigest(),
                      f"{vf_name} uploaded, sha256 read back equals the build's")
        if a.scenario == "first-use":
            gen = sc_first_use(run, store, a)
        elif a.scenario == "second-use":
            gen = sc_second_use(run, store, a)
        elif a.scenario == "key-change":
            gen = sc_key_change(run, store, a)
        elif a.scenario == "key-change-downgrade":
            store.delete_verifiers()                 # unchecked on purpose
            gen = sc_key_change(run, store, a, chained=True)
        elif a.scenario == "key-change-local":
            gen = sc_key_change_local(run, store, a)
        elif a.scenario == "no-file":
            gen = sc_no_file(run, store, a)
        else:
            gen = sc_bad_file(run, store, a, vf_bytes, vf_name)
        try:
            nxt = next(gen)
            fetch_in_flight = True
            while True:
                rec = fetch(run, store, **nxt)
                try:
                    nxt = gen.send(rec)
                except StopIteration:
                    break
            if run.settled():
                fetch_in_flight = False
        except Exception as exc:                          # noqa: BLE001 - any escape is a failed run
            import traceback
            traceback.print_exc()
            run.failed.append(f"{type(exc).__name__}: {exc}")
    finally:
        if fetch_in_flight and client is not None:
            guard_socket_teardown(
                client.read_mem, L["net_tcp_state"],
                tls_addrs=(L["tls_state"], L["tls_reached_connected"]),
                nudge=lambda: client.send_text("Q", finish_with_return=False))
        try:
            cleanup = wind_down(client, uci_on, before, run, out, clk, prg, clock, store,
                                lambda: disable_uci(client))
        finally:
            lock.release()
    for f in run.fetches:
        d = f["durations"]
        print(f"SUMMARY clock={clock.get('mode')} device_clock={f.get('device_clock_before_run')} "
              f"p384_clockf={f['p384_clockf']} reason=${f['p384_reason']:02X}")
        print(f"SUMMARY prg={sha[:8]} fw={run.notes['firmware'].get('firmware_version', '?')} "
              f"product={product} {TURBO_MHZ}MHz host={f['typed_host']} [{f['label']}] "
              f"verdict={f['verdict_text']!r} handshake+GET={d['handshake_get']}s check={d['check']}s "
              f"total={d['total']}s +-{f['poll_gap_max_s']}s")
    print(f"\n{run.passed} passed, {len(run.failed)} failed, {len(run.inconclusive)} inconclusive")
    return exit_code(run, cleanup)


if __name__ == "__main__":
    sys.exit(main())
