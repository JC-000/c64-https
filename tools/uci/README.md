# tools/uci/ — manual hardware-rig scripts (UCI backend)

Everything runnable in this directory is a **manual** script. Each is a
`main()` program behind `if __name__ == "__main__": sys.exit(main())`, each
needs a real UCI device on the LAN (an Ultimate 64 Elite or a C64
Ultimate), and the HTTPS ones take one to twenty minutes per run. They are
not part of any automated suite: nothing in `make` or
`tools/run_all_tests.py` invokes them.

The rig scripts are named `rig_*.py`, **not** `test_*.py`, and that is
deliberate — see "Why not pytest" below.

| Script | What it proves |
|---|---|
| `boot_check.py` | UCI firmware detection + boot banner |
| `phase2_check.py` | DHCP acquire + local-IP readback |
| `phase3_tcp_echo.py` | TCP connect / send / recv against a local echo server |
| `rig_http_local.py` | plain HTTP GET against a local test server |
| `rig_http_live.py` | plain HTTP GET against a real internet host |
| `rig_https_local.py` | full TLS 1.3 handshake + HTTP GET (ECDSA-P256 cert) |
| `rig_https_bad_finished.py` | the negative path: the client must ABORT on a forged server Finished |
| `rig_https_print_body.py` | issue #28 — the decrypted body renders correctly on screen |
| `rig_https_refetch.py` | several menu-driven HTTPS fetches in ONE boot — per-connection state a second `tls_connect` would inherit |
| `rig_trust_store.py` | the trust store's UCI DOS I/O against a real volume (#155) |
| `rig_trust_policy.py` | the trust policy end to end through the menu (#155); no verifier file, so the check's NOT CHECKED arm. `RIG_MODE=local` (default), `live`, or `bundle` (a `TRUST_BUNDLE=1` onchip image without `PQ_HYBRID`; `RIG_ONLY=a,c` picks cases, `RIG_RED=a` serves case a (expects a good bundle) a signature-flipped one, `RIG_RED=c` serves case c (expects a bad signature) a correctly signed one; each must FAIL the rig) |
| `rig_chain_check.py` | the P-384 post-session chain check through the menu, with wall times (scenarios in its docstring; no live host with a P-256 anchor is known since github.com moved to Let's Encrypt on 2026-12-27, so that path runs as `key-change-local --leaf` with the saved Sectigo leaf, valid to 2027-01-27, which proves the check but not a live handshake under that CA); needs an image built with `TRUST_STORE_DIR=/<vol>/c64https-t`. `--clock as-is|correct|<timestamp>` sets the Ultimate's clock for the run (date cases) and restores it at exit with a read-back (a clock that does not hold to the end makes the run INCONCLUSIVE: exit 78 if no check failed, else 1). `--unpinned y\|n` answers `CONTINUE UNPINNED? Y/N` after a first-use CHAIN FAIL (default n). Every run records the clock and the client's clock flag |
| `rig_clock_probe.py` | reads and sets the Ultimate's clock over UCI DOS GET_TIME/SET_TIME from the C64 side (the REST interface exposes no clock) and watches whether a set value sticks |
| `bench_ecdsa_u64e.py` | ECDSA-P256 verify wall-clock across a clock sweep |

Files with a leading underscore are helper modules, not entry points:
`_device_lock_helper.py`, `_memory_policy.py`, `_device_prep.py`,
`_reu_preflight.py`, `_sni_precondition.py`, `_ecdsa_vectors.py`,
`_analyze_ecdsa_trace.py`, `_trust_storage.py`.
`_sni_precondition.py` is pure logic and carries its own checks:

```sh
python3 tools/uci/_sni_precondition.py --selftest
```

`rig_https_print_body.py` delegates rather than duplicates: it imports
`rig_https_local` and overrides a narrow slice of it (the response body), so
a change to the shared flow lands in both.

## Device prep, and the two failure policies (#197, #187, #212)

Every crypto-path rig calls `_device_prep.prepare_device()` under the
DeviceLock, right after `enable_uci` and **before** `preflight_reu`:
`bench_ecdsa_u64e.py`, `rig_https_local.py`, `rig_https_live.py`,
`rig_https_wiki.py`, `rig_https_bad_finished.py`.

It configures the REU the linked profile needs, sets turbo before the
reset, and prints the device's before- and after-state — also written as
`device_state.json` into that run's own artifact directory, which every
call site passes explicitly (the `$UCI_DEBUG_DIR` fallback would land in
the shared base dir the next run overwrites, and is normally unset because
each rig defaults it in Python).

`rig_https_banner.py` is deliberately NOT on that list, and it is the rig
whose documented failure IS #212's — it boots the PRG through the menu on a
75 s budget while printing "comb boot precompute", with no turbo or REU
write. It is owned by another lane; the exemption lives in
`KNOWN_UNPREPPED` in `tools/test_device_prep.py`, which fails if the rig is
fixed and the entry is left behind, and the rig list itself is discovered
rather than hardcoded, so a sixth rig **written to the same shape** cannot
slip past. The rule is a text match (`client.run_prg(` plus a mention of
the comb profile): over-selection fails loudly, under-selection is silent —
a rig naming its client something else, or never saying "comb", is simply
not selected. Add exemptions rather than weakening the rule. Device config is runtime-only, so a
REU left Disabled is the factory *default*, not another lane's mess — a
run configures what it needs rather than refusing.

The two probes fail in **opposite** directions, deliberately:

| probe unreadable | what happens | why |
| --- | --- | --- |
| REU | write the configuration anyway | the write is the safe action; a wasted PUT costs nothing |
| turbo | abort the run (after one retry) | the *write* is the hazard (`$88`), and skipping it runs the rig at an unknown clock |

The REU *write* can fail for the same reason the read did — the harness's
`set_reu` may PUT a third item, `Cartridge: "REU"`, which a C64 Ultimate
rejects with HTTP 400 — so it is wrapped: exit 4 with the writemem-wedge
ladder, never a traceback.

`preflight_reu` stays where it is, as the backstop behind the prep, and
still writes nothing itself.

Overrides: `C64_SKIP_DEVICE_PREP=1` — **the blunter and more dangerous
hatch**: no turbo write at all, so the run inherits whatever clock the
previous lane left, which is the outcome the turbo policy exists to refuse
(the preflight still fails closed, but it says nothing about the clock);
`C64_FORCE_TURBO_WRITE=1` (write turbo blind, accepting `$88`). Both, and
`C64_SKIP_REU_PREFLIGHT`, share one env parser, so `=false` leaves the guard
ON.
Policy and tests: `tools/uci/_device_prep.py`, `tools/test_device_prep.py`
(faked client, no hardware).

## `/Temp` hygiene and device storage

There is no private `/Temp` GC here any more (`_temp_gc.py` is retired).
c64-test-harness sweeps the firmware's leaked `/Temp` attachments (the
writemem exhaustion wedge, GideonZ/1541ultimate#686) for any
`Ultimate64Client` on a leak-prone device while this process holds the
DeviceLock, so a rig only has to build its client the default way (no
`write_mem_query_threshold`, no `temp_hygiene=False`) inside the lock.

Files on the device's volumes go through the harness's `storage_*` API,
never a private FTP session. The two trust rigs keep TRUSTED-HOSTS.A / TRUSTED-HOSTS.B in
`/<volume>/c64https-test` (the image's `TRUST_STORE_DIR`) via
`_trust_storage.py`: the volume must be in `storage_writable_volumes()`,
and an explicit `TRUST_STORE_DIR` must match the image. A device with no
such volume — a C64U with no medium lists only `Flash` and `Temp` — a
directory holding anything but TRUSTED-HOSTS.A/B (listed, or TRUSTED-HOSTS.P probed by
name, since listings omit hidden names), or one that cannot be removed
because of hidden entries (`.DS_Store`, `._*`; setup proves it removable)
is COULD NOT RUN, exit 2, before anything on it is touched. Any other
storage error (lock, FTP) is exit 1. The directory is removed at the end.
Leftovers met at phase 14 or at cleanup were written during the run (setup
proved the directory empty; the lock excludes other writers), so they are
a failure, exit 1, reported and never forced; so is any cleanup failure. Tests: `tools/test_trust_rig_storage.py` (faked storage that
refuses without the fake lock, no hardware).

## Listener and socket lifecycle (#246, #234)

`_rig_lifecycle.py`, pinned by `tools/test_rig_lifecycle.py` (no hardware):

- A local-listener rig binds its port and starts the listener
  (`start_listener`) only once the DeviceLock is held, right before
  `run_prg`: `ACCEPT_TIMEOUT` measures the C64, not the queue, and a queued
  rig holds no port another lane's rig needs.
- A rig that triggers a fetch sets `fetch_in_flight` at the SYS / 'G' and
  clears it when the fetch has returned. If it is still set in `finally`,
  `guard_socket_teardown` runs **before** `disable_uci` and
  `lock.release()`: a bounded wait (`C64_TEARDOWN_WAIT`, default 120 s) for
  `net_tcp_state` CLOSED (read only once `$A000` reads RAM) or the
  `CONNECTION CLOSED` marker, then a loud power-cycle warning if neither
  came. It never raises, and a Ctrl-C during it ends the wait, not the
  release.

## Loading the PRG (#199)

No rig calls `client.run_prg` any more: `_prg_load.load_verified_and_run`
does `load_prg` (the same firmware runner, minus the run), reads
$0801-$9FFF back and compares it to the file (the `$A000+` tail is zero fill
that reads as BASIC ROM until boot banks it out, so it is checked for
all-zeros in the file instead), reloads once on a mismatch, and only then
types `SYS<entry>` from the image's own stub. A second mismatch exits 4 with
the first differing address and starts nothing. Pinned by
`tools/test_prg_load.py` (no hardware).

## Running them

```sh
U64_HOST=10.43.23.81 python3 tools/uci/boot_check.py
U64_HOST=10.43.23.81 python3 tools/uci/rig_https_local.py
```

The three rigs that talk to a **local** TLS listener — `rig_https_local.py`,
its two wrappers, and `rig_https_bad_finished.py` — need a PRG built with an
SNI override (issue #141):

```sh
make clean && make BACKEND=uci USE_NISTCURVES_ONCHIP=1 HTTPS_SNI=www.foo.invalid
```

The C64 dials the dev host's dotted-quad IP, because the firmware needs an
address; but `src/x509_name.s` (v0.4.2+) checks the certificate's SAN
dNSName entries against `tls_hostname`, and an IP literal matches no
dNSName, so the client correctly rejects the handshake at Certificate
(`tls_state=$FF`, `tls_last_state=$04`). `HTTPS_SNI=` presents the cert's
name while leaving the connect host alone. The `make clean` is load-bearing:
`HTTPS_SNI=` adds `-D HTTPS_SNI_OVERRIDE=1`, which make cannot see, so a
stale `http.o` yields a *mixed link* that embeds the name but never runs the
override — a build that fails identically to no SNI at all. Each of those
rigs checks both halves offline, before `DeviceLock`, so a wrong PRG costs
no device time.

`U64_HOST` selects the device (default `192.168.1.81`). Everything goes
through the `c64-test-harness` package's `DeviceLock` plus
`enable_uci`/`disable_uci` — never drive the device's REST API directly
and never `pkill` a run you did not start, because the device is shared
across the `c64-*` repos and the lock queue is the only thing keeping
concurrent sessions from clobbering each other.

### Queueing for the device — `C64_DEVICE_LOCK_TIMEOUT`

Every script here, plus `tests/rig_ip65_rrnet_hw.py`, takes the lock through
`acquire_device_lock()` in `_device_lock_helper.py` (or passes
`lock_timeout_s()` where the harness takes the lock for you), which owns
the one acquire budget: **`C64_DEVICE_LOCK_TIMEOUT` seconds, default
1800 (30 min)**. Nothing keeps its own any more, and
`tools/test_device_lock_timeout.py` fails if anything grows one back —
including a literal `lock_timeout=` passed to `UnifiedManager`, which is
how the thirteenth budget hid from the first version of that guard.

```sh
C64_DEVICE_LOCK_TIMEOUT=7200 python3 tools/uci/rig_https_live.py   # queue for 2 h
```

That budget is **not** the longest run you may queue behind. The
harness's `acquire` is queue aware: while the holder's PID is alive and
its lockfile mtime is fresh, the deadline is re-armed on every poll, so a
waiter sits behind one long healthy holder indefinitely. The budget
bounds the waits it refuses to extend — a dead or wedged holder, and a
**handoff chain**: after the **fourth** change of holder identity the
harness stops extending for the rest of that acquire, and then the
budget is everything. Four, not three: `_MAX_HOLDER_HANDOFFS` is 3 but
extension survives `handoffs <= 3`, so the harness's docstring is one
out and its WARNING text is right. Several lanes cycling one U64E would
hit that within seconds, which is why 120 s could fail against a device
that was merely busy — the mechanism is lab-measured; no timeout from a
real run here has been captured.

A malformed value (`30m`, `2 min`, `0`) is a hard error before the device
is touched, not a silent fall back to the default: the override exists so
a lane can say "I know I am behind an 80-minute run", and a typo that
quietly reinstated 1800 s would fail it later against a budget nobody
asked for. `C64_DEVICE_LOCK_TIMEOUT=` (empty) falls back, with a notice.

While waiting, a line goes to **stderr** every 30 s naming the elapsed
wait, the budget, the holder PID, the **lockfile age** (flagged `STALE,
holder may be wedged` past the 60 s progress window) and the queue depth
— a silent half-hour block is indistinguishable from a hang, and the age
is the field that tells a healthy long run from a wedged one without
waiting out the whole budget for the final diagnostic. Nothing is added
to stdout, which stays parseable.

Other environment variables read by scripts here: `TURBO_MHZ`,
`TURBO_SETTLE`, `HTTPS_PORT`, `BOOT_TIMEOUT`, `ACCEPT_TIMEOUT`,
`SENTINEL_POLL_TIMEOUT`, `C64_INIT_WAIT`, `DEBUG_CAPTURE`,
`UCI_DEBUG_DIR`, `KEEP_DEBUG_ON_PASS`, `EXTERNAL_LISTENER`,
`EXTERNAL_HOST`, `EXTERNAL_PORT`, `FINISHED_MODE`, `BACKEND`,
`ECDSA_MHZ_LIST`, `ECDSA_REPEATS`, `ECDSA_POLL_S`, `ECDSA_DEBUG_CAPTURE`,
`ECDSA_DEBUG_DIR`, `C64_DEVICE_LOCK_TIMEOUT` (above). See each script's docstring for which ones it honors
and what the defaults are; `CLAUDE.md`'s "UCI test scripts" section has
the prose.

Each prints `PASS` or `FAIL` and exits non-zero on failure.

## Why not pytest

These scripts cannot be pytest tests without inventing a hardware
fixture, and a hardware fixture that quietly skips is worse than no
fixture at all: it turns "nobody has a U64E plugged in" into a
green-looking run with a skip nobody reads.

Until they were renamed they were called `tools/uci/test_*.py`, which is
exactly pytest's discovery convention — so pytest would walk this
directory, find no `def test_` functions, collect zero, and say nothing
about it. That is the same defect issue #109 fixed in `tests/`; PR #111
closed the default-invocation path here with `norecursedirs` but left the
names, because the rename's blast radius through `CLAUDE.md` needed its
own change. This is that change.

`tools/test_pytest_boundary.py` now fails if a `test_*.py` file reappears
in either rig directory, and also if `pytest.ini`'s `norecursedirs` stops
listing one of them. The rename is what holds from an arbitrary working
directory (`testpaths` only applies at the rootdir); `norecursedirs` is
what keeps a root-level run out of here entirely. Both halves are pinned.
