# c64-https v0.8.0 — faster certificate crypto

**For demonstration and educational purposes only. It is not cryptographically secure.**

Built from the commit tagged `v0.8.0`. Submodule pins: `libs/nistcurves`
v0.18.0 (v0.17.0 in v0.7.1); unchanged are `libs/sha2` v0.2.0, `libs/x25519`
v0.16.0, `libs/mlkem` v0.6.0 and ip65 `25a9c5a` (untagged).

This release covers these PRs since v0.7.1: #353, #354, #356, #357 and #359.
The UCI images verify signatures much faster, and their network and trust-store
error paths are stricter. **All three native images changed bytes since v0.7.1**, and each UCI
image needs the verifier file of this release. `ip65-onchip` changed only
through the `libs/nistcurves` pin (#356). The M3 demo is rebuilt too (see
[M3 demo](#m3-demo)); #359 changes only that variant.

---

## Speed

The newer `libs/nistcurves` makes the ECDSA verify much faster. Measured on an
Ultimate 64 Elite (firmware 3.15a, a development build `b0aef6add`, core 1.51),
2026-12-28, means in seconds. "Before" is e4419fb, the last commit on the
v0.17.0 pin; "after" is e29adbf, on #356's branch. Neither is a release image,
and #357 changed the `uci-comb` image afterwards.

| measurement | n | `uci-onchip` before → after | `uci-comb` before → after |
|---|---|---|---|
| P-256 verify, 48 MHz | 3 | 27.60 → 11.63 | 15.50 → 10.87 |
| P-256 verify, 16 MHz | 3 | 81.52 → 34.07 | 45.46 → 31.76 |
| handshake + GET, local listener, 48 MHz | 3 | 49.30 → 34.37 | 38.83 → 33.67 |
| P-384 chain check, en.wikipedia.org, 48 MHz | 2 before, 3 after | 97.74 → 47.24 | 92.55 → 42.09 |
| boot precompute, 48 MHz | 2 | none | 42.22 → 33.52 |

The verify and boot rows use the release build arguments. The handshake rows use a test build
with a server-name override, and the chain check rows a build with a test
trust-store folder.

- Against en.wikipedia.org itself, in the chain check runs (n=4 each), handshake
  + GET went from 50.5-52.4 s to 35.3-35.7 s on `uci-onchip`, and from
  39.6-39.9 s to 34.4-35.3 s on `uci-comb`. Left out of the comb "before" figure
  is one run of 120.49 s; it came after a first fetch in the same boot that ended
  in `TCP CONNECT FAILED`. The cause of neither was found.
- From starting `uci-comb` to the menu: 44.2 s before, 35.3 s after (n=2). The
  boot screen now says `34S AT 48MHZ`.
- At 1 MHz, a `uci-onchip` test build took 1,603.3 s for handshake + GET against
  the local listener (n=1). There is no comparable "before" figure.

### What `uci-comb` still buys

At 48 MHz it is now only a little quicker than `uci-onchip`: verify 10.9 s
against 11.6 s, local handshake + GET 33.7 s against 34.4 s, chain check 42.1 s
against 47.2 s. It costs an REU (bank 2) and the 33.5 s table build at every
boot. **If in doubt, take `uci-onchip`.**

---

## What you may notice

### The trust store (UCI images)

- **A store with one of its two files missing is now refused** (#354). Before,
  the client used the file that was left, which could be the older one: the
  firmware answers `FILE DOESN'T EXIST` for a disk error too (from reading its
  source; not reproduced). Now the missing file is named
  (`TRUSTED-HOSTS.B UNREADABLE`, or `.A`), then `TRUST FAIL 04` and
  `CONTINUE UNPINNED? Y/N`. The one exception is the store a first save leaves:
  `TRUSTED-HOSTS.A` alone, never saved a second time.
- **This also applies if you removed a file, or copied only one.** Keep both, or
  delete both to start an empty store. If the named file is lost and the other
  is good, an empty (0 byte) file in its place keeps the other file's hosts,
  which can be older than what the lost file held.
- Two smaller changes (#354). `TRUSTED-HOSTS.A` changing to another valid
  version between the two reads of one load is now `TRUST FAIL 0B` too. A file of 4 bytes or fewer is now always
  treated as an interrupted save, so a good second file is still used.

### Network errors (UCI images, #353)

- A command the Ultimate rejects is now aborted properly. Before, the next
  command could be read as the rest of the rejected one, and a socket could stay
  open.
- A connect that fails after the socket was opened closes it (but see Known
  limits). A rejected close is now returned to the caller as a failure, but the
  client prints nothing for it.
- A send the Ultimate answers with nothing written, or more than was asked, now
  fails instead of reporting success or writing other memory to the socket.

None of these error paths has been provoked on a device; they are tested against
a model of the interface.

### If you build it yourself

- After a failed link of the verifier file, the next `make` with a changed
  `TRUST_STORE_DIR` or target host no longer stops in its own cleanup (#357).
- `libs/nistcurves` must be v0.18.x: run
  `git submodule update --init --recursive` (#356).

---

## Upgrade notes

- **Replace the verifier file.** Copy `VERIFIERS-ONCHIP-0.8.0.BIN` (for
  `uci-onchip`) or `VERIFIERS-COMB-0.8.0.BIN` (for `uci-comb`) to
  `/USB1/C64-HTTPS/`. Each release needs its own verifier file: the image holds
  the hashes of its file, and the layout of both files changed in this
  release. Do not rename an older file (not tried on a device; the image refuses
  a part whose hash does not match). The image opens the exact name; without it a first use prints `CA NOT VERIFIED 60` and asks
  `TRUST THIS KEY? Y/N`.
- **The trust store files carry over** and stay where they are. The default
  folder and the file format (version 1) are unchanged since v0.7.1: the only
  changes to `src/trust_store.inc` are comments. The exception is the
  one-file case above. Upgrading from v0.6.x still needs the move described in
  the v0.7.0 notes.

---

## Assets

The hashes of every asset are in the release's `SHA256SUMS`. They are not printed
here: the two UCI images and their verifier files embed a build date taken from
the tagged commit, so their bytes are fixed only by the tag. The one hash given
here is the M3 demo PRG's, below.

| image | for |
|---|---|
| `c64-https-ip65-onchip` | stock C64 + RR-Net, no REU, no turbo |
| `c64-https-uci-onchip` | U64E / C64 Ultimate, turbo, no REU |
| `c64-https-uci-comb` | U64E / C64 Ultimate, turbo + REU |
| `c64-https-uci-m3-demo` | Ultimate 64 family or C64 Ultimate, with firmware that has the M3 (ESP32 TLS) commands |

The two UCI images also need their verifier file, `VERIFIERS-ONCHIP-0.8.0.BIN`
or `VERIFIERS-COMB-0.8.0.BIN`, attached beside them.

### M3 demo

The M3 demo is rebuilt for v0.8.0. v0.7.0 and v0.7.1 carried the v0.6.1 files
forward; do not expect the same bytes. The demo's own README says what it needs.
No official firmware release has the TLS commands. There is no public prebuilt
firmware with them for the C64 Ultimate or the Elite II, and this image was not
tested on the older public prerelease, `tls-preview-f3df8261`.

Changes since the v0.6.1 files:

- A response shows only its own body, and a failed `I` now stays failed (the two
  #348 fixes listed in the v0.7.1 notes).
- When the Ultimate's command interface rejects a command, the client now aborts
  it and clears the error before it sends anything else. Before, the next command
  could be added to the rejected bytes (#359).
- At start-up it closes 32 connection handles instead of 16 (#359).
- After a fetch, a close that gets no reply, or a reply that does not say the
  connection is closed, is sent once more. If that fails too, the client keeps
  the handle; the next `G` tries the close again, and only if it still cannot
  close it says to press `I` (#359).
- A refused release of a failed connect is now sent again, as an unanswered one
  already was (#359).
- At start-up, a rejected or unanswered close is tried once more; if the second
  try is rejected, network init now reports a failure (#359).
- A command that was rejected or got no reply no longer shows the status line of
  the command before it (#359).

**Measured** (2026-12-29) on a C64 Ultimate with a work-in-progress firmware
build from the branch of GideonZ/1541ultimate#1095, RAM-loaded for the test, at
48 MHz with the REU disabled. The run used the PRG whose SHA-256 is given below.
Times are from `G` to `CONNECTION CLOSED`; the screen was read once a second, so
they are good to about 1 s.

- Loaded from the disk, three runs each: the en.wikipedia.org C64 article,
  772,969 B equal to Content-Length, in 15, 15 and 15 s; github.com
  `/robots.txt`, 30,190 B, in 4, 5 and 3 s; a wrong server name refused (`94`).
- With the same PRG written into memory instead: a server without TLS 1.3
  refused (`14`), three runs.
- At 64 MHz, one run of the first three: all as expected, the article in 14 s.

**Not exercised on hardware:** the recovery from a rejected command and from an
aborted close, and a close answered with an unexpected status (tested against a
software model only); what a device without the TLS commands, without a Command
Interface or without a usable TLS module shows; any Ultimate 64, U64 Elite or
Elite II; the older prerelease firmware; a page fetch at any other clock. At
1 MHz the image was only loaded and started up to its menu.

The demo PRG holds no build date or commit, so its bytes do not depend on the
tag: its SHA-256 is
`984f6cbf1061688a6c4b3868f0d14a4434fb5d7ee44bb26be11442765b0a1fbd` (6,520 B).
The demo's README names the commit it was built from.

---

## Validation

This file is part of the tagged tree, and the tag commit's date is an input to
the two UCI images and their verifier files, so no result that needs the release
bytes can be written into it. The validation of the release images is recorded
in the published release notes for v0.8.0 on GitHub. Nothing in this file claims
a hardware result for the three v0.8.0 native images; the M3 demo's run is under
[M3 demo](#m3-demo).

### Release images

**TO FILL AT RELEASE** (in the published release notes): the SHA-256 of the three
PRGs, the three `.d64` disks, both verifier files and the M3 demo's `.d64`; the
ring build date; the result of `make package`, `make package-verify` and
`make package-m3-demo` (which `make package` does not run) on the tagged commit.

### Release-day runs

**TO FILL AT RELEASE** (in the published release notes): the emulator suites on
the tagged commit, the hardware runs of the release images or of test builds of
the tagged commit (say which), and an `ip65-onchip` end-to-end run in VICE.

### Hardware runs made while the changes were reviewed

These ran each PR's **own branch**, not the release images, on an Ultimate 64
Elite, at 48 MHz unless stated. Most rig images differed from a release build (a
test trust-store folder, a test server name or port). Firmware: #354, #356 and
#357 ran on the development build 3.15a `b0aef6add`, core 1.51; #353 did not
record a version.

| PR | what ran |
|---|---|
| #353 | boot, local listener, forged server Finished, github.com and en.wikipedia.org on both UCI products, browserleaks.com on comb: the success paths only |
| #354 | the trust store rig on four UCI builds, a reset during a save at 1 MHz (onchip passed; on comb it did not complete), the trust policy rig on both UCI products. github.com `/` came back truncated, as it did on the onchip build of the base commit |
| #356 | boot and local listener on both (the first comb boot check failed and passed on rerun; the device's REU being off and its clock at 1 MHz is the inferred cause); forged Finished, github.com `/robots.txt` and the Wikipedia article on onchip only; browserleaks.com on comb; the P-384 chain check of Wikipedia with a following handshake in the same boot; a damaged verifier file (onchip); trust store (onchip also with a reset during a save, at 1 MHz) and trust policy on both; the timings above. The chain check of github.com exited 1 on both products: the rig expected the old CA, but the site had moved to a leaf under a P-384 anchor and served a second key on the next fetch. The product gave `CHAIN OK` and refused the changed key, as designed. The rig was fixed (430c5be) and passed when run again, on onchip only; in that run, handshake + GET to github.com `/` took 113 s (39 s in an earlier run the same day), not explained |
| #357 | the comb image: local listener, boot, browserleaks.com, the Wikipedia article, chain checks (with the fixed rig, github.com passed twice), trust store and trust policy; a boot check of a 33-character-folder build |

#359's hardware run was on a C64 Ultimate; it is described under
[M3 demo](#m3-demo).

---

## Known limits

- **Not re-measured at this library version with the native images:** 64 MHz,
  the C64 Ultimate, the REU profile and `ip65-onchip`. Older figures for them in
  the README are from older pins.
- A connect whose push wait times out after the firmware went on to open the
  socket still leaks that socket.
- M3 demo: during `I`, a close answered with status `86` is accepted, so `I` can
  report `NETWORK OK` with the session still open; a second `I` frees it (#359).
- The trust store takes a `FILE DOESN'T EXIST` answer at open as a missing slot.
  Two cases still look like a normal store: `TRUSTED-HOSTS.B` at generation 2
  failing to open beside `.A` at generation 1 (the older slot is used), and both
  files failing to open (an empty store, so every host is a first use). The
  16-bit generation counter wraps after 65,536 saves, after which the first
  exception applies again.
- A full-length read that returns wrong data can still bring back the older slot.
- `HTTPS_BODY_TO_REU=1` with `TRUST_STORE=1 PQ_HYBRID=1` does not assemble (a
  branch range error in `src/boot.s`).
- On the native images a body cut short still prints its partial bytes, with no
  warning.
- A hybrid ServerHello sent as one record cannot be read (unchanged from v0.7.0).
- The certificate key extractor bounds only where a match starts: the BIT STRING
  length and the 64 key bytes are read without a check against the end of the
  certificate.
- The v0.7.0 limits stand: no revocation, no path to a root, the request is sent
  before the chain check, the handshake validates no chain, `ip65-onchip` has no
  server-name or chain check, YE3 is untested against a real certificate, and
  the entropy source is weak.
