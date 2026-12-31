# c64-https v0.8.0 — faster certificate crypto

**For demonstration and educational purposes only. It is not cryptographically secure.**

*Updated after the release with release-day results (2026-12-30), and later with
a run of the M3 demo on an Ultimate 64 Elite made on 2026-12-31 (see
[M3 demo](#m3-demo)). The tagged tree holds the earlier text. The
[published release](https://github.com/JC-000/c64-https/releases/tag/v0.8.0)
has the full release-day record.*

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
  the v0.7.0 notes. Reading a v0.7.1 store was tried on release day with one
  host in a one-file store, on `uci-onchip` only.

---

## Assets

The two UCI images and their verifier files embed a build date taken from the
tagged commit (2026-12-30). The release's `SHA256SUMS` covers every other
asset.

| image | for | PRG sha256 |
|---|---|---|
| `c64-https-ip65-onchip` | stock C64 + RR-Net, no REU, no turbo | `53ed961d2ebe69c4de498389ea19101346cdbe4ac233594b7db72ba9414783fd` |
| `c64-https-uci-onchip` | U64E / C64 Ultimate, turbo, no REU | `d8108aff026a574a29aba677d2ff2013653803f087a4bf0f884f209d82a7b2fb` |
| `c64-https-uci-comb` | U64E / C64 Ultimate, turbo + REU | `cf020e62d675bb7f1d769aa8b896552f6a3ee1b9fd7d0f56228db4e4225e9e4c` |
| `c64-https-uci-m3-demo` | Ultimate 64 family or C64 Ultimate, with firmware that has the M3 (ESP32 TLS) commands | `984f6cbf1061688a6c4b3868f0d14a4434fb5d7ee44bb26be11442765b0a1fbd` |

| file | sha256 |
|---|---|
| `c64-https-ip65-onchip.d64` | `65b4cf7d7566d3872932c09269ea0336e3123f3b8d0e0bcf9e3bdd7f45e24c17` |
| `c64-https-uci-onchip.d64` | `86df19f8e92d1aa4f0be9fa36b4532eef2cc00e400214f7d3ac2ffa4d3dc5a25` |
| `c64-https-uci-comb.d64` | `e357735685e52f4dc0ae0709ab93b6dd1b9a6a2e58e1782b4d56631adf959702` |
| `c64-https-uci-m3-demo.d64` | `960023c2d666031b26ee71a74685853b2017fb35d83f987d29c511a2d3d50faf` |
| `VERIFIERS-ONCHIP-0.8.0.BIN` | `3836bd326c8c5261657832405a17a5bd8dd12cf461f02bf15bb87f636b0f3649` |
| `VERIFIERS-COMB-0.8.0.BIN` | `0549d9ed3ce3d4781c90038249c1a679b043f5227592239a0721b07b7ea698ad` |
| `c64-https-listener.py` | `ebdffb4f4bdcb7e4474ebbcae233de531b0cca2a28894c85b550691ab0182aca` |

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

**Measured** on release day (2026-12-30) on a C64 Ultimate running a preview
firmware build based on the head of GideonZ/1541ultimate#1095 (68d012a1b), from
flash, with the REU disabled. The demo ran as released. Times are from `G` to
`CONNECTION CLOSED`, good to about 1 s.

| M3 demo, loaded from disk | 48 MHz (n=3) | 64 MHz (n=1) | 1 MHz (n=1) |
|---|---|---|---|
| en.wikipedia.org C64 article, 772,969 B | 15 s | 14 s | 245 s |
| github.com `/robots.txt`, 30,190 B | 3-4 s | 3 s | 14 s |
| wrong server name | refused (`94`) | refused (`94`) | refused (`94`) |

A server without TLS 1.3 was refused (`14`) in three runs at 48 MHz, with the
same PRG written into memory instead of loaded from disk.

**Not exercised on hardware on release day:** the recovery from a rejected command and from an
aborted close, and a close answered with an unexpected status (tested against a
software model only); what a device without the TLS commands, without a Command
Interface or without a usable TLS module shows; any Ultimate 64, U64 Elite or
Elite II (a U64 Elite was run afterwards, below); the older prerelease firmware.

The README attached to the release was written before the release-day runs:
where it says no page was fetched at 1 MHz, the table above is current.

**Added after the release: an Ultimate 64 Elite, 2026-12-31.** The same PRG
(`984f6cbf…a1fbd`) on an Ultimate 64 Elite running a preview firmware build
based on the head of GideonZ/1541ultimate#997 (2ec4680a8), from flash, with the
REU disabled. It was loaded from disk and fetched both pages completely (HTTP
200, bytes received equal to Content-Length). Times are from `G` to
`CONNECTION CLOSED`, good to about 1 s.

| M3 demo, loaded from disk | 48 MHz (n=3) | 24 MHz (n=1) | 1 MHz (n=1) |
|---|---|---|---|
| en.wikipedia.org C64 article, 773,067 B | 14 s | 19 s | 246 s |
| github.com `/robots.txt`, 30,190 B | 4 s | 4 s | 15 s |
| wrong server name | refused (`94`) | refused (`94`) | refused (`94`) |

With the same PRG written into memory, a server without TLS 1.3 was refused
(`14`) in 3 of 3 runs at 48 MHz. The article had changed since the run above,
so its size differs.

Still not covered: 64 MHz on the U64 Elite; the original Ultimate 64 and the
Elite II; other refusal codes; recovery from rejected or unanswered interface
commands; the cases of WiFi off and of no Command Interface; which network
interface carried the traffic (not checked); and the public prerelease
`tls-preview-f3df8261` (an older protocol; still not exercised with the rebuilt
demo). The README attached to the release does not include this run.

The demo PRG holds no build date or commit, so its bytes do not depend on the
tag: its SHA-256 is
`984f6cbf1061688a6c4b3868f0d14a4434fb5d7ee44bb26be11442765b0a1fbd` (6,520 B).
The demo's README names the commit it was built from.

---

## Validation

A summary of the release-day runs (2026-12-30), on commit `6d76f75` or images
built from it unless a v0.7.1 test build is named. The full tables, suite
counts and the list of what was not validated are in the
[published release notes](https://github.com/JC-000/c64-https/releases/tag/v0.8.0).

- **Build:** `make package` and `make package-verify` with
  `VERIFIERS_VERSION=0.8.0` gave `RELEASE ARTIFACTS VERIFIED`, 22 of 22 checks.
  The ring build date in both UCI images is `20261230`. A separate fresh clone
  reproduced the three PRGs, three `.d64` disks, both verifier files and the
  listener byte for byte. `make package-m3-demo` completed.
- **Ultimate 64 Elite** (firmware 3.15a, a development build `b0aef6add`, core
  1.51): the two UCI release PRGs were only booted to the menu. Test builds ran
  HTTPS to four public sites with `CHAIN OK` on both UCI products, the trust
  store and trust policy tests, and a local listener with a forged-Finished
  rejection.
- **C64 Ultimate** (preview firmware as under [M3 demo](#m3-demo)): the UCI
  release PRGs were booted, timed for the P-256 verify (64 MHz, median of 3:
  `uci-onchip` 8.69 s, `uci-comb` 8.07 s) and used to fetch github.com `/`
  through a test harness, not the menu. The trust store and the certificate
  chain check were not run on this device.
- **`ip65-onchip`:** not run on hardware. In VICE at 1 MHz over emulated
  RR-Net, one fetch took 25.9 min (1,552.7 s; 38.9 min at v0.7.1, one run
  each), with an image that differs from the release PRG in the port number
  only. The release's `MANIFEST.txt` says "~36 min per handshake"; that figure
  is from an older library version.
- **Emulated suites** (own builds, not the release PRGs): bare `pytest` 625
  passed; `run_all_tests.py` (bare `make`, REU profile) 800/800 (`BACKEND=uci`)
  and 812/812 (ip65), with some suites skipped; the P-384 driver suite ran
  without its long real-verify cases.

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

#359's hardware run (2026-12-29) was on a C64 Ultimate with a work-in-progress
firmware build from the branch of GideonZ/1541ultimate#1095, RAM-loaded: the
same three disk fetches (48 MHz three runs, 64 MHz one) and the refusal of a
server without TLS 1.3, with the same PRG as the release. The release-day run
is under [M3 demo](#m3-demo).

---

## Known limits

- **The github.com front page can arrive cut short** (`https://github.com/`,
  about 533 KB, chunked), on both devices. On the C64 Ultimate at 64 MHz it
  ended early in 15 of 27 fetches across both UCI products. On a U64E at 48 MHz,
  `uci-onchip` test builds without the trust store fetched it in alternation:
  v0.7.1 was cut in 5 of 12, v0.8.0 in 8 of 12; with this few runs no difference
  between the versions is shown, and the truncation is not new in v0.8.0. In the
  U64E menu runs, where the size was measured, the body stopped at about
  465 KB. The menu gives no sign of it. **The cause has not been established**;
  no packet capture was made.
- **Not measured on hardware at this library version:** the REU profile and
  `ip65-onchip`. On the C64 Ultimate the trust store and chain check were not
  run, and the native images were run at 64 MHz only.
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
