# c64-https v0.7.1 — hardening

**For demonstration and educational purposes only. It is not cryptographically secure.**

Built from the commit tagged `v0.7.1`. Submodule pins are unchanged from v0.7.0:
`libs/nistcurves` v0.17.0, `libs/sha2` v0.2.0, `libs/x25519` v0.16.0,
`libs/mlkem` v0.6.0, ip65 `25a9c5a` (untagged).

This release covers the merged PRs since v0.7.0: #340-#351. It adds no feature.
The client refuses more malformed server messages, the trust store no longer
takes a short read for a torn save, the comb image checks its cold code before
using it, and the build no longer runs anything written in a target string.
**All three native images changed bytes since v0.7.0**, and each UCI image
needs the new verifier file.

---

## What you may notice

### New refusals on the C64

All end in `TLS HANDSHAKE FAILED`.

- **A Certificate message with an empty `certificate_list`, or with lengths that
  do not agree** (#343). This is the in-place handler: always used by
  `ip65-onchip`, and by the UCI images when the whole message sits in one
  record. Before, an empty list followed by leftover bytes shaped like a
  certificate was accepted and its key was used.
- **`ip65-onchip` (and any build without `PQ_HYBRID=1`): a ServerHello that is
  not the one shape this ClientHello allows** (#344): 90 bytes, empty session
  id, `supported_versions` and an x25519 `key_share` in either order, alone in
  one record. A crafted ServerHello could previously hang the machine there. A
  legal ServerHello split across records is refused; the old parser did not
  check the record's length and only ever took one record.
- **A CertificateVerify signature that is not strict DER** (#351). No forgery
  was found behind the lenient parser; the change refuses what DER does not
  allow.

### The trust store (UCI images)

- **A short read is an error, not a torn save** (#347). A read that came back
  short without an error used to be handled like an interrupted save, so the
  other, older slot could be loaded. The client now asks the file's size before
  reading. A slot that cannot be read in full, or is longer than any store file,
  fails closed (`TRUST FAIL nn`, usually `04`, then `CONTINUE UNPINNED? Y/N`),
  except in the one case below.
- **The unreadable file is named** (#350): `TRUSTED-HOSTS.A UNREADABLE` (or
  `.B`).
- **One case recovers by itself** (#350): the other slot is valid, and the named
  one read short of its size but still shows an older header. The fetch goes on
  with the good slot and the next save rewrites the named file. That header
  comes from an incomplete read that no checksum covers. Every other such case
  fails closed. On `/USB1` a disk read error essentially never reaches this,
  because the firmware marks the USB device failed; there it mostly means an
  over-long file.
- The store's file format is unchanged.

### Other things on screen

- **A response shows only its own body** (#348). On `ip65-onchip` the end of an
  earlier, longer body could be printed as part of a later response.
- **A failed `I` (network init) now stays failed** (#348): `G` and `H` print
  `ERROR: NETWORK NOT INITIALIZED` instead of dialling.
- **A P-256 CA check says what it is doing** (#340): the
  `CHECKING CERTIFICATE (UP TO 2 MIN)` line and the busy border now appear for a
  P-256 CA as well as a P-384 one. As before, the screen is blanked at once.

### If you build it yourself

- **Comb builds need `python3` to link** (#345). The link writes the SHA-256 of
  the cold code into the PRG. The two shipped UCI products already needed
  `python3` for their verifier files.
- **Target strings** (#349). `HTTPS_HOST` and `HTTPS_SNI` take
  `A-Z a-z 0-9 . _ -` only; `HTTPS_PATH` takes any printable ASCII and is
  embedded exactly as typed. make no longer expands them: `$$` is two
  characters, and `$(VAR)` in a value stays text. A host with a port, path or
  space is now an error.
- **Two combinations are refused** (#349): `make -e` with any of the three set,
  and `make package` / `package-verify` / `package-m3-demo` with any of the
  three set.

---

## Fixes

- **Comb cold bank** (#345): at boot the image is stashed to the REU only if it
  hashes to the digest the build wrote. Before, after a load that stopped short,
  bytes a server had left in the TCP ring could be taken for the cold code and
  later run. A refused image shows as `COLD BANK FAIL` at the target prompt;
  boot itself says nothing.
- **Unpinned redial** (#348): the retry after `CONTINUE UNPINNED?` starts with a
  clean handshake latch and HTTP status.
- **Tests** (#341, #342, #346): pins for security checks that had none, and the
  P-384 policy and driver suites build with a fixed date so that their verdicts
  do not move with the commit date.

---

## Upgrade notes

- **Replace the verifier file.** Copy `VERIFIERS-ONCHIP-0.7.1.BIN` (for
  `uci-onchip`) or `VERIFIERS-COMB-0.7.1.BIN` (for `uci-comb`) to
  `/USB1/C64-HTTPS/`. The image opens that exact name; without it a first use
  prints `CA NOT VERIFIED 60` and asks `TRUST THIS KEY? Y/N`.
- The trust store files stay where they are. Upgrading from v0.6.x still needs
  the move described in the v0.7.0 notes.

---

## Assets

The hashes of every asset are in the release's `SHA256SUMS`. They are not printed
here: the two UCI images and their verifier files embed a build date taken from
the tagged commit, so their bytes are fixed only by the tag.

| image | for |
|---|---|
| `c64-https-ip65-onchip` | stock C64 + RR-Net, no REU, no turbo |
| `c64-https-uci-onchip` | U64E / C64 Ultimate, turbo, no REU |
| `c64-https-uci-comb` | U64E / C64 Ultimate, turbo + REU (fastest) |
| `c64-https-uci-m3-demo` | U64E with the TLS-socket (ESP32) firmware; unchanged from v0.6.1 |

The two UCI images also need their verifier file, `VERIFIERS-ONCHIP-0.7.1.BIN`
or `VERIFIERS-COMB-0.7.1.BIN`, attached beside them.

### M3 demo

The v0.6.1 M3 demo files are carried forward unchanged, as in v0.7.0. They were
not rebuilt, so they do **not** contain two of the #348 fixes. The M3 client
shares the menu, the network init and the body printing with the native images,
and at v0.6.1:

- the body print does not stop at the body's length, so a short response after a
  longer one can show the end of the earlier one;
- a failed `I` does not clear the initialised flag, so after an earlier
  successful init `G` still dials (a wedged interface halts instead).

Both are by reading the v0.6.1 source; neither was run.

---

## Validation

This file is part of the tagged tree, and the tag commit's date is an input to
the two UCI images and their verifier files, so no result that needs the release
bytes can be written into it. The validation of the release images is recorded
in the published release notes for v0.7.1 on GitHub. Nothing in this file claims
a hardware result for the v0.7.1 images.

### Suites on the merged tree

Run on this release's sources; `run_all_tests.py` builds each backend with bare
`make` (the REU profile), not with the shipped products' arguments.

| suite | result |
|---|---|
| bare `pytest` | 594 passed |
| `run_all_tests.py`, `BACKEND=uci` | 800/800; `net` and `ip65_exports` skipped |
| `run_all_tests.py`, ip65 | 812/812; `hs_sequence` skipped |

### Hardware and emulator runs made while the changes were reviewed

These ran each PR's **own branch image**, not the release images and not the
merged tree, on an Ultimate 64 Elite, at 48 MHz unless stated. Some rig images
differed from a release build: a test trust-store folder where the rig requires
one, `HTTPS_PORT=4433` for the trust policy rig, and an SNI override for the
local-listener runs of #343 and #351. Firmware: the
#347 and #350 runs were on a bench (development) build, 3.15a `b0aef6add`, core
1.51; the #340 runs report 3.15a without naming the build; the #343, #345, #348
and #351 runs did not record a version.

| PR | what ran |
|---|---|
| #340 | chain check against a P-256 CA (both UCI products) and a P-384 CA (onchip) |
| #343 | both UCI products against real servers; the accept path of the in-place handler against a local listener; ip65 end to end in VICE. No new refusal was triggered on hardware |
| #344 | ip65 end to end in VICE; no hardware |
| #345 | comb against two real servers; the refusal of a cut-short load was tested in VICE only |
| #347 | the trust policy rig on both UCI products; the trust store rig on onchip and comb builds without `PQ_HYBRID`. A short read was not reproduced on the device |
| #348 | boot, DHCP and plain HTTP (clock not recorded), menu HTTPS at 48 MHz; ip65 end to end in VICE. A failed re-init and the unpinned redial were not run on hardware |
| #349 | no VICE or hardware run |
| #350 | the trust policy rig and an over-long slot on both UCI products; the trust store rig on onchip and comb builds without `PQ_HYBRID`. A short read was not reproduced |
| #351 | 12 handshakes, 11 with public servers and 1 with a local listener, none refused; ip65 end to end in VICE |

The trust policy rig's live mode has a new build line (it now needs
`PQ_HYBRID=1`). That line was only link-tested and has never run on a device.

---

## Known issues

- `HTTPS_BODY_TO_REU=1` with `TRUST_STORE=1 PQ_HYBRID=1` does not assemble (a
  branch range error in `src/boot.s`).
- The trust store takes a `FILE DOESN'T EXIST` answer at open as a missing slot.
  By reading the firmware source (not reproduced), a disk error during the
  directory walk is answered that way; the older slot, or first use, can then
  result.
- A full-length read that returns wrong data can still bring back the older slot.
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
