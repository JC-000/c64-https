# c64-https v0.7.0 — certificate chain check after the session

**For demonstration and educational purposes only. It is not cryptographically secure.**

Built from the commit tagged `v0.7.0`. Submodule pins (`tools/check_upstream_pins.py`):
- `libs/nistcurves` v0.17.0 (was v0.15.0);
- `libs/sha2` v0.2.0 (new: c64-sha2, SHA-256 only);
- `libs/x25519` v0.16.0 (unchanged);
- `libs/mlkem` v0.6.0 (unchanged);
- ip65 `25a9c5a` (untagged, unchanged).

This release covers the merged PRs since v0.6.1: #324-#338. The main change: **both UCI images now check, after the connection is closed, who signed the server's certificate**, with P-384 and P-256 verifiers and four built-in CA keys. The check needs a separate verifier file that you copy to the USB drive (below). **All three native images changed bytes since v0.6.1**, so none of them is byte-identical to the v0.6.1 images.

---

## Assets

Hashes are filled in after the merge, from the tagged build (see Validation).

| image | for | PRG sha256 |
|---|---|---|
| `c64-https-ip65-onchip` | stock C64 + RR-Net, no REU, no turbo | TBD after merge |
| `c64-https-uci-onchip` | U64E / C64 Ultimate, turbo, no REU | TBD after merge |
| `c64-https-uci-comb` | U64E / C64 Ultimate, turbo + REU (fastest) | TBD after merge |
| `c64-https-uci-m3-demo` | U64E with the TLS-socket (ESP32) firmware | unchanged from v0.6.1: `f5c1e287bdf21d5bfa40d1240928be3e7fab2e7bbe130fdddf846c1789a31e2a` (see M3 demo) |

| file | sha256 |
|---|---|
| the three `.d64` disks | TBD after merge |
| `c64-https-uci-m3-demo.d64` | unchanged from v0.6.1: `2a8c11fb136472d559a8b461839aea617d9f6f324b3c813cf14ab3284dc96b22` |
| `VERIFIERS-ONCHIP-0.7.0.BIN` (for `uci-onchip`) | TBD after merge |
| `VERIFIERS-COMB-0.7.0.BIN` (for `uci-comb`) | TBD after merge |

Each image ships as a `.prg` and as a bootable `.d64`. The two UCI images also need their **verifier file**, attached beside them (not inside the `.d64`). Also attached: `MANIFEST.txt`, `build-info.txt`, `c64-https-listener.py`, the M3 demo's `c64-https-uci-m3-demo-README.txt` and `c64-https-uci-m3-demo-SHA256SUMS` (v0.6.1's files, unchanged), and a top-level `SHA256SUMS` over every other asset. The M3 checksum file names its README `README.txt`; rename the asset before `shasum -c` on it.

The 1541 filenames (`ip65-noreu`, `uci-noreu`, `uci-comb`) and the PRG sizes (47,105 B, 47,105 B, 51,201 B) are the same as v0.6.0 and v0.6.1.

---

## The certificate chain check (UCI images)

**What it does.** When the client is about to remember a key (the first fetch of a host, or a key change you accept), it checks, after the connection is closed, that the leaf certificate the server presented was signed by one of four built-in CA keys and is inside its dates. The handshake itself is unchanged: CertificateVerify is still P-256 only, and the check never runs while a connection is open.

**What you see.** After the response, the screen shows `CHECKING CERTIFICATE (UP TO 2 MIN)`. Measured for a P-384 CA: about 97 s on `uci-onchip` and 92 s on `uci-comb` at 48 MHz (U64E), 72 s and 69 s at 64 MHz (C64 Ultimate); a P-256 CA takes 13 to 29 s at turbo. Then one of three outcomes:

- **`CHAIN OK <CA>`** (for example `CHAIN OK LETSENCRYPT YE1`): the key is recorded, flagged as CA-verified, and the response is shown. If the Ultimate's clock is not set, ` CLOCK NOT SET` follows: expiry is then tested against the image's build date, `notBefore` is not tested.
- **`CHAIN FAIL <nn>`**: the key is **not** recorded and that attempt's response is withheld. The client then asks `CONTINUE UNPINNED? Y/N` (default `N`). `Y` fetches once more with no key check, under the `** UNPINNED: KEY NOT CHECKED **` banner, shows only that fetch's response and records nothing; this is the way through a wrong clock (`09` expired, `0A` not yet valid). The codes are listed in the README.
- **`CA NOT VERIFIED <nn>`**, then `TRUST THIS KEY? Y/N`: the issuer is not one of the four anchors (`42`), or the verifier file is missing (`60`), unreadable (`61`) or does not match the image (`62`, `65`, `67`, `68`), or the handshake kept no certificate (`41`). Only `Y` records the key, without the CA-verified flag. A missing verifier file therefore asks on every first use; it never records silently.

**Key changes.** On a key change the same check runs on the new key's certificate and its result is part of the accept question (`NEW KEY IS CA-SIGNED. ACCEPT? Y/N` after `CHAIN OK`). **Downgrade rule:** a host whose key was recorded under `CHAIN OK` is remembered as CA-verified; a later key change for it is offered only on `CHAIN OK`, and otherwise the client prints `PREVIOUS KEY WAS CA-VERIFIED` and asks nothing. A key change stops the connection before the server proves it holds the key, so `CHAIN OK` there means only that a CA-signed certificate for this host carries that key.

**The anchors** (Let's Encrypt's published intermediates and one Sectigo intermediate; the P-384 ones are stored in the verifier file and hash-checked before use):

| anchor | curve | notes |
|---|---|---|
| Let's Encrypt YE2 | P-384 | issues lwn.net and browserleaks.com leaves (checked 2026-12-14) |
| Sectigo DV E36 | P-256 | issues github.com leaves (checked 2026-12-14) |
| Let's Encrypt YE1 | P-384 | issues the en.wikipedia.org leaf (checked 2026-12-14) |
| Let's Encrypt YE3 | P-384 | Let's Encrypt lists it as not being issued from, "may begin at any time". **Untested against a real YE3 certificate:** only a constructed leaf (a YE1 leaf renamed to issuer YE3) has selected it, and its signature was refused. |

Which CA signs a given site changes over time. A site whose issuer is not one of these four gets `CA NOT VERIFIED 42`, which is not a failure.

**The verifier file.** `VERIFIERS-ONCHIP-0.7.0.BIN` (for `uci-onchip`) or `VERIFIERS-COMB-0.7.0.BIN` (for `uci-comb`) holds the check's code and the anchor data. **Copy it to `/USB1/C64-HTTPS/`**, the folder that holds `TRUSTED-HOSTS.A` / `.B`. The image reads it from there through the Ultimate's DOS; it is not on the `.d64` and the C64 never reads it from the 1541 drive. Each image carries the SHA-256 of every part of its file and refuses any other, so a damaged or wrong-build file gives a reason code and no verdict; it never runs unverified code. Keep the file in place: after a check it is also what puts the P-256 verifier back (`VERIFIER FILE NEEDED` on the screen means it is missing or wrong). Without it, the images still work for ordinary fetches (first use asks `TRUST THIS KEY? Y/N` with `CA NOT VERIFIED 60`).

**What it does not cover.** Revocation; the path from an intermediate to a root (the check is the leaf's signature by an anchor key, and its dates); and the request, which was already sent before the check ran, so `CHAIN FAIL` means you did not see the answer, not that the server never got the request. `ip65-onchip` has no chain check and no server-name check (that is unchanged). The handshake still validates no chain. Clock: dates are compared with the date the Ultimate reports (its local time).

---

## Other changes since v0.6.1

- **Trust store folder** (#328). The store is now `/USB1/C64-HTTPS/TRUSTED-HOSTS.A` and `.B` (was `/USB1/TRUST.A` / `TRUST.B`). The client creates the folder when it loads the store and the volume is there but the folder is not; every other unreadable case stays `TRUST FAIL 02` / `CONTINUE UNPINNED? Y/N`. There is no fallback read of the old location.
- **SHA-256 from the sibling library** (#329). The in-tree SHA-256 is replaced by `libs/sha2` (c64-sha2 v0.2.0). Every image changes bytes. Library footprint: code 1,321 to 912 B, rodata 288 to 300 B, BSS 430 to 183 B. Cost: 325,824 cycles per block against 323,374 in-tree (VICE; about 1% more), estimated at about +1 s per handshake at 1 MHz and under 30 ms at 48 MHz (the block count is an estimate).
- **`libs/nistcurves` v0.17.0** (#326, ABI 6). No P-256 arithmetic changed; every PRG was byte-identical across the bump.
- **`SERVER CLOSED CONNECTION`** (#330). A handshake that fails after the server already closed the connection prints that line under `TLS HANDSHAKE FAILED`. The generic line is never replaced. Measured deadlines (2026-12-08): browserleaks.com 45 s, lwn.net 60 s, github.com 90 s, en.wikipedia.org 120 s; `uci-onchip` at 48 MHz sends its client Finished at about 49.5 s, so browserleaks.com has closed by then (`uci-comb`, or `uci-onchip` at 64 MHz, make it).
- **Signed pin bundle knob** (#334). `TRUST_BUNDLE=1` is now refused at parse time together with `PQ_HYBRID=1` (it does not fit the shipped images), as it already was on comb. No release image carries a bundle or a production key.
- Rig and test tooling: the `rig_trust_policy.py` bundle mode, device-state restore on failed preparation, `rig_chain_check.py` exit wiring (#333, #334, #337); docs (#324, #325, #327, #332, #336).

---

## Upgrade notes

- **Use the 0.7.0 verifier file.** The image opens `VERIFIERS-<ONCHIP|COMB>-0.7.0.BIN` by name; a `0.6.1`-named file is not even opened, and a file of the right name from another build is refused by its hashes. The file format gained a fourth part (the anchor data), so older verifier files cannot work with these images.
- **The verifier file is not on the `.d64` any more.** Copy it from the release assets to `/USB1/C64-HTTPS/`.
- **Move your trust store.** The new images do not read `/USB1/TRUST.A` / `TRUST.B`. Move them into `/USB1/C64-HTTPS/` and rename them `TRUSTED-HOSTS.A` / `TRUSTED-HOSTS.B`, or let the hosts be recorded again. Records made by v0.6.x are not CA-verified; a host is flagged CA-verified only after it is recorded under `CHAIN OK`.
- A first use now takes up to about 2 more minutes for the chain check on a P-384 CA (see above); a host whose stored key matches never runs it.

## Builders

- `make package` needs the two pins for the UCI products: the chain ring's build date (`P384_BUILD_DATE`, else the commit date of `HEAD`) and the verifier-file version (`VERIFIERS_VERSION`, else the annotated `vX.Y.Z` tag at `HEAD`). From the `v0.7.0` tag, `make package` alone reproduces the release; on an untagged commit pass `VERIFIERS_VERSION=0.7.0`. The Makefile's own `VERIFIERS_VERSION` default (now `0.7.0`) applies to direct `make BACKEND=uci ...` builds.
- Host plus path at their maximum length do not link on the two shipped UCI products.
- `libs/nistcurves` must be v0.17.x; `git submodule update --init --recursive` also fetches `libs/sha2`.
- M3 variant: `BACKEND=uci-m3` at this tree does not reproduce the shipped demo bytes (see M3 demo).

## M3 demo

Carried forward from v0.6.1 unchanged: `c64-https-uci-m3-demo.prg` (`f5c1e287bdf21d5bfa40d1240928be3e7fab2e7bbe130fdddf846c1789a31e2a`), `.d64` (`2a8c11fb136472d559a8b461839aea617d9f6f324b3c813cf14ab3284dc96b22`), its README and checksum file are the v0.6.1 files, byte for byte. They were built from the v0.6.1 tag and measured then (against the GideonZ/1541ultimate#997 build named in its README); that measurement is the only hardware evidence for them.

The v0.7.0 tree does **not** reproduce those bytes: `make BACKEND=uci-m3 HTTPS_HOST=en.wikipedia.org HTTPS_PATH=/wiki/Commodore_64` here gives `e6eb3d472accc9909df49a901019329705cff6b7717be9cde45318b7d644743e` (1,073 of 6,459 bytes differ). The cause is #329, which shrank a BSS section and moved later labels; the code itself is unchanged. That rebuilt image was not measured on hardware, which is why it is not shipped. `tools/package/build_m3_demo.sh` was not used for this release.

---

## Validation

Everything in this section is TBD after merge; nothing below was run for the tagged build yet.

- **Build:** TBD after merge (tool versions, `make package-verify` result and check count, PRG and verifier-file sha256 from the tagged build, the exact `make package` line and the pins in `build-info.txt`).
- **Hardware, exact release PRGs and verifier files:** TBD after merge. Expected to cover, per image: a first fetch of en.wikipedia.org (`CHAIN OK LETSENCRYPT YE1`), lwn.net (`YE2`), github.com (`CHAIN OK SECTIGO E36`) on `uci-comb`; a missing verifier file (`CA NOT VERIFIED 60`); a key change.
- **Emulated suites** on the release commit: TBD after merge.
- **ip65-onchip:** TBD after merge (VICE end-to-end and, if run, real RR-Net).
- **C64 Ultimate:** TBD after merge.

## What this release does NOT do

- **YE3 is untested against a real certificate** (above).
- **No revocation, no path to a root, and the request is sent before the check** (above).
- **The handshake validates no chain**, and the chain check is UCI-only. `ip65-onchip` accepts any certificate whose signature verifies and has no server-name check.
- **A CA this client does not list gets `CA NOT VERIFIED`**, and the host then rests on trust-on-first-use of its key.
- **Entropy is weak.** The DRBG is seeded from SID voice 3 and CIA timer noise (unchanged since v0.6.0).
- **The Wikipedia REU viewer demo does not link with `PQ_HYBRID=1`** (unchanged).
- **A hybrid ServerHello sent as one record cannot be read** (unchanged); servers that honour `max_fragment_length` split it.
- Further limits found during validation: TBD after merge.
