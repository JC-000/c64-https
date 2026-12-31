# c64-https — architecture notes

TLS 1.3 / HTTPS client for the Commodore 64, assembled with ca65/ld65 and
delivered as a single PRG. Networking via ip65/RR-Net (prebuilt blob at
$2000) or the Ultimate 64 UCI bridge. All crypto is hand-written 6502 (plus
the sibling `libs/nistcurves` P-256) tuned to fit under the BASIC ROM shadow
at $A000.

This file is the terse "how does this hang together" reference. **Keep it
terse.** The full measurement record — every sweep, failed hypothesis and
post-mortem — lives verbatim in `docs/engineering-notes.md` under the same
section names used here; cite that file rather than re-growing this one.
Rule of thumb: a fact that changes what you type belongs here; the story of
how it was learned belongs in the notes.

## Build

Dependencies: `ca65`/`ld65` (cc65), GNU make, VICE `x64sc` only for
`make run` / tests; comb builds (and the two-pass verifier link) also need
`python3` to link. The `c64-test-harness` Python package is a separate
repo, not vendored. No Python is pinned. On the maintainer's Mac use the
shared C64 venv first, `~/.local/share/c64-harness/venv/bin/python`
(harness master + cryptography + pytest on Homebrew's python3; owned by
new-computer-setup, which adds packages on request; never pip into it).
Elsewhere, `tools/mkvenv.sh [python]` makes `.venv-<ver>`
(requirements-dev.txt + the harness editable, when the interpreter meets
its floor). `tools/pytest_interpreters.py` runs pytest under macOS's and
Homebrew's python3 alike.

Fresh clone (ip65 backend; UCI needs none of the ip65 steps):

    git submodule update --init --recursive
    make ip65-libs        # once per clone — plain `make` will NOT do this
    make                  # builds the ip65 blob on demand, then the PRG

  - `ip65-build/ip65-c64.bin` is a **gitignored artifact** (6,951 B,
    sha256 `cf1a5ff7…`, deterministic). Plain `make` builds it, but it
    cannot build the ip65 `.lib` archives — skip `make ip65-libs` and make
    dies `missing ip65/ip65/ip65_tcp.lib -- run 'make ip65-libs'` (#309). The
    blob tracks stub, `ip65.cfg` and both libs by content
    (`ip65-build/ip65-c64.stamp`, #305 shape; `-n` writes nothing); `c64.lib`
    is covered only via the toolchain id and LD65_LIB/OBJ/CC65_HOME, not
    hashed. The blob's own bytes are stamped too (`ip65-c64-bin.stamp`, written
    by the blob rule; a stampless tree records it at the next parse), so a
    same-second byte flip reaches the PRG from the first parse after a build.
  - **A nested git worktree needs `git submodule update --init --recursive`
    before it can link ip65** — a fresh worktree has no submodule working
    trees, so the link dies by name. It fails LOUDLY; that is the whole
    rule now. The old reason for this bullet is retired: `.incbin` no
    longer carries a CWD-relative path. `src/net/ip65/ip65_blob.s` is a
    bare `.incbin "ip65-c64.bin"` resolved through
    `--bin-include-dir $(abspath $(IP65_BUILD))` in the Makefile (#116), so
    a worktree three levels down assembles **its own** blob, not the parent
    checkout's. Re-proven 2026-08-31 in that exact geometry: flipping one
    byte of the worktree's blob moved the PRG hash, and restoring it moved
    it back.
  - To test blob provenance, **flip a byte** — never move the blob aside.
    `make` regenerates it deterministically, reproducing the baseline hash,
    which reads exactly like a live trap. That false positive has been hit.
  - **`libs/nistcurves` must be v0.18.x** — the wrapper's source probe
    refuses any other minor and `src/lib_contract_asserts.s` pins ABI 6.
    What the floor carries (`CONTRACT_ZP_DEFINES`,
    knob-staleness guard, the §8.2 REU DMA settle, the #148 comb
    fail-closed fix, the §6.1 `zp_aliases*.o` split the wrapper's
    bare-export guard is written against, and v0.15.0's fp_sqr scratch — full list in the
    `CONTRACT_DEFINES` block of `tools/integration/build_nistcurves_p256.sh`).
    A stale checkout is caught in ~0.05 s by a source probe in that same
    script (#124); `tools/check_upstream_pins.py --worktree` reports
    checkout-vs-gitlink.

**A flag change no longer needs `make clean` (#159).** make tracks source
mtimes, not the command line, so this used to be a discipline you only had
to forget once. It is now an enforced invariant: `build/flags.stamp` holds
the fully expanded `CA65FLAGS`/`LD65FLAGS` (`LD65FLAGS` carries `$(CFG)`, so
`BACKEND=` and the profile cfg variants ride along) plus the cfg's sha256
(#305: a cfg edit rebuilds), is content-compared **at Makefile parse
time**, and on any change deletes every `.o` and the PRG. Absence,
not an mtime — which is what macOS GNU Make 3.81's 1-second resolution
cannot defeat. Both silent failure modes the old rule guarded
against are closed, and `tools/test_build_flags_stamp.py` pins each against
a `make clean` oracle: the mixed link (`HTTPS_SNI=` invalidating `boot.o`
but not `http.o`, which cost a false negative on #141) and no link at all
(a same-second backend flip leaving the *other* backend's PRG in place at
exit 0). Because the stamp holds the expanded command lines rather than a
list of knob names, a new flag is covered the day it is added. The suite
also pins the inverse — an unchanged flag set must still rebuild nothing.
`flags.stamp` and `https_host.inc` (below) delete `.map`/`labels.txt`/`.dbg` with the PRG;
a goal set made only of `clean`/`ip65-libs`/`ip65-blob` skips both (#220).

Parse time includes a dry run, so `make -n` used to delete the tree while
answering "what would this build?". **`-n`/`-q`/`-t` are now exempt
(#174)**: they still run the compare and `$(warning)` what a real build
would delete, but they write nothing — not the stamp, not the objects.
`-q` and the `make -npq` completion idiom matter as much as `-n`. The
guard reads the letters from `$(MFLAGS)`, **not** `$(MAKEFLAGS)`: under
`-e` (3.81) the latter is the environment's raw text, so
`MAKEFLAGS=--dry-run make -e` used to take the real path. It drops `--`
words (`--no-print-directory` holds an `n` and a `t`) and 4.x's
argument words (`-Itools`, `-Otarget`), then strips one dash. A
command-line `MAKEFLAGS=`/`MFLAGS=` is a parse-time `$(error)`: make
decodes it only after parse, where no guard can see it. Matrix in the
Makefile comment, pinned in `tools/test_build_flags_stamp.py`. Real builds are byte-for-byte unchanged.

The target *strings* `HTTPS_HOST`/`HTTPS_PATH`/`HTTPS_SNI` keep their own
narrower stamp, the generated `build/https_host.inc` (#128): it invalidates
`boot.o` + `http.o` + `cert_pin.o` only, so retargeting stays cheap. Only the strings are
outside `flags.stamp`; a non-empty `HTTPS_SNI` still moves `CA65FLAGS` (it
adds `-D HTTPS_SNI_OVERRIDE=1`), so the override's presence is stamped even
though the name in it is not.
The three strings are taken as bytes (`$(value)`, no `$$` escaping) and embedded exactly or refused by
name: `HTTPS_PATH` printable ASCII, `HTTPS_HOST`/`HTTPS_SNI` `[A-Za-z0-9._-]` (make drops the leading
blanks of a command-line value; 4.x also leading newline/CR/VT/FF, and in any OTHER command-line variable
4.x lets CR/VT/FF split or drop at sub-makes). They never reach a sub-make; `-e` with one of them set and
the `package*` goals refuse them.

Still true, and still how you prove a build: `.o` hashes are never evidence
— ca65 stamps build time into every object; ld65 does not propagate it, so
the PRG is deterministic and **its sha256 is the check**. The PRG is also
locale-independent (#301): make 3.81 returns `$(wildcard)` in collation
order, so `src/*.s` and `src/crypto/*.s` are `$(sort)`ed; the test pins those
two (C/en_US/cs_CZ). `src/crypto/shared/*.s`'s sort is defensive, unpinned.
`flags.stamp` carries the object list, so a changed link order relinks.
One consequence of the stamp: `CA65FLAGS` carries two
`$(abspath ...)` `.incbin` roots, so moving a checkout forces exactly one
rebuild.

Also: `$(PRG)`'s recipe `rm -f`s the target first, because ld65 writes
nothing on a memory-area overflow and every rig loads the PRG by path — an
absent PRG is the honest state after a failed link. Keep prose out of recipe
bodies; make echoes recipe comments and scripts grep build output for words
like "overflows".

Targets: `make` (PRG + `build/labels.txt` + `build/c64-https.dbg`),
`make clean` (removes `build/` only; the blob survives), `make run`,
`make ip65-libs`, `make ip65-blob` (build if stale; does not force), `make package`,
`make package-verify`.
`TRUST_STORE=1 PQ_HYBRID=1` (the two shipped UCI products) define `P384_CHAIN`: the `make` link then runs
TWICE (`tools/integration/build_verifiers.sh`), because the PRG carries the verifier file's offsets, lengths and
SHA-256s (`p384_vf_table`, `src/p384/verifiers.s`, in `TRUST_HOOK_CODE`, never in the slot it hashes) and the slot
floats. Pass 1 uses a same-size placeholder under `build/p384/pass1/` (deleted on success; never the final PRG
name); the final PRG is the only `build/c64-https.prg` and it is removed if any check fails. Writes
`build/p384/VERIFIERS-<ONCHIP|COMB>-<VERIFIERS_VERSION>.BIN` = ring | anchor extent | P-256 pristine slot (onchip) | P-384 slot
image (the PRG's `p384_vf_table` has four records: ring, P-256, P-384, extent). The slot is
`LIB_NISTCURVES_P256_CODE`'s start, max(its size, `P384_SLOT_MIN` in `tools/p384_slot.py`) bytes: any tail is
$00 fill, part of the P-256 image and hash, and nothing may be linked there (the build checks; `measure_margins.py` counts it used); `make verifiers` re-checks it. `VERIFIERS_VERSION` (default 0.8.0, in the flags stamp) is the only build-side
version string; bump it together with `VERSION`/`VER` in the P-384 driver and verifier suites. The ring's build date is `P384_BUILD_DATE=YYYYMMDD`, else HEAD's commit date (needs git; outside a checkout the build fails loudly and says to set it). The effective date rides `build/flags.stamp` on these two products only: a new date relinks without `make clean`.
`p384_verifier_slot` (`src/p384_chain.s`, initialised data: a reloaded PRG is P256; boot and `Q` never reset it) is
what the slot holds; anything but P256 makes `ecdsa_verify` return C=1 without entering the slot, `do_https_get`
print `VERIFIER FILE NEEDED` and not dial, and comb's boot skip `ec_precompute_256`. `p384_slot_restore` makes one
restore attempt (`p384_do_restore`: the file's pristine image onchip, the REU stash comb; hash-checked before the
latch says P256). `p384_stash_leaf` copies the leaf to `$D000` and its length to `p384_stash_len` (0 = none or over
2,048 B; the `$C000-$CFFF` ring overwrites `RING_LEN`, so the loader copies the length there).
`tools/test_p384_chain.py` (VICE), `tools/test_p384_verifiers.py` (build, private copy).
`src/p384_driver.s` (step 4b; resident, `P384_DRV_CODE` in `NET_BSS_TAIL`'s unused tail) is the post-close driver:
`do_https_get` calls `p384_chain_check` right before `trust_post`; it runs only for FIRST with `tls_reached_connected` (this dial's handshake completed) or CHANGED with `p384_name_ok` (`cert_pin.s` @changed runs the name check before it refuses; on CHANGED no CertificateVerify ran, so the server is NOT shown to hold the key), and a stash; MATCH and an armed ACCEPT never run it (the accept was checked when offered). It sets `p384_verdict`/`p384_reason` (`PV_*`, `PR_*` in `src/trust_policy.inc`; `nn` = the ring's RR_/RN_ code or the driver's `PR_*` `$60-$70`) and prints only `CHECKING CERTIFICATE (UP TO 2 MIN)`; the outcome line is `p384_print_verdict` (resident), called by `trust_post`.
The policy (step 5; `tp_chain_gate` FIRST, `tp_chain_offer` CHANGED, `TRUST_CHAIN_CODE`): CHAIN OK records, CHAIN FAIL never (on FIRST it asks `CONTINUE UNPINNED? Y/N`, default N, `tp_first_denied`: Y redials unpinned, records nothing, never shows the failed attempt's body; the redial's request is built from the path inside `http_req_buf`, `http_path_ptr` repointed after the first `http_build_get`), NOT CHECKED (and a check that did not run) only on `Y`, RETURN/other = N; CHANGED + FAIL or reason `$66` offers no accept. The body is withheld, not gated at print: `do_https_get` stores WHAT arrived (`p384_body_kind`, `BK_*`; cleared at `https_redial`), `https_finish` (the tail, global for the tests) sets `p384_body_deny`=1 before `trust_post`, which clears it unless it denies, then `show_body_gated` prints. A cold-bank refusal therefore shows nothing. No body reaches the screen during receive: `http_recv_body` only fills `http_resp_buf` (or the REU sink, whose viewer is `BK_VIEW`, shown after the verdict too). Downgrade rule: `TS_REC_FLAGS` bit 0 (`TS_F_CHAINED`; old files read 0, no format change) is set when the key was recorded under CHAIN OK (`p384_chained`; an accept armed under CHAIN OK has `tp_ovr_armed`=2); a flagged host's CHANGED offers accept only on CHAIN OK. Anchors, in the ring's table order and so the index it reports: YE2 = 0, Sectigo E36 = 1, YE1 = 2, YE3 = 3 (append only); their names are a 4-entry table in `p384_driver.s` (`P_ANCHORS`), and `tools/test_p384_policy.py` [O] pins the order. The three P-384 anchors' Names and keys are NOT in the ring window ($C000-$CEBF has no room): they are the anchor extent, a separate file record (`cfg/p384-ring.cfg` EXT, `tools/p384_ring_anchors.py` `ext:`) that the driver reads to $A000 (`tls_rec_buf`, dead after the session; 447 B of 548) and hashes in place against its own record (`REC_ANCH`, reason `$68`) BEFORE phase A runs; nothing reads it after phase A (the P-384 module's BSS reuses $A000), and a check loads it afresh. `tools/test_p384_driver.py` [E], mutants `ext-*`/`anchor-*`. `tools/mutate_p384_policy.py`. It reads the file's ring
image to `$C000`, hashes it BEFORE running it, runs phase A, and for a P-384 anchor swaps the module over the slot
(latch EMPTY, image hashed in place, latch P384, `ecdsa_verify_384`, restore hash-checked, latch P256); a P-256
anchor uses the resident `ecdsa_verify`, no swap. Comb: boot (`p384_stash_pristine`, before `ec_precompute_256`)
hashes the slot against the table's P-256 record and stashes it at REU `$02B000` (past the cold bank), so the comb
file has no P-256 image; `uci_dos.s` is resident `TRUST_DOS_CODE` in NET_CODE there (the cold TRUST group is full;
the driver must not run from `cert_buf`, which `ecdsa_verify_256`/`ec_precompute_256` use as scratch). Code that runs
while the slot is not P256 must stay outside the slot, `$A000-$BFFF` and `$D000+`. `tools/test_p384_driver.py` (VICE,
DOS stand-ins `tools/p384_driver_test/dosstub.s` (driver) and `policystub.s` (policy: also serves/captures the store files; its `dos_info` is a stub). Both suites build with a fixed ring date (`P384_BUILD_DATE=20260101`; a reused build with another exits 2). `P384_DRIVER_NO_FULL=1` skips the ~75 min-emulated real verifies),
`tools/mutate_p384_driver.py` (mutants, onchip; a run past the suite bound is HUNG, a call the suite's watchdog names is a kill unless a lost VICE connection is in the output).
`make p384-module` (uci onchip/comb only; the same steps, re-run against the final PRG) links the P-384 verifier
at the PRG's slot into `build/p384/` (slot image, ring image,
pristine slot, JSON); `tools/test_p384_module.py` swaps it in under VICE and checks both curves.
`make p384-ring` (needs p384-module) adds chain-check phase A, `src/ring/`: strict DER walk,
SPKI binding to `tp_got`, anchors, dates, SHA-384, signature parse, behind the module bytes at `$C000` (`build/p384/p384-ring.json`).
Interface `$CEC0-$CFFF` (`ring_iface.inc`); ZP `$0A-$0D` (resident sha2 slots, shared), `$40`, `$46-$73`; SHA-384 BSS in `$B100`.
`tools/test_p384_ring.py` (VICE, both products; `P384_RING_IMAGE=` runs it against a stub image for red evidence).

Variables:
  - `BACKEND=ip65|uci` — selects `cfg/c64-https-$(BACKEND).cfg`,
    `src/net/$(BACKEND)/`, and the `-I src/net/$(BACKEND)` include path
    that resolves `net_tuning.inc`. Default ip65.
  - `BACKEND=uci-m3` — secondary variant: TLS runs on the Ultimate's ESP32
    (M3 firmware; M3-SPEC v1 + errata v1.1/v1.2), `src/net/uci-m3/` +
    `cfg/c64-https-uci-m3.cfg`, no 6510 TLS/crypto linked, every crypto knob
    `$(error)`s, not in `PACKAGE_VARIANTS`. `HTTPS_PIN_SPKI_SHA256` = trust
    PIN, `M3_ALLOW_TLS12=1` offers hardened 1.2. UCI reads are unfenced
    (writes keep `uci_fence`); `M3_READ_FENCE=1` puts the read fences
    back (old pacing only, not an earlier image), `M3_TRACE=1` = per-READ timing records (measurement only;
    `rig_https_m3.py timed`). Model + mutants:
    `tools/check_m3_client.py`, `tools/mutate_m3_client.py` (standalone,
    need an m3 build); hardware: `rig_https_banner.py`, `rig_https_m3.py`.
  - `USE_NISTCURVES_ONCHIP=1` — libs/nistcurves FP_ONCHIP_MUL profile: no
    REU row-fetch DMA (beat the REU profile above ~18-22 MHz at
    `libs/nistcurves` v0.6.0; not re-measured since). Keeps the **base**
    `cfg/c64-https-$(BACKEND).cfg` — it only adds a `-D` and swaps the
    archive.
  - `USE_NISTCURVES_ONCHIP_COMB=1` — implies ONCHIP; Lim-Lee comb + boot
    precompute into REU bank 2 (**needs an REU**; boot precompute 33.5 s at
    48 MHz, v0.18.0; ~34 min at 1 MHz per `libs/nistcurves`' CHANGELOG 0.11.1,
    VICE, not re-measured — rigs need `C64_INIT_WAIT`). Its gain over onchip at
    48 MHz is now small, see
    "ECDSA P-256 verify wall-clock".
    This is the **only** flag that retargets `$(CFG)`, to
    `cfg/c64-https-$(BACKEND)-onchip-cold.cfg` (the cold-code bank,
    `src/net/uci/cold_bank.s`; `COLD_BANK=0` = `-onchip.cfg`, resident,
    and an `$(error)` with `TRUST_STORE=1`) —
    both exist for uci only, so there is no ip65 comb build. Confirm from
    the `ld65 -C` line, not from the profile name. The cold bank is stashed
    only if it hashes to `cold_image_sha`, which `tools/cold_image_hash.py`
    writes after the link (a bare `ld65` comb PRG refuses its cold bank).
  - `PQ_HYBRID=1` — links `libs/mlkem` (c64-mlkem v0.6.0, ABI 3) for the
    X25519MLKEM768 hybrid (`tls_connect` runs KeyGen and offers 11EC; an 11EC
    ServerHello is read and Decapsed and the handshake secret is extracted
    from `mlkem_ss || x25519_ss` (P5), so an 11EC server completes HTTPS; a
    001D server completes as before). uci
    + `USE_NISTCURVES_ONCHIP=1` or `_COMB=1`, with or without `TRUST_STORE`;
    `$(error)` on ip65, uci-m3 and the uci REU profile. Unset = byte-identical
    PRG on every profile. Layout in Memory layout; asserts in
    `src/crypto/mlkem_link.s`, guards `tools/test_mlkem_placement.py` and
    `tools/test_mlkem_linked.py`. The code **loads at $A000** (the shadow
    BSS's file bytes) and `mlkem_boot_init` copies it to $E000 before boot's
    zeroing (#288 stays satisfied); a tail marker refuses a cut-short LOAD. The
    only entries are `pq_mlkem_keygen` / `pq_mlkem_decaps_seed` (`pq_mlkem_call`).
  - `USE_X25519_SIBLING` — **retired, `$(error)`-guarded (#245)**: every
    build links the `libs/x25519` sibling; any value is refused.
  - `ENABLE_P384_VERIFY`, `USE_OVERLAY_P384_EMBED`, `KEEP_CRYPTO_SWAP`,
    `EMBED_P256_OVERLAY`, `USE_OVERLAY_P256_EMBED` — **retired,
    `$(error)`-guarded**: any value is refused (P-384 retired, see
    Crypto ABI).
  - `HTTPS_PIN_SPKI_SHA256=<64 hex>` (+ `HTTPS_PIN_WARN=1` = report, don't
    abort) — leaf SPKI pin, #155. `tools/spki_pin.py <host>` computes it;
    the bytes ride `build/https_host.inc`. Both backends (ip65: in
    CRYPTO_RESIDENT, 0 B LOADER); unset = byte-identical PRG. Test: `tools/test_cert_pin.py` (builds its
    own images). The pin hashes the window the key SCANNER read, not the
    DER-parsed SPKI — see the header of `src/cert_pin.s` before changing it.
    Under `TRUST_STORE=1` it binds only a typed host equal to `HTTPS_HOST`
    (the trust policy, `src/net/uci/trust_policy.s`). An unreadable store slot is
    named and, if it read short of its size and its header is older, passed over;
    on `/USB1` a read error latches the device, so there this mostly reaches only
    over-long files. Each load asks FILE_INFO before reading (reply at ring+`$0900`).
    The trust rigs' policy build lines need `PQ_HYBRID=1` (not bundle mode).
  - `TRUST_BUNDLE=1` (+ `TRUST_BUNDLE_KEY_INC=`, default the TEST-ONLY key) links the signed pin
    bundle: uci (REU or onchip profile) + `TRUST_STORE=1`, `$(error)` on comb and with `PQ_HYBRID=1` (does not
    fit), so not addable to a released image's args. `TRUST_RELEASE=1` refuses the TEST-ONLY key.
  - `P384_BUILD_DATE=YYYYMMDD` — the P-384 chain ring's build date (the two
    `TRUST_STORE=1 PQ_HYBRID=1` products only); unset = HEAD's commit date, so a
    build outside a git checkout must pass it (loud failure otherwise).
  - `HTTPS_HOST` / `HTTPS_PATH` / `HTTPS_SNI` / `HTTPS_PORT` /
    `HTTPS_BODY_TO_REU=1` — build-time target. Hosts >63 chars are a build
    error. The strings live in their own `HTTPS_TARGET_RODATA` segment
    (#126): `CRYPTO_OVERLAY` under UCI, `NET_CODE` tail (a joint budget
    with every `NET_CODE` tenant) under ip65. The 63/100/63-char asserts in
    `boot.s` are per-string, not a joint fit: host + path at maximum does
    not link on the two shipped UCI products (`TRUST_STORE=1 PQ_HYBRID=1`, onchip and
    comb) nor on comb with `TRUST_STORE=1` alone (`CRYPTO_OVERLAY` overflows); every other
    profile linked at maximum when tried (no `HTTPS_SNI`), so build the target on the profile you ship. Do not read ld65's `NET_BSS … EMPTY`
    as headroom; that span is the ip65 blob's own BSS.
  - `TLS_STREAM_DEFRAME` — streaming handshake deframer; ON under uci, OFF
    (compiled out) under ip65.
  - `VIC_BLANK=0` — degrade `vic_blank`/`vic_unblank` to `RTS` (A/B control).
  - `X509_VERIFY_NAME` — set automatically under uci only (see Memory layout).
  - `CA65`, `LD65`, `VICE` — toolchain overrides.

Test harness expectations:
  - Most `tools/test_*.py` run `make clean && make` themselves;
    `C64_SKIP_BUILD=1` reuses the built PRG (list them with
    `grep -ln 'environ.*C64_SKIP_BUILD' tools/test_*.py tests/rig_*.py`).
  - Launch VICE only through `c64-test-harness`; never run `x64sc` directly.
  - Any test touching the sibling P-256 path **must** launch VICE with
    `-reu -reusize 512` — see "VICE harness gotcha" under Known issues.

## Crypto ABI

`src/crypto_abi.inc` fronts the public crypto API; TLS/HTTP consume crypto
only through it, so swapping an implementation is a link-line change.
Conventions: AX = pointer lo/hi, caller-provided buffers, keys/IVs via
fixed buffers in crypto BSS.

  X25519 / fe25519      sibling `libs/x25519@v0.16.0`, every build (#245):
                        `x25519_base/scalarmult/clamp`, `fe25519_*`.
                        Built `X25519_ONCHIP_MUL=1` on all five profiles
                        (no REU surface) by
                        `tools/integration/build_x25519.sh`. Its lookup
                        tables are runtime-generated BSS
                        (`src/crypto/x25519_tables.s`); `tls_ecdh.s` only
                        calls the `x25519_*_fresh` entries, which run
                        `x25519_tables_init` first. A harness calling the
                        sibling directly must call it too.
  ChaCha20-Poly1305     in-tree, permanent: `chacha20_encrypt`,
                        `poly1305_init/update/final`, `aead_encrypt/decrypt`
  SHA-256               sibling `libs/sha2@v0.2.0` (c64-sha2, SHA-256 member
                        only), every 6510 build, via `build_sha2.sh`:
                        `sha256_init/update/final/compress`, `sha256_block`,
                        `sha256_digest`, `sha256_ctx`/`SHA256_CTX_SIZE`. ZP
                        `sha2_src=$0A`, `sha2_len=$0C` (-D at build, verified
                        with od65). One library stream: `tls_transcript.s`
                        keeps the transcript as a saved ctx copy
                        (restore/update/save; hash = restore/final, never
                        save after a final); HMAC/DRBG/cert/pin init it
                        freely. `libs/nistcurves` nests its own c64-sha2
                        (v0.1.1), not linked: exactly one `sha2.a(sha256.o)`
                        in the map. Scrub: `LIB_SHA2_SHA256_BSS` +
                        `tls_transcript_ctx` spans.
  ECDSA P-256           sibling `libs/nistcurves@v0.18.0`:
                        `ecdsa_verify_256`, `ec_scalar_mul_var` (plus the
                        `ec_base_x`, `ec_gx256` data — that is the whole
                        surface we import; all but the first serve only the
                        dead `ec_scalar_mul` shim). Dispatcher:
                        `src/crypto/ecdsa_verify.s`. Archive built by
                        `tools/integration/build_nistcurves_p256.sh`.

  - The sibling validates the public key at entry from v0.7.0 (FIPS 186-5
    range + on-curve check); c64-https does none of its own, and `Q` comes
    straight from the attacker-supplied certificate, so `ecdsa_verify.s`
    carries `.assert LIB_NISTCURVES_VERSION_MINOR >= 9`.
  - `LIB_NISTCURVES_ABI_VERSION` is **6** from the v0.17.0 pin and
    `src/lib_contract_asserts.s` pins it. Four hops from the 2 that stood
    at v0.11.2 — v0.13.0 gave `ec_scalar_mul` a carry return, v0.14.0
    fixed `reu_fetch_mul_row` to take the row index in A, v0.16.0 removed
    the bare `sqtab_lo/hi` exports, v0.17.0 moved SHA-384 out to c64-sha2 —
    and NONE reaches our call surface (every PRG was byte-identical across
    v0.15.0 → v0.17.0; v0.18.0 keeps 6 and changes P-256 code). The counter moving is the gate telling you to
    check, not a break. Onchip builds also assert `sqtab_lo` against the
    archive's `LIB_NISTCURVES_SHARED_SQTAB_BASE`.
  - v0.13.0 (upstream #148, reported from here) made the Lim-Lee comb
    fail closed on an unusable anchor-table slot; before it,
    `ecdsa_verify` accepted the collapsed u1·G = O case. That is a real
    forgery and `c64-https-uci-comb.prg` shipped on that path. Keep the
    scope exact: it catches a **collapsed** anchor table, not a
    **corrupt** one. Anyone who can write REU bank 2 plants a valid
    point, reaches a forged R with Z != 0 throughout, and no
    post-condition on the result sees it.
  - Zero page: ECDSA bignum `$22-$3C`; nistcurves slots `fp_mul_i=$39`,
    `fp_mul_j=$3A`, `nistcurves_zp_ptr2=$3D-$3E` (two bytes; verify in
    `build/labels.txt`), defined locally (`src/constants.inc`,
    `src/crypto/shared/zp_canon.inc`); no `.importzp` anywhere. The X25519
    sibling uses its own `zp_config.s` defaults — `$14-$16`, `$1C`,
    `$1E-$2F`, `fe_wide` at ZP_WIDE `$40-$7F` — all time-shared with
    per-call slots (table in `build_x25519.sh`); they are not in
    `labels.txt`.
  - ML-KEM (`libs/mlkem`, PQ_HYBRID only) zero page `$40-$4F`
    (`mlkem_zp_src $40`, `_dst $42`, `_len $44`, `_tmp $46`, `_mul $48-$4F`;
    -D values in `build_mlkem.sh`, pinned in `mlkem_link.s`). Upstream's
    `$30-$3F` default hits `tls_hs_ptr $3E-$3F` and ECDSA/nistcurves. Only
    co-tenant is X25519's per-call `fe_wide` ($40-$7F); ML-KEM never nests
    in X25519, fp_mul or ECDSA, nor they in it. The P-384 module and the chain ring
    (PQ_HYBRID + TRUST_STORE, post-close only) also use `$40-$73` (ring `$40`,
    `$46-$73`); they run after the session, never nested in the others.

    | range | owner |
    |---|---|
    | `$22-$3C`, `$39/$3A`, `$3D-$3E` | ECDSA bignum; nistcurves fp_mul_i/j, ptr2 |
    | `$3E-$3F` | `tls_hs_ptr`; `ecdsa_verify` overwrites `$3E`, so reload it after a verify (no read of the stale value is reachable today) |
    | `$14-$16`,`$1C`,`$1E-$2F` | X25519 / ChaCha / Poly1305, time-shared |
    | `$40-$7F` | X25519 `fe_wide`; ML-KEM `$40-$4F`; P-384 module + chain ring `$40-$73` (post-close) |
    | `$0A-$0D` | libs/sha2 `sha2_src`, `sha2_len` |
  - c64-lib-contract is a **prose dependency, not a submodule** — nothing
    in `make` reads it, so a contract release can never break a build.
    Always cite a **tag** (newest: v1.1.0). v1.0.0 cut the SPEC by 7/8 and
    retired §9, §12, §13, §14, §15, §6.3, §6.6, §6.7: those resolve only
    at **v0.17.1**, in a c64-lib-contract checkout (it is not a submodule
    here); survivors keep their numbers against the current SPEC. Note
    §6.1/§6.2/§6.4/§6.5 survive while §6.3/§6.6/§6.7 do not — §6 is split.
    §8.0 APP_OWNED shape is requested
    via `CONTRACT_DEFINES` — no archive member is edited (§6.1) — and the
    manifest attests it, so the asserts in `src/lib_contract_asserts.s`
    are live. §13 (network ABI) **is** adopted (#70, merged #142); see
    Networking backend ABI for what its retirement did and did not change.

**P-384 is retired** (#294): only P-256 is verified. P-384 / RSA / Ed25519 leaves and any CertificateVerify scheme but 0x0403 are refused, with one exception: the extractor scans rather than parses, so a leaf that also carries a P-256 SPKI byte pattern has THAT key extracted and verified against (`tools/test_curve_refusal.py` [1d]).

Sibling-library memory requirements: code + rodata in `CRYPTO_HOT` /
`CRYPTO_RESIDENT` ($6000-$9FFF), never crossing $A000 (boot zeroes
$A000-$BFFF); big BSS in `CRYPTO_COLD_SHADOW`; segments named per contract
§4 (`LIB_NISTCURVES_P256_CODE` etc.). REU Profile B baseline; comb claims
bank 2; the HTTP body sink starts at bank 3 (`src/lib_contract_asserts.s`
refuses a library claim at or above it).

Our own REU executes: never `sta reu_command` — `jsr reu_execute`
(`src/reu_exec.s`, SPEC §8.2 bit-6 confirm + settle; X/Y/C preserved;
confirm bound 8 reads on the no-REU onchip products, 65,536 on comb and
the REU default; `reu_dma_timeout` is its sticky expiry flag).
`tools/test_reu_execute.py` fails on a bare store.

## Networking backend ABI

Switching backend = a different cfg + different `src/net/<backend>/*.o`.

**`src/net_abi.inc` is the build-enforced boundary** (c64-lib-contract
SPEC §13, issue #70). **§13 was retired at contract v1.0.0; every §13.x
number in this section resolves at tag `v0.17.1`, nowhere else.** No §13
assert has a contract-derived counterparty, so no contract release can
break a build. The error codes below used to be asserted NOWHERE; they
are asserted now (#184) — see the allocation note. `src/net_abi.inc` is
the normative source now. `boot.s`, `http.s`, `tls_record_io.s` and `tls13.s`
`.include` it and import no `net_*` symbol directly, so a backend that
drops a symbol fails the link by name on both backends. Surface:

  core   net_init, net_dhcp_acquire, net_poll, net_local_ip (4 B),
         net_last_error (1 B)
  TCP    net_tcp_connect (A/X = port), net_tcp_send (+ net_send_len),
         net_tcp_close, net_tcp_state (NET_TCP_* in src/net/net_states.inc),
         consumer-owned rx ring tcp_recv_{buf,head,tail,overflow} (§13.3)
  DNS    net_dns_resolve, net_resolved_ip ($FF x4 = resolved by the device)
  ours   net_recv_byte (the drain entry, #72), net_banner_str

  - `src/net/<backend>/net_manifest.s` exports `NET_BACKEND_FAMILIES`
    (CORE|TCP|DNS on both; UCI's DNS is by deferral); ip65's also carries
    the §13.7 blob footprint, link-asserted against the `.incbin`'d size.
    `src/net_abi_asserts.s` (§13.8) asserts the families and the ring
    mask. The `NET_FAMILY_*` bits are `src/net/net_families.inc`, copied
    verbatim from the contract and never exported.
  - Error codes: ip65 `$40-$7F` (`ip65_errors.inc`, `NET_ERR_IP65_*`),
    UCI `$80-$BF` (`uci_errors.inc`, `UCI_ERR_*`). The UCI range is ONE
    namespace shared with c64-wireguard — `$8A UCI_ERR_LONG_READ` is theirs
    and datagram-only. **`$FFFF` is the SOCKET_READ no-data sentinel on both
    transports** (idle polls answer it) and must be excluded before any
    over-claim test — both fleet adapters misfiled it independently (#140).
    `net_poll` caps the copy at the request and never emits `$8A`; a header
    above the request that is NOT `$FFFF` leaves `$8B UCI_ERR_BAD_READ_HDR`
    (C=0, stream continues) — the stream-family counterpart of `$8A`.
    **SPEC §13.2's allocation table moved, it did not vanish**: allocate a
    new code in `c64-wireguard/src/net_abi.inc`, which declares itself
    canonical for both ranges, then here. It owns `$8C-$8F` and `$46-$49`,
    which our two error headers used to present as free (#184).
    **That is mechanically enforced now, in two halves (#184).**
    `src/net_err_registry_asserts.s` is `$(wildcard src/*.s)`, so it
    assembles into every build on both backends and emits **no bytes**: it
    holds the peer's codes as `NET_ERR_PEER_*` equates and `.assert`s (scope
    `error`, so ca65 settles it before ld65) that no code of ours lands on
    one, that each is in family range, and that no published value has been
    reassigned. **Two of our own names on one byte also fails the build**:
    `NET_ERR_CLAIM_VALUE` defines `.ident(.sprintf("NET_ERR_TAKEN_%02X",
    val))`, so a second claim on a byte is a ca65 redefinition error naming
    the BYTE (`Symbol 'NET_ERR_TAKEN_88' is already defined`) — O(n), no
    list to maintain, still zero bytes. It covers only codes passed through
    the macros. Its blind spot — a code never registered — is closed by
    `tools/test_net_err_registry.py`, which parses the two headers instead
    and diffs our snapshot's **values and names** against the live peer file
    (`C64_WIREGUARD_ROOT`, else `../c64-wireguard`, else
    `~/Documents/c64-wireguard`). A missing checkout is an **involuntary
    skip**, so those four checks FAIL rather than pass quietly
    (`tools/_skip_policy.py`, #178) — a fresh clone with no peer checkout is
    RED by design; `C64_NO_PEER_REGISTRY=1` is the loud opt-out (its **own**
    variable, deliberately not `C64_ALLOW_SKIP`, which also gates
    `test_build_flags_stamp.py`'s toolchain check). **Scope the guarantee
    in both directions.** Under-coverage is **three** things, and a code
    reaches a blind spot only by being invisible to *both* halves: (1) an
    expression-valued code that is ALSO never registered — the **suite**
    reads only `NAME = $hh`, `NAME = ddd` and `.define NAME $hh`, while ca65
    evaluates an expression fine once registered, so neither alone is the
    gap; (2) a code named without the `_ERR_` infix that is ALSO never
    registered — a gap the over-coverage gate below CREATED rather than
    inherited, and the accepted cost of it; (3) a bare inline `lda #$8C`
    with no equate at all, which no text guard sees (latent — no such site
    exists). Write literals, name them `*_ERR_*`, register them.
    Over-coverage: the suite reads whole headers that also hold ordinary
    constants, so it gates on that same `_ERR_` infix; without it a future
    `UCI_HOST_BUF_MAX = 64` would be reported as an ip65-family
    error code needing allocation in c64-wireguard's registry. The
    `NET_FAMILY_*` bits in `src/net/net_families.inc` are the same cross-repo
    copy problem, guarded by `tools/test_net_families_drift.py` (same peer
    lookup and `C64_NO_PEER_REGISTRY=1` opt-out; names and values both
    ways, fails on any line it cannot parse).
  - Gone, per §13.1: `net_tcp_set_recv_cb` (stub), `net_recv_ready`,
    `net_dhcp` (alias), and `net_print_ip` — IP printing is consumer UI and
    is now `print_local_ip` in `boot.s`, one copy for both backends.
  - Byte accounting on ip65 (the tight one): `print_local_ip` rides
    LOADER_OVERFLOW, i.e. ip65 `NET_CODE`, so it spends the
    `HTTPS_HOST`/`HTTPS_PATH` budget. Figures: `tools/measure_margins.py`.

  - `src/net/ip65/` — ip65/RR-Net (cs8900a). Blob loaded at $2000 via
    `.incbin`; `net.s` is the adapter; `ip65_symbols.inc` is the single
    source of jump-table equates.
  - `src/net/uci/` — Ultimate 64 Elite / C64 Ultimate UCI bridge.

## UCI backend

Registers `$DF1B-$DF1F`, ID byte `$C9` (`src/net/uci/uci_regs.inc`).
`uci_cmd.s` holds the shared primitives (no zero page — absolute + SMC).
Error codes in `uci_errors.inc`; the load-bearing ones are
`UCI_ERR_NO_SOCKET` (`$88`, OPEN_TCP short-read: firmware never opened the
socket — issue #36) and `UCI_ERR_WAIT_TIMEOUT` (5 s wall-clock bound, #37).
DNS is done by firmware inside TCP_CONNECT; the adapter only copies the
hostname to `uci_host_buf`.

**Every spin-wait is wall-clock bounded** (5 s via CIA1 TOD) and every
caller `bcs` out — see "Design note — bounded timeouts" below. Never add an
iteration-counted wait. The bound is only real because `net_init` calls
`uci_tod_start` first: the CIA's TOD is **halted out of reset** and nothing
in the KERNAL starts it, so until #145 every one of these waits was
unbounded on hardware. VICE runs the TOD from reset, so no emulator test
can catch a regression here — the guard is `tools/uci/boot_check.py`.

### Firmware quirk — FPGA register timing (delay-loop fence)

The UCI FPGA needs a minimum gap after register WRITES regardless of CPU
clock. `uci_fence` (`uci_regs.inc`, OUTER=5, INNER=217, ~85 us at 64 MHz)
follows every write to `$DF1C`/`$DF1D`; reads are unfenced on both UCI
backends (`uci_read_fence`; `UCI_READ_FENCE=1` / `M3_READ_FENCE=1` restore
the old images byte for byte; the trust store's `uci_dos.s` still fences). INNER=217 covers both the
U64E (~38 us floor) and the C64 Ultimate (floor bracketed 51.6 FAIL /
62.9 PASS us at 64 MHz; the symptom below the floor is a silently lost
TCP_CONNECT push → `NO_SOCKET`). 48 MHz (U64E) and 64 MHz (C64U) verified.

### C64 Ultimate notes

Second device: C64 Ultimate "Starlight", `U64_HOST=10.43.23.26` (Ethernet;
10.43.23.158 on WiFi, one DeviceLock key), 64 MHz enum. The notes below were
taken on stock fw 1.1.0; **its firmware is not fixed**, so read `/v1/info`
before a run and name the image next to any C64U figure (a development build
is not a stock baseline). Handled differences:
  - **Set turbo BEFORE reset/run_prg** and settle ~3 s; a runtime speed
    switch (even a redundant config write) loses the next UCI command.
  - Boot must issue some REU DMA or the first TCP_CONNECT is dropped —
    `boot.s` keeps `reu_mul_init` under both profiles.
  - Multiple interfaces: `net_dhcp_acquire` probes iface 0..3.
  - REU ships disabled and there is no `"REU"` cartridge preset — set
    `RAM Expansion Unit: Enabled` directly (runtime-only).

### UCI rig scripts

`tools/uci/` (README there). Need a device (`U64_HOST`, default
192.168.1.81), `c64-test-harness`, and go through `DeviceLock` +
`enable_uci`. Named `rig_*.py`, not `test_*.py`, on purpose (#109/#111).
Scratch DMA addresses come from `_memory_policy.py` (parses
`build/labels.txt`) — never hardcode them. Every rig needing C64 scratch
takes page 3 (`build_policy_and_low_ram_arbiter`, $0334-$03FF, 204 B),
plus $02A7-$02FF with `page2=True`, which no link moves; none carves a
linked-region tail (`tools/test_rig_scratch.py`, all five UCI profiles).

**The acquire budget is `C64_DEVICE_LOCK_TIMEOUT`, default 1800 s**, and
it is one number: every rig here and `tests/rig_ip65_rrnet_hw.py` takes
the lock through `acquire_device_lock()` in `_device_lock_helper.py`, and
`tools/test_device_lock_timeout.py` fails if one grows its own back (it
also pins the malformed-value and progress-window behaviour). The budget
is **not** how long you may queue behind a running rig: the harness's
`acquire` re-arms its deadline indefinitely behind a live, progressing
holder, so the budget only bounds waits it refuses to extend — a wedged
holder, or a *handoff chain*. **The chain boundary is the FOURTH change
of holder identity, not the third**: `_MAX_HOLDER_HANDOFFS` is 3, but the
harness extends while `handoffs <= 3` and its own docstring says
otherwise (a harness doc bug — its WARNING text agrees with its code).
Pinned by `test_the_handoff_boundary_is_four_changes_not_three`; do not
re-derive it from their prose. That case is what several lanes cycling
one U64E *would* produce — the mechanism is lab-measured, no such
timeout has been captured from a real run here — and it is why the old
hardcoded 120 s could fail against a device that was merely busy. A
malformed value is fatal before the device is touched; a wait prints
progress to stderr every 30 s (elapsed, budget, holder PID, lockfile age
with a STALE flag past the 60 s progress window, queue depth), never to
stdout.

  boot_check.py / phase2_check.py / phase3_tcp_echo.py — boot, DHCP, TCP
  rig_http_local.py / rig_http_live.py      — plaintext HTTP
  rig_https_local.py                        — HTTPS vs local TLS 1.3 listener
                                              (DMA'd `http_get` trampoline;
                                              `TURBO_MHZ`, `EXTERNAL_LISTENER=1`,
                                              `DEBUG_CAPTURE`, artifacts under
                                              `$UCI_DEBUG_DIR`)
  rig_https_print_body.py                   — wrapper over rig_https_local
  rig_https_live.py / rig_https_wiki.py      — real servers (github, wikipedia)
  rig_https_banner.py                       — the ONLY rig that executes
                                              `do_https_get` (walks the menu,
                                              reads $0400) — every other HTTPS
                                              rig enters via the trampoline.
                                              Also the only completeness
                                              oracle: `tools/http_body_checks.py`
                                              (exit 78 = inconclusive, #210)
  rig_trust_store.py / rig_trust_policy.py  — TRUSTED-HOSTS.A/B on `/<vol>/c64https-test`
                                              via harness `storage_*`; no
                                              writable volume = exit 2;
                                              `RIG_MODE=local|live|bundle` (bundle =
                                              TRUST_BUNDLE=1 image, `RIG_ONLY`/`RIG_RED`)
  rig_chain_check.py                        — P-384 chain check through the menu, wall
                                              times; `--clock` sets the device clock
                                              (UCI DOS SET_TIME; restored at exit;
                                              a clock that does not hold = 78, only if nothing failed: else 1);
                                              `--unpinned y|n` answers CONTINUE UNPINNED?
  rig_https_bad_finished.py                 — forged server Finished must abort
                                              (`FINISHED_MODE=good` control first)
  bench_ecdsa_u64e.py                       — verify wall-clock sweeps

Traps: `decode_screen()` returns **lowercase** rows (only `screen_text()`
uppercases); at 48 MHz the handshake scrolls the screen, so read it
immediately. Crypto-path rigs call `_device_prep.prepare_device()` and then
`preflight_reu()` — **that order is the contract** (#197): prep is setup,
the preflight is the backstop behind it, and `tools/test_device_prep.py`
asserts the ordering at every call site. Prep configures the REU the
linked profile needs (device config is runtime-only, so REU-Disabled is the
factory default, not another lane's leftovers), sets turbo before the reset,
and logs the device's before/after state to stdout and to
`device_state.json` **in the run's own artifact dir** (each rig passes it;
the `$UCI_DEBUG_DIR` fallback is a base dir the next run overwrites, and is
normally unset) (#212). An exception raised after the lock-time state was read carries it as `.before`; `rig_https_banner.py` and `rig_trust_policy.py` restore from it at exit. **The two probes degrade in opposite directions on
purpose** (#187): an unreadable REU state writes anyway (the write is the
safe action), an unreadable turbo state aborts after one retry (the write is
the `$88` hazard, and skipping it runs the rig at an unknown clock). The REU
*write* can still fail — `set_reu` may PUT a third item, `Cartridge`, which a
C64U rejects — and that is exit 4 with the wedge ladder, never a traceback.
Overrides: `C64_SKIP_DEVICE_PREP=1` (**the dangerous one**: no turbo write,
so the run inherits the previous lane's clock),
`C64_FORCE_TURBO_WRITE=1`. Both skip flags and
`C64_SKIP_REU_PREFLIGHT` share one parser, so `=false` leaves every guard
ON. `preflight_reu()` itself (#97) still writes no
config: a REU-profile build on a REU-disabled device exits 4 in ~2 s instead
of spinning ~44 min. `C64_SKIP_REU_PREFLIGHT=1` bypasses.
**It fails closed (#179)**: a REU setting that cannot be read — a raise, an
unrecognised shape, an empty value — exits 4 too, not a warning.
`c64-test-harness` is an **editable** install from a sibling working tree,
so their merges are our regressions; audit every `get_config_*` call
against their tree, not against memory. Pinned by
`tools/test_reu_preflight.py` (faked client, no hardware). Story in
engineering-notes.

### Device gotchas (read before diagnosing a "wedge")

  - **The `…KEYS ENC1 RX` screen is not diagnostic.** Two causes look
    identical: a real device wedge (`net_last_error=$86`, power cycle at the
    wall) and a REU-profile build with no REU (`net_last_error=$00` — the
    row-fetch DMA no-ops, the X25519 secret is wrong, the first AEAD tag
    fails, and it *spins* for ~44 min). Check `net_last_error`; the REU half
    is now excluded by the preflight above. `$86` is not by itself a wedge —
    it has been seen on PASSING runs (github.com HTTP 200, 2026-08-28) — but
    it is never noise either: the `$DF1C` bit 3 it reports has exactly one
    setter in the FPGA (`command_protocol.vhd`, the `PUSH_CMD`-while-not-idle
    branch), so it always means *our* push was rejected, and a passing run
    that carries one recovered from a real rejected push. A normal
    end-of-fetch cannot set it: the firmware closes on `lwip_recvmsg` == 0 and
    reports `01,CONNECTION CLOSED BY HOST` on the `$DF1F` status channel,
    which touches no status bit.
  - **Lease poisoning**: resetting the C64 with a live firmware socket makes
    `GET_IPADDR` return 0.0.0.0 forever ("REQUESTING DHCP" loop). Only a
    wall power cycle clears it. Rigs therefore let fetches finish and send
    'Q'. Probe DHCP with a fast-boot (onchip) image, never comb.
  - **writemem exhaustion wedge** (fw 3.14d, GideonZ/1541ultimate#686):
    each REST `writemem` leaks a `/Temp` file; after ~15 loads REST and the
    UCI bridge wedge together. c64-test-harness handles it: any default
    `Ultimate64Client` on a leak-prone device sweeps `/Temp` while this
    process holds the DeviceLock (our `_temp_gc.py` is retired).
  - The U64E is a shared device: trust `DeviceLock`, never kill other
    sessions' processes or force-reboot it.

## End-to-end HTTPS status

**Real servers work** (U64E @ 48 MHz): github.com, browserleaks.com, lwn.net
HTTP 200, and en.wikipedia.org's C64 article (760,609 B at v0.6.0) completes
with consumed == Content-Length on both UCI products, comb and onchip, through
`rig_https_banner.py` — the only completeness oracle (it derives the expected
size from the response's own framing, #210, and **sets the CPU clock instead
of inheriting it**: a device left at 1 MHz makes a slow fetch look
truncated). Silent truncation (#211: `http_get` returning `carry=0`/HTTP 200
on a short body, or hanging) is **closed** (2026-09-24, PR #238); the
2026-08/09 truncated sizes and the shipped-path PASS/FAIL pair in the issue
predate that fix. A completeness claim still comes only from that rig's
verdict, never from `carry` or `http_status`. The
local-listener handshake works on both backends (UCI at 48 MHz and 1 MHz;
ip65 in VICE at honest 1 MHz, 25.9 min per fetch at `libs/nistcurves` v0.18.0,
n=1).

Pieces that made real servers possible, each of which the local listener
never exercised:
  - W1 streaming deframer (`src/tls_deframe.s`) for 11-14 record flights;
    W2 streaming Certificate consumer into a 2048 B `cert_buf` (UCI).
  - 512-content records hit a page-dispatch bug in `src/tls_record.s`
    (every local fixture was one byte short of the trigger).
  - Bodies past the 512 B `http_resp_buf` terminate on a 24-bit consumed
    count (`http_body_total`), with `Content-Length` and chunked support.
  - **The wikipedia stall was ours** (commit d9cd021): `net_poll` asked for
    512 B per SOCKET_READ and dropped bytes past the ring's free space —
    a permanent hole on any flight over 4 KB. Now clamped to
    `min(ring_free-1, 512)`. Not a firmware bug.
  - Post-ServerHello drain (see design note) so impatient peers do not RST
    during the multi-minute crypto stall.
  - Cloudflare is out of scope: ignores MFL and enforces a ~15 s deadline.
  - A failed handshake prints `TLS HANDSHAKE FAILED`, plus `SERVER CLOSED
    CONNECTION` when `net_tcp_state` is CLOSED (the peer closed the connection).
    browserleaks.com closes a handshake at 45 s; at older pins uci-onchip
    needed 64 MHz or comb for it; at v0.18.0 a uci-onchip test build completes
    it at 48 MHz. Deadlines and provenance: engineering-notes.

PQ_HYBRID (P5): X25519MLKEM768 handshakes complete on the U64E against a local
OpenSSL 3.6.5 `s_server`, onchip and comb images. Live at release (2026-10-18):
en.wikipedia.org's C64 article on both release images, browserleaks.com (HTTP 200)
and en.wikipedia.org `/` (HTTP 301) on comb. **Wikipedia's key-share choice has flipped both ways** (`$1D`
2026-12-05, `$EC` 2026-12-09): don't rely on it. **browserleaks.com is the
live 11EC target**. github.com and lwn.net do not offer
11EC. Image hashes, make lines and timings: the P5 and C64U sections of
engineering-notes.

Handshake flow, both backends: CH → SH (X25519) → EE, Certificate,
CertificateVerify (P-256 via sibling) → server Finished verified → client
Finished → traffic keys, seq counters reset (§5.3) → GET → response.
Single suite: `TLS_CHACHA20_POLY1305_SHA256`, so the transcript hash is
always SHA-256. The eleven bugs fixed getting here are listed in
engineering-notes ("Summary of recent fixes").

That arrow order is **enforced, not assumed** (#152). Both dispatchers
expand `TLS_HS_SEQ_CHECK` from `src/tls_hs_seq.inc` — the UCI streaming arm
at `@hdr_complete` in `src/tls_deframe.s` and the ip65 arm in `src/tls13.s`
— so they cannot diverge; the macro derives the one legal message type from
`tls_state` (no parallel "expected" byte to drift), and rejects before the
transcript fold. The deframer error codes are `DF_ERR_*` at the top of
`src/tls_deframe.s`, reported in `df_last_err`; the sequence rejection is
**`DF_ERR_SEQ = $07`**. A CertificateRequest is the only RFC 8446-legal
message the gate turns away (this client cannot answer one, so it was
already refused a step later, as `DF_ERR_TYPE = $04`). Test:
`tools/test_hs_sequence.py`.

## Known issues

  - **Sibling archive member names are discovered, never hardcoded.**
    Upstream v0.9.0 made them per-variant; a hardcoded `zp_config.o` means
    the ZP-override object is silently dropped and `zp_ptr2` reverts to
    `$fd` (collides with `zp_temp`/`zp_count`) — runtime corruption, no
    link error. The wrappers `od65`-check the emitted object; confirm in
    `build/labels.txt` if in doubt. The canonical slot name is
    `nistcurves_zp_ptr2` (v0.10.0).
  - **`poly_prod_lo/hi` is a rendezvous, and c64-https owns it** (§8.3:
    whoever provides `ct_mul_8x8` owns its product scratch). If both sides
    define the pair the link *succeeds* with two disjoint pairs and every
    on-chip multiply row is wrong. Guarded behaviourally only: run
    `tools/test_ecdsa_kat_oracle.py` against an **onchip or comb** PRG
    after any change here (REU builds pass regardless).
  - `HTTPS_BODY_TO_REU=1` with `TRUST_STORE=1 PQ_HYBRID=1` does not assemble (`boot.s` range error).
  - **VICE harness gotcha**: anything touching sibling P-256 primitives
    must launch VICE with `-reu -reusize 512`, or `fp_mul` returns
    `a*255*b` and verify fails with no diagnostic. Use
    `tools/_vice_helpers.py::default_vice_config()` (eight suites do;
    `tools/run_all_tests.py` and ~15 others still spell the flags by hand).
    `C64_VICE_NO_REU=1` is the deliberate opt-out for proving the onchip
    image's no-REU claim — never set it on a REU-profile build.
  - **CRYPTO_OVERLAY vs rig scratch**: no rig allocates from the
    `$4200-$5FFF` tail any more (low RAM only, see UCI rig scripts), so new
    tenants there cannot break rig scratch; `tools/test_rig_scratch.py`
    fails any rig that calls a tail allocator. The policy still reserves
    every region in `build/labels.txt`; the harness write guard raises
    `MemoryPolicyError` before the wire.
  - `CRYPTO_HOT` margin under UCI is **per profile**, even between the two
    that share `cfg/c64-https-uci.cfg`: each links a different nistcurves
    archive, and comb's cfg also moves `RODATA`/`CRYPTO_RODATA` out to
    `CRYPTO_OVERLAY`. No backend-wide figure is right. Watch it on every
    pin bump, measuring all three UCI profiles.
  - `http_recv_response`: `Content-Length` (single-SP matcher, **24-bit,
    with a separate `http_cl_valid` flag byte**) and chunked
    (`http_state_body_chunked`, `HTTP_AUX_CODE`; 24-bit chunk sizes)
    supported; body rendered via `ascii_chrout` (case folded, #28);
    `http_resp_buf` keeps raw ASCII. The **`$FFFF` Content-Length sentinel
    this line used to describe no longer exists** — W4 widened the count to
    24 bits and `http_hdr_init` replaced the magic value with `http_cl_valid`,
    precisely so it could not collide with a real length. Do not read the
    two `$FFFF`s as related: the surviving one is the SOCKET_READ no-data
    sentinel (Networking backend ABI), and nothing in `http.s`, `tls13.s`
    or `tls_record*.s` treats any `$FFFF` as end-of-stream. That confusion
    was a live lead on #211 and cost a diagnosis round.
  - `http_recv_body`'s tick budget is **not** a completion signal (#211).
    Its `@recv_no_data` counter used to fall through into the success exit,
    so a body short of its `Content-Length` returned `C=0` with
    `http_status=200`; `http_get` discarded the carry on top of that. Both
    are fixed and pinned by `tools/test_body_truncation.py`. The budget is
    still 65,536 consecutive ticks, which costs ~0.1 s against a socket
    `net_poll` has flagged `NET_TCP_ERROR` (UCI: a non-CONNECTED socket
    makes `net_poll` a 6-cycle RTS) and ~87 minutes against a healthy but
    silent one — one predicate, two costs, and the reason the same defect
    was seen both as a fast false success and as a hang.
    **The verdict is only visible to a caller that checks it, and no
    shipped in-PRG caller does**: `http_get` has no in-PRG caller at all
    and `boot.s` ignores `http_recv_body`'s carry, so the menu path still
    renders a truncated body as a normal result. The fix is what lets a
    rig go red; wiring the UI to it is separate, unfinished work. It also
    recovers no lost bytes — the truncation has its own cause.
  - **New tails in `http.s` go in `HTTP_AUX_CODE2`, not `CODE` and not
    `LOADER_OVERFLOW`.** Both wrong homes link cleanly on the default
    target: `CODE` is ip65's LOADER, which is nearly full, and
    `LOADER_OVERFLOW` lands in ip65 `NET_CODE`, whose tail is a **joint
    budget with `HTTPS_TARGET_RODATA`** — #211's ~27 B verdict routine
    there broke `HTTPS_HOST=en.wikipedia.org` on both ip65 profiles.
    `HTTP_AUX_CODE2` is the documented home for `http.s`'s jsr-only
    helpers and lands in `CRYPTO_OVERLAY` on both backends. **Before
    adding to ip65 `NET_CODE`, build the wikipedia target** — the default
    target's bytes free will not tell you, and neither will PRG size.
  - **Region margins are measured, never written down**:
    `python3 tools/measure_margins.py` reads free bytes per region off
    `build/c64-https.map` against the linked cfg's MEMORY block; `--build`
    does every profile it knows (the `rig_https_wiki.py` target on both ip65
    profiles included), each table stamped with its PRG sha256; it exits 1 on a failed
    link (ld65 still writes the map). Margins are per
    profile — never carry a figure from one to another.
  - 'Q' zeroes only the spans in `src/session_scrub.s`: a new secret buffer outside every span is silently left in RAM (add a SPAN).
    After 'Q' BASIC owns $0801-$9FFF (the image): SYS re-entry is valid only before BASIC allocates anything (variables, strings, LOAD), and BASIC is unusable after such a SYS returns; rigs park the CPU (JMP *) or type only further SYS lines.
  - `tls_handle_certificate` (in-place route: ip65, UCI in-place dispatch) requires `msg_len == list_len + 4`, the first entry inside the list (`list_len >= data_len + 5`) and, on ip65, the message inside `tls_rec_len`; every length is the server's, none may be trusted alone.
    Pins: `tools/test_hs_gate_pins.py` [4]/[4b], mutants B1-B7/C1-C7 in `tools/mutate_hs_gate_pins.py`.
  - `net_tcp_set_recv_cb` is an RTS stub. Boot banner: `rr-net` under ip65,
    `UCI NETWORKING` under UCI — `boot_check.py` asserts both.

### ClientHello shape

UCI CH is sectioned (`CH_SECTIONED`, follows `TLS_STREAM_DEFRAME`): `tls_ch_ks_ptr/len` (16-bit, BSS, one-shot) name a bulk key-share that `tls_ch_send_sections` streams from its own buffer between the head and tail staged in `tls_rec_buf`, as ONE record; 0 = classic X25519-only hello (every build without PQ_HYBRID). Under PQ_HYBRID=1 `tls_connect` arms it itself (`pq_connect_prep`, `src/crypto/pq_hybrid.s`: DRBG seed, KeyGen, dk zeroed at once, ek in `cert_buf`; 11EC = ek || x25519, then 001D also offered); no caller arms anything. The sender clears it on every exit. HRR random -> `tls_sh_err=$01` (both backends). Test: `test_tls_handshake.py` [2d-2k], [3d].

Classic ServerHello (no PQ_HYBRID): `tls_parse_server_hello` takes one shape only, a 90 B message alone in one record (empty session id, `supported_versions` + x25519 `key_share`, either order); the parser refuses anything else with `tls_sh_err` (an alert or a non-handshake record never reaches it and leaves 0). Test: `test_tls_handshake.py` [3r].

PQ_HYBRID ServerHello (P4): `pq_sh_feed` streams the SH across any number of plaintext records (`pq_hybrid.s`; `tls_parse_server_hello` is assembled out), 11EC needs exactly 1,120 B = ct 1,088 (into `cert_buf`) || x25519 32; ct must be Decapsed (`pq_sh_decaps`, before the X25519 mult) before anything writes `cert_buf`. unsolicited SH extensions and a malformed/oversize record header while waiting for the SH are refused (fail fast, `$0D`/`$0E`); KeyGen and Decaps end with `pq_mlkem_scrub` (polys + `$B100` window zeroed); `tls_sh_err` codes `$01-$0E` are in `src/constants.inc`; `tls_kex_group` ($1D/$EC) picks the key-schedule IKM in `tls_derive_handshake_keys` (P5: $EC = the 64 B `tls_mlkem_ss || tls_shared_secret` concatenated in `input_buffer`, ML-KEM first; else the 32 B x25519 secret) and both secrets, the concatenation and `hkdf_extract`'s copy are zeroed right after the extract; seed + ss are one scrub span. Tests: `tools/test_pq_sh.py` (fast), `tools/test_pq_kem.py` (KeyGen/Decaps/tls_connect), `tools/test_pq_keyschedule.py` (hybrid IKM vs host HKDF, zeroing), oracle `tools/pq_keylog_check.py --state` (hardware: the C64's application traffic secrets vs `openssl s_server -keylogfile`'s `*_TRAFFIC_SECRET_0`, gated on `tls_reached_connected`).

### VIC-II blanking — worth 6.3%, not the fleet's "20-25%"

`src/vic.s` `vic_blank`/`vic_unblank` wrap the two X25519 scalar mults, the
`ecdsa_verify` dispatch, and (comb only) the `ec_precompute_256` boot pass
— nothing else, so the CH/SH/HK1/KEYS/ENC1/RX progress markers stay visible
(they are the field diagnostic). The dispatch arms are `jsr` + `php`/`plp`
so the verify carry survives the unblank; the precompute needs no such
guard (no return value). The precompute is the one blank long enough to
look like a hang, so `boot.s` recolours the border ($D020 = $0B dark grey,
restored to the $0E constant) across it: with DEN clear the whole display
is border colour, so that — not the banner it prints first — is the
persistent "working" signal. Both writes are at the call site, not in
`vic.s`, so the mid-handshake blanks keep the markers untouched, and they
run under `VIC_BLANK=0` too, which keeps that A/B control clean.

Measured: 6.35% (VICE, 1 MHz), 6.60% (U64E 48 MHz, REU profile), 6.78%
(U64E 48 MHz, onchip, n=3), vs 6.31% from first principles (25 badlines ×
~43 cyc / 17,045-cyc NTSC frame). **Badline DMA taxes the bus, not the
CPU**: the fraction is flat across clock and profile — turbo does not
shrink it and the REU DMA floor does not dilute it. The sibling repos'
"20-25%" is a sprite-DMA figure and is wrong ~3.5x for text mode. Full
sweep tables in engineering-notes.

### ECDSA P-256 verify wall-clock

Model: `T(f) = D + C/f`. The REU profile has a row-fetch DMA floor anchored
to the ~1 MHz bus (~16 KB per `fp_mul`; ~42-56 s at v0.6.0); onchip and comb
have none, and comb needs REU bank 2 and a boot precompute.

At the pin (`libs/nistcurves` v0.18.0), U64E, fw 3.15a bench image
(b0aef6add, core 1.51), 2026-12-28, means in seconds, v0.17.0 -> v0.18.0:

  | measure (n)                              | onchip          | comb           |
  |---|---|---|
  | verify only, 48 MHz (3)                  | 27.60 -> 11.63  | 15.50 -> 10.87 |
  | verify only, 16 MHz (3)                  | 81.52 -> 34.07  | 45.46 -> 31.76 |
  | handshake + GET, local listener, 48 (3)  | 49.30 -> 34.37  | 38.83 -> 33.67 |
  | P-384 chain check, wikipedia, 48 (2 / 3) | 97.74 -> 47.24  | 92.55 -> 42.09 |
  | boot precompute, 48 MHz (2)              | —               | 42.22 -> 33.52 |

Verify = shipped images, RFC 6979 vector, screen blanked. The handshake rows
are `HTTPS_SNI` test images and the chain rows `TRUST_STORE_DIR` test images,
not the shipped ones. Onchip handshake + GET at 1 MHz: 1,603.3 s (n=1,
v0.18.0 only). ip65 + onchip fetch, VICE honest 1 MHz: 1,552.7 s (25.9 min;
n=1, `HTTPS_PORT` test image).

**What comb buys at 48 MHz now**: verify 1.07x faster than onchip (also at
16 MHz), handshake + GET 1.02x, chain check 1.12x. It costs an REU and the
33.5 s precompute at every boot (35.3 s from SYS to the menu).

Not re-measured at v0.18.0; each row is at the pin it names, and none of them
is current. No crossover clock has been re-measured: at the pin, 16 and 48 MHz
(U64E) and 64 MHz (C64U, preview firmware) were timed, comb faster at each.
C64U 64 MHz, onchip / comb: verify 8.69 / 8.07 s (release images, median,
n=3), handshake + GET, local listener, 25.8 / 25.1 s (test builds, mean, n=3).

  | verify only, older pins            | 16 MHz | 48 MHz | 64 MHz |
  |---|---|---|---|
  | REU profile (U64E), v0.6.0         | 81.6   | 59.2   | n/a    |
  | C64U comb, v0.6.0                  | —      | —      | 12.4   |

  | handshake + GET, older pins   | 1 MHz  | 48 MHz | 64 MHz |
  |---|---|---|---|
  | U64E REU, v0.6.0              | 1157.7 | 80.8   | n/a    |
  | C64U onchip (post-#74)        | —      | 44.6   | 33.7   |
  | C64U comb, v0.6.0             | —      | 38.4   | 31.0   |

  The 48 MHz REU handshake was carried to 82.1 s (v0.9.1) and 82.4 s
  (v0.10.1), n=1; the +1.6% from v0.6.0 is v0.7.0's public-key validation.
  ip65 + onchip, no REU, VICE honest 1 MHz, older pin: **2,159.7 s
  (36.0 min)**, verify stretch 1,416.7 s, X25519 ~326 s each, measured on the
  retired in-tree X25519. The sibling that replaced it (#245) is slower:
  `bench_x25519.py` 366 s vs 242 s in-tree onchip.

The U64E's REU DMA is 10-13% slower than the
C64U's; the CPU path is at parity. `tools/uci/bench_ecdsa_u64e.py` is the
protocol; n=1 rows bracket, n>=3 rows measure; 2-point fits are
ill-conditioned. A "+12% comb gap" between devices recorded earlier closed
on re-measurement — do not attach mechanisms to deltas without checking
magnitude first.

### Design note — bounded timeouts must use wall-clock time

Fences make per-iteration cost scale with CPU clock while the FPGA does
not, so an iteration budget ample at 1 MHz collapses at 48 MHz (branch
`feat/net-drain-abi` broke DHCP exactly this way). `uci_wait_idle` is the
template: sample CIA1 TOD (HOUR $DC0B latch → TENTHS $DC08 unlatch), bail
after 50 tenths transitions with C=1 + `UCI_ERR_WAIT_TIMEOUT`, state in
two SMC bytes. `uci_wait_not_busy`, `uci_drain_resp`, `uci_drain_status`
and `uci_push_wait` all follow it; all 22+ call sites `bcs` out.

A wall-clock bound needs a wall clock that is *running*: `uci_tod_start`
(#145). Measured on the U64E at 48 MHz once it does — TOD/wall rate 0.996
(the "5 s" budget is 5.02 s, and turbo does not shrink it, which is the
whole point), and the longest bounded wait observed across four full
github.com handshakes is **one tenth**. The budget is ~50x the worst real
wait, but a `$89` has been seen in the field on a passing run, so it is
reachable; re-measure before tightening it.

### Design note — the post-ServerHello drain, and why its budget is per-backend

`tls13.s` drains the network after ServerHello because ip65 sends no MSS
option and ACKs only when polled: without it the flight tail sits unACKed
through minutes of crypto and impatient peers (macOS: ~54 s) RST, which
surfaces minutes later as client Finished into a dead socket
(`tls_state=$FF`, `tls_read_seq=4`). Budget lives in
`src/net/<backend>/net_tuning.inc` (`NET_SH_DRAIN_OUTER/INNER`): ip65
8×250 (validated; do not shrink without the VICE e2e), UCI 1×16 — a UCI
`net_poll` is a full firmware round-trip costing **~40 ms** regardless of
clock, and #71's unconditional 2000 polls cost UCI 80 s (#73/#74). Keep
INNER non-zero (0 means 256). Open: polling *inside* long crypto for
flights larger than the TCP window, and an idle-based bound.

## Memory layout

UCI (`cfg/c64-https-uci.cfg`, W1 hot/cold split — the reference):

  $0801-$1FFF  LOADER              BASIC stub + boot + HTTP + net wrapper
  $2000-$3B65  NET_CODE            UCI adapter + LOADER_OVERFLOW + TLS_CODE
                                   + CRYPTO_AUX_CODE
  $3B66-$41FF  NET_BSS_TAIL        NET_BSS_TAIL segment (deframer/viewer BSS;
                                   PQ_HYBRID: `tls_pq_seed` + `tls_mlkem_ss`,
                                   96 B, one scrub span), then free. NOT `BSS_TAIL` and NOT `UCI_BSS`
                                   — both are elsewhere (below, and
                                   CRYPTO_HOT). Read the map.
  $4200-$5FFF  CRYPTO_OVERLAY      7.5 KB. Resident tenants in every UCI
                                   build: TLS_DEFRAME_CODE (~1.4 KB),
                                   CERT_BUF_BSS (2,048 B, pinned at $4200;
                                   LIB_NISTCURVES_P256_BSS shares it —
                                   P256_SCRATCH_UNION, #68's ip65 rule; so
                                   nothing may read cert_buf after
                                   CertificateVerify or run from it and
                                   call ecdsa_verify), HTTPS_TARGET_RODATA,
                                   x509_name; comb adds RODATA/LIMLEE_BSS
                                   (small tail — the rigs' scratch).
  $6000-$9FFF  CRYPTO_HOT          resident code + rodata + small BSS
  $A000-$BFFF  CRYPTO_COLD_SHADOW  large BSS (RAM under BASIC ROM, $01=$36);
                                   BSS_TAIL pinned at $A000 (`tls_rec_buf`,
                                   548 B), overlaid by the X25519 field
                                   buffers (`X25519_SCRATCH`, #245 — dead
                                   across both scalar mults, asserted in
                                   `x25519_tables.s`); X25519_TABLES (2 KB)
                                   pinned at $B100 (dead gap below it);
                                   TABLES_BSS pinned
                                   at $BA00 so sqtab lands at $BC00
                                   (LIB_SHARED_SQTAB_BASE, asserted
                                   post-link)
  $C000-$CFFF  (no region)         TCP ring by equate (PQ_HYBRID: first 2,400 B = ML-KEM dk scratch); not in the PRG,
                                   except comb's COLD_IMAGE (cold bank)
                                   — the PRG ends $BFFF; comb with the
                                   cold bank (COLD_BANK=1) ends $CFFF
  $D000-$DFFF  I/O                 (PQ_HYBRID: LIB_MLKEM_POLY_BSS in the RAM
                                   under it, $01=$34, file="")
                                   never in the PRG: a KERNAL LOAD would
                                   store into the registers (#288,
                                   `tools/test_prg_io_range.py`)

PQ_HYBRID=1 adds three `file=""` areas to the uci cfgs (`cfg/c64-https-uci.cfg`
serves uci-onchip; `-onchip-cold.cfg` comb; `-onchip.cfg` comb COLD_BANK=0):
`MLKEM_CODE_RAM` $E000-$FDFF (code+rodata; KERNAL out),
`MLKEM_POLY_RAM` $D000-$DFFF (4,096 B polys), `MLKEM_BSS_RAM` $B100-$BBFF
(over X25519_TABLES + the $B900 hole + mul_dma). Rules:
ML-KEM never interleaves with X25519 or fp_mul, and **every ML-KEM call group
needs `mlkem_arith_init` first** (its 1 KB of mod-q tables live in that
window, which X25519 rebuilds over): the wrappers do both, and
`test_mlkem_placement.py` fails on any source outside `mlkem_link.s` naming a
symbol the map places in $E000-$FDFF.
The `mlkem_arg_*` block is in that window too: fill it after the last X25519.
All pinned in `src/crypto/mlkem_link.s`; scrub spans in `session_scrub.s`.

ip65 (`cfg/c64-https-ip65.cfg`):

  $0801-$1FFF  LOADER
  $2000-$3FFF  NET_CODE            ip65 blob + LOADER_OVERFLOW +
                                   CRYPTO_AUX_CODE2 + HTTPS_TARGET_RODATA
  $4000-$4F8B  NET_BSS             blob's BSS (live at runtime, EMPTY to ld65)
  $4F8C-$5FFF  CRYPTO_OVERLAY      4,212 B: TLS_CODE + CRYPTO_AUX_CODE +
                                   HTTP_AUX_CODE + HTTP_AUX_CODE2
  $6000-$9FFF  CRYPTO_RESIDENT     code + rodata, never crossing $A000
  $A000-$BFFF  CRYPTO_COLD_SHADOW  BSS; `cert_buf` (1,536 B) pinned at $A000
                                   and unioned with LIB_NISTCURVES_P256_BSS
                                   (`SCRATCH_UNION`, #68 — disjoint lifetimes,
                                   capped so growth is a link error) and
                                   with the 2 KB X25519 tables
                                   (`X25519_TABLES_UNION`, #245, rebuilt per
                                   scalar mult); `tls_rec_buf` pinned at
                                   $A800 under `X25519_SCRATCH` as on UCI
  $C000-$CFFF  TCP_BUF             4 KB ring for the ip65 callback

ip65 is essentially full, and the onchip profile (the shipped product) is
the one to size against: its `CRYPTO_RESIDENT` is tighter than the REU
profile's. PRG size is not a headroom gauge. **CRYPTO_OVERLAY and
CRYPTO_RESIDENT are ADJACENT ($4F8C-$5FFF and $6000-$9FFF), so they are one
pool, and no amount of shuffling segments between them creates space** —
that is why the contiguous-region cfg restructure is only worth the
boundary fragmentation it recovers. The other free blocks are not
reachable from the pool: NET_CODE's tail is the `HTTPS_HOST`/`HTTPS_PATH`
budget, and CRYPTO_COLD_SHADOW's only gap is the dead span below the
pinned TABLES_BSS ($BA00).

  - `http.s` is **not** in `LOADER_OVERFLOW`; its tenants are `boot.o`
    and `vic.o`. W4 moved `http.s`'s share out to
    `HTTP_AUX_CODE` (`src/http.s`, grep "W4: moved from LOADER_OVERFLOW").
  - `src/loadaddr.s` (PRG load address) and `src/exports.s` (promotes
    equates to `labels.txt`, incl. `cert_buf_size` — rigs must read it, not
    hardcode 2048/1536) are intentional stubs; ip65-only exports live in
    `src/net/ip65/exports.s`.
  - **Server name validation is UCI-only** (`src/x509_name.s`, 491 B, SAN
    dNSName only, leftmost-label wildcards, no-SAN rejects). It tail-calls
    from `x509_extract_pubkey`'s success exit so its carry *is* the result.
    ip65 has nowhere to put 491 B, and dropping wildcards would break
    wikipedia; ip65 cannot reach a real server anyway. Verified on hardware
    at 48 MHz on both UCI profiles.

## Packaging

`make package` → `dist/` (gitignored). Three products, `make clean`
between each, matrix in `tools/package/_common.sh`:

  c64-https-ip65-onchip.prg   stock C64 + RR-Net, no REU, no turbo
  c64-https-uci-onchip.prg    turbo, no REU                          (TRUST_STORE=1 PQ_HYBRID=1)
  c64-https-uci-comb.prg      turbo + REU (needs bank 2 + boot precompute; TRUST_STORE=1 PQ_HYBRID=1)

Since v0.6.0 both UCI products are `PQ_HYBRID=1`; no classic UCI image ships
any more (build one by omitting `PQ_HYBRID=1`). `ip65-onchip` stays classic.

REU-profile images were retired (curation; they were fastest below ~18 MHz at
v0.6.0, not re-measured, and onchip at 16 MHz now verifies in 34.1 s against
that profile's old 81.6 s;
one line in `PACKAGE_VARIANTS` to restore). **That line is a
security-relevant decision, not just a curation one.** Measured
`LIB_NISTCURVES_REU_BANKS_USED`: `$0000` for both shipped onchip products,
`$0004` for uci-comb, and **`$0003` for the two REU profiles** — they do
library REU DMA, so restoring one restores an image exposed to the
SPEC §8.2 REU DMA settle fix (libs/nistcurves v0.12.0). Check the pin
covers it before adding the line back. One product per .d64. The
listener `c64-https-listener.py` is a single self-extracting file with no
third-party deps; it needs an `ssl` with TLS 1.3 (macOS `/usr/bin/python3`
is LibreSSL and cannot serve this client) and `--selftest` proves the path
with `openssl s_client -ciphersuites TLS_CHACHA20_POLY1305_SHA256`.

`make package-verify` rebuilds and compares **PRG** hashes, reads each PRG
back out of its .d64 with `c1541`, boots each image in VICE through a
real serial LOAD under true drive emulation (#288 — a poll that halts the
6510 between reads must `resume()` AFTER reading, or the load "never
finishes"), and runs the listener selftest. A failed variant yields a partial release with an
`!! INCOMPLETE RELEASE !!` MANIFEST block, and the gate cannot pass
vacuously (zero checks = fail; any `SKIP_*` = `PARTIAL VERIFICATION`).

## Smoke tests

  tools/test_entropy.py, test_hkdf.py, test_chained_hmac.py,
  test_keyschedule_steps.py, test_tls_transcript.py (digest-so-far with
  HMAC interleaved, vs hashlib), test_tls_handshake.py, test_http.py,
  test_x509.py, test_http_body_checks_unit.py (pytest testpaths; the #210
  body-completeness oracle plus `decide_exit`, the rig's whole exit-code
  decision, one red case per branch; mutation-proven by
  `tools/mutate_http_body_checks.py` — **run it rather than quoting its
  count here**, and note it mutates `src/http.s` too), test_x509_name.py (**its vector count is conditional —
  never quote one without the condition.** 11 synthetic vectors always run
  (5 accept / 6 reject); +6 against live CA leaves fetched from wikipedia /
  github / lwn, which `X509_NAME_OFFLINE=1` or being offline drops; +6
  against `tools/https_e2e/certs/server.pem`, which a fresh clone does not
  have — it is gitignored listener output, minted on demand by
  `tools/https_e2e/ensure_certs.py`. So **17 / 9 on a fresh clone with
  network, 23 / 12 once the certs exist**, 11 / 6 with neither (all three
  measured 2026-08-31). The trap: both optional sets have the *same*
  3-accept/3-reject shape, so 17 / 9 is produced two different ways —
  fresh clone + network, and certs-present + `X509_NAME_OFFLINE=1` — and
  the printed total tells you neither which sets ran nor whether the
  real-cert path was covered. Read the per-vector lines. The suite also
  reports a missing *cert* as "openssl unavailable" even with openssl on
  PATH, which is how an earlier miscount survived. On a non-uci build it
  exits **2** with a CANNOT RUN message, not 0 — that is the behaviour to
  copy, along with `test_x509.py` (missing labels counted as failures) and
  `test_finished_verify.py` (missing label = FATAL)),
  test_curve_refusal.py (P-384 / RSA / Ed25519 leaves, a 0x0503
  CertificateVerify and a malformed-DER 0x0403 signature refused),
  test_certverify_der.py (the CertificateVerify signature is strict DER with
  exact lengths, `ecdsa_parse_der_sig`; accepts and refusals, mutants Q1-Q18, R7
  in `mutate_hs_gate_pins.py`),
  test_hs_gate_pins.py (ip65 #152 sequence gate; #153 zero-ECDH abort at
  `tls_recv_server_hello`; PQ call site in `test_pq_kem.py` [9]; mutants
  `tools/mutate_hs_gate_pins.py`), test_finished_verify.py (18 cases), test_ecdsa_kat_oracle.py
  (6 vectors incl. 3 negative), test_tls_deframer.py, test_x25519.py.

`tools/run_all_tests.py` is the aggregate runner, and **its suite list
lives in `SUITE_ORDER` in that file, not here** — the sentence that used
to stand in this spot named two omissions when there were four, both
security suites among them (#169). Pinned rather than restated: every
`tools/test_*.py` with a module-level `run_tests()` is either in
`SUITE_ORDER` or in the same file's commented `UNDISPATCHED_SUITES`, and
`tools/test_runner_coverage.py` asserts that by AST (5 checks, no build,
no VICE). It is still not an "all pass" runner — a suite that is a
standalone `main()` with no `run_tests()` cannot be dispatched as written
and the guard does not reach it (`grep -n '^def run_tests' tools/test_*.py`
separates the two); run those individually. `tools/test_cold_bank.py` and
`test_cold_bank_vice.py` are such scripts, in neither pytest nor the runner:
run both by hand after touching the cold bank or a comb cfg. `hs_sequence` needs
`tls_deframe_pump`, so it is an accounted SKIP unless you run the runner
as `BACKEND=uci python3 tools/run_all_tests.py`. **`pytest` is not the
runner**: suites take
`(transport, labels, seed)` positionally. `pytest.ini` pins `testpaths` to
the pure-logic modules — **that list is the enumeration; read it there, not
here** — and `tools/test_pytest_boundary.py` proves it is exactly the set
pytest can run, in both directions; its section 5 also shape-checks #178
(skips and verdicts via `tools/_skip_policy.py`, blind spots listed there).
Both rig dirs (`tests/`, `tools/uci/`)
are `rig_*.py` and in `norecursedirs`, and each exits 5 on its own. A bare
`pytest` at the root is green; the total is not quotable, because it tracks
`testpaths` *and* the build state. Run it rather than citing a number, and
the six `test_uci_*` modules ignore `build/`: `conftest.py` points them at
a fresh private `BACKEND=uci` build (#302), so bare `pytest` is green on any
`build/` and sees source edits `build/` has not. It lives in
a per-process `$TMPDIR/c64-https-pytest-uci-*` (parent override
`C64_PRIVATE_BUILD_ROOT`; removed at exit (a killed run's dir is swept by the next run), so parallel runs are safe; standalone `python3 tools/test_uci_*.py` reads `build/` unless `C64_UCI_BUILD_DIR` names another; the working tree copied via `git ls-files`
(tracked + untracked-unignored), cold `make` every run, needs `git` and a
toolchain). A failed build is a pytest ERROR carrying make's output;
`C64_UCI_TESTS_OPTIONAL=1` makes it a loud skip, never a `build/` fallback. The
ip65-only label-export check is `tools/check_ip65_build_exports.py`, run by
`run_all_tests.py` on an ip65 build.

Negative-path coverage exists because an audit found the Finished-mismatch
abort had no test: `test_finished_verify.py` (VICE, carry-latching stub)
and `rig_https_bad_finished.py` against `tools/https_e2e/evil_listener.py`
(hand-rolled TLS 1.3 server flipping one bit of `verify_data` *before*
encryption; stock `ssl` cannot produce this). Oracle: `tls_last_state=6`.
Test-suite blind spots found by mutation are listed in the notes.

`tools/check_upstream_pins.py [--json|--strict|--worktree]` reports pin
drift per submodule. **Never read pins off `git submodule status`** — it
ignores lightweight tags (c64-x25519's v0.6.0) and reads as "N commits past
a release".

### VICE ip65 rig (hardware-free e2e)

`tests/rig_vice_https_macos.py`: full HTTPS over emulated RR-Net in VICE
against a host listener (`E2E_PROFILE=reu|onchip`, `E2E_NO_WARP=1`,
`HTTPS_PORT`). Needs an ip65 PRG, a pcap-capable VICE
(`/opt/homebrew/opt/vice-eth/bin/x64sc`, keg-only patched build from
c64-test-harness `scripts/build-vice-eth.sh`, `--check` = 0 current / 1 stale
/ 2 not built — stock macOS builds gate pcap on euid 0 and segfault), BPF access via the `access_bpf` group (ChmodBPF;
the rig test opens `/dev/bpf0` O_RDWR), and the feth pair + 10.0.65.1 +
dnsmasq from the host helper `sudo -n /usr/local/libexec/c64-harness/c64-https-rig-up.sh`
(not in this repo; pid `/var/run/c64-harness/dnsmasq.pid`). The rig runs
it itself when the network half is down and runs `…-rig-down.sh` at exit
only if it brought the rig up. VICE
3.10 SDL2 warp caps at ~1.2x. macOS Local Network privacy can silently
block the listener; the preflight probes for it.

### Physical RR-Net rig (real CS8900a silicon)

`tests/rig_ip65_rrnet_hw.py`: the same fetch over a REAL RR-Net cartridge
in the U64E's cartridge port, cabled straight to a USB-Ethernet NIC on the
Mac. The PRG is loaded over the U64's REST interface; nothing about the
network path goes through the Ultimate. Segment is **10.0.66.0/24**, from
the host helper `sudo -n /usr/local/libexec/c64-harness/rrnet-rig-up.sh`
(not in this repo, shared with c64-wireguard; it picks the NIC by MAC and
writes its name to `/var/run/c64-harness/rrnet.iface`; every up restarts
dnsmasq with empty leases and log). It is deliberately not the feth rig's
10.0.65.0/24, so both can be up at once. dnsmasq pins
`00:0e:3a:64:64:64 -> 10.0.66.200` and answers for `www.foo.invalid` only;
the rig reads those values from the installed helper (`rig_const`). The
rig runs the up helper when the segment is down and `rrnet-rig-down.sh`
at exit only if it brought it up. It also runs its own capture on that
NIC, `tcpdump -n -s0 -U -w /tmp/rrnet-https-<time>.pcap` (both flags
load-bearing), with no sudo: BPF access is the `access_bpf` group
(ChmodBPF). `RRNET_PCAP=<file>` uses a capture you started instead. So a
run needs nothing by hand. Stock 1 MHz, ~40-80 min.

  - **Every wire and memory verdict is a pure function** in
    `tools/ip65_hw_checks.py`; `tools/test_ip65_hw_checks_unit.py`
    (pytest testpaths, no hardware, ms) proves each alarms on a known-bad
    input, and `tools/mutate_ip65_hw_checks.py` breaks each one to prove
    the suite goes red. Adding a `check_*` without a red case fails that
    suite by introspection. **The rig is not judgment-free, though**: the
    verdicts it delegates to `ip65_hw_checks.py` sit beside its own
    `RES.check()` assertions (screen scrapes, config writes, the clock
    assertion, the listener probe, the selftests), which have no red case
    — count both in the file rather than quoting a number. Do not
    attribute a run's whole check count to the cartridge: the host-side
    group touches neither the cartridge nor the 6510.
  - Two stations on the cable and the Mac is one of them, so every wire
    assertion discriminates by **Ethernet source address**; a third MAC
    is a hard failure. The cleartext-absence check needs a positive
    control (the SNI hostname, which TLS 1.3 leaves in the clear) or it
    reports INCONCLUSIVE, and the rig exits 78 for that, never 0.
  - **Load the PRG chunked and verify it before SYS.** A single
    `write_memory` of the 47 kB image lands in 0.22 s and comes back with
    one wrong byte at a random offset (measured n=2, U64E fw 3.15 fork);
    `write_bytes` takes ~33 s and is exact. Also: $0801/$0802 are zeroed
    by the device ~2-5 s after READY. with no write involved. And
    `client.run_prg` would deselect the cartridge (harness #217).
  - Only $0801-$9FFF is verifiable from the host — the image's
    $A000-$BFFF tail is BSS zero fill and reads back as the BASIC ROM
    until `boot.s` banks it out. `check_shadow_ram_readable` is what
    tells a ROM read from a RAM read; run it before believing any $A000+
    value.
  - This rig does NOT call `enable_uci` (the only one that does not): the
    UCI command interface is a second consumer of the same expansion bus,
    and an RR-Net run does not need it. Its value is read and reported,
    never written.
  - **A green run here does NOT mean the ip65 product validates server
    names.** `src/x509_name.s` is UCI-only (see Memory layout), so the
    ip65 image accepts any certificate that chains-free-verifies,
    whatever name it carries — this rig fetches from a local listener
    presenting a self-signed leaf and asserts nothing about the name in
    it. Do not cite this run as coverage of that gap; it is the gap.
  - What one passing run covers: one clock, one device, one cartridge,
    one local listener, and an image differing from the shipped one only
    in `HTTPS_PORT`.
  - `TURBO_MHZ=48` runs the same image at turbo — an experiment, not a
    product check; the default stays 1 MHz because that is the clock the
    product ships at. **Measured 2026-09-06: 43.1 s 'G' to close against
    1,979 s at 1 MHz (46x), CS8900a fine, DHCP on the automatic
    attempt.** `tls_state` holds CONNECTED only until `tls_close`, a
    window one 48 MHz poll can miss, so `check_tls_connected` decides on
    the `tls_reached_connected` latch (#204), read inside the lock before
    any reset; the sampled maximum is corroboration only.
  - **CIA timers are realtime under turbo** — 1023.2 ticks/wall-s at
    1 MHz vs 1022.9 at 48 MHz, ratio 1.000, both within 0.05% of NTSC
    phi2/1000. So ip65's `timer_read` (CIA2 timer B, 1000-cycle cascade)
    keeps its ~15 s DHCP budget at any clock, and no 1 MHz assist is
    needed for that. Do NOT re-derive this from the CIA1 TOD figure in
    the bounded-timeouts design note: different clock domain.
    Reproducer: `tools/probe_cia_timer_rate.py`.
