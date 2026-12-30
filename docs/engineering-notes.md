# c64-https — engineering notes (full history)


This is the unabridged former CLAUDE.md: every measurement, failed hypothesis
and post-mortem, kept verbatim. The terse reference is the repo-root
`CLAUDE.md`; come here when it says "see engineering-notes". Section names
below match the ones CLAUDE.md cites.

TLS 1.3 / HTTPS client for the Commodore 64, assembled with ca65/ld65 and
delivered as a single PRG. Networking is provided by the ip65/RR-Net stack
(prebuilt blob at $2000). All crypto is hand-written 6502 tuned to fit
under the BASIC ROM shadow at $A000.

This file is the load-bearing "how does this hang together" reference.
Keep it terse.

## Build

Dependencies:
  - `ca65`, `ld65` from cc65
  - GNU make
  - VICE (`x64sc`) only for `make run` / the test harness

First build in a fresh clone or worktree (ip65 backend only — the UCI
backend needs none of this):

    git submodule update --init --recursive
    make ip65-libs        # once per clone — `make` will NOT do this for you
    make                  # builds the ip65 blob, then the PRG

Verified from a genuinely fresh `git clone` on 2026-08-15: those three
commands produce a 47,105 B `build/c64-https.prg` with no extra step.

`ip65-build/ip65-c64.bin` is a **gitignored local build artifact**
(`.gitignore` line `ip65-build/*.bin`; `git ls-files ip65-build/` returns
only `ip65.cfg` and `ip65_stub.s`), *not* a committed file.

**Plain `make` builds the blob, and since the `ip65_blob.o` dependency
edge landed it does so in the right order.** The history is worth
keeping, because both of the previous descriptions in this file were
wrong and the second one was wrong in a way that would have re-broken
fresh clones.

`$(IP65_BIN)` has always been a real prerequisite of the PRG (it is in
`PRG_DEPS`) with a real rule (`$(IP65_BIN):` in the Makefile). But
`src/net/ip65/ip65_blob.s` pulls the image in with a ca65 `.incbin`,
which make's dependency graph cannot see, so nothing ordered the blob
rule *before* the object that consumes it. From a clean `build/` make
assembled `ip65_blob.o` first and died:

    src/net/ip65/ip65_blob.s(22): Error: Cannot open include file
    '../../../ip65-build/ip65-c64.bin': No such file or directory
    make: *** [build/net/ip65/ip65_blob.o] Error 1

That is issue #89's fresh-clone failure. It is now fixed at the source
rather than documented around — the Makefile states the missing edge:

    build/net/ip65/ip65_blob.o: $(IP65_BIN)

(The transcript above is as captured. The operand has since changed —
#116 made it a bare `ip65-c64.bin`, see the worktree entry below — so
today's message names that instead. The ordering defect it illustrates
is independent of the spelling.)

**Proven from a genuinely fresh clone**, 2026-08-15: `git clone` into a
scratch dir, `git submodule update --init --recursive`, `make ip65-libs`,
then plain `make` → exit 0, blob 6,951 B (`cf1a5ff7...`), PRG 47,105 B,
no intermediate step. The same clone before the fix failed with the
error above. The fix changes no output: the ip65 PRG hashes
`d522e684…` with and without it.

What plain `make` still cannot do for you is build the ip65 `.lib`
archives — the submodule ships sources, not binaries. Skip
`make ip65-libs` and (since #309) make dies before the link, naming the lib:

    make: missing ip65/ip65/ip65_tcp.lib -- run 'make ip65-libs' first (once per clone).
    make: *** [ip65/ip65/ip65_tcp.lib] Error 1

(Before #309 the libs were not prerequisites, and the blob rule died inside
its own ld65 line: `ld65: Error: Input file '../ip65/ip65/ip65_tcp.lib' not found`.)

So: `make ip65-libs` once per clone, then plain `make`. `make ip65-blob`
builds the blob if stale (it does not force a rebuild; #309 made a rebuilt
lib or a content edit of stub/cfg count as stale).

**Worktree trap — RETIRED by #116; the rule that survives it is
different.** Recorded in full because this section asserted the old rule
for months, and it had been copied into CLAUDE.md, README.md and a test
comment before it was caught:

The historical hazard was real. ca65 tries a relative `.incbin` operand
against the **current directory first**, falling back to the including
source file's directory only on a miss. `ip65_blob.s` used to spell its
operand `../../../ip65-build/ip65-c64.bin`; from the repo root the two
interpretations coincide, but a worktree under
`<repo>/.claude/worktrees/<name>/` is exactly three levels down, so
`../../../` climbed out into the **parent checkout** and the build
appeared to succeed against the wrong bytes. That is how an earlier
revision of this section came to claim, with a measurement behind it,
that a fresh clone needs no blob step.

**#116 removed the operand, not just the symptom.** `ip65_blob.s:61` is
now a bare `.incbin "ip65-c64.bin"`, resolved through
`--bin-include-dir $(abspath $(IP65_BUILD))` (`Makefile:74`). There is
no `../` left to resolve, and an absent blob now FAILS the assemble
instead of quietly resolving elsewhere. Re-proven 2026-08-31 in real
worktree geometry, three levels down: byte-flipping the worktree's own
blob moved the ip65 PRG hash (`4e6afc18…` → `67d68df1…`) and restoring
it moved the hash back — so the link reads the worktree's copy. The
ca65 mechanism above is unchanged and still worth knowing; what changed
is that nothing in this repo depends on it any more.

**What still bites a fresh worktree** is the submodules: a new worktree
has no `ip65/` or `libs/` working tree, so an ip65 link dies by name.
`git submodule update --init --recursive` clears it. That failure is
LOUD, which is the whole difference — the retired trap was silent.

**Testing blob provenance: flip a byte, never move the blob aside.**
`make` regenerates a missing blob deterministically, reproducing
`cf1a5ff7…` exactly, which reads as "my planted blob was ignored" —
i.e. exactly like a live trap. That false positive was hit and
diagnosed on 2026-08-31; the byte-flip has no such failure mode,
because the rule (`$(IP65_BIN)`) does not fire on a file that is
present and newer than its prerequisites.

`make clean` only removes `build/`, so once built the blob survives and is
never rebuilt; that persistence, not a committed file, is why the rebuild
target is normally invisible. The rebuild is deterministic: 6,951 B,
sha256 `cf1a5ff7809af4e4655e385b378b936054f41046ff2b7604828af3240c2d90dd`
— rebuilt byte-identically in three independent worktrees on 2026-08-13,
and identical to a local copy built 2026-05-06. Three months and four
artifacts agree, so a stale blob is not a failure mode worth designing
around; a missing one is.

Targets:
  - `make`              — default, produces `build/c64-https.prg`,
                          `build/labels.txt` (VICE label format), and
                          `build/c64-https.dbg` (cc65 debug info,
                          consumable by VICE's monitor + diagnostic
                          agents; P-384 overlays get `.dbg` sidecars too)
  - `make clean`        — remove build artifacts
  - `make run`          — autostart the PRG in VICE
  - `make ip65-libs`    — build ip65's object libraries from the
                          submodule. Required once per fresh clone (see
                          above), and again whenever the ip65 submodule
                          changes.
  - `make ip65-blob`    — rebuild `ip65-build/ip65-c64.bin` from those
                          libraries. A plain `make` already builds the
                          blob on demand and then reuses it, so this
                          target only builds when stale (it does not force).

**`make clean` after a flag change — RETIRED by #159. The measurements
below are why it existed, and are kept for that reason.**

A flag change no longer needs `make clean`. `build/flags.stamp` holds the
fully expanded `CA65FLAGS`/`LD65FLAGS` (and `BACKEND` on a line of its
own), is content-compared at Makefile **parse** time, and on any change
deletes every object and the PRG — absence, not an mtime, which is what
GNU Make 3.81's 1-second resolution cannot defeat. `BACKEND=` is covered
twice over: `LD65FLAGS` carries `$(CFG)` and `CA65FLAGS` carries
`-I src/net/$(BACKEND)`.

Re-verified 2026-08-31, the direct experiment: from a clean ip65 tree
(`4e6afc18…`), `make BACKEND=uci USE_NISTCURVES_ONCHIP=1` with **no**
`make clean` produced `d5ebc7fa…` — byte-identical to the cleaned oracle.
`tools/test_build_flags_stamp.py` pins it in seven cases, including
`test_backend_flip_removes_the_other_backends_prg` and the inverse (an
unchanged flag set must still rebuild nothing).

**Two caveats survive**, which is why this entry is not simply deleted:

  - **The compare runs at parse time, so it fires under `make -n`, `-q`
    and `-t` as well** (#174). A dry run with different flags is not
    side-effect-free: measured 2026-08-31, `make -n BACKEND=ip65 …`
    against a built UCI tree removed all 24 objects and the PRG, and
    being a dry run it built nothing to replace them. The next real build
    is a full one.
  - **The target strings are outside the stamp, deliberately.**
    `HTTPS_HOST`/`HTTPS_PATH`/`HTTPS_SNI` values travel in the generated
    `build/https_host.inc`, which invalidates `boot.o` + `http.o` + the
    PRG rather than the whole tree — #128's retargeting ergonomic. That
    set covers both consumers of those strings today; a third consumer
    would have to be added to it, and the failure mode would be a mixed
    link, not an error.

What has **not** changed: neither exit code nor file size distinguishes a
good build from a bad one, so if a build matters, check the PRG's sha256.
That rule is independent of the stamp and is the one to keep.

The original incident follows, because it is what the mechanism was built
against. At the time `make clean` was the only remedy: make tracks source
timestamps, not the command line, so an object built for the other backend
counted as up to date. This was never only about `-D` flags — `BACKEND=`
also selects the `-I src/net/$(BACKEND)` include path, and `src/tls13.s`
pulls `net_tuning.inc` from there. Both failure modes were observed in one
worktree on 2026-08-13:

  - **Mixed link.** An ip65 PRG built from a UCI-compiled `tls13.o`
    carries drain budget 1x16 instead of 8x250 — issue #73's regression,
    silently reintroduced. Same 47,105 B as the clean image; only the
    content differs (`d483d46f…` vs the correct `db311110…`), and the
    build output is a bare `ld65` line.
  - **No link at all.** macOS ships **GNU Make 3.81**, which compares
    mtimes at 1-second resolution. Objects recompiled inside the same
    second as the previous link count as older (measured: 39 ms newer,
    make said "Prerequisite ... is older than target"), so `make`
    exits 0 having left the *other backend's* PRG in place — a
    62,977 B UCI image where an ip65 build was asked for.

So neither exit code nor file size distinguished a good build from a bad
one. `flags.stamp` closes both of those modes at the source; the sha256
habit they taught is the part worth keeping, and still applies.

Specifically the PRG's, not an object's: **ca65 stamps the build's
wall-clock time into every `.o` header**, so two clean builds of
identical source produce different object hashes and a `.o` hash is not
evidence of anything. `ld65` does not propagate that field, so the PRG
*is* deterministic: `build/c64-https.prg` held at `db31111031e2…` across
every rebuild while every `.o` changed hash each time. That asymmetry is
what makes PRG-hash comparison a usable check — a property of the
toolchain, not a convention.

No byte offset is quoted here on purpose: it is a cc65-version detail,
and three people reading three different offsets out of the same effect
is how a checkable finding turns into a disputed one. The reproduction
is `make clean && make` twice and comparing hashes, which holds whatever
the layout.

Fresh-checkout gotcha: right after `git submodule update --init ip65`,
plain `make` fires the `$(IP65_BIN)` rule — either because the blob is
absent (the usual case; it is gitignored) or because the freshly
checked-out `ip65-build/ip65_stub.s` is newer than an existing one —
and dies on `ld65: Error: Input file '../ip65/ip65/ip65_tcp.lib' not
found`. The fix is `make ip65-libs`. (An earlier revision suggested
`touch ip65-build/ip65-c64.bin` to restore a "committed blob is reused"
path; there is no committed blob — `git ls-files ip65-build/` returns
only `ip65.cfg` and `ip65_stub.s` — so on a real fresh clone there is
nothing to touch. See the blob discussion above for the ordering fix
(#89, the `build/net/ip65/ip65_blob.o: $(IP65_BIN)` edge) that made the
`.incbin` half of this go away — that is the make-cannot-see-through-
`.incbin` problem, not the separate worktree/provenance one #116
closed.)

**Stale-submodule gotcha (#124) — now caught before the build, not during
it.** A `libs/nistcurves` working checkout older than the gitlink used to
fail several minutes in, inside `tools/integration/build_nistcurves_p256.sh`,
with an error naming the wrong cause entirely:

    ERROR: zp_config.o exports nistcurves_zp_ptr2 = <absent>,
           expected 0x0000003D (CONTRACT_ZP_DEFINES did not take)

— a knob the reporter never touched. The member name is the tell: bare
`zp_config.o` in `nistcurves-p256-verify.a` exists only at upstream
v0.5.0-v0.8.0 (the per-variant `zp_config_p256verify.o` arrived in v0.9.0),
and none of those releases honours `CONTRACT_ZP_DEFINES` at all (v0.10.0), so
the `-D` is silently discarded. Reproduced by moving ONLY the submodule
checkout under a fresh clone of master: v0.6.0 and v0.8.0 give that line
character for character, v0.9.1 gives the same text with the per-variant
member name, v0.10.1 and later pass.

The wrapper now preflights before invoking upstream's make and fails in
~0.05 s naming `git submodule update --init --recursive`. The gate is a
**source probe** (`.ifndef nistcurves_zp_ptr2` in `src/zp_config.s`,
`CONTRACT_ZP_DEFINES` in the library Makefile), not a tag comparison — tags
are the wrong oracle here, since this org rebuilt the c64-nist-curves history
in 2026-05 and c64-x25519 ships lightweight tags. It deliberately does NOT
certify the pin: >= v0.11.2 is still the requirement, for reasons the probe
cannot see (v0.11.1's on-chip `SHARED_CT_MUL_8X8` fix, v0.11.2's
knob-staleness guard), and those still fail later and elsewhere.

Note that master itself was never broken: a fresh clone at `9114ff7` plus
`git submodule update --init libs/nistcurves libs/x25519` links
`build/c64-https.prg` under `BACKEND=uci`, and every commit that uses
`CONTRACT_ZP_DEFINES` already pins v0.11.2.

Variables:
  - `BACKEND=ip65|uci`  — select networking backend cfg
                          (`cfg/c64-https-$(BACKEND).cfg`; default ip65).
                          Changing it no longer requires `make clean`:
                          `build/flags.stamp` covers it — see above.
  - `USE_X25519_SIBLING=1` — swap the in-tree X25519 for the
                          `libs/x25519@v0.11.2` sibling. **Currently
                          links under NEITHER backend: ip65 overflows
                          CRYPTO_OVERLAY (long-standing), and UCI
                          overflows it by 1,280 B since the 2048 B
                          cert_buf moved in (Wikipedia growth)** — see
                          "Known issues". Off by default either way.
  - `EMBED_P256_OVERLAY=1` — stage the P-256 verify image into the
                          CRYPTO_OVERLAY slot at PRG-load (UCI). Its
                          exclusions are NOT `$(error)`-guarded, unlike
                          the USE_NISTCURVES_ONCHIP ones below: vs
                          USE_OVERLAY_P384_EMBED it silently wins
                          (`Makefile:194` forces `USE_OVERLAY_P384_EMBED
                          ?= 0`), and vs USE_X25519_SIBLING there is no
                          guard at all — the combination is simply
                          untested. The only `$(error)` guards in the
                          Makefile are lines 91/94/97 (all keyed on
                          USE_NISTCURVES_ONCHIP) and 245 (bad BACKEND).
  - `ENABLE_P384_VERIFY=1` — re-arms `ecdsa_verify`'s P-384 arm.
                          **OFF by default and unsafe on its own** — without
                          a staged overlay image it reproduces the hazard
                          above on purpose (live code overwritten, machine
                          hung). It exists so the safety gate can be
                          mutation-tested: a gate nobody can switch off is a
                          gate nobody can prove is load-bearing. Turning it
                          on is expected to make
                          `tools/test_p384_overlay_hazard.py` FAIL.
  - `USE_NISTCURVES_ONCHIP=1` — link the libs/nistcurves
                          FP_ONCHIP_MUL turbo-profile P-256 verify
                          archive (no REU row-fetch DMA; ~22 MHz
                          crossover vs the default REU profile at
                          v0.6.0 — see the ECDSA wall-clock section).
                          Mutually exclusive with USE_X25519_SIBLING
                          and both overlay-embed flags (MUL_CODE
                          occupies CRYPTO_OVERLAY).
  - `USE_NISTCURVES_ONCHIP_COMB=1` — comb-accelerated onchip profile
                          (implies USE_NISTCURVES_ONCHIP): Lim-Lee
                          fixed-base u1*G + ec_precompute_256 boot
                          pass into REU bank 2. Fastest verify above
                          ~7 MHz; boot costs ~50 s at 64 MHz (test
                          scripts: set C64_INIT_WAIT). Uses
                          cfg/c64-https-$(BACKEND)-onchip.cfg.
  - **`HTTPS_HOST` / `HTTPS_PATH` / `HTTPS_SNI` grow their OWN segment now
    (#126).** These strings are the only rodata whose size is a build knob,
    and they used to ride `RODATA` into the always-resident crypto region —
    which runs **10-25 B from full** on four of the five default/shipped
    configurations. So a longer target did not overflow the strings' budget;
    it pushed `LIB_NISTCURVES_P256_RODATA` off the end and failed the link in
    a segment with nothing to do with the knob:

        ld65: Warning: Segment 'LIB_NISTCURVES_P256_RODATA' overflows
              memory area 'CRYPTO_HOT' by 34 bytes

    Measured with the documented wikipedia command (`HTTPS_HOST=
    en.wikipedia.org HTTPS_PATH=/w/index.php?...`, +46 B of string):
    **uci-plain FAIL by 34 B, uci-onchip FAIL by 21 B, ip65-onchip FAIL by
    36 B (CRYPTO_RESIDENT), ip65-plain OK, uci-comb OK.** Two of the three
    *shipped* products were in that failing set, and the milestone was
    reachable only on comb because comb's cfg already routes `RODATA` to
    `CRYPTO_OVERLAY`.

    They now live in `HTTPS_TARGET_RODATA`, routed per-cfg to a region with
    room: `CRYPTO_OVERLAY` under both UCI cfgs (~2.5 KB free), `NET_CODE`
    under ip65 (186 B tail). All five profiles build the wikipedia command,
    and all three UCI profiles absorb the asserted maxima at once
    (63 B host + 100 B path + 63 B SNI = 229 B).

    **ip65's 186 B is a joint budget, and boot.s's three asserts are
    independent maxima rather than a joint guarantee.** Host + path at
    maximum is 165 B and fits; adding a 63-char `HTTPS_SNI` is 229 B and
    overflows by 45 B on both ip65 profiles. That combination is not a real
    ip65 configuration — `HTTPS_SNI` is a UCI-era relay/forensics knob — and
    it now fails naming `HTTPS_TARGET_RODATA` and its own region rather than
    a library that did not grow.

    Do **not** read ld65's `NET_BSS $4000-$4F8B ... EMPTY, 3,980 B free` as
    headroom: that span is the ip65 blob's own BSS, reserved inside the blob
    image rather than by a ld65 segment. Empty to the linker, live at
    runtime.

  - `HTTPS_HOST=<host>` — build-time HTTPS target (default `www.foo.invalid`
                          — RFC 2606 §2 / RFC 6761 §6.4 reserved, so a
                          default build cannot dial a name the public DNS
                          will answer for; the earlier `www.foo.bar` could,
                          `.bar` being a live gTLD;
                          feeds the GET, SNI and DNS lookup). Travels via
                          a generated `build/https_host.inc` because
                          ca65's `-D` is numeric-only; the generator is
                          content-compared **at Makefile parse time**, and
                          on a change it deletes `boot.o`, `http.o` AND the
                          PRG, so no `make clean` is needed for THIS flag —
                          including back-to-back inside one second.
                          (`http.o` joined that list with #159: `http.s`
                          reads `HTTPS_SNI_OVERRIDE`, and leaving it stale
                          was the #141 false negative.) The
                          "link step keeps the repo-wide same-second caveat"
                          that used to be recorded here was **issue #128**,
                          not a fact of life; see the entry below. Hosts >63
                          chars are a build error (SNI copy guard).
**Two #128 hazards, both silent, both fixed — read this before touching the
`HTTPS_HOST` plumbing.** The report was "the wikipedia build still connects to
foo.bar", and it had two independent causes, neither of which is a bad
hostname. (Both quotes below are verbatim from 2026-08; `www.foo.bar` was the
default host at the time. It is `www.foo.invalid` now — `.bar` is a live gTLD
and a default build could dial it, which is a *different* defect, fixed
separately.)

  1. **The banner was a hardcoded literal.** `do_https_get` printed
     `"HTTPS GET WWW.FOO.BAR..."` unconditionally while connecting to the real
     target — `http_host_target` drives both the SNI copy and
     `net_dns_resolve` a few lines below, and always did. The only thing an
     operator can see said the knob had done nothing. It now prints the actual
     host, assembled at runtime and fed through `ascii_chrout` (the host is
     ASCII, and raw ASCII lowercase renders as PETSCII graphics — issue #28).

  2. **`make HTTPS_HOST=<other>` could silently do nothing and exit 0.**
     macOS ships GNU Make 3.81 (1-second mtime resolution), so a `boot.o`
     rebuilt in the same second as the previous link is not "newer" than the
     PRG and the link is skipped. Measured: `make` then `make
     HTTPS_HOST=en.wikipedia.org` back-to-back printed nothing, exited 0, and
     left a PRG carrying the OLD host.

     **Two fixes were tried and measured before the third worked**, which is
     why the mechanism looks the way it does:
       - deleting `boot.o` only — skipped the link, stale PRG (the bug);
       - deleting `boot.o` and the PRG *from inside the recipe* — **worse**:
         make stats its targets before that recipe runs and caches the result,
         so it used the cached "exists, same second" view, skipped the link
         anyway, and left **no PRG at all**, still exit 0;
       - compare-and-invalidate during **Makefile parse** (a `$(shell ...)`
         guarded by `MAKECMDGOALS`), which runs before make builds its file
         database. Absence is not a timestamp comparison — that is the whole
         point. Verified 3/3 on the same-second switch, in both directions,
         and a no-op `make` still relinks nothing.

     That was written when `https_host.inc` was the only such hook, and it
     used to end: "the same-second caveat still stands for `BACKEND=` and
     every other flag, which have no equivalent hook." **No longer true.**
     #159 generalised exactly this mechanism to the whole flag set as
     `build/flags.stamp` — same parse-time compare, same delete-don't-touch
     invalidation, wider net. See the flag-change entry near the top of this
     file. `make clean` is no longer the remedy for a flag change.

**Both verified on hardware, 2026-08-22, U64E 601A96 @ 48 MHz comb, at
master `305051c`.** The banner reads, from real screen RAM:

    HTTPS GET EN.WIKIPEDIA.ORG...

and the same session fetched the article end-to-end twice: `http_status=200`,
`http_body_total=125,235 B` into REU `$10:0000`, first 512 body bytes
byte-identical to a live host-side reference fetch, viewer live on the real
screen showing the wikitext.

**Neither existing rig could have caught the banner bug, and that is the
lesson worth keeping.** `rig_https_wiki.py` and `rig_https_local.py` both
drive `http_get` through a DMA'd trampoline, so neither one ever executes
`do_https_get` — where the banner lives. The wikipedia rig PASSes with a
banner saying anything at all. `tools/uci/rig_https_banner.py` exists to walk
the MENU ('I', then 'G') and read `$0400`, which is the only path that
exercises that code.

Related: `$(PRG)`'s recipe now `rm -f $@` before linking, because **ld65
writes nothing when a memory area overflows** — so a failed link used to leave
the previous image on disk, and every rig loads `build/c64-https.prg` by path
(`tools/uci/rig_https_wiki.py:135`). `.DELETE_ON_ERROR` does NOT cover this
and was tried first: it deletes a target only if the recipe *changed* it, and
here the file is never touched. Absence is the honest state after a failure.

Keep build prose OUT of recipe bodies: make echoes recipe comment lines into
every build's stdout, and a comment containing the word "overflows" is exactly
what scripts grep the build output for.

  - `TLS_STREAM_DEFRAME` — streaming handshake deframer gate; default ON
                          under `BACKEND=uci`, OFF (compiled out) under
                          ip65. See the real-server milestone entry.
  - `CA65`, `LD65`      — toolchain overrides
  - `VICE`              — override the `make run` emulator

Test harness expectations:
  - Most `tools/test_*.py` scripts run `make clean && make` themselves
    before launching VICE. Set `C64_SKIP_BUILD=1` in the environment to
    reuse the already-built PRG. 15 scripts honor it as of 2026-08-15
    (14 under `tools/`, plus `tests/rig_vice_https_macos.py`); the
    current list is `grep -ln 'environ.*C64_SKIP_BUILD' tools/test_*.py
    tests/rig_*.py` rather than a number that goes stale here.
  - Use the `c64-test-harness` Python package to launch VICE; never run
    `x64sc` directly from tests.

## Crypto ABI

Public crypto API is fronted by `src/crypto_abi.inc`. TLS/HTTP sources
consume crypto only through the symbols listed there. The intent is
that any implementation (in-tree today, vendored sibling library
tomorrow) can fulfil the contract by providing the same `.export`s;
swapping implementations is a link-line change, not a call-site change.

Public symbols (calling conventions are AX=pointer-low/high-byte except
where noted, buffers provided by caller, keys/IVs passed via fixed
buffers in the crypto BSS — see per-module headers for details):

  X25519 / field arithmetic
    Default: in-tree `src/crypto/{x25519,fe25519}.s`.
    Opt-in: sibling `libs/x25519@v0.11.2` via `make USE_X25519_SIBLING=1`
    — links under UCI from the v0.10.1/v0.11.0 wave pins, still
    overflows under ip65, and ships in nothing; see Known issues.
    The v0.6.0 pin is c64-lib-contract-aligned (SPEC §8.1) and adds the
    bank-2 drop + RAM-reclaim work; older v0.4.0 pin is historical only.
    Sibling and in-tree both expose the same ABI:
    x25519_scalarmult     — X25519 scalar × point, 32-byte buffers
    fe25519_mul, fe25519_sqr, fe25519_inv

  ChaCha20-Poly1305         (in-tree, permanent)
    chacha20_encrypt
    poly1305_init, poly1305_update, poly1305_final
    aead_encrypt, aead_decrypt

  SHA-256                   (in-tree; no sibling)
    sha256_init, sha256_update, sha256_final

  ECDSA P-256                (`libs/nistcurves@v0.11.2` sibling,
                              c64-lib-contract SPEC §1-§8.1 aligned)
    ecdsa_verify_256      — TLS dispatcher in src/crypto/ecdsa_verify.s
                            packs the BE struct + calls the sibling entry
    ec_scalar_mul_var     — variable-base scalar multiplication
    (in-tree ecdsa_{curve,fp,mod,points}.s were deleted in Phase G;
    archive built via `make -C libs/nistcurves lib-p256-verify` — see
    `tools/integration/build_nistcurves_p256.sh` for the wrapper.)

    **From v0.7.0 the sibling validates the public key at entry**
    (FIPS 186-5 §3.3: `Qx,Qy ∈ [0,p-1]` plus on-curve
    `Qy² ≡ Qx³ − 3Qx + b (mod p)`, C=1 returned before any scalar
    multiplication). This matters to c64-https specifically: the `Q`
    handed to `ecdsa_verify_256` comes straight from an
    attacker-supplied certificate via `src/tls_cert.s` →
    `ecdsa_pubkey_x/y`, and c64-https performs no range or on-curve
    check of its own. `src/crypto/ecdsa_verify.s` therefore carries a
    link-time `.assert LIB_NISTCURVES_VERSION_MINOR >= 9` so a silent
    downgrade below that pin is a loud `ld65: Error` rather than a
    quietly reopened gap — every KAT vector we own has a well-formed
    public key, so the tests would not notice. The assert costs zero
    PRG bytes (hashes identical with and without it) and, from v0.9.0,
    zero ld65 warnings, since the version equates are exported `:abs`.

**P-384 is PARKED, and "stubbed at the TLS layer" was wrong in a way that
mattered.** This file said that for months; the wire path was fully live.
ClientHello advertised `ecdsa_secp384r1_sha384` (`tls_handshake.s:603`), an
attacker-supplied P-384 curve OID set `ecdsa_curve_id = 1`
(`tls_cert.s:422`), and `ecdsa_verify` routed into `ecdsa_verify_384_tls`,
whose step 4 calls `crypto_swap_to_p384_sha384`. That swap DMAs `$1E00` bytes
from REU into `__CRYPTO_OVERLAY_START__` with **no check that anything was
ever staged** — and `reu_p384_overlay_init` is `.ifdef
USE_OVERLAY_P384_EMBED`, an empty RTS in every shipped build. What was
stubbed was the *overlay image*, which is precisely the combination that
makes it destructive rather than inert.

Measured on the **shipped v0.4.0 images** with
`tools/test_p384_overlay_hazard.py`: a P-384 certificate overwrote live
resident code and hung the machine — `uci-onchip` 5,316 / 7,680 B,
`ip65-onchip` 7,496 / 7,680 B (ip65 is worse: the fixed `$1E00` length
overruns its 4,212 B slot by 3,468 B, through `RODATA` and `HTTP_AUX_CODE2`
into `CRYPTO_CODE`). Real servers never triggered it only because
github/browserleaks/lwn/wikipedia all serve P-256.

Closed by two independent changes, deliberately: the ClientHello no longer
advertises `0x0503`, **and** `ecdsa_verify`'s P-384 arm is a clean `sec`
reject unless `ENABLE_P384_VERIFY=1`. Advertising is a request, never a
guarantee — the curve comes from the certificate, so the gate is what makes
the advertisement change safe. The dispatcher and sibling primitives stay in
tree; re-enabling needs that flag *plus* a P-384 overlay that builds (see
"Known issues"). The old `project_p384_stubbed` memory note describes the
intent, not the code that shipped. The sibling `libs/nistcurves` P-384 primitives were meant to be
buildable as an external overlay image (Phase C.3b, `make
p384-overlay`) but no P-384 build target has ever completed — see
"Known issues" for the current failure chain. Fix the build
before wiring P-384 into the TLS path.

MEMORY requirements for a drop-in sibling library (see "Memory layout"
below for the post-W1 hot/cold split):
  - Code + rodata must load into the `CRYPTO_HOT` region at
    **$6000-$9FFF** (UCI) / `CRYPTO_RESIDENT` (ip65, same span). No
    segment may cross $A000 — boot zeroes $A000-$BFFF as BSS, so any
    executable straddling that boundary gets wiped on first call.
  - Large BSS (page-aligned tables etc.) lands in `CRYPTO_COLD_SHADOW`
    at **$A000-$BFFF** (file-backed zero-fill, CPU port $01 = $36
    selects RAM under BASIC ROM).
  - Sibling-library segments follow the c64-lib-contract SPEC §4
    naming (`LIB_NISTCURVES_P256_CODE`, `LIB_NISTCURVES_P256_RODATA`,
    `LIB_NISTCURVES_P256_BSS`, etc.); the consumer cfg places them by
    name. (§8.1 is the shared `sqtab` table, a different clause — the
    old §8.1 citation here was a miscite.) See
    [c64-lib-contract](https://github.com/JC-000/c64-lib-contract)
    for the contract spec and `docs/library-ingestion-architecture.md`
    for the c64-https rollout plan.
  - **Pin the contract tag — this advice inverted on 2026-08-15.** It
    used to read "read `SPEC.md` on `main`, not the latest git tag",
    because tags lagged badly (newest v0.4.0 against a v0.7.2 `main`).
    v0.10.3 is the contract repo's first GitHub release and is both the
    newest tag and the newest SPEC, so tag-pinning is now correct.
    One caveat the release notes get wrong: they claim "every version
    since v0.4.1 is tagged (gapless series)", and **0.10.1 has no tag**
    (31 changelog versions against 30 tags, measured 2026-08-15). It was
    a doc-only reorder, so nothing is lost — but tooling must not assume
    every changelog version resolves as a ref.

    Sections added since v0.4.0 that bind a
    *consumer* rather than an adopter: **§13 Network backend ABI**
    (v0.6.0 — written from c64-https's own net surface; our intake
    issue [#70](https://github.com/JC-000/c64-https/issues/70) is
    OPEN), **§8.0 three-state shared-primitive semantics +
    `LIB_<X>_SHARED_CONSUMES`** with a consumer-side coverage assert
    (v0.5.0; c64-https is the `APP_OWNED` case — `src/boot.s`
    `reu_mul_init`, `src/crypto/shared/mul_tables.s` `mul_tables_init`),
    and **§1/§5 library-prefixed manifest exports** gated on
    `ca65 -D LIB_NO_BARE_EXPORTS=1` (v0.7.0), which is the sanctioned
    replacement for the hand-dropped `lib_version.o` workaround in
    `tools/integration/build_x25519.sh`. c64-https imports **no**
    contract manifest equate today, so none of these are enforced here
    yet.
  - Zero-page usage is defined in `src/constants.inc` — fe25519 lives at
    `$2C-$37`, x25519 state at `$38-$3A`, ECDSA bignum at `$22-$3C`.
    These ranges are time-shared (fe25519 and ChaCha20 never overlap).
  - REU Profile B is the baseline. Under the default build the in-tree
    x25519 implementation uses a smaller on-chip squaring table in
    `TABLES_BSS` and leaves REU banks 0-1 free. Under
    `USE_X25519_SIBLING=1` the v0.6.0 sibling's `reu_mul_init` dropped
    the bank-2 squaring table (RAM-reclaim work, c64-lib-contract
    §8.1 adoption); banks 6-7 stay reserved for the
    `make p384-overlay` external-image smoke test.
  - `crypto_init` currently bootstraps `mul_tables_init` only. X25519
    state and any per-run setup happens from the boot path in
    `src/boot.s`. The overlay swap dispatcher
    (`src/crypto/shared/crypto_swap.s`) is present but idle under the
    shipped build.

## Networking backend ABI

Switching backend = picking a different `cfg/c64-https-$(BACKEND).cfg`
and linking different `src/net/<backend>/*.o` files.

**`src/net_abi.inc` is documentation, not an enforced interface.** This
section used to claim the net API was "fronted by" it and that TLS/HTTP
consume networking "only through those symbols". Both are false, and the
distinction is load-bearing for anyone sizing the §13 work (issue #70):
the starting point is prose, not an interface. Measured 2026-08-14:

  - **Nothing `.include`s it.** `grep -rn 'net_abi' src/ tools/ cfg/
    Makefile` returns only comments. It is not in the build, so none of
    its twelve `.import`s is checked by anything.
  - **Declared and used surfaces overlap in 6 symbols out of 17.** The
    surface TLS/HTTP/boot actually import is `net_init`, `net_dhcp`,
    `net_poll`, `net_print_ip`, `net_dns_resolve`, `net_tcp_connect`,
    `net_tcp_close`, `net_tcp_send`, `net_send_len`, `net_recv_byte`,
    `net_banner_str` (`src/boot.s:110-117`, `src/http.s:61-67`,
    `src/tls_record_io.s:28-30`, `src/tls13.s:96`). Five of those are
    absent from the header; six of the header's are imported by nobody.
  - **The ip65 backend does not provide half of what the header
    declares** — no `net_dhcp_acquire`, `net_tcp_set_recv_cb`,
    `net_local_ip`, `net_resolved_ip`, `net_last_error` or
    `net_tcp_state` (`src/net/ip65/net.s:28` calls them "deferred to
    Phase 7"; Phase 7 shipped). It exports `net_dhcp` instead — the
    exact name c64-lib-contract §13.1 tells c64-wireguard to rename
    away from. The UCI adapter exports both, so the divergence §13
    exists to stop also runs between our own two backends.
  - `net_last_error` in particular exists **only** under UCI, so ip65
    has no error channel at all.

Consequence: the symbol list below describes an intent, not a contract
the linker checks. Treat it as a TODO list until #70's item P1 lands.

Current backends:
  - `src/net/ip65/` — ip65/RR-Net (cs8900a driver). The ip65 blob is
    prebuilt to `ip65-build/ip65-c64.bin` and loaded at $2000 via
    `src/net/ip65/ip65_blob.s` (`.incbin`). `src/net/ip65/net.s`
    is the ABI adapter. `src/net/ip65/ip65_symbols.inc` is the single
    source of truth for the `ip65_*` jump-table / variable-table
    equates (Phase 7 consolidated these out of `constants.inc`).
  - `src/net/uci/`  — Ultimate 64 Elite (U64E) UCI backend. See the
    "UCI backend" section below for details. `make BACKEND=uci`
    produces a working PRG; `cfg/c64-https-uci.cfg` defines the
    UCI-specific memory map.

Symbols declared in `src/net_abi.inc` — aspirational, see the caveat
above. UCI exports all twelve; ip65 exports only the six marked `*`:

  net_init *, net_poll *, net_dhcp_acquire
  net_tcp_connect *, net_tcp_send *, net_tcp_close *, net_tcp_set_recv_cb
  net_dns_resolve *
  net_local_ip, net_resolved_ip, net_last_error, net_tcp_state

## UCI backend

`make BACKEND=uci` builds the UCI variant. Default is still `BACKEND=ip65`;
both backends coexist and share the same TLS/HTTP/crypto code.

### UCI register map

UCI I/O registers live at **$DF1B-$DF1F**; firmware identification byte
is **$C9**. See `src/net/uci/uci_regs.inc` for the full equate list
(CMD_PUSH, CMD_CTRL, STAT, DATA, ID).

### UCI command primitives

`src/net/uci/uci_cmd.s` provides shared subroutines used by `net.s`:
`uci_wait_idle`, `uci_wait_not_busy`, `uci_begin_cmd`, `uci_push_wait`,
`uci_read_resp_bytes`, etc. No zero-page usage — all absolute
addressing and self-modifying code.

`uci_wait_idle`, `uci_wait_not_busy`, `uci_drain_resp`, and
`uci_drain_status` are all wall-clock-bounded (5 s budget via CIA1
TOD) per the design note below. On timeout they return C=1 with
`net_last_error = UCI_ERR_WAIT_TIMEOUT`. All `uci_wait_idle` callers
(`net_dhcp_acquire`, `net_tcp_connect`, `net_tcp_send`,
`net_tcp_close`) and all `uci_wait_not_busy` / `uci_push_wait`
callers (`net_poll`, `net_dhcp_acquire`, `net_tcp_connect`,
`net_tcp_send`, `net_tcp_close`) `bcs` out to surface the failure
rather than letting the C64 hang indefinitely on a wedged FPGA. All
22 `uci_drain_resp` / `uci_drain_status` call sites in `net.s` also
`bcs` out — on timeout the routine skips its companion drain + ack,
forces the appropriate `net_tcp_state` (ERROR for poll paths,
CONNECT_FAIL for connect, CLOSED for close, untouched for DHCP/send
which use C=1 as their fail sentinel), and returns. `uci_push_wait`
inherits the bound via its tail-call to `uci_wait_not_busy`. The
`uci_wait_not_busy` conversion was driven by a Phase 5 wedge observed
in CertVerify recv on real U64E hardware that converted a wedge into
a 1843 s test sentinel timeout; the drain conversion (Phase 5j)
closed the secondary risk that `net_tcp_send` / `net_poll` /
`net_tcp_close` could still wedge in `uci_drain_resp` /
`uci_drain_status` post-SOCKET_WRITE if firmware ever left DATA_AV /
STAT_AV asserted.

### UCI error codes

`src/net/uci/uci_errors.inc` enumerates the values surfaced via
`net_last_error` and `net_tcp_state`. The most load-bearing:

  - `UCI_ERR_NO_SOCKET` — `net_tcp_connect` got a short-read on the
    OPEN_TCP response (no socket-id byte), so the firmware never
    actually opened the TCP connection. `net_tcp_state` is set to
    `UCI_TCP_CONNECT_FAIL` and C=1 is returned. Without this check
    the C64 would commit to a phantom socket and push TLS bytes
    into nowhere (see issue #36).
  - `UCI_ERR_WAIT_TIMEOUT` — `uci_wait_idle` exhausted its 5 s budget
    (see issue #37).

### DNS

UCI firmware resolves hostnames internally during `TCP_CONNECT`. There
is no DNS code in the adapter. `net_dns_resolve` memcpies the hostname
into `uci_host_buf` (256 bytes in UCI_BSS); `net_tcp_connect` passes
it to firmware. Dotted-quad IP literals work because firmware passes
them through.

### Firmware quirk — FPGA register timing (delay-loop fence)

The U64E's UCI FPGA needs **~38 us** between consecutive register
accesses regardless of CPU clock speed. At stock 1 MHz the bus cycle
time naturally satisfies this. At turbo speeds (4-48 MHz) the CPU
outruns the FPGA, causing double-latched writes and stale reads that
corrupt the UCI command protocol.

**Fix:** A nested delay-loop macro `uci_fence` (defined in
`src/net/uci/uci_regs.inc`) is inserted after every read/write to UCI
registers `$DF1C-$DF1F`. Parameters: `UCI_FENCE_OUTER = 5`,
`UCI_FENCE_INNER = 217`, yielding ~5450 cycles (85.2 us at 64 MHz —
35% margin over the C64 Ultimate's empirically-bracketed floor;
113.5 us at 48 MHz). 17 bytes per fence site, 26 fence sites total
(11 write + 14 read + 1 pre-loop settle at `net.s:199`, which follows
no register access). At 1 MHz the same loop costs ~5.5 ms per
access — negligible for networking.

The C64 Ultimate (firmware 1.1.0, core 1.49) needs MORE inter-access
time than the U64E's ~38 us, and the tighter floor only bites under
sustained CMD_DATA bursts: at 51.6 us spacing DHCP/GET_IPADDR works
but TCP_CONNECT's ~15-byte hostname push is silently lost
(UCI_ERR_NO_SOCKET, firmware never opens the socket). Floor bracketed
at 64 MHz: 51.6 us FAIL / 62.9 us PASS — see the tuning matrix in
`uci_regs.inc`. The U64E-era INNER=100 (52.6 us at 48 MHz) was never
observed failing on U64E but sits below the C64U floor; INNER=217 is
safe on both devices at every speed.

48 MHz turbo is fully supported and verified on real U64E hardware;
64 MHz is supported and verified on the C64 Ultimate (see "C64
Ultimate notes" below).

### C64 Ultimate notes

A second UCI-capable device joined the bench 2026-07-19: a **C64
Ultimate "Starlight Edition"** (product "C64 Ultimate", firmware
1.1.0, FPGA 122, core 1.49, NTSC mode, WiFi-connected) at
10.53.21.158 — `U64_HOST=10.53.21.158`. Differences from the U64E
that this codebase now handles:

  - **64 MHz turbo** — the C64U's CPU Speed enum adds "64" (and drops
    " 5"). c64-test-harness's `CPU_SPEED_BY_MHZ` carries the superset.
    E2e verified at 64 MHz (see benchmarks below).
  - **Runtime speed-switch quirk** — changing CPU speed via the REST
    config API while the PRG is running can glitch the UCI bridge so
    the NEXT pushed command is silently lost (reproduced 2x as
    UCI_ERR_NO_SOCKET on the first TCP_CONNECT after a 1→64 switch,
    even with a 100 us fence; a 1→48 switch happened to survive).
    `tools/uci/rig_https_local.py` now sets turbo BEFORE
    reset/run_prg so the machine boots at target speed and never
    switches mid-session. Mirror that pattern in new scripts
    (`rig_https_local_p384.py` still uses the old late-switch order —
    fix when the P-384 build unblocks).
  - **Wider fence floor** — see the delay-loop fence section above
    (INNER=217 accommodates both devices).
  - **REU-quiet boot drops the first TCP_CONNECT** — a PRG whose boot
    issues no REU DMA (the original onchip-profile gating skipped
    reu_mul_init) loses its first UCI TCP_CONNECT at the FPGA bridge:
    command accepted, no error bit, DATA_AV never asserts, no SYN on
    the wire (0/8 e2e attempts vs 3/3 for the identical build with
    reu_mul_init retained; interleaved control confirmed). Boot-time
    REU traffic evidently settles shared expansion-I/O state. boot.s
    therefore retains reu_mul_init under BOTH profiles. See
    c64-test-harness#137.
  - **Multiple network interfaces** — Ethernet AND WiFi. GET_IPADDR
    (iface=0) returns 0.0.0.0 on a WiFi-connected box;
    `net_dhcp_acquire` probes iface 0..3 and takes the first lease.
  - **REU ships disabled** — fresh C64U config has `RAM Expansion
    Unit: Disabled`; without it sibling-nistcurves `fp_mul` silently
    computes garbage (same failure mode as the VICE `-reu` gotcha).
    Enable via REST config write. NOTE: the C64U has no `"REU"`
    Cartridge preset (presets list is just `[""]`), so the harness's
    `set_reu()` helper — which also sets `Cartridge: "REU"` — is
    incompatible as written; set `RAM Expansion Unit: Enabled`
    directly. Config writes are runtime-only (revert on power cycle).
  - Same UCI register map, ID byte $C9, command set, and DeviceLock /
    enable_uci flow as the U64E — boot_check/phase2/phase3/e2e scripts
    run unmodified.

### Memory layout under UCI

Post-W1 the UCI cfg is the reference; see the "Memory layout" section
below for the full table. Headline differences from the (similarly
post-W1) ip65 layout:

  - `NET_CODE` ($2000-$3B65) is much smaller because the UCI adapter
    is ~1.7 KB vs ip65's ~6.95 KB blob. The tail carries
    `LOADER_OVERFLOW`, `TLS_CODE`, `CRYPTO_AUX_CODE`.
  - `NET_BSS_TAIL` ($3B66-$41FF) absorbs UCI_BSS +
    `LIB_NISTCURVES_P256_BSS` spill.
  - `CRYPTO_OVERLAY` is a real 7.5 KB slot ($4200-$5FFF) used for the
    P-384 SHA-384/curve overlays, the W3 P-256 overlay embed, and the
    `USE_X25519_SIBLING=1` X25519 rodata + BSS.
  - `CRYPTO_HOT` + `CRYPTO_COLD_SHADOW` are the W1 hot/cold split of
    the historical `CRYPTO_RESIDENT` (see "Memory layout" below).

### UCI rig scripts

Scripts under `tools/uci/` require a U64E (default 192.168.1.81,
overridable via the `U64_HOST` environment variable) and use
`DeviceLock` + `enable_uci`/`disable_uci`. `tools/uci/README.md` is the
short version of this section.

They are named `rig_*.py`, not `test_*.py`. Six of them were renamed in
the follow-up to #111 for the reason #109 gives: a hardware `main()`
script wearing pytest's discovery convention collects zero and reports
nothing, which reads as coverage. `boot_check.py`, `phase2_check.py`,
`phase3_tcp_echo.py` and `bench_ecdsa_u64e.py` never carried the prefix
and were not renamed. See "`pytest` is not the runner" under Smoke
tests.

They also require the `c64-test-harness` package, which is a **separate
public repo, not vendored here** — `requirements.txt` lists only
`cryptography`. Install it into the same interpreter you run the scripts
with:

    git clone https://github.com/JC-000/c64-test-harness   # sibling dir
    pip install -e ../c64-test-harness

Without it every script here dies at import with `ModuleNotFoundError:
No module named 'c64_test_harness'` (issue #90). The instruction already
existed under the VICE testing section of README.md, but nothing on the
UCI path mentioned it, so anyone who built with `make BACKEND=uci` and
went straight to these scripts never crossed it.

**REU preflight (issue #97).** Every script here that exercises the
crypto path — `rig_https_local.py` (and its `rig_https_print_body.py`
/ `rig_https_local_p384.py` wrappers, which inherit the call by
importing it), `rig_https_live.py`, `rig_https_wiki.py`,
`rig_https_bad_finished.py`, `bench_ecdsa_u64e.py` — calls
`preflight_reu()` from
`tools/uci/_reu_preflight.py` under the DeviceLock, right after
`enable_uci` and before the reset. A REU-profile build meeting a device
with `RAM Expansion Unit: Disabled` now exits **4** in ~2 s with both
remedies named, instead of spinning ~44 min at `KEYS ENC1 RX`. Since #179
it exits 4 on an *unreadable* setting as well — a raise, an unrecognised
response shape, or an empty value (see the next paragraph). The
profile is read from `build/labels.txt` — onchip markers are checked as
a **union** (`LIB_NISTCURVES_REU_BANKS_USED == 0`, `gen_mul_row`,
`fe_gen_mul_row`, `sqtab_reserved`) so renaming one upstream cannot
silently reclassify an onchip build and block the configuration we
recommend to REU-less users. On an onchip build no REST call is made at
all (measured 0.001-0.002 s vs 0.073-0.081 s for the REU path). It
**never writes device config**: the U64E is queue-shared and config
writes persist until power cycle, so auto-enabling would swap a legible
error for a mystery on someone else's branch. `C64_SKIP_REU_PREFLIGHT=1`
bypasses. Scripts that never touch the REU (`boot_check`, `phase2`,
`phase3_tcp_echo`, `rig_http_local`, `rig_http_live`) are deliberately
not guarded.

**The preflight failed open for a while, and nothing here changed to
cause it (#179).** `c64-test-harness` is installed **editable** from a
sibling working tree (`~/.local/share/c64-test-harness/venv` →
`~/Documents/c64-test-harness`), so a merge in that repo alters this
repo's behaviour with no commit on our side. Their PR #226 (their issue
#214) changed `Ultimate64Client.get_config_item` from returning the REST
envelope `{category: {item: ...}}` to returning the item's own map
`{"current": ..., "values": [...], "default": ...}`. Our
`_extract_config_value` did `resp.get(category, resp).get(item)`: against
the item map neither key exists, so it returned `None`, the preflight
printed `WARNING — unrecognised shape (...); continuing unchecked`, and
the run carried on with #97's guard silently absent. Reproduced against
the real installed `Ultimate64Client` with only `_get_json` stubbed —
master returned `'reu'` and warned.

Two things came out of that, and the second is the general one.

The narrow fix reads every shape: `_read_config_value` prefers
`get_config_value` (new in #226 — it returns `current` and resolves names
the way the firmware does), and falls back to `get_config_item` +
`_extract_config_value` on an older harness, which is load-bearing rather
than decorative because `get_config_value` did not exist before #226.
`_extract_config_value` tests for a top-level `"current"` before the
category descent; that is unambiguous, since a REST envelope is keyed by
category name. Either direction of the harness landing now works.

The general one: **an unreadable probe is not a result.** The old code
called itself advisory and warned. It is not advisory — it is the only
thing between a REU-less device and 44 minutes of apparent lockup, and a
WARNING at minute one of a 45-minute run is not read by anyone. It now
raises. Failing closed was checked against the paths that must stay open
first: the on-chip profile makes no device call at all (so the
configuration we recommend to REU-less users is untouched),
`C64_SKIP_REU_PREFLIGHT=1` still bypasses everything, and all five
callers already `except ReuPreflightError` → `return 4`.

An **empty** `current` is grouped with "unreadable", not with "Disabled".
Both stop the run, so this is only about which message the operator gets,
and they point at different machines: the Disabled text sends someone to
the device's settings menu for a fact not in evidence.

`tools/test_reu_preflight.py` pins both halves with a faked client (no
VICE, no hardware, ~10 ms): item map and legacy envelope both read,
`get_config_value` preferred when present, raise/unparseable/empty all
fail closed, on-chip and skip paths still touch nothing. Against the
pre-fix code 6 of its 10 checks failed; the 4 that passed either side are
the must-not-break guards, which is what made the other 6 evidence.

**Validated on hardware** (U64E, unique_id `601A96`, fw 3.15, rev
`4011c97c`, fpga 125; via DeviceLock, no config writes). Both modules
loaded side by side against the same live client and the same real
firmware response: master's
`_extract_config_value(get_config_item(...))` returns `None` and
`preflight_reu` returns `'reu'` with the "unrecognised shape … continuing
unchecked" warning, while the fixed module returns `'Disabled'` and
raises. So the #97 guard was confirmed **absent on master against real
firmware**, in both the Disabled and Enabled cases — not just against a
reconstructed envelope.

The fail-closed path was then proved end to end with zero writes, because
the device's REU was Disabled — which is simply the **factory default**
(`current` and `default` both `Disabled`), not drift and not a finding.
Device configuration is runtime-only and we do not write flash, so a
device nobody has configured for the run is the ordinary case, and it is
the case the fail-closed path must handle. `bench_ecdsa_u64e.py` exited 4
with the full remedy text before `set_turbo_mhz`, `reset()` or `run_prg`.
No machine state touched, no 44-minute spin.

That run also settled two things this note previously hedged as
unfalsifiable without a device.

First, **the `errors` risk is not reachable.** On fw 3.15 no *successful*
config GET carries a non-empty `errors` array — known item, unknown item,
glob names, case-folded names and whole-category GETs all answer
`"errors": []`. The only non-empty `errors` observed accompanies an HTTP
404, which the request layer turns into `Ultimate64Error` *before*
#226's errors check runs. Where `errors` is non-empty the read has
genuinely failed, so raising is the correct answer rather than a hazard.

Second, **the item map matches the wire**, including a real unsubstituted
`REU Size` read of `2 MB`.

Third, and the reason the test fake changed: the firmware enum is
`["Disabled", "Enabled", "GeoRAM Mode"]` — **three** values. `"GeoRAM
Mode"` is settable and is neither Enabled nor Disabled, so a device can
legitimately answer something the preflight must refuse without that
answer being an error, a disabled REU, or an unreadable read. The code
already refuses it, because it tests `current` *against* `"enabled"`
rather than against `"disabled"` — right by construction, but nothing
forced it. It is now pinned. The plausible alternative (refuse only what
says "Disabled") passes every other check in the suite and reports
`device REU Enabled, GeoRAM Mode — OK`; the new case is the only thing
that catches it, verified by mutation.

What remains unproven, and must not be implied otherwise: the Enabled arm
was exercised against genuine firmware responses but **not with the REU
actually enabled**, because the run did not configure the device and the
default is Disabled. A REU-profile PRG completing a full crypto run on a
REU-enabled U64E is unchanged by this work and was last proven in the
2026-08-21/22 sessions.

The corrected model is worth stating, because an earlier draft of this
note got it wrong. Device configuration is **runtime-only**: every
re-flash returns factory defaults and we do not write flash. So the
pattern is that a test **restores baseline and then sets what that run
needs**, rather than hoping the previous test reverted its changes. Under
that model finding the REU Disabled means only that nobody configured it.

Which exposes a real gap, filed as its own issue rather than fixed here:
of the five `preflight_reu` callers, only `rig_https_wiki.py` configures
the REU (`ensure_reu_16mb`, called *before* the preflight — the right
order). The other four read the state and refuse. On a default device
they decline instead of configuring and running. **The #97 preflight is
the right backstop for a rig that forgot; it is not a substitute for
setup.**

**Closed (#197 / #187 / #212, branch `fix/rig-device-state-prep`).** All
five now call `_device_prep.prepare_device()` before `preflight_reu`, and
`ensure_reu_16mb` became that helper rather than being deleted — its
degrade direction was the correct one and is preserved verbatim.

The one thing worth carrying forward from the fix is that the *right*
degrade is per item, not per module, and both answers are defensible only
against a named cost:

  - **REU probe unreadable → write anyway.** The write is the
    configuration the run needs; a redundant one costs a REST PUT.
  - **Turbo probe unreadable → abort, after one retry.** Here the write
    is the hazard: even a redundant turbo write glitches the UCI bridge
    and loses the next pushed command (`$88`), which is the whole reason
    the probe was added. Skipping the write is *not* the safe fallback
    either — the rig then runs at whatever clock the previous lane left,
    which invalidates every wall-clock number it produces, and is exactly
    how a 1 MHz comb boot got read as a code defect. Two unsafe degrades
    means the honest answer is to stop, with `C64_FORCE_TURBO_WRITE=1`
    as the named way back to the old behaviour.

A uniform policy in either direction is wrong in one of the two places,
and `tools/test_device_prep.py` pins both halves — mutation-checked:
reinstating the old `writing anyway` turbo degrade fails 3 of its 30
cases, and extending the fail-closed to the REU fails 3 different ones.

**The "write anyway is safe" half only holds because the write is
wrapped, and adversarial review is what established that.** The write can
fail for *the same reason* the read did: with REST refusing, the harness's
own `Cartridge` preset probe is also inconclusive, so `set_reu` includes a
`Cartridge: "REU"` PUT that a C64 Ultimate answers with HTTP 400, and
`set_config_items` catches nothing per item. Unwrapped, that escaped every
call site (all five catch only `DevicePrepError`) and downgraded what
master reported as **exit 4 plus the writemem-wedge ladder** into **exit 1
and a raw traceback**, on precisely the path this project has a documented
habit of misreading as firmware corruption. The general lesson is narrower
than "wrap your writes": a degrade toward action is only as safe as the
action, and the correlation between "cannot read" and "cannot write" is
what makes the failure ordinary rather than exotic.

Two smaller things the same review turned up, both worth keeping:

  - `cpu_speed_enum(1)` returns `' 1'` with a **leading space**, and the
    old unstripped comparison meant the skip could never fire at
    `TURBO_MHZ=1` — so every 1 MHz run performed a redundant, `$88`-risking
    turbo write. The shared prep strips both sides.
  - `C64_SKIP_DEVICE_PREP` is the dangerous hatch, not `C64_FORCE_TURBO_WRITE`.
    FORCE_TURBO is loud and takes a bounded risk that surfaces immediately;
    SKIP_PREP silently inherits the previous lane's clock, which is the
    outcome the turbo policy exists to refuse. It now says so.

One accepted side effect, stated rather than discovered later: four more
rigs now leave the device **REU-Enabled and REU Size = 16 MB** after a
REU-profile or comb run. Both halves matter, and the size half is the one
that bites twice. The harness's own `get_reu_config` docstring records that
a RAM-versus-flash size divergence is exactly the pair that confused a
previous reporter: config PUTs live in memory until `save_config_to_flash`,
which we never call, so the device reports 16 MB while its flash still holds
the item default — until a reboot or power cycle silently restores the
smaller one mid-session. An on-chip build is never given an REU, so no rig
enables one on behalf of an image that does not need it; but the runtime
setting persists, so a subsequent on-chip run on the same device is no
longer evidence that the on-chip products work on a REU-less machine. That
claim needs a deliberately REU-disabled device (or `C64_VICE_NO_REU=1` in
the emulator lane); it can no longer be picked up for free from whatever a
shared device happened to be set to.

Hardware confirmation (independent review run, U64E fw 3.15 commit
`4011c97c`, fpga 125, taken through `acquire_device_lock()`): the device
was found in exactly #212's leftover state — `Turbo Control='Manual'`,
`CPU Speed='48'`, `RAM Expansion Unit='Disabled'` — the turbo write was
correctly skipped, `set_reu(True, size="16 MB")` succeeded and read back
with the `Cartridge` write correctly omitted on the 3.15 shape, and a
second `prepare_device` reported `wrote=[] skipped_write=['reu','turbo']`,
i.e. idempotent with zero PUTs. State restored, lock released.

The prep also prints and records the before- and after-state as
`device_state.json` in the run's own artifact directory (passed by every
call site; the `$UCI_DEBUG_DIR` env fallback resolves to the shared base
dir the next run overwrites, and is normally unset), which is #212's second
half: the comb-boot
misdiagnosis was avoided only because a prep happened to print
`REU before: enabled=False`, and nothing guaranteed that line existed.

Two traps worth keeping. First, **`boot_check.py` does not call
`preflight_reu`** (see the deliberate exclusion above), so it cannot
exercise this path — the cheapest hardware check that does is a
crypto-path rig on a REU-enabled device, or leaving
`C64_SKIP_REU_PREFLIGHT` unset against a deliberately disabled REU.
Second, the standalone `python3 tools/test_reu_preflight.py` runner had
to break this repo's house pattern of catching only `AssertionError`
(`test_pytest_boundary.py`, `test_runner_coverage.py`). Those two are
pure AST inspection and can raise nothing else. This suite is the first
whose code under test *converts* arbitrary exceptions: the fake client's
"you must not have called me" `AssertionError` comes back wrapped in a
`ReuPreflightError`, escapes an `AssertionError`-only handler, and aborts
the run. Measured on a mutant with the on-chip early return removed: six
`ok` lines, a traceback, three tests never run — and the most prominent
text on screen was the `REU PREFLIGHT FAILED` banner, which reads as "your
device has no REU" rather than "the on-chip guard regressed". The runner
now catches `Exception`, digs the causing `AssertionError` out of the
`__cause__` chain, and prints one `ERROR` line per case; the same mutant
now reports 11 ok + 1 ERROR naming the real cause. pytest handled this
correctly all along, which is the argument for it being the primary path.

The scripts:

  - `boot_check.py`       — boot the PRG and assert the backend banner
                            (`BACKEND=uci|ip65`, default uci), the
                            absence of any `FAILED` line, and that the
                            menu was reached. `C64_PRG` overrides the
                            image; `BOOT_TIMEOUT` the menu budget.
  - `phase2_check.py`     — DHCP acquire + local IP readback
  - `phase3_tcp_echo.py`  — TCP connect/send/recv against a local echo server
  - `rig_http_local.py`  — HTTP GET against a local test server
  - `rig_http_live.py`   — HTTP GET against a real internet host (requires
                            internet access from the U64E)
  - `rig_https_banner.py`  — walks the MENU ('I' then 'G') and reads screen
                            RAM at $0400 to prove the HTTPS banner names the
                            build's real `HTTPS_HOST` (issue #128). The only
                            rig that executes `do_https_get`: every other
                            HTTPS rig enters through a DMA'd `http_get`
                            trampoline and skips the menu entirely. Lets the
                            fetch finish and sends 'Q' to leave the viewer,
                            because `do_https_get` only reaches `tls_close` /
                            `net_tcp_close` after the viewer returns — and
                            resetting with a live firmware socket poisons the
                            UCI lease path (power cycle only).
                            **Two traps it was written around:**
                            `decode_screen()` returns LOWERCASE rows (only
                            `screen_text()` uppercases), so comparing a raw
                            row against `"HTTPS GET"` never matches and reads
                            as "no banner" against a perfectly good screen;
                            and at 48 MHz the handshake prints ~24 progress
                            markers that scroll a 25-row screen, so the read
                            must start immediately with no sleep.
  - `rig_https_bad_finished.py` — the client must ABORT on a forged server
                            Finished. Uses the hand-rolled
                            `tools/https_e2e/evil_listener.py` rather than
                            stock `ssl`. `FINISHED_MODE=good` is the control
                            and must be run first. See "Negative-path
                            coverage — the server Finished" under Smoke tests.
  - `rig_https_live.py` — HTTPS e2e against a REAL public server
                            (`HTTPS_TARGET=github.com`, DMA-fed to the
                            PRG so any build works). Pass criteria are
                            C64-side only (sentinel + `http_status=200`).
                            `/Temp` hygiene is the harness's (its
                            `Ultimate64Client`, under the DeviceLock;
                            the old `_temp_gc.py` is retired). Comb
                            `C64_INIT_WAIT=75` is auto-detected from
                            labels.txt. Keep `DEBUG_CAPTURE=0` here.
  - `rig_https_local.py` — HTTPS e2e scaffolding against a local TLS 1.3
                            listener (ECDSA-P256 cert from
                            `tools/https_e2e/certs/`). DMAs a 6502 stub
                            that calls `http_get`, flips the U64E to the
                            CPU speed selected by `TURBO_MHZ` (default
                            48; `TURBO_MHZ=1` runs at stock 1 MHz with
                            all wall-clock budgets auto-scaled by 48x
                            and has been validated end-to-end on real
                            U64E hardware), and captures full
                            diagnostics on pass or timeout.
                            The bounded 6510 bus stream for post-mortem
                            is ON by default (`DEBUG_CAPTURE` defaults
                            to `1`); set `DEBUG_CAPTURE=0` to disable.
                            `EXTERNAL_LISTENER=1` (+ `EXTERNAL_HOST`,
                            `EXTERNAL_PORT`, default 4433) skips the
                            inline listener + repo-cert load and points
                            the C64 at an out-of-band server — e.g. the
                            packaged `dist/c64-https-listener.py`
                            listener; pass criteria then come from
                            C64-side state only. Default OFF.
                            Each run writes a timestamped artifact dir
                            under `$UCI_DEBUG_DIR` (default
                            `/tmp/uci_https_debug/<ISO>/`) containing:
                            packed raw trace (`trace.bin` + meta sidecar),
                            derived `summary.txt` / `tail.txt` /
                            `uci_accesses.txt`, the full 4 KB ring
                            (`ring.bin` + `ring_meta.json`), a DMA-read
                            TLS state snapshot (`tls_state_dump.json`),
                            the listener's `server_result.json`, and
                            `run_info.txt`. Rotation keeps the last 5
                            dirs; `KEEP_DEBUG_ON_PASS=1` preserves
                            PASS runs (the Python-side variable is
                            spelled `UCI_DEBUG_KEEP_ON_PASS`, but the
                            env var actually read is the shorter name). The TLS state snapshot now
                            includes the full 548 B `tls_rec_buf`
                            (handshake plaintext is parsed in place
                            there — see Known issues below for the
                            current stall site).

### End-to-end HTTPS status

**REAL-SERVER MILESTONE (2026-08-21/22, U64E @ 48 MHz, comb):** HTTPS GETs
from the C64 to real public internet servers, and the stretch goal — the
Commodore 64's own Wikipedia article, over TLS, into the REU, scrollable
on screen.

  target            result
  github.com        **HTTP 200**, homepage HTML (CFIN 32.5 s)
  browserleaks.com  **HTTP 200** (CFIN 33.4 s)
  lwn.net           **HTTP 200** (CFIN 38.5 s)
  en.wikipedia.org  **HTTP 200**, 125,235 B article -> REU $10:0000,
                    body byte-verified vs a host reference fetch,
                    on-screen scroll viewer entered (~76 s to full body)

The W1 streaming deframer (`src/tls_deframe.s`) handles the real 11-14
record flights (Certificate spanning ~6 records; CV+Finished sharing the
tail); the W2 streaming consumer stages the leaf into a UCI-only 2048 B
`cert_buf` (`CERT_BUF_SIZE`, so wikipedia's 1636 B leaf fits); the
sibling library verifies real CA-issued chains.

Target is a build knob:
`make HTTPS_HOST=<host> HTTPS_PATH=<path>` (+ `HTTPS_BODY_TO_REU=1` and
the `src/viewer.s` viewer for the wikipedia flow). Rigs:
`tools/uci/rig_https_live.py`, `rig_https_wiki.py`.

**Deframer error codes** (`DF_ERR_*`, defined at the top of
`src/tls_deframe.s`, last value latched in `df_last_err`):

    $01 DF_ERR_HDR_LEN       24-bit length high byte non-zero
    $02 DF_ERR_TOO_BIG       spanning non-Certificate message > carry cap
    $03 DF_ERR_DISPATCH      message handler returned C=1
    $04 DF_ERR_TYPE          unknown handshake message type
    $05 DF_ERR_CERT_FMT      streamed Certificate malformed / no usable key
    $06 DF_ERR_CERT_TOO_BIG  leaf certificate exceeds cert_buf
    $07 DF_ERR_SEQ           not the message tls_state requires (#152)

`$07` is the newest and the only one with a mirror outside this file.
Issue #152: `tls_connect` walks the encrypted flight with four
unconditional `jsr tls_recv_encrypted` calls, and both dispatchers used to
switch on the message-type byte alone — so a server that completed the
unauthenticated CH/SH exchange could send four EncryptedExtensions
messages under the handshake write key and nothing else. Four dispatches
satisfied the four calls, the client derived traffic keys, set
`TLS_STATE_CONNECTED` and reported success, having seen no Certificate, no
CertificateVerify and no server Finished — which also skips the #135
server-name check, a tail call off `x509_extract_pubkey`'s success exit.

The gate reuses `tls_state`, which `tls_connect` already writes immediately
before each receive, as the "which message is due" marker, rather than
adding a parallel `tls_hs_expected` byte: one variable cannot drift out of
step with itself, and it costs no bytes in `tls13.s`, which lands in the
segment with the least ip65 headroom. Both dispatch sites expand the SAME
macro (`TLS_HS_SEQ_CHECK`, `src/tls_hs_seq.inc`) — the UCI streaming arm at
`@hdr_complete` in `src/tls_deframe.s` and the ip65 `.else` arm of
`tls_recv_encrypted` in `src/tls13.s` — because the identical defect lived
in both. The rejection happens before the transcript fold, before any route
and before any handler.

One RFC 8446-legal message is turned away: the optional CertificateRequest
of §4.3.2. This client never sends `post_handshake_auth` and cannot produce
a client Certificate, so such a handshake could not complete here anyway;
it was already refused one step later as `DF_ERR_TYPE`. NewSessionTicket is
post-handshake and cannot legally precede the server Finished. Accepting-
and-skipping either would mean re-entering the deframer pump from inside
dispatch plus a "seen one already" latch to bound a malicious server
streaming them forever — real code, in the tightest segment, to keep alive
a handshake that dies one message later regardless.

The four-entry table is indexed by `tls_state` with a compile-time bias, so
`src/tls_hs_seq.inc` carries `.assert`s that
`TLS_STATE_ENCRYPTED_EXT..TLS_STATE_FINISHED` stay contiguous with
`TLS_STATE_CONNECTED` immediately above: inserting a state in that run of
equates would otherwise silently read the wrong table entry. The two range
tests in the macro are load-bearing rather than defensive, and are not
caught by simply presenting a message in an out-of-window state — the
neighbouring bytes are unlikely to equal the type under test, so the reject
still happens, by code layout rather than by logic. `tools/test_hs_sequence.py`
therefore READS the bytes adjacent to `tls_hs_allowed` (exported for exactly
this) and uses those values as the message type, so removing either bound
turns the reject into an accept. Mutation-checked: widening the upper bound,
and deleting both bounds, are each detected.

Three bugs the local-listener path never exposed, all fixed:
  - **512-content records** (what MFL-honoring servers send) hit a latent
    page-dispatch bug in the record layer's inner-type read — fixed in
    `src/tls_record.s` (page-2 arm), mutation-proven by
    `tools/test_tls_deframer.py::mfl512_full_records`. Every local
    fixture was one byte short of the trigger.
  - **Large-body termination**: identity/chunked bodies past the 512 B
    `http_resp_buf` cap now terminate on a 24-bit CONSUMED-byte count
    (`http_body_total`), not on the frozen stored length (Lane E W4
    rework in `src/http.s`; wikipedia serves the article chunked with no
    Content-Length, so this is the primary path).
  - **THE wikipedia stall (`net_poll` ring-drop, commit d9cd021)**: the
    UCI adapter requested a fixed 512 B per `SOCKET_READ` while its ring
    fill loop silently dropped any byte past the ring's CURRENT free
    space — and the response drain discarded them, bytes the firmware
    counts as delivered. Once the 4 KB ring wrapped (any flight over ring
    capacity: wikipedia's 4.7 KB cert flight is the first target to
    cross it), the stream got a permanent hole one ring-capacity past
    the wrap and the deframer parked forever at that record. github/
    browserleaks/lwn (3.2-4.0 KB flights) squeaked under. Fixed by
    clamping the request to `min(ring_free - 1, 512)` and skipping the
    read when nothing fits (`src/net/uci/net.s`). **Not a firmware bug.**
    Found by decrypting the stalled run's captured ring wrap-aware, after
    a TCP-relay experiment excluded delivery/window causes (full flight
    handed to firmware with zero backpressure, client stalled anyway —
    see `HTTPS_SNI` override knob, added for exactly that experiment).

**U64E lease-poisoning (open device gotcha, separate from the writemem
wedge below).** Resetting the C64 while a firmware TCP socket is still
live poisons the UCI lease path: `GET_IPADDR` then returns 0.0.0.0 on
all interfaces with no error while REST/FTP/menu stay healthy, so the
program loops forever at "REQUESTING DHCP". Survives C64 resets,
`machine:reboot`, and UCI disable/enable — **only a wall power cycle
clears it.** Any live rig that times out leaves the C64 parked in
`http_get` with an open socket, so its cleanup reset triggers this; the
completing runs above do not. Diagnostic trap: probe DHCP with a
FAST-BOOT image (onchip), never the comb image, which does not reach
DHCP inside `phase2_check`/`boot_check` windows at stock clock and reads
as a false 0.0.0.0.

**U64E "writemem exhaustion wedge"** (user-named, DIFFERENT failure): fw
3.14d misses garbage collection on a temp location filled by REST
`writemem`; a long hardware session (~15 PRG loads) fills it CUMULATIVELY
and then REST *and* the UCI bridge wedge together — ping alive, REST
refuses instantly, C64 parks mid-transfer. Power cycle fixes; upstream
GideonZ/1541ultimate#686 (merged, unreleased). Mitigated by
`tools/uci/_temp_gc.py` (FTP-deletes managed `temp<HEX>` files, keep
youngest 2; wired into the live/wiki rigs; since retired — the harness's
`Ultimate64Client` sweeps `/Temp` under the DeviceLock). Budget PRG loads per session;
`readmem` is not implicated.



The TLS 1.3 handshake now completes end-to-end against the local test
listener (ECDSA-P256 cert, `tools/https_e2e/certs/`) on **both** backends:
UCI/U64E at 48 MHz turbo and stock 1 MHz, and ip65/VICE at stock 1 MHz
no-WARP (after the 255-byte TCP RX clamp fix in `src/net/ip65/net.s`;
see `tests/rig_phase3_https_1mhz.py`). The flow, identical across both
backends:

**U64E wedge episode (2026-07-27/28, resolved — know the signature):**
the U64E at 10.43.23.81 spent 2026-07-27 in a runtime wedge where
EVERY TLS handshake stalled deterministically at the first encrypted
record (screen `...KEYS ENC1 RX`, never GOT2, `net_last_error=0x86`,
`tls_recv_sub_progress=0x02`), at any clock, while DHCP/TCP/plaintext
kept working; the D64 REST mount also failed (broken pipe). Soft
resets did NOT clear it; the device then hard-crashed (unresponsive
to its power button) and a hard power cycle fixed everything.
Firmware 3.14d was UNCHANGED throughout (same image passed May-2026
e2e) — this is transient device instability, not a firmware update,
not client code (the 2026-05-20 known-good commit failed identically
while wedged; the identical setup passed on the C64U). Tracked with
full evidence in
[c64-test-harness#141](https://github.com/JC-000/c64-test-harness/issues/141).

**READ THIS BEFORE ACTING ON THE ABOVE — the screen is NOT diagnostic.**
A second, unrelated cause produces a character-for-character identical
display (`CH / SH / HK1 / KEYS / ENC1 / RX`, never GOT2): running the
**REU-profile build on a machine whose REU is absent or disabled**. In
that profile `src/crypto/fe25519.s:440` fetches every multiply row from
the REU by DMA; with no REU the DMA silently no-ops, the rows keep
`reu_mul_init`'s residue, the X25519 shared secret is wrong, and the
first encrypted record fails its AEAD tag. It is not even hung —
`tls13.s` spins 65,536 net_polls at ~40 ms each, about **44 minutes**,
which reads as a lockup. Reproduced on the U64E 2026-08-14 with one
PRG and only `RAM Expansion Unit` varying: Enabled ⇒ PASS 83.4 s,
Disabled ⇒ stalls at RX (issue #97).

  **The discriminator is `net_last_error`:**

    $86 (UCI_ERR_READ_FAIL) → device wedge; power cycle at the wall
    $00                     → no REU behind a REU-profile build;
                              enable the REU, or use an onchip build
                              (c64-https-uci-onchip.prg needs none)

  `$86` is a discriminator only *inside* this stall, never on its own.
  `net_poll` sets it on any SOCKET_READ error bit, and one such bit ends
  an ordinary fetch: the live github.com run of 2026-08-28 finished
  `http_status=200`, `http_get` C=0, and still dumped
  `net_last_error=$86` with `net_tcp_state=$00` (the `$86` path forces
  `NET_TCP_ERROR`, then `net_tcp_close` returns it to CLOSED). Reading a
  bare `$86` as a wedge is the #97 mistake in a new costume.

  `tls_recv_sub_progress` is `$02` in BOTH and distinguishes nothing.
  Do not act on the screen alone — that mistake was made on #97 and
  cost an outside contributor a wasted cold power cycle.

  The REU half of that ambiguity is now caught before the run: see
  "REU preflight" under "UCI rig scripts". If a guarded script got as
  far as printing `RX`, the REU cause has already been excluded.

  - ClientHello → ServerHello (X25519 key share)
  - EncryptedExtensions, Certificate, CertificateVerify (sibling
    c64-nist-curves P-256 ECDSA verify, Phase C.4 cc182f1; full
    handshake measured at 81.9 s on U64E 48 MHz — see the ECDSA
    benchmark subsection)
  - Server Finished verified
  - Client Finished computed + sent under HS write key
  - Application traffic keys derived; AEAD seq counters reset to 0
  - HTTP/1.1 GET sent under app write key
  - Server NewSessionTicket records (rejected as non-application),
    then the HTTP response record — decrypted, fed into the TCP
    ring, parsed by `http_recv_response`
  - `http_status = 200`, `http_resp_buf = "HELLO FROM TLS SERVER"`,
    `http_resp_len = 21`

**ECDSA P-384 also wired end-to-end (Phase 5).** The TLS dispatcher
now negotiates `ecdsa_secp384r1_sha384` (0x0503) alongside the existing
P-256/SHA-256 path; on a 0x0503 CertificateVerify it routes through
`src/crypto/ecdsa_verify_384.s`, which composes the dual-overlay swap
(SHA-384 overlay → ECDSA-P384 curve overlay) plus the sibling's
`ecdsa_verify_384` to verify the server's signature. The
`tls_handle_certificate` cert handler dispatches on `ecdsa_curve_id`
and writes the 48 B P-384 pubkey into the dedicated
`ecdsa_pubkey_x_384` / `_y_384` slots in CRYPTO_BSS (Phase 5 Fix B).
The CertificateVerify signed-content blob is 130 B (RFC 8446 §4.4.3:
64-space pad + 33 B context + 1 B sep + 32 B SHA-256 transcript;
the transcript-hash function stays SHA-256 because c64-https
offers exactly one cipher suite, TLS_CHACHA20_POLY1305_SHA256
(0x1303, `src/tls_handshake.s:85`, echo-verified at :380), whose
hash is SHA-256 — Phase 5 Fix A). The
end-to-end test is `tools/uci/rig_https_local_p384.py` (mirrors
`rig_https_local.py` with P-384 cert profile via swapping CERT_PATH
/ KEY_PATH to `tools/https_e2e/certs/server-p384.{pem,key}`); see the
"ECDSA P-384 verify wall-clock" subsection for the wall-clock
expectation. Negotiation plumbing test
`tools/test_tls_p384_negotiation.py` confirms ClientHello advertises
both 0x0403 + 0x0503 and the dispatcher reaches the P-384 path on
0x0503 CertificateVerify (2/2 PASS as of Phase 5).

### Server handshake deadlines and the CLOSED line

A failed handshake always prints `TLS HANDSHAKE FAILED`; `do_https_get`
adds `SERVER CLOSED CONNECTION` when `net_tcp_state` is CLOSED (UCI: a
zero-length read, i.e. the peer closed the connection; ip65: FIN or RST; a
UCI RST is ERROR). The second line says the socket was closed by then, not why the
handshake failed: a peer can send a flight and a FIN together.

Deadlines, one measurement each (2026-12-08, from a Mac: send ClientHello,
never answer, time to the server's FIN): browserleaks.com 45 s, lwn.net
60 s, github.com 90 s, en.wikipedia.org 120 s.

uci-onchip on a U64E at 48 MHz sends its client Finished at about 49.5 s
(n=1), after browserleaks.com has closed; it fails there with `FIN` as the
last marker, `tls_last_state=$06`, `net_last_error=$87`. uci-comb on a U64E at
48 MHz and uci-onchip on a C64 Ultimate at 64 MHz make the window (two
fetches each, 2026-12-08/09, dev firmware 3.15a). The CLOSED reading there was taken
after `net_tcp_close`, which always stores CLOSED, so it does not show what
state the failure itself left.

Wikipedia's key share: `$1D` on 2026-12-05; `$EC` on 2026-12-09 on both a
U64E at 48 MHz and a C64 Ultimate at 64 MHz.
Test: `tools/test_server_closed_msg.py`.

### Summary of recent fixes (post-PR23 branch)

Five latent bugs and three new ones were cleared to get here:

  1. `tls_transcript_update` 16-bit length fix
     (pre-existing, cherry-picked `2f01c0d`).
  2. CertVerify / Finished transcript ordering — snapshot before
     dispatch, fold after (`2bb014a`).
  3. `fp_zero` clobbering Y across calls in `ecdsa_parse_der_sig`
     (`f006f10`).
  4. Off-by-one SHA-256 length field in CertificateVerify signed
     digest (`4a2c4f3`).
  5. `tls_derive_traffic_keys` not setting CLC on success
     (`cf8d326`).
  6. Client Finished ordering vs. traffic-key derivation, and
     reloading `hkdf_prk` from `tls_c_hs_secret` before computing
     the client Finished HMAC (`4130356`).
  7. AEAD sequence counters reset at handshake→application key
     boundary per RFC 8446 §5.3 (`a18f324`).
  8. `http.s` state_body now polls when ring briefly empty instead
     of declaring the body complete on the first empty tick
     (`7821ffb`) — removed the "http_status parses, body truncated"
     symptom documented previously as a known issue.
  9. `http_recv_response` state transitions fall through instead of
     returning @not_done, so one dispatch walks status + headers +
     body when they all fit in a single TLS record (`fbc7d10`).
 10. ip65 TCP RX callback 255-byte clamp removed (PR #27). The old
     callback truncated `cb_remaining` to 255 when the high byte was
     non-zero while ip65 ACKed the full `tcp_inbound_data_length`,
     silently dropping bytes 256+. Any TLS record &gt;255 B (Certificate
     in particular, ~369 B in the local listener setup) got partially
     delivered and the TLS reassembly buffer ended up gluing a prefix
     of record N onto bytes from record N+1. Replaced with a
     16-bit-safe copy loop that mirrors the UCI adapter.
 11. Phase C.4 (`cc182f1`) — replaced the in-tree P-256 primitives
     (`ecdsa_{curve,fp,mod,points}.s`) with the sibling
     `libs/nistcurves/` P-256 integration (`build/lib/nistcurves-p256.a`,
     always-resident under both backends). `src/crypto/ecdsa_verify.s`
     is now a thin dispatcher that packs the big-endian input struct
     and calls `ecdsa_verify_256`. Handshake wall-clock on U64E 48 MHz
     dropped to **81.9 s** end-to-end. The orphan in-tree primitives
     and legacy ACME-era `ecdsa_*_384.asm` stubs were physically
     deleted in Phase G.

### Known issues

  - `http_recv_response` now terminates body-read on a Content-Length
    match: a 16-bit `http_content_length` sentinel ($FFFF = absent)
    lives in SHADOW_BSS at `$A851`, populated by a case-insensitive
    header match for `Content-Length:` requiring a single SP after
    the colon. Once `http_resp_len` equals `http_content_length`,
    state_body returns C=0 and `http_get` exits cleanly. When the
    header is absent the parser falls back to the previous
    keep-polling behaviour (preserves streaming paths).
    W4 added `Transfer-Encoding: chunked` support on top: a matching
    header (same case-insensitive single-SP matcher shape) sets
    `http_chunked`, and the body state routes through
    `http_state_body_chunked` (src/http.s), which strips chunk framing
    — hex size lines incl. extensions, per-chunk CRLF, terminal
    `0\r\n\r\n` with optional trailers — copying only payload into
    `http_resp_buf` (truncate-at-capacity at 512 B: the buffer holds
    the prefix, the rest is consumed and discarded so the terminal
    chunk still terminates cleanly with C=0). Chunks >64 KB would wrap
    the 16-bit `http_chunk_rem` and desync to the poll-timeout
    fallback; real servers chunk at 8-32 KB. The body-state handler
    moved out of `CODE` into the new `HTTP_AUX_CODE` segment (UCI:
    LOADER; ip65: CRYPTO_OVERLAY — ip65's LOADER had 8 B free), which
    is also where the header-state reset (`http_hdr_init`) and the
    `Transfer-Encoding` matcher live. Covered by the chunked /
    large-header span-mode vectors in `tools/test_http.py`.
  - `net_tcp_set_recv_cb` is an RTS stub (no callers in-tree).
  - Boot banner line 03 still says "rr-net" under ip65 build even
    though Phase 2 made it backend-aware — this is correct/expected
    behavior. Under UCI it says "UCI NETWORKING". Those two strings
    are the whole of `net_banner_str`
    (`src/net/ip65/net_banner.s` / `src/net/uci/net.s`), and
    `tools/uci/boot_check.py` asserts against them, so keep the two
    in step. (This entry used to claim the UCI line read
    "ULTIMATE 64 ELITE (UCI)" — it never did.)
  - The delay-loop fence adds ~2.5 ms overhead per UCI register access
    at 1 MHz (negligible for networking, but visible in tight loops).
  - `http_resp_buf` is rendered through `ascii_chrout` (a small
    translator in `src/boot.s` adjacent to `print_resp_body`) before
    being handed to KERNAL CHROUT.  Issue #28 — the original pipeline
    sent raw ASCII straight to CHROUT, which renders ASCII lowercase
    `$61-$7A` as PETSCII graphics characters in the default
    uppercase/graphics character set.  `ascii_chrout` passes
    `$20-$60` unchanged, folds lowercase `a-z` to uppercase (strategy
    B: `sub #$20`), remaps `$0A` LF to `$0D` CR, and drops everything
    else.  Body text therefore renders correctly regardless of case
    (all letters appear as uppercase glyphs; case is dropped).
    Verified end-to-end on U64E at 48 MHz by
    `tools/uci/rig_https_print_body.py` with a mixed-case response
    body.  `http_resp_buf` still holds raw ASCII — only the render
    pipeline is translated.
  - **X25519 sibling (`libs/x25519@v0.6.0`)** —
    `make USE_X25519_SIBLING=1` builds against the sibling; default is
    OFF, the in-tree implementation remains the shipped default until
    the flag flip is decided. The v0.6.0 pin landed via PR #55 along
    with the c64-lib-contract alignment; it drops the bank-2 squaring
    table and reclaims RAM under the post-W1 hot/cold split (see
    "Memory layout" below). Earlier-pin caveats (Phase C.1 hang,
    v0.3.0 retry rollback, v0.4.0 H2 defensive REU re-inits) are all
    superseded by v0.6.0; the file-level history lives in the c64-x25519
    repo's release notes. The ip65-side `LIB_NISTCURVES_P256_BSS`
    overflow that used to be recorded here was the *default* build's
    overflow and is fixed (see the CRYPTO_COLD_SHADOW entry under
    "Memory layout").

    **`USE_X25519_SIBLING=1` no longer links under EITHER backend.**
    It linked under UCI from the v0.10.1 / v0.11.0 wave pins (issue
    #112, symbol collision resolved) until the Wikipedia cert_buf
    growth moved the resident 2,048 B `CERT_BUF_BSS` into
    CRYPTO_OVERLAY; the sibling's page-aligned tables no longer fit
    alongside it + TLS_DEFRAME_CODE (measured 2026-08-21, both
    baselines confirmed against the pre-growth tree). This is an
    accepted casualty: the flag ships in nothing, and the resident
    deframer + Wikipedia-capable cert_buf are worth more than an
    opt-in nobody ships. ip65 remains the older, structural overflow:

      make BACKEND=uci USE_X25519_SIBLING=1
        Segment 'X25519_BSS' overflows memory area
        'CRYPTO_OVERLAY' by 1280 bytes             # post-cert_buf-growth
      make USE_X25519_SIBLING=1                 # ip65
        Segment 'X25519_RODATA' overflows memory area
        'CRYPTO_OVERLAY' by 3584 bytes

    The collision was `ld65: Error: Duplicate external identifier:
    'reu_mul_tables_init'` — both libraries shipped a SPEC §8.2
    `reu_mul` provider, and c64-https pulled both: under
    `USE_X25519_SIBLING=1` `src/boot.s` *imports* `reu_mul_init`
    (the sibling owns the table), so ld65 pulls nistcurves'
    `reu_mul_init.o` to satisfy it because `nistcurves-p256.a`
    precedes `x25519.a` on the link line, and then the sibling's own
    provider arrives anyway via `reu_clear_wide`. The remedy is one
    line in `tools/integration/build_nistcurves_p256.sh`: drop
    `reu_mul_init.o` alongside the `mul_8x8.o` / `data_shared.o`
    drops already there. c64-https is the §8.0 APP_OWNED case for
    that primitive, so the member is surplus in every configuration —
    and provably inert in the shipped ones, since the REU-profile PRGs
    were byte-identical with and without the drop. (Measured when four
    variants shipped; the lineup is three now and carries no REU-profile
    image at all, so the drop is inert in the release by construction.)

    Note the near miss: had ld65 resolved instead of erroring,
    `reu_mul_init` would have bound to nistcurves' table builder
    rather than the sibling's — a different routine writing through a
    different buffer set, with no diagnostic.

    **This was a semantic merge collision, not a regression in either
    change, and PR #102 should not be read as having been wrong.** Its
    evidence that the sibling links was honest on its own branch: at
    76d876c the nistcurves pin was still v0.6.0
    (`git ls-tree 76d876c libs/nistcurves` -> 00d2626), and at v0.6.0
    no *archive* carries `reu_mul_tables_init`. The symbol exists in
    that tree — `src/main.s:254` exports it — but `main.o` is
    deliberately excluded from every `lib-*` archive target
    (Makefile:223), and c64-https links archives only. Upstream #81
    later moved the provider out of the never-archived driver into
    `src/reu_mul_init.s` precisely so it would ship to consumers,
    which is what put it in our link at v0.9.1. Meanwhile the
    nistcurves bump (f87d76d) landed on a parallel branch that is not
    an ancestor of 76d876c
    (`git merge-base --is-ancestor f87d76d 76d876c` -> false), so
    neither branch could see the collision; it existed only on merged
    master.

    (Archaeology contributed by the deferred-followups lane. The
    "v0.6.0 does not export it at all" phrasing that came with it is
    too strong and would not survive a grep — the export is right
    there in main.s. The load-bearing fact is *never archived*.)

    ip65's remaining overflow is structural: its `CRYPTO_OVERLAY` is
    4,212 B against UCI's 7,680 B, and it already holds TLS_CODE +
    CRYPTO_AUX_CODE before the sibling's `X25519_RODATA` (2,304 B) +
    `X25519_BSS` (1,536 B) + the ladder/init code the Makefile routes
    there arrive. Fixing it is a cfg restructure, not a flag.

    **The flag stays OFF by default.** Nothing ships the sibling, and
    flipping the default is a separate decision that wants a hardware
    handshake behind it, not just a link and a KAT. (The old warning
    against flipping at the v0.6.0 pin — upstream #64, wrong result
    for a peer u with bit 255 set — is moot at v0.11.0, which is well
    past the v0.7.0 fix. The in-tree implementation never had that
    bug: `src/crypto/x25519.s` writes the RFC 7748 mask back to
    `x25_u+31`, so its x_1 read sees the masked value, and
    `tools/test_x25519.py` RFC 7748 vector 2 — whose u ends `0x93` —
    passes 73/73 on the in-tree build.)

    The pin is now **v0.11.2**. The v0.6.0 -> v0.10.0 migrations the
    wrapper had to absorb (the §4 `LIB_X25519_CODE` /
    `LIB_X25519_INIT_CODE` segment renames, the `x25_x1` buffer added
    by v0.7.0's #64 fix) are done and documented in
    `tools/integration/build_x25519.sh`'s header. v0.11.0 and v0.11.1
    are both pure export-surface / link-guard changes — upstream states
    the library PRG is byte-identical across v0.8.0 through v0.11.1 —
    so neither needed any wrapper work. v0.11.1 adds §6.6/§6.7
    placement guards (the previously-silent SQTAB placement hazard now
    dies as a named `lderror` in both directions) and makes
    `ZP_CONFIG_NO_EXPORTS` / `REU_CONFIG_NO_EXPORTS` actually reachable
    from a consumer `-D`; none of that binds c64-https while the flag
    stays off.

    The `USE_NISTCURVES_ONCHIP` / `USE_X25519_SIBLING` mutual
    exclusion at `Makefile:90` still stands, and its stated reason is
    still true: both archives export `reu_fetch_mul_row`. Upstream's
    `X25519_ONCHIP_MUL` profile (`LIB_X25519_REU_BANKS_USED = 0`, no
    `reu_fetch_mul_row`) would dissolve it, but our wrapper stages
    sources directly rather than calling `make -C libs/x25519`, so
    adopting that profile is wrapper work, not a flag.

    `tools/integration/build_x25519.sh` is the integration wrapper. It
    does **not** call `make -C libs/x25519` — it stages three sibling
    sources, sed-rewrites `.segment "CODE"` to `CRYPTO_CODE`, and
    hand-emits the `X25519_RODATA` / `X25519_BSS` data modules. (An
    earlier revision of this file pointed at a
    `make -C libs/x25519 lib-x25519-scalarmult` target; no such target
    exists upstream at any tag. The real targets are `lib`,
    `lib-verify`, `lib-x25519-1764`, and — from v0.8.0 —
    `lib-x25519-onchip`.) Both the sed rewrite and the hand-written
    data modules are what a version bump has to be migrated through.
  - **CRYPTO_OVERLAY collisions are now caught by MemoryPolicy.** All
    `tools/uci/*.py` test scripts derive their scratch DMA addresses
    from a `MemoryArbiter` backed by a c64-https-aware `MemoryPolicy`
    (factory in `tools/uci/_memory_policy.py`, parses ld65 segment
    markers from `build/labels.txt`). The harness's transport-layer
    write guard (c64-test-harness PR #95) raises `MemoryPolicyError`
    before any byte hits the wire on a region collision. New
    `tools/uci/` scripts should reuse `build_policy_and_arbiter()`
    rather than hardcoding addresses. The migration left
    `unknown_policy=WARN` so writes outside declared segments surface
    as `UserWarning`; tightening to `DENY` is a follow-up.
  - **P-384 build targets are still broken, but one link fewer.**
    The `ar65` staging failure (`nistcurves_p384_staging/curve/
    ecdsa384.o` never produced) was **ours, not upstream's**:
    `build_nistcurves_p384.sh` hardcoded the archive member name
    `ecdsa384.o`, while upstream renamed it to `ecdsa384_nocomb.o` in
    commit `64b313d` (c64-nist-curves issue #61), released in
    **v0.5.0** — i.e. before our own v0.6.0 pin, and unchanged by
    v0.7.0/v0.8.0. Upstream's `Makefile` builds every P-384 archive
    from `LIB_P384_VERIFY_OBJS = ... $(BUILD_DIR)/ecdsa384_nocomb.o`.
    Fixed 2026-08-13; both `nistcurves-p384-sha384.a` and
    `nistcurves-p384-curve.a` now build. The chain then hits the
    **next** blocker, which is exactly the one predicted here:
    `LIB_NISTCURVES_SHA384_TABLES` overflows `OVERLAY_REGION` by
    **1536 B** (`cfg/p384-overlay-sha384.cfg(29)`; the slot is
    $4200-$5FFF = 7,680 B). A third, independent defect blocks the
    embed variant: `make BACKEND=uci USE_OVERLAY_P384_EMBED=1` from
    clean dies with `No rule to make target 'build/labels.txt'` —
    the overlay rules take an order-only `| build/labels.txt` but
    that file is only a side effect of the main link, whose bootstrap
    rule is gated off under this flag. Also now dead: the wrapper's
    `ec_scalar_mul_384_shim` — `od65 --dump-imports` shows
    `ecdsa384_nocomb.o` imports `ec_scalar_mul_var_384`, not
    `ec_scalar_mul_384`, so the `ECDSA_NO_COMB` variant already does
    the variable-base fallback the shim was written to supply (it is
    never pulled, so it is harmless; retire it with the next P-384
    pass). No P-384 target has ever built cleanly end-to-end. Issues
    #32 and #45 were closed as stale; file fresh issues against this
    chain when P-384 enablement resumes. TLS-level P-384 verify
    remains stubbed regardless (see `project_p384_stubbed`).
    The v0.9.1 bump briefly moved this failure *earlier* — upstream
    #90's per-variant manifests renamed `lib_manifest.o` /
    `zp_config.o` to `lib_manifest_sha384.o` / `zp_config_p384verify.o`
    etc., which the wrapper's hardcoded archive list could not find.
    Both P-384 wrappers now **discover** those member names instead, so
    the chain again stops exactly at the SHA-384 `OVERLAY_REGION`
    overflow above — verified, same 1536 B, at the v0.9.1 pin.
  - **§6.1 IS SATISFIED: no archive member is edited.** From the
    `libs/nistcurves` **v0.11.2** pin the wrapper requests the §8.0
    APP_OWNED shape through `CONTRACT_DEFINES` (SPEC §6.2) instead of
    deleting members: four `SHARED_*` switches, `LIB_NO_BARE_EXPORTS=1`
    and `LIB_SHARED_SQTAB_BASE=0xBC00`. The manifest then *attests* the
    deferral — `SHARED_PRIMITIVES=$0000`, `SHARED_CONSUMES=$0007` — so
    the §8.0 disjointness and coverage asserts are live in
    `src/lib_contract_asserts.s`, profile-independently, where they were
    previously recorded as "not writable today".

    Three ownership questions moved to c64-https as a result, all in the
    direction §8.0 always implied:
      - `poly_prod_lo/hi` — we provide the §8.3 `ct_mul_8x8` body, so we
        own its product scratch. `poly1305.s` exports them in every
        profile now (it used to import under onchip).
      - `sqtab_lo/hi` — we provide `sqtab_init`, so we own the table.
        `data.s` defines them in every profile; the `sqtab_reserved`
        placeholder is gone. The sibling still reads through its own
        equates derived from `LIB_SHARED_SQTAB_BASE`, deriving
        `sqtab_hi = base+$0200`, so the labels MUST land at
        `$BC00`/`$BE00` — the Makefile's post-link check asserts it.
      - the ABI import is the prefixed `LIB_NISTCURVES_ABI_VERSION`; the
        bare name is suppressed by the export gate.

    **Two upstream fixes made this possible, and the second is the one
    that cost a day.** v0.11.1 made `SHARED_CT_MUL_8X8` assemble against
    the on-chip TU (c64-nist-curves#123, filed from here) — before that
    the wrapper needed a glue TU that `.include`d pristine library
    source. v0.11.2 added the **knob-staleness guard**: a changed
    `CONTRACT_DEFINES` used to reuse stale objects and exit 0 with a
    *different archive than requested*. An attempt at this change before
    that guard produced a comb image that would not boot, and the cause
    looked like our ownership changes; it was mixed objects. If a
    `libs/nistcurves` build ever behaves inexplicably after a define
    change, check the pin is >= v0.11.2 before debugging anything else.

  - **Sibling-archive member names are DISCOVERED, never hardcoded —
    and this is load-bearing.** Upstream v0.9.0 gave each of its nine
    archives its own per-variant `zp_config_*.o` /
    `lib_manifest_*.o` / `precalc_manifest_*.o`.
    `tools/integration/build_nistcurves_p256.sh` rebuilds the ZP object
    with c64-https's slot overrides (`zp_ptr2 = $3d`,
    `fp_mul_i = $39`, `fp_mul_j = $3a`) and then re-archives strictly by
    `ar65 t upstream.a`. Writing that rebuild to a hardcoded
    `zp_config.o`, as it did before the v0.9.1 bump, means the override
    object is **silently dropped** and the upstream-default member
    archived in its place — restoring `zp_ptr2 = $fd` (collides with
    c64-https `zp_temp`/`zp_count` during cert parsing) and
    `fp_mul_i/j = $2c/$2d` (inside the fe25519 claim `$2c-$37`). There
    is no link error for this; it is runtime memory corruption several
    layers from its cause. The wrappers now fail loudly on an absent,
    ambiguous or unrecognised member name, apply the matching upstream
    `-D` variant gate (it selects which slots get `.exportzp`), and
    **post-check the emitted object with `od65`** so the override is
    proven rather than assumed. Verify from the link if you ever doubt
    it: `build/labels.txt` must show `fp_mul_i=$39`, `fp_mul_j=$3A`,
    `zp_ptr2=$3D`.

    **The slot is spelled `nistcurves_zp_ptr2` from v0.10.0.** The
    §6.5 rename window made the four general-purpose scratch slots
    canonically `nistcurves_zp_{tmp1,tmp2,ptr1,ptr2}` and left the
    bare `zp_*` names as aliases — but the alias *assignment* is not
    `.ifndef`-guarded, so the old `-D zp_ptr2=$3d` stopped being an
    override and became `zp_config.s(56): Error: Symbol 'zp_ptr2' is
    already defined`. That is the good outcome for once: this class
    of mistake is normally silent. The od65 post-check now reads the
    canonical name, because the bare one disappears under
    `-D LIB_NO_BARE_EXPORTS=1` and a guard that can go vacuous under a
    build-tightening flag is worse than no guard.
  - **`poly_prod_lo` / `poly_prod_hi` are a RENDEZVOUS, not private
    scratch — and c64-https owns them, in every profile.** Two bytes,
    and getting the direction wrong is silent wrong crypto with no link
    error anywhere. The onchip row generator `og_common` (in the
    sibling's `mul_8x8_onchip.o`) does `jsr ct_mul_8x8` — which under
    `SHARED_CT_MUL_8X8` resolves to c64-https's body in
    `src/crypto/poly1305.s` — and reads the product back out of
    `poly_prod_lo/hi`. Writer and reader must address the *same* two
    bytes.

    SPEC §8.3 settles the direction: whoever provides the `ct_mul_8x8`
    body owns its product scratch. We provide it, so `poly1305.s`
    exports the pair unconditionally.

    **The ownership flipped twice before landing there**, which is worth
    keeping because both intermediate states looked reasonable. Through
    the v0.9.1 pin upstream gated the bytes with the `ct_mul_8x8` body,
    so the sibling had none and our glue TU imported ours. v0.10.0 moved
    them *outside* the gate (`fp_sqr`'s diagonal path writes them with no
    `ct_mul_8x8` involved), surfacing as `mul_8x8.s(223): Error: Symbol
    'poly_prod_lo' is already an import`, and the fix at the time
    inverted ownership under onchip only — `poly1305.s` imported the
    sibling's pair. v0.11.1 then put them inside the gate as **imports on
    the library side** (c64-nist-curves#123), which is the shape §8.3
    describes, so the profile split disappeared and we own them again.

    The failure mode is the same at every step and is why this entry
    exists: if both sides define a pair, the link **SUCCEEDS** with two
    disjoint pairs, `og_common` reads two bytes nothing ever wrote, and
    every on-chip-generated multiply row is wrong.

    Guarded behaviourally, not structurally: `tools/test_ecdsa_kat_oracle.py`
    on an onchip or comb build is the test that catches it (6/6 including
    3 negative CAVP vectors; a zeroed row set fails the 3 positive ones).
    Run it against **an onchip or comb PRG specifically** after any change
    in this area — the REU-profile build exercises a different multiply
    path and will pass regardless. Note also that neither §8.0 assert
    covers this: the coverage assert cannot fire while `APP_OWNED` spans
    every allocated bit.

  - **The v0.7.0/v0.8.0 UCI `CRYPTO_HOT` overflow is RESOLVED at
    v0.9.1 — and no cfg change was needed.** Recorded here because the
    obvious remedy was nearly taken and would have been the wrong
    trade. The failure was real: `LIB_NISTCURVES_P256_RODATA` overflowed
    `CRYPTO_HOT` by **207 B** at v0.7.0/v0.8.0, because CRYPTO_HOT sat
    *one byte* from full at the v0.6.0 pin (rodata `009E1F..009FFE`,
    region ends `$9FFF`) and v0.7.0's validation gate adds +208 B of
    **code**. 1 − 208 = −207. Exact.

    v0.9.0 then deleted 288 B of dead RFC 6979 self-test vectors from
    `curve256.o` (upstream #91) — an object our archive ships — and the
    rodata half of the pressure went away:

      segment                     v0.6.0        v0.9.1        delta
      LIB_..._P256_CODE           $1FB4 (8116)  $2084 (8324)  +208
      LIB_..._P256_RODATA         $01E0 (480)   $00C0 (192)   -288
      LIB_..._P256_BSS            $0520 (1312)  $0520 (1312)     0

      UCI CRYPTO_HOT last byte used: $9FFE -> $9FAE (**81 B free**)

    So the shelved remedy (routing `LIB_NISTCURVES_P256_RODATA` to
    `CRYPTO_OVERLAY`) was **not adopted**: `CRYPTO_OVERLAY` stays
    entirely free, the three mutually exclusive flags that contend for
    it keep exactly the contention they had, and
    `tools/uci/_memory_policy.py` sees an unchanged `$4200-$5FFF`.
    Both cfgs are byte-identical across this bump. Note the corollary
    for the next bump: **81 B is the whole margin**, and 288 B of it
    was a one-off recovery of dead weight that cannot be recovered
    twice.

    v0.9.0 is an ABI break upstream (`LIB_ABI_VERSION` 0 → 1, 17
    exports removed). Measured against our tree rather than assumed:
    dumping every export of the staged archive at both pins and every
    import of c64-https's own objects, **31** symbols left the archive
    (upstream's 17 plus 14 more that the new per-variant
    `zp_config_p256verify.o` / `precalc_manifest_p256verify.o` narrow
    away) and the intersection with what c64-https imports is
    **empty**. The whole library surface we consume is four symbols:
    `ec_base_x`, `ec_gx256`, `ec_scalar_mul_var`, `ecdsa_verify_256`.
    The removed ZP slots could not have bitten us either way —
    c64-https contains zero `.importzp` directives and defines every
    slot locally in `src/constants.inc` / `src/crypto/shared/zp_canon.inc`.
  - **VICE harness gotcha**: any test that exercises sibling
    `libs/nistcurves` P-256 primitives (`fp_mul`, `fp_inv`,
    `ec_scalar_mul_var`, `ecdsa_verify_256`, ...) MUST launch VICE with
    `-reu`. The sibling's `fp_mul` fetches 8x8 multiply rows from REU
    banks 0/1 (populated by `src/boot.s::reu_mul_init`). Without `-reu`,
    the row fetch silently no-ops and `mul_dma_lo/hi` at $BA00/$BB00
    stays stuck at `reu_mul_init`'s final-iteration residue (a=255), so
    every `fp_mul` returns `a*255*b mod p` instead of `a*b mod p`.
    Cascade: wrong `w=s^-1 mod n`, wrong `u1`/`u2`, wrong computed `R`,
    `R.x != r`, verify returns C=1. **Use the helper at
    `tools/_vice_helpers.py::default_vice_config()`** (PR #53) — it
    pre-applies the mandatory `-reu -reusize 512` flags. **Eight** suites
    go through it — `test_x509.py`, `test_ecdsa_kat_oracle.py`,
    `test_x25519.py`, `bench_x25519.py`, `test_p384_symbols.py`,
    `test_finished_verify.py`, `test_tls_record.py`,
    `test_tls_handshake.py` — i.e. the ones that touch the P-256 path.
    That is **not** "all in-tree VICE tests", as this line used to say:
    fifteen other files still build `ViceConfig` directly
    (`grep -ln 'ViceConfig(' tools/*.py tests/*.py`), including
    `tools/run_all_tests.py`, the primary runner, which hand-spells
    `extra_args=["-reu", "-reusize", "512"]` at its own lines 158-159.
    Migrating those is open work. Mirror the helper in any
    new VICE test rather than spelling the flags out by hand. The UCI path is unaffected because the U64E hardware has
    REU enabled by default; the symptom was VICE-only.
    The single deliberate exception is `C64_VICE_NO_REU=1`, which makes
    `default_vice_config()` drop the REU flags (and say so on stderr).
    It exists so the shipped onchip PRG's "no REU required" claim has a
    runnable test — see the packaging validation record for the exact
    invocation. Never set it for a REU-profile build: that is precisely
    the silent-garbage case above.
  - **Do not cap BASIC's MEMSIZ on 'Q' to protect the image.** After
    'Q' BASIC owns $0801-$9FFF, and a cap (MEMSIZ = FRETOP = VARTAB, so
    any allocation is ?OUT OF MEMORY) was tried and dropped in review:
    every quoted string in direct mode, `LOAD"name",8` and `OPEN` with a
    filename included, became ?OUT OF MEMORY, so nothing could be loaded
    without a reset; and it did not hold anyway -- `OPEN 2,2` (RS-232)
    copies KERNAL MEMTOP to MEMSIZ via $E0F9, after which `DIM` overwrote
    2,819 B of the image. The rule is instead: SYS re-entry is valid only
    before BASIC allocates anything.

### VIC-II blanking — worth 6.3%, not the fleet's "20-25%"

`src/vic.s` provides `vic_blank` / `vic_unblank` (clear/set DEN, bit 4 of
`$D011`). Until 2026-08-15 c64-https did **no** blanking anywhere, so
every shipped PRG paid full badline DMA through the whole handshake.

**Blanking is scoped to the three CPU-bound primitives, deliberately** —
`x25519_base` and `x25519_scalarmult` (`src/tls_ecdh.s`) and the
`ecdsa_verify` dispatch (`src/crypto/ecdsa_verify.s`). Those are the great
majority of handshake wall-clock and produce no screen output of their
own. Wrapping `tls_connect` instead would be slightly smaller and faster
but would hide the CH / SH / HK1 / KEYS / ENC1 / RX progress markers,
which are this project's primary field diagnostic — a stock-C64 user
would get a black screen for 36 minutes with no way to tell a slow run
from a wedged one. Blanking mid-run also means `ecdsa_verify`'s two
dispatch arms are now `jsr` + `php`/`plp` + `rts` rather than tail-calls,
so the verify carry survives the unblank; the 3 negative CAVP vectors in
`tools/test_ecdsa_kat_oracle.py` are what prove that carry handling.

**The measurement — and the correction.** `c64-nist-curves` and
`c64-x25519` both label their benchmark tables "VIC blanked", and
`tools/bench_x25519.py` carried the comment "for ~20-25% speedup". That
figure is wrong by about 3.5x. VICE, NTSC, stock 1 MHz, `x25519_base`,
same PRG, only the trampoline's blank flag varying:

  config       jiffies    note
  blanked      12,637     reproduced exactly on a repeat run
  unblanked    13,494
  delta         6.35% reduction / 6.78% speedup

Reproduce with `tools/bench_x25519.py` and the same with `--no-blank`.
n=1 per arm is adequate here because VICE's simulated cycle counter is
deterministic (the repeat confirmed it) **and** the result matches
first-principles badline cost: a 25-row text display takes 25 badlines
per frame at ~43 cycles each against a 17,045-cycle NTSC frame —

  25 x 43 / 17,045   = 6.31% predicted
  measured             1,083 cycles/frame vs 1,075 predicted (+0.7%)

20-25% is roughly the figure you would get with sprite DMA in play; for
a text-mode screen with no sprites — every screen c64-https draws — it
overstates the win threefold. **The sibling repos' tables still carry the
old claim**; that has not been reported upstream yet.

Still worth doing: 6.3% of a ~36-minute stock-C64 handshake is over two
minutes, for 18 bytes of code. Just do not plan around it as a quarter.

#### The turbo sweep — the tax does NOT shrink with clock

`make VIC_BLANK=0` degrades `vic_blank`/`vic_unblank` to a bare `RTS`, so
the A/B pair differs only in whether DEN is touched — same call sites,
same JSR overhead, same 62,977 B image size. That is the software control
that made this measurable without waiting on
[c64-test-harness#150](https://github.com/JC-000/c64-test-harness/issues/150).

U64E (10.43.23.81), `bench_ecdsa_u64e.py`, **onchip** profile — the
CPU-bound one, where the effect is not diluted:

  MHz  vector  blanked    unblanked   reduction   n
   48  pos     28.433 s   30.502 s    **6.78%**   3   <- tight, spreads <0.2%
   48  pos     28.924 s   31.137 s      7.11%     1
   48  neg     26.636 s   28.674 s      7.11%     1
   16  pos     82.605 s   86.515 s      4.52%     1
   16  neg     78.049 s   85.067 s      8.25%     1
    8  pos    163.446 s  174.400 s      6.28%     1
    8  neg    157.246 s  166.837 s      5.75%     1

**Read the n=3 row and treat the n=1 rows as bracketing, not as a trend.**
The n=1 spread is 4.5-8.3%, which is wide enough to invent a clock trend
that is not there; the n=3 pair at 48 MHz has spreads under 0.2% and
lands at 6.78%.

And the **REU** profile at 48 MHz, n=3, as a cross-check:

  profile   blanked     unblanked   reduction
  onchip    28.433 s    30.502 s    6.78%
  REU       56.844 s    60.859 s    6.60%

**Two predictions, both wrong, both wrong the same way — and the second
failure is what explains the first.**

  1. *"The tax shrinks with turbo."* The VIC runs at ~1 MHz while the CPU
     runs up to 64, so the steal should become a rounding error. It does
     not: 6.78% at 48 MHz against 6.35% in VICE at 1 MHz — flat across a
     48x clock range.
  2. *"The REU profile dilutes it."* REU verify carries a ~48 s DMA floor
     that turbo cannot touch, so if badlines only taxed CPU execution the
     REU reduction should have been ~1.3%. Measured 6.60% — no dilution
     at all.

The reconciliation is that **badline DMA is a tax on the bus, not on the
CPU.** Everything that needs the bus pays the same ~6.3%: 6502 execution
and REU DMA transfers alike, at any clock, on either profile. Once that
is the model, all four numbers are the same number —

  6.31%  first-principles (25 badlines x ~43 cyc / 17,045-cyc NTSC frame)
  6.35%  VICE, 1 MHz, x25519 (pure CPU)
  6.60%  U64E, 48 MHz, REU profile (CPU + REU DMA)
  6.78%  U64E, 48 MHz, onchip profile (pure CPU)

— and the REU floor's clock-invariance and the badline tax's
fraction-invariance stop looking like a contradiction. Do not reason from
one to the other without measuring; that is exactly what produced both
wrong predictions above.

Still unmeasured: **1 MHz on real hardware** (VICE covers that point
honestly and agrees; a hardware run costs ~23 min per arm and was judged
not worth the shared-device time), and **the C64U**, which was offline
(no ICMP, no REST) for this campaign.

### ECDSA P-256 verify wall-clock

`ecdsa_verify` of the RFC 6979 test vector on a U64E at 48 MHz turbo
runs in ~85 s median in the pre-Phase-C.4 benchmark (see
`tools/uci/bench_ecdsa_u64e.py` for the protocol). The full
`tls_connect` handshake — which does one ECDSA verify over the
CertificateVerify signature — took **81.9 s** wall-clock end-to-end at
Phase C.4's sibling `libs/nistcurves` P-256 integration (commit
`cc182f1`, whose pin cannot be resolved from this tree — the commit is
unreachable after the 2026-05 upstream history rebuild; from its
neighbours it is a pre-v0.3.0 pin), down from ~110 s pre-integration.
The remainder is network I/O + SHA-256 + X25519 + Finished HMACs +
handshake state-machine overhead. Do not compare 81.9 s against the
82.1 s below as though the difference meant something: they are
different pins measured months apart, and the gap is inside the
run-to-run spread.

81.9 s still does not fit a typical 10-30 s real-world server
handshake window, so this is a blocker for arbitrary internet TLS
targets that require ECDSA-P256 CertificateVerify. Note: the earlier
"`ecdsa_verify` rejects a known-good signature" entry in this section
turned out to be a VICE harness misconfiguration (missing `-reu`), not
a verify-path bug — see "VICE harness gotcha" in the Known issues
list. With `-reu` enabled, `tools/test_x509.py` 3c PASSes cleanly in
~60 s wall-clock under VICE warp.

Under the then-current `libs/nistcurves@v0.3.0` pin (post-PR #55,
c64-lib-contract-aligned) the U64E 48 MHz
handshake measured **82.1 s**
end-to-end (verified 2026-05-20 against the local listener; the prior
v0.2.0 measurement was 86.7 s, and the pre-Phase-C.4 in-tree path was
~110 s).

**Almost every wall-clock figure below was measured at the v0.6.0 pin.**
Exactly one point of the sweep — 48 MHz UCI, REU profile — has been
re-measured past it; see "The one re-measured point" immediately below.
Treat everything else as the v0.6.0 baseline, not as HEAD. The expected
drift is small but its sign is known: v0.7.0's public-key validation
gate adds 2 `fp_cmp` + 3 mod-p muls + 4 mod-p add/subs to every verify,
which is noise against a multi-second scalar multiplication, and
nothing else through v0.10.1 touches a hot path (the rest is manifest
equates, dead data removal and export hygiene). So expect a small
*regression*, not a speedup, and do not quote the unrefreshed rows as
current-pin numbers until someone re-runs `bench_ecdsa_u64e.py` on
hardware. The v0.3.0 row is kept only as the REU-profile baseline.

#### The one re-measured point (48 MHz UCI, REU profile)

Three runs on the same rig and script, U64E at 10.43.23.81, handshake +
GET against the local listener, measured C64-side from `run_prg`. All
three PASS with server-side evidence (the listener decrypted the full
`GET / HTTP/1.1`, no TLS error):

  libs/nistcurves   c64-side   vs v0.6.0
  v0.6.0             80.8 s     --
  v0.9.1             82.1 s     +1.6%
  v0.10.1            82.4 s     +2.0%

  - **n = 1 per row.** These are single runs, not medians. The
    v0.9.1 -> v0.10.1 step (+0.4%) is indistinguishable from
    run-to-run variation and must not be presented as a measured
    effect.
  - **This is one point of the sweep, not a refresh of it.** Every
    other clock (1 / 8 / 16 / 20 MHz), every onchip and comb row, and
    every ip65 and C64U figure in this file is still v0.6.0-era.
  - The v0.6.0 -> v0.9.1 step (+1.6%) is consistent in sign and rough
    size with the FIPS 186-5 public-key validation gate v0.7.0 added.
    That is the cost of an on-curve check on a point taken straight
    from an attacker-supplied certificate, so it is a regression worth
    paying rather than one to chase.
  - v0.9.1 -> v0.10.1 is an export-surface change with both REU PRGs
    byte-identical across it, so no timing change was expected there
    and none is demonstrated.
  - Provenance: measured in the release-prep session that produced
    this entry, logs `bench/summary.txt` (v0.6.0, the 48 MHz row of
    the clock sweep), `rel_e2e_uci48.log` (v0.9.1) and `e2e_wave.log`
    (v0.10.1, against merged master). Those logs live in that
    session, not in this repo, so the rows are not reproducible from
    a clean checkout — re-run `bench_ecdsa_u64e.py` if you need to
    confirm them.

**Read the pin, not the commit.** Every table below labels its rows
with the `libs/nistcurves` pin they were measured at, because that is
the variable that moves the number; a c64-https commit hash alone does
not tell you the pin, and this repo's history contains commits whose
pin is not recoverable (the upstream repo was rebuilt in 2026-05 —
see the pin-hygiene note at the end of this file). The mapping for the
hashes that appear below, resolved with `git ls-tree <sha>
libs/nistcurves` plus `git -C libs/nistcurves tag --points-at`:

  c64-https commit   libs/nistcurves   libs/x25519
  2ceb5b1            v0.6.0 (00d2626)  v0.6.0 (95fdd70)
  f0127a0            v0.6.0 (00d2626)  v0.6.0 (95fdd70)
  3a43f61            v0.9.1 (f9701e1)  v0.10.0 (68ae0ef)
  a6cf205 (#113)     v0.10.1 (1edd634) v0.11.0 (e9af04e)

So every figure in this section is a v0.6.0 figure — including the ones
labelled only by commit — except the three-row 48 MHz UCI REU table
above, which is the sole point carried forward to v0.9.1 and v0.10.1.

On the **C64 Ultimate** (10.53.21.158, see "C64 Ultimate notes"),
measured 2026-07-19 with the INNER=217 fence and boot-at-speed flow:

  - 48 MHz: **73.0 s** end-to-end (faster than the U64E's 82.1 s at
    the same clock — different FPGA core)
  - 64 MHz: **64.7 s** end-to-end — first >48 MHz datapoint. The
    48→64 ratio (0.89) is well short of the ideal 0.75.

**Why turbo stops paying — and the fix (campaign 2026-07-20):** the
REU's DMA rate is anchored to the ~1 MHz bus clock, so fp_mul's
row fetches put a speed-invariant floor under every verify. Filed as
[c64-nist-curves#69](https://github.com/JC-000/c64-nist-curves/issues/69);
upstream shipped the `FP_ONCHIP_MUL` turbo profile in v0.5.0, consumed
here via `make BACKEND=uci USE_NISTCURVES_ONCHIP=1`. Full 4-point
clock sweeps (`bench_ecdsa_u64e.py`, RFC 6979 vector, n=2 medians,
C64U, fits T(f)=D+C/f, residuals <=4.1%):

  config           16MHz   32MHz   48MHz   64MHz    D(floor)   C
  v0.3.0 REU       72.1    57.9    53.7    47.5     41.8 s     491 MHz*s
  v0.5.0 REU       72.2    57.7    53.7    49.3     42.9 s     471 MHz*s
  v0.5.0 onchip   117.5    59.6    41.2    31.0      2.5 s    1839 MHz*s
  v0.6.0 onchip    88.3    43.3    30.9    22.9      1.1 s    1396 MHz*s
  v0.6.0 onchip+comb 49.4  24.9    16.5    12.4     ~0.2 s     787 MHz*s

  - The REU-profile floor is ~42 s (an earlier 2-point fit said
    28.4 s — that number was ill-conditioned and is superseded; at
    64 MHz the REU verify is ~88% floor).
  - v0.5.0's REU path is performance-identical to v0.3.0.
  - The onchip profile ELIMINATES the floor (D = 2.5 s) at the cost
    of ~3.9x the CPU work; it scales 3.79x for a 4x clock.
  - **Measured crossovers vs the REU profile: ~34 MHz (v0.5.0
    shape-1), ~22 MHz (v0.6.0 shape-2), ~7 MHz (shape-2 + comb)**.
    The comb build (USE_NISTCURVES_ONCHIP_COMB=1) dominates the
    no-comb onchip build at every clock; its costs are the
    ec_precompute_256 boot pass (~50 s at 64 MHz, ~3.5 min at
    16 MHz, ~40 min at stock — scripts need C64_INIT_WAIT) and REU
    bank 2 $0000-$3FFF residency. At stock 1 MHz the REU profile
    remains the right default.

  HTTPS e2e handshake wall-clock, local listener. **Device is a column,
  never a caption** — the REU-profile device delta is 10-13%, so a row
  whose device has to be inferred from a heading is not interpretable.
  64 MHz exists only on the C64U (the U64E's CPU Speed enum stops at 48):

  device profile             1 MHz     8 MHz    16 MHz   20 MHz   48 MHz  64 MHz
  C64U   v0.3.0 REU          --        --       --       --       73.0 s  64.7-65.9 s
  C64U   v0.5.0 onchip       --        --       --       --       59.9 s  47.5 s (n=3)
  C64U   v0.6.0 onchip       --        --       --       --       51.0 s  39.7 s
  C64U   v0.6.0 onchip+comb  --        --       --       --       38.4 s  **31.0 s**
  U64E   v0.6.0 REU         1157.7 s  196.5 s  124.0 s  108.9 s  80.8 s  n/a (no enum)
  U64E   v0.6.0 onchip      2120.7 s  264.5 s  131.8 s  103.9 s  45.5 s  n/a (no enum)

  The 48 MHz REU cell (80.8 s) is the only one of these carried past
  v0.6.0 — 82.1 s at v0.9.1, 82.4 s at v0.10.1, n=1 each. See "The one
  re-measured point" above. Every other cell is v0.6.0-era.

  The U64E rows are a 2026-08-13 sweep at master 2ceb5b1, whose
  `libs/nistcurves` pin is v0.6.0 (see the pin table above). One clean
  build per profile, reused across that profile's clocks, so clock is
  the only variable within a row. Every run PASSes with server-side
  evidence (the listener decrypted the full GET; no TLS error). Times
  are handshake + GET measured C64-side from `run_prg`, not
  whole-script wall-clock (which runs ~35-55% higher: boot, table init
  and turbo setup).

  The onchip 16 MHz entry is the median of two retries (132.4 / 131.2).
  Its first attempt died on `net_last_error = $88 UCI_ERR_NO_SOCKET` —
  the TCP_CONNECT bridge glitch, not a result. Note that failure
  occurred with the REU *enabled*, which is evidence against the
  REU-quiet-boot explanation for this device and in favour of the
  turbo-switch settle race.

  **Footnote — an inactive REU costs nothing.** The onchip rows above
  ran with the device's REU enabled but unused. Re-running that
  byte-identical PRG with `RAM Expansion Unit = Disabled`: 48 MHz
  44.9 s (-1.32%), 8 MHz 262.0 s (-0.95%), 1 MHz 2130.9 s (+0.48%).
  Sub-1.5% and not consistently signed, i.e. noise, not an effect.
  All three PASS with zero `NO_SOCKET` hits, so a REU-quiet boot did
  **not** drop the first TCP_CONNECT on the U64E — behaviour the C64U
  notes record as general. This is also the first confirmation of the
  shipped "no REU required" onchip claim on UCI hardware rather than
  in VICE.

  Fitting T(f) = D + C/f across all five clocks:

    U64E REU     D = 56.4 s   C = 1101 MHz*s   max|resid| 2.35%
    U64E onchip  D = -0.6 s   C = 2121 MHz*s   max|resid| 4.09%

  **The two profiles differ in floor, not just slope**, and that is the
  whole story of the crossover. REU carries a ~56 s floor that no clock
  touches, because `fp_mul`'s row fetches are anchored to the ~1 MHz
  bus; onchip has none, paying instead ~1.9x the clock-scaling work.
  The fits cross at **17.9 MHz** (17.6 from the three-point version),
  against the independently-derived verify-only figure of ~18 MHz.

  That crossover is **measured, not just fitted**: REU wins at 16 MHz
  by 5.9% and onchip wins at 20 MHz by 4.6%, so the sign flips inside
  [16, 20]. There is no 18 in the CPU Speed enum, so that interval is
  the finest bracket this hardware can produce.

  Read the onchip D as *indistinguishable from zero*, never as a
  quantity: the five-point fit returns -0.6 s, a physically impossible
  floor. At 48 MHz the C/f term is ~99% of the total, so D is fitted
  from rounding. This is the same ill-conditioning the turbo campaign
  hit with 2-point fits.

  Two cautions on reading these fits. The onchip D is **poorly
  conditioned** — at 48 MHz the C/f term is ~99% of the total, so D is
  fitted from what little is left; treat it as "under ~2 s", not as
  0.5 s. And an earlier revision of this section claimed the REU floor
  minus the 48.2 s verify floor localised "~10 s of clock-invariant
  non-verify cost". **That was wrong**: a genuinely clock-invariant
  cost would appear in the onchip floor too, and it does not (forcing
  D=10 on the onchip points throws the 8 MHz prediction off by 16%).
  The fixed network cost is instead ~0.6 s — 16 drain polls at ~40 ms,
  matching the onchip floor — and the REU floor is almost entirely DMA.

  Returns diminish steeply on the REU profile: 1->8 MHz (8x clock)
  bought 5.9x, 8->48 MHz (6x clock) bought only 2.4x. Extrapolating it
  to 64 MHz predicts 75.6 s, which is the quantitative case for the REU
  profile being wrong above the crossover — compare the C64U comb rows.

  A cross-validation worth keeping: the onchip fit built from only the
  8 and 48 MHz points predicted 1 MHz at 2104 s before that run
  happened; the measurement came in at 2120.7 s, +0.8% over a 48x
  extrapolation.

  Those rows are the 2026-07-20 campaign state. **Current HEAD is
  faster** — see "Post-#74 e2e numbers" below; the onchip rows in
  particular improved by ~6 s once #69 landed, because on-chip
  fe25519 rows beat wall-clock-anchored REU DMA above the crossover.

  31.0 s @ 64 MHz sits at the top edge of a typical 10-30 s
  internet-server handshake window — the first configuration where
  a real-server TLS connection is plausible. Remaining spend:
  ~12.4 s verify + ~18.6 s of everything else (X25519, SHA-256
  transcript+HMACs, record I/O, UCI firmware/network latency) —
  the non-verify side is now the bigger half and the next
  profiling target. (Comb has not been re-measured post-#69/#74;
  extrapolating the ~6 s onchip gain and the ~0.65 s residual drain
  it should land meaningfully under 31 s — worth confirming.)

#### Post-#74 e2e numbers (2026-07-29, HEAD)

Two merged changes moved these numbers in opposite directions, so the
2026-07-20 rows above are no longer HEAD:

  - **#69** (`USE_NISTCURVES_ONCHIP` fe25519 rows via `og_common`) is a
    **speedup at turbo**, not a cost. It is easy to get the sign wrong:
    the profile carries a large penalty at 1 MHz, but only because REU
    DMA is cheap relative to the CPU down there. On-chip generation
    scales with the clock while REU DMA stays anchored to the ~1 MHz
    bus, so above the crossover it wins — the same mechanism behind
    FP_ONCHIP_MUL's ~22 MHz P-256 crossover. Worth ~6 s at 48-64 MHz.
    It only affects onchip builds (the change is inside
    `.ifdef USE_NISTCURVES_ONCHIP`), which is what makes the REU rows
    below a clean control.
  - **#71's post-ServerHello drain**, unconditional at 2000 `net_poll`
    calls, cost UCI **~80 s** — see the drain note in "Design note"
    below. **#74** made the budget per-backend and restored it.

Measured end-to-end (handshake + GET, local listener). All rows at the
`libs/nistcurves` **v0.6.0** pin:

  device  profile  clock   pre-#71   post-#71   post-#74   baseline
  C64U    onchip   48 MHz   51.0 s    125.4 s    **44.6 s**   51.0 s
  C64U    onchip   64 MHz   39.7 s    (unmeas.)  **33.7 s**   39.7 s
  U64E    REU      48 MHz   82.1 s    161.0 s    **82.1 s**   82.1 s

  - Both onchip rows land **below** their pre-regression baselines
    (-6.4 s @48, -6.0 s @64) — that is #69.
  - The REU row lands **exactly at** baseline, because a REU build
    cannot contain #69. Two profiles, one with the change and one
    without, behaving as the model predicts: this is the cleanest
    confirmation of #69's sign we have.
  - Drain cost cross-checks to a clock- and device-invariant
    **~40 ms per UCI `net_poll`** from three directions: 80.8 s/1984
    polls (C64U onchip), 78.9 s/1984 (U64E REU), and an independent
    per-poll derivation. See `uci_net_poll_cost` in memory.

#### ip65 / stock-C64 wall-clock (hardware-free VICE rig)

First measurements of the ip65 backend end-to-end, from the macOS
feth/pcap rig (see "VICE ip65 rig" under Smoke tests). These are the
**REU-less stock-C64 story** — no REU, no turbo, RR-Net networking.
All four rows are at the `libs/nistcurves` **v0.6.0** pin:

  build                    mode              G -> CONNECTION CLOSED
  ip65 + onchip, no REU    honest 1 MHz      **2,159.7 s (36.0 min)**
  ip65 + onchip, no REU    ~1.2x accelerated 1,813.9 s
  ip65 + REU profile       ~1.2x accelerated   988.9 s
  ip65 + onchip            ~1.2x accelerated 1,876.0 s  (2026-08-13,
                                                         master 2ceb5b1)

  Honest-1 MHz phase breakdown (seconds after 'G'):
  TCP CONNECTED 3.0 | CH 329.2 | SH 700.7 | PROC 718.9 |
  FIN 2,135.5 | REQUEST SENT 2,153.6 | CLOSED 2,159.7

  - The verify stretch measured **1,416.7 s** against the v0.6.0
    onchip fit's 1,397 s prediction (+1.4%) — the T(f)=D+C/f model
    holds at 1 MHz, three orders of magnitude from where it was fit.
  - X25519 scalarmults measured 326 s / ~356 s vs ~324 s analytical.
  - ip65's drain budget is **unchanged by #74** (the ip65 PRG is
    byte-identical across it), so those numbers stand at HEAD.
  - **Re-validated at master 2ceb5b1 on 2026-08-13**: PASS,
    `http_status=200`, `resp_len=22`, body match, 1,876.0 s
    accelerated (+3.4% vs the 1,813.9 s reference). Phase shape
    unchanged: TCP 3.0 | CH 276.0 | SH 585.4 | PROC 600.6 |
    FIN 1,823.0 | REQUEST SENT 1,838.2 | CLOSED 1,841.2. This matters
    beyond the number — the ip65 PRG is **no longer** byte-identical
    to the #71-era build (`417c708594...` vs `db31111031e2...`)
    because #75's span-input parser is real code, and until this run
    that change had only ever been exercised on the UCI backend. It
    was also ip65's first end-to-end run since July, so it is the
    first to cover #74, #75 and the ten audit PRs.
  - VICE 3.10 SDL2 has no usable runtime warp: its `Speed` resource
    caps at ~1.2x and `WarpMode` is gone, so "accelerated" runs are
    only ~1.2x. Divide accelerated figures by ~1.2 for honest 1 MHz.

**U64E lane (2026-07-25)** — same sweep protocol on the U64E
(10.43.23.81), 16/32/48 MHz only (no 64 MHz enum on the U64E), all
three profiles at the `libs/nistcurves` **v0.6.0** pin (which was
c64-https HEAD on that date; it is not HEAD now), n=2 medians of the
RFC 6979 vector,
72/72 runs correctness-PASS (fits T(f)=D+C/f; REU/onchip residuals
<=0.4%, comb <=3.8%):

  config              16MHz   32MHz   48MHz    D(floor)   C
  v0.6.0 REU           81.6    65.2    59.2     48.2 s     535 MHz*s
  v0.6.0 onchip        87.6    44.9    30.5      2.0 s    1370 MHz*s
  v0.6.0 onchip+comb   49.1    24.6    18.4      2.2 s     747 MHz*s

  Device delta vs the C64U at the same clocks (the C64U's
  v0.3.0/v0.5.0 REU rows are the comparable REU baseline — the REU
  path is performance-identical across those pins):

  - **REU profile: U64E is +10-13% slower at every clock** (floor
    48.2 s vs 41.8 s) — consistent with the 82.1 vs 73.0 s e2e
    split first seen at 48 MHz. Different FPGA core, slower
    REU/expansion-bus DMA.
  - **onchip profile: parity** (-1.3% to +3.6%, within n=2 noise)
    at all three clocks. The CPU-bound path is device-independent,
    so the whole device delta is localized to REU DMA, not the CPU
    core.
  - **comb profile: parity at 16/32 MHz, +12% at 48 MHz** (18.4 vs
    16.5 s). The U64E side is confirmed: a 2026-07-26 rerun at n=6
    per positive vector gave median 18.39 s, spread 18.31-18.45 s
    (±0.4%) across all three vectors.

    **CAUSE UNKNOWN — and the previously recorded one is arithmetically
    impossible.** This entry used to read "plausibly the Lim-Lee table
    fetches from REU bank 2 — a DMA-anchored cost whose share grows
    with clock". That cannot produce this delta. The Lim-Lee comb moves
    32 window steps x 64 B = **2 KB** of REU traffic per verify
    (`points256_comb.s:168`, h=8 over a 256-bit scalar), i.e. about
    **2 ms** at the REU's ~1 MB/s. The delta is **1.9 s** — roughly
    900x larger. No plausible device-to-device REU speed difference
    closes a factor of 900.

    For contrast, the figure that legitimately IS DMA-anchored: the REU
    *profile's* 48.2 s floor comes from `reu_fetch_mul_row` moving 512 B
    per call (`mul_8x8.s:280`) at 32 rows per `fp_mul`
    (`fp256.s:191`) = 16 KB per field multiply. At ~1 MB/s that floor
    implies ~48 MB and therefore ~2,900 `fp_mul` calls per verify, which
    is the right order for P-256 — so the row-fetch path accounts for
    its floor completely, with nothing left to attribute elsewhere.

    Do not re-attach a mechanism to this delta without checking the
    magnitude first (see the `causal-claims-need-measurement` memory
    note; this is a textbook instance). The residual uncertainty is
    also still live: the C64U's 16.5 s is n=2, so re-measure **both**
    devices at n>=3 before treating the gap as real at all, let alone
    as exactly 12%.
  - Crossovers vs REU shift down on the U64E because its REU floor
    is higher: onchip wins above ~18 MHz (C64U: ~22), comb above
    ~5 MHz (C64U: ~7). Comb still dominates no-comb onchip at
    every clock. Best U64E verify at the v0.6.0 pin: 18.4 s @ 48 MHz.

#### Comb re-measured at the current pin (2026-08-15)

The comb rows above are v0.6.0-era. Re-run on the U64E against the
**shipped `c64-https-uci-comb.prg`** (hash-matched to `dist/`), at the
`libs/nistcurves` **v0.11.0** pin and **with VIC blanking active**,
n=3 medians, RFC 6979 vector, all correctness=PASS:

  MHz   v0.6.0    current    delta
   16    49.1 s   46.986 s   -4.3%
   32    24.6 s   24.440 s   -0.7%
   48    18.4 s   16.402 s  -10.9%

  refit T(f) = 1.4 + 731/f   (max |resid| 1.1%; was D=2.2, C=747)
  extrapolated 64 MHz: ~12.8 s

**Do not read the per-clock deltas individually.** They are against
n=2 medians taken months earlier, and the 32 MHz arm has an 8%
internal spread this run (min 22.683, med 24.440, max 24.662) against
1.8% at 48 MHz and 0.4% at 16 MHz. The refit is the trustworthy
summary: C moved 747 -> 731, i.e. the CPU work is essentially where it
was and the gain is mostly blanking plus noise.

**Best U64E verify is now 16.4 s @ 48 MHz**, and comb is **1.73x**
faster than no-comb onchip at that clock (16.402 vs 28.433, both n=3,
both blanked, same session). The MANIFEST's user-facing claim is
worded from these two numbers.

**Corroboration for the unexplained device gap above.** The v0.6.0
data had C64U 16.5 s against U64E 18.4 s at 48 MHz — the "+12%" whose
stated cause was refuted earlier in this section. The U64E now measures
**16.402 s**, essentially the old C64U figure, so the gap has closed
without anyone addressing it. That is what a measurement artefact looks
like, and it is further reason not to re-attach a mechanism to it.

v0.3.0's hot-path code is essentially unchanged from v0.2.0;
the small wall-clock improvement is within measurement noise across
runs. It is fine for the local listener used by the e2e harness (600 s
budget, ample headroom). Further speedups live in the sibling
`libs/nistcurves` repo — any drop through the Crypto ABI lands
here as a submodule bump without touching TLS call sites.

### ECDSA P-384 verify wall-clock

Not yet measured end-to-end, and still UNMEASURABLE: the `ar65`
staging failure is fixed, but the P-384 build now stops on the
SHA-384 overlay table overflow (and the embed variant on a separate
`build/labels.txt` ordering defect) — see "Known issues", so
`tools/uci/rig_https_local_p384.py` has no P-384 PRG to run and
would just boot the default P-256 image. The May-2026 hw attempts
that predate the build breakage died at EncryptedExtensions decrypt
(issue #45, closed 2026-07-26 as stale — the suspect commit window
was buried by the W1/v0.5.0/v0.6.0 rework; restart from a fresh
build + fresh repro). Once the build is fixed, run the script from a
host with U64E LAN access to capture the number; it defaults to a
90 minute wall-clock budget (`SENTINEL_POLL_TIMEOUT=5400` /
`ACCEPT_TIMEOUT=5400`, both `os.environ.setdefault` at
`rig_https_local_p384.py:73-74`) — expect 4-7 minutes per handshake at 48 MHz
turbo, dominated by:

  - one ECDSA-P384 verify (sibling `libs/nistcurves`
    `ecdsa_verify_384`); P-256 measures 81.9 s, the P-384 cost is
    ~5x because the field is 1.5x wider and the scalar mul does
    proportionally more `fp_mul` / `fp_sqr` calls — extrapolate
    ~400 s = ~7 min ceiling
  - one SHA-384 hash over the 130 B signed-content blob (negligible
    vs the verify)
  - the dual-overlay swap dance (sha384 overlay swap-in →
    sha384_init/update/final → curve overlay swap-in → verify); each
    swap is 2 REU DMAs at ~16 ms wallclock — also negligible
  - X25519 + Finished HMACs + state-machine overhead (~6-7 s
    across the rest of the handshake, per the P-256 baseline)

Once measured, drop the wall-clock here. Phase 4 cert-profile flag
in the local listener (`HTTPS_LISTENER_CERT_PROFILE=p384` or the
`cert_profile="p384"` kwarg to `start_https_listener`) is the
upstream selector; `tools/uci/rig_https_local_p384.py` inlines its
own listener (matching `rig_https_local.py`'s pattern) and points it
at `tools/https_e2e/certs/server-p384.{pem,key}`.

### Design note — bounded timeouts must use wall-clock time

Robustness work on the UCI adapter's spin-wait helpers (`uci_wait_idle`,
`uci_wait_not_busy`, `uci_drain_resp`, `uci_drain_status`, etc.) MUST
use a wall-clock time source — CIA timer
on stock C64, TOD clock on U64E — rather than a cycle-counted iteration
budget. The fences around every UCI register access make per-iteration
cost scale with CPU speed: a budget that is ample at 1 MHz collapses
to far too short at 48 MHz because turbo scales CPU cycles but not the
FPGA's wire-level operation durations. A prior attempt on branch
`feat/net-drain-abi` split waits into fast/long tiers with cycle-count
budgets and broke DHCP at turbo for exactly this reason; the branch
was abandoned.

`uci_wait_idle` was the first helper to follow this pattern (issue #37).
At entry it samples CIA1 TOD — read order is HOUR ($DC0B, latch) →
TENTHS ($DC08, unlatch). MIN and SEC are deliberately skipped: only
the tenths counter is needed, and the latch/unlatch pair is what the
CIA requires. `uci_cmd.s` defines no equate for $DC09/$DC0A at all.
On each spin pass it re-reads
TENTHS, bailing with C=1 + `net_last_error = UCI_ERR_WAIT_TIMEOUT`
after 50 transitions (~5 s wall-clock, independent of CPU turbo). State
lives in two SMC bytes inside the routine to match the file's no-ZP
convention. Use this as the template for any future bounded helper.

`uci_wait_not_busy` was converted to the same pattern after a Phase 5
wedge in CertVerify recv on real U64E hardware — the unbounded spin
turned an FPGA wedge into a 1843 s test sentinel timeout. Same 5 s
budget, same error code, same SMC-byte state convention. All six
caller sites (`net_poll`, `net_dhcp_acquire`, `net_tcp_connect`,
`net_tcp_send`, `net_tcp_close` direct + via `uci_push_wait`) `bcs`
out on C=1 to surface the timeout. `uci_push_wait` inherits the bound
via its tail-`jmp` into `uci_wait_not_busy` and needs no separate
conversion.

`uci_drain_resp` and `uci_drain_status` followed in Phase 5j to close
the symmetric risk on the response-drain side: `net_tcp_send` /
`net_poll` / `net_tcp_close` all call drains after their respective
SOCKET_WRITE / POLL_DATA / SOCKET_CLOSE responses, and if firmware
ever leaves DATA_AV / STAT_AV asserted post-response the old
unbounded `jmp <self>` loops would wedge the C64 with no wall-clock
escape. Same 5 s budget, same error code, same SMC-byte state
convention. All 22 call sites in `net.s` `bcs` out on C=1 to skip
the companion drain + ack and force the appropriate exit state.

### Design note — the post-ServerHello drain, and why its budget is per-backend

`tls13.s` drains the network right after parsing ServerHello, before
the multi-minute ECDHE + verify stalls. It exists because of an ip65
property: **ip65 sends no MSS option in its SYN** (so peers may segment
small — macOS defaults to 512 B, splitting the ~690 B server flight)
**and ACKs only when the consumer pumps `net_poll`**. Without the
drain, the flight tail sits unACKed while the C64 computes, and an
impatient peer drops the connection (macOS: hard drop after 13
retransmits, ~54 s on a LAN). The failure is nasty to diagnose: the
C64 goes on to verify the *entire buffered flight* correctly, offline,
and only dies minutes later when it sends client Finished into a
socket that was RST long ago (fingerprint: `tls_state=$FF`,
`tls_read_seq=4`). Linux servers hid it (15-30 min of retransmits) and
UCI hid it (firmware ACKs autonomously); **real internet servers sit
between those**, so this is a prerequisite for any real-server story.

The budget lives in a per-backend `src/net/<backend>/net_tuning.inc`
(`NET_SH_DRAIN_OUTER/INNER`), resolved through the existing
`-I src/net/$(BACKEND)` include path so `tls13.s` stays
backend-agnostic. This is load-bearing, not tidiness: **an ip65
`net_poll` is a cheap NIC pump, but a UCI `net_poll` is a full
firmware command round-trip** (SOCKET_READ + waits + drains + ack,
~25 fenced register accesses plus FPGA turnaround) measured at
**~40 ms**, of which only ~3 ms is fence time — the rest is
clock-invariant, so turbo does not amortize it. Shipping ip65's
2000-poll budget unconditionally cost UCI ~80 s and regressed the
handshake 51.0 s -> 125.4 s (#73, fixed by #74). Current values:
ip65 8x250 = 2000 (validated; do not shrink without re-running the
VICE e2e), UCI 1x16 = 16 (~0.6 s hedge — the drain has nothing to buy
where firmware ACKs on its own; keep it non-zero, since the loop's
`dex`/`bne` shape turns an INNER of 0 into 256 iterations).

Two follow-ups are open. Flights larger than the TCP window need
polling *inside* the long crypto, not just before it — that is the
real-server cert-chain case. And the principled version of this
bound is wall-clock/idle-based (poll until the ring stops growing)
rather than iteration-counted, which is exactly what the rule above
says; it needs care around CIA1 TOD latch interaction with the UCI
adapter's own TOD waits.

## Memory layout

Defined in `cfg/c64-https-ip65.cfg` (W1 partial split) and
`cfg/c64-https-uci.cfg` (full W1 hot/cold split). Post-W1 the cfgs
diverge non-trivially; both refactors landed via PR #55 to absorb the
bumped `libs/nistcurves` library without overflowing CRYPTO.

UCI layout (W1 reference — `cfg/c64-https-uci.cfg`):

  $0801-$1FFF  LOADER             BASIC stub + boot + HTTP + net wrapper
  $2000-$3B65  NET_CODE           UCI adapter (~1.7 KB) + LOADER_OVERFLOW
                                  + TLS_CODE + CRYPTO_AUX_CODE
  $3B66-$41FF  NET_BSS_TAIL       BSS spill carved from NET_CODE tail
                                  (UCI_BSS + LIB_NISTCURVES_P256_BSS
                                  land here when they don't fit in
                                  CRYPTO_HOT)
  $4000 (size 0) UCI_BSS_REGION   Zero-size alias post-W1 (UCI_BSS moved
                                  into NET_BSS_TAIL above, which is why
                                  NET_BSS_TAIL now runs through $41FF)
  $4200-$5FFF  CRYPTO_OVERLAY     7.5 KB slot. Resident in EVERY
                                  default UCI build since the sprint:
                                  TLS_DEFRAME_CODE (~1.4 KB) +
                                  CERT_BUF_BSS (2,048 B — Wikipedia
                                  growth); comb adds RODATA/
                                  CRYPTO_RODATA/LIB rodata/LIMLEE_BSS
                                  (used through ~$5BD2, ~1.1 KB tail
                                  free). The overlay-embed flags
                                  (X25519 sibling / P-384 SHA-384 /
                                  P-384 curve / W3 P-256 embed) contend
                                  for what remains — see the
                                  CRYPTO_OVERLAY bullet below.
  $6000-$9FFF  CRYPTO_HOT         16 KB file-backed; resident code +
                                  rodata + small BSS (UCI_BSS, most of
                                  libs/nistcurves P-256). No segment
                                  crosses $A000 — boot's zbss loop wipes
                                  $A000-$BFFF, so anything executable up
                                  there would be zeroed on first run.
  $A000-$BFFF  CRYPTO_COLD_SHADOW 8 KB file-backed (zero-filled); large
                                  BSS chunks (BSS, CRYPTO_BSS,
                                  TABLES_BSS, BSS_TAIL).
  $C000-$DFFF  OVERLAY_FILE_PAD   Zero-pad in the PRG; runtime: TCP_BUF
                                  ring at $C000. (Dropped by #288: the
                                  PRG now ends at $BFFF, comb at $CFFF
                                  — see Packaging for why it mattered.)
  $E000-$FDFF  OVERLAY_BLOB_CURVE_RAM
                                  P-384 CURVE overlay blob; boot DMAs
                                  it to REU bank 7 then this region is
                                  reusable.

ip65 layout (W1 partial — `cfg/c64-https-ip65.cfg`):

  $0801-$1FFF  LOADER             (same)
  $2000-$3FFF  NET_CODE           ip65 blob + LOADER_OVERFLOW +
                                  CRYPTO_AUX_CODE2
  $4000-$4F8B  NET_BSS            ip65 blob's BSS (occupancy stops at
                                  $4F8B per ip65-c64.map)
  $4F8C-$5FFF  CRYPTO_OVERLAY     4,212 B reclaimed BSS-TAIL slot; holds
                                  TLS_CODE + CRYPTO_AUX_CODE (Phase C.4
                                  placement). Future P-384 / SHA-384 /
                                  X25519 sibling overlay segments
                                  anchored here (`optional = yes`).
  $6000-$9FFF  CRYPTO_RESIDENT    16 KB file-backed code + rodata
                                  (stays below $A000 — see UCI note)
  $A000-$BFFF  CRYPTO_COLD_SHADOW 8 KB file-backed BSS
  $C000-$CFFF  TCP_BUF            tcp_recv_buf, 4 KB ring for ip65 callback

`LOADER_OVERFLOW` is a small segment carrying ~125 B of `http.s` growth
(Content-Length parser + digit pattern) that did not fit in LOADER's
~50 B of slack. It rides in the tail of `NET_CODE`, after the ip65
blob under the ip65 backend and after the UCI adapter under the UCI
backend. Both cfgs declare it. Reachable via JSR from LOADER-resident
CODE.

Tight regions (post-W1):
  - **CRYPTO_HOT / CRYPTO_RESIDENT** carry resident code + rodata.
    Under UCI the W1 split moved big BSS into CRYPTO_COLD_SHADOW,
    opening enough slack to absorb the v0.3.0 nistcurves bump cleanly.
  - **CRYPTO_COLD_SHADOW** ($A000-$BFFF, 8 KB) holds the bulk of BSS.
    Under ip65 the total c64-https + libs/nistcurves BSS claim exceeded
    8 KB, and ld65 refused the link (`BSS overflows CRYPTO_COLD_SHADOW
    by 1406 bytes` at the v0.6.0 pin). **Resolved by the #68 refit**:
    the gap was exactly `LIB_NISTCURVES_P256_BSS` (1,312 B of
    verify-time-only scratch), which now overlays `cert_buf` through
    the `SCRATCH_UNION` region — the two lifetimes are disjoint
    (cert_buf is dead once the Certificate handler has extracted the
    pubkey; the lib scratch is live only inside `ecdsa_verify`).
    `cert_buf` is pinned at $A000 with a link-time `.assert`, the
    union is capped at cert_buf's span so future growth is a link
    error rather than silent corruption, and `TABLES_BSS` is declared
    last so it packs at $BA00 (keeping `sqtab_reserved` at $BC00 for
    the onchip bake invariant). Both backends now link clean, and the
    union is exercised live by `tools/test_x509.py` 3c/3d and by every
    ip65 e2e run. c64-nist-curves#54 (verify-path BSS trim) is
    **CLOSED as COMPLETED (2026-07-16)**: the 261 B trim shipped in
    commit `7cb59f7` before upstream v0.4.0, so it has been inside our
    v0.6.0 pin all along and is not available as future headroom.
    `LIB_NISTCURVES_P256_BSS` measures $0520 (1,312 B) at v0.6.0 and
    is **unchanged through v0.9.1** (re-measured at the bump), so the
    union's cap is not threatened. The segment is genuinely
    uninitialised — `libs/nistcurves/src/data_p256.s` is 32 `.res`
    directives with no `.byte`/`.word` — which is what makes our
    `type = bss` declaration safe under c64-lib-contract §4, where a
    `rw`→`bss` flip would drop initialised bytes with no ld65
    diagnostic at all. Re-check that if `data_p256.s` ever grows a
    literal.
  - **CRYPTO_OVERLAY** under UCI doubles as P-384 SHA-384/curve overlay
    paging slot, the W3 P-256 overlay embed slot, AND the
    USE_X25519_SIBLING=1 X25519 sibling rodata + BSS slot. Mutually
    exclusive at link time across the three flags — and since the
    real-server sprint the region also carries two RESIDENT tenants in
    every default UCI build: `TLS_DEFRAME_CODE` (~1.4 KB, W1 deframer)
    and `CERT_BUF_BSS` (2,048 B — `CERT_BUF_SIZE` in
    `src/net/uci/net_tuning.inc`, grown from 1536 so
    en.wikipedia.org's 1636 B leaf fits; under ip65 cert_buf stays
    1536 B at $A000 in the SCRATCH_UNION, untouched). Measured
    occupancy 2026-08-21: plain-uci and uci-onchip use $4200-$4F62
    (4,253 B free); uci-comb through ~$5BD2 (~1.1 KB free, still
    enough for the rigs' ~390 B of DMA scratch — verified via
    `_memory_policy` arbiter + `rig_https_live.py --selfcheck`).
    Consequences for the flags: `USE_X25519_SIBLING` now overflows
    under UCI too (see Known issues); `EMBED_P256_OVERLAY` /
    `USE_OVERLAY_P384_EMBED` were already broken before the growth
    (the `build/labels.txt` ordering defect) and remain so. Moving
    cert_buf out of CRYPTO_COLD_SHADOW also removed the packing that
    used to land sqtab at $BC00, so both UCI cfgs now pin
    `TABLES_BSS` with `start = $BA00` — the sibling reads the shared
    sqtab through equates baked to LIB_SHARED_SQTAB_BASE=$BC00 and
    the Makefile's post-link check still asserts it.

There is a known TODO to restructure the MEMORY map so that all
file-backed regions are physically contiguous in a single ROM-like
run (the LOADER/NET gap is currently zero-filled into the PRG just
to keep offsets right). That cleanup is explicitly **out of scope**
for the ca65-conversion branch — see the Phase 6 commit for the
rationale and follow-up plan.

See `docs/library-ingestion-architecture.md` for the broader plan
(W1-W7 work items, library-side issues A-E filed against
`JC-000/c64-lib-contract` + adopter repos, CI bot design) that this
section is incrementally executing.

### LOADADDR / exports stubs

Two small `src/*.s` files exist as thin wrappers to work around
ld65 and ca65 edge cases; they are intentional and should stay:

  - `src/loadaddr.s` — a single `.word $0801` in the `LOADADDR`
    segment. ld65 needs *some* symbol in that segment for the 2-byte
    PRG load-address header to land at `$07FF`.
  - `src/exports.s`  — promotes numeric equates to linker-visible
    `.export`s so they appear in `build/labels.txt` for the Python test
    harness. The `.export` has to live in exactly one translation unit;
    doing it inside the `.inc` header would duplicate on every include.
    Only **backend-agnostic** symbols live here: `tcp_recv_buf`,
    `fe_src1`, `fe_src2`, `fe_dst`, `cc20_data_ptr`, `cc20_remain`,
    `zp_ptr`, and `cert_buf_size` (the CERT_BUF_SIZE equate as an
    absolute export — 2048 UCI / 1536 ip65 — which tests/rigs MUST
    read from labels.txt instead of hardcoding either number). The ip65-specific ones (`ip65_init`, `ip65_process`) moved
    to `src/net/ip65/exports.s`, which is linked only under
    `BACKEND=ip65` and also carries the `cert_buf = $A000`
    SCRATCH_UNION link-time assert.

### Server name validation is UCI-only, and the reason is size

`src/x509_name.s` (491 B) checks the leaf's SAN `dNSName` entries against
`tls_hostname` — SAN only, no CN fallback (RFC 6125 §6.4.4 deprecates CN and
every CA-issued cert since ~2017 carries SAN), no-SAN is a reject, wildcards
are leftmost-label only. It hangs off `x509_extract_pubkey`'s success exit as
a **tail call**, the single choke point both the streaming and non-streaming
certificate paths reach, so its carry *becomes* the caller's result. Falling
through to the caller's `clc` instead would silently accept a certificate for
the wrong host.

**ip65 compiles it out** (`X509_VERIFY_NAME` is set only under `BACKEND=uci`).
Measured at the time: ip65's largest free block is 170 B (NET_CODE tail), with
40 B in CRYPTO_RESIDENT, 22 B in CRYPTO_OVERLAY and 16 B in LOADER. There is
nowhere to link 491 B without a memory-map restructure, and shrinking below
~170 B would mean dropping wildcards — which breaks en.wikipedia.org, whose
certificate matches via `*.wikipedia.org`. ip65 also cannot reach a real
internet server (~36 min/handshake), so the check has least to do exactly
where it does not fit. Both ip65 images are byte-identical across this change.

**It filled the CRYPTO_OVERLAY tail the rigs were using, and that is worth
knowing before adding anything else there.** On comb the tail went from 714 B
to 223 B, and `rig_https_wiki.py` died with `MemoryArbiterError` — it wanted
464 B for a DMA trampoline plus host/path/marker scratch. This is exactly the
hazard the CRYPTO_OVERLAY-collision note warns about. The fix was to stop
needing the scratch: the rig now drives the MENU ('G') by default, because for
a build made with matching `HTTPS_HOST` / `HTTPS_PATH` / `HTTPS_BODY_TO_REU`
— which that rig requires anyway — `do_https_get` already programs host, path
and port, sets `http_body_sink=1`, and enters the viewer. `WIKI_TRAMPOLINE=1`
restores the old path. Note that relocating the scratch would NOT have worked:
no single free region on comb held 256 B, the trampoline alone.

Verified on hardware at 48 MHz, both UCI profiles, with the check live:
en.wikipedia.org 125,258 B, HTTP 200, prefix byte-compared against a live
reference fetch.

## Packaging

`make package` builds the release artifacts into `dist/` (gitignored).
**Three products ship**, `make clean` between every one, matrix in
`tools/package/_common.sh`:

  - `c64-https-ip65-onchip.prg`  `make BACKEND=ip65 USE_NISTCURVES_ONCHIP=1`
        MAXIMUM COMPATIBILITY. Bone-stock C64 + RR-Net, no REU, no
        turbo. The only image a completely unmodified machine runs.
  - `c64-https-uci-onchip.prg`   `make BACKEND=uci USE_NISTCURVES_ONCHIP=1`
        Turbo, no REU.
  - `c64-https-uci-comb.prg`     `make BACKEND=uci USE_NISTCURVES_ONCHIP_COMB=1`
        Turbo + REU, fastest. 1.73x quicker verify than uci-onchip
        (16.402 s vs 28.433 s, U64E 48 MHz, n=3, both blanked).

**The two REU-profile images were retired from the lineup**
(`uci-reu`, `ip65-reu`). They are still buildable and still the fastest
choice below ~18 MHz — the REU profile's DMA floor is a floor, but its
CPU work is lower — so this is a curation decision, not a measurement
one. The cost is borne by a stock C64 *with* an REU, which now gets
`ip65-onchip` at ~1,820 s per handshake where `ip65-reu` would have done
~1,082 s at 1 MHz. If that user group matters, `ip65-reu` is one line in
`PACKAGE_VARIANTS` away from returning.

`uci-comb` is the newest and needs three things stated plainly: it is
**not** a no-REU image despite building on the on-chip field layer (it
claims REU bank 2 for the 16 KB Lim-Lee table,
`LIB_NISTCURVES_REU_BANKS_USED = $04`); it pays a boot precompute of
**45 s at 48 MHz / ~34 s at 64 MHz / ~34 min at 1 MHz** (measured, see
below; the 1 MHz figure is the one `libs/nistcurves`' CHANGELOG records under
0.11.1, VICE, NTSC, blanked. The ~36 min once written here is the
extrapolation 45 s x 48); and it only wins above ~5 MHz, so it is strictly a turbo
product. Its archive comes from upstream's `lib-p256-comb-onchip`
(v0.11.2), not from member surgery.

Disk images: **one product per disk, three disks**, `LOAD"*",8,1`.
Per-backend combo images were retired with the lineup change — three
UCI variants are 3 x 248 = 744 blocks against a .d64's 664 free, so a
combo disk would have had to silently omit a product. One variant per
disk means the label is the whole contents.

`c64-https-listener.py` is a **single self-extracting Python file** (was
a zip + `run.sh` + venv + pip). It has **no third-party dependency at
all**: `cryptography` was only ever used to mint the self-signed P-256
cert, and `tools/package/listener/gen_certs.py` now does that in pure
Python (P-256 point arithmetic + minimal DER encoder + ECDSA-SHA256).
TLS was always stdlib `ssl`. What remains is a property of the
*interpreter*, not an installable package — an `ssl` with TLS 1.3
(OpenSSL 1.1.1+); macOS's `/usr/bin/python3` is LibreSSL 2.8.3 and
cannot serve this client at any price. That is detected at startup and
reported in one line (never a traceback, `--debug` restores it), and it
is stated in `MANIFEST.txt` rather than left to be discovered.
`--selftest` proves the whole path with no C64: mint cert, serve on
loopback, drive it with a Python `ssl` client, then again with `openssl
s_client -ciphersuites TLS_CHACHA20_POLY1305_SHA256` — the C64's only
suite, which the stdlib client can never force because CPython exposes
no API to restrict TLS 1.3 suites.

Scripts live in `tools/package/`: `_common.sh` (the variant matrix — one
line per shipped PRG, every other script derives from it),
`build_prgs.sh`, `build_d64.sh`, `build_listener.py`, `write_manifest.sh`.
Nothing is version-specific; re-running `make package` after a submodule
bump regenerates every artifact with zero edits.

**A variant that fails to build no longer takes the pipeline down.**
`build_prgs.sh` is three-valued (0 all built / 2 partial / 1 nothing),
records the first ld65/ca65 diagnostic per failed variant into
`dist/build-info.txt`, and `make package` deliberately runs to
completion on a partial matrix: disks are made from what exists,
`MANIFEST.txt` is still written and opens with an `!! INCOMPLETE
RELEASE !!` block naming each missing variant with its make line and
exact error, and the target then exits 1. `package-verify` leads with a
BLOCKER section and ends `RELEASE INCOMPLETE`. The point is that a
library bump breaking one profile should leave a legible blocker plus
testable artifacts for the profiles that still work — not an empty
`dist/` and an aborted make.

**The gate cannot pass vacuously.** Both disk checks derive the set of
images that MUST exist from the build record rather than iterating
whatever `*.d64` happens to be in `dist/`, so an absent image is a
failed check instead of a check nobody ran. An empty `dist/` used to
print `0/0 checks passed / RELEASE ARTIFACTS VERIFIED` and exit 0 — a
green light over a release containing nothing. A run that records zero
checks now fails, and the word `VERIFIED` is reserved for a run where
every section executed: any `SKIP_*` downgrades the verdict to
`PARTIAL VERIFICATION`.

`make package-verify` is the acceptance gate (`tools/package/
verify_release.py`): rebuilds every variant and compares **PRG** hashes
(object hashes are not evidence — ca65 stamps build time into every
`.o`), reads each PRG back out of its .d64 with `c1541` and
byte-compares, boots every image in VICE asserting the banner, and runs
the listener selftest. `SKIP_REBUILD` / `SKIP_VICE` / `SKIP_LISTENER`
narrow it.

Booting a .d64 in VICE used to need `-trapdevice8 +drive8truedrive`:
under true drive emulation (TDE) the load "never completed", the screen
stuck on `LOADING`. **Superseded by #288 (2026-10-12): `verify_release.py`
now boots every image through a real serial LOAD under TDE
(`-drive8truedrive +trapdevice8 +autostart-handle-tde`).** The old
statement had two causes, separated by measurement:

  - **The poll halted the machine.** Every binary-monitor command halts
    the 6510 until `resume()`, and the loop did `sleep; resume; read`, so
    VICE sat stopped through every sleep (0.0% CPU in `ps`) and ran only
    in the gap between resume and read. A KERNAL trap load finishes in one
    such slice; a TDE load crawled at ~0.5 B/s ($AE/$AF sampled every 15 s:
    $0B54 → $0BF8 in 377 s) on every image, the ip65 control included.
    The loop now reads, then resumes.
  - **The UCI images loaded into I/O.** With the machine running
    (read-then-resume probe, 10 s samples, VICE via c64-test-harness,
    NTSC, warp, REU on), every 55,297 B image ending at $DFFF froze with
    the load pointer inside CIA1's page, and every image ending at or
    below $CFFF loaded. Which register write stops it was not isolated.
    Store builds = `BACKEND=uci USE_NISTCURVES_ONCHIP=1 TRUST_STORE=1
    TRUST_RELEASE=1` (onchip) and `... USE_NISTCURVES_ONCHIP_COMB=1 ...`
    (comb); TRUST_RELEASE does not move these hashes.

    | tree | image | PRG | TDE result |
    |---|---|---|---|
    | 3f420f2 (nistcurves v0.14.0), pad | onchip-store | `a3fdc772…` | frozen at $DC06, 900 s |
    | 3f420f2, pad | comb-store | `6a5a2993…` | frozen at $DC09, 600 s |
    | b4a88b1 (pad dropped, v0.14.0) | onchip-store | `5571c41c…` | banner 21 s |
    | b4a88b1 | comb-store | `4c23bc3d…` | banner 21 s |
    | b4a88b1 | ip65-onchip | `b262f3f9…` | menu 21 s |
    | 17654bf (v0.15.0), pad | onchip-store | `7059930a…` | frozen at $DC0A, 300 s |
    | 17654bf, pad | comb-store | `936884e9…` | frozen at $DC0A, 300 s |
    | this branch (v0.15.0) | onchip-store | `fd37600b…` | banner 21 s |
    | this branch | comb-store | `025af934…` | banner 21 s |

    `make package-verify` with the new boot step, on this branch's
    images (`810f1158…`, `fd37600b…`, `025af934…`), on the #288 branch's
    final commit: 14/14 checks (3 reproducibility, 3 dist-PRG load
    ranges in step 1b, 3 d64 contents, 3 boots under TDE with the drive
    setup read back, 2 listener), RELEASE ARTIFACTS VERIFIED; banners at
    10 s each. The pre-rebase images do not reproduce at the rebased
    commits (the nistcurves pin moved), which is why both sets are listed.

The hypothesis filed with #288 named CIA2 ($DD00/$DD02, the IEC lines);
the measured stops are in CIA1's page ($DC06, $DC09, $DC0A), before $DD00
is reached. On a U64 the DMA load (`Ultimate64Client.load_prg`) of the
old image left $D020/$D021/$DC02/$DC03/$DD02 unchanged (measured in
review), so there only RAM changes. Probe scripts were scratch
(`probe2.py`), not committed.

**The comb profile now SHIPS** (`uci-comb`). It was excluded from the
lineup while its costs — REU bank 2 residency plus the boot precompute —
looked disqualifying for a general release. What changed: the precompute
was measured properly at **45 s @48 MHz / ~34 s @64 MHz** (the ~34 min
figure is the 1 MHz end, and nobody runs comb at 1 MHz — it loses to the
plain REU profile below ~5 MHz anyway), and upstream v0.11.0 made the
archive reachable without member surgery. It is a turbo product and the
MANIFEST says so.

Validation record (2026-07-27, then-HEAD cb6eab4, `libs/nistcurves`
pin v0.6.0). **This record predates the three-product lineup** — it
validates `uci-reu` / `ip65-reu`, which no longer ship, and does not
cover `uci-comb`, which now does. Kept as history, not as current
coverage; the current release's evidence is the `make package-verify`
run plus the comb KAT and the re-measured comb sweep above. The
wall-clock rows below are v0.6.0 figures except the 48 MHz UCI REU one
("The one re-measured point") and the comb rows:
  - onchip PRG passes the 3-vector ECDSA KAT in VICE **without** REU
    (and with, as control) — the no-REU claim is verified, and
    boot.s's unconditional reu_mul_init is harmless with no REU
    attached. Both D64 files boot to banner in VICE.
    Reproduce it with the `C64_VICE_NO_REU` opt-out (no patching, and
    `-reu` stays the default everywhere else):

        make clean && make BACKEND=uci USE_NISTCURVES_ONCHIP=1
        C64_SKIP_BUILD=1 C64_VICE_NO_REU=1 \
            python3 tools/test_ecdsa_kat_oracle.py    # 3/3, exit 0
        C64_SKIP_BUILD=1 python3 tools/test_ecdsa_kat_oracle.py
                                                      # control, 3/3

    The flag is only meaningful on an onchip image. Run it against a
    REU-profile build and all three valid vectors verify as C=1 with
    no error message — that silent-wrong-answer failure mode is why
    `-reu` is the default (see "VICE harness gotcha").
  - Full shipped chain (zip listener + freshly generated certs +
    sha-verified dist PRGs, `EXTERNAL_LISTENER=1`), all HTTP 200 +
    canonical body over TLS_CHACHA20_POLY1305_SHA256:

      device   variant   clock    handshake+GET
      C64U     REU       48 MHz   72.4 s
      C64U     onchip    48 MHz   49.8 s
      C64U     REU       64 MHz   65.2 s
      C64U     onchip    64 MHz   40.1 s
      U64E     REU       48 MHz   79.8 s
      U64E     onchip    48 MHz   51.8 s
      U64E     REU       1 MHz    1142.9 s (~19 min) — the stock-clock
                                  user story, validated end-to-end
    (U64E runs post power-cycle — see the wedge-episode note in
    "End-to-end HTTPS status".)

## Smoke tests

The `tools/test_*.py` scripts cover individual crypto primitives and
the TLS state machine. For a quick sanity check after a build:

  - `tools/test_entropy.py`        — fastest (DRBG seed + fill, 7 tests)
  - `tools/test_hkdf.py`           — HKDF extract/expand
  - `tools/test_chained_hmac.py`   — HMAC chain
  - `tools/test_keyschedule_steps.py` — TLS 1.3 key schedule
  - `tools/test_tls_handshake.py`  — full handshake state machine
  - `tools/test_http.py`           — HTTP request/response build + parse
  - `tools/test_x509.py`           — X.509 parser
  - `tools/test_x509_name.py` — server name validation (#135). **The
                                vector count is CONDITIONAL. Neither "17"
                                nor "23" is the number; both have stood
                                here, and each was right about a different
                                tree.** The suite is one mandatory set plus
                                two optional ones:

                                  11  synthetic, always (5 accept / 6
                                      reject). Three rejects are the
                                      wildcard over-matches that are how
                                      name checking classically goes wrong
                                      (`*.example.org` vs `example.org` and
                                      vs `a.b.example.org`, `*.com` vs
                                      `example.com`); two are SAN-shape
                                      rejects (rfc822Name under tag `0x81`,
                                      and no SAN extension at all).
                                  +6  LIVE production leaves fetched over
                                      the network (wikipedia / github /
                                      lwn), each accepted for its own host
                                      and rejected for a wrong one — a
                                      parser exercised only against
                                      certificates its own test wrote is
                                      not evidence about the ones it will
                                      meet. Dropped by
                                      `X509_NAME_OFFLINE=1`, or silently by
                                      any host being unreachable.
                                  +6  against
                                      `tools/https_e2e/certs/server.pem`,
                                      the local listener's own leaf.
                                      Gitignored output, minted on demand
                                      by `tools/https_e2e/ensure_certs.py`,
                                      so a FRESH CLONE HAS NONE and
                                      `real_cert_der()` returns None.

                                Measured all three ways 2026-08-31:
                                **17 / 9** on a fresh clone with network,
                                **23 / 12** once the certs have been
                                generated, **11 / 6** with neither.

                                **Why a bare count is useless here**: the
                                live set and the real-cert set have the
                                SAME 3-accept/3-reject shape, so 17 / 9 is
                                produced by two entirely disjoint vector
                                sets — fresh clone + network, and
                                certs-present + `X509_NAME_OFFLINE=1`.
                                Reading the header total tells you neither
                                which sets ran nor whether the real-cert
                                path was covered. Read the per-vector
                                lines. Compounding it, the suite reports a
                                missing *cert* as `openssl unavailable`
                                even with openssl on PATH — it cannot tell
                                the two failure modes apart — which is how
                                an earlier miscount survived. Fixing that
                                report (mint or skip explicitly, and give
                                the true reason) is tracked separately.

                                The real-cert near-misses are not spelled
                                out in the suite: since #164 they are
                                derived from the cert's own SAN entries
                                (`gen_certs.DEFAULT_SANS`), so renaming the
                                test identity cannot leave them testing a
                                name the listener no longer serves. With
                                today's `www.foo.invalid` that yields
                                `www.foo.invali` (prefix of a SAN) and
                                `www.foo.invalidx` (SAN is a prefix of the
                                host). Cite the derivation, not the
                                literals — the literals moved once already.

                                On a non-uci build it exits **2** with a
                                loud CANNOT RUN, having run nothing; the
                                feature is compiled out there.
  - `tools/test_p384_overlay_hazard.py` — a P-384 certificate must NOT
                                     corrupt resident code. Asserts the safe
                                     behaviour, so a failure IS the finding.
                                     Mutation-proven: build with
                                     `ENABLE_P384_VERIFY=1` and it fails.
                                     **Note the trap it was written around** —
                                     the first version fed garbage into
                                     `ecdsa_sig_r/s` and got a clean PASS,
                                     because `ecdsa_verify_384_tls` parses DER
                                     out of `tls_rec_buf+8` and bails at
                                     :205-207 *before* the swap at :268. It
                                     proved only that the DER parser rejects
                                     garbage. A well-formed DER signature is
                                     the only gate on reaching the swap.
  - `tools/test_finished_verify.py` — server-Finished **rejection** path
                                     (18 cases, 2 vector sets; see below)

The list is 8 entries, not the 7 this line used to claim, and the
"97/97 assertions" total predates `test_finished_verify.py` being added
to it — so do not quote either number without re-running. There is also
no single runner behind an "all N pass" claim: `tools/run_all_tests.py`
dispatches the suites named in its own `SUITE_ORDER` and nothing else.
Since #169 that set is pinned by `tools/test_runner_coverage.py` rather
than maintained by memory, and `test_finished_verify` is in it; suites
that are standalone `main()` programs with no `run_tests()` —
`test_chained_hmac` among them — remain outside it by construction. Run
the ones you care about individually, or `tools/run_all_tests.py` and
read what it actually covered.

### The aggregate runner's omissions (issue #169)

Found during the #168 documentation-drift audit and measured with
`grep -n '^def run_tests' tools/test_*.py` plus an AST scan. Two
different gaps, and conflating them is why the drift went unchased for
so long:

  - **Gap A — dispatchable but not dispatched (4).** Modules already
    speaking the runner's interface (a module-level `run_tests()`), which
    the hardcoded list simply never named: `test_hs_sequence` (#152, the
    server-impersonation fix), `test_ecdh_zero_check` (#153),
    `test_finished_verify` (the suite the 2026-08-12 audit demanded
    because the server-Finished path had no test at all), and
    `test_tls_deframer`.
  - **Gap B — no `run_tests()` at all (6).** `test_x509_name`,
    `test_ecdsa_kat_oracle`, `test_p384_overlay_hazard`, `test_viewer`,
    `test_transcript_large`, `test_chained_hmac`. The runner cannot
    dispatch these as written; giving them an interface is a separate
    decision, filed separately.

So the pattern was not random: the suites covering the highest-risk paths
were precisely the ones the aggregate TOTAL did not include, and the
TOTAL looked like coverage. Three of Gap A are now wired.
`test_tls_deframer` is on the runner's explicit `UNDISPATCHED_SUITES`
list with its reason inline — its `run_tests()` takes minted cert
fixtures and returns a 4-tuple `(plumb_pass, plumb_fail, defr_pass,
defr_fail)`, and its deframer scenarios are an acceptance gate that
xfails by design on the ip65 build the runner produces, so folding it
into the TOTAL would report expected xfails as regressions.

`test_hs_sequence` drives `tls_deframe_pump`, which exists only under
`TLS_STREAM_DEFRAME` (uci). The runner drops it from the schedule as an
**accounted** SKIP — the same reporting path `--skip-slow` uses for
`x509`, so it appears in the summary with a reason and a warning rather
than shrinking the denominator. `build()` runs a bare `make`, and the
Makefile's `BACKEND ?= ip65` means the environment wins, so
`BACKEND=uci python3 tools/run_all_tests.py` covers it.

The guard, `tools/test_runner_coverage.py`, is the sibling of
`tools/test_pytest_boundary.py` and was written red first: against the
pre-fix runner it named exactly those four modules. It carries no counts
— counts are what rotted — and its anti-vacuity anchor is structural
rather than numeric: every module the runner schedules must also have
been found by the guard's own `tools/` scan, so a scan that comes back
empty fails instead of passing. It also refuses to read a missing
`UNDISPATCHED_SUITES` as "no exclusions", requires each exclusion to name
a module that really does define `run_tests()`, and requires the dispatch
chain to end in a `raise` so an unmatched suite name cannot return
`0 passed / 0 failed` and be summarised as a clean PASS. Mutation-checked
five ways (drop a name, drop a whole suite, add an unwired suite, rename
the constant, blind the scanner); all five go red.

### `pytest` is not the runner — the collection boundary

Do not reach for `pytest` to check this repo. Its suites are dispatched by
`tools/run_all_tests.py` as `run_tests(transport, labels, seed)`, so the
`test_*` functions take positional arguments, not fixtures; under pytest
they can only produce `fixture 'transport' not found`. Measured on master
before the fix, a bare `pytest` at the repo root gave **25 passed, 75
errors**, and `tests/` contributed a silent zero because its five live-rig
`main()` scripts had no `def test_` at all (issue #109).

The boundary is now pinned rather than accidental:

  - **both** rig directories are `rig_*.py`, outside pytest's discovery
    namespace whatever the working directory: `tests/` (VICE + network
    rig, needs `sudo` — `tests/README.md`) and `tools/uci/` (real
    U64E/C64U hardware — `tools/uci/README.md`). #111 renamed `tests/`;
    its follow-up renamed `tools/uci/`, whose six scripts had the
    identical shape
  - `pytest.ini` pins `testpaths` to the genuinely pure-logic modules —
    the list in `pytest.ini` is the enumeration, deliberately not
    restated here or in CLAUDE.md, because it grows — and keeps
    collection out of `libs/`, `ip65/`, `tests/` and `tools/uci/`
  - root `conftest.py` prints what the run does and does not cover, in
    both the header and the summary — no skips, because a vague skip
    reads like coverage
  - `tools/test_pytest_boundary.py` fails if any direction drifts: a
    `test_*.py` reappearing in either rig directory, a rig directory
    dropping out of `norecursedirs`, a runnable `tools/test_*.py`
    missing from `testpaths`, or a listed one pytest cannot run

The rename and the `norecursedirs` entry are both load-bearing and the
guard pins both. The rename is what holds from an arbitrary working
directory, since `testpaths` only applies at the rootdir; the config
entry is what stops a root-level run descending there at all.

Bare `pytest` at the repo root is now green (exit 0), and `pytest tests/`
and `pytest tools/uci/` both still exit 5, now with an explanation. Because
`testpaths` is rootdir-only, `pytest` from a subdirectory collects that
subdirectory: from `tools/` it is the same passes plus a wall of fixture
errors, exit 1 — loud and correct, since those modules cannot run under
pytest at all. The pass and error totals are deliberately not quoted: they
move with `testpaths` (which grows) and with the build state, and they had
rotted twice within a day of each other by 2026-08-30. The `25 passed, 75
errors` above is a dated pre-fix measurement and stays as one.

### Negative-path coverage — the server Finished

`tools/test_finished_verify.py` and `tools/uci/rig_https_bad_finished.py`
exist because an audit found the client's Finished-mismatch abort had **no
test at all**: inverting the mismatch branch (`sec` -> `clc` in
`tls_verify_finished`, `src/tls_keyschedule.s`) left the full hardware e2e
reaching HTTP 200 with the correct body. Every listener the suite talks to
sends a *correct* Finished, so nothing ever exercised the reject.

  - `tools/test_finished_verify.py` (VICE) drives `tls_verify_finished`
    directly over DMA with a 6502 carry-latching stub — no P-register read,
    and an unwritten latch is reported as inconclusive, never a pass. Two
    (secret, transcript) vector sets x 9 cases each, including the two
    realistic attacks: a valid HMAC under the wrong secret, and one over the
    wrong transcript.
  - `tools/uci/rig_https_bad_finished.py` (U64E/C64U) is the end-to-end
    version, against `tools/https_e2e/evil_listener.py` — a hand-rolled TLS 1.3
    server (real X25519, real key schedule, real ChaCha20-Poly1305 records,
    real P-256 CertificateVerify) that flips **one bit** of the server
    Finished `verify_data` before encryption. Corrupting the *ciphertext*
    instead would break the Poly1305 tag and get rejected at `aead_decrypt`,
    never reaching the Finished comparison — which is why stock `ssl` cannot
    produce this test case and the server side is written out by hand.
    `FINISHED_MODE=good` runs the identical server with a correct Finished and
    is the mandatory control; `FINISHED_MODE=bad` (default) is the test.
    The oracle uses `tls_last_state`, which `src/tls13.s:@error` stashes on
    abort: `tls_state=$FF` + `tls_last_state=6 (FINISHED)` proves the abort
    happened at Finished rather than earlier at Certificate (4) or
    CertificateVerify (5). Server-side evidence (`client_accepted_finished`)
    is asserted too.

Both flip under the mutant: 18/18 -> 2/18 in VICE, PASS -> FAIL on the U64E.
Note `evil_listener.py` is a test fixture, not a TLS stack — it has no
hardening and belongs nowhere near production.

The `tools/uci/` scripts cover the UCI backend on U64E hardware (see
the "UCI rig scripts" subsection above).

### `USE_X25519_SIBLING=1` overflow — two relink experiments (2026-09-06)

Written while bumping `libs/x25519` v0.13.0 → v0.16.0. Both `Makefile`
and `CLAUDE.md` carried overflow figures, they disagreed with each
other, both were wrong, and — worse — the *mechanism* prose that a
reviewer would use to sanity-check a future figure was wrong in two
independent ways. Neither error was visible from the tree; both fell to
one relink each.

#### Experiment 1 — "ld65 aborts at the first unfillable area" is false

Copy `cfg/c64-https-ip65.cfg` to scratch, undersize a **second** area
alongside the already-overflowing `CRYPTO_OVERLAY`, and relink with the
same `ld65` command line the failing build emitted. Two warnings, not
one:

    two-areas.cfg(103): Segment 'X25519_RODATA' overflows 'CRYPTO_OVERLAY'  by 3840 bytes
    two-areas.cfg(106): Segment 'CRYPTO_CODE'   overflows 'CRYPTO_RESIDENT' by 4914 bytes

(Run twice with different second-area sizes — `CRYPTO_RESIDENT` at
`$0800` and at `$0400` — which names a different tipping segment each
time, `CRYPTO_CODE` vs `RODATA`. That variation is itself the point.)

The real mechanism: ld65 walks **every** memory area and warns **once
per area**, on the first segment whose placement pushes that area past
its size. Everything routed into that area afterwards is uncounted.

The actionable half is that second sentence. ip65's 3,840 omits
`X25519_BSS` entirely, so it is not a "free this much and it links"
number — and it is why the two backends name different segments in the
first place. `X25519_RODATA` is merely what tips ip65's area over;
`X25519_BSS` is what tips UCI's. Neither is "the problem".

#### Experiment 2 — the true deficit, and a wrong explanation that fit

Enlarge `CRYPTO_OVERLAY` (`size = $4000`) so the link **completes** and
emits a map, then read the last X25519 segment's end against the *real*
area end. Do **not** compute it as 3,840 + 1,536: that infers a total
from two warnings, which experiment 1 says do not compose that way.

    TLS_CODE              004F8C  0056C7  00073C  00001
    CRYPTO_AUX_CODE       0056C8  005E15  00074E  00001
    HTTP_AUX_CODE         005E16  005FE9  0001D4  00001
    X25519_RODATA         006000  006EFF  000F00  00100
    X25519_BSS            006F00  0074FF  000600  00100

`$74FF - $5FFF = $1500` = **5,376 B**. That is the ip65 figure to quote.

The map also kills the second error. `X25519_RODATA`'s **linked** size
is `$0F00` = 3,840 B — the warning's number exactly. The retired
explanation was that 3,840 exceeded the segment's "own 3,808 B" because
the area was already full. Two separate facts were wrong in it:

  * 3,808 B was never a segment size. It is an `od65 --dump-segments`
    sum of *object* sizes, and object sums cannot see link-time fill.
    The per-module rows show where the difference comes from:

        X25519_RODATA  Offs=000000  Size=0002CD  Align=00001  Fill=0000
        X25519_RODATA  Offs=0002CD  Size=000313  Align=00001  Fill=0000
        X25519_RODATA  Offs=000600  Size=000900  Align=00100  Fill=0020

    `$2CD + $313 = $5E0`, next module starts at `$600`: 32 B of fill,
    inserted ahead of the `align=$100` module. 717 + 787 + 2,304 + 32 =
    3,840. That aligned module is **this wrapper's own generated
    heredoc RODATA**, not anything upstream emits.

  * Prior tenants contribute **zero**. `CRYPTO_OVERLAY` ends on a page
    boundary (`$5FFF`) and `X25519_RODATA` is page-aligned, so the
    alignment pad consumes exactly whatever headroom the prior tenants
    left — `HTTP_AUX_CODE` ends at `$5FE9`, so 22 B here — and the area
    sits at exactly 100% before the first X25519 byte is placed.

    That `$5FE9` is the **precondition, not an illustration**. The
    invariant holds only while the last prior tenant ends inside the
    area's FINAL page. Route `HTTP_AUX_CODE` out of `CRYPTO_OVERLAY`
    (area size untouched) and `CRYPTO_AUX_CODE` becomes last, ending at
    `$5E15` — a page earlier — so `X25519_RODATA` starts at `$5F00`,
    *inside* the area, and the warning drops by exactly one page:

        baseline                3840 bytes   (starts $6000, outside)
        HTTP_AUX_CODE removed   3584 bytes   (starts $5F00, inside)

    So the reported overflow **moves when the area's tenants move**, in
    256 B steps. This is why the figure needs re-measuring after any
    change to what else lands in `CRYPTO_OVERLAY`, and it is the
    mechanism behind the stale figure discussed below.

**One of the two retired figures was stale, not wrong.** CLAUDE.md
carried 3,584 B for ip65 — which is exactly what the link reports once
`HTTP_AUX_CODE` is not a tenant of `CRYPTO_OVERLAY`. It was correct for
the tree it was written against and drifted when a tenant moved in;
nobody re-measured. The `Makefile`'s 2,048 B / 2,816 B has no such
provenance and is simply wrong. Worth separating: "someone wrote down a
wrong number" and "this number moves when tenants move" call for
different fixes, and only the second explains how the drift happened.

Worth recording *why* the wrong story was plausible, because it is the
same shape as the "+12% comb gap" that closed on re-measurement: two
effects cancelled (32 B of intra-segment fill, 22 B of pre-segment pad)
and the residue was read as evidence for a cause contributing nothing.
A number that is close to right for the wrong reason survives every
cheap check. The discriminator was a map, not more arithmetic.

Caveat on experiment 2, so nobody re-runs it and files a bug: with
`CRYPTO_OVERLAY` enlarged to `$4000` the X25519 segments land on top of
`CRYPTO_RESIDENT`'s `$6000` area, so the map shows overlapping
placements (`HTTP_AUX_CODE2` at `$6511`). That is an artifact of the
enlargement and does not affect the reading — the segments' sizes and
their `$100` alignment off `$5FE9` are independent of how big the area
was declared.

### The assemble-time `.include` pin gate — viable, not taken (2026-09-06)

Recorded here because the evidence has nowhere else to live. `libs/x25519`
is the one submodule whose version constants no build can see: the archive
carrying `lib_version.s` only ever enters a link under
`USE_X25519_SIBLING=1`, and that configuration does not link on either
backend. That is why `tools/test_x25519_pin.py` is a host-side tripwire
rather than an `.assert … lderror`. This note is about the alternative that
was considered, shown to work, and not taken.

**It works.** `lib_version.s` is pure equates, so `.include`-ing it from a
source that is always assembled puts the constants in front of ca65 on
every build, and an assemble-time `.if` fires without ever reaching ld65.
Two cases, run directly:

    $ cat probe_bad.s
    .include "lib_version.s"
    .if LIB_X25519_ABI_VERSION <> 3
    .error "ABI moved"
    .endif

    A  expectation matches the checkout (ABI 4)   -> exit 0, silent
    B  expectation wrong (says 3, checkout is 4)  -> probe_bad.s(3): Error: User error: ABI moved
                                                     exit 1

**The include root must be `$(abspath …)`.** This is the same hazard shape
as #116 and the same fix — cite it as the precedent for *how*, never as a
hazard that `.include` inherits. #116 was about `.incbin` resolving a
CWD-relative path, closed by `--bin-include-dir $(abspath …)`; `.include`
resolves through the including file's directory and the `-I` list instead,
so it is a different mechanism reaching the same trap. Demonstrated with
one probe and two roots, which is the whole argument in two lines:

    $ ca65 -I /Users/…/c64-https/libs/x25519/src            -o /dev/null probe_bad.s
    $                                                        # silent: that checkout IS ABI 3
    $ ca65 -I /Users/…/c64-worktrees/x25519-bump/libs/x25519/src -o /dev/null probe_bad.s
    probe_bad.s(3): Error: User error: ABI moved              # this worktree is ABI 4

Identical source, identical expectation, opposite verdicts — the include
root alone decides which checkout is read. A relative root would make that
depend on the invoking directory, which is exactly how a nested worktree
ends up gated against the parent's pin.

**Why it was not taken.** No defect is alleged against the route. The
tripwire needs no build at all and runs under `pytest`, which nothing
gated on `USE_X25519_SIBLING=1` can — that is the whole of it. What remains
**unevaluated** is what adding `libs/x25519/src` to a translation unit's
include path would shadow; upstream ships its own `constants.s`, and
nobody has checked the collision surface. That is a reason for whoever
picks this up to look first, not a reason the route is unsound, and it is
written down here as an open question rather than a finding.

If a later reader wants the gate at assemble time, this is the route and
these are the two things to get right: `$(abspath …)` for the root, and an
audit of what the new include path shadows.

### Upstream pin drift — `tools/check_upstream_pins.py`

Reports, for every submodule in `.gitmodules`, which release the pin
corresponds to and what upstream has tagged since. Stdlib + `git`
only, one `git ls-remote --tags` per submodule, so it is fast and
schedulable.

    tools/check_upstream_pins.py                     # table
    tools/check_upstream_pins.py --json              # machine-readable
    tools/check_upstream_pins.py --strict            # exit 1 on drift
    tools/check_upstream_pins.py --submodule libs/x25519
    tools/check_upstream_pins.py --worktree          # checkout vs. gitlink

**`--worktree` answers a different question, and the default mode cannot.**
Everything above reports what the repo *pins*; `--worktree` reports what is
*on disk*, comparing each submodule's checked-out HEAD against the gitlink
(MATCH / MISMATCH / NOT-CHECKED-OUT, plus dirtiness). It is offline — no
`ls-remote` — and exits 1 on any mismatch without `--strict`, since an
out-of-sync checkout is a broken working tree rather than a policy call.

Issue #124 is why it exists: a contributor's `libs/nistcurves` sat in the
v0.5.0-v0.8.0 range under a master-era tree, and the default report would
have said "v0.11.2, no drift" — correct about the pin, silent about the
checkout that was actually breaking their build. One trap worth knowing if
you write anything similar: an un-`init`'d submodule leaves an **empty
directory**, and `git -C` inside one does not fail — it walks up and answers
from the superproject. Before the guard landed, `--worktree` reported ip65's
checkout as this repo's own HEAD (`v0.3.0-44-g9114ff7-dirty` against ip65's
tags): a confident wrong answer for the exact case the mode exists to catch.
The fix is to confirm `rev-parse --show-toplevel` equals the submodule path
before HEAD means anything.

**Do not read pins off `git submodule status`.** It renders versions
via `git describe` *without* `--tags`, which considers annotated tags
only, so a lightweight tag is invisible to it. c64-x25519 tagged
`v0.6.0` lightweight while `v0.5.0` and `v0.7.0` are annotated —
so `git submodule status` renders the exactly-on-`v0.6.0` pin as
`v0.5.0-5-g95fdd70`, which reads as "five commits past a release" and
has already been mistaken for a stale pin. `check_upstream_pins.py`
resolves `refs/tags/<name>^{}` when the peeled ref exists and the bare
ref otherwise, so both tag kinds behave identically. It also reads the
gitlink from `git ls-tree` rather than the working copy, so it is
correct for a submodule that was never `--init`'d.

### VICE ip65 rig (hardware-free e2e)

`tests/rig_vice_https_macos.py` runs the **full HTTPS handshake + GET
over the ip65 backend with no hardware at all** — emulated RR-Net
(cs8900a) in VICE talking to a host-side TLS 1.3 listener. This is how
the REU-less stock-C64 numbers above were measured. Knobs:
`E2E_PROFILE=reu|onchip`, `E2E_NO_WARP=1` (honest 1 MHz timing),
`E2E_TIMEOUT`, `HTTPS_PORT` (the PRG's port is a build knob —
`make HTTPS_PORT=4433` — so the listener can run unprivileged).

Three prerequisites that are easy to lose:

  - **An ip65 PRG that builds at all.** This is the one backend that
    needs the ip65 blob, which is a gitignored artifact — on a fresh
    clone `make` fails at the blob link until `make ip65-libs` has run
    once. See "First build in a fresh clone" under Build.
  - **An ethernet-capable VICE.** Stock macOS VICE binaries (official
    and Homebrew) compile ethernet in but gate the pcap driver on
    `geteuid()==0`, so unprivileged `-ethernetiodriver pcap` is
    rejected and enabling the cart segfaults on a null driver table.
    This bench uses a patched 3.10 SDL2 build at
    `~/opt/vice-eth/bin/x64sc` (patch + rebuild script alongside it);
    see `vice_eth_build` in memory and c64-test-harness#144.
    *Superseded 2026-10-20:* `~/opt/vice-eth` is retired; the patched
    build is the keg-only `/opt/homebrew/opt/vice-eth/bin/x64sc` from
    c64-test-harness `scripts/build-vice-eth.sh` (#547).
  - **The rig**: `sudo bash tools/rig-up-macos.sh` creates the feth
    pair, puts the host at 10.0.65.1, opens `/dev/bpf*`, and starts
    dnsmasq. `/dev/bpf*` permissions **reset on every reboot** — a
    "pcap not valid for option" error means re-run the script, not a
    broken binary. The test's preflight checks all of this and says so.
    *Superseded 2026-10-20:* the script is gone. The feth pair and
    dnsmasq now come from the root-owned helper `sudo -n
    /usr/local/libexec/c64-harness/c64-https-rig-up.sh` (dnsmasq as nobody, pid in
    `/var/run/c64-harness/`), which the rig runs itself when needed; BPF
    access is the `access_bpf` group, no `chmod o+rw /dev/bpf*`.

Also worth knowing: macOS's Local Network privacy gate can silently
block the listener's sockets until a one-time GUI prompt is approved;
the test self-probes for that, because the symptom otherwise looks
like a C64-side TCP failure.

End-to-end HTTPS against a real server (`www.foo.invalid` via the local
bridge rig — never a real internet domain) was historically blocked on
an "upstream ip65 bug" recorded only in a since-lost memory note. Part
of that story is now understood and fixed: ip65 sends no MSS option and
ACKs only when polled, so peers less patient than Linux drop the
connection during multi-minute crypto stalls (see the drain note in
"Design note — bounded timeouts"). Whether anything else remains needs
a fresh repro rather than trust in the old note.

## Issue #118 — EMBED_P256_OVERLAY retired (2026-08-24)

Validated at master-era HEAD `78663a1`, `libs/nistcurves` v0.11.2, from a
clean tree, exactly as the issue's last comment describes:

    make clean && make BACKEND=uci EMBED_P256_OVERLAY=1
      make: *** No rule to make target `build/labels.txt',
            needed by `build/lib/nistcurves-p256-verify.bin'.
    make clean && make BACKEND=uci EMBED_P256_OVERLAY=1 USE_OVERLAY_P256_EMBED=0
      -> OK, build/labels.txt produced
    make BACKEND=uci EMBED_P256_OVERLAY=1
      ld65: Warning: cfg/p256-overlay-verify.cfg(26): Segment
            'LIB_NISTCURVES_P256_CODE' overflows memory area
            'OVERLAY_REGION' by 644 bytes

Sizes from the bootstrap link's map: `LIB_NISTCURVES_P256_CODE` = `$2084`
(8,324 B) against a `$1E00` (7,680 B) region — 644 B exactly, the same
figure the issue recorded at v0.10.1, so the shortfall is structural.

**The finding the issue did not have**: the slot the image would be paged
into is no longer free. In every default UCI build `CRYPTO_OVERLAY` carries

    TLS_DEFRAME_CODE      $4389-$48EB   1,379 B
    CERT_BUF_BSS          $48EC-$50EB   2,048 B
    X509_NAME_CODE        $5591-$577B     491 B
    HTTPS_TARGET_RODATA   $577C-$578B      16 B

so `crypto_swap_to_p256_verify`'s `$1E00`-byte DMA into `$4200` would
overwrite the streaming deframer, the leaf certificate buffer and the
server-name check — the same hazard class as the P-384 overlay corruption
fixed in v0.4.1, and the deframer + cert_buf are precisely what made real
servers reachable. The three options the issue names (shrink the archive,
enlarge the slot, split the image) all presuppose a free slot, and none of
them has a consumer: all three shipped products use the resident verify in
`CRYPTO_HOT`, and the W3 P-256 swap arm was never on a live code path
(`ecdsa_verify` calls `ecdsa_verify_256` directly; only the boot stash and
the `crypto_overlay_call` dispatcher reference it).

Resolution: the flag now fails at Makefile parse with a message naming both
reasons (c64-lib-contract §6.3), for both `EMBED_P256_OVERLAY=1` and the
ca65-level `USE_OVERLAY_P256_EMBED=1`. Plain `make BACKEND=uci` is
byte-identical across the change (`3030c11b…`, 62,977 B). The overlay
plumbing stays in tree; deleting it is a separate, larger cleanup. The
`build/labels.txt` order-only defect is untouched — after this guard it
affects only `USE_OVERLAY_P384_EMBED`, which cannot complete anyway, so a
fix there would be unverifiable.

## Issue #70 — the network ABI becomes real (2026-08-24)

What `src/net_abi.inc` used to be is recorded above ("Networking backend
ABI": nothing included it, 6 of 17 symbols overlapped, ip65 had no error
channel). This entry records what changed and what it cost.

### The change

- `src/net_abi.inc` is `.include`d by `boot.s`, `http.s`,
  `tls_record_io.s`, `tls13.s`; their ad-hoc `.import net_*` lines are
  gone. ld65 requires every import to resolve even when unused, so the
  header now forces both backends to export the whole core/TCP/DNS surface.
- ip65 grew `net_dhcp_acquire` (was `net_dhcp`), `net_local_ip`
  (copy of `ip65_cfg_ip` on DHCP success), `net_resolved_ip` (copy of
  `ip65_dns_ip_addr`), `net_last_error` (`NET_ERR_IP65_*`, `$41-$45`,
  `src/net/ip65/ip65_errors.inc`) and `net_tcp_state`. The ip65 driver
  reports only a carry, so each code names the adapter entry that failed.
- UCI: `net_dhcp` alias, `net_tcp_set_recv_cb` stub and `net_print_ip`
  deleted; `UCI_TCP_*` → `NET_TCP_*` (aliases kept in `uci_errors.inc`);
  ring-full now sets `tcp_recv_overflow` (§13.3); `$8A UCI_ERR_LONG_READ`
  reserved (allocated by c64-wireguard, not emitted here).
- `net_print_ip` was two identical routines, one per backend, differing
  only in which IP variable they read. With `net_local_ip` on both it is
  one consumer-side `print_local_ip` in `boot.s` (SPEC §13.1 lists
  `net_print_ip` under "deliberately not in the contract").
- `net_recv_ready` retired (nobody imported it; `net_recv_byte`'s C flag
  is the same test). `net_tcp_recv_cb` / `net_save_zp` / `net_restore_zp`
  un-exported (§13.5); `tools/test_net.py` reaches them via
  `build/labels.txt`, which carries local labels.
- New: `src/net/net_families.inc` (contract block verbatim),
  `src/net/net_states.inc`, `src/net/{ip65,uci}/net_manifest.s`,
  `src/net_abi_asserts.s` (§13.8; also took the §13.3 ring-mask assert
  from `lib_contract_asserts.s`). ip65's manifest carries the §13.7 blob
  equates and link-asserts `LIB_NET_IP65_BLOB_SIZE` against
  `ip65_blob_end - ip65_blob_start`, labels added around the `.incbin`.
- `NET_BACKEND_FAMILIES` is exported `: absolute`. Without it ld65 warns
  `Address size mismatch` — the byte-sized value infers zeropage — which
  is contract #74 recurring in §13.0; worth a spec note upstream.

### Byte accounting (the part that constrained the design)

ip65 LOADER had 16 B free. The new ip65 logic (~95 B: four state stores,
two 4-byte copies, six error stores) fits only because `net_print_ip`
(~83 B) and `net_recv_ready` (14 B) left LOADER first:

  region / segment (ip65)        before        after
  LOADER free                    16 B          58 B
  LOADER_OVERFLOW                $DE (222 B)   $14C (332 B)  + print_local_ip
  NET_CODE tail free             170 B         60 B
  BSS (COLD_SHADOW)              +10 B (net_local_ip, net_resolved_ip,
                                        net_last_error, net_tcp_state)

`print_local_ip` went to `LOADER_OVERFLOW` (NET_CODE tail) rather than
`HTTP_AUX_CODE2` (CRYPTO_RESIDENT, 150 B free on ip65-plain) on purpose:
CRYPTO_RESIDENT is where the next `libs/nistcurves` bump lands, and
ip65-onchip's copy of it is much tighter than ip65-plain's. The cost is
the ip65 `HTTPS_HOST`/`HTTPS_PATH` budget, which is now ~60 B beyond the
default strings. Measured: the wikipedia target (+46 B) still builds on
ip65-plain and ip65-onchip (`HTTPS_TARGET_RODATA` ends `$3FF1`, 14 B to
spare on onchip); the theoretical 63+100 B maximum no longer does. ip65
cannot reach a real server in any case (~36 min per handshake), so the
budget that shrank is the one with the least to buy.

PRG sizes are unchanged (47,105 / 62,977 B — both images are padded to
region ends); hashes changed, as they must.

### Evidence

- VICE: `tools/test_net.py` 65/65 (ring, callback, ZP save/restore, the
  new empty-ring `net_recv_byte` oracle), `tools/test_http.py` 61/61,
  `tools/test_tls_handshake.py` 21/21.
- Builds: ip65-plain, uci-plain, ip65-onchip + wikipedia target,
  uci-comb + wikipedia target + `HTTPS_BODY_TO_REU=1`, all clean, no
  ld65 warnings.
- Hardware (U64E, uci-onchip PRG `9e31c1bc…`, 48 MHz): `boot_check` PASS;
  `phase2_check` PASS — DHCP through `net_dhcp_acquire`, `net_local_ip` =
  10.43.23.81 read back over DMA, `net_last_error` = 0; `rig_https_live`
  github.com **PASS, HTTP 200, CFIN 48.1 s** through the full ABI path.
  `rig_https_local` FAILs — and fails identically on master `ab5de2b` as a
  control (`tls_last_state=4`, sub-progress `$31`): it sends the listener's
  IP as the hostname and the v0.4.2 SAN check rejects it. Pre-existing,
  filed as #141; not evidence about this change.
- The `UCI_TCP_*` → `NET_TCP_*` promotion is byte-neutral: the onchip PRG
  hashed `9e31c1bc…` before and after the rename (aliases are equal).
- Not run: the ip65 VICE ethernet rig (`tests/rig_vice_https_macos.py`)
  needs `sudo` for the feth pair; the ip65 changes are covered by
  `test_net.py` at the adapter level only.

### Cross-repo

- c64-lib-contract: §13.2 gains the cross-consumer error-code allocation
  table (ip65 `$41-$45`, UCI `$81-$8A`) and the allocate-here-first rule;
  §13.0 gains a canonical `net_families.inc`; §13.8 records c64-https as
  aligned. The `$8A` case is why: c64-wireguard allocated it on
  2026-08-24 and only a cross-repo diff noticed.
- c64-wireguard#48 keeps its own items (UDP-family renames, manifests);
  `d9cd021`'s ring clamp is flagged there as §13.3 context for wg#46.

### #140 — the SOCKET_READ header is not a length (same day)

Filed by the c64-wireguard lane while reviewing the above: `net_poll` took
the response header straight into `uci_poll_rem` and copied; a wild
header was survived only because the copy loop re-checks ring-full and
DATA_AV per byte. They had learned it the hard way — c64-wireguard PR #62
trusted the header and copied ~18 KB through `$D000`, leaving packet
bytes in the VIC registers.

**First cut, and why it was wrong.** Ported their UDP check verbatim:
compare the header to `uci_req_len`, and on an over-claim drop the
response, emit `$8A UCI_ERR_LONG_READ`, mark the socket `NET_TCP_ERROR`.
It fired on **every** real github.com session, at the first poll, with
the ring empty (`tls_last_state=2`). Adding the pair to the rig's
post-mortem dump gave the numbers:

    uci_req_len   $0200
    uci_read_hdr  $FFFF

fw 3.14d answers a 512 B TCP `SOCKET_READ` with `$FFFF` — the same
sentinel c64-wireguard measured for a 1500 B UDP request. On TCP the
header is not a delivered count; the FIFO simply delivers what it has
(bounded by the request) and `DATA_AV` drops. "Over-claim" is therefore
routine on this path and the wrong frame for a code; a drop would abort
every handshake, which is exactly what it did.

**What landed instead**: the copy count is capped at `uci_req_len` — a
memory-safety bound, not an error. Bytes beyond the request were never
delivered (they stay in the firmware for the next poll), so the cap loses
nothing. `$8A` stays reserved with c64-wireguard's UDP meaning (datagram
length exceeded the request → datagram dropped) and this adapter never
emits it; the registry row in c64-lib-contract#139 is being reworded to
scope the meaning by transport, because two UCI-family adapters were
about to give one byte two operational meanings — the `$88` failure one
row down, caught by the cross-repo view a second time in one release
cycle.

The reverse port — our ring-free clamp into c64-wireguard — does NOT
apply either: their inbound is a flat interlocked buffer with no wrap,
and on 3.14d any request size other than 512 breaks their read path
outright (GideonZ/1541ultimate#802).

**Detector kept.** A bare cap would also have normalised a third case —
a header above the request that is *not* `$FFFF`, which the firmware has
no documented mode for — silently. The review on c64-lib-contract#139
asked for that to stay distinguishable, and it does: `$8B
UCI_ERR_BAD_READ_HDR`, a best-effort breadcrumb on the §13.1 short-write
pattern (copy still capped, C=0, stream continues, code left in
`net_last_error`). Allocated in SPEC §13.2's table before the adapter
emitted it — the first code to go through the rule the table exists for.

**Correction, same evening — `$FFFF` is the no-data sentinel.** The
c64-wireguard lane measured every *idle* UDP `SOCKET_READ` returning
header `$FFFF`, `rx_len` 0, across 11 sizes. Re-reading our own capture:
`tls_last_state=2` means the first polls after ClientHello, while
ServerHello is still in flight — idle polls. "~690 B queued" above was
an inference, not a measurement, and the mechanism note warned against
exactly that. So `$FFFF` is the firmware's no-data sentinel on both
transports; the drop-and-error cut aborted on an empty read, and
c64-wireguard's "`$8A` fires routinely during healthy sessions" runbook
line was the same misfiling, documented as a firmware quirk for four
days. The shipped code is unaffected (cap, then the `DATA_AV` check
copies zero bytes) but every comment that said "more than you asked"
was wrong and is corrected. Registry rows now pair `$8A` (datagram:
drop, terminal) with `$8B` (stream: cap, advisory) as one observation
with family-specific disposition, and require excluding `$FFFF` first.

**And the founding incident retires too.** The contract reviewer went
back to c64-wireguard PR #62 (`6fecc97`), the commit `$8A` was born
on: its own message says the copy count came straight from the header
into a loop whose SMC store bumps its own high byte, from a buffer at
`$89D4`. `$FFFF` = 65535 as a copy count from an idle poll writes
straight through `$D000` — the ~18 KB, the VIC damage, all of it, with
no firmware over-claim involved. So after excluding the sentinel there
is **no measured non-sentinel over-claim on either transport**; `$8A`
and `$8B` are reserved defensively, and the registry says so. The rule
that travels: exclude the sentinel before any length arithmetic, and
never let a device-supplied count be the only bound on a store loop —
which is what the cap in `net_poll` now guarantees regardless of what
the header says.


**The UDP header, measured (c64-wireguard lane, 2026-08-25, fresh power
cycle, each row repeated):** 600/768/1024/1280 B datagrams against a
512 B request all return `rx_len` 512 and header `$0200` — the delivered
count, never the true size, never above the request. So on 3.14d the
over-claim condition has **no observable trigger on either transport**:
TCP's header is a sentinel on idle polls, UDP's is the delivered count.
The two transports are not uniform, and each adapter had generalised
from its own to the other. Consequences recorded in c64-lib-contract#139:
`$8A`/`$8B` stay allocated but the "adapter drops it" clause is gone —
a truncated 1280 B datagram is byte-identical to a complete 512 B one in
every readable register, so truncation is silent and the consumer's MTU
pin is the sole defence (now stated in SPEC §13.3). For c64-https the
TCP cap in `net_poll` (#143) remains the right bound and is unaffected.

**Correction (c64-wireguard lane, 2026-08-26): the 512 cap was theirs, and
ours.** `UCI_READ_CHUNK_MAX = 512` was c64-wireguard's Phase 3 MVP
constant; having only ever asked for 512 they measured only ever
receiving 512 and reported it as a firmware ceiling — and our
`uci_errors.inc` says the same "conservative MVP choice". The real cap is
**894** = `CMD_MAX_REPLY_LEN` (896) − 2 (GideonZ/1541ultimate#802,
root-caused by chrisgleissner, re-measured on a U64E: 512-893 B datagrams
arrive whole with the header reporting the TRUE length). A 1024 request
is rejected with `82,PARAMETER(S) OUT OF RANGE` on STATUS — which our
adapter, like theirs, drains without reading. **Never request exactly
894 on 3.14d**: it fills the response queue exactly and the FPGA repeats
it forever. So "the header never reports the true length" was an
artifact of always truncating; the indistinguishability problem is real
only for genuinely oversized datagrams. Unchanged: no non-sentinel
over-claim observed; `$FFFF` is `lwip_recv()` returning −1 stored as
signed 16-bit.

Two consequences here. (1) Our clamp had the same latent trap the
wireguard lane hit when their cap moved to `$037D`: `cmp #>MAX / bcc /
bne / lda lo / beq` accepts the equal-high-byte case only when the low
byte is zero — correct for `$0200`, wrong for any other cap, and in our
direction it would have *raised* a sub-cap request to the cap, i.e. the
wikipedia-stall class. Rewritten as a full 16-bit compare in #143 so
the constant can move. (2) Raising `UCI_READ_CHUNK_MAX` toward 893 is a
plausible throughput win on TCP (fewer ~40 ms round-trips per flight)
but every byte read carries a fence (~5.45 ms at 1 MHz), so it is a
measured follow-up, not a free change — and any test around it should
find the accepted length by bisection, not hard-code it.


## c64-lib-contract v1.0.0 — §13 retired, and what it did not change (2026-09-05)

The contract released **v1.0.0** on 2026-09-03, cutting SPEC.md from 40,737
words (v0.17.1) to 5,154 and retiring **§9, §12, §13, §14, §15** plus
**§6.3, §6.6, §6.7**. **v1.1.0** followed 67 minutes later (§7: the ABI
counter turns on what the code does, not on whether the export list
changed), settling upstream issue #167 — which was open at v1.0.0 and is
now CLOSED. No shipped counter changed as a result.

§13 was the network backend ABI, which we adopted deliberately (#70, merged
as #142) and cite throughout. Upstream's rationale: a network backend is
source in its consumer's own tree, so a backend and its consumer are never
two independently built artifacts; the names live only in the consumers'
own `net_*.inc` headers.

### The "migration: none" claim, checked rather than assumed

Upstream's claim is about *libraries*. We are a *consumer*, so it was
checked directly. Three independent lines of evidence:

1. **c64-lib-contract is not a submodule and never was** (`.gitmodules`
   lists `ip65`, `libs/nistcurves`, `libs/x25519` and nothing else).
   `grep -rn 'c64-lib-contract'` over `Makefile` and `tools/` returns
   comments only. No `make` rule reads SPEC.md, so no contract release can
   reach a build.
2. **No §13 assert has a contract-derived counterparty.** In
   `src/net_abi_asserts.s`, `NET_BACKEND_FAMILIES` is exported by
   `src/net/<backend>/net_manifest.s`, `NET_FAMILY_*` come from
   `src/net/net_families.inc`, `TCP_RECV_MASK` from `src/constants.inc` —
   all local. `src/net/ip65/net_manifest.s` is the one that is *not* purely
   local, and the first version of this entry overstated it: the labels
   `ip65_blob_start`/`_end` are ours, but their DIFFERENCE is the size of
   the ip65 submodule's built artifact, so bumping that submodule is exactly
   what fires the assert. The counterparty there is the blob, not the
   contract. §13 defined no numeric value we import, which is the claim that
   actually matters and is the one to make. Contrast the §5/§8.0 asserts in
   `src/lib_contract_asserts.s`, which do compare our values against the
   sibling archive's exported manifest.
3. **Both profiles still link green at master + these doc edits.** UCI
   default `7c79a4e00a19685de7540970247c759a5e1cc7e13a88b12bf8b8234fcc013c14`,
   UCI comb `c423476011e1928f5955e4773c3cf28c4876dcf76e70be9de40c2f4522f8bf72`,
   ip65 default `d780f719fac82e07bba9d30db804e853ddea3409e99d6477f118c006ad4eff9a`
   — identical before and after, which is the proof that this change is
   comment-only.

**§13.2's cross-consumer error-code allocation table is the one thing that
did not stay home — and the first version of this entry got it wrong.** It
said the table "is frozen at v0.17.1 and has no successor registry". That is
false, and adversarial review against the peer repo is what caught it.
`c64-wireguard/src/net_abi.inc`, on their master post-v1.0.0, carries a
reconstituted table that names the retirement explicitly and self-declares:
"net_last_error REGISTRY — canonical for this repository … Only ownership
moved: this file is now the registry." It lists every code in both family
ranges, ours included.

It also records a **second** collision, which the table caught: wg#120's
first commit minted `$40-$44` for their ip65 channel by picking free-looking
bytes, and `$41-$45` were already ours — "a live collision, in review, three
weeks after the `$88` incident". Remapped before merge. So the mechanism
demonstrably works, twice, and the correct action for us is to MIRROR their
registry, not to propose building one.

**The real hazard, which the first version missed entirely, is in our own
headers.** `src/net/uci/uci_errors.inc` recorded only `$8A` as
c64-wireguard's. Their registry also owns `$8C UCI_ERR_SEND_TOO_LONG`, `$8D
UCI_ERR_OPEN_REFUSED`, `$8E UCI_ERR_CMD_UNKNOWN` (wg#112) and `$8F
UCI_ERR_SHORT_READ` (wg#130); `src/net/ip65/ip65_errors.inc` recorded
`$41-$45` and nothing above, while they own `$46`, `$47` (reserved, never
emitted), `$48` and `$49`. Both headers also carried a dead imperative —
"allocate a new code THERE first, then here" — pointing at a section that
no longer exists.

**Provenance, measured against wireguard's history rather than assumed** —
the first version of this entry said "`$8E`/`$8F`/`$48`/`$49` post-date the
retirement", and `$8E` does not:

    2026-08-31  v0.17.1 tagged — the §13.2 table's last revision
    2026-09-03  15:04Z  wg#112 merges, minting $8E   (a82a48a)
    2026-09-03  19:23Z  v1.0.0 tagged, §13 retired
    2026-09-03  19:45Z  wg#120 lands $48 / $49
    2026-09-04  20:45Z  wg#128 lands $8F

`$8C`/`$8D`/`$46`/`$47` were allocated in the retired table (v0.17.1 §13.2)
and we simply never copied them down. `$8E` was minted **4h18m before the
retirement** — after v0.17.1 froze the table, while §13.2 was still the live
rule, and outside it. Only `$48`/`$49`/`$8F` post-date the retirement.

The accurate version is the stronger argument, which is why getting it
wrong mattered: the table was already being bypassed while it was still
normative, so "the registry lapsed when §13 was retired" understates it.
And a provenance annotation that does not survive a check against the
neighbour's history invites a reader to discount the whole transcribed
list, including the eight rows that are right.

Compose those and you get the `$88` incident again, exactly: someone reads
`uci_errors.inc`, sees `$8C` free and no registry named, and mints it. The
information needed to avoid that was sitting in the peer repo the whole
time. Both headers now list the codes their neighbour owns (as comments, not
equates — an equate would imply we emit them) and point at
`c64-wireguard/src/net_abi.inc` as the place to allocate.

What remains genuinely open is narrower than the first version claimed: the
two repos hold *independent copies* of the registry and of `NET_FAMILY_*`,
and nothing on either side checks that they agree. Upstream's two-prong rule
correctly excludes this from the contract (both adapters are consumer-owned
source), so it is not a defect in the retirement. Filed as #184.

### The re-anchoring decision

Two candidates were considered: (a) keep the §-numbers and anchor them to
`v0.17.1`, or (b) drop the §-numbers and let `src/net_abi.inc` be
self-describing. **(a) was chosen**, applied once per file rather than once
per citation.

The project's triage rule is *would this second copy change if the first
did?* Applied here it cuts for (a): `v0.17.1` is an immutable tag, so a
citation to it is a pointer, not a copy, and cannot drift. What *was*
drifting is the unqualified word "SPEC" — those citations pointed into a
living document where §13 is now a numbering gap, so a reader following one
today finds nothing and gets no error. One anchor line per file fixes
exactly that, and costs nothing per citation.

Against (b): the §13.x numbers are the audit trail to the reasoning behind
the surface's shape — most of which was learned expensively (the `$88`
collision, the `$FFFF` sentinel both fleet adapters misfiled, `net_print_ip`
being consumer UI). RETIRED.md preserves that text permanently, so deleting
the numbers would discard recoverable rationale to save nothing.

**Upstream does not endorse this work, and should not be cited as if it
did.** RETIRED.md's plain reading argues against it: "a citation to a
retired section is a citation to `v0.17.1` … Rewriting them would be churn
with no reader benefit." The distinction that an *added anchor* is not a
*rewritten citation* is defensible, but it is ours, not theirs. The
independent justification stands on its own: upstream was reasoning about a
reader who knows the section was retired, and our citations did not say so —
an unqualified "SPEC §13" points into a live document where §13 is a silent
numbering gap. That is the reader benefit RETIRED.md did not consider.

Scope note: the anchor applies **only to retired sections**, and the split
runs *through* §6 rather than between chapters — §6.1, §6.2, §6.4 and §6.5
survive while **§6.3, §6.6 and §6.7 are retired** (confirmed by diffing the
SPEC headings at v0.17.1 against v1.1.0, not by reading chapter numbers).
The first version of this entry said "§1-§8, §10 and §11 survive", which is
wrong, and that error is what made the first anchoring pass skip
`src/contract_footprint_asserts.s` — a TU *named for* the retired §6.6 and
citing it seven times — along with the §6.3 citations in the Makefile and in
`build_nistcurves_p256.sh`. Everything else in §1-§8, §10 and §11 does
survive and must keep resolving against the current SPEC; anchoring those to
v0.17.1 would freeze live citations.

### Two §8.2 items checked in the same pass

**The `LIB_SHARED_REU_MUL_BANK < 31` tightening is a non-event here, and
the reason is stronger than "our banks are small".** We hold **no copy of
the §8.2 placement snippet at all** — `grep -rn 'LIB_SHARED_REU_MUL' src/
tools/ cfg/ Makefile` finds only a comment in `src/lib_contract_asserts.s`
recording that we import none of the three consumer-input equates; we own
our REU layout in `src/crypto/shared/reu_layout.inc` and pass no bank
override to either sibling. So there is nothing to tighten. Measured at the
v0.11.2 pin from `build/labels.txt`, both profiles: default
`LIB_NISTCURVES_SHARED_REU_MUL_BANK = 0`, `_OFFSET = 0`, `_BANKS_USED =
$03`; comb `LIB_NISTCURVES_REU_BANK_MUL = 0`, `REU_BANK_COMB = 2`,
`REU_BANKS_USED = $04`. Both bounds accept every one of those identically.
Residual, worth knowing: our own live assert `(LIB_NISTCURVES_REU_BANKS_USED
& $C0) = 0` (banks 6–7 reserved for P-384) reads the same 32-bit mask and
would therefore pass falsely against a bank ≥ 32 in exactly the way the old
`< $FE` bound did. No configuration in this tree can reach one, because we
pass no bank override — but if we ever start passing one, that assert needs
a companion bound on the bank number itself.

**`reu_mul_tables_init` as the canonical init entry: conformant, and the
premise behind the question is stale.** The wrapper no longer drops
`reu_mul_init.o`, or any other member: `build_nistcurves_p256.sh` ends with
`cp "$UPSTREAM_ARCHIVE" "$ARCHIVE"` and the comment "steps 4 and 5 retired:
no member drops, no glue TU, no re-archive". The deferral is requested
through `CONTRACT_DEFINES` (`-D SHARED_SQTAB_INIT -D SHARED_REU_MUL_INIT -D
SHARED_REU_MUL_FETCH -D SHARED_CT_MUL_8X8 -D LIB_NO_BARE_EXPORTS=1 …`), the
manifest attests it (`LIB_NISTCURVES_SHARED_PRIMITIVES = 0`), and no ar65
surgery happens — which is what §6.1 wants. Under the restated clause we
are conformant on the load-bearing half of import-never-stub: no second
canonical definition exists, and `reu_mul_tables_init` appears nowhere in
`build/labels.txt`. The mechanism is simpler than "an import dropped as
unreferenced" (the first version of this entry said that, and there is no
import to drop): `libs/nistcurves/src/reu_mul_init.s:52` wraps the entire
file body — imports, `.export reu_mul_init`, `.export reu_mul_tables_init`
and the alias at line 76 — in `.ifndef SHARED_REU_MUL_INIT`, so a deferred
build emits an object that exports nothing and imports nothing.
`reu_fetch_mul_row` is referenced and imported on the REU profile, and
`src/boot.s` exports it there. **The parenthetical this paragraph used to
carry — "except under `USE_NISTCURVES_ONCHIP`, where the rebuilt
`mul_8x8_onchip.o` exports it and ours yields" — is FALSE, and it is the
same sentence as the comment at `src/boot.s:50`.** It cost four agents most
of a day on 2026-09-06. See the od65 table below; `src/crypto/fe25519.s:69`
has had the true mechanism in it the whole time, naming the two symbols the
onchip member actually exports.

**The full symbol picture at the v0.11.2 pin**, measured with `od65
--dump-exports` / `--dump-imports` over every member of each archive
(extracted with `ar65 x` from `build/lib/*.a`, not read out of
`libs/nistcurves/build/`) and every object under `build/`:

| build | exports `reu_fetch_mul_row` | imports it |
| --- | --- | --- |
| REU profile (plain `make`) | `build/boot.o` | `build/crypto/fe25519.o`, and nothing else |
| onchip / comb | nobody | nobody |

`mul_8x8_onchip.o` exports exactly `og_src_ld` and `og_common` — two
symbols, neither of them the fetch. So on onchip/comb the routine is not
provided by anyone *and is still there*: only the `.export` is gated in
`src/boot.s`, the body is assembled on every profile and sits at a local
label, and `src/boot.s` runs `reu_mul_init` under both profiles, so the REU
rows are populated and a hand-made call to it **works**. It is simply dead:
`fe_mul` takes `fe_gen_mul_row` under `USE_NISTCURVES_ONCHIP`. That is why
`tools/test_reu_row_abi.py` gates on `build/flags.stamp` and not on the
label — a green there would certify a calling convention on dead code and
read as coverage.

Two follow-ons this leaves open, neither acted on here:

  - `src/boot.s:50` still carries the false sentence, and the
    `.ifndef USE_NISTCURVES_ONCHIP` around its `.export` is guarding
    against a duplicate that no member produces. Ungating it would not
    collide at this pin. That file belongs to the §8.2 conformance change;
    fix both there.
  - `build/labels.txt` is what produced the wrong claim, twice. It is
    emitted with `-Ln` plus `--debug-info` and therefore lists
    **non-exported local labels**, so a symbol's presence in it says
    nothing about who provides it, or whether anything calls it. It cannot
    answer "is this routine live in this build?"; only `od65` can.

**The cleanest available demonstration that the `SHARED_*` deferral does
what it claims**: under our `CONTRACT_DEFINES`, `mul_8x8.o` in
`nistcurves-p256.a` is an *empty object* — 0 imports, 0 exports, 0 bytes in
every one of its 7 segments:

    $ od65 --dump-imports libs/nistcurves/build/mul_8x8.o
      Imports:   Count:  0
    $ od65 --dump-exports libs/nistcurves/build/mul_8x8.o
      Exports:   Count:  0

Same shape as `reu_mul_init.o` above, and for the same reason: upstream
wraps the body in `.ifdef SHARED_REU_MUL_FETCH`
(`libs/nistcurves/src/mul_8x8.s:318-321` at v0.11.2, a single condition with
no profile term), and the wrapper passes that flag on all three profiles.
The consequence worth carrying forward is that **the §8.2 fetch rendezvous
is not live on any profile we build**: the only importer anywhere is our own
`fe25519.o`. The obligation is real and ours to honour — nothing else
guards it, which is why `test_reu_row_abi.py` exists — but it is today
exercised by one in-tree caller, on a profile that ships in none of the
three products.

The one gap is cosmetic-until-it-isn't: as the §8.2 provider we export
`reu_mul_init`, not the canonical `reu_mul_tables_init`. Nothing references
the canonical name today, so nothing fails. If a future library variant ever
does reference it — x25519 does exactly this under `SQR_DMA_K > 0`, invoking
a private adjacent-cache init *after* `reu_mul_tables_init` returns — our
link fails **loudly** with an unresolved external, not silently. The fix if
that day comes is two lines in `src/boot.s` (a `reu_mul_tables_init:` label
at the existing entry plus its `.export`), costs zero PRG bytes, and is
deliberately not done pre-emptively: an unused export is a claim we would
then have to keep true.

## The CIA timers do not scale with turbo, and the RR-Net path runs at 48 MHz (2026-09-06)

Two hardware experiments on the U64E, both prompted by the same doubt: the
physical RR-Net rig (`tests/rig_ip65_rrnet_hw.py`) had run only at stock
1 MHz, and one of the two stated reasons for that was a suspicion about
ip65's DHCP budget rather than a measurement.

### The question

`ip65/drivers/c64timer.s` `timer_init` programs CIA2 timer A to 1000
cycles, continuous, and cascades it into timer B; `timer_read` returns
timer B. **CIA timers count phi2 cycles**, so a "tick" is a millisecond
only if phi2 is 1 MHz. `ip65/ip65/dhcp.s` budgets
`MAX_DHCP_MESSAGES_SENT = 12` retries with growing backoff, about 15
seconds. If the CIAs scale with a 48 MHz CPU, that budget collapses ~48x
to ~0.3 s and the DHCP server never gets to answer — which is exactly why
`tests/rig_vice_https_macos.py` runs DHCP at 1x, warp decoupling emulated
from wall time the same way.

**CLAUDE.md's CIA1 TOD result does not settle it and was deliberately not
used.** TOD is a different clock domain, fed from mains rather than phi2;
that it measured 0.996 of wall rate under turbo transfers nothing to
timers A and B.

### Experiment 1 — the timer rate

`tools/probe_cia_timer_rate.py`. A 271-byte standalone program at $CA00
does ip65's `timer_init` verbatim, then loops reading timer B.

Unwrapping, which is the part that could have gone quietly wrong: timer B
is a 16-bit down counter that ip65 inverts, so the inverted value wraps
every 65536 ticks — 65.5 s at 1 kHz but only 1.37 s at 48 kHz, so a host
reading raw values across a 15 s interval would alias at exactly the rate
under test, and alias *towards* the answer "1000/s". The probe therefore
never exports a raw value: the C64 accumulates the modular 16-bit
difference between consecutive samples into a 32-bit counter, at a loop
period of microseconds against a 1.37 s worst case. Torn host reads are
excluded by a request/publish handshake (host writes REQ; the loop copies
the counters into a block nothing else writes, clears REQ, bumps SERVED),
and the timestamp is the midpoint of the REQ write, whose span was
0.02-0.16 s against 15 s intervals.

Result, n=6 intervals per clock, three independent program starts each:

    clock    ticks/wall-second (mean)   individual intervals
    1 MHz    1023.2                     1022.3 1022.6 1022.4 1024.1 1025.1 1022.7
    48 MHz   1022.9                     1022.7 1022.7 1022.0 1023.4 1024.9 1022.0
    ratio    1.000

**The timers are realtime.** Two things make that more than a ratio:

  * The absolute value is right for a reason that would not have survived
    a broken method. NTSC phi2 is 1,022,727 Hz and timer A is 1000 cycles,
    so the prediction is 1022.7 ticks/s; both clocks land inside 0.05% of
    it. A phi2-scaled timer would have read ~49,000/s, and a timer running
    off some unrelated oscillator would not have landed on the NTSC
    dot-clock derivative.
  * **The negative control.** The same probe's loop-iteration counter DID
    scale: 6,266/s at 1 MHz against 152,396/s at 48 MHz, a factor of
    **24.3**. Without this the headline is ambiguous — a CPU that never
    left 1 MHz produces exactly the same flat tick rate, and "the timers
    are realtime" and "the turbo write silently did nothing" are the same
    measurement. The 6510 was demonstrably at turbo while the timer it was
    reading was not. (24.3x rather than 48x because the loop's three CIA
    register reads are stretched to bus speed — which is itself the
    mechanism: the CIAs are on the 1 MHz bus.)

CIA1 TOD was published as a control and read 0.996-1.004 of wall at both
clocks, consistent with the existing figure. Both clocks realtime, in one
run, from one program.

**So the 1 MHz DHCP assist is not needed on this device for timer
reasons — on hardware.** It is still needed in VICE, and for a different
mechanism: `tests/rig_vice_https_macos.py` runs DHCP at 1x because *warp*
accelerates the whole emulated machine, CIAs included, so ip65's budget
burns in a second or two of wall clock while dnsmasq answers on wall
clock. Hardware turbo leaves the CIAs on the 1 MHz bus; warp does not.
The guard against someone reading this entry and deleting that assist is
in the VICE rig's own docstring, where they would go to do it. That is the whole of what this measures; it says nothing about
CS8900a register timing, which was the other and better reason the rig
defaulted to stock speed.

### Experiment 2 — the same end-to-end fetch at 48 MHz

`TURBO_MHZ=48 tests/rig_ip65_rrnet_hw.py`, same topology, same cable, same
listener, same PRG (sha256 `9d33683a…`, byte-identical to an independent
build of the same command line).

**43.1 s from 'G' to CONNECTION CLOSED, against 1,979 s at 1 MHz — 46x.**

    +1.2s  TCP CONNECTED   +7.7s  CH   +14.1s  RX   +15.2s  PROC
    +43.1s CONNECTION CLOSED

DHCP completed on the **automatic** attempt with zero explicit retries,
and the C64 held the pinned 10.0.66.200 read out of its own
`net_local_ip`. That is experiment 1 confirmed on the live path: a
compressed budget would have failed here first and loudest.

The thing this run existed to risk did not happen: **the CS8900a behaved
at 48 MHz.** HTTP 200 and the exact 24-byte body out of the C64's own
buffer, `net_last_error` $00, ClientHello with SNI on the wire,
application data both ways (2 records from the C64, 8 from the host), body
never in cleartext with the control needle found twice, 20 frames sourced
from `00:0e:3a:64:64:64` and no third MAC. Capture 14,344 -> 23,417 bytes
across the window.

### The one red check, which is the rig and not the client

24/25 passed. `check_tls_connected` failed with `tls_state_max` = 5
(CERT_VERIFY). It is a **sampling** oracle: `src/tls13.s:303-304` sets
tls_state = CONNECTED right after the traffic-key derivation and seq
reset, and `tls_close` (`src/tls13.s:379`, storing IDLE at `:382-383`)
writes it back to IDLE, which
is why the rig polls rather than reading it afterwards. At 1 MHz that
window is minutes wide; at 48 MHz the client Finished, the GET, the
response and the close all fitted inside one 1 s poll. `tls_last_state` is
no fallback — tls13.s writes it only on the ERROR path, so a clean run
leaves it 0.

A note on those line numbers, because getting them right cost more than
the finding did: **five wrong line cites into `src/tls13.s` were produced
today by four different parties**, every one of them by reading a symbol
tool's position output and treating it as a 1-based file line. It is off
by one. The rule is narrower than "do not cite line numbers" — it is
*whatever produced a line number, confirm it against a 1-based read of
the file before it goes into a document*. Citing the span rather than the
instruction (`:303-304`, `:382-383`) is the cheap second defence: it is
right whichever of the load or the store the reader means, and it
survives exactly this off-by-one. Ground truth here, read from the file:
`sta tls_state` has ten sites, all in `tls13.s`, at :137, 158, 169, 207,
218, 229, 243, 304, 312 and 383.

The check was left red. Softening it to make a turbo run green is the
exact failure this repo has recorded three times (#158, #161, #176), and
the rig's own docstring is about not doing it. That the handshake
completed is inference from converging evidence — the final screen carries
FIN, CFIN, TLS HANDSHAKE OK and REQUEST SENT; the GET and the decrypted
response both require the traffic keys derived immediately before that
store; the wire shows application data both ways — and a turbo run must
report it as inference. The real fix is a high-water latch for tls_state
on the C64 side, which is a change to shipped source for test
observability and has not been made. Tracked as **issue #204**, scoped
after the release.

### What is now known, and what still is not

Known: the CIA timers are realtime under turbo on the U64E, ip65's DHCP
budget survives it, and the ip65 image completes a full TLS 1.3 handshake
and fetch over real CS8900a silicon at 48 MHz in 43.1 s.

Not known: whether any of this holds on the C64 Ultimate, whose expansion
bus timing has needed its own floor before (`uci_fence` INNER=217); what
happens at 64 MHz; and whether a slower or marginal CS8900a would survive
where this one did. One device, one cartridge, one clock, one run. The
shipped `c64-https-ip65-onchip.prg` is still a stock-C64 product and the
rig still defaults to 1 MHz for that reason.

## PQ_HYBRID P0: placing libs/mlkem (2026-10-16)

Link-only. `PQ_HYBRID=1` links c64-mlkem v0.6.0 (ABI 3) and proves where it
lives; nothing calls it. Measured sizes live in `tools/measure_margins.py` (the PQ profiles), not
here.

Findings that changed the plan:

  - **Delivery of the $E000 code (user decision 2026-10-13).** #288 removed
    the file-backed route to `$E000`, so the image LOADS at `$A000` and boot
    copies it up. The file bytes at `$A000-$BFFF` are CRYPTO_COLD_SHADOW's
    BSS fill, which exist anyway. ld65 cannot put a ro segment and the BSS
    at the same addresses of one area, so the shadow is split into a RAM
    view (`CRYPTO_COLD_SHADOW`, `file=""`, all the BSS, same names and
    addresses) and a file view (`COLD_FILE`, `file=%O`, the zero fill; holds
    the image's load address). Unset, the PRG is byte-identical. The copy
    (`mlkem_boot_init`, 30 pages, whole-page so no length symbol is needed; a
    one-byte tail marker, the last byte of the load image, is checked first, so
    a LOAD cut short is refused with a red border and `pq_mlkem_call`
    returning A=$FF/C=1, not half-copied)
    runs right after `sei` in boot.s, before the zeroing that would erase its
    source; an assembler assert pins that order. 'Q' leaves `$E000` and the
    RAM vectors alone (not secret). Re-entry: the copy runs only if the PRG
    data flag is clear AND the tail marker is at the load address (the stage
    is zero after the first boot, and after 'Q' the marker address holds live
    sqtab bytes, so `test_mlkem_placement.py` checks the marker value never
    equals the table byte there). Known limit: a "resident" marker at `$E000`
    cannot tell which build left the image.
    The NMI vectors in `$FFFA-$FFFF` (RAM with the KERNAL out) point at one
    RTI in NET_CODE, written first on every path of `mlkem_boot_init`. IRQ/BRK
    point there too, which is only safe because every call runs under `sei`
    (an RTI does not acknowledge CIA1's level-triggered IRQ; the `sei` is
    what prevents the livelock).
  - **`mlkem_arith_init` builds 1 KB of reduction tables inside
    `LIB_MLKEM_BSS`.** That window is X25519_TABLES, which X25519 rebuilds
    per scalar mult, so every ML-KEM call group needs `mlkem_arith_init`
    first, not "once at boot" as the library header says.
  - **The library's sqtab image guard cannot pass `CRYPTO_COLD_SHADOW`**:
    the window is c64-https's own table inside that area. `mlkem_link.s`
    asserts the equivalent (the window is exactly the owner's lo+hi planes
    and the area ends at the window's end). Every other area has the
    library's one-line guard; `tools/test_mlkem_placement.py` fails on an
    area with neither.
  - **The `LIB_SHARED_SQTAB_BASE` the archive was built with is not
    checkable.** The library never exports it (by contract) and the base is
    baked into immediates; a wrapper edit to `0xB800` links clean. Same
    blind spot as `build_x25519.sh` and `build_nistcurves_p256.sh`.
  - **Dk scratch in the TCP ring.** The trust store and bundle also stage
    their files in the ring (`TS_BUF`, `TB_BUF`), outside a connection, so
    KeyGen must run after `trust_pre` and before the first server byte.
    Comb's `COLD_IMAGE` sits at `$C000` but is stashed to the REU once at
    boot and never read again (`cold_bank_init`), so it is dead by then.
  - **NMI and IRQ.** With the KERNAL out (`$01=$34`) the hardware vectors
    are RAM. `mlkem_boot_init` points all three at one RTI. That is right for
    NMI (the RESTORE key is edge-triggered, one event). For IRQ the `sei` in
    `pq_mlkem_call` is load-bearing: CIA1's IRQ is level-triggered and an RTI
    stub acknowledges nothing (I/O in or out), so an IRQ reaching it would
    re-enter at once and livelock the call. The `sei` prevents that.

## PQ_HYBRID P4: hybrid ServerHello, KeyGen in tls_connect, Decaps (2026-10-17)

`tls_connect` now offers X25519MLKEM768 and reads the answer; the key schedule
is NOT hybrid yet (P5), so an 11EC server is Decapsed and then fails at the
first encrypted record. A 001D server completes HTTPS as before.

Decisions and findings:

  - **Both shares are offered** (11EC = ek || x25519, then 001D with the same
    x25519 key), exactly the hello #312 sent to OpenSSL 3.6.5. Under
    `-groups X25519` OpenSSL answers 001D, under `-groups X25519MLKEM768` 11EC
    with a 1,120 B key_exchange (ct 1,088 || x25519 32), fragmented 512+512+154
    because we send max_fragment_length.
  - **The ServerHello is not buffered**: a byte-at-a-time machine (gather N
    bytes to a destination, then a handler arms the next state) in
    `src/crypto/pq_hybrid.s`. It costs ~930 B, three times the first estimate;
    most of it is the handlers (each keeps local error stubs because a branch
    reaches 127 B). `tls_parse_server_hello` (~280 B of LOADER) is assembled out
    under PQ_HYBRID, which is where the LOADER bytes came from. The PQ code
    rides two optional segments, `PQ_CODE` (machine) and `PQ_GLUE` (KeyGen,
    Decaps, scrubs): LOADER/NET_CODE on `cfg/c64-https-uci.cfg`, CRYPTO_HOT on
    the two comb cfgs, because comb-store-pq has 55 B of CRYPTO_OVERLAY and
    243 B of NET_CODE. Margins: `tools/measure_margins.py`.
  - **Stricter than the single-record parser, on purpose**: an EMPTY session id
    echo (what we send), the extension block must fill the message exactly,
    supported_versions and key_share exactly once each, group 11EC only if it
    was offered, and EVERY other extension refused (`SH_ERR_EXT $0D`; RFC 8446
    4.2: we requested only those two). legacy_version is ignored (RFC 8446
    4.2.1). `tls_sh_err` codes `$01-$0E` (`src/constants.inc`); `$01` (HRR)
    keeps its meaning. Hardware: OpenSSL 3.6.5 sends nothing else in either SH.
  - **Handshake order (#152)**: `TLS_HS_SEQ_CHECK` is not reused. It derives the
    one legal type from `tls_state` for the post-ServerHello dispatchers; the
    machine's header state checks type 2 and its length bound plus DONE refuse
    a second message, which is the same rule for the first message.
  - **cert_buf is the home of the ek AND the ct.** The ek is dead once the CH is
    sent, the ct once Decaps returns, and Decaps runs before anything can write
    cert_buf (Certificate comes later; the comb cold bank refuses to run while
    `tls_state` is not IDLE/ERROR). The 64 B seed and the 32 B secret are in
    NET_BSS_TAIL, below `$4200`: not cert_buf, not `tls_rec_buf`
    (X25519_SCRATCH), not the `$B100` ML-KEM window, not `$D000`, not the ring.
  - **Order in `tls_recv_server_hello`**: per-record fold into the transcript
    right after the record's bytes were parsed (so the fold precedes X25519
    scratch reuse of `tls_rec_buf`), then the drain, then `pq_sh_decaps`, then
    the X25519 mult (its `_fresh` entries rebuild the tables ML-KEM overwrote).
    The failed-poll budget is ONE for the whole SH (like `tls_recv_encrypted`);
    a fresh budget per record let 1-byte records stall ~1,500 x 65,536 polls.
  - **Secrets**: the dk (2,400 B in the ring) is zeroed straight after KeyGen
    even when KeyGen was refused; the seed is zeroed after Decaps and by
    `tls_connect`'s error exit; `tls_mlkem_ss` is KEPT on error (like
    `tls_shared_secret`; the hardware oracle reads it) and is scrubbed by 'Q'
    (one 96 B span) or the next connection's prep.
  - **Residue**: `pq_mlkem_scrub` (next to `pq_mlkem_call`, same sei / `$01=$34`
    discipline) zeroes the polynomial area (`$D000-$DFFF`: s_hat after KeyGen,
    y/e1/e2 after Decaps) and the whole rest-BSS window (`$B100-$BBFF`: m', K',
    r', the Keccak state; X25519_TABLES shares it and x25519_*_fresh rebuilds
    it, while mul_dma is per-row scratch regenerated before each row reads it,
    so stale entries are never read) after KeyGen and after Decaps, on every outcome. ~7,000 stores,
    ~80K cycles. Without it zeroing the seed bought nothing: the same secret
    lived on in kem_hb until 'Q'.
  - **A hybrid SH sent as ONE record** (a server that ignores
    max_fragment_length; `tls_rec_buf` is 548 B) used to be resynced through
    byte by byte and time out after ~43 min. A malformed or oversize header
    while waiting for the SH is now fatal (`tls_rec_frame_fail`, PQ only) and
    `tls_recv_server_hello` fails at once with `SH_ERR_RECORD $0E`. It still
    cannot READ such a hello. A ChangeCipherSpec record between SH fragments
    is skipped by the record layer, as before.

Oracle (hardware, P4; superseded by the P5 section below): the C64 cannot read the first encrypted record yet, so
`tools/pq_keylog_check.py` runs the RFC 8446 schedule offline on the C64's
`tls_mlkem_ss || tls_shared_secret` and `tls_transcript` (read with the CPU
parked and all RAM banked in: `PQ_DUMP=<dir>` in `rig_https_local.py`) and
compares with `s_server -keylogfile`. A match proves Decaps agreed with the
server's Encaps and that both sides hashed the same CH || SH. A run that did
not reach Decaps is INCONCLUSIVE (exit 78), never a verdict.

## PQ_HYBRID P5: hybrid key schedule, first X25519MLKEM768 handshake (2026-10-17)

`tls_derive_handshake_keys` (src/tls_keyschedule.s, `.ifdef PQ_HYBRID`) now takes
the handshake-secret IKM from the group the ServerHello chose: `tls_kex_group`
= `$EC` gives HKDF-Extract(salt = derived, IKM = `tls_mlkem_ss || tls_shared_secret`)
(draft-ietf-tls-ecdhe-mlkem: ML-KEM first, then X25519, 64 B), `$1D` (or 0, a test
that calls the routine bare) the unchanged 32 B x25519 secret. Everything after
the extract is the existing schedule; the transcript is the same SHA-256.

Decisions and findings:

  - **A small concat, not a contiguous span.** `tls_mlkem_ss` sits in
    NET_BSS_TAIL (below `$4200`) and `tls_shared_secret` in data.s BSS, so the
    64 B IKM is copied into `input_buffer` (256 B scratch, dead since the
    early-secret step) and the HKDF IKM pointer/length retargeted. NET_CODE
    free drops by 61 B on the onchip profiles (166 -> 105) and 63 B on the comb
    profiles (335 -> 272, 197 -> 134): about 63 B of TLS_CODE, and on onchip
    2 B come back from `pq_sh_decaps` (on comb its PQ_GLUE sits in CRYPTO_HOT,
    +2 there). `tools/measure_margins.py`. `hkdf_extract`
    copies the IKM into `hmac_data_buf` (97 B) and HMACs it as the message, so 64
    is within its limit; nothing there treats it as a key.
  - **Zeroed at the extract, not at 'Q'.** Right after `hkdf_extract` the two
    32 B secrets, the 64 B concatenation (`input_buffer`) and `hkdf_extract`'s
    copy (`hmac_data_buf[0:64]`) are zeroed, for BOTH groups. Later HKDF calls
    reuse `hmac_data_buf` for public info strings, so the copy is checked by
    content (no 8-byte window of the IKM survives), and the span matters: with the
    `hmac_data_buf` zeroing removed (mutant K11) IKM bytes around offset 55-63
    were still there after the schedule ran. Not zeroed (unchanged, same on classic builds):
    `tls_ecdhe_privkey` (until 'Q'), and SHA-256's internal block/schedule
    buffers (not inspected; the following HMACs of the same routine rewrite them). Only PQ builds pay for the zeroing; the seven
    knob-off PRGs are byte-identical.
  - **The oracle changed with it.** With the secrets gone, `pq_keylog_check.py
    --state` compares what stays: `tls_c_hs_secret` / `tls_s_hs_secret` are reused
    for the APPLICATION traffic secrets after `tls_derive_traffic_keys`, which are
    a pure function of the hybrid handshake secret and the transcript through the
    server Finished, and `s_server -keylogfile` logs them as `CLIENT_TRAFFIC_SECRET_0`
    / `SERVER_TRAFFIC_SECRET_0`. Gate: `tls_reached_connected == 7` (#204; a run
    that connected and then called `tls_close` reads `tls_state = 0`), `tls_kex_group
    == $EC`, `tls_sh_err == 0`, both secrets non-zero; a non-zero seed/ss/shared
    secret in a connected run is a RESIDUE failure, not a pass. The P4 offline mode
    (explicit secrets as arguments) is unchanged.
  - **pq_sh_decaps** lost its redundant outer `php`/`plp` (`pq_mlkem_scrub` saves
    and restores P itself); 2 B back in PQ_GLUE.
  - **Which-group evidence on hardware:** `openssl_listener.py --trace` prints the
    ServerHello key_share group (`X25519MLKEM768 (4588)` = 0x11EC); `--groups
    default` runs `s_server` without `-groups`, and OpenSSL 3.6.5 then picks
    X25519MLKEM768 for our hello (it prefers it).
  - **Trap: `HTTPS_SNI=` on a live run.** A PQ image built with `HTTPS_SNI=www.foo.invalid`
    (for the local self-signed listener) fails a LIVE host with `df_last_err = $05`
    (DF_ERR_CERT_FMT: the SAN check runs against the baked name). It looked like a
    hybrid defect for one run; the same image without the override passes. Build
    live images without `HTTPS_SNI`.
  - **Real servers.** browserleaks.com and en.wikipedia.org negotiate 11EC (they
    complete `openssl s_client -groups X25519MLKEM768 -maxfraglen 512`); github.com
    and lwn.net answer `handshake_failure` to a hybrid-only hello (they would pick
    001D for our dual hello).

Hardware record (U64E 10.43.23.81, 48 MHz, DeviceLock, OpenSSL 3.6.5 `s_server`;
all runs full HTTPS PASS, tls_kex_group $EC unless noted):

  - onchip, `make BACKEND=uci USE_NISTCURVES_ONCHIP=1 PQ_HYBRID=1
    HTTPS_SNI=www.foo.invalid`, sha256
    `ab85014cdc8bb074fc9cb99180c90dc8a74ac4d8ed9f68cfda32e7d311cf5e0f`:
    rig wall-clock 108 s (`-groups X25519MLKEM768`), 107 s (`-groups X25519`,
    $1D), 109 s (default groups, OpenSSL picks 11EC).
  - comb (REU 16 MB, `C64_INIT_WAIT=90`), `make BACKEND=uci
    USE_NISTCURVES_ONCHIP_COMB=1 PQ_HYBRID=1 HTTPS_SNI=www.foo.invalid`, sha256
    `265c4c583c2b5a2430daf3a7ee2a3e546d99a8b7c1c4173476e8455097cfa042`: 165 s /
    164 s ($1D) / 166 s. (A `PHASE_TIMING=1` pair of 43.7 s hybrid vs 42.0 s
    X25519-only on this one image was NOT the cost of PQ: both runs pay KeyGen,
    since only the server's choice differed. Superseded by the next entry.)
  - cost of PQ_HYBRID (v0.6.0 release review): classic image (same arguments, no
    `PQ_HYBRID`) vs hybrid image, release arguments plus `HTTPS_SNI`, local
    OpenSSL listener (hybrid group for the PQ image), SYS trigger to client
    Finished, `PHASE_POLL=0.5`, n=3 each: onchip 52.4/52.1/52.6 s vs
    55.2/54.8/54.6 s (+2.5 s), comb 41.0/41.3/40.6 s vs 43.9/43.1/43.4 s
    (+2.5 s). The classic runs ended in a rig traceback after the fetch
    (`rig_https_local.py`'s `PQ_DUMP` reads PQ-only labels); the CFIN marker and
    the sentinel were already reached.
  - live (`tools/uci/rig_https_live.py`), comb image WITHOUT `HTTPS_SNI`, `make
    BACKEND=uci USE_NISTCURVES_ONCHIP_COMB=1 PQ_HYBRID=1`, sha256
    `b8677dd79968fb57e475baaa0995c8979d670b159ae753b207a947d5e8be8d61`:
    browserleaks.com HTTP 200 (Finished at 44.1 s; the non-PQ comb image
    `ad85797b...` 42.3 s), en.wikipedia.org HTTP 301 at `/` (39.8 s). Onchip was
    not run against live servers.

## PQ_HYBRID release images on the C64 Ultimate at 64 MHz (2026-12-05)

The first C64 Ultimate run of the v0.6.0/v0.6.1 UCI images (the v0.6.0 release
notes record the C64U as not validated). The C64 Ultimate (Ethernet) was on a
**development firmware build, not a release**, so none of the times below is
a stock C64U baseline. Turbo Manual / CPU Speed 64 read back after prep on
every run; there is no independent clock measurement (comb GOT2→CFIN ≈ 12.0 s
fits 64 MHz, not 48). Live and local-listener images were hash-checked before
every run: uci-onchip `3b4dd718…` and uci-comb `41202de9…` (the release bytes);
the local-listener runs used the same arguments plus
`HTTPS_SNI=www.foo.invalid` (onchip `46398f0b…`, comb `fdb7386e…`). Device
config was restored and read back afterwards. The verdicts and figures below
were re-checked against the rig logs by an independent reviewer.

  - **Live, `rig_https_banner.py`, release images, `REQUIRE_KEX=EC`, n=3 each.**
    en.wikipedia.org `/wiki/Commodore_64`: body complete (772,127 B ==
    Content-Length, HTTP 200) on all 6 runs, but **exit 1 on all 6**: the server
    chose X25519 (`$1D`) for our dual (11EC + 001D) hello, where the same bytes
    got 11EC on 2026-10-18 (release-notes-v0.6.0.md). That shows Wikipedia now prefers X25519 for this
    hello, not that it has dropped 11EC.
    browserleaks.com `/`: exit 0 on all 6, `$EC`, terminal chunk after 12,700 B.
  - **Live wall time, 'G' to body complete.** The rig polls every ~2.03 s on a
    grid fixed after 'G', so each figure is an upper bound good to about −2.1 s,
    and identical values across runs mean "within one tick". Wikipedia onchip
    ≤134.4 s, comb ≤126.2 s; browserleaks onchip ≤41.0 s, comb ≤32.8 s. Comb's
    boot (menu wait to the `Q=QUIT` menu, ~32 s) comes before 'G' and is not
    included.
  - **Local OpenSSL 3.5.9 `s_server`, `rig_https_local.py`, `PHASE_TIMING=1`,
    `PHASE_POLL=0.5`, SYS trigger to client Finished, n=3 each:** onchip 36.7 s
    median with `-groups X25519MLKEM768`, comb 28.8 s. `pq_keylog_check.py
    --state` MATCH on all 6 hybrid runs (gated on `tls_reached_connected`), and
    the keylog's traffic secrets equal the C64's on all 12 runs.
  - **Not a PQ cost.** The X25519 arm (onchip 36.6 s, comb 27.8 s) ran the SAME
    PQ image, which still runs KeyGen and sends the 11EC share; that is the trap
    already recorded in the P5 section above. On a 0.5 s deterministic poll grid
    the onchip CFIN delta is at most ~0.6 s, while `mlkem_decaps_seed` alone is
    50,794,288 cycles, ≥0.79 s at 64 MHz (more with the display on), so the onchip
    X25519 arm was slower after GOT2 for a reason not identified. Before GOT2 the
    delta was 1.0 s in both profiles on all 12 runs (±0.5 s). Measure the cost as
    the v0.6.0 review did (classic image vs hybrid image), with the arms
    interleaved: done in the next section (~1.6 s).
  - **Not comparable** with the C64U 64 MHz rows in CLAUDE.md (33.7 s / 31.0 s):
    different firmware, listener, X25519 implementation (#245), nistcurves pin
    and read fence (#299). The 6510 debug stream was on (the rig default;
    unknown for those rows).
  - **Trust store, first use, live:** `rig_trust_policy.py RIG_MODE=live` passed
    4/4 on a comb image built with the release comb arguments plus
    `TRUST_STORE_DIR=/USB1/c64https-test HTTPS_HOST=browserleaks.com
    HTTPS_PATH=/` (sha256 `29e9a50a…`, not hash-gated before the run). The rig
    does not read `tls_kex_group`, so it is not evidence of a first-use record
    on an 11EC fetch. The onchip release image did record browserleaks.com's
    key on an `$EC` fetch, into a store that already held another host.
  - **`/USB1` works on this device now.** The v0.6.0 release notes' caveat
    (C64U had no `/USB1`, hence `TRUST FAIL 02`) did not recur: the onchip
    release image recorded keys in `/USB1`, the comb release image fetched
    against them with no trust failure, and the trust rig wrote and removed
    `/USB1/c64https-test`.
  - **Rule:** release images keep their trust store in `/USB1`, so live runs
    with them write `TRUST.A`/`TRUST.B` there; delete them afterwards on a
    shared device.

### PQ_HYBRID cost on the C64 Ultimate at 64 MHz (2026-12-05/06)

**The X25519MLKEM768 hybrid costs ~1.6 s per handshake** on the C64 Ultimate at
a nominal 64 MHz, on both UCI profiles.

Device:
  - It ran a development firmware build, so this is not a stock baseline.
  - `/v1/info` read the same before, during and after the runs; it has no
    field for the ESP32 module.
  - The developer running that build reports no module reflash after the
    morning of 12-05, and no firmware load while other users held the device
    between runs.
  - The C64's socket interface was not recorded, and WiFi was enabled on every
    run where it was read (23/30).

The figures were re-derived from the rig logs by an independent reviewer.

Images, all built at 7728083 and hash-checked before every run:
  - **Build arguments:** the release arguments (`tools/package/_common.sh`,
    i.e. `BACKEND=uci` + `USE_NISTCURVES_ONCHIP=1` or `_COMB=1` +
    `TRUST_STORE=1 PQ_HYBRID=1`) with `HTTPS_SNI=www.foo.invalid` and
    `TRUST_RELEASE=1`.
  - **PQ images:** onchip `46398f0b…`, comb `fdb7386e…`.
  - **Classic images:** the same arguments without `PQ_HYBRID=1` (so they keep
    `TRUST_STORE=1`): onchip `058971c7…`, comb `7b02c087…`.

Rig: `rig_https_local.py` via `C64_PRG`/`C64_LABELS`, local OpenSSL 3.5.9
`s_server`, with these settings:
  - `TURBO_MHZ=64`, `PHASE_TIMING=1`, `PHASE_POLL=0.1`;
  - the debug stream on (the rig default) in every arm;
  - REU disabled for onchip, 16 MB for comb;
  - `C64_INIT_WAIT` 22 s onchip, 60 s comb. 60 s is enough: comb CH equals
    onchip CH.

Arms, interleaved A, B, C per round, n=5 per arm and profile:
  - **A:** classic image vs `-groups X25519`
  - **B:** PQ image vs `-groups X25519`. Pays KeyGen and the bigger ClientHello,
    but no Decaps.
  - **C:** PQ image vs `-groups X25519MLKEM768`

30/30 passed, and `pq_keylog_check.py --state` matched on all 10 C runs. Every
arm was confirmed on the wire:
  - the ClientHello was 137 B in A and 1,359 B in B and C;
  - the server picked x25519 in A and B and X25519MLKEM768 in C, with no HRR;
  - `tls_kex_group` was `$1D` in B and `$EC` in C.

Medians, in seconds from the SYS trigger. Each reading is 0 to 1 poll period
late:

| profile | arm | CH | HK1 | GOT2 | CFIN |
|---|---|---|---|---|---|
| onchip | A classic | 7.3 | 14.6 | 14.9 | 35.6 (35.0-36.2) |
| onchip | B PQ image, X25519 server | 8.0 | 15.3 | 15.6 | 36.0 (35.7-36.4) |
| onchip | C hybrid | 8.0 | 16.2 | 16.6 | 37.0 (36.5-37.5) |
| comb | A classic | 7.3 | 14.6 | 14.8 | 26.8 (26.5-27.1) |
| comb | B PQ image, X25519 server | 8.1 | 15.3 | 15.5 | 27.5 (27.3-27.9) |
| comb | C hybrid | 8.0 | 16.2 | 16.4 | 28.2 (28.0-28.8) |

  - **The figure is HK1.** HK1 is printed after ServerHello handling (Decaps
    and the X25519 shared secret) and before key derivation (`src/tls13.s`).
    Its spread is ≤0.1 s per arm.
    - Paired per-round C−A (mean ± sample sd, n=5): 1.66 ± 0.09 s onchip,
      1.62 ± 0.04 s comb. GOT2 agrees.
    - CFIN adds noise, not information: paired C−A there is 1.46 ± 0.65 s
      onchip and 1.48 ± 0.45 s comb, consistent with 1.6.
    - The profiles run the same code (relocated) before HK1, so their
      agreement is a replication, not a second finding.
  - **B−A ≈ +0.7 s**, already visible at CH (+0.7 onchip, +0.8 comb).
    - KeyGen accounts for ~0.36 s of it: c64-mlkem v0.6.0's 21.8M cycles,
      counted with the display blanked, plus the ~6.5% badline tax (the
      U64E/VICE figure), since it runs unblanked here.
    - The remaining ~0.35 s is resolved and unexplained. It stays ~0.3 s
      even at the lowest effective clock (badlines included) that C−B allows
      (~54 MHz).
    - Candidates, none measured:
      - the 1,222 B bigger ClientHello through UCI. `net_tcp_send` fences
        every byte (~85 µs), ≈0.1 s by estimate from source, and adds
        SOCKET_WRITE round trips. The transcript SHA-256 also folds the extra
        bytes.
      - the KeyGen wrappers: DRBG seed, `mlkem_arith_init`, and the dk and
        poly scrubs.
  - **C−B ≈ +0.9 s**: Decaps plus the 1,088 B bigger ServerHello, which
    arrives in 3 records against 1. Decaps is `mlkem_decaps_seed`, 50.8M
    cycles (≈0.79 s blanked, ≈0.84 s unblanked), which fits within resolution.
    The same-work control, paired C−B at CH, is 0.0 s (median) on both
    profiles.
  - **The section above's "PQ image vs X25519 server slower after GOT2"
    (+0.7 to 0.9 s) was not seen.** Onchip GOT2→CFIN, paired B−C, is
    −0.02 ± 0.19 s (sd, n=5), which excludes an effect of that size under these
    settings. Whether the earlier effect was real is not known: it was measured
    with `PHASE_POLL=0.5`, n=3, possibly on a different device image.
  - **Poll bias.** Each REST readmem halts the 6510 (GideonZ/1541ultimate#1120,
    measured on a U64 Elite only), so the bias should scale with run length.
    That inflates absolute times, but at the same poll in every arm it should
    move the deltas by only a few hundredths. A direct check (n=2 at
    `PHASE_POLL` 0.5 vs 0.1) did not resolve its size. The debug trace cannot
    replace the poll: it is filtered and rolling, and carries no timestamps.
  - **Not directly comparable with the U64E's +2.5 s** (the v0.6.0 release
    review in the P5 section): that was 48 MHz, unpaired CFIN means, n=3,
    `PHASE_POLL=0.5`, on another device. Scaled to 64 MHz it is ~1.9 s if all
    of it were CPU work, but CFIN deltas carry an sd of 0.45-0.65 s here, so
    1.9 vs 1.6 is not resolved.

## The audit fix round and v0.7.1 preparation (2026-12-25)

PRs #340-#351 merged after v0.7.0. #340, #343-#345, #347, #348, #350 and #351
change the product and #349 changes the build;
most came out of a code and test audit. Each PR carries its own red/green and
mutant evidence; this is the summary under the section names `CLAUDE.md` uses.

### Build

- The three target strings passed unescaped through make and `sh`: a `'` could
  leave the previous target in the PRG at exit 0, `$` was expanded, and a
  `$(shell ...)` in a value was executed, in the sibling sub-makes too (#349).
  They are now read with `$(value)`, checked, unexported and filtered out of
  `MAKEOVERRIDES`. `-e` defeats that filter on 3.81, so it is refused on every
  make. That refusal was added after the second review round and has had no
  independent review.
- Comb's cold image is hashed after the link (`tools/cold_image_hash.py`). The
  boot check it replaced read each group's marker byte, which a TCP ring left by
  an earlier session can hold (#345). Cost of `cold_bank_init` as measured for
  #345 in VICE: 12.8 s at 1 MHz on the shipped comb shape.

### Networking and the trust store

- The store took a short `READ_DATA` for a torn save, and so could load the
  older slot. It now asks `FILE_INFO` first (#347).
- That left an unreadable older slot failing every fetch without saying which
  file; #350 names it and passes it over when its header proves it older. The
  rule's trust assumption is written above `ts_tolerable` in
  `src/net/uci/trust_store.s`.
- #347 and #350 were tested against models and healthy volumes. A short read
  was not reproduced on a device.

### TLS handshake

- In-place Certificate: every length is bound to what was received (#343).
- Classic ServerHello: the extension walk, which a crafted message could make
  spin, is gone; one 90-byte shape is compared at fixed offsets (#344).
- CertificateVerify: strict DER (#351).

### Zero page

`ecdsa_verify_256` stores its input pointer to `nistcurves_zp_ptr2`, two bytes
at `$3D-$3E`, so it overwrites the low byte of `tls_hs_ptr` at `$3E`. The
comment in `src/constants.inc` and the table in `CLAUDE.md` said ECDSA never
touched it. Measured in VICE on uci-onchip, uci REU, ip65-onchip and uci-comb
builds without `TRUST_STORE` or `PQ_HYBRID`: `$3E` becomes the high byte of
`ecdsa_sig_r`'s address, `$3F` is preserved. By reading, no stale value is used:
`tls_handle_cert_verify` reads the pointer only before the verify, and each
later dispatch sets it again. Nothing asserts it.

### Problems that appeared only in the combination

A trial merge of the branches found two:

- **cfg segment order.** #350 placed `TRUST_NOTICE_CODE` and
  `TRUST_RECOVER_CODE` differently in `cfg/c64-https-uci-onchip.cfg` and the
  `-cold` cfg, and #345 had tightened `tools/test_cold_bank.py` to require the
  cold cfg to equal the comb cfg plus a fixed list of edits. The link was fine;
  the test was red only with both. Fixed by moving the lines. The test is in
  neither pytest nor `run_all_tests.py`.
- **A text conflict in `tools/mutate_hs_gate_pins.py`.** #344 and #351 had each
  added a baseline-PRG-hash safeguard in the same lines. Fixed by making the two
  texts identical.

### Memory margins after the merge

`tools/measure_margins.py --build` linked all 14 profiles. The tightest shipped
figure is uci-comb (`TRUST_STORE=1 PQ_HYBRID=1`) `NET_CODE` with 22 B free;
its `CRYPTO_OVERLAY` has 33 B. Re-measure rather than quote these.

### Known issues, not fixed

- `HTTPS_BODY_TO_REU=1` with `TRUST_STORE=1 PQ_HYBRID=1` does not assemble:
  `src/boot.s(1030): Error: Range error` (the `beq viewer_enter` in
  `show_body_gated`), on onchip and comb. The policy rig's live line therefore
  no longer asks for the viewer. The new live line was only link-tested; it has
  never run on a device.
- `rig_trust_store.py` on a comb image enables the REU and does not restore the
  device's prior setting.
- `rig_https_banner.py` and `rig_trust_store.py` do not record the device's
  firmware version.
- The trust store maps a `FILE DOESN'T EXIST` answer at open to an absent slot.
  By #347's reading of the firmware source, a disk error during the directory
  walk is answered that way; not reproduced.
- `x509_extract_pubkey` reads the BIT STRING length and the 64 key bytes without
  a bound against the end of the certificate (noted in #343's review).
- The `make -e` refusal (#349) has had no independent review.

## libs/nistcurves v0.18.0: the P-384 verifier slot gets a reserved length

v0.18.0 (ABI 6, minor 18) made the onchip P-256 verifier smaller than the
P-384 verifier module (7,338 B against 8,074 B), so a slot that is exactly
segment `LIB_NISTCURVES_P256_CODE` no longer links uci-onchip. The slot is now
`max(segment, P384_SLOT_MIN)` bytes (`tools/p384_slot.py`, which also guards
the reserved tail). On uci-comb the segment (8,431 B) is still the longer one.

- A raw jump into the slot while it holds P-384 can return "valid" for a
  P-256 input at this layout: it did for all three inputs tried on each
  product. At v0.17.0 the same raw entry happened to return "invalid"
  (measured on onchip only). The latch (`p384_verifier_slot`) is the only barrier;
  `tools/test_p384_module.py` [E] pins it.
- `tools/test_p384_driver.py` had the onchip DOS read count written out for the
  longer slot; it now derives it from the P-256 record's length.

### Hardware timing at this pin, 2026-12-28

Ultimate 64 Elite, firmware 3.15a (git b0aef6add), FPGA 126, core 1.51: a
bench image, not a stock release. v0.17.0 = e4419fb (libs/nistcurves a6eba1b),
v0.18.0 = e29adbf (f430068). All images `BACKEND=uci <product> TRUST_STORE=1
PQ_HYBRID=1 P384_BUILD_DATE=20261226`. PRG sha256 prefixes, v0.17.0 / v0.18.0:

| image | extra make argument | onchip | comb |
|---|---|---|---|
| shipped | none | bfa472bc / f5cc49fb | 553744c6 / 2ab1a054 |
| SNI | `HTTPS_SNI=www.foo.invalid` | d8369cf0 / 89c167f2 | 701232af / 74451c58 |
| store | `TRUST_STORE_DIR` (test folder) | aa75d50c / 73492c67 | c6281ec1 / f4e0fb89 |

P-256 verify alone (`bench_ecdsa_u64e.py`, shipped images, vector
`pos_rfc6979_sample`, screen blanked, one sample per boot, pins alternated;
`ECDSA_POLL_S=0.1`), seconds:

| clock | product | pin | samples | mean |
|---|---|---|---|---|
| 48 | onchip | v0.17.0 | 27.589 27.604 27.596 | 27.596 |
| 48 | onchip | v0.18.0 | 11.648 11.660 11.591 | 11.633 |
| 48 | comb | v0.17.0 | 15.564 15.466 15.472 | 15.501 |
| 48 | comb | v0.18.0 | 10.898 10.833 10.889 | 10.873 |
| 16 | onchip | v0.17.0 | 81.027 82.513 81.015 | 81.518 |
| 16 | onchip | v0.18.0 | 34.076 34.069 34.076 | 34.074 |
| 16 | comb | v0.17.0 | 45.481 45.421 45.485 | 45.462 |
| 16 | comb | v0.18.0 | 31.802 31.719 31.771 | 31.764 |

All four images also accepted or rejected four further vectors (two valid, two
tampered) correctly at both clocks.

Handshake + GET at 48 MHz, local listener (`rig_https_local.py`, SNI images,
SYS to `progress=0x05`, about 0.6 s resolution; all PASS, kex $EC,
`net_last_error` $00):

| product | pin | samples | mean |
|---|---|---|---|
| onchip | v0.17.0 | 48.9 49.0 50.0 | 49.30 |
| onchip | v0.18.0 | 34.5 34.6 34.0 | 34.37 |
| comb | v0.17.0 | 39.2 38.6 38.7 | 38.83 |
| comb | v0.18.0 | 33.5 33.5 34.0 | 33.67 |

P-384 chain check at 48 MHz, en.wikipedia.org (`rig_chain_check.py first-use`,
store images, `CHAIN OK LETSENCRYPT YE1` on every sample, about 0.3 s
resolution):

| product | pin | verifier sha256 | samples | mean |
|---|---|---|---|---|
| onchip | v0.17.0 | 34d5ea88 | 97.68 97.80 | 97.74 |
| onchip | v0.18.0 | 42b993ef | 47.19 47.20 47.32 | 47.24 |
| comb | v0.17.0 | a8f42f21 | 92.54 92.55 | 92.55 |
| comb | v0.18.0 | 86b4f2ae | 42.18 42.17 41.92 | 42.09 |

One v0.18.0 onchip sample had a 4.27 s gap between screen polls; its value
agrees with the others. **One red run**, v0.17.0 comb: the first-use fetch
ended after 12.12 s with `TCP CONNECT FAILED`, so no handshake and no check;
the follow-up fetch in the same boot completed but took 120.49 s for handshake
+ GET against 39.6-39.9 s elsewhere (its 92.70 s check is not in the mean).
Neither cause was found. An extra run passed and supplies the second sample.

Live handshake + GET from the same runs, `https://en.wikipedia.org/`:
onchip 50.5-52.4 s -> 35.3-35.7 s (n=4 each); comb 39.6-39.9 s -> 34.4-35.3 s
(n=4 each, without the outlier above).

Comb boot at 48 MHz, shipped images (screen and border polled every 0.2 s):
SYS to main menu 44.18 -> 35.26 s, precompute (border $0B) 42.22 -> 33.52 s
(n=2 each).

Onchip handshake + GET at 1 MHz, v0.18.0 SNI image: 1,603.3 s (n=1, PASS).
v0.17.0 was not run at 1 MHz.

Ratios v0.17.0 / v0.18.0 (onchip, comb): verify 2.37, 1.43 at 48 MHz and 2.39,
1.43 at 16 MHz; local handshake + GET 1.43, 1.15; chain check 2.07, 2.20.
comb / onchip time at v0.18.0: verify 0.93, handshake 0.98, chain check 0.89.

Not measured: 64 MHz, C64 Ultimate, ip65, the REU profiles, any crossover
clock. github.com's chain check was run but is not in these tables.

## v0.8.0 preparation (2026-12-28)

PRs #353, #354, #356 and #357 are the changes since v0.7.1. Each carries its own
red/green and mutant evidence; this is the summary under the section names `CLAUDE.md` uses.

### Networking and the trust store

- UCI: a rejected push now writes ABORT, not DATA_ACC, which does not rewind the
  FPGA's command buffer; connect, close and send report their failures (#353).
  None of the changed error paths has run on a device.
- A slot "that does not exist" is believed only beside slot A at generation 1,
  or when neither slot is there (#354). The file format is unchanged.

### Crypto ABI

- `libs/nistcurves` v0.18.0 and the reserved P-384 slot length (#356): the
  section above has the measurements.

### Build

- comb's `TRUST_POLICY_BSS` moved to `CRYPTO_HOT`, so the longest
  `TRUST_STORE_DIR` links again (#357). e4419fb (#354) had broken it; no release
  carried the failure.
- `VERIFIERS_VERSION` 0.8.0: both verifier files' layouts changed with #356.
  The image holds its file's hashes, so a verifier file belongs to one release.
