#!/usr/bin/env bash
# =============================================================================
# tools/package/build_m3_demo.sh — the "just run it" BACKEND=uci-m3 demo.
#
# Produces dist/m3-demo/ from a clean tree:
#
#   c64-https-uci-m3-demo.prg   the M3 client, default target en.wikipedia.org
#   c64-https-uci-m3-demo.d64   that PRG alone, bootable with LOAD"*",8,1
#   README.txt                  what it is, what it needs, how to run it, and
#                               the provenance (commit, flags, sha256s)
#   SHA256SUMS                  sha256 of the PRG, the .d64 and README.txt,
#                               in `shasum -a 256 -c` form
#
# These four are the GitHub pre-release's assets; nothing else is written.
#
# Separate from `make package` on purpose. The M3 variant is SECONDARY (the
# 6510 crypto is the product), so it is not in PACKAGE_VARIANTS, and nothing
# here reads or writes that matrix or the shipped products in dist/.
#
# It refuses a working tree with any change, untracked files included: the
# README names a commit, and the PRG must be what that commit builds.
#
# make runs in a scrubbed environment (PATH, HOME, TMPDIR only), so neither
# an exported knob (HTTPS_SNI=..., VIC_BLANK=0) nor one given on the
# `make package-m3-demo` command line (it reaches here through MAKEFLAGS)
# can leak into the demo build. build/flags.stamp is then checked to hold
# the uci-m3 cfg and no -D beyond the backend's own.
#
# It proves its own output before writing the README:
#   - a second clean build reproduces the PRG byte for byte;
#   - c1541 reads the PRG back out of the .d64, byte for byte.
# Any failure exits non-zero and leaves no README, so a half-made demo never
# looks finished: an older README.txt and SHA256SUMS are removed first.
#
# It refuses while a value of a measured run (the MEASURED_* block) is
# UNSET or the figures are not that run's; M3_DEMO_MEASURE=1 builds only the
# PRG and .d64, for that run.
#
# Usage:  make package-m3-demo        [C1541=... to override the tool]
#         make package-m3-demo M3_DEMO_MEASURE=1
# =============================================================================
set -euo pipefail

PROJECT_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
cd "$PROJECT_ROOT"

# Before any check can refuse: a refused run must not leave an older run's
# README looking like this one's.
rm -f dist/m3-demo/README.txt dist/m3-demo/SHA256SUMS

C1541="${C1541:-c1541}"
OUT="dist/m3-demo"
NAME="c64-https-uci-m3-demo"
DISK_FILE="c64-https-m3"            # the 1541 file name (<= 16 chars)
DEMO_HOST="en.wikipedia.org"
DEMO_PATH="/wiki/Commodore_64"
MAKE_ARGS=(BACKEND=uci-m3 "HTTPS_HOST=$DEMO_HOST" "HTTPS_PATH=$DEMO_PATH")

# The firmware side, quoted in the README and checked nowhere here (the
# device is not involved in a build). Pull request numbers, a pull request's
# head commit and the public prerelease tag only: no other firmware hashes and
# no module version numbers. These are plain constants, not env knobs, so the
# README is a function of the commit.
#
# Change these when GideonZ/1541ultimate#997 or #1095 changes state (out of
# draft, merged, closed, replaced).
UPSTREAM_STATUS="#997 is an open draft and #1095 is open; neither is merged.
      #997 does not build without further pull requests that are not all
      merged either. No official firmware release has these commands."
PRERELEASE="https://github.com/JC-000/1541ultimate/releases/tag/tls-preview-f3df8261"

# --- The measured runs -----------------------------------------------------
# Every value under "Measured" in the README (the second run, further down
# this block, is MEASURED_U64_*). Fill them after the demo-rig
# run by editing only this block. A value left UNSET stops the packager, as
# does MEASURED_FIGURES_DATE (the day the figures below were taken) not being
# MEASURED_DATE (the day of the run on the image named here): new provenance
# cannot carry old figures. M3_DEMO_MEASURE=1 builds the PRG and .d64 alone,
# which is what the run needs.
MEASURED_DEVICE="C64 Ultimate"
MEASURED_CLOCK="48 MHz"
MEASURED_FAST_CLOCK="64 MHz"
MEASURED_SLOW_CLOCK="1 MHz"
MEASURED_REU="disabled"
MEASURED_FW_PR="1095"
MEASURED_FW_HEAD="68d012a1b"
MEASURED_DATE="2026-12-30"
# The image measured. The README says THIS image only when the PRG just
# built is that one; otherwise it names the measured PRG and says this one
# was not run, so a rebuild after an unrelated change cannot inherit the
# claim. MEASURED_COMMIT reproduces that PRG (the adapter diff below runs
# from it); MEASURED_BUILT is where the measured image itself was built.
MEASURED_PRG_SHA="984f6cbf1061688a6c4b3868f0d14a4434fb5d7ee44bb26be11442765b0a1fbd"
MEASURED_COMMIT="6d76f75daa6cef7bb477115e4864b8f7007de07c"
MEASURED_COMMIT_NOTE="the commit tagged v0.8.0"
MEASURED_BUILT="commit 6d76f75 (tag v0.8.0)"
# The figures. URL 1-4 are the README's "Four URLs to try", at MEASURED_CLOCK;
# FAST and SLOW are URLs 1-2 again at MEASURED_FAST_CLOCK and
# MEASURED_SLOW_CLOCK. A SECS value is one sample or the range of them.
# The README text around these figures states how many runs there were: check
# it too when the figures change.
MEASURED_FIGURES_DATE="2026-12-30"
MEASURED_URL1_BYTES="772,969"
MEASURED_URL1_SECS="15"
MEASURED_URL2_BYTES="30,190"
MEASURED_URL2_SECS="3-4"
MEASURED_URL3_STATUS="94"
MEASURED_URL4_STATUS="14"
MEASURED_FAST_BYTES="772,969"
MEASURED_FAST_SECS="14"
MEASURED_FAST_URL2_SECS="3"
MEASURED_SLOW_URL1_SECS="245"
MEASURED_SLOW_URL2_SECS="14"
# The second measured run: an Ultimate 64 Elite. It names its own PRG, so the
# README claims it for THIS image only when the sha256 matches. MID is its
# second clock, below MEASURED_U64_CLOCK.
MEASURED_U64_DEVICE="Ultimate 64 Elite"
MEASURED_U64_CLOCK="48 MHz"
MEASURED_U64_MID_CLOCK="24 MHz"
MEASURED_U64_SLOW_CLOCK="1 MHz"
MEASURED_U64_REU="disabled"
MEASURED_U64_FW_PR="997"
MEASURED_U64_FW_HEAD="2ec4680a8"
MEASURED_U64_DATE="2026-12-31"
MEASURED_U64_PRG_SHA="984f6cbf1061688a6c4b3868f0d14a4434fb5d7ee44bb26be11442765b0a1fbd"
MEASURED_U64_FIGURES_DATE="2026-12-31"
MEASURED_U64_URL1_BYTES="773,067"
MEASURED_U64_URL1_SECS="14"
MEASURED_U64_URL2_BYTES="30,190"
MEASURED_U64_URL2_SECS="4"
MEASURED_U64_URL3_STATUS="94"
MEASURED_U64_URL4_STATUS="14"
MEASURED_U64_MID_URL1_SECS="19"
MEASURED_U64_MID_URL2_SECS="4"
MEASURED_U64_SLOW_URL1_SECS="246"
MEASURED_U64_SLOW_URL2_SECS="15"
NL=$'\n'   # keeps the README line under 80 columns
MEASURED_FW="a preview firmware build based on the head of${NL}GideonZ/1541ultimate#$MEASURED_FW_PR ($MEASURED_FW_HEAD), from flash"
MEASURED_U64_FW="a preview firmware build based on the head of${NL}GideonZ/1541ultimate#$MEASURED_U64_FW_PR ($MEASURED_U64_FW_HEAD), from flash"
die() { echo "[m3-demo] ERROR: $*" >&2; exit 1; }
sha() { shasum -a 256 "$1" | cut -d' ' -f1; }

measure_only="${M3_DEMO_MEASURE:-0}"
if [ "$measure_only" != 1 ]; then
    unset_values=""
    for v in $(compgen -v MEASURED_); do
        case "${!v}" in ""|*UNSET*) unset_values="$unset_values $v" ;; esac
    done
    [ -z "$unset_values" ] \
        || die "not packaging: unset:$unset_values. Fill them after the demo-rig run; M3_DEMO_MEASURE=1 builds just the PRG and .d64 to run."
    [ "$MEASURED_FIGURES_DATE" = "$MEASURED_DATE" ] \
        || die "not packaging: the figures are from $MEASURED_FIGURES_DATE, the run is dated $MEASURED_DATE (MEASURED_FIGURES_DATE)"
    [ "$MEASURED_U64_FIGURES_DATE" = "$MEASURED_U64_DATE" ] \
        || die "not packaging: the figures are from $MEASURED_U64_FIGURES_DATE, the run is dated $MEASURED_U64_DATE (MEASURED_U64_FIGURES_DATE)"
fi

command -v "$C1541" >/dev/null 2>&1 \
    || die "c1541 not found in PATH (it ships with VICE). Set C1541=... to override."

[ -z "$(git status --porcelain --untracked-files=all)" ] \
    || { git status --short --untracked-files=all >&2
         die "the working tree is not clean (untracked files count): commit or remove the changes above"; }

rm -rf "$OUT"
mkdir -p "$OUT"
tmp="$(mktemp -d)"
trap 'rc=$?; rm -rf "$tmp"; [ "$rc" = 0 ] || rm -f "$OUT/README.txt" "$OUT/SHA256SUMS"' EXIT

scrubbed_make() {
    env -i PATH="$PATH" HOME="$HOME" ${TMPDIR:+TMPDIR="$TMPDIR"} make "$@"
}

# The demo is the bare backend: its -D set, its cfg, the default target.
check_stamp() {
    local stamp=build/flags.stamp defines
    grep -qx 'BACKEND=uci-m3' "$stamp" || die "$stamp: BACKEND is not uci-m3"
    grep -q '^LD65FLAGS=-C cfg/c64-https-uci-m3.cfg ' "$stamp" \
        || die "$stamp: not linked with cfg/c64-https-uci-m3.cfg"
    defines="$(grep '^CA65FLAGS=' "$stamp" | grep -o -- '-D [^ ]*' | tr '\n' ' ')"
    [ "$defines" = "-D BACKEND_UCI=1 -D BACKEND_UCI_M3=1 " ] \
        || die "$stamp: unexpected defines: $defines"
    grep -qx ".define HTTPS_HOST_STR \"$DEMO_HOST\"" build/https_host.inc \
        && grep -qx ".define HTTPS_PATH_STR \"$DEMO_PATH\"" build/https_host.inc \
        && grep -qx '.define HTTPS_SNI_STR ""' build/https_host.inc \
        || die "build/https_host.inc does not hold the demo target"
}

build_once() {
    scrubbed_make clean >/dev/null
    scrubbed_make "${MAKE_ARGS[@]}" >"$tmp/build.log" 2>&1 \
        || { tail -20 "$tmp/build.log" >&2; die "build failed: make ${MAKE_ARGS[*]}"; }
    check_stamp
}

echo "[m3-demo] building: make ${MAKE_ARGS[*]}"
build_once
cp build/c64-https.prg "$OUT/$NAME.prg"
flags_line="$(grep '^CA65FLAGS=' build/flags.stamp | sed 's/--bin-include-dir [^ ]*//g; s/  */ /g')"
# Path and sha256 of each tool make linked, from the stamp: a ca65 that is
# not cc65's shows here, since nothing else in this script can tell.
toolchain="$(grep '^TOOLCHAIN=' build/flags.stamp | sed 's/^TOOLCHAIN=//' \
    | awk '{ for (i = 1; i + 2 <= NF; i += 3) print "    " $i, $(i+1), $(i+2) }')"

echo "[m3-demo] rebuilding from clean to prove the PRG is reproducible"
build_once
[ "$(sha build/c64-https.prg)" = "$(sha "$OUT/$NAME.prg")" ] \
    || die "the second clean build differs from the first"

echo "[m3-demo] writing $NAME.d64"
"$C1541" -format "c64-https-m3,m3" d64 "$OUT/$NAME.d64" >/dev/null
"$C1541" -attach "$OUT/$NAME.d64" -write "$OUT/$NAME.prg" "$DISK_FILE,p" >/dev/null
"$C1541" -attach "$OUT/$NAME.d64" -read "$DISK_FILE" "$tmp/readback.prg" >/dev/null
cmp -s "$tmp/readback.prg" "$OUT/$NAME.prg" \
    || die "the PRG read back out of the .d64 differs from the one written"
listing="$("$C1541" -attach "$OUT/$NAME.d64" -list \
    | grep -Ev '^(OPENCBM:|D64 disk image |Unit [0-9]+ drive )')"

if [ "$measure_only" = 1 ]; then
    echo "[m3-demo] MEASUREMENT build, not a package (no README, no SHA256SUMS): $OUT"
    echo "[m3-demo]   $NAME.prg  $(sha "$OUT/$NAME.prg")"
    echo "[m3-demo]   $NAME.d64  $(sha "$OUT/$NAME.d64")"
    exit 0
fi

commit="$(git rev-parse HEAD)"
prg_sha="$(sha "$OUT/$NAME.prg")"
d64_sha="$(sha "$OUT/$NAME.d64")"
prg_bytes="$(wc -c < "$OUT/$NAME.prg" | tr -d ' ')"

# The M3 adapter's sources: everything under src/net/uci-m3/ (some of it,
# m3_https_get.inc and net_tuning.inc, is included from boot.s/exports.s,
# not from the adapter's objects), every file ca65 read for the objects in
# build/net/uci-m3/ (their .d files: the .s files and every .include, such
# as src/net/uci/uci_regs.inc), and the backend's cfg. Derived from git and
# this build, not listed by hand. The directory itself is also a pathspec,
# so a file deleted from it since the measured commit counts too.
shopt -s nullglob
adapter_deps=(build/net/uci-m3/*.d)
shopt -u nullglob
[ "${#adapter_deps[@]}" -gt 0 ] || die "no build/net/uci-m3/*.d: cannot list the adapter's sources"
adapter_files=()
while IFS= read -r f; do adapter_files+=("$f"); done < <(
    { git ls-files -- src/net/uci-m3
      sed -n 's/^build\/[^:]*:[[:space:]]*//p' "${adapter_deps[@]}" | tr ' \t' '\n\n'
      echo cfg/c64-https-uci-m3.cfg; } | grep -v -e '^$' -e '^build/' | sort -u)
[ "${#adapter_files[@]}" -gt 1 ] || die "cannot list the adapter's sources"

if [ "$prg_sha" = "$MEASURED_PRG_SHA" ]; then
    measured_with="Measured with THIS image: the PRG that was run, built from
$MEASURED_BUILT, is byte-identical to the one packaged here
(PRG sha256 above)"
    this_run="The run recorded for this image is described after the four URLs."
else
    # Whether the adapter's sources moved since the measured commit, from
    # git rather than from prose; "unknown" if that commit is not here.
    if ! git cat-file -e "$MEASURED_COMMIT^{commit}" 2>/dev/null; then
        adapter="whether the M3 adapter's sources changed since is unknown here"
    else
        changed="$(git diff --name-only "$MEASURED_COMMIT" HEAD -- src/net/uci-m3 "${adapter_files[@]}" \
            | sort -u | sed 's/^/    /')"
        if [ -z "$changed" ]; then
            adapter="the M3 adapter's ${#adapter_files[@]} source files (src/net/uci-m3/, what its
objects include, and its cfg) are unchanged since"
        else
            adapter="changed since in the M3 adapter's sources:
$changed"
        fi
    fi
    measured_with="NOT measured with this image. Measured with PRG sha256
  $MEASURED_PRG_SHA
reproducible from commit $MEASURED_COMMIT
($MEASURED_COMMIT_NOTE);
the measured image was built from $MEASURED_BUILT
($adapter)"
    this_run="This image has no recorded run on any firmware."
    echo "[m3-demo] NOTE: this PRG is not the measured one; the README says so"
fi

# The same for the second run, which has its own PRG sha256.
if [ "$prg_sha" = "$MEASURED_U64_PRG_SHA" ]; then
    u64_measured_with="Also measured with THIS image (the same PRG sha256)"
    if [ "$prg_sha" = "$MEASURED_PRG_SHA" ]; then
        this_run="The runs recorded for this image are described after the four URLs."
    else
        this_run="The run recorded for this image is described after the four URLs."
    fi
else
    u64_measured_with="NOT measured with this image. The second run used PRG sha256
  $MEASURED_U64_PRG_SHA"
fi

cat > "$OUT/README.txt" <<EOF
c64-https M3 demo — HTTPS on a C64, with TLS done by the Ultimate's ESP32
==========================================================================

The C64 speaks HTTP; the Ultimate's ESP32 runs the TLS session (connect,
handshake, certificate verification against its Mozilla CA store) through the
M3 TLS-socket commands of the Ultimate Command Interface. This is a
SECONDARY variant of c64-https: the main product does all of TLS 1.3 on the
6510 itself and does not need this firmware.

Files
-----
  $NAME.prg   $prg_bytes bytes
    sha256 $prg_sha
  $NAME.d64   the PRG alone, as "$DISK_FILE"
    sha256 $d64_sha

Directory of the .d64:
$(printf '%s\n' "$listing" | sed 's/^/  /')

Built from
----------
  commit  $commit
  make    ${MAKE_ARGS[*]}
  $flags_line
  toolchain (path, sha256):
$toolchain
  The PRG is deterministic: \`make clean && make ${MAKE_ARGS[*]}\` at that
  commit reproduces the sha256 above (this script checked it twice).

What it needs
-------------
  - An Ultimate 64 (Elite), Elite II or C64 Ultimate running firmware with
    the TLS offload commands. That command set is defined by two open
    upstream pull requests, and this demo follows it:
      https://github.com/GideonZ/1541ultimate/pull/997
        Ultimate 64 and U64 Elite
      https://github.com/GideonZ/1541ultimate/pull/1095
        U64 Elite II and C64 Ultimate
    Upstream status:
      $UPSTREAM_STATUS
  - Prebuilt firmware: the only public prebuilt image with these commands is
    the prerelease tls-preview-f3df8261 (2026-10-15) of a fork, for the
    Ultimate 64 / U64 Elite only:
      $PRERELEASE
    It is an older experimental image that predates later protocol changes,
    and this demo image has NOT been tested on it; do not count on the demo
    working there. The demo of c64-https v0.5.1 is the one that was run on
    that prerelease:
      https://github.com/JC-000/c64-https/releases/tag/v0.5.1
    There is no public prebuilt image with these commands for the C64
    Ultimate (or the Elite II): build the firmware from the pull request's
    branch.
  - $this_run
  - The ESP32 WiFi module running (it does the TLS), the network connected,
    and the clock set by SNTP (certificate dates are checked). On an
    Ultimate 64 / U64 Elite, enable WiFi. On the U64 Elite II and C64
    Ultimate, #1095's documentation says the TLS commands also work over
    Ethernet with WiFi disabled.
  - The Ultimate's Command Interface enabled.
  - No REU. No turbo is required by design; the clocks that were timed,
    1 MHz among them, are under the measured runs below.
  Interface implemented: doc/uci_tls.md of GideonZ/1541ultimate#997
  (\$21 OPEN_TLS, \$23 TLS_INFO, \$25 TLS_RELEASE), including status 18
  (TLS VERSION REFUSED).

How to run it
-------------
  Mount the .d64 on drive 8, then:
      LOAD"*",8,1
      RUN
  The program starts the network (I re-runs it), then:
      G        fetch a page. It asks for HOST and PATH; RETURN on an empty
               field keeps the default, $DEMO_HOST $DEMO_PATH.
      Q        quit to BASIC.
  A fetch prints OPEN TLS (ULTIMATE)..., TLS HANDSHAKE OK, PROTOCOL TLS 1.3,
  REQUEST SENT, the first 200 bytes of the body, then CONNECTION CLOSED.
  A body cut short of its own framing prints BODY INCOMPLETE and, if the
  firmware sent one, its status line, then CONNECTION CLOSED. After a READ
  that timed out or was refused there is no status line: that line is empty.

Four URLs to try
----------------
  1. $DEMO_HOST $DEMO_PATH   (the default)
  2. github.com /robots.txt
  3. 208-80-153-224.nip.io /              (a NEGATIVE: a Wikipedia address
     under a name its certificate does not carry. Expected:
     TLS HANDSHAKE FAILED / 94,CERTIFICATE NAME MISMATCH: 0x00000004.
     It depends on two things outside this project: the nip.io DNS service,
     and 208.80.153.224 still serving Wikipedia. If either changes, pick
     another <ip-with-dashes>.nip.io name for a site whose certificate does
     not name it.)
  4. badssl.com /                         (a NEGATIVE: a server without
     TLS 1.3. Expected: TLS HANDSHAKE FAILED / 14,TLS ALERT RECEIVED: 40 /
     THE SERVER DOES NOT DO TLS 1.3. It depends on badssl.com staying
     TLS 1.2 only.)

$measured_with.
The run: a $MEASURED_DEVICE with
$MEASURED_FW,
CPU at $MEASURED_CLOCK, $MEASURED_FAST_CLOCK and $MEASURED_SLOW_CLOCK, REU $MEASURED_REU, $MEASURED_DATE.
Times are from G to CONNECTION CLOSED, good to about 1 s.
URLs 1-3, loaded from the disk; three runs at $MEASURED_CLOCK, one run at each
of $MEASURED_FAST_CLOCK and $MEASURED_SLOW_CLOCK:
  1. $MEASURED_URL1_BYTES B (the page size changes as the article is edited):
     $MEASURED_URL1_SECS s at $MEASURED_CLOCK, $MEASURED_FAST_SECS s at $MEASURED_FAST_CLOCK, $MEASURED_SLOW_URL1_SECS s at $MEASURED_SLOW_CLOCK.
  2. $MEASURED_URL2_BYTES B:
     $MEASURED_URL2_SECS s at $MEASURED_CLOCK, $MEASURED_FAST_URL2_SECS s at $MEASURED_FAST_CLOCK, $MEASURED_SLOW_URL2_SECS s at $MEASURED_SLOW_CLOCK.
  3. Refused ($MEASURED_URL3_STATUS) at all three clocks.
URL 4, three runs at $MEASURED_CLOCK, with the same PRG written into memory
instead of loaded from the disk:
  4. Refused ($MEASURED_URL4_STATUS) in all three.

$u64_measured_with.
The second run: an $MEASURED_U64_DEVICE with
$MEASURED_U64_FW,
CPU at $MEASURED_U64_CLOCK, $MEASURED_U64_MID_CLOCK and $MEASURED_U64_SLOW_CLOCK, REU $MEASURED_U64_REU, $MEASURED_U64_DATE.
Times as above. URLs 1-3, loaded from the disk; three runs at $MEASURED_U64_CLOCK, one run
at each of $MEASURED_U64_MID_CLOCK and $MEASURED_U64_SLOW_CLOCK:
  1. $MEASURED_U64_URL1_BYTES B (the article changed between the two runs):
     $MEASURED_U64_URL1_SECS s at $MEASURED_U64_CLOCK, $MEASURED_U64_MID_URL1_SECS s at $MEASURED_U64_MID_CLOCK, $MEASURED_U64_SLOW_URL1_SECS s at $MEASURED_U64_SLOW_CLOCK.
  2. $MEASURED_U64_URL2_BYTES B:
     $MEASURED_U64_URL2_SECS s at $MEASURED_U64_CLOCK, $MEASURED_U64_MID_URL2_SECS s at $MEASURED_U64_MID_CLOCK, $MEASURED_U64_SLOW_URL2_SECS s at $MEASURED_U64_SLOW_CLOCK.
  3. Refused ($MEASURED_U64_URL3_STATUS) at all three clocks.
URL 4, three runs at $MEASURED_U64_CLOCK, with the same PRG written into memory:
  4. Refused ($MEASURED_U64_URL4_STATUS) in all three.

Not exercised on hardware:
  - the recovery from a command the Ultimate's interface rejects or leaves
    unanswered, from a close that is aborted, and from a close answered with
    an unexpected status (tested against a software model only);
  - refusals other than 94 and 14;
  - the original Ultimate 64, and the U64 Elite II;
  - a device without the TLS commands, without a Command Interface, or
    without a usable TLS module, such as a U64 Elite with WiFi off (see the
    next section);
  - on the U64 Elite: 64 MHz, and which network interface carried the
    traffic (not checked);
  - the older prerelease image tls-preview-f3df8261.

What an unsupported device shows
--------------------------------
(Per the firmware's documentation and our model tests; apart from the 94
refusal, not yet observed on hardware with this image.)
  - Firmware without the M3 commands: I prints NETWORK INIT FAILED and the
    firmware's answer, 21,UNKNOWN COMMAND.
  - No Command Interface (a plain C64, or the interface disabled): NETWORK
    INIT FAILED.
  - M3 firmware but no usable TLS module (no ESP32, a build without TLS, or,
    on an Ultimate 64 / U64 Elite, WiFi off): G waits up to 30 s for the
    module, then prints TLS HANDSHAKE FAILED and 90,TLS NOT AVAILABLE (or 87
    no entropy / 92 no trusted time).
  - Any refusal prints the firmware's own status line, e.g. 93 (certificate
    not trusted), 94 (name mismatch), 95 (expired).
  - NETWORK INTERFACE NOT RESPONDING - PRESS RESET means the interface
    stopped answering; the program halts on purpose. Press the reset button
    (if it repeats, power-cycle the Ultimate).

Source: https://github.com/JC-000/c64-https (src/net/uci-m3/).
EOF

# SHA256SUMS last, over everything a release would attach (shasum -c format).
( cd "$OUT" && shasum -a 256 "$NAME.prg" "$NAME.d64" README.txt > SHA256SUMS )

echo "[m3-demo] done: $OUT"
echo "[m3-demo]   $NAME.prg  $prg_sha"
echo "[m3-demo]   $NAME.d64  $d64_sha"
