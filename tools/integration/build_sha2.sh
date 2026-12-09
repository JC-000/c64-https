#!/usr/bin/env bash
# =============================================================================
# tools/integration/build_sha2.sh - Build c64-sha2 v0.2.0 (SHA-256 only)
# as build/lib/sha2.a, linked into every build with a 6510 TLS stack.
#
# Drives upstream's own `make lib-sha256` with its BUILD_DIR moved under
# build/lib/sha2_build (the submodule stays clean). The archive carries the
# SHA-256 member only: no SHA-384/512, no P-384. Segments keep their SPEC §4
# names (LIB_SHA2_SHA256_CODE / _RODATA / _BSS); each cfg places them.
#
# Zero page. The library's defaults ($80-$87) are BASIC's CHRGET and RND seed;
# SHA-256 uses only sha2_src / sha2_len, so they are moved onto the 4 bytes
# the in-tree SHA-256 freed. $0A-$0D was sha_temp1; the whole $0A-$12 span
# (old sha_temp1/sha_temp2/sha256_round) is unclaimed now. Time-shared with
# ip65's $02-$1B exactly as the in-tree code was: slots live only inside a
# library call.
#
# Usage (from the top-level Makefile):
#   bash tools/integration/build_sha2.sh
# Produces:
#   build/lib/sha2.a
#   build/lib/sha2.sizes.txt
# =============================================================================
set -eo pipefail

PROJECT_ROOT="$(cd "$(dirname "$0")/../.." && pwd)"
LIB="$PROJECT_ROOT/libs/sha2"
WORK="$PROJECT_ROOT/build/lib/sha2_build"
OUT_DIR="$PROJECT_ROOT/build/lib"
ARCHIVE="$OUT_DIR/sha2.a"
SIZES="$OUT_DIR/sha2.sizes.txt"

SHA2_SRC_ADDR=10   # $0A
SHA2_LEN_ADDR=12   # $0C

# --- 0. Preflight: the checkout must be the ABI-2 library ---
# A source probe, not a tag compare (see build_nistcurves_p256.sh): what this
# wrapper needs is behavioural. sha256_ctx / SHA256_CTX_SIZE arrived at v0.2.0
# (ABI 2); CONTRACT_ZP_DEFINES and lib-sha256 are what the build below drives.
preflight_fail() {
    echo "ERROR: libs/sha2 is not c64-sha2 >= v0.2.0 ($1)." >&2
    echo "  -> git submodule update --init --recursive   (the pin is v0.2.0)" >&2
    echo "     tools/check_upstream_pins.py --worktree reports checkout-vs-gitlink." >&2
    exit 1
}
[ -f "$LIB/src/sha256.s" ] || preflight_fail "src/sha256.s absent: submodule not initialised"
grep -q '^\.export sha256_ctx' "$LIB/src/sha256.s" || preflight_fail "no sha256_ctx export"
grep -q 'SHA256_CTX_SIZE' "$LIB/src/sha256.s"      || preflight_fail "no SHA256_CTX_SIZE"
grep -q '^lib-sha256:' "$LIB/Makefile"             || preflight_fail "no lib-sha256 target"
grep -q 'CONTRACT_ZP_DEFINES' "$LIB/Makefile"      || preflight_fail "no CONTRACT_ZP_DEFINES"

CA65="${CA65:-ca65}"
AR65="${AR65:-ar65}"
rm -rf "$WORK"
mkdir -p "$WORK" "$OUT_DIR"

# Values must be $-free (through make `$0A` would become 0).
make -C "$LIB" lib-sha256 \
    BUILD_DIR="$WORK" CA65="$CA65" AR65="$AR65" \
    CONTRACT_ZP_DEFINES="-D sha2_src=$SHA2_SRC_ADDR -D sha2_len=$SHA2_LEN_ADDR" \
    >/dev/null

BUILT="$WORK/lib/sha2-sha256.a"
[ -f "$BUILT" ] || { echo "ERROR: upstream make produced no $BUILT" >&2; exit 1; }

# --- Discover members (never hardcode names) and check the override landed ---
cd "$WORK" || exit 1
rm -rf members && mkdir members && cd members || exit 1
"$AR65" x "$BUILT" $("$AR65" t "$BUILT")
zp_member=""
for o in *.o; do
    if od65 --dump-exports "$o" | grep -q '"sha2_src"'; then zp_member="$o"; fi
done
[ -n "$zp_member" ] || { echo "ERROR: no archive member exports sha2_src" >&2; exit 1; }
chk() {  # name, expected decimal
    local v
    v=$(od65 --dump-exports "$zp_member" | awk -v n="\"$1\"" '
        $1=="Name:" && $2==n {f=1} f && $1=="Value:" {print $2; exit}')
    if [ "$((v))" != "$2" ]; then
        echo "ERROR: $zp_member exports $1 = ${v:-<absent>}, expected $2 (CONTRACT_ZP_DEFINES did not take)" >&2
        exit 1
    fi
}
chk sha2_src "$SHA2_SRC_ADDR"
chk sha2_len "$SHA2_LEN_ADDR"

# The archive must carry SHA-256 only.
if od65 --dump-exports *.o | grep -qE '"sha(384|512)_'; then
    echo "ERROR: SHA-384/512 symbols in the SHA-256 archive" >&2; exit 1
fi

cp "$BUILT" "$ARCHIVE"
{
    echo "# sha2.a members (ca65 .o file sizes)"
    for o in *.o; do printf '%-24s %d bytes (.o)\n' "$o" "$(wc -c < "$o")"; done
    od65 --dump-segsize *.o | grep -E 'LIB_SHA2_SHA256_[A-Z]+:' | awk '{print "# " $0}'
} > "$SIZES"
echo "built $ARCHIVE"
cat "$SIZES"
