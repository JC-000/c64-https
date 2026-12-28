#!/usr/bin/env bash
# =============================================================================
# tools/integration/build_nistcurves_p384_module.sh - link the libs/nistcurves
# P-384 verifier as a standalone module image (NOT part of any PRG).
#
#   build_nistcurves_p384_module.sh <c64-https.map> <outdir>
#
# The module is swapped over the P-256 verifier's slot after a TLS session,
# so its code is linked AT the slot: the start of LIB_NISTCURVES_P256_CODE in
# the PRG's own link map (it floats per product) and the length
# tools/p384_slot.py gives it. cfg/p384-module.cfg places the rest. A module that does not fit the slot is an ld65 area overflow, and the
# script fails without emitting images.
#
# Built like build_nistcurves_p256.sh builds the resident archive (member names
# discovered, ZP overrides checked with od65, bare zp_* exports scanned) with
# one deliberate difference: SHARED_CT_MUL_8X8 is NOT requested, so the module
# carries its own ct_mul_8x8 / poly_prod_lo/hi (LIB_NISTCURVES_MUL_CODE, in the
# ring image). It is a separate link, so it cannot collide with the resident
# copy. sqtab stays the resident table at $BC00 (LIB_SHARED_SQTAB_BASE).
# The onchip archive is used: both products that swap are onchip builds, and
# it does no REU DMA.
#
# Outputs in <outdir>:
#   p384-module.slot   P-384 code, to be written at SLOT_START
#   p384-module.ring   MUL_CODE + P-384 rodata, to be written at $C000
#   p384-module.map / .lbl   ld65 map and label file
#   p384-module.slot.env     SLOT_START / SLOT_SIZE / sizes, shell-sourceable
# (tools/p384_module_pack.py turns these into the release set.)
# =============================================================================
set -eo pipefail

[ $# -eq 2 ] || { echo "usage: $0 <c64-https.map> <outdir>" >&2; exit 2; }
MAP="$1"
OUT="$2"
PROJECT_ROOT="$(cd "$(dirname "$0")/../.." && pwd)"
LIB_DIR="$PROJECT_ROOT/libs/nistcurves"
LIB_SRC="$LIB_DIR/src"
CFG="$PROJECT_ROOT/cfg/p384-module.cfg"
CA65="${CA65:-ca65}"
LD65="${LD65:-ld65}"
AR65="${AR65:-ar65}"
OD65="${OD65:-od65}"

[ -f "$MAP" ] || { echo "ERROR: link map not found: $MAP (build the PRG first)" >&2; exit 1; }
mkdir -p "$OUT"
OUT="$(cd "$OUT" && pwd)"
LIB_BUILD="$OUT/nc-build"   # private: the resident archive's build dir is not touched

# --- the slot, from the PRG's own map and the reserve --------------------------
# tools/p384_slot.py: from LIB_NISTCURVES_P256_CODE's start, for max(its size,
# P384_SLOT_MIN) bytes; it refuses anything else linked inside that extent.
EXTENT="$(python3 "$PROJECT_ROOT/tools/p384_slot.py" extent "$MAP")" || exit 1
read -r SLOT_START CODE_SIZE SLOT_SIZE <<< "$EXTENT"
printf '[p384-module] slot = $%04X, %d bytes (LIB_NISTCURVES_P256_CODE %d B, reserved tail %d B)\n' \
    "$SLOT_START" "$SLOT_SIZE" "$CODE_SIZE" "$((SLOT_SIZE - CODE_SIZE))"

# --- which products may swap -------------------------------------------------
# The module's BSS lives at $B100-$BA92 and its tables at $A000-$A1FF. Those
# are free at the end of a session only where the PRG's own tenant of that
# window is the ML-KEM BSS (scrubbed, dead): MLKEM_BSS_RAM at $B100, $B00 long.
# PQ_HYBRID=1 is how a build gets it, and the Makefile refuses PQ_HYBRID on
# anything but uci + USE_NISTCURVES_ONCHIP[_COMB] (the two shipped swap
# products). Any other build (ip65, uci-m3, the uci REU profile, no PQ_HYBRID)
# has live BSS there, so the map is the gate, not the product name.
mapsym() { awk -v n="$1" '{ for (i = 1; i < NF; i++) if ($i == n && $(i+1) ~ /^[0-9A-Fa-f]{6}$/) { print toupper($(i+1)); exit } }' "$MAP"; }
MLKEM_START=$(mapsym __MLKEM_BSS_RAM_START__)
MLKEM_SIZE=$(mapsym __MLKEM_BSS_RAM_SIZE__)
if [ "$MLKEM_START" != "00B100" ] || [ "$MLKEM_SIZE" != "000B00" ]; then
    echo "ERROR: $MAP shows no MLKEM_BSS_RAM at \$B100 (size \$0B00): this build is not a uci onchip/comb PQ_HYBRID=1 product," >&2
    echo "       so \$A000-\$A1FF and \$B100-\$BA92 are live there and the P-384 module may not be linked for it." >&2
    exit 1
fi

# --- preflight: the pinned library, same probes as the P-256 wrapper --------
fail() { echo "ERROR: $*" >&2; exit 1; }
[ -f "$LIB_SRC/zp_config.s" ] || fail "libs/nistcurves is not checked out (git submodule update --init --recursive)"
grep -qE '^LIB_NISTCURVES_VERSION_MINOR[[:space:]]*=[[:space:]]*18[[:space:]]*$' "$LIB_SRC/lib_version.s" \
    || fail "libs/nistcurves is not v0.18.x"
grep -q 'CONTRACT_ZP_DEFINES' "$LIB_DIR/Makefile" || fail "libs/nistcurves Makefile does not honour CONTRACT_ZP_DEFINES"
grep -q 'LIB_NISTCURVES_SHARED_SQTAB_BASE' "$LIB_SRC/mul_8x8.s" || fail "mul_8x8.s exports no LIB_NISTCURVES_SHARED_SQTAB_BASE"

# Requested consumer shape: the resident build's, minus SHARED_CT_MUL_8X8.
CONTRACT_DEFINES="-D SHARED_SQTAB_INIT -D SHARED_REU_MUL_INIT -D SHARED_REU_MUL_FETCH -D LIB_NO_BARE_EXPORTS=1 -D LIB_SHARED_SQTAB_BASE=0xBC00"
CONTRACT_ZP_DEFINES="-D nistcurves_zp_ptr2=0x3d -D fp_mul_i=0x39 -D fp_mul_j=0x3a"
TARGET="lib-p384-verify-onchip"
ARCHIVE="$LIB_BUILD/lib/nistcurves-p384-verify-onchip.a"

rm -rf "$LIB_BUILD"
echo "[p384-module] building libs/nistcurves $TARGET (own CT multiply, sqtab \$BC00)..."
make -B -s -C "$LIB_DIR" BUILD_DIR="$LIB_BUILD" "$TARGET" \
    CONTRACT_DEFINES="$CONTRACT_DEFINES" CONTRACT_ZP_DEFINES="$CONTRACT_ZP_DEFINES" >/dev/null
[ -f "$ARCHIVE" ] || fail "upstream archive missing: $ARCHIVE"

# --- od65 checks: discovered member names, never hardcoded -------------------
ZP_MEMBER="$("$AR65" t "$ARCHIVE" | grep '^zp_config' || true)"
[ "$(printf '%s\n' "$ZP_MEMBER" | grep -c .)" -eq 1 ] || fail "expected exactly one zp_config member, got: '$ZP_MEMBER'"
[ -f "$LIB_BUILD/$ZP_MEMBER" ] || fail "$ZP_MEMBER named by the archive but absent from $LIB_BUILD"
check_zp_slot() {
    local name="$1" want="$2" got
    got=$("$OD65" --dump-exports "$LIB_BUILD/$ZP_MEMBER" \
          | awk -v n="\"$name\"" '$1=="Name:" && $2==n {f=1; next} f && $1=="Value:" {print $2; exit}' || true)
    [ "$got" = "$want" ] || fail "$ZP_MEMBER exports $name = ${got:-<absent>}, expected $want (CONTRACT_ZP_DEFINES did not take)"
}
check_zp_slot nistcurves_zp_ptr2 0x0000003D
check_zp_slot fp_mul_i           0x00000039
check_zp_slot fp_mul_j           0x0000003A

SCANNED=0
for m in $("$AR65" t "$ARCHIVE"); do
    [ -f "$LIB_BUILD/$m" ] || fail "member '$m' absent from $LIB_BUILD; the bare-export scan must not pass vacuously"
    SCANNED=$((SCANNED + 1))
    if "$OD65" --dump-exports "$LIB_BUILD/$m" | grep -q '"zp_ptr2"'; then
        fail "member $m re-exports the bare zp_ptr2 (LIB_NO_BARE_EXPORTS did not reach it)"
    fi
done
[ "$SCANNED" -gt 0 ] || fail "archive lists no members"

# The module must own its multiply: the archive has to ship ct_mul_8x8.
"$OD65" --dump-exports "$LIB_BUILD"/mul_8x8*.o | grep -q '"ct_mul_8x8"' \
    || fail "no member exports ct_mul_8x8 (SHARED_CT_MUL_8X8 leaked into the build?)"

# --- link ---------------------------------------------------------------------
# A stub object names the one entry the swap driver calls; the archive members
# are pulled in through it.
STUB="$OUT/p384-module-stub.s"
cat > "$STUB" <<'EOF'
.import ecdsa_verify_384
.export p384_module_entry
p384_module_entry = ecdsa_verify_384
EOF
"$CA65" -o "$OUT/p384-module-stub.o" "$STUB"
rm -f "$OUT/p384-module.slot" "$OUT/p384-module.ring" "$OUT/p384-module.map" "$OUT/p384-module.lbl"
if ! "$LD65" -C "$CFG" -D SLOT_START="$SLOT_START" -D SLOT_SIZE="$SLOT_SIZE" \
        -o "$OUT/p384-module" -m "$OUT/p384-module.map" -Ln "$OUT/p384-module.lbl" \
        "$OUT/p384-module-stub.o" "$ARCHIVE" 2> "$OUT/ld65.err"; then
    cat "$OUT/ld65.err" >&2
    AT="\$$(printf '%04X' "$SLOT_START")"
    if grep -q "overflows memory area 'SLOT'" "$OUT/ld65.err"; then
        fail "P-384 module does not fit the slot at $AT ($SLOT_SIZE bytes: LIB_NISTCURVES_P256_CODE $CODE_SIZE B, reserve P384_SLOT_MIN in tools/p384_slot.py)"
    fi
    fail "P-384 module does not link at $AT (see ld65 above)"
fi
cat "$OUT/ld65.err" >&2 || true
[ -s "$OUT/p384-module.slot" ] && [ -s "$OUT/p384-module.ring" ] || fail "ld65 wrote no module images"
SLOT_BYTES=$(wc -c < "$OUT/p384-module.slot" | tr -d ' ')
RING_BYTES=$(wc -c < "$OUT/p384-module.ring" | tr -d ' ')
[ "$SLOT_BYTES" -le "$SLOT_SIZE" ] || fail "module image $SLOT_BYTES B exceeds the $SLOT_SIZE B slot"
printf 'SLOT_START=%d\nSLOT_SIZE=%d\nSLOT_IMAGE_BYTES=%d\nRING_IMAGE_BYTES=%d\n' \
    "$SLOT_START" "$SLOT_SIZE" "$SLOT_BYTES" "$RING_BYTES" > "$OUT/p384-module.slot.env"
echo "[p384-module] slot image $SLOT_BYTES B of $SLOT_SIZE (free $((SLOT_SIZE - SLOT_BYTES))), ring image $RING_BYTES B"
