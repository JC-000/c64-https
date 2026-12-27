#!/usr/bin/env bash
# =============================================================================
# tools/integration/build_verifiers.sh -- the PRG link of a P384_CHAIN build
# (TRUST_STORE=1 PQ_HYBRID=1 on uci onchip/comb), in two passes, and the
# verifier file that goes with it. Called by the Makefile's $(PRG) recipe in
# place of the single ld65 line; reads everything from the environment:
#
#   CA65 LD65 CA65FLAGS LD65_BASE (-C cfg) LD65FLAGS (the full flag set, i.e.
#   -Ln/-m/--dbgfile to the FINAL names) PRG LABELS LINK_MAP OBJS LIBS
#   PRODUCT (ONCHIP|COMB) VERSION STORE_DIR
#   COLD_HASH (comb cold bank only: tools/cold_image_hash.py)
#
#   1. a placeholder verifiers.inc of the SAME SIZE as the real one (same
#      name, same three records, every hash $EE) and a pass-1 link, all under
#      build/p384/pass1/: the slot address floats in CRYPTO_HOT, so the module
#      and the ring must be linked against a layout the final PRG will have.
#   2. the module, the ring and the pack steps against pass 1's map.
#   3. the real verifiers.inc (offsets, lengths, SHA-256s) and the file
#      build/p384/VERIFIERS-<product>-<ver>.BIN.
#   4. pass 2: the real link, to the final names.
#   5. the checks: the final labels equal pass 1's (nothing moved), the slot
#      did not move and its bytes are the pristine image, and the table read
#      back out of the PRG equals the file. The module/ring/pack steps then run
#      once more against the FINAL map and PRG so the json files name it.
#
# A pass-1 PRG never leaves build/p384/pass1/, and that directory is deleted
# when the build succeeds. On any failure the final PRG, map, labels and dbg
# are removed: an absent PRG is the honest state.
# =============================================================================
set -eo pipefail
ROOT="$(cd "$(dirname "$0")/../.." && pwd)"
cd "$ROOT"
: "${CA65:?}" "${LD65:?}" "${PRG:?}" "${LABELS:?}" "${LINK_MAP:?}" "${PRODUCT:?}" "${VERSION:?}" "${STORE_DIR:?}"
P=build/p384
P1=$P/pass1
fail() { echo "ERROR: build_verifiers: $*" >&2; rm -f "$PRG" "$LABELS" "$LINK_MAP" "${LINK_DBG:-}"; exit 1; }
trap 'rc=$?; [ $rc -eq 0 ] || { rm -f "$PRG" "$LABELS" "$LINK_MAP" "${LINK_DBG:-}"; }' EXIT

rm -rf "$P1"; mkdir -p "$P1/mod"
NAME="VERIFIERS-$PRODUCT-$VERSION.BIN"

# --- 1. pass 1 ---------------------------------------------------------------
python3 tools/p384_verifiers.py inc --placeholder --product "$PRODUCT" --version "$VERSION" \
    --store-dir "$STORE_DIR" --out-inc "$P1/verifiers.inc"
# shellcheck disable=SC2086
$CA65 $CA65FLAGS -I "$P1" src/p384/verifiers.s -o "$P1/verifiers.o"
# shellcheck disable=SC2086
$LD65 $LD65_BASE -Ln "$P1/labels.txt" -m "$P1/c64-https.map" --dbgfile "$P1/c64-https.dbg" \
    -o "$P1/c64-https.prg" $OBJS "$P1/verifiers.o" $LIBS
# Nothing else linked in the slot or its reserved tail (final PRG: step 5's check).
python3 tools/p384_slot.py check "$P1/c64-https.map" "$P1/labels.txt" "$P1/c64-https.prg"

# --- 2. module + ring against pass 1 -------------------------------------------
bash tools/integration/build_nistcurves_p384_module.sh "$P1/c64-https.map" "$P1/mod"
python3 tools/p384_module_pack.py "$P1/c64-https.prg" "$P1/c64-https.map" "$P1/mod"
bash tools/integration/build_p384_ring.sh "$P1/c64-https.map" "$P1/labels.txt" "$P1/mod"

# --- 3. the real table and the file ----------------------------------------------
python3 tools/p384_verifiers.py inc --dir "$P1/mod" --product "$PRODUCT" --version "$VERSION" \
    --store-dir "$STORE_DIR" --out-inc "$P/verifiers.inc" --out-bin "$P/$NAME"
# shellcheck disable=SC2086
$CA65 $CA65FLAGS -I "$P" src/p384/verifiers.s -o "$P/verifiers.o"

# --- 4. pass 2 --------------------------------------------------------------------
# shellcheck disable=SC2086
$LD65 $LD65FLAGS -o "$PRG" $OBJS "$P/verifiers.o" $LIBS
# The comb cold image's SHA-256 goes into the PRG (cold_bank.s) before
# anything below records the PRG's own.
if [ -n "${COLD_HASH:-}" ]; then
    python3 "$COLD_HASH" "$PRG" "$LABELS"
fi

# --- 5. checks ---------------------------------------------------------------------
# Nothing may have moved: the same-size .inc is what makes this true, so prove it.
cmp -s "$P1/labels.txt" "$LABELS" || {
    diff "$P1/labels.txt" "$LABELS" | head -20 >&2
    fail "pass 2's labels differ from pass 1's: the placeholder table was not the same size"; }
# The ring/module/pack outputs describe the FINAL PRG now.
bash tools/integration/build_nistcurves_p384_module.sh "$LINK_MAP" "$P" >/dev/null
python3 tools/p384_module_pack.py "$PRG" "$LINK_MAP" "$P" >/dev/null
bash tools/integration/build_p384_ring.sh "$LINK_MAP" "$LABELS" "$P" >/dev/null
for f in p384-module.slot p384-ring.bin p256-slot.pristine; do
    cmp -s "$P1/mod/$f" "$P/$f" || fail "$f differs between the pass-1 and final runs"
done
python3 tools/p384_module_pack.py --check "$PRG" "$LINK_MAP" "$P/p384-module.json" >/dev/null \
    || fail "p384_module_pack --check failed against the final PRG"
python3 tools/p384_verifiers.py check --prg "$PRG" --labels "$LABELS" --map "$LINK_MAP" --dir "$P" \
    --product "$PRODUCT" --version "$VERSION" --store-dir "$STORE_DIR" \
    || fail "the table in the PRG does not describe $P/$NAME"
rm -rf "$P1"
echo "[verifiers] $P/$NAME"
