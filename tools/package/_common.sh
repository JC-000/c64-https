#!/usr/bin/env bash
# =============================================================================
# tools/package/_common.sh — shared definitions for the release packaging
# scripts. Sourced, never executed.
#
# The single source of truth for the release variant matrix lives here so that
# build_prgs.sh, build_d64.sh and write_manifest.sh cannot drift apart.
# =============================================================================

# --- Variant matrix -----------------------------------------------------------
# One line per shipped PRG:
#   <key>|<prg basename>|<make args>|<1541 filename>|<backend>|<one-line guidance>
#
# 1541 filenames are <=16 chars and lowercase here because c1541 uppercases
# into PETSCII on write. Keep them stable across releases — people type them.
#
# The <backend> field no longer selects a disk: per-backend combo images were
# retired when the UCI lineup reached three variants (3 x 248 blocks against a
# .d64's 664). It is retained because build_prgs.sh records it in build-info
# and verify_release.py tolerates its absence in old records.
#
# Nothing here is version-specific: adding a profile or a backend is one line,
# and every downstream script picks it up with no further edits.
PACKAGE_VARIANTS=(
  "ip65-onchip|c64-https-ip65-onchip.prg|BACKEND=ip65 USE_NISTCURVES_ONCHIP=1|ip65-noreu|ip65|MAXIMUM COMPATIBILITY. Bone-stock C64 + RR-Net / cs8900a cartridge. No REU, no turbo, nothing optional at all — the only image a completely unmodified machine can run end to end. Slowest: ~36 min per handshake at 1 MHz."
  "uci-onchip|c64-https-uci-onchip.prg|BACKEND=uci USE_NISTCURVES_ONCHIP=1 TRUST_STORE=1 PQ_HYBRID=1|uci-noreu|uci|TURBO, NO REU. Ultimate 64 / C64 Ultimate at 32/48/64 MHz with the REU disabled or absent. Boots straight to the menu. Offers the hybrid X25519MLKEM768 key exchange (post-quantum, with X25519 as the fallback the server may choose): about +2.5 s to client Finished vs the same image without it (U64E at 48 MHz, n=3). Remembers each server's key on first use (TRUSTED-HOSTS.A / .B in /USB1/C64-HTTPS) and refuses a changed one unless you accept it. Checks the server's certificate chain after the session when its VERIFIERS-*.BIN file is in /USB1/C64-HTTPS (see the VERIFIER FILE section)."
  "uci-comb|c64-https-uci-comb.prg|BACKEND=uci USE_NISTCURVES_ONCHIP_COMB=1 TRUST_STORE=1 PQ_HYBRID=1|uci-comb|uci|TURBO + REU. Ultimate 64 / C64 Ultimate at 32/48/64 MHz with the REU enabled. Slightly faster than the no-REU turbo image (U64E at 48 MHz, libs/nistcurves v0.18.0, n=3: verify 10.9 s vs 11.6 s, handshake+GET to a local listener 33.7 s vs 34.4 s, certificate chain check 42.1 s vs 47.2 s). Costs a one-time table build at every boot: 33.5 s at 48 MHz (n=2; the screen message says 45 s). Needs REU bank 2. Offers the hybrid X25519MLKEM768 key exchange (post-quantum, with X25519 as the fallback the server may choose): about +2.5 s to client Finished vs the same image without it (U64E at 48 MHz, n=3). Remembers each server's key on first use (TRUSTED-HOSTS.A / .B in /USB1/C64-HTTPS) and refuses a changed one unless you accept it. Checks the server's certificate chain after the session when its VERIFIERS-*.BIN file is in /USB1/C64-HTTPS (see the VERIFIER FILE section)."
)

# Field accessors — `variant_field <line> <1-based index>`.
variant_field() { printf '%s' "$1" | cut -d'|' -f"$2"; }

# The make arguments a variant is BUILT with: its matrix args plus
# TRUST_RELEASE=1, which marks a release build. Under TRUST_BUNDLE=1 the
# Makefile then refuses the TEST-ONLY bundle key (#155 phase 2, L3);
# without the bundle it changes no byte. build_prgs.sh records exactly
# this in build-info, so verify_release.py rebuilds with it too. The
# bundle stays out of the matrix until a production key exists
# (DECISIONS 11, Q1).
#
# A P-384 chain-check variant (TRUST_STORE=1 and PQ_HYBRID=1: the two UCI
# products) also gets the build date and verifier-file version pinned on its
# make line, so the PRG, the verifier file and a rebuild all agree. The pins
# come from PKG_P384_DATE / PKG_VERIFIERS_VERSION (resolve_p384_pins below);
# asking for such a line without them is an error, never a silent default.
variant_is_chain() {
    case " $(variant_field "$1" 3) " in
        *" TRUST_STORE=1 "*) case " $(variant_field "$1" 3) " in *" PQ_HYBRID=1 "*) return 0 ;; esac ;;
    esac
    return 1
}
# The verifier file's product tag (the Makefile's P384_VF_PRODUCT).
variant_vf_product() {
    case " $(variant_field "$1" 3) " in
        *" USE_NISTCURVES_ONCHIP_COMB=1 "*) printf COMB ;;
        *) printf ONCHIP ;;
    esac
}
variant_make_args() {
    local a
    a="$(variant_field "$1" 3) TRUST_RELEASE=1"
    if variant_is_chain "$1"; then
        : "${PKG_P384_DATE:?variant_make_args: PKG_P384_DATE unset (call resolve_p384_pins first)}"
        : "${PKG_VERIFIERS_VERSION:?variant_make_args: PKG_VERIFIERS_VERSION unset (call resolve_p384_pins first)}"
        a="$a P384_BUILD_DATE=$PKG_P384_DATE VERIFIERS_VERSION=$PKG_VERIFIERS_VERSION"
    fi
    printf '%s' "$a"
}

# --- Paths --------------------------------------------------------------------
# PROJECT_ROOT must be set by the caller before sourcing (it knows its own $0).
: "${PROJECT_ROOT:?_common.sh: PROJECT_ROOT must be set before sourcing}"

DIST="$PROJECT_ROOT/dist"
BUILT_PRG="$PROJECT_ROOT/build/c64-https.prg"
BUILD_INFO="$DIST/build-info.txt"     # machine-readable; write_manifest.sh reads it
MANIFEST="$DIST/MANIFEST.txt"

# --- sha256, portably ---------------------------------------------------------
if command -v sha256sum >/dev/null 2>&1; then
    sha256_of() { sha256sum "$1" | cut -d' ' -f1; }
else
    sha256_of() { shasum -a 256 "$1" | cut -d' ' -f1; }
fi

# --- Submodule pins (offline) -------------------------------------------------
# Deliberately NOT `git submodule status`: it renders versions via `git
# describe` *without* `--tags`, so a lightweight tag (c64-x25519 v0.6.0 is one)
# is invisible and the pin reads as "5 commits past v0.5.0". Read the gitlink
# from the tree and resolve the tag inside the submodule with --tags.
# Prints "<path> <sha> <tag-or-(untagged)>" per submodule.
submodule_pins() {
    git -C "$PROJECT_ROOT" config --file .gitmodules \
        --get-regexp '^submodule\..*\.path$' 2>/dev/null \
    | awk '{print $2}' | sort | while read -r sub; do
        local head_sha built_sha tag
        # The COMMITTED gitlink...
        head_sha="$(git -C "$PROJECT_ROOT" ls-tree HEAD "$sub" | awk '{print $3}')"
        # ...and what is actually CHECKED OUT, which is what the PRGs were
        # built against. These differ whenever a submodule bump has not been
        # committed yet, and reporting the gitlink in that state puts a wrong
        # library version in a release manifest with no warning — observed for
        # real: a build against nistcurves v0.11.0 / x25519 v0.11.1 produced a
        # MANIFEST claiming v0.10.1 / v0.11.0.
        built_sha="$(git -C "$PROJECT_ROOT/$sub" rev-parse HEAD 2>/dev/null || true)"
        [ -n "$built_sha" ] || built_sha="$head_sha"
        [ -n "$built_sha" ] || continue
        # --tags matters: c64-x25519 has tagged releases lightweight, and
        # `describe` without it considers annotated tags only.
        tag="$(git -C "$PROJECT_ROOT/$sub" describe --tags --exact-match "$built_sha" \
               2>/dev/null || true)"
        [ -n "$tag" ] || tag="(untagged)"
        # Say so loudly rather than quietly reporting the built sha: a release
        # whose submodules are not committed cannot be rebuilt from HEAD.
        if [ -n "$head_sha" ] && [ "$built_sha" != "$head_sha" ]; then
            tag="$tag !! UNCOMMITTED BUMP — HEAD gitlink is ${head_sha%"${head_sha#????????????}"}"
        fi
        printf '%s %s %s\n' "$sub" "$built_sha" "$tag"
    done
}

# --- P-384 chain-check pins ---------------------------------------------------
# The ring inside both the PRG and the verifier file carries a build date, and
# the file's name carries a version, so a release must fix both or a rebuild on
# another day is a different artifact.
#
#   date    P384_BUILD_DATE (YYYYMMDD) if set; otherwise HEAD's commit date,
#           which is the same on every machine for one commit. No date at all
#           (no git, no override) is a hard error.
#   version VERIFIERS_VERSION (X.Y.Z) if set; otherwise the vX.Y.Z tag that
#           points exactly at HEAD. Neither is a hard error: the Makefile's own
#           default is for development builds and would silently name a
#           release's verifier file after an older version.
#
# Sets PKG_P384_DATE, PKG_P384_DATE_SOURCE, PKG_VERIFIERS_VERSION and
# PKG_VERIFIERS_VERSION_SOURCE; exits 1 with the reason on failure.
resolve_p384_pins() {
    if [ -n "${P384_BUILD_DATE:-}" ]; then
        PKG_P384_DATE="$P384_BUILD_DATE"; PKG_P384_DATE_SOURCE="P384_BUILD_DATE"
    else
        PKG_P384_DATE="$(git -C "$PROJECT_ROOT" log -1 --format=%cd --date=format:%Y%m%d HEAD 2>/dev/null || true)"
        PKG_P384_DATE_SOURCE="HEAD commit date"
    fi
    case "$PKG_P384_DATE" in
        [0-9][0-9][0-9][0-9][0-1][0-9][0-3][0-9]) ;;
        *) echo "ERROR: package: no usable build date for the P-384 ring ('${PKG_P384_DATE:-}')." >&2
           echo "       Set P384_BUILD_DATE=YYYYMMDD (or build from a git checkout)." >&2
           exit 1 ;;
    esac
    if [ -n "${VERIFIERS_VERSION:-}" ]; then
        PKG_VERIFIERS_VERSION="$VERIFIERS_VERSION"; PKG_VERIFIERS_VERSION_SOURCE="VERIFIERS_VERSION"
    else
        local tag
        tag="$(git -C "$PROJECT_ROOT" describe --tags --exact-match --match 'v[0-9]*' HEAD 2>/dev/null || true)"
        PKG_VERIFIERS_VERSION="${tag#v}"; PKG_VERIFIERS_VERSION_SOURCE="git tag $tag at HEAD"
    fi
    case "$PKG_VERIFIERS_VERSION" in
        [0-9]*.[0-9]*.[0-9]*) ;;
        *) echo "ERROR: package: no verifier-file version. Set VERIFIERS_VERSION=X.Y.Z, or build from a" >&2
           echo "       commit tagged vX.Y.Z (got '${PKG_VERIFIERS_VERSION:-}')." >&2
           exit 1 ;;
    esac
    if ! printf '%s' "$PKG_VERIFIERS_VERSION" | grep -Eqx '[0-9]+\.[0-9]+\.[0-9]+'; then
        echo "ERROR: package: VERIFIERS_VERSION must be X.Y.Z (got '$PKG_VERIFIERS_VERSION')" >&2
        exit 1
    fi
    export PKG_P384_DATE PKG_P384_DATE_SOURCE PKG_VERIFIERS_VERSION PKG_VERIFIERS_VERSION_SOURCE
}
