# Makefile — ca65/ld65 build for c64-https
#
# Targets:
#   make              — default, produces build/c64-https.prg + build/labels.txt
#   make clean        — remove build artifacts
#   make run          — launch the PRG in VICE x64sc
#   make ip65-libs    — build ip65 object libraries from the submodule
#                       (required once per fresh clone, BACKEND=ip65 only)
#   make ip65-blob    — rebuild ip65-build/ip65-c64.bin (requires ip65-libs first)
#
# Variables:
#   BACKEND=ip65|uci  — select networking backend config (default: ip65)
#   BACKEND=uci-m3    — TLS on the Ultimate's ESP32 (M3 firmware), no 6510
#                       crypto linked; a secondary variant, never packaged
#   CA65, LD65        — ca65 / ld65 binaries (default: cc65 toolchain in PATH)
#   VICE              — VICE binary for `make run` (default: x64sc)


# General hygiene: drop any target whose recipe wrote it and then failed, so
# a half-written generated file is never mistaken for a good one.
#
# NOTE this does NOT cover the case issue #128 turned up, and it was tried
# there first. `.DELETE_ON_ERROR` deletes a target only if the recipe CHANGED
# it, and ld65 on a memory-area overflow writes nothing at all — so the old
# PRG's mtime is untouched and make correctly declines to delete it
# (verified: file identical, same timestamp, after a deliberately overflowing
# link). The link rule below therefore removes its own target up front.
.DELETE_ON_ERROR:

CA65      ?= ca65
LD65      ?= ld65
VICE      ?= x64sc
BACKEND   ?= ip65
CFG       := cfg/c64-https-$(BACKEND).cfg

# BACKEND=uci-m3: HTTPS through the M3 firmware's TLS sockets (the ESP32
# runs the TLS session; src/net/uci-m3/). It links none of the 6510 TLS or
# crypto, so every knob that selects or re-arms a piece of that is refused
# here rather than silently ignored. A secondary variant: it is not in
# PACKAGE_VARIANTS, and it changes no byte of any other profile.
ifeq ($(BACKEND),uci-m3)
M3_REFUSED_KNOBS := USE_NISTCURVES_ONCHIP USE_NISTCURVES_ONCHIP_COMB \
    COLD_BANK TRUST_STORE TLS_STREAM_DEFRAME \
    KEEP_X509_PARSE_CERT KEEP_WORD32_ALL HTTPS_PIN_WARN \
    HTTPS_SNI VIC_BLANK PQ_HYBRID
$(foreach k,$(M3_REFUSED_KNOBS),$(if $(strip $(value $(k))),$(error $(k)=$(value $(k)) does not apply to BACKEND=uci-m3: it links no 6510 TLS or crypto (the ESP32 does the TLS); drop the variable)))
ifneq ($(filter-out 0 1,$(M3_ALLOW_TLS12)),)
$(error M3_ALLOW_TLS12 must be 1 (offer TLS 1.3 and hardened 1.2) or 0/unset (TLS 1.3 only))
endif
# M3_READ_FENCE=1: a uci_fence after every UCI register READ too, as before
# (src/net/uci-m3/m3.inc, "Read pacing"): the A/B arm and the fallback.
# M3_TRACE=1: per-net_poll timing records, a measurement build only.
$(foreach k,M3_READ_FENCE M3_TRACE,$(if $(filter-out 0 1,$($(k))),$(error $(k) must be 1 or 0/unset)))
else
$(foreach k,M3_READ_FENCE M3_TRACE,$(if $(filter-out 0,$($(k))),$(error $(k)=$($(k)) applies only to BACKEND=uci-m3)))
endif

# UCI_READ_FENCE=1 (BACKEND=uci): a uci_fence after every UCI register READ
# in src/net/uci too, as before (src/net/uci/uci_regs.inc, uci_read_fence):
# the A/B arm and the fallback. Refused on the other backends; uci-m3 has
# its own M3_READ_FENCE.
ifneq ($(filter-out 0 1,$(UCI_READ_FENCE)),)
$(error UCI_READ_FENCE must be 1 or 0/unset)
endif
ifneq ($(BACKEND),uci)
ifeq ($(UCI_READ_FENCE),1)
$(error UCI_READ_FENCE=1 applies only to BACKEND=uci)
endif
endif

# X25519 is always the libs/x25519 sibling (issue #245 retired the in-tree
# src/crypto/{x25519,fe25519}.s). The old opt-in knob is refused rather than
# ignored, so a stale command line cannot believe it selected something.
ifneq ($(origin USE_X25519_SIBLING),undefined)
$(error USE_X25519_SIBLING is retired (issue #245): every build links the libs/x25519 sibling; drop the variable)
endif

# P-384 is retired: the client verifies P-256 only, and every other curve is
# a clean reject. Its knobs, and the overlay machinery that existed only to
# page P-384 (and the retired P-256 embed) into CRYPTO_OVERLAY, are refused
# rather than ignored. EMBED_P256_OVERLAY was already retired (issue #118).
RETIRED_P384_KNOBS := ENABLE_P384_VERIFY USE_OVERLAY_P384_EMBED KEEP_CRYPTO_SWAP \
    EMBED_P256_OVERLAY USE_OVERLAY_P256_EMBED
$(foreach k,$(RETIRED_P384_KNOBS),$(if $(filter-out undefined,$(origin $(k))),$(error $(k) is retired with the P-384 lane: only P-256 is verified, and the CRYPTO_OVERLAY swap machinery is gone; drop the variable)))

IP65_DIR     := ip65
IP65_BUILD   := ip65-build
IP65_BIN     := $(IP65_BUILD)/ip65-c64.bin

CA65FLAGS := -I src -I src/inc -I src/crypto/shared -I src/net -I src/net/$(BACKEND) -I build --debug-info
# Binary-include search roots for `.incbin` (issue #116).
#
# `-I` above does NOT feed `.incbin` — that is a separate search path in ca65,
# and pointing `-I` at a blob directory fails with "Cannot open include file"
# even though the file is right there (measured, ca65 V2.18). Binary includes
# need `--bin-include-dir`.
#
# Why this exists at all: ca65 resolves a relative `.incbin` operand against
# the CURRENT DIRECTORY FIRST, falling back to the including source file's
# directory only if that misses. Every `.incbin` here used to be spelled
# `../../../<dir>/<file>` on the belief that source-relative was the rule. From
# the repo root those two interpretations coincide, so it worked — but an agent
# worktree lives at `.claude/worktrees/<name>/`, exactly three levels down, so
# `../../../` climbed straight out into the PRIMARY checkout and every worktree
# build silently embedded the primary's blob. The worktree's own freshly-built
# copy was never read, by anything, while make's dependency graph tracked it.
#
# ABSOLUTE paths, not relative: a relative root would be cwd-relative and would
# re-acquire the same class of bug the moment any recipe assembles from a
# subdirectory. `$(abspath ...)` pins these to make's own working directory.
# The operands in the sources are then written WITHOUT any `../`, so there is
# no escape hatch left to resolve. A missing blob now fails the assemble
# loudly instead of quietly resolving somewhere else.
CA65FLAGS += --bin-include-dir $(abspath $(IP65_BUILD))
CA65FLAGS += --bin-include-dir $(abspath build)
# Which backend is selected, as a ca65 define. Sources that must name a
# cfg-level symbol need this, because the two cfgs give the same region
# different names: the crypto code+rodata region is CRYPTO_HOT under UCI and
# CRYPTO_RESIDENT under ip65, so the ld65-published __<AREA>_SIZE__ symbol an
# `.import` has to spell differs by backend (src/contract_footprint_asserts.s
# is the current consumer). The `-I src/net/$(BACKEND)` path above cannot
# serve this: it carries net tuning, and region naming is a cfg property, not
# a networking one.
ifeq ($(BACKEND),uci)
CA65FLAGS += -D BACKEND_UCI=1
# Issue #135: server name validation (src/x509_name.s) is UCI-only.
#
# Not a scope judgement — a size one. The routine is
# 491 B, and no ip65 region has a free block anywhere near that
# (tools/measure_margins.py). There
# is nowhere to put it without a memory-map restructure, and ip65 cannot reach
# a real internet server anyway (~26 min/fetch at 1 MHz against ~45-100 s of
# server patience), so the check has the least to do exactly where it does not
# fit.
# Documented in README and tracked on #135 rather than left to be discovered.
CA65FLAGS += -D X509_VERIFY_NAME=1
ifeq ($(UCI_READ_FENCE),1)
CA65FLAGS += -D UCI_READ_FENCE=1
endif
else ifeq ($(BACKEND),uci-m3)
# A UCI build (the typed-target prompt, the REU body sink and the viewer
# come with BACKEND_UCI) plus the M3 switch. -I src/net/uci after the
# backend's own directory: uci_regs.inc and uci_errors.inc are shared,
# net_tuning.inc is not.
CA65FLAGS += -D BACKEND_UCI=1 -D BACKEND_UCI_M3=1 -I src/net/uci
ifeq ($(M3_ALLOW_TLS12),1)
CA65FLAGS += -D M3_ALLOW_TLS12=1
endif
ifeq ($(M3_READ_FENCE),1)
CA65FLAGS += -D M3_READ_FENCE=1
endif
ifeq ($(M3_TRACE),1)
CA65FLAGS += -D M3_TRACE=1
endif
else
CA65FLAGS += -D BACKEND_IP65=1
endif
# Optional HTTPS target-port override (src/boot.s defaults to 443).
# `make HTTPS_PORT=4433` lets a test rig's TLS listener bind unprivileged.
ifdef HTTPS_PORT
CA65FLAGS += -D HTTPS_PORT=$(HTTPS_PORT)
endif
# W4 REU body sink: HTTPS_BODY_TO_REU=1 makes boot.s's do_https_get set
# http_body_sink=1, streaming the HTTP response body into the REU at
# HTTP_REU_BODY_BASE (default $10:0000 = bank 16 — needs a 16 MB REU;
# see src/constants.inc).  UCI-only: the sink code is compiled out of
# ip65 builds, so the flag is only honored under BACKEND=uci (and uci-m3).
ifneq ($(filter uci uci-m3,$(BACKEND)),)
ifdef HTTPS_BODY_TO_REU
CA65FLAGS += -D HTTPS_BODY_TO_REU=1
endif
endif
# Optional HTTPS target-host override (default www.foo.invalid — RFC 2606 /
# RFC 6761 reserved, so a default build cannot dial anything real).
# `make HTTPS_HOST=github.com` retargets the GET + SNI + DNS lookup.
# ca65's -D accepts numeric values only, so the hostname travels via a
# generated include (build/https_host.inc, reached through `-I build`).
# The generator rule is content-compared: changing HTTPS_HOST= rebuilds
# boot.o with no `make clean`, and an unchanged value touches nothing.
# This value is BAKED INTO THE SHIPPED PRG. It must stay under a TLD the
# DNS can never answer for: pressing G on a default build dials it, on
# whatever LAN the machine is on. `.bar` (the predecessor) is a live gTLD.
# tools/test_reserved_test_host.py fails if this stops being true, and it
# tracks the property, not the spelling — `foo.baz` fails it too.
HTTPS_HOST ?= www.foo.invalid
# Companion request-path override (default "/"), same mechanism/caveats.
# e.g. make HTTPS_PATH='/w/index.php?title=Commodore_64&action=raw'
HTTPS_PATH ?= /
# Debug knob: present a DIFFERENT SNI than the connect host (default:
# SNI = host, unchanged). Lets the C64 dial a local TCP relay while the
# ClientHello names the real origin — e.g. tcpdump forensics via
#   make HTTPS_HOST=10.43.23.99 HTTPS_PORT=8443 HTTPS_SNI=en.wikipedia.org
# UCI-only, off unless set; empty means no override.
HTTPS_SNI ?=
# Audit B01-1/F01-1: the three target strings are data. Read them only with
# $(value), so `$` is a byte and not a make reference. unexport them, or make
# expands them anyway while building a subprocess environment. A string is
# then embedded byte for byte or refused: HTTPS_PATH takes printable ASCII,
# HTTPS_HOST / HTTPS_SNI host-name characters. A newline is tested in make
# (the $(shell) line would lose it); make itself drops the leading blanks of a
# command-line assignment before anything here can see them.
unexport HTTPS_HOST HTTPS_PATH HTTPS_SNI
# make's option letters, from $(MFLAGS): see the #174 comment further down.
MAKE_OPT_LETTERS := $(patsubst -%,%,$(filter-out --% -C% -E% -f% -I% -j% -l% -o% -O% -W%,$(MFLAGS)))
# Under -e (environment overrides) the sub-make filter below has no effect on
# 3.81 and the value would be run there, so the combination is refused, on
# every make, before anything expands it.
ifneq ($(findstring e,$(MAKE_OPT_LETTERS)),)
$(foreach v,HTTPS_HOST HTTPS_PATH HTTPS_SNI,$(if $(filter command environment,$(firstword $(origin $(v)))),$(error $(v) is set and make is running with -e (environment overrides): -e cannot be combined with a target string)))
endif
define HTTPS_NL


endef
# $(1) = variable name: its raw value as one sh word.
https_sh_word = '$(subst ','\'',$(value $(1)))'
# $(1) = variable name, $(2) = bracket expression every byte must match.
https_value_ok = $(if $(findstring $(HTTPS_NL),$(value $(1))),,$(shell printf '%s\n' $(call https_sh_word,$(1)) | LC_ALL=C grep -qx '$(2)*' && echo ok))
$(foreach v,HTTPS_HOST HTTPS_SNI,$(if $(call https_value_ok,$(v),[A-Za-z0-9._-]),,$(error $(v) may hold only A-Z a-z 0-9 . _ - (a host name; the port is HTTPS_PORT, the path HTTPS_PATH))))
$(if $(call https_value_ok,HTTPS_PATH,[ -~]),,$(error HTTPS_PATH may hold only printable ASCII (percent-encode anything else)))
# Command-line variables also reach a sub-make as text in MAKEFLAGS, which
# unexport does not touch, and the sub-make would expand them. Drop the three
# from that text and nothing else: -*-command-variables-*- is make's own
# escaped snapshot behind MAKEOVERRIDES. Its escapes (\\, \blank) and any
# newline are parked while filter-out splits it into words.
HTTPS_EMPTY :=
HTTPS_SPACE := $(HTTPS_EMPTY) $(HTTPS_EMPTY)
HTTPS_TAB := $(HTTPS_EMPTY)	$(HTTPS_EMPTY)
ifneq ($(value MAKEOVERRIDES),)
ifneq ($(value MAKEOVERRIDES),$${-*-command-variables-*-})
$(error MAKEOVERRIDES is not make's own command-variable list (assigned by hand, or an unknown make): HTTPS_HOST/PATH/SNI cannot be kept from sub-makes)
endif
HTTPS_OV := $(subst \\,\b,$(value -*-command-variables-*-))
HTTPS_OV := $(subst \$(HTTPS_SPACE),\s,$(HTTPS_OV))
HTTPS_OV := $(subst \$(HTTPS_TAB),\t,$(HTTPS_OV))
HTTPS_OV := $(subst $(HTTPS_NL),\n,$(HTTPS_OV))
HTTPS_OV := $(filter-out $(foreach v,HTTPS_HOST HTTPS_PATH HTTPS_SNI,$(v)=% $(v):% $(v)!=%),$(HTTPS_OV))
HTTPS_OV := $(subst \n,$(HTTPS_NL),$(HTTPS_OV))
HTTPS_OV := $(subst \t,\$(HTTPS_TAB),$(HTTPS_OV))
HTTPS_OV := $(subst \s,\$(HTTPS_SPACE),$(HTTPS_OV))
HTTPS_OV := $(subst \b,\\,$(HTTPS_OV))
MAKEOVERRIDES = $(HTTPS_OV)
endif
# Release packaging builds the default target. A target string set for it,
# on the command line or in the environment, is refused, not dropped.
ifneq ($(filter package package-verify package-m3-demo,$(MAKECMDGOALS)),)
$(foreach v,HTTPS_HOST HTTPS_PATH HTTPS_SNI,$(if $(filter command environment,$(firstword $(origin $(v)))),$(error $(v) is set ($(origin $(v))): release packaging builds the default target only; unset it)))
endif
ifneq ($(strip $(value HTTPS_SNI)),)
CA65FLAGS += -D HTTPS_SNI_OVERRIDE=1
endif
# Issue #155: pin the server's leaf key. The value is the SHA-256 of the
# leaf SubjectPublicKeyInfo DER, as `python3 tools/spki_pin.py <host>`
# prints it. Unset = no pin, and the build is byte-identical to one that
# has never heard of it. Set = the handshake aborts ("PIN FAIL EXP .. GOT
# ..") unless the server presents exactly that key; HTTPS_PIN_WARN=1
# prints "PIN WARN ..." and continues instead. The 32 bytes travel in
# build/https_host.inc, so re-pinning after a key rotation needs no
# `make clean`. P-256 leaves only (the only ones this client can verify).
# Both backends; on ip65 it is the only certificate authentication there is
# (no name check). It adds no LOADER bytes: the interlock replaces existing
# jsr targets in tls13.s/boot.s.
HTTPS_PIN_SPKI_SHA256 ?=
HTTPS_PIN_WARN ?=
HTTPS_PIN_BYTES :=
ifneq ($(strip $(HTTPS_PIN_SPKI_SHA256)),)
ifeq ($(shell printf '%s' '$(strip $(HTTPS_PIN_SPKI_SHA256))' | grep -Eqx '[0-9A-Fa-f]{64}' && echo ok),)
$(error HTTPS_PIN_SPKI_SHA256 must be exactly 64 hex digits (python3 tools/spki_pin.py <host> prints it))
endif
HTTPS_PIN_BYTES := $(shell printf '%s' '$(strip $(HTTPS_PIN_SPKI_SHA256))' | sed 's/../$$&,/g; s/,$$//')
CA65FLAGS += -D HTTPS_PIN_SPKI=1
ifeq ($(HTTPS_PIN_WARN),1)
CA65FLAGS += -D HTTPS_PIN_WARN=1
else ifneq ($(filter-out 0,$(HTTPS_PIN_WARN)),)
$(error HTTPS_PIN_WARN must be 1 (report and continue) or 0/unset (enforce))
endif
else ifneq ($(filter-out 0,$(HTTPS_PIN_WARN)),)
$(error HTTPS_PIN_WARN=$(HTTPS_PIN_WARN) without HTTPS_PIN_SPKI_SHA256: there is no pin to warn about)
endif
# Optional REU document-base override, shared by the http.s body sink
# and the Lane G viewer (both read the HTTP_REU_BODY_BASE equate /
# runtime var; defaults to $10:0000 = 1048576). VICE tests use a
# 512 KB REU, so they build with a base inside it:
# `make BACKEND=uci HTTP_REU_BODY_BASE=196608` ($03:0000; decimal —
# ca65 -D does not take 0x, and $ needs shell quoting).
ifdef HTTP_REU_BODY_BASE
CA65FLAGS += -D HTTP_REU_BODY_BASE=$(HTTP_REU_BODY_BASE)
endif
# Viewer test helpers (viewer_test_blit RAM->REU blit + viewer_scroll_up).
# Test-image only; never set for a shipping build.
ifdef VIEWER_TEST_HELPERS
CA65FLAGS += -D VIEWER_TEST_HELPERS=1
endif
# VIC-II blanking around the CPU-bound crypto primitives (src/vic.s).
# ON by default and that is what ships; `make VIC_BLANK=0` degrades
# vic_blank/vic_unblank to bare RTS so the badline tax can be measured
# A/B with everything else in the image identical. That control build is
# a measurement tool, not a shipping configuration — see the "VIC-II
# blanking" section of CLAUDE.md for the numbers it produced.
ifeq ($(VIC_BLANK),0)
CA65FLAGS += -D NO_VIC_BLANK=1
endif
# W1 streaming handshake-message deframer (src/tls_deframe.s + the
# TLS_STREAM_DEFRAME paths in src/tls13.s / tls_cert.s /
# tls_keyschedule.s). Lets the client process a real server's encrypted
# flight where handshake messages do not align with TLS records (one
# message spanning several records; several messages sharing one
# record). Default ON under UCI, OFF under ip65: the ip65 image has
# neither the code headroom nor any BSS slack for the deframer state +
# carry buffer (~330 B). Override with TLS_STREAM_DEFRAME=0|1 —
# forcing it on under ip65 is expected to overflow the link.
ifeq ($(BACKEND),uci)
TLS_STREAM_DEFRAME ?= 1
else
TLS_STREAM_DEFRAME ?= 0
endif
ifeq ($(TLS_STREAM_DEFRAME),1)
CA65FLAGS += -D TLS_STREAM_DEFRAME=1
endif
# Lazy (=) so the USE_NISTCURVES_ONCHIP_COMB block below can retarget
# CFG to the cfg variant after this line.
# Paths come from LINK_OUTPUTS' variables below (lazy =, so they may follow).
LD65FLAGS = -C $(CFG) -Ln $(LABELS) -m $(LINK_MAP) --dbgfile $(LINK_DBG)

# Source inventory. Every wildcard here is wrapped in $(sort): make 3.81 returns
# wildcard hits in locale-collation order, and the list is the link order, so
# an unsorted one made the PRG depend on LANG (#301). $(sort) is byte order.
TOP_SRCS    := $(sort $(wildcard src/*.s))
# Crypto sources: wildcard-discovered. In-tree src/crypto/x25519.s +
# src/crypto/fe25519.s are used under both backends; the Phase C.1
# libs/x25519/ overlay integration was rolled back after it broke the
# TLS handshake under BACKEND=uci at 48 MHz — see the commit that
# removed libs/x25519 for details.
# Phase C.4: the in-tree P-256 primitives (ecdsa_{curve,fp,mod,points}.s)
# were replaced by the sibling `libs/nistcurves/` P-256 integration
# (build/lib/nistcurves-p256.a). The now-unused files were physically
# deleted in Phase G. ecdsa_verify.s stays — rewritten as a thin
# dispatcher that packs the BE struct + calls ecdsa_verify_256.
CRYPTO_SRCS_ALL := $(sort $(wildcard src/crypto/*.s))
# Shared crypto infrastructure introduced in Phase C.0: canonical ZP map,
# overlay swap dispatcher, init orchestrator, shared sqtab stub. Always
# linked; sibling-lib integration (Phase C.3) hangs off these.
CRYPTO_SHARED_SRCS := $(sort $(wildcard src/crypto/shared/*.s))
IP65_SRCS   := src/net/ip65/ip65_blob.s src/net/ip65/net.s src/net/ip65/net_banner.s src/net/ip65/exports.s src/net/ip65/net_manifest.s
UCI_SRCS    := src/net/uci/net.s src/net/uci/uci_cmd.s src/net/uci/net_manifest.s

# Issue #155 phase 2: the TOFU trust store's on-disk I/O (UCI DOS target,
# src/net/uci/trust_store.s + uci_dos.s). TRUST_STORE=1 links it; unset, the
# build is byte-identical to one that has never heard of it. UCI-only: ip65
# has no DOS target. TRUST_STORE_DIR is where TRUSTED-HOSTS.A / .B live (the
# program creates that last folder when a load finds none), on persistent media
# (never /Temp, a RAM disk). The path reaches ca65 through
# build/https_host.inc, like the other build-time strings.
TRUST_STORE ?=
TRUST_STORE_DIR ?= /USB1/C64-HTTPS
TRUST_STORE_SRCS := src/net/uci/uci_dos.s src/net/uci/trust_store.s src/net/uci/trust_policy.s
ifneq ($(filter command line environment,$(origin TRUST_STORE_PATH)),)
$(error TRUST_STORE_PATH is derived from TRUST_STORE_DIR; do not set it)
endif
TRUST_STORE_PATH :=
ifeq ($(TRUST_STORE),1)
ifneq ($(BACKEND),uci)
$(error TRUST_STORE=1 is UCI-only: the store lives on the Ultimate's DOS target, which ip65 builds cannot reach)
endif
ifeq ($(shell printf '%s' '$(TRUST_STORE_DIR)' | grep -Eqx '(/[A-Za-z0-9_.-]+)+' && echo ok),)
$(error TRUST_STORE_DIR must be an absolute path of [A-Za-z0-9_.-] components, e.g. /USB1/C64-HTTPS (got '$(TRUST_STORE_DIR)'))
endif
TRUST_STORE_PATH := $(TRUST_STORE_DIR)/TRUSTED-HOSTS.
CA65FLAGS += -D TRUST_STORE=1
UCI_SRCS += $(TRUST_STORE_SRCS)
else ifneq ($(filter-out 0,$(TRUST_STORE)),)
$(error TRUST_STORE must be 1 (link the trust store) or 0/unset)
endif

# #155 phase 2 (L3): the signed trust bundle, TRUST_STORE_DIR/TRUSTED-HOSTS.P
# (src/net/uci/trust_bundle.s, format: tools/trust_bundle.py). Its P-256
# public key and generation floor come from TRUST_BUNDLE_KEY_INC, a file
# `tools/trust_bundle.py inc` writes. The tree's default is the TEST-ONLY
# key, whose private half is committed: anyone can sign for it.
# TRUST_RELEASE=1 marks a release build (tools/package/build_prgs.sh passes
# it for every product) and refuses that key three times over: here at parse
# time, by the .inc's 64 `$$XX` tokens (fast, but textual); in trust_bundle.s,
# by its TRUST_BUNDLE_KEY_IS_TEST_ONLY flag; and after the link, by the
# ASSEMBLED bytes (tools/check_release_key.py searches the PRG for the test
# key derived from its PEM, and the PRG is deleted on a hit), which no
# spelling of the .inc gets past.
TRUST_BUNDLE ?=
TRUST_BUNDLE_KEY_INC ?= tools/trust_bundle_TEST_ONLY_pubkey.inc
TRUST_BUNDLE_TEST_KEY_INC := tools/trust_bundle_TEST_ONLY_pubkey.inc
TRUST_RELEASE ?=
ifneq ($(filter-out 0 1,$(TRUST_RELEASE)),)
$(error TRUST_RELEASE must be 1 (a release build) or 0/unset)
endif
# The 64 key bytes of an .inc, as one word: what the guard compares.
trust_key_bytes = $(shell sed -n '/^\.macro TRUST_BUNDLE_PUBKEY_BYTES/,/^\.endmacro/p' '$(1)' 2>/dev/null | grep -o '\$$[0-9A-Fa-f][0-9A-Fa-f]' | tr -d '\n$$' | tr a-f A-F)
ifeq ($(TRUST_BUNDLE),1)
ifneq ($(TRUST_STORE),1)
$(error TRUST_BUNDLE=1 needs TRUST_STORE=1: the bundle is read with the store's DOS code, from TRUST_STORE_DIR)
endif
ifeq ($(wildcard $(TRUST_BUNDLE_KEY_INC)),)
$(error TRUST_BUNDLE_KEY_INC=$(TRUST_BUNDLE_KEY_INC) does not exist (python3 tools/trust_bundle.py inc writes one))
endif
TRUST_BUNDLE_KEY_HEX := $(call trust_key_bytes,$(TRUST_BUNDLE_KEY_INC))
ifneq ($(words $(TRUST_BUNDLE_KEY_HEX)) $(shell printf '%s' '$(TRUST_BUNDLE_KEY_HEX)' | wc -c | tr -d ' '),1 128)
$(error TRUST_BUNDLE_KEY_INC=$(TRUST_BUNDLE_KEY_INC) has no 64-byte TRUST_BUNDLE_PUBKEY_BYTES macro)
endif
ifeq ($(TRUST_RELEASE),1)
ifeq ($(TRUST_BUNDLE_KEY_HEX),$(call trust_key_bytes,$(TRUST_BUNDLE_TEST_KEY_INC)))
$(error TRUST_RELEASE=1 with the TEST-ONLY trust-bundle key ($(TRUST_BUNDLE_KEY_INC)): its private half is in the repository, so anyone could sign a bundle this release accepts. Build with TRUST_BUNDLE_KEY_INC=<your production key's .inc>, or without TRUST_BUNDLE)
endif
CA65FLAGS += -D TRUST_RELEASE=1
endif
CA65FLAGS += -D TRUST_BUNDLE=1
UCI_SRCS += src/net/uci/trust_bundle.s
else ifneq ($(filter-out 0,$(TRUST_BUNDLE)),)
$(error TRUST_BUNDLE must be 1 (link the signed bundle) or 0/unset)
endif

# Sibling-lib archive set.
# Phase C.4 adds nistcurves-p256.a which IS linked in, always-resident,
# for BOTH backends (replaces the in-tree ecdsa_{curve,fp,mod,points}.s).
#
# USE_NISTCURVES_ONCHIP=1 (issue #69 / nistcurves v0.5.0): swap in the
# FP_ONCHIP_MUL turbo-profile archive — fp_mul/fp_sqr generate multiply
# rows on-chip instead of REU DMA row fetches, removing the ~1 MHz-anchored
# DMA floor on turbo hosts (crossover ~30 MHz; see docs/engineering-notes.md "Why turbo
# stops paying"). Gates: data.s yields sqtab to the lib's $BC00 equates,
# poly1305.s provides the §8.3 canonical ct_mul_8x8 + SMC bake sites,
# boot.s skips reu_mul_init + yields the reu_fetch_mul_row export.
# USE_NISTCURVES_ONCHIP_COMB=1: comb-accelerated onchip profile — the
# comb ecdsa256 + points256_comb + Lim-Lee data replace the no-comb
# verifier (u1*G via 8-way fixed-base comb instead of a second
# variable-base ladder). Implies USE_NISTCURVES_ONCHIP; adds the
# ec_precompute_256 boot pass (REU bank 2 $0000-$3FFF anchors) and
# switches to the CRYPTO_HOT-relieving cfg variant.
ifeq ($(USE_NISTCURVES_ONCHIP_COMB),1)
USE_NISTCURVES_ONCHIP := 1
endif
ifeq ($(USE_NISTCURVES_ONCHIP),1)
CA65FLAGS += -D USE_NISTCURVES_ONCHIP=1

ifeq ($(USE_NISTCURVES_ONCHIP_COMB),1)
SIBLING_LIB_ARCHIVES := build/lib/nistcurves-p256-onchip-comb.a
CA65FLAGS += -D USE_NISTCURVES_COMB=1
CFG := cfg/c64-https-$(BACKEND)-onchip.cfg
else
SIBLING_LIB_ARCHIVES := build/lib/nistcurves-p256-onchip.a
endif
else
SIBLING_LIB_ARCHIVES := build/lib/nistcurves-p256.a
endif

# #155 phase 2: the cold-code bank (src/net/uci/cold_bank.s). Code that runs
# only while no connection is open (the typed-target prompt, the trust
# store) is kept in the REU and fetched into cert_buf per call, through a
# guarded trampoline. Comb only, which already needs an REU. Default ON;
# COLD_BANK=0 links that code resident again, byte-identical to the image
# before the bank existed (it keeps the comb cfg above).
override COLD_HASH :=
ifneq ($(filter-out 0 1,$(COLD_BANK)),)
$(error COLD_BANK must be 1 (default on comb: cold code in the REU) or 0 (resident))
endif
ifeq ($(USE_NISTCURVES_ONCHIP_COMB),1)
ifneq ($(COLD_BANK),0)
# The cold bank runs trust_bundle FROM cert_buf, and trust_bundle calls
# ecdsa_verify, whose scratch (LIB_NISTCURVES_P256_BSS) is unioned onto
# cert_buf on every UCI cfg (P256_SCRATCH_UNION): the verify would overwrite
# the code running it. src/net/uci/trust_bundle.s asserts the same at link.
ifeq ($(TRUST_BUNDLE),1)
$(error TRUST_BUNDLE=1 cannot link on comb: the cold bank runs trust_bundle from cert_buf, which ecdsa_verify's scratch shares (P256_SCRATCH_UNION). Build the bundle on uci-onchip, without PQ_HYBRID=1)
endif
CA65FLAGS += -D COLD_BANK=1
CFG := cfg/c64-https-$(BACKEND)-onchip-cold.cfg
UCI_SRCS += src/net/uci/cold_bank.s
override COLD_HASH := tools/cold_image_hash.py
else ifeq ($(TRUST_STORE),1)
$(error COLD_BANK=0 cannot hold TRUST_STORE=1 on comb: the trust policy (#155 phase 2, L3) needs ~2 KB that only the cold bank has. Drop COLD_BANK=0)
endif
else ifeq ($(COLD_BANK),1)
$(error COLD_BANK=1 needs USE_NISTCURVES_ONCHIP_COMB=1: the cold bank is comb-only)
endif

# X25519: the libs/x25519 sibling (issue #245), onchip profile on every
# build — see tools/integration/build_x25519.sh for why one profile. The
# wrapper routes the sibling's code per source. fe25519.s goes to
# CRYPTO_CODE; the ladder keeps its SPEC §4 name LIB_X25519_CODE, which
# each cfg places (CRYPTO_OVERLAY on comb, where CRYPTO_HOT is full), so
# the archive is identical on every profile.
export X25519_SEG_FE25519 ?= CRYPTO_CODE
export X25519_SEG_LADDER  ?= LIB_X25519_CODE
export X25519_SEG_REU     ?= LIB_X25519_CODE
SIBLING_LIB_ARCHIVES += build/lib/x25519.a

# SHA-256: the libs/sha2 sibling (c64-sha2 v0.2.0), SHA-256 member only, on
# every build with a 6510 TLS stack (uci-m3 clears the list below). ZP
# $0A/$0C: see tools/integration/build_sha2.sh.
SIBLING_LIB_ARCHIVES += build/lib/sha2.a

CRYPTO_SRCS_EFFECTIVE := $(CRYPTO_SRCS_ALL)

# PQ_HYBRID=1 - link libs/mlkem (c64-mlkem v0.6.0 ML-KEM-768) for the
# planned X25519MLKEM768 hybrid key exchange (PQC plan, phase P0: placement
# only). Nothing calls ML-KEM and the protocol is unchanged. Unset, the
# archive, src/crypto/mlkem_link.s, the scrub spans and the -D are all gated
# here and the cfg segment lines are `optional = yes`, so every profile's PRG
# is byte-identical to a tree that has never heard of the knob.
#
# Allowed on exactly the profiles the product list could ship it on:
# BACKEND=uci with USE_NISTCURVES_ONCHIP=1 or USE_NISTCURVES_ONCHIP_COMB=1,
# with or without TRUST_STORE=1. Refused on:
#   ip65      ~41 B of overlay, no streaming deframer: it cannot carry the
#             ~1.2 KB multi-record hybrid ServerHello at all.
#   uci-m3    links no 6510 TLS (M3_REFUSED_KNOBS above).
#   uci REU   (no USE_NISTCURVES_ONCHIP): not a shipped profile, and its
#             fp_mul row-fetch DMA lands in mul_dma_lo/hi, which the ML-KEM
#             BSS union claims; the "ML-KEM never interleaves with fp_mul"
#             rule is cheaper to keep by not building it.
# The placement, the asserts that pin it and the zero-page map are in
# src/crypto/mlkem_link.s, cfg/c64-https-uci-onchip*.cfg (MLKEM_*_RAM) and
# tools/integration/build_mlkem.sh.
PQ_HYBRID ?=
ifneq ($(filter-out 0 1,$(PQ_HYBRID)),)
$(error PQ_HYBRID must be 1 (link libs/mlkem) or 0/unset)
endif
ifeq ($(PQ_HYBRID),1)
ifeq ($(BACKEND),ip65)
$(error PQ_HYBRID=1 is UCI-only: ip65 has no streaming deframer and ~41 B of overlay, so it cannot carry a hybrid ServerHello)
endif
ifneq ($(BACKEND),uci)
$(error PQ_HYBRID=1 needs BACKEND=uci (got BACKEND=$(BACKEND)))
endif
ifneq ($(USE_NISTCURVES_ONCHIP),1)
$(error PQ_HYBRID=1 needs USE_NISTCURVES_ONCHIP=1 or USE_NISTCURVES_ONCHIP_COMB=1: the uci REU profile does fp_mul row-fetch DMA into mul_dma_lo/hi, which the ML-KEM BSS union claims, and it is not a shipped product)
endif
ifeq ($(TRUST_BUNDLE),1)
$(error TRUST_BUNDLE=1 cannot be combined with PQ_HYBRID=1: the signed bundle (~554 B) does not fit beside the ML-KEM hybrid and the P-384 chain check (ld65 overflows LOADER, CRYPTO_OVERLAY and CRYPTO_HOT). Build the bundle without PQ_HYBRID=1)
endif
CA65FLAGS += -D PQ_HYBRID=1
SIBLING_LIB_ARCHIVES += build/lib/mlkem.a
else
CRYPTO_SRCS_EFFECTIVE := $(filter-out src/crypto/mlkem_link.s src/crypto/pq_hybrid.s,$(CRYPTO_SRCS_EFFECTIVE))
endif

# P-384 post-session chain check (step 4a): the verifier-slot latch, the leaf
# stash and the verifier file. Derived, not a knob: on exactly where
# TRUST_STORE=1 and PQ_HYBRID=1 meet (PQ_HYBRID is already uci + onchip/comb),
# i.e. the two shipped UCI products; every other profile assembles none of it
# and its PRG is byte-identical. The PRG link then runs twice
# (tools/integration/build_verifiers.sh), because the table of verifier-file
# hashes it carries depends on a layout only a first link reveals.
# VERIFIERS_VERSION names the file (VERIFIERS-<product>-<ver>.BIN) and rides
# CA65FLAGS as three numbers, so changing it relinks. There is no version
# string anywhere else in the tree to take it from.
P384_CHAIN :=
P384_DEPS :=
P384_STAMP_TAIL :=
ifeq ($(TRUST_STORE)$(PQ_HYBRID),11)
P384_CHAIN := 1
VERIFIERS_VERSION ?= 0.8.0
ifneq ($(shell printf '%s' '$(VERIFIERS_VERSION)' | grep -Eqx '[0-9]+\.[0-9]+\.[0-9]+' && echo ok),ok)
$(error VERIFIERS_VERSION must be X.Y.Z (got '$(VERIFIERS_VERSION)'))
endif
# The ring carries the build date (tools/integration/build_p384_ring.sh): the
# explicit P384_BUILD_DATE, else HEAD's commit date. Both ride flags.stamp, on
# these two products only (every other profile's stamp is unchanged), so a new
# date or a new commit relinks; an empty date is the loud failure in that script.
P384_EFFECTIVE_DATE := $(or $(P384_BUILD_DATE),$(shell git -C '$(CURDIR)' log -1 --format=%cd --date=format:%Y%m%d HEAD 2>/dev/null))
P384_STAMP_TAIL := ;P384_BUILD_DATE=$(or $(P384_EFFECTIVE_DATE),none)
P384_VF_PRODUCT := $(if $(filter 1,$(USE_NISTCURVES_ONCHIP_COMB)),COMB,ONCHIP)
CA65FLAGS += -D P384_CHAIN=1 -D P384_VF_V1=$(word 1,$(subst ., ,$(VERIFIERS_VERSION))) \
    -D P384_VF_V2=$(word 2,$(subst ., ,$(VERIFIERS_VERSION))) -D P384_VF_V3=$(word 3,$(subst ., ,$(VERIFIERS_VERSION)))
P384_DEPS := src/p384/verifiers.s $(wildcard src/ring/*) cfg/p384-module.cfg cfg/p384-ring.cfg \
    tools/p384_verifiers.py tools/p384_module_pack.py tools/p384_ring_pack.py tools/p384_ring_anchors.py \
    tools/p384_slot.py tools/measure_margins.py \
    tools/integration/build_verifiers.sh tools/integration/build_nistcurves_p384_module.sh \
    tools/integration/build_p384_ring.sh $(wildcard tools/p384_ring/anchors/* tools/p384_ring/test/*)
endif

# #155 phase 2 memory reclaims: code no shipped image reaches is assembled
# out by default. Nothing is deleted; each knob re-arms its piece, and with
# the knobs set the PRG is byte-identical to the pre-reclaim one on every
# profile. Each rides CA65FLAGS as a -D, so flags.stamp sees a flip.
# (KEEP_CRYPTO_SWAP left with the P-384 lane: crypto_swap.s is deleted.)
#   KEEP_X509_PARSE_CERT=1  x509_parse_cert + der_match_oid + OID table +
#                           cert_* BSS in src/der_decode.s (tools/test_x509.py)
#   KEEP_VIEWER=1           src/viewer.s + its boot.s hook on UCI; also
#                           re-armed by HTTPS_BODY_TO_REU / VIEWER_TEST_HELPERS
#   KEEP_WORD32_ALL=1       the uncalled routines in src/crypto/word32.s
RECLAIM_KNOBS := KEEP_X509_PARSE_CERT KEEP_VIEWER KEEP_WORD32_ALL
$(foreach k,$(RECLAIM_KNOBS),$(if $(filter-out 0 1,$($(k))),$(error $(k)=$($(k)): expected 1 (re-arm) or 0/unset)))
CA65FLAGS += $(foreach k,$(RECLAIM_KNOBS),$(if $(filter 1,$($(k))),-D $(k)=1))
# The viewer's only entry is the boot.s hook behind http_body_sink, which
# nothing sets unless HTTPS_BODY_TO_REU does; one symbol gates both files.
# (HTTPS_BODY_TO_REU and VIEWER_TEST_HELPERS are `ifdef` knobs above, so any
# non-empty value counts here too.)
ifneq ($(filter 1,$(KEEP_VIEWER))$(HTTPS_BODY_TO_REU)$(VIEWER_TEST_HELPERS),)
CA65FLAGS += -D VIEWER_LINKED=1
endif

# Per-backend source + object selection.
ifeq ($(BACKEND),ip65)
NET_SRCS := $(IP65_SRCS)
CRYPTO_SRCS := $(CRYPTO_SRCS_EFFECTIVE)
else ifeq ($(BACKEND),uci)
NET_SRCS := $(UCI_SRCS)
CRYPTO_SRCS := $(CRYPTO_SRCS_EFFECTIVE)

else ifeq ($(BACKEND),uci-m3)
# The M3 variant's whole link: no src/crypto, no sibling archives, and only
# the top-level files that have nothing to do with the 6510 TLS. boot.s
# stays first, so the BASIC stub's SYS 2061 lands on `start`.
TOP_SRCS := src/boot.s src/data.s src/exports.s src/http.s src/loadaddr.s \
    src/main.s src/net_abi_asserts.s src/net_err_registry_asserts.s \
    src/reu_exec.s src/viewer.s
NET_SRCS := src/net/uci-m3/net.s src/net/uci-m3/m3_cmd.s \
    src/net/uci-m3/net_manifest.s
CRYPTO_SRCS :=
CRYPTO_SHARED_SRCS :=
SIBLING_LIB_ARCHIVES :=
else
$(error Unknown BACKEND=$(BACKEND); expected ip65, uci or uci-m3)
endif

TOP_OBJS    := $(patsubst src/%.s,build/%.o,$(TOP_SRCS))
CRYPTO_OBJS := $(patsubst src/%.s,build/%.o,$(CRYPTO_SRCS))
CRYPTO_SHARED_OBJS := $(patsubst src/%.s,build/%.o,$(CRYPTO_SHARED_SRCS))
NET_OBJS    := $(patsubst src/%.s,build/%.o,$(NET_SRCS))

ALL_OBJS := $(TOP_OBJS) $(CRYPTO_OBJS) $(CRYPTO_SHARED_OBJS) $(NET_OBJS)

PRG    := build/c64-https.prg
LABELS := build/labels.txt
# Everything one link writes; LD65FLAGS' -Ln/-m/--dbgfile read these same names.
# Issue #220: both parse-time invalidations below delete ALL of these, not
# just the PRG, so a .map / labels.txt / .dbg can never outlive the image it
# describes — an absent map is honest, a stale one still parses fine.
LINK_MAP     := build/c64-https.map
LINK_DBG     := build/c64-https.dbg
# The p384-module products describe one specific PRG (they embed its slot
# address and pristine bytes), so they die with it: a stale set next to another
# product's PRG would be loaded by tools/test_p384_module.py as if it matched.
# The p384-ring outputs (and its ring-build/ work files) die with it too.
P384_OUTPUTS := $(addprefix build/p384/,p384-module.json p384-module.inc p384-module.slot \
                    p384-module.ring p384-module.map p384-module.lbl p256-slot.pristine \
                    p384-ring.json p384-ring.inc p384-ring.bin p384-ring-test.bin p384-ring-test.data \
                    ring-build/build_date.txt ring-build/anchors-prod.inc ring-build/anchors-test.inc \
                    ring-build/prod/* ring-build/test/* \
                    verifiers.inc verifiers.o VERIFIERS-*.BIN pass1/* pass1/mod/*)
LINK_OUTPUTS := $(PRG) $(LABELS) $(LINK_MAP) $(LINK_DBG) $(P384_OUTPUTS)

.PHONY: all link run clean ip65-libs ip65-blob package package-verify package-m3-demo p384-module p384-ring verifiers

all: $(PRG)

ifeq ($(BACKEND),ip65)
PRG_DEPS := $(ALL_OBJS) $(IP65_BIN) $(SIBLING_LIB_ARCHIVES)
else ifeq ($(BACKEND),uci)
PRG_DEPS := $(ALL_OBJS) $(SIBLING_LIB_ARCHIVES)
else
PRG_DEPS := $(ALL_OBJS)
endif
PRG_DEPS += $(COLD_HASH)

# Issue #128: the recipe removes the old image BEFORE linking. ld65 writes
# nothing when a memory area overflows, so without this a failed link silently
# leaves the PREVIOUS build/c64-https.prg on disk — and every rig loads that
# path by name (tools/uci/rig_https_wiki.py:135). The operator then runs a
# stale image carrying the OLD HTTPS_HOST and reports "the build knob did
# nothing" instead of "the build failed". Absence is the honest state after a
# failure. (-rf, not -f: after a FAILED chain build pass1/mod holds directories,
# which a plain `rm -f` refuses, and the next build died on its own cleanup.)
#
# Kept OUT of the recipe deliberately: make echoes recipe comment lines, so
# prose sitting there lands in every build's stdout — and this prose contains
# the word "overflows", which is exactly what scripts grep the build output
# for. That cost me a full five-profile false FAIL while writing this.
$(PRG): $(PRG_DEPS) $(P384_DEPS)
	@mkdir -p build
	@rm -rf $@ $(P384_OUTPUTS)
ifdef P384_CHAIN
	CA65='$(CA65)' LD65='$(LD65)' CA65FLAGS='$(CA65FLAGS)' LD65_BASE='-C $(CFG)' \
	  LD65FLAGS='$(LD65FLAGS)' PRG='$@' LABELS='$(LABELS)' LINK_MAP='$(LINK_MAP)' LINK_DBG='$(LINK_DBG)' \
	  OBJS='$(ALL_OBJS)' LIBS='$(SIBLING_LIB_ARCHIVES)' PRODUCT='$(P384_VF_PRODUCT)' \
	  VERSION='$(VERIFIERS_VERSION)' STORE_DIR='$(TRUST_STORE_DIR)' COLD_HASH='$(COLD_HASH)' \
	  bash tools/integration/build_verifiers.sh
else
	$(LD65) $(LD65FLAGS) -o $@ $(ALL_OBJS) $(SIBLING_LIB_ARCHIVES)
ifdef COLD_HASH
	python3 $(COLD_HASH) $@ $(LABELS) || { rm -f $@; exit 1; }
endif
endif
	# Rewrite ca65 label format `al XXXXXX .name` -> VICE format `al C:XXXX .name`
	# so the c64-test-harness Labels.from_file() reader can parse it.
	sed -i '' 's/^al 00\([0-9a-fA-F]\{4\}\) /al C:\1 /' $(LABELS)
	# Every-profile invariant: both siblings read sqtab_lo/hi through
	# their OWN equates BAKED to $$BC00/$$BE00 (LIB_SHARED_SQTAB_BASE in
	# build_x25519.sh, and in build_nistcurves_p256.sh on the onchip
	# profiles), while src/data.s's labels land wherever ld65 puts
	# TABLES_BSS. Drift is neither a link nor a boot failure, just every
	# multiply reading the wrong memory.
	@grep -q '^al C:BC00 \.sqtab_lo' $(LABELS) || \
		{ echo 'ERROR: sqtab_lo is not at $$BC00 — TABLES_BSS layout drifted; realign LIB_SHARED_SQTAB_BASE in tools/integration/build_x25519.sh and build_nistcurves_p256.sh'; \
		  grep ' \.sqtab_lo$$' $(LABELS); exit 1; }
	@la=$$(od -An -tu1 -N2 $@ | awk 'NR==1 {print $$1 + 256 * $$2}'); \
	 end=$$(( la + $$(wc -c < $@) - 3 )); \
	 if [ $$end -ge 53248 ] && [ $$la -le 57343 ]; then \
	   echo "ERROR: $@ loads $$(printf '$$%04X-$$%04X' $$la $$end), into the I/O page at \$$D000-\$$DFFF: a KERNAL LOAD would store into the chip registers (#288, tools/check_prg_io_range.py)"; \
	   rm -f $@; exit 1; fi
ifeq ($(TRUST_RELEASE)$(TRUST_BUNDLE),11)
	@python3 tools/check_release_key.py $@ || { rm -f $@; exit 1; }
endif


link: $(PRG)

# Each object also writes build/%.d: ca65's own list of every .include and
# .incbin it read, plus an empty rule per file so a deleted .inc does not
# fail the build. Included at the end of this file (after `all`, which must
# stay the default goal), so an edit to any .inc rebuilds the objects
# that read it. --create-dep is not in CA65FLAGS: it changes no
# object byte. flags.stamp carries a DEPFILES line instead, so a tree built
# before this rule (objects, no .d) is rebuilt once rather than trusted.
build/%.o: src/%.s
	@mkdir -p $(dir $@)
	$(CA65) $(CA65FLAGS) --create-dep $(@:.o=.d) -o $@ $<

# src/net/ip65/ip65_blob.s pulls the prebuilt ip65 image in with a ca65
# `.incbin`, which make cannot see until ip65_blob.d exists. Without this edge
# make is free to assemble ip65_blob.s before the $(IP65_BIN) rule has
# run, and from a clean build/ it does exactly that — failing with
# "Cannot open include file '../../../ip65-build/ip65-c64.bin'" even
# though the very same `make` invocation builds the blob a few targets
# later. That is the fresh-clone failure in issue #89. Stating the edge
# explicitly forces the correct order; it changes no output bytes. Keep it
# even with ip65_blob.d: the .d names the blob by absolute path, so it never
# matches this relative target.
# (Only meaningful under BACKEND=ip65 — the UCI build never assembles
# this object, and never requests $(IP65_BIN).)
build/net/ip65/ip65_blob.o: $(IP65_BIN)

# build/flags.stamp — the whole build-flag set, as a tracked dependency.
#
# make tracks source mtimes, not the command line, so `make BACKEND=uci` on a
# tree assembled as ip65 rebuilt nothing and linked whatever objects were
# lying around. `make clean` after any flag change WAS the documented remedy,
# and it was a rule that only had to be forgotten once: the result is not an
# error but a MIXED LINK, with exit status 0. (That is the world this block
# replaced. CLAUDE.md and README.md now document the stamp instead, and no
# longer tell you to `make clean` after a flag change.)
#
# Measured 2026-08-30, from a UCI onchip tree with no `make clean`. The
# hashes are that day's tree and the then-current default host; they are the
# shape of the evidence, not values to reproduce today:
#
#     make BACKEND=uci USE_NISTCURVES_ONCHIP=1 HTTPS_SNI=www.foo.invalid
#       -> d1b63508...   (mixed)
#     make clean; make <the same flags>
#       -> a65fff60...   (correct)
#
# HTTPS_SNI= feeds two consumers: the string travels in build/https_host.inc
# below (which invalidates boot.o), and a non-empty value also adds
# -D HTTPS_SNI_OVERRIDE=1, which src/http.s reads. Nothing invalidated
# http.o, so the image carried the SNI string and never ran the override —
# indistinguishable from not passing the flag. The PRG hash changed and the
# name grepped out of the image, so only a diff against a cleaned build could
# see it; it cost a full false negative on issue #141 (whose narrower fix,
# adding build/http.o to the https_host.inc rm below, this subsumes).
#
# The mechanism is the one issue #128 already proved out for the target
# strings, widened to the flag set: write the flags to a stamp file, content-
# compare it during Makefile EXPANSION, and on a change DELETE the objects
# and the PRG. Parse time, not a recipe, and absence, not a timestamp —
# both for the reasons spelled out in the https_host.inc block below, which
# is the load-bearing part of this design and is worth reading before
# touching either block.
#
# What is stamped is the fully expanded ca65 and ld65 command lines, not a
# hand-kept list of knob names: every flag that reaches the toolchain does so
# through CA65FLAGS or LD65FLAGS (which carries $(CFG), hence BACKEND and the
# onchip/comb cfg variants), so a new knob added at the top of this file is
# covered on the day it is written. The cfg's CONTENT is stamped too (an edit
# to the file moves no command line). The archive list and the three exported
# X25519 segment names are added because they steer build inputs without
# appearing on either command line.
#
# NOT stamped, deliberately: HTTPS_HOST / HTTPS_PATH / HTTPS_SNI's string
# values. They reach ca65 through build/https_host.inc, which invalidates
# boot.o + http.o instead of the whole tree — issue #128's no-`make clean`
# ergonomic, which certificate pinning (#155) is about to depend on. A
# non-empty HTTPS_SNI does change CA65FLAGS, so the presence of the override
# is stamped even though the name in it is not.
#
# Cost of a false positive here is one full rebuild (~0.4 s); cost of a false
# negative is the incident above. tools/test_build_flags_stamp.py pins both
# directions.
#
# One consequence worth knowing: CA65FLAGS carries two $(abspath ...)
# `.incbin` roots, so the stamp is absolute-path-bearing and moving a
# checkout forces one rebuild. That is the honest answer — a moved tree IS a
# different `.incbin` root, which is the bug issue #116 chased through agent
# worktrees — and it is why the file is not comparable between machines.
FLAGS_STAMP := build/flags.stamp

# Issue #174: -n / -q / -t must not mutate the tree.
#
# Both invalidation blocks below run inside a $(shell ...) during PARSE, which
# is the whole point (see the comments on each) — but it also means -n cannot
# suppress them. `-n` suppresses RECIPES; it does not suppress $(shell). So
# `make -n` with a flag set that differed from the stamp used to delete every
# object and the PRG, exit 0, and say nothing. One such probe destroyed a
# working tree on 2026-08-31, and `make -npq` is what shell tab-completion runs
# to enumerate targets.
#
# Finding the single-letter options is the whole difficulty, and the obvious
# answer is WRONG. `$(firstword $(MAKEFLAGS))` holds the letter bundle only
# when no long option is present; long options arrive as their own `--word`s
# and push the letters elsewhere. Measured on GNU Make 3.81 (macOS):
#
#     make                              ->  []
#     make -n                           ->  [n]
#     make --dry-run                    ->  [n]
#     make -npq                         ->  [qpn]
#     make -n --no-print-directory      ->  [ --no-print-directory -n]
#     make --no-print-directory --warn-undefined-variables
#                                       ->  [ --warn-undefined-variables - --no-print-directory]
#
# `--no-print-directory` contains an `n` AND a `t`; `--warn-undefined-variables`
# an `n` — so searching the first word calls a REAL build a dry run, skips the
# invalidation, and the link reuses the previous profile's objects: the mixed
# link this whole mechanism exists to prevent, at exit 0. And the letters are
# not first, nor undashed, when a long option is present, so
# `$(filter-out -%,$(firstword ...))` re-opens #174 on
# `make -n --no-print-directory`. Both were measured, both directions.
#
# Nor is $(MAKEFLAGS) itself trustworthy: it is an ordinary variable, and
# under `-e` the environment's TEXT replaces make's parse of it on 3.81:
#
#     MAKEFLAGS=--dry-run make -e       ->  MAKEFLAGS=[--dry-run]  MFLAGS=[-ne]
#     MAKEFLAGS=--t make -e             ->  MAKEFLAGS=[--t]        MFLAGS=[-te]
#
# Both are dry runs the word scan read as real builds — and deleted the tree.
# Recognising the long spellings instead is a losing game (--dry-run,
# --just-print, --recon, --question, --touch, and every unambiguous prefix,
# which differ between versions: 3.81 takes `--t` as --touch, 4.4.1 calls
# it ambiguous). So read $(MFLAGS): make rebuilds it from its own option
# table, the environment cannot replace it (not even under -e), and its
# letter bundle is always dash-prefixed. Nor does it carry 4.x's `-- VAR=value`
# tail: on 4.4.1 $(MAKEFLAGS) for `make HTTPS_HOST=en.wikipedia.org` ends in
# that assignment, whose `n` and `t` the word scan read as a dry run (its
# `%=%` filter never matched: a pattern takes one `%`), so a real retarget
# skipped every invalidation.
#
#     3.81:  make -n --no-print-directory  ->  [- --no-print-directory -n]
#     4.4.1: make -n --no-print-directory  ->  [-n --no-print-directory]
#     4.4.1: make -j4 -O -I inc_nt         ->  [-Iinc_nt -j4 -Otarget]
#
# The last row is the 4.x trap: options that take an argument get their own
# `-<letter><arg>` word, and `-Otarget` has a `t`, `-Iinc_nt` an `n` and a
# `t`. So drop `--` words and every word led by an argument-taking option
# letter, then strip the dash. A bare `-` word patsubsts to empty and drops
# out.
#
# MFLAGS is make's state AT PARSE TIME, and a COMMAND-LINE `MAKEFLAGS=` is
# only decoded after the makefiles are read: `make MAKEFLAGS=--dry-run` is a
# dry run (its recipes do not run, on 3.81 and 4.4.1) while MFLAGS is still
# empty, and `make -n MAKEFLAGS=` empties $(MAKEFLAGS) while it dry-runs.
# No parse-time predicate can see the first, and a command-line MFLAGS= is
# user text by definition, so both assignments are refused outright. A
# parent make passes both through the environment, which stays allowed.
#
# Testing for `n` alone is not enough — `make -q` is equally destructive and
# equally a dry run, and `-t` is the third. Every parse-time stamp block
# below gates on MAKE_DRY_RUN and nothing else.
$(foreach v,MFLAGS MAKEFLAGS,$(if $(filter command override,$(firstword $(origin $(v)))),\
    $(error $(v) is assigned by hand ($(origin $(v))). The #174 dry-run guard cannot see options passed that way; pass them as options)))
# MAKE_OPT_LETTERS is set near the top (the -e refusal needs it first).
MAKE_DRY_RUN := $(strip \
    $(findstring n,$(MAKE_OPT_LETTERS)) \
    $(findstring q,$(MAKE_OPT_LETTERS)) \
    $(findstring t,$(MAKE_OPT_LETTERS)))

# Issue #220: a goal set made ONLY of these skips BOTH parse-time blocks —
# no compare, no stamp write, no deletion (`make clean ip65-libs` skips too).
# The compare runs before goal selection, so a flagless `make ip65-libs`
# after a comb build used to delete every object and the PRG of a build it
# never touched. Exact, not a #174-style guess: ip65-libs/ip65-blob write
# nothing under build/, so the stamp still describes the objects beside it;
# clean deletes build/ stamps and all, so nothing is left to go stale. A
# CLOSED allowlist, and any other goal in the set (`make ip65-libs all`)
# takes the ordinary invalidating path, which is the safe direction.
STAMP_EXEMPT_GOALS := clean ip65-libs ip65-blob
STAMP_SKIP := $(if $(MAKECMDGOALS),$(if $(filter-out $(STAMP_EXEMPT_GOALS),$(MAKECMDGOALS)),,skip))

# Under a dry run each block below still runs its COMPARE — it just reports
# instead of acting, so `make -n` stays an honest answer to "what would a build
# do?" rather than silently printing "nothing to be done". The dry-run compare
# writes nothing at all: the body goes down a pipe into `cmp -`, so not even
# build/ is created. A missing stamp (or a missing build/) reads as "differs",
# which is correct — a real build would invalidate there too.
#
# The one thing a guard must NOT do is weaken #159. Every non-dry-run
# invocation is byte-for-byte unchanged, so the invalidation stays
# unconditional and immediate for real builds, and CLAUDE.md's #128
# no-`make clean` exemption for HTTPS_HOST/HTTPS_PATH stands as documented.

# One line, so it can serve both the parse-time compare and the recovery rule
# below. Single-quoted: no value here may contain a single quote.
# The toolchain by CONTENT: each tool's resolved binary and its sha256
# (tools/integration/toolchain_id.sh). CA65=/LD65= above record only the
# command, and /opt/homebrew/bin/ca65 is a symlink a `brew upgrade` retargets
# without changing it. One $(shell) per parse, shared with the sibling
# digests below.
TOOLCHAIN_ID := $(shell bash tools/integration/toolchain_id.sh \
    'CA65=$(or $(CA65),ca65)' 'AR65=$(or $(AR65),ar65)' 'LD65=$(or $(LD65),ld65)')

# The linker cfg by CONTENT: LD65FLAGS carries only its NAME, so an edit to
# the selected cfg moved nothing the stamp saw and the PRG stayed "up to date".
# Content, not an mtime or a $(CFG) prerequisite: 3.81's 1-second mtimes.
CFG_SHA256 := $(firstword $(shell (sha256sum $(CFG) 2>/dev/null || shasum -a 256 $(CFG)) 2>/dev/null))

FLAGS_STAMP_BODY := printf '%s\n' \
    'c64-https build flags. Generated by the Makefile; do not edit.' \
    'A change to any line deletes every object and the PRG at parse time.' \
    'Target strings (HTTPS_HOST/HTTPS_PATH/HTTPS_SNI) live in the separate' \
    'build/https_host.inc stamp, which invalidates less. See the Makefile.' \
    'CA65=$(CA65)' \
    'LD65=$(LD65)' \
    'TOOLCHAIN=$(TOOLCHAIN_ID)' \
    'BACKEND=$(BACKEND)' \
    'CA65FLAGS=$(CA65FLAGS)' \
    'LD65FLAGS=$(LD65FLAGS)' \
    'CFG_SHA256=$(CFG_SHA256)' \
    'OBJECTS=$(ALL_OBJS)' \
    'SIBLING_LIB_ARCHIVES=$(SIBLING_LIB_ARCHIVES)' \
    'X25519_SEG_FE25519=$(X25519_SEG_FE25519)' \
    'X25519_SEG_LADDER=$(X25519_SEG_LADDER)' \
    'X25519_SEG_REU=$(X25519_SEG_REU)' \
    'DEPFILES=ca65 --create-dep$(P384_STAMP_TAIL)'

ifeq ($(STAMP_SKIP),)
ifeq ($(MAKE_DRY_RUN),)
_ := $(shell mkdir -p build; \
             $(FLAGS_STAMP_BODY) > $(FLAGS_STAMP).tmp; \
             if cmp -s $(FLAGS_STAMP).tmp $(FLAGS_STAMP); then \
                 rm -f $(FLAGS_STAMP).tmp; \
             else \
                 mv $(FLAGS_STAMP).tmp $(FLAGS_STAMP); \
                 rm -rf $(ALL_OBJS) $(LINK_OUTPUTS); \
             fi)
else
# -n / -q / -t: compare and report, mutate nothing. See MAKE_DRY_RUN above.
ifneq ($(shell $(FLAGS_STAMP_BODY) 2>/dev/null | cmp -s - $(FLAGS_STAMP) >/dev/null 2>&1 || echo differs),)
$(warning DRY RUN (-$(MAKE_OPT_LETTERS)): build inputs (flags or object list) differ from $(FLAGS_STAMP).)
$(warning   A real build would rewrite the stamp and delete every object and $(LINK_OUTPUTS))
$(warning   at parse time. NOTHING was deleted; the tree is untouched.)
endif
endif

# Order-only: the deletion above is what actually invalidates, and it has
# already happened by the time make reads this edge. The edge states the
# relationship for anyone reading the graph, and keeps the stamp from being
# a file the graph does not know about. A NORMAL prerequisite would make
# every object depend on the stamp's mtime — a 1-second-resolution
# comparison, which is exactly what this design exists not to rely on.
$(ALL_OBJS): | $(FLAGS_STAMP)
endif

# Recovery rule for the order-only edge. Normally unreachable: the block
# above writes the stamp during parse, so by the time make looks the file is
# there (and if it had been deleted by hand, the compare above already
# treated that as a change and cleared the objects). It exists so the edge
# can never fail a build with "no rule to make target" — the failure mode
# `make clean all` still has for build/https_host.inc, which predates this
# and is left alone.
$(FLAGS_STAMP):
	@mkdir -p build
	@$(FLAGS_STAMP_BODY) > $@

# The sibling archives' inputs: what each build/lib archive was built FROM.
#
# The archive rules below used to name no sibling source at all (the
# nistcurves ones named nothing, x25519.a only its wrapper and the flags
# stamp), so once an archive existed, no edit under libs/ and no submodule
# pin move ever rebuilt it: `make` answered "Nothing to be done" and the
# PRG kept linking the OLD crypto at exit 0. A pin bump is exactly that
# edit, so this was a silent-stale-crypto hole, not a convenience gap.
#
# Same shape as build/flags.stamp, for the same reason: a CONTENT digest
# (tools/integration/sibling_src_digest.sh: gitlink, checked-out commit,
# wrapper script hashes, one sha256 over every source file) is compared at
# parse time, and a change DELETES the archives it feeds plus the link
# outputs. Absence, not an mtime, so a same-second edit cannot hide. The
# wrapper's own hash is in the digest, so a CONTRACT_DEFINES edit in
# build_nistcurves_p256.sh rebuilds too. Same #174 dry-run and #220
# exempt-goal rules as the flags stamp; ~0.1 s per sibling per parse.
#
# Deleting our archive only re-runs the wrapper. The nistcurves wrapper
# then drives upstream's own make, which is mtime-based and keeps its
# objects in libs/nistcurves/build (outside `make clean`), so it passes
# `-B` there -- see build_nistcurves_p256.sh.
# The toolchain rides in the environment so the digest records what the
# wrappers will run: flags.stamp holds it too, but that stamp deletes only
# objects, and a different assembler must rebuild these archives as well.
SIBLING_DIGEST = TOOLCHAIN_ID='$(TOOLCHAIN_ID)' bash tools/integration/sibling_src_digest.sh

# $(1) stamp, $(2) submodule, $(3) wrapper scripts, $(4) files to delete
define SIBLING_SRC_CHECK
ifeq ($$(MAKE_DRY_RUN),)
_ := $$(shell mkdir -p build/lib; \
              $$(SIBLING_DIGEST) $(2) $(3) > $(1).tmp; \
              if cmp -s $(1).tmp $(1); then \
                  rm -f $(1).tmp; \
              else \
                  mv $(1).tmp $(1); \
                  rm -rf $(4) $$(LINK_OUTPUTS); \
              fi)
else
ifneq ($$(shell $$(SIBLING_DIGEST) $(2) $(3) 2>/dev/null | cmp -s - $(1) >/dev/null 2>&1 || echo differs),)
$$(warning DRY RUN (-$$(MAKE_OPT_LETTERS)): $(2) sources differ from $(1).)
$$(warning   A real build would delete $(4) and $$(LINK_OUTPUTS). NOTHING was deleted.)
endif
endif
endef

ifeq ($(STAMP_SKIP),)
$(eval $(call SIBLING_SRC_CHECK,build/lib/x25519.src.stamp,libs/x25519,\
    tools/integration/build_x25519.sh,\
    build/lib/x25519.a build/lib/x25519.sizes.txt build/lib/x25519_staging))
$(eval $(call SIBLING_SRC_CHECK,build/lib/sha2.src.stamp,libs/sha2,\
    tools/integration/build_sha2.sh,\
    build/lib/sha2.a build/lib/sha2.sizes.txt build/lib/sha2_build))
$(eval $(call SIBLING_SRC_CHECK,build/lib/nistcurves.src.stamp,libs/nistcurves,\
    tools/integration/build_nistcurves_p256.sh,\
    build/lib/nistcurves-*))
ifeq ($(PQ_HYBRID),1)
$(eval $(call SIBLING_SRC_CHECK,build/lib/mlkem.src.stamp,libs/mlkem,\
    tools/integration/build_mlkem.sh,\
    build/lib/mlkem.a build/lib/mlkem.sizes.txt build/lib/mlkem_staging))
endif
endif

# src/boot.s pulls the HTTPS target hostname from this generated include
# (see the HTTPS_HOST block near the top). The content compare leaves the
# file's mtime alone when the value is unchanged, so boot.o is NOT rebuilt
# in that case.
#
# The "LINK step keeps the repo-wide same-second caveat ... check the PRG
# hash when a build matters" note that used to stand here is RETIRED for
# this flag: that caveat was the #128 bug, not a fact of life, and the
# parse-time invalidation below closes it. It is retired for BACKEND= and
# the rest of the flag set too, since build/flags.stamp above gives them the
# same hook — but the two stamps invalidate at different grains on purpose,
# and only this one is cheap enough to fire on every retarget.
# Issue #128: the target strings are resolved at PARSE time, not in a recipe.
#
# This flag is documented as not needing `make clean`, so it has to be right
# without one — and two earlier shapes of this rule were not:
#
#   1. Delete boot.o only. macOS ships GNU Make 3.81, which compares mtimes at
#      1-second resolution, so a boot.o rebuilt in the same second as the
#      previous link is NOT newer than the PRG and the link is skipped. `make`
#      then `make HTTPS_HOST=<other>` back-to-back printed nothing, exited 0,
#      and left a PRG still carrying the OLD host. That is precisely "the
#      wikipedia build still connects to the default host".
#
#   2. Delete boot.o AND the PRG from inside the recipe. Worse: make stats its
#      targets before this recipe runs and caches the result, so it used the
#      cached "PRG exists, same second" view and skipped the link anyway —
#      leaving NO PRG at all, still exit 0. Verified both times.
#
# Doing the compare-and-invalidate during Makefile expansion runs it before
# make builds its file database, so the deletion is visible to the dependency
# graph. Absence is not a timestamp comparison, which is the whole point:
# nothing here can be defeated by two files sharing a second.
# The pin line is emitted only when a pin is set, so an unpinned build's
# header is unchanged byte for byte.
# Likewise the trust-store path line, emitted only under TRUST_STORE=1.
# ca65 strings have no escape for `"`, so it is spliced in as the byte $22.
HTTPS_COMMA := ,
https_ca65_word = '$(subst ','\'',$(subst ","$(HTTPS_COMMA) $$22$(HTTPS_COMMA) ",$(value $(1))))'
HTTPS_TARGET_INC_BODY := printf '.define HTTPS_HOST_STR "%s"\n.define HTTPS_PATH_STR "%s"\n.define HTTPS_SNI_STR "%s"\n$(if $(HTTPS_PIN_BYTES),.define HTTPS_PIN_SPKI_BYTES %s\n)$(if $(TRUST_STORE_PATH),.define TRUST_STORE_PATH_STR "%s"\n.define TRUST_STORE_DIR_STR "%s"\n)' \
                    $(call https_ca65_word,HTTPS_HOST) $(call https_ca65_word,HTTPS_PATH) $(call https_ca65_word,HTTPS_SNI) $(if $(HTTPS_PIN_BYTES),'$(HTTPS_PIN_BYTES)') $(if $(TRUST_STORE_PATH),'$(TRUST_STORE_PATH)' '$(TRUST_STORE_DIR)')

ifeq ($(STAMP_SKIP),)
ifeq ($(MAKE_DRY_RUN),)
# $(shell) reports no status on 3.81, so success is a word it must print. The
# objects go before the .inc is replaced, so a failure part-way is redone.
HTTPS_INC_STATUS := $(shell mkdir -p build && \
             $(HTTPS_TARGET_INC_BODY) > build/https_host.inc.tmp && \
             if cmp -s build/https_host.inc.tmp build/https_host.inc; then \
                 rm -f build/https_host.inc.tmp; \
             else \
                 rm -rf build/boot.o build/http.o build/cert_pin.o build/net/uci/trust_store.o $(LINK_OUTPUTS) && \
                 mv build/https_host.inc.tmp build/https_host.inc; \
             fi && echo ok)
ifneq ($(HTTPS_INC_STATUS),ok)
$(error could not generate build/https_host.inc from HTTPS_HOST / HTTPS_PATH / HTTPS_SNI (see above); not building with the previous target)
endif
else
# -n / -q / -t: compare and report, mutate nothing. See MAKE_DRY_RUN above.
ifneq ($(shell $(HTTPS_TARGET_INC_BODY) 2>/dev/null | cmp -s - build/https_host.inc >/dev/null 2>&1 || echo differs),)
$(warning DRY RUN (-$(MAKE_OPT_LETTERS)): target strings differ from build/https_host.inc.)
$(warning   A real build would delete build/boot.o, build/http.o, build/cert_pin.o, build/net/uci/trust_store.o and $(LINK_OUTPUTS) at parse)
$(warning   time. NOTHING was deleted; the tree is untouched.)
endif
endif
endif

# build/http.o joins boot.o here (issue #141). src/http.s is the second
# consumer of an HTTPS_SNI= change: it carries the .ifdef
# HTTPS_SNI_OVERRIDE prologue that copies https_sni_override into
# tls_hostname. It does NOT .include the generated header — the string
# itself is boot.s's, and http.s only .imports the label — so this edge is
# insurance, not the fix: what closed the mixed link is build/flags.stamp
# above, which moves on the empty -> non-empty transition because that
# transition adds -D HTTPS_SNI_OVERRIDE=1 to CA65FLAGS. The edge is here so
# that the two objects that KNOW about the target strings invalidate as a
# pair, whichever of them grows a direct dependency next.
build/boot.o build/http.o build/cert_pin.o: build/https_host.inc
build/net/uci/trust_store.o: build/https_host.inc
# Only reached when the parse-time write above did not run (a -n/-q/-t dry
# run on a tree that has never built): the same write, as a recipe, so a
# dry run of a fresh checkout answers instead of dying "No rule to make".
build/https_host.inc:
	@mkdir -p build
	$(HTTPS_TARGET_INC_BODY) > $@

# The trust-bundle key (#155 phase 2, L3) gets the same content-compared
# copy, build/trust_key.inc: a different key or floor rebuilds exactly
# trust_bundle.o, whatever the .inc's mtime.
ifeq ($(TRUST_BUNDLE),1)
ifeq ($(STAMP_SKIP),)
ifeq ($(MAKE_DRY_RUN),)
_ := $(shell mkdir -p build; \
             if ! cmp -s '$(TRUST_BUNDLE_KEY_INC)' build/trust_key.inc; then \
                 cp '$(TRUST_BUNDLE_KEY_INC)' build/trust_key.inc; \
                 rm -rf build/net/uci/trust_bundle.o $(LINK_OUTPUTS); \
             fi)
endif
endif
build/net/uci/trust_bundle.o: build/trust_key.inc
# Only reached when the parse-time copy did not run (a -n/-q/-t dry run on
# a tree that has never staged the key): the same copy, as a recipe.
build/trust_key.inc: $(TRUST_BUNDLE_KEY_INC)
	@mkdir -p build
	cp '$<' $@
endif

# Phase C.4: c64-nist-curves P-256 archive — replaces the in-tree ECDSA
# P-256 primitives (ecdsa_{curve,fp,mod,points}.s) with the sibling's
# variable-base scalar mul + packaged ecdsa_verify_256. Always-resident;
# linked into the PRG under BOTH backends. See the build script for the
# full stripped-symbol list and the dispatcher (src/crypto/ecdsa_verify.s)
# for the 160-byte BE struct packing that bridges TLS to the sibling.
build/lib/nistcurves-p256.a:
	@mkdir -p build/lib
	bash tools/integration/build_nistcurves_p256.sh reu

# Onchip turbo-profile variant (issue #69). Same wrapper, onchip mode:
# builds upstream lib-p256-verify-onchip and rebuilds mul_8x8_onchip.o
# with the SHARED_* consumer defines + LIB_SHARED_SQTAB_BASE=$BC00.
build/lib/nistcurves-p256-onchip.a:
	@mkdir -p build/lib
	bash tools/integration/build_nistcurves_p256.sh onchip

# Comb-accelerated onchip variant: full onchip archive trimmed to the
# P-256 comb verify set (comb ecdsa256 + points256_comb + Lim-Lee data).
build/lib/nistcurves-p256-onchip-comb.a:
	@mkdir -p build/lib
	bash tools/integration/build_nistcurves_p256.sh onchip-comb

# libs/x25519 X25519 archive (issue #245), linked into every build. Rebuilt
# when the wrapper or the flags stamp changes: the stamp carries the
# X25519_SEG_* routing knobs, which change the archive's segment names.
build/lib/x25519.a: tools/integration/build_x25519.sh $(FLAGS_STAMP)
	@mkdir -p build/lib
	bash tools/integration/build_x25519.sh

# libs/sha2 SHA-256 archive, linked into every 6510 TLS build. Rebuilt when
# the wrapper changes; SIBLING_SRC_CHECK deletes it on any libs/sha2 change.
build/lib/sha2.a: tools/integration/build_sha2.sh $(FLAGS_STAMP)
	@mkdir -p build/lib
	bash tools/integration/build_sha2.sh

# libs/mlkem ML-KEM-768 archive (PQ_HYBRID=1 only). Rebuilt when the wrapper
# or the flags stamp changes; the SIBLING_SRC_CHECK above deletes it on any
# libs/mlkem source or pin change.
build/lib/mlkem.a: tools/integration/build_mlkem.sh $(FLAGS_STAMP)
	@mkdir -p build/lib
	bash tools/integration/build_mlkem.sh

# Build ip65 object libraries from the submodule. Required once per fresh
# clone — the submodule ships sources, and the ip65-blob link below needs
# the .lib archives this target produces. Re-run when the submodule moves.
ip65-libs:
	cd $(IP65_DIR) && $(MAKE) -C ip65 && $(MAKE) -C drivers

# Build the ip65 binary blob (ip65-build/ip65-c64.bin). The file is a
# gitignored build artifact (.gitignore: ip65-build/*.bin), NOT committed.
# `all` depends on it under BACKEND=ip65, so a normal `make` builds it once
# and then reuses it — `clean` only removes build/, so it survives.
ip65-blob: $(IP65_BIN)

# #309: the blob's inputs are its stub, its cfg and BOTH ip65 archives. They
# used to be only the first two, so a rebuilt lib or a same-second cfg edit
# left the blob (and, through .incbin, the PRG) stale at "Nothing to be done".
#   - Missing archive: the empty rule below fails the build naming it, with
#     the fix, instead of ld65's "Input file ... not found" from inside a cd.
#   - Archive newer than the blob: an ordinary prerequisite relinks it.
#   - Content (same-second edits, a pin move that keeps mtimes): the digest
#     below, in the #305 shape -- compared at PARSE time, and a change deletes
#     the blob, its object and the link outputs. Absence, not an mtime.
# c64.lib lives in the cc65 install and is deliberately NOT hashed: the digest
# carries TOOLCHAIN_ID (ca65/ld65 resolved binary + sha256), which moves
# whenever the install does; locating the file would need ld65's search path.
# BACKEND=ip65 only: a UCI build never reads or requires the ip65 tree.
# `clean` and `ip65-libs` skip it (#220: they must not mutate anything), the
# dry-run flags compare and warn only (#174). A maintenance-only goal set
# (`make ip65-blob`, possibly over a UCI tree) deletes just the blob and its
# object, never the link outputs (#220). ip65-c64.stamp is gitignored.
IP65_LIBS         := $(IP65_DIR)/ip65/ip65_tcp.lib $(IP65_DIR)/drivers/ip65_c64.lib
IP65_BLOB_STAMP   := $(IP65_BUILD)/ip65-c64.stamp
IP65_BLOB_OBJ     := build/net/ip65/ip65_blob.o
# ld65's own search-path environment (LD65_LIB, LD65_OBJ, CC65_HOME) can
# swap c64.lib without moving TOOLCHAIN_ID, so it rides in the digest too.
IP65_BLOB_STAMP_BODY := { printf 'TOOLCHAIN=%s\n' '$(TOOLCHAIN_ID)'; \
    printf 'LD65_ENV=%s|%s|%s\n' '$(LD65_LIB)' '$(LD65_OBJ)' '$(CC65_HOME)'; \
    for f in $(IP65_BUILD)/ip65_stub.s $(IP65_BUILD)/ip65.cfg $(IP65_LIBS); do \
        (sha256sum $$f 2>/dev/null || shasum -a 256 $$f 2>/dev/null || echo "$$f MISSING"); \
    done; }
IP65_BIN_STAMP    := $(IP65_BUILD)/ip65-c64-bin.stamp
IP65_BIN_SHA      := (sha256sum $(IP65_BIN) 2>/dev/null || shasum -a 256 $(IP65_BIN))
# Link outputs go only for a real goal; a maintenance-only goal (#220) keeps them.
IP65_RM_LINK      = $(if $(STAMP_SKIP),,$(LINK_OUTPUTS))
IP65_STAMP_SKIP   := $(if $(MAKECMDGOALS),$(if $(filter-out clean ip65-libs,$(MAKECMDGOALS)),,skip))

ifeq ($(BACKEND),ip65)
ifeq ($(IP65_STAMP_SKIP),)
ifeq ($(MAKE_DRY_RUN),)
_ := $(shell $(IP65_BLOB_STAMP_BODY) > $(IP65_BLOB_STAMP).tmp; \
             if cmp -s $(IP65_BLOB_STAMP).tmp $(IP65_BLOB_STAMP); then \
                 rm -f $(IP65_BLOB_STAMP).tmp; \
             else \
                 mv $(IP65_BLOB_STAMP).tmp $(IP65_BLOB_STAMP); \
                 rm -f $(IP65_BIN) $(IP65_BLOB_OBJ) $(IP65_RM_LINK); \
             fi)
# The blob's own bytes, by content, for a blob changed OUTSIDE this rule (a
# byte flip, the documented provenance test): blob -> ip65_blob.o is an mtime
# edge, and a same-second flip left the object, and the PRG, stale. A change
# deletes the object and link outputs. A present blob with no stamp is only
# recorded (a pre-stamp tree). An ABSENT blob is rebuilt newer-or-equal to an
# object that may have been assembled from a flipped one, and the rule's own
# stamp then matches, so absence clears the object and link outputs too. An
# EMPTY blob (`make -t` touches one into existence) counts as absent. Last,
# a missing object always takes the link outputs with it: `make ip65-blob`
# (a maintenance goal, which keeps the PRG per #220) deletes only the object,
# and the PRG would otherwise outlive it; IP65_RM_LINK is empty for such goals.
_ := $(shell [ -s $(IP65_BIN) ] || rm -f $(IP65_BIN); \
             if [ -f $(IP65_BIN) ]; then \
             $(IP65_BIN_SHA) > $(IP65_BIN_STAMP).tmp; \
             if [ -f $(IP65_BIN_STAMP) ] && ! cmp -s $(IP65_BIN_STAMP).tmp $(IP65_BIN_STAMP); then \
                 rm -f $(IP65_BLOB_OBJ) $(IP65_RM_LINK); \
             fi; \
             mv $(IP65_BIN_STAMP).tmp $(IP65_BIN_STAMP); \
             else rm -f $(IP65_BLOB_OBJ) $(IP65_RM_LINK); \
             fi; \
             [ -f $(IP65_BLOB_OBJ) ] || rm -f $(IP65_RM_LINK))
else
ifneq ($(shell $(IP65_BLOB_STAMP_BODY) 2>/dev/null | cmp -s - $(IP65_BLOB_STAMP) >/dev/null 2>&1 || echo differs),)
$(warning DRY RUN (-$(MAKE_OPT_LETTERS)): ip65 blob inputs differ from $(IP65_BLOB_STAMP).)
$(warning   A real build would delete $(IP65_BIN) $(IP65_BLOB_OBJ) $(IP65_RM_LINK). NOTHING was deleted.)
endif
ifneq ($(shell if [ -f $(IP65_BIN) ] && [ -f $(IP65_BIN_STAMP) ]; then $(IP65_BIN_SHA) 2>/dev/null | cmp -s - $(IP65_BIN_STAMP) >/dev/null 2>&1 || echo differs; fi),)
$(warning DRY RUN (-$(MAKE_OPT_LETTERS)): $(IP65_BIN) differs from $(IP65_BIN_STAMP).)
$(warning   A real build would delete $(IP65_BLOB_OBJ) $(IP65_RM_LINK). NOTHING was deleted.)
endif
endif
endif
endif

# `+`: runs under -t/-n/-q too, so `make -t` fails by name instead of
# touching an empty file into existence where a lib should be.
$(IP65_LIBS):
	+@echo "make: missing $@ -- run 'make ip65-libs' first (once per clone)." >&2; false

$(IP65_BIN): $(IP65_BUILD)/ip65_stub.s $(IP65_BUILD)/ip65.cfg $(IP65_LIBS)
	cd $(IP65_BUILD) && $(CA65) -I ../$(IP65_DIR) ip65_stub.s -o ip65_stub.o
	cd $(IP65_BUILD) && $(LD65) -C ip65.cfg -o ip65-c64.bin -m ip65-c64.map \
	    ip65_stub.o ../$(IP65_DIR)/ip65/ip65_tcp.lib \
	    ../$(IP65_DIR)/drivers/ip65_c64.lib c64.lib
	$(IP65_BIN_SHA) > $(IP65_BIN_STAMP)

run: $(PRG)
	$(VICE) -autostart $(PRG)

# P-384 verifier module for the post-session chain check: links the PRG, then
# the module AT its LIB_NISTCURVES_P256_CODE slot, and writes the slot image,
# the ring image, the pristine P-256 slot bytes and their hashes to
# build/p384/. Not part of `make`; no PRG byte depends on it. Use with
# BACKEND=uci USE_NISTCURVES_ONCHIP[_COMB]=1 TRUST_STORE=1 PQ_HYBRID=1.
p384-module: $(PRG)
	bash tools/integration/build_nistcurves_p384_module.sh build/c64-https.map build/p384
	python3 tools/p384_module_pack.py $(PRG) build/c64-https.map build/p384

# Chain-check ring image (phase A): src/ring/ring.s + the compact SHA-384, linked
# behind the module's own ring bytes. Needs the p384-module outputs; writes
# build/p384/p384-ring{,-test}.bin and p384-ring.json. No PRG byte depends on it.
p384-ring: p384-module
	bash tools/integration/build_p384_ring.sh build/c64-https.map build/labels.txt build/p384

# The verifier file build/p384/VERIFIERS-<product>-<ver>.BIN is written by the
# PRG link itself (P384_CHAIN builds); this re-reads the table back out of the
# PRG and checks it against the file.
verifiers: $(PRG)
ifdef P384_CHAIN
	python3 tools/p384_verifiers.py check --prg $(PRG) --labels $(LABELS) --map $(LINK_MAP) \
	  --dir build/p384 --product $(P384_VF_PRODUCT) --version $(VERIFIERS_VERSION) --store-dir $(TRUST_STORE_DIR)
else
	$(error make verifiers needs TRUST_STORE=1 PQ_HYBRID=1 on BACKEND=uci USE_NISTCURVES_ONCHIP=1 or _COMB=1)
endif

clean:
	rm -rf build

# Release packaging: build the three shipped PRG variants (PACKAGE_VARIANTS in
# tools/package/_common.sh, which is the matrix -- do not restate it here),
# put each on its own D64, generate the single-file test listener, and write
# dist/MANIFEST.txt.  There are deliberately NO per-backend combo disks: the
# three-product lineup does not fit on a 664-block .d64, so one would have had
# to silently omit a product (tools/package/build_d64.sh:98).
#
# The scripts run `make clean` between flag combinations themselves, so
# `package` deliberately depends on no build artifact — and re-running it after
# a submodule bump regenerates everything with no edits anywhere. Order
# matters: build_prgs.sh writes dist/build-info.txt and build_d64.sh writes
# dist/d64-listings.txt, both of which write_manifest.sh consumes.
#
# PACKAGE_PYTHON must be an interpreter that can run the listener's own
# selftest — see `make package-verify`.
#
# build_prgs.sh is three-valued: 0 = all variants built, 2 = PARTIAL, 1 = none.
# On PARTIAL the pipeline deliberately runs to completion anyway, so a single
# broken variant still yields disks, a listener and a manifest that names what
# is missing and why — then the target fails, because a partial matrix must
# never be mistaken for a release. `-` on the first line lets make continue;
# the status is recovered from the build-info records rather than from $?,
# which `-` discards.
PACKAGE_PYTHON ?= python3
# The two UCI products ship a verifier file whose ring carries a build date and
# whose name carries a version; both must be pinned for a release
# (tools/package/_common.sh resolve_p384_pins): P384_BUILD_DATE=YYYYMMDD (else
# HEAD's commit date) and VERIFIERS_VERSION=X.Y.Z (else the vX.Y.Z tag at HEAD,
# else the packaging fails before anything is built). A stale build-info.txt
# is removed first so that failure cannot be mistaken for a build.
package:
	@rm -f dist/build-info.txt
	-P384_BUILD_DATE='$(P384_BUILD_DATE)' VERIFIERS_VERSION='$(VERIFIERS_VERSION)' bash tools/package/build_prgs.sh
	@grep -q 'result=OK' dist/build-info.txt 2>/dev/null \
	    || { echo "[package] no variant built at all — nothing to package" >&2; exit 1; }
	bash tools/package/build_d64.sh
	$(PACKAGE_PYTHON) tools/package/build_listener.py
	bash tools/package/write_manifest.sh
	@if grep -q '^failreason=' dist/build-info.txt; then \
	    echo ""; \
	    echo "[package] ***** INCOMPLETE: the following variants did NOT build *****"; \
	    grep '^failreason=' dist/build-info.txt | cut -d= -f2- | sed 's/^/[package]   /'; \
	    echo "[package] dist/ holds the variants that DID build; see MANIFEST.txt."; \
	    echo "[package] Do not tag a release from this."; \
	    exit 1; \
	fi

# Acceptance gate for the release artifacts: rebuild every PRG a second time
# and compare PRG hashes, boot every D64 in VICE and assert the banner, and run
# the built listener end to end against a Python ssl client. Measures; does not
# assert. Run it after `make package`.
#
# The gate's own verdict logic is unit-tested first, and that ordering is the
# point: verify_release.py shipped with a bug where it reported RELEASE
# ARTIFACTS VERIFIED having checked nothing, so "the gate said yes" is only
# worth something if the gate's yes still means what it should. The tests need
# no VICE and no build; they cost milliseconds. A failure here stops the run
# rather than letting a broken verdict bless a release.
#
# tools/run_all_tests.py deliberately does not carry these: it allocates a VICE
# instance per suite and dispatches `run_tests(transport, labels, seed)`, a
# shape a pure-logic test does not fit. The gate is the right home for them.
package-verify:
	$(PACKAGE_PYTHON) tools/test_package_verify.py
	$(PACKAGE_PYTHON) tools/package/verify_release.py

# The BACKEND=uci-m3 "just run it" demo (TLS on the Ultimate's ESP32): one
# PRG + .d64 + README in dist/m3-demo/. Not part of `package`: the M3
# variant is secondary and stays out of PACKAGE_VARIANTS. The script builds
# from clean twice (reproducibility) and reads the PRG back out of the .d64.
package-m3-demo:
	bash tools/package/build_m3_demo.sh

# The per-object dependency files written by the build/%.o rule above.
-include $(ALL_OBJS:.o=.d)
