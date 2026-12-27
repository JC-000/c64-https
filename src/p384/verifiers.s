; src/p384/verifiers.s -- the verifier file's table, compiled into the PRG
; (P384_CHAIN builds only; assembled by tools/integration/build_verifiers.sh,
; never by the pattern rule, because the include below is generated).
;
; build/p384/verifiers.inc (tools/p384_verifiers.py) defines, in this order:
;   p384_vf_name    the file's name, NUL-terminated (VERIFIERS-<product>-<ver>.BIN)
;   p384_vf_slot    word start, word size of the slot: LIB_NISTCURVES_P256_CODE
;                   plus its reserved tail (tools/p384_slot.py)
;   p384_vf_entry   word ring_phase_a, word ecdsa_verify_384 (absolute addresses)
;   p384_vf_table   four 36 B records: ring image, P-256 pristine slot image,
;                   P-384 slot image, anchor extent (the file's order is ring,
;                   extent, P-256, P-384). Each is
;                   word offset-in-file, word length, 32 B SHA-256. On the comb
;                   product the P-256 record has offset 0 (no such image in the
;                   file: the slot is restored from its REU stash) and keeps
;                   the slot's length and SHA-256.
; Two links read different .inc files of the SAME size: pass 1 a placeholder
; (every hash $EE), pass 2 the real one. The table lives in TRUST_HOOK_CODE,
; never in the slot: the P-256 record is the hash of that very
; slot, so the table could not hold it from inside.
.ifdef P384_CHAIN
.export p384_vf_name, p384_vf_slot, p384_vf_entry, p384_vf_table

.segment "TRUST_HOOK_CODE"
.include "verifiers.inc"
.endif
