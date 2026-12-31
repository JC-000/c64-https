# c64-https

An HTTPS client for the Commodore 64 in 6502 assembly. Implements TLS 1.3 over TCP/IP, with two interchangeable networking backends:

- **ip65** (default) — RR-Net (CS8900a) ethernet adapter via the [ip65](https://github.com/cc65/ip65) networking stack.
- **uci** — Ultimate 64 Elite (U64E) and C64 Ultimate onboard ethernet via the UCI command interface.

**For demonstration and educational purposes only — not cryptographically secure.**

> **Real-server milestone (2026-08-21/22).** The client now completes TLS 1.3
> handshakes and HTTP GETs against real public servers on the open internet —
> **github.com, browserleaks.com and lwn.net** all return HTTP 200 (browserleaks.com closes a
> handshake at 45 s; at older `libs/nistcurves` pins uci-onchip needed a 64 MHz C64 Ultimate or the
> comb image for it). It also
> streams the **Wikipedia article about the Commodore 64** over TLS into a
> 16 MB REU and scrolls it on the C64's own screen. Real servers need the UCI
> backend at turbo. The REU viewer is a separate build
> (`HTTPS_BODY_TO_REU=1`, comb without `PQ_HYBRID`, needs an REU), not in the
> release images. See the
> Project Status section and the "End-to-end HTTPS status" notes in
> `CLAUDE.md`.

## I just want to run it

Grab a release — latest is
[**v0.8.0**](https://github.com/JC-000/c64-https/releases/tag/v0.8.0).
It replaces every earlier release; see its release notes
(`docs/release-notes-v0.8.0.md`) for what changed. It is mainly a speed
release: a newer `libs/nistcurves` makes the P-256 verify and the P-384
certificate check much faster, and the UCI network and trust-store error paths
are stricter. All three native images changed since v0.7.1, and each UCI
image needs the verifier file of the same release,
`VERIFIERS-<ONCHIP|COMB>-0.8.0.BIN`, shipped
beside the `.d64` files; an older release's file does not work (see the
verifier-file bullet under
["What this client does NOT authenticate"](#what-this-client-does-not-authenticate)).
Every build is prebuilt, as a `.prg` and as a bootable `.d64`.
No assembler, no cc65, no Python packages, no build step. `MANIFEST.txt` in
the release walks you through the choice:

| image | for | note |
|---|---|---|
| `c64-https-ip65-onchip` | bone-stock C64 + RR-Net cartridge | maximum compatibility: no REU, no turbo, nothing optional. If you are not sure what you have, this is the one that runs. ~26 min per fetch at 1 MHz (VICE, one run). |
| `c64-https-uci-onchip` | Ultimate 64 / C64 Ultimate at turbo, REU off | boots straight to the menu; offers the hybrid X25519MLKEM768 (post-quantum) key exchange. When the server picks it, it adds about 2.5 s to client Finished on a U64E at 48 MHz (n=3), or about 1.6 s by the end of the key exchange on a C64 Ultimate at 64 MHz (n=5, development firmware); if the server picks X25519, about 0.7 s on the latter |
| `c64-https-uci-comb` | Ultimate 64 / C64 Ultimate at turbo, REU **on** | slightly quicker than `uci-onchip` (U64E at 48 MHz, `libs/nistcurves` v0.18.0, n=3: verify 10.9 s vs 11.6 s, local-listener handshake + GET 33.7 s vs 34.4 s, CA check 42.1 s vs 47.2 s). Builds a 16 KB table into REU bank 2 at each boot first: 33.5 s at 48 MHz (n=2). Also offers X25519MLKEM768, at the same extra cost as `uci-onchip`. |
| `c64-https-uci-m3-demo` | Ultimate 64 family or C64 Ultimate, with firmware that has the M3 (ESP32 TLS) commands | a secondary variant: TLS runs on the Ultimate's ESP32, not the 6510; needs M3 firmware. Its own README is in the release. |

Every image carries **one** default host, baked in at build time (`make
HTTPS_HOST=...`). On the **UCI** images, `G` first asks for a host and a
path (`HOST [default]:`, `PATH [default]:`); RETURN on an empty field keeps
the default, a typed host is lowercased and gets the same name check, and an
entry the prompt cannot take whole (over 63 / 100 characters, a character
outside `a-z 0-9 . -` in the host, an empty label, a path not starting with
`/`) prints `INVALID TARGET` and dials nothing. Type `_` with the left-arrow
key. `ip65-onchip` has no prompt. The UCI images also keep a per-host key
store on the Ultimate — see ["What this client does NOT
authenticate"](#what-this-client-does-not-authenticate) for where. The
release images never override the default (`make package` refuses
`HTTPS_HOST`, `HTTPS_PATH` and `HTTPS_SNI`), so an image carries whatever
the Makefile default was when it was built —
and **that default changed between v0.4.2 and v0.4.3**:

- **v0.4.2's images, and every release before it, carry `www.foo.bar`.**
  `.bar` is a delegated gTLD, so that is a name a third party can register. It
  is NXDOMAIN today, but combine it with the missing checks below and an
  unmodified v0.4.2 image would dial an attacker-controlled host on its first
  GET if anyone ever registered it. This is why it was renamed.
- **v0.4.3's images carry `www.foo.invalid`** — RFC 2606 / RFC 6761 reserved,
  never delegated, so it cannot resolve at all. The rename is commit
  `cdf02b4`, and v0.4.3 is the first release to carry it.

Either way, point the name at the bundled test listener via your local DNS, or
rebuild with your own `HTTPS_HOST=`. New in v0.4.2: the **UCI** images
check the server's certificate actually names the host they asked for.
`ip65-onchip` does not — the check is 491 B and no free block in that layout
comes close (issue #135). Read ["What this client does NOT
authenticate"](#what-this-client-does-not-authenticate) before relying on
either: the handshake still validates no certificate chain (the UCI images
can check the leaf against four built-in CA keys after the session, see the
same section), so this is not server authentication.

The screen blanks during the slow crypto on every image — that is deliberate,
it stops the VIC-II stealing bus cycles and buys ~6.5%. The progress line
returns between handshake phases, so a blank screen for minutes at a time is
the crypto running, not a hang.

`c64-https-listener.py` in the same release is a single self-extracting file
that stands up the server side to point the C64 at: it mints its own
certificate and needs nothing installed, only a `python3` whose `ssl` has
TLS 1.3. Run `python3 c64-https-listener.py --selftest` to check that before
involving a C64.

To build these yourself: `make package && make package-verify`.

## Before you build or test

Skip this if you took a release above — it is only for building from source.

Two prerequisites are not vendored here, and missing either fails with an error
that does not name it. Both are one-time, per clone:

```bash
git submodule update --init --recursive

# ip65 backend only — `make` builds the blob itself, but not these
make ip65-libs

# any test script, VICE or hardware — separate public repo, not in requirements.txt
git clone https://github.com/JC-000/c64-test-harness    # sibling of this repo
tools/mkvenv.sh [python]    # -> .venv-<ver>: requirements-dev.txt + the harness, editable
```

No Python version is pinned. Any interpreter with requirements-dev.txt
and the harness installed will do (a machine-wide venv you already keep
for c64-test-harness is fine); `tools/mkvenv.sh` builds one venv per
interpreter (macOS's `python3`, Homebrew's latest, ...), and
`python3 tools/pytest_interpreters.py` runs the pytest set under each.
An interpreter below the harness's own `requires-python` gets everything
but the harness, and those suites are reported HARNESS-UNSUPPORTED.

Skipping the first gives `ld65: Error: Input file
'../ip65/ip65/ip65_tcp.lib' not found`, from the blob link step that plain
`make` runs for you. (Issue #89 originally reported a different symptom from
the same missing step — `ip65_blob.s(22): Error: Cannot open include file` —
because make could assemble that object before building the blob; a
dependency edge in the Makefile now orders it correctly, so the ld65 message
above is what you get today.) Skipping the second gives
`ModuleNotFoundError: No module named 'c64_test_harness'` (#90). Use
`python3 -m pip` so the package lands in the interpreter that runs the scripts —
a venv mismatch reproduces #90 exactly after an install that appeared to succeed.

## Architecture

```
 ┌─────────────────────────────────────────┐
 │             HTTP/1.1 Client             │  http.s
 ├─────────────────────────────────────────┤
 │          TLS 1.3 Engine                 │  tls13.s (state machine)
 │  ┌──────────────┬──────────────────┐    │
 │  │ Record Layer │ Handshake Proto  │    │  tls_record.s, tls_handshake.s
 │  └──────┬───────┴────────┬─────────┘    │
 │         │                │              │
 │  ┌──────┴───────┐ ┌──────┴─────────┐    │
 │  │   AEAD       │ │  Key Schedule  │    │  (crypto modules)
 │  │ ChaCha20-    │ │  HKDF-SHA256   │    │  hkdf.s
 │  │ Poly1305     │ │  ECDHE X25519  │    │
 │  └──────────────┘ └────────────────┘    │
 ├─────────────────────────────────────────┤
 │        Network backend boundary         │  net_init / net_poll / net_tcp_*
 ├──────────────────────┬──────────────────┤
 │  ip65 backend        │  UCI backend     │  src/net/ip65/  |  src/net/uci/
 │  (TCP/UDP/DNS/       │  (firmware-level │
 │   DHCP/ARP)          │   TCP/UDP/DNS)   │
 ├──────────────────────┼──────────────────┤
 │  RR-Net CS8900a      │  Ultimate 64     │  original C64    |  U64E
 │  Ethernet Driver     │  Elite UCI I/O   │  ($DE00-$DE0F)   |  ($DF1B-$DF1F)
 └──────────────────────┴──────────────────┘
   make BACKEND=ip65       make BACKEND=uci
```

On the UCI images built `PQ_HYBRID=1` (both shipped ones) the key exchange
is X25519 plus ML-KEM-768 (X25519MLKEM768); the box above shows the classic
ECDHE only.

The TLS, HTTP, and crypto layers are backend-agnostic: switching backend
is a link-line change (different cfg + different `src/net/<backend>/*.o`),
not a call-site change.

`src/net_abi.inc` is the **build-enforced** boundary between those layers
and the backend, aligned with
[c64-lib-contract SPEC §13](https://github.com/JC-000/c64-lib-contract)
(issue #70): every consumer TU that touches the network `.include`s it and
imports nothing else, both backends export the full core + TCP + DNS
surface, each ships a `net_manifest.s` declaring its families (ip65 also
declares its blob footprint per §13.7), and `src/net_abi_asserts.s` fails
the link if a backend stops providing a family. Error codes are
namespaced per §13.2: ip65 `$40-$7F`, UCI `$80-$BF`.

§13 was retired at contract v1.0.0 (a network backend is source in its
consumer's own tree, so it never crossed a library boundary); the §13.x
numbers above resolve at tag `v0.17.1`, in a c64-lib-contract checkout.
No §13 assert has a contract-derived counterparty — the contract is prose
here, never a build input — so `src/net_abi.inc` is the normative source.
The §13.2 error-code allocation table moved rather than vanishing: it is
now `c64-wireguard/src/net_abi.inc`, canonical for both family ranges.

### TLS 1.3 Cipher Suite

**TLS_CHACHA20_POLY1305_SHA256** (0x1303) — the only suite the
ClientHello offers, and the ServerHello echo is checked against it
(both in `src/tls_handshake.s`; grep for `cipher_suite`). There is no AES
anywhere in `src/crypto/`.

- **AEAD:** ChaCha20-Poly1305 — in-tree `src/crypto/{chacha20,poly1305,aead}.s`, originally from [c64-wireguard](https://github.com/JC-000/c64-wireguard)
- **Hash:** SHA-256 — the vendored `libs/sha2` sibling ([c64-sha2](https://github.com/JC-000/c64-sha2) v0.2.0, SHA-256 only)
- **Key exchange:** `uci-onchip` and `uci-comb` (built `PQ_HYBRID=1`) offer X25519MLKEM768 (0x11EC: ML-KEM-768 encapsulation key || X25519 share) first and X25519 (0x001D) second, in `supported_groups` and `key_share`; the server picks. A 0x11EC answer feeds `mlkem_ss || x25519_ss` into the handshake secret (draft-ietf-tls-ecdhe-mlkem, ML-KEM first); a 0x001D answer uses X25519 alone. `ip65-onchip`, and any build without `PQ_HYBRID=1`, offers only 0x001D (`src/tls_handshake.s`, grep `group = x25519`). X25519 is the vendored `libs/x25519` sibling, built on-chip (no REU) on every profile; ML-KEM-768 is the vendored `libs/mlkem` (c64-mlkem), UCI only
- **Certificate signatures:** ECDSA P-256 (`ecdsa_secp256r1_sha256`, 0x0403) from the [c64-nist-curves](https://github.com/JC-000/c64-nist-curves) submodule at `libs/nistcurves`, via the thin dispatcher `src/crypto/ecdsa_verify.s`. P-384 (0x0503) is **retired**: not advertised, and refused — see Known Issues.
- **Key derivation:** HKDF-SHA256, built from HMAC-SHA256 (`src/hkdf.s`)
- **PRNG:** HMAC-DRBG seeded from SID voice 3 noise + CIA timer entropy (`src/entropy.s`, `src/crypto/hmac_drbg.s`)

### What this client does NOT authenticate

Worth stating plainly, because "TLS 1.3 / HTTPS client" reasonably implies
otherwise, and nothing here said it before:

- **No certificate chain validation during the handshake.** `src/der_decode.s`
  skips the issuer field outright (grep `Skip SEQUENCE issuer`). The two UCI
  images add a check after the session closes, described below (the verifier-file
  bullet): it covers the leaf's signature by four built-in CA keys, not a path
  to a root, and `ip65-onchip` has no such check.
- **Server name validation exists, but only on the UCI images** (`uci-onchip`,
  `uci-comb`). Since v0.4.2 they check the certificate's subjectAltName
  `dNSName` entries against the host you built for, case-insensitively, with
  leftmost-label wildcards, rejecting a certificate that carries no SAN.
  `ip65-onchip` does **not** — the routine is 491 B (`X509_NAME_CODE` in the
  map) and no free block in that layout comes close — `tools/measure_margins.py`
  measures them. See issue #135.
- **Key pinning exists, but is opt-in and build-time.** Build with
  `HTTPS_PIN_SPKI_SHA256=<64 hex>` (the value `python3 tools/spki_pin.py
  <host>` prints) and the client aborts unless the server presents exactly
  that leaf key, printing `PIN FAIL EXP xxxxxxxx GOT yyyyyyyy` so you can read
  the new fingerprint off the screen; `HTTPS_PIN_WARN=1` prints `PIN WARN ...`
  and carries on. That **is** authentication of the one host you built for —
  it trusts no CA at all — but no packaged image carries a pin, and a pinned
  image stops connecting the day the server rotates its key (some do on every
  renewal: `tools/spki_pin.py --check-baseline`). On `ip65-onchip` a pin is
  the only certificate check there is. Issue #155.
- **The released UCI images remember keys on first use, in `/USB1/C64-HTTPS`.**
  `uci-onchip` and `uci-comb` are built `TRUST_STORE=1`: the first time you
  fetch a host they record its leaf-key hash in `TRUSTED-HOSTS.A` / `TRUSTED-HOSTS.B` in
  `/USB1/C64-HTTPS` on the Ultimate (the image creates that folder when it
  first reads the store and finds it missing), and later fetches refuse a changed key unless you
  accept it. That is trust on first use, not authentication, and a released
  image carries no build-time pin or signed bundle (`TRUSTED-HOSTS.P`) — those need
  your own build. A missing folder on a volume that is there is created
  and reads as an empty store. If the store cannot be read — no `/USB1`
  volume at all (check the Ultimate's file browser for the name your storage
  actually has), or a damaged or unreadable file — the image prints `TRUST FAIL nn` and
  `CONTINUE UNPINNED? Y/N`. `Y` runs that one
  fetch with **no key check** and a `** UNPINNED: KEY NOT CHECKED **`
  banner, and records nothing; anything else prints `NOT DIALLED` and does
  not connect. A fetch that ends in `TRUST SAVE FAIL nn` (e.g. a read-only
  `/USB1`, `0D`) or `TRUST STORE FULL` (32 hosts, no eviction) recorded
  nothing: a new host stays unpinned (no UNPINNED banner), and an accepted
  key change is not saved, so the old key still applies. To keep the
  store elsewhere, build with the product's own arguments from
  `tools/package/_common.sh` plus `TRUST_STORE_DIR=`, e.g. `make BACKEND=uci
  USE_NISTCURVES_ONCHIP=1 TRUST_STORE=1 PQ_HYBRID=1 TRUST_STORE_DIR=/SD` for
  `uci-onchip`, or `make BACKEND=uci USE_NISTCURVES_ONCHIP_COMB=1
  TRUST_STORE=1 PQ_HYBRID=1 TRUST_STORE_DIR=/SD` for `uci-comb`. The parent of the last
  folder must already exist (the client creates only the last component), and
  the directory is an absolute path of `A-Za-z0-9_.-` components, at most 33
  characters.
  When the store's load finds a slot file it cannot read in full (a read error,
  a read shorter than the file's size on disk, or a file too long to be a
  store (under 64 KiB)), it names it (`TRUSTED-HOSTS.A UNREADABLE`, or `.B`). The fetch goes
  on with the other slot only if that one is good and the named one, itself
  read short of its size, still shows a header older than the good one's (that
  header is not checksum-verified, because the read was incomplete); the next
  save then rewrites the named file. Otherwise the client fails closed:
  `TRUST FAIL nn`, then the `CONTINUE UNPINNED? Y/N` question. On `/USB1` a disk read error essentially never gets
  that far, because the firmware marks the USB device failed and the good slot
  cannot be read either (`TRUST FAIL 04` or `0B`); recovery there mostly means
  an over-long file. Elsewhere a read error recovers only for a slot over
  512 B (8 or more hosts).
  A slot file that is missing is named the same way and fails the same way,
  because, from reading the firmware source, a disk error at open is answered
  `FILE DOESN'T EXIST` too (not reproduced on a device). The one exception is the store a first save leaves (only
  `TRUSTED-HOSTS.A`, generation 1). So do not delete or copy just one of the two
  files: keep both, or delete both to start an empty store. If the named file is
  lost or bad and the other one is good, an empty (0 byte) file in its place
  keeps the other file's hosts: it is read as a torn save. Those hosts can be
  older than what the lost file held.
  **Upgrading from v0.6.x:** the store used to be `/USB1/TRUST.A` and
  `TRUST.B`. The new images do not read those. Move them into
  `/USB1/C64-HTTPS/` and rename them `TRUSTED-HOSTS.A` / `TRUSTED-HOSTS.B`, or
  simply let the hosts be recorded again.
- **A CA check before a key is remembered (UCI images with the verifier file).**
  When the client is about to record a key (the first fetch of a host, or a key
  change you accept), it checks, after the connection is closed, that the
  leaf certificate the server presented was signed by a CA key built into the
  verifier file `VERIFIERS-<product>-<version>.BIN` (`ONCHIP` or `COMB`; it ships
  beside the `.d64`, not on it: copy it to `/USB1/C64-HTTPS/`, next to the store) and is
  inside its dates. The anchors are Let's Encrypt's YE1, YE2 and YE3 (P-384; YE3 issues
  nothing today and is untested against a real YE3 certificate) and Sectigo DV
  E36 (P-256). en.wikipedia.org (issuer YE1) gives `CHAIN OK LETSENCRYPT YE1`. It prints one of three outcomes:
  - `CHAIN OK <CA>`: the key is recorded and the response is shown. If the
    Ultimate's clock was not set, ` CLOCK NOT SET` follows: with no usable clock
    (none, an unreadable one, or one earlier than the image's build date) the
    **expiry** is still tested, against the build date as "today" (so a
    certificate that expired before this image was built is `CHAIN FAIL 09`),
    but `notBefore` is not tested and a certificate that expires after the build
    date passes whatever the real date is.
  - `CHAIN FAIL <nn>`: the key is **not** recorded and that attempt's response is never
    shown (`KEY NOT RECORDED`). When nothing follows (no `Y`) the client sets the
    response's length to zero and its first byte to NUL; the rest of the buffer is not cleared, but a
    later fetch prints only up to its own length. `nn` is a hex reason code:
    the certificate does not parse, does not carry the key it was presented with, a pinned CA's
    signature on it is wrong, or it is outside its dates. The ones a user can
    act on: `09` expired (or the Ultimate's clock is far ahead of the real
    date), `0A` not yet valid (the clock is behind), `08` the validity field is
    malformed, `70` the CA's signature did not verify (a certificate that is not
    this CA's, or a damaged one), `06` the certificate does not carry the key the
    handshake used. The rest (`01`-`05`, `07`, `0B`, `0C`) mean the certificate
    is not well-formed DER of the shape the check accepts. **A first use with
    `CHAIN FAIL` asks `CONTINUE UNPINNED? Y/N`** (default `N`): `N` records and shows
    nothing; `Y` fetches once with no key check, under the UNPINNED banner, shows only that
    fetch's response and records nothing. That is the way through a wrong clock
    (`09`/`0A`) or a certificate this strict parser rejects. An issuer that is not one of
    the anchors, or a missing or bad verifier file, is `CA NOT VERIFIED`
    (below) and gets the ordinary `TRUST THIS KEY? Y/N` question. (A key *change* that
    fails still offers `CONTINUE UNPINNED? Y/N`, which fetches once without
    any key check and records nothing.)
  - `CA NOT VERIFIED <nn>` followed by `TRUST THIS KEY? Y/N`: the issuer is not
    one of the anchors (`42`), the verifier file is missing (`60`),
    unreadable (`61`) or does not match the image (`62`, `65`, `67`, `68`), or the
    handshake kept no certificate to check (`41`). Only `Y` records the key and
    shows the response; RETURN or any other key is `N`. The key is then
    recorded **without** the CA-verified flag. A missing verifier file therefore
    asks on every first use; it never falls back to recording silently. (A
    separate `VERIFIER FILE NEEDED` stops a fetch when the check's own code
    could not be put back after a check.) A key typed before a question was
    shown never answers it.

  On a **key change** the same check runs on the new key's certificate and the
  result is part of the accept question: `NEW KEY IS CA-SIGNED. ACCEPT? Y/N`
  after `CHAIN OK <CA>`, `CA NOT VERIFIED <nn>` then `ACCEPT? Y/N`, and no accept question
  after `CHAIN FAIL <nn>` or `CERTIFICATE NOT FOR THIS HOST` (nor after `PREVIOUS KEY WAS CA-VERIFIED`); `CONTINUE UNPINNED? Y/N` follows in those three cases. The default is `N`.
  A key change stops the connection before the server proves it holds the key,
  so `CHAIN OK` there means only that a CA-signed certificate for this host
  carries that key; accepting arms the next fetch, which must then pass the
  full handshake with it. A key that was recorded under `CHAIN OK` is
  remembered as CA-verified (a flag in the record's spare byte; older store
  files read as not verified): its change is offered only on `CHAIN OK`, and
  otherwise `PREVIOUS KEY WAS CA-VERIFIED` is printed and no accept question is
  asked. **A missing or empty trust store drops this memory:** every host is
  then a first use again (`TRUST STORE EMPTY` is printed on every fetch), the
  CA-verified flags are gone, and a recorded key's later change is no longer
  treated as a downgrade until the host has been recorded under `CHAIN OK`
  again. A host whose stored key matches never runs the
  check, and neither does the fetch that records an accepted key (the check
  already ran when you were asked). The check is one signature verification.
  Measured for a P-384 CA (en.wikipedia.org, U64E at 48 MHz, `libs/nistcurves`
  v0.18.0, n=3): 47.2 s on `uci-onchip` and 42.1 s on `uci-comb`. Not
  re-measured at this pin: 72 s and 69 s at 64 MHz (C64 Ultimate), about 71
  minutes at 1 MHz (on-chip, against a local listener), and 13 to 29 s for a
  P-256 CA at turbo (all from older pins, so expect less). The
  on-screen `CHECKING CERTIFICATE (UP TO 2 MIN)` line appears for a P-384 CA and a P-256 CA alike: the line is printed and the screen is blanked at once, so you see a solid dark-grey screen for the duration, not readable text (a P-256 CA finishes well inside the 2 minutes at turbo). The 2 minutes are an estimate. A certificate outside its dates is
  refused in under a second, before the signature is checked; the dates are
  compared with the date the Ultimate reports, which is its local time. **Not covered:** revocation, the chain
  from an intermediate to a root, and the request already sent (it went out
  before the check: `CHAIN FAIL` means you did not see the answer, not that
  the server never got the request).

What the client *does* prove is that the peer holds the private key for the
leaf certificate it presented (the CertificateVerify signature is genuinely
checked against the transcript, and a forged server Finished is genuinely
rejected — see `tools/test_finished_verify.py`). What it does not prove is
that anyone vouches for that certificate.

That first claim only became reliably true in **v0.4.3**. Before it, nothing
compared a received handshake message's type against the state the client was
in, so a server — or an on-path attacker, the hello exchange being
unauthenticated — could satisfy the whole encrypted flight with four messages
of one harmless type and reach "connected" having seen no Certificate, no
CertificateVerify and no server Finished. On the UCI images it took the name
check down with it: `x509_verify_hostname` is a tail call off
`x509_extract_pubkey`'s success exit (`src/tls_cert.s`), so a flight carrying no
Certificate never reaches it and the SAN check described above never runs.
v0.4.2 and earlier have that hole. See issue #152, the `TLS_HS_SEQ_CHECK` macro
in `src/tls_hs_seq.inc`, and `tools/test_hs_sequence.py`.

**Since v0.7.1 more malformed messages end the handshake** (`TLS HANDSHAKE
FAILED`):

- a Certificate handled in place (always on `ip65-onchip`; on the UCI images
  when the whole message sits in one record) whose `certificate_list` is empty
  or whose lengths do not agree with each other and with what was received.
  Before this, an empty list followed by leftover bytes shaped like a
  certificate was accepted;
- on a build without `PQ_HYBRID=1` (`ip65-onchip`), any ServerHello other than
  the single 90-byte shape a conforming server sends to this ClientHello: empty
  session id, `supported_versions` and an x25519 `key_share` in either order,
  alone in one record. A crafted ServerHello could previously hang that parser;
  a legal ServerHello split across records is refused;
- a CertificateVerify whose ECDSA signature is not strict DER with exact
  lengths.

**Name validation alone does not fix this.** Without a chain to a trust
anchor, an attacker who can redirect your connection simply self-signs a
certificate carrying the *correct* name and the check passes. What it buys is
narrower: "any certificate is accepted" becomes "any certificate naming the
right host is accepted". Useful, and not the same as authentication — an
active network attacker can still impersonate any server.

That is a deliberate scope decision for a 1 MHz machine — a chain walk means
more ECDSA verifies at ~16-30 s each, and a root store means kilobytes of
resident keys — not an oversight. Treat the transport as confidential against
passive observers, not authenticated against active ones.

**What the post-quantum hybrid protects, and what it does not.** `PQ_HYBRID=1`
changes the key exchange only. A passive recorder who later has a quantum
computer cannot recover a session's keys from the recorded handshake unless it
can also break X25519 or ML-KEM-768 ("harvest now, decrypt later"). It changes
nothing about authentication, which stays classical: the server's
CertificateVerify is ECDSA P-256 and the UCI images' only pin is
trust-on-first-use of that leaf key, so forged or stolen P-256 keys, or an
attacker on the path at first use, are not stopped by it. And it is only as
strong as its secrets: this client's DRBG is seeded from SID voice 3 and CIA
timer noise (weak, as stated above), and both the ML-KEM seed and the X25519
private key come from it. Read it as a demonstration of the protocol path, not
as a claim of quantum safety.

Confidentiality against passive observers is the property this client keeps
after conceding authentication, so it is worth saying what upholds it. **As of
v0.4.3** the X25519 shared secret is rejected when it comes out all zero, as
RFC 8446 §7.4.2 and RFC 7748 §6.1 require. (The fix is commit `47ab00c`, whose
earliest tag is v0.4.3 — run `git tag --contains 47ab00c` to see which releases
carry it — so **v0.4.2 and every release before it lack it**: replace them
rather than trusting them.
Issue #195 asked whether these master-only fixes warranted a release; v0.4.3
is that release, and is the answer.) Before that check existed, a
server (or an attacker who rewrote one ServerHello in passing) could send a
low-order `key_share` and force every handshake and traffic key to be a
function of the two *plaintext* hello messages — which would have made a
recorded session decryptable by anyone who saw it, without staying on the
path. See issue #153 and `tools/test_ecdh_zero_check.py`.

### Zero Page Time-Sharing (ip65 backend)

Under the ip65 backend, the crypto modules and ip65 overlap on zero page $02-$1B. Rather than relocating ip65's ZP (which would cost performance in the networking hot path), we time-share: save crypto ZP before calling ip65, restore after. Crypto and networking never run simultaneously. The UCI backend uses absolute addressing throughout and needs no ZP swap.

```
$02-$03   Shared tmp (save/restore around ip65 calls)
$04-$09   word32 pointers (ChaCha20 / Poly1305)
$0A-$0D   libs/sha2 sha2_src / sha2_len ($0E-$12 free)
$14-$17   ChaCha20 vars / X25519 sibling CT masks (time-shared)
$18-$1D   ChaCha20 + Poly1305 vars
$1E-$21   TLS record layer (record pointer, index, direction)
$22-$2B   ECDSA bignum pointers (fp_src1..fp_loop)
$1E-$2F   X25519 sibling field/ladder slots (time-shared with the above)
$39-$3A   fp_mul_i/j
$3B-$3C   ec_scalar_ptr
$3D-$3E   nistcurves_zp_ptr2 (the sibling's ZP override slot; $3E is also
          tls_hs_ptr's low byte, which ecdsa_verify therefore overwrites)
$40-$7F   fe_wide, the X25519 sibling's 64-byte product (ZP_WIDE)
$FB-$FF   General pointers (save/restore around ip65 calls)
```

Nothing here is `.importzp`'d: every c64-https slot is defined locally, in
`src/constants.inc` and `src/crypto/shared/zp_canon.inc`. The nistcurves
sibling's slots are requested by name at build time, so the place to confirm
what actually landed is `build/labels.txt`. The X25519 sibling's slots are its
own `libs/x25519/src/zp_config.s` defaults and do not appear in `labels.txt`.

The authoritative list is `src/constants.inc`; the table above is a
summary of it.

The ip65 TCP callback (fired during `ip65_process`) copies received data into a ring buffer using only ip65's ZP context. After `ip65_process` returns and crypto ZP is restored, buffered data is processed through TLS.

## Memory Map

The two backends do **not** share a layout. Each is defined by its own
ld65 config, and the tables below were read back from the `Segment list:`
section of `build/c64-https.map` for the **three shipped products**
(`tools/package/_common.sh`), re-measured 2026-12-08 on builds whose PRG
sha256 equals the v0.6.1 release's:

| product | make args | cfg |
|---|---|---|
| `ip65-onchip` | `BACKEND=ip65 USE_NISTCURVES_ONCHIP=1` | `cfg/c64-https-ip65.cfg` |
| `uci-onchip` | `BACKEND=uci USE_NISTCURVES_ONCHIP=1 TRUST_STORE=1 PQ_HYBRID=1` | `cfg/c64-https-uci.cfg` |
| `uci-comb` | `BACKEND=uci USE_NISTCURVES_ONCHIP_COMB=1 TRUST_STORE=1 PQ_HYBRID=1` | `cfg/c64-https-uci-onchip-cold.cfg` (`COLD_BANK=0`: `cfg/c64-https-uci-onchip.cfg`) |

Note the third row: the `-onchip*.cfg` swap is driven by
`USE_NISTCURVES_ONCHIP_COMB`, **not** by `USE_NISTCURVES_ONCHIP` — plain
onchip keeps the base cfg, and `cfg/c64-https-ip65-onchip.cfg` does not
exist. The cfg files are the authority for region bounds; this section is a
summary of them.

Common to both:

```
$0000-$00FF  Zero page (time-shared, see above)
$0100-$01FF  CPU stack
$0200-$03FF  KERNAL/BASIC work area + test-harness trampoline scratch
$DE00-$DE0F  RR-Net CS8900a I/O registers (ip65 backend)
$DF1B-$DF1F  UCI command/data registers (UCI backend, U64E / C64U only)
```

ip65 backend — `cfg/c64-https-ip65.cfg`:

```
$0801-$1FFF  LOADER              BASIC stub + boot + HTTP + most of TLS
$2000-$3FFF  NET_CODE            ip65 blob (6,951 B) + LOADER_OVERFLOW
                                 + CRYPTO_AUX_CODE2 + HTTP_SINK_CODE
                                 + HTTPS_TARGET_RODATA
$4000-$4F8B  NET_BSS             ip65 blob's BSS (live at runtime; ld65
                                 sees it as EMPTY, so do not read it as
                                 headroom)
$4F8C-$5FFF  CRYPTO_OVERLAY      4,212 B; holds TLS_CODE + CRYPTO_AUX_CODE
                                 + HTTP_AUX_CODE + HTTP_AUX_CODE2 (that
                                 last one rode the CRYPTO_RESIDENT tail
                                 until the v0.14.0 bump moved it here in
                                 cfg/c64-https-ip65.cfg — check the cfg,
                                 not this line, on any other tree)
$6000-$9FFF  CRYPTO_RESIDENT     16 KB code + rodata, incl. the
                                 libs/nistcurves P-256 verify path
$A000-$BFFF  CRYPTO_COLD_SHADOW  8 KB BSS under the BASIC ROM shadow
                                 (cert_buf $A000, tls_rec_buf $A800,
                                  tables $BA00, sqtab_lo $BC00 — all four
                                  confirmed in build/labels.txt)
$C000-$CFFF  TCP_BUF             tcp_recv_buf, 4 KB ring (runtime only;
                                 not a region in the PRG image)
```

UCI backend — `cfg/c64-https-uci.cfg`:

```
$0801-$1FFF  LOADER              BASIC stub + boot + HTTP + most of TLS
$2000-$3B65  NET_CODE            UCI adapter (~2 KB) + LOADER_OVERFLOW
                                 + TLS_CODE + CRYPTO_AUX_CODE(2); onchip
                                 adds PQ_GLUE, comb TRUST_HOOK_CODE
$3B66-$41FF  NET_BSS_TAIL        NET_BSS_TAIL segment (deframer BSS)
$4200-$5FFF  CRYPTO_OVERLAY      7,680 B, and NOT an empty overlay slot:
                                 it is full of RESIDENT tenants in both
                                 shipped UCI images — TLS_DEFRAME_CODE,
                                 CERT_BUF_BSS (2,048 B at $4200, shared
                                 with LIB_NISTCURVES_P256_BSS),
                                 X509_NAME_CODE, HTTP_SINK_CODE,
                                 HTTP_AUX_CODE2, HTTPS_TARGET_RODATA,
                                 CERT_PIN_UI, TRUST_STORE_BSS, the
                                 nistcurves mul code and P-256 rodata.
                                 onchip adds the TRUST_* code and
                                 TARGET_PROMPT_CODE; comb adds RODATA,
                                 CRYPTO_RODATA, the X25519 code and
                                 LIMLEE_BSS, and runs its trust and prompt
                                 code from cert_buf's window (cold bank)
$6000-$9FFF  CRYPTO_HOT          16 KB code + rodata + UCI_BSS
$A000-$BFFF  CRYPTO_COLD_SHADOW  8 KB BSS (same tenants as ip65, less
                                 cert_buf — which sits in CRYPTO_OVERLAY
                                 under UCI, at 2,048 B against ip65's
                                 1,536 B)
$C000-$CFFF  (no region)          the 4 KB TCP ring, by equate; not in
                                 the PRG, except uci-comb's cold-code
                                 image, which boot stashes to the REU
$D000-$DFFF  I/O                 never in the PRG (#288)
```

With `PQ_HYBRID=1` (both shipped UCI images) the same layout also carries:

```
$A000-$BFFF  (file bytes)        the staged ML-KEM image (7,490 B); boot copies
                                 it to $E000 before zeroing the BSS
$B100-$BBFF  ML-KEM rest BSS     shares the window with the X25519 tables;
                                 scrubbed after KeyGen and after Decaps
$C000-$C95F  TCP ring, first     the ML-KEM dk scratch (2,400 B), zeroed right
             2,400 B             after KeyGen; the ring itself is unused then
$D000-$DFFF  RAM under I/O       ML-KEM polynomial area (not in the PRG, the
                                 CPU banks I/O out to reach it); scrubbed
$E000-$FDFF  MLKEM_CODE_RAM      the ML-KEM code, copied there at boot
NET_BSS_TAIL                     tls_pq_seed (64 B) + tls_mlkem_ss (32 B), below
                                 $4200; the ek and the ct each share cert_buf
```

Exact extents: `tools/measure_margins.py` (the `*-pq` profiles) and
`src/crypto/mlkem_link.s`.

`CRYPTO_OVERLAY` is not empty in any shipped UCI image — it holds the
resident tenants listed above. Free space per region is **measured, not
tabulated here**, because it differs per profile and every hand-kept table
drifted:

```
python3 tools/measure_margins.py --build   # every profile it knows, wikipedia targets included
python3 tools/measure_margins.py           # just the build in build/
```

It reads region bounds from the linked cfg's MEMORY block and occupancy from
`build/c64-https.map`, and stamps each table with the PRG sha256. What does
not drift: ip65 is genuinely full, and its `NET_CODE` tail is the budget a
longer `HTTPS_HOST`/`HTTPS_PATH` eats into. ip65's `CRYPTO_OVERLAY` and
`CRYPTO_RESIDENT` are **adjacent** ($4F8C-$5FFF and $6000-$9FFF), so they are
one pool and moving segments between them creates nothing. Neither shipped
UCI image is roomy either, and `uci-comb`'s `CRYPTO_OVERLAY` tail is the
smaller of the two.

**PRG size is not a headroom gauge.** Every image ending at $BFFF is
47,105 B (both ip65 profiles, `uci-onchip`) and `uci-comb`, whose cold-code
image runs to $CFFF, is 51,201 B, because the ld65 configs mark the
inter-region gaps `fill = yes` so load addresses stay right. Re-measure from
the map.

No segment may cross $A000: boot zeroes $A000-$BFFF as BSS, so anything
executable there would be wiped on first call.

TLS 1.3 records can be up to 16,384 bytes. The ClientHello negotiates
`max_fragment_length` (RFC 6066) with value 1 = **512 bytes**
(`src/tls_handshake.s`, grep `max_fragment_length`), and
`TLS_RECORD_MAX = 512` in `src/constants.inc` sizes the buffers to match.

## Building

**Requirements:**
- [cc65 toolchain](https://cc65.github.io/) — ca65 + ld65
- GNU Make
- `python3` — to link a comb build (`USE_NISTCURVES_ONCHIP_COMB=1` without
  `COLD_BANK=0`; the link writes a SHA-256 into the PRG) and the two shipped
  UCI products (`TRUST_STORE=1 PQ_HYBRID=1`), so `make package` needs it too;
  also to link `TRUST_RELEASE=1 TRUST_BUNDLE=1`
- VICE (`x64sc`) — only for `make run` and the test harness

```bash
git clone --recursive https://github.com/JC-000/c64-https.git
cd c64-https
make                          # build/c64-https.prg (default BACKEND=ip65, REU profile)
make BACKEND=uci              # the Ultimate 64 / C64 Ultimate (UCI) variant
make USE_NISTCURVES_ONCHIP=1  # the no-REU "onchip" P-256 verify profile
make VIC_BLANK=0              # measurement control only: VIC blanking off (never ship)
make run                      # build and launch in VICE (x64sc)
make clean                    # remove build/ (the ip65 blob survives)
make ip65-libs                # once per clone, ip65 backend only
make package                  # the three release products into dist/
make package-verify           # rebuild, compare PRG hashes, boot each .d64 in VICE
```

**Reproducing a release from its tag.** The three native images and the two
verifier files of a release are built from a checkout of its own tag with no
extra arguments (the M3 demo assets of a release can be carried forward from an
earlier one and then do not rebuild from the tag; see that release's notes):

```bash
git clone --recursive https://github.com/JC-000/c64-https.git
cd c64-https
git checkout v0.8.0
git submodule update --init --recursive
make ip65-libs
make package            # then: make package-verify
```

`make package` takes the two pins the UCI images depend on from the checkout:
the chain ring's build date is the tag commit's commit date (in the commit's own
timezone, the same on every machine) and the verifier-file version is the
`vX.Y.Z` tag on `HEAD`. The PRGs of
`uci-onchip` and `uci-comb` carry both, and so does each `VERIFIERS-*.BIN`, so a
build on any other commit gives different bytes for those two products and their
verifier files (`ip65-onchip` does not depend on either). On an untagged commit
`make package` stops before building anything and asks for `VERIFIERS_VERSION=X.Y.Z`
(the Makefile's own `VERIFIERS_VERSION` default is only for direct `make
BACKEND=uci ...` builds, not for `make package`). The values a build used are the
`p384_build_date` and `verifiers_version` lines of `dist/build-info.txt` and the
"P-384 pins" line of `MANIFEST.txt`; passing `P384_BUILD_DATE=YYYYMMDD
VERIFIERS_VERSION=X.Y.Z` with those values reproduces the same bytes from any
commit that has the same sources. The release's `SHA256SUMS` lists every
asset's hash.

**No shipped product is built by a bare `make`.** The default is the REU
profile, which was retired from the release lineup; every shipped image passes
`USE_NISTCURVES_ONCHIP=1` or `USE_NISTCURVES_ONCHIP_COMB=1`. See the table
under Memory Map, and `PACKAGE_VARIANTS` in `tools/package/_common.sh`, which
is the single source of truth for the matrix.

Restoring a REU-profile image is one line in `PACKAGE_VARIANTS`, and it is a
**security-relevant** line rather than a curation one. Measured
`LIB_NISTCURVES_REU_BANKS_USED`: `$0000` for both shipped onchip products —
they share one archive and do no library REU DMA — `$0004` for `uci-comb`, and
`$0003` for the two unshipped REU profiles. Only images with a non-zero value
are exposed to the defects a `libs/nistcurves` bump fixes in that path, so
check the pin covers them before adding the line back.

The knobs, all read straight from the Makefile:

| variable | effect |
|---|---|
| `BACKEND=ip65\|uci` | selects `cfg/c64-https-$(BACKEND).cfg` and `src/net/$(BACKEND)/`. Default `ip65`. |
| `USE_NISTCURVES_ONCHIP=1` | no-REU P-256 verify profile. Keeps the base cfg. |
| `USE_NISTCURVES_ONCHIP_COMB=1` | implies onchip, adds the Lim-Lee comb + a boot precompute into REU bank 2. **Needs an REU.** Switches to `cfg/c64-https-$(BACKEND)-onchip-cold.cfg`: code that runs only with no connection open (the target prompt, the trust store) is kept in the REU and fetched into `cert_buf` per call. `COLD_BANK=0` keeps it resident and links `cfg/c64-https-$(BACKEND)-onchip.cfg`. |
| `HTTPS_HOST=` / `HTTPS_PATH=` | the target baked into the image (the only one on ip65; the RETURN default of the UCI prompt). Hosts over 63 chars are a build error. What characters they may hold: below the table. |
| `HTTPS_SNI=` | SNI override, when it must differ from `HTTPS_HOST` (e.g. dialling an IP). |
| `HTTPS_PIN_SPKI_SHA256=` | pin the server's leaf key (SHA-256 of its SPKI; `tools/spki_pin.py <host>`). Aborts on any other key. Unset = no pin. |
| `HTTPS_PIN_WARN=1` | with a pin: report a mismatch on screen and continue instead of aborting. |
| `HTTPS_PORT=` | default 443. |
| `TRUST_BUNDLE=1` | link the signed pin bundle (`TRUSTED-HOSTS.P`, made with `tools/trust_bundle.py`). `BACKEND=uci` + `TRUST_STORE=1` (REU or onchip profile): refused on comb (the verify shares the cold bank's buffer) and with `PQ_HYBRID=1` (it does not fit), so it cannot be added to a released image's arguments. |
| `TRUST_BUNDLE_KEY_INC=` | the `.inc` holding the bundle's public key and generation floor (`tools/trust_bundle.py inc`). Default: the repository's TEST-ONLY key, whose private half is committed. |
| `TRUST_RELEASE=1` | marks a release build: with `TRUST_BUNDLE=1` it refuses the TEST-ONLY key (at parse time, at assembly and by scanning the linked PRG). Changes no byte otherwise. |
| `P384_BUILD_DATE=YYYYMMDD` | the P-384 chain check's build date (`TRUST_STORE=1 PQ_HYBRID=1` products only). Default: HEAD's commit date, so a build outside a git checkout must set it (the build fails with that message otherwise). |
| `VERIFIERS_VERSION=X.Y.Z` | the version in the verifier file's name, `VERIFIERS-<ONCHIP\|COMB>-X.Y.Z.BIN` (`TRUST_STORE=1 PQ_HYBRID=1` products only; default 0.8.0, rides the PRG, so a change relinks). `make package` does not use this default: it needs the value, or a `vX.Y.Z` tag at `HEAD`. |
| `HTTPS_BODY_TO_REU=1` | stream the response body into the REU instead of `http_resp_buf`. UCI only. |
| `VIC_BLANK=0` | degrade `vic_blank`/`vic_unblank` to `RTS`. A/B measurement control. |
| `CA65`, `LD65`, `VICE` | toolchain overrides. |

`ENABLE_P384_VERIFY`, `USE_OVERLAY_P384_EMBED`, `KEEP_CRYPTO_SWAP`,
`EMBED_P256_OVERLAY` and `USE_OVERLAY_P256_EMBED` are retired: the Makefile
refuses any value. See Known Issues.

**The target strings are embedded byte for byte, or the build fails.**
`HTTPS_HOST` and `HTTPS_SNI` take `A-Z a-z 0-9 . _ -` only: no port, path or
space. `HTTPS_PATH` takes any printable ASCII, including quotes, `$`, `\` and
space, exactly as typed. make does not expand them: `$(VAR)` in a value stays
text and `$$` stays two characters. A space is embedded as is, which does not
make a valid request line, so percent-encode it for a real server. make itself
drops leading blanks from a command-line value. Two combinations are refused:

- `make -e` (also `e` in `MAKEFLAGS`) with any of the three set;
- `make package`, `package-verify` or `package-m3-demo` with any of the three
  set, on the command line or in the environment. Unset them.

**A flag change no longer needs `make clean` (#159).** make tracks source
timestamps rather than the command line, so switching `BACKEND=` or a
profile flag used to leave the previous build's objects in place — silently,
at exit 0, as either a mixed link or no relink at all. `build/flags.stamp`
now closes that: it holds the fully expanded ca65/ld65 command lines, is
compared when the Makefile is *parsed*, and on any change deletes every
object and the PRG before make builds its file database.

Two things to know anyway:

- The compare runs at parse time. `make -n`, `-q` and `-t` still run it and
  `$(warning)` what a real build would delete; they are exempt only from
  writing the stamp and deleting objects (issue #174, fixed). With changed
  flags `make -n` lists only what timestamps make stale (on an otherwise
  fresh tree, "Nothing to be done") and `make -q` answers as if the flags
  had not changed: both describe the old tree, so that stderr warning is
  the only signal.
  A command-line `MAKEFLAGS=` or `MFLAGS=` is a parse-time error.
- `make clean` is still the right move if you want to be certain of a tree
  for any other reason, and it costs about a second.

And the habit the old rule taught is still the one that matters: **neither
the exit code nor the file size proves a build — compare the PRG's sha256.**
Object hashes cannot serve, because ca65 stamps build time into every `.o`
so no two builds agree; ld65 does not propagate it, which is what makes the
PRG deterministic.

### ip65 Build (ip65 backend only)

ip65 is built from the submodule into a flat binary blob at $2000, using
a custom ld65 linker config (`ip65-build/ip65.cfg`), and linked into the
ca65 build via `.incbin`. **A plain `make` produces that blob for you** —
`$(IP65_BIN)` is a real prerequisite of the PRG, and a dependency edge on
`build/net/ip65/ip65_blob.o` forces it to be built before the object that
`.incbin`s it. Verified from a genuinely fresh `git clone` on 2026-08-15:
submodule init, `make ip65-libs`, then plain `make` yields the 47,105 B PRG
with no intermediate step.

What `make` cannot do for you is build the ip65 `.lib` archives the blob
links against, so run `make ip65-libs` once per clone, as in "Before you
build or test" above; `make ip65-blob` builds it if stale (it does not force; flip a byte
of the blob to test provenance). The
build is deterministic: 6,951 B, sha256 `cf1a5ff7809af4e4655e385b378b936054f41046ff2b7604828af3240c2d90dd`.
`make clean` does not remove it, which is why the step is normally
invisible. The UCI backend does not use the blob at all.

You can build ip65 from a nested git worktree. The trap this paragraph used
to describe — ca65 resolving `.incbin` against the current directory, so
`../../../` from a worktree three levels down silently assembled the parent
checkout's blob — was closed by issue #116, which replaced the operand: it is
now a bare `.incbin "ip65-c64.bin"` resolved through
`--bin-include-dir $(abspath ip65-build)`, with no `../` left to resolve.
Re-verified in that exact geometry on 2026-08-31.

What a fresh worktree does need first is `git submodule update --init
--recursive`; without the submodule working trees the ip65 link fails loudly
by name. And if you ever want to check which blob a build actually read,
**flip a byte of it** — do not move it aside, because `make` will simply
rebuild it to the same deterministic hash, which looks exactly like the trap
it is supposed to detect.

## Project Status

Current status of the three shipped products (measured 2026-12-28 on the
v0.8.0 sources at the `libs/nistcurves` v0.18.0 pin, cc65 from Homebrew;
`make clean` before each, then `stat` the PRG and
`grep -c '^al ' build/labels.txt`):

| product | PRG | labels |
|---|---:|---:|
| `c64-https-ip65-onchip` | 47,105 B | 2,306 |
| `c64-https-uci-onchip`  | 47,105 B | 3,553 |
| `c64-https-uci-comb`    | 51,201 B | 3,791 |

The unshipped default profiles (bare `make`, `make BACKEND=uci`) are 47,105 B
too, whatever their label counts, which is the point: **the PRG size is not a
code-size measurement and not a headroom gauge.** Much of each image is
deliberate zero fill, because the ld65 configs mark the inter-region gaps
`fill = yes` so the load addresses stay right. Two different builds sharing a
size tells you nothing; only the sha256 of the PRG proves which build you have.

Progress:

- [x] Project structure and build system
- [x] ip65 submodule integration — 6.8 KB binary blob at $2000 (TCP/UDP/DNS/DHCP/ARP + RR-Net CS8900a)
- [x] Network wrapper with ZP time-sharing — save/restore $02-$1B around ip65 calls
- [x] Crypto primitives — ChaCha20, Poly1305, AEAD (from c64-wireguard), SHA-256, HMAC-DRBG (from c64-aes256-ecdsa)
- [x] X25519 — the vendored `libs/x25519` sibling (constant-time per its `docs/CT_ANALYSIS.md`), built on-chip (no REU) on every profile. `tools/bench_x25519.py` measures one basepoint scalar multiply at **366 s** of C64 time (NTSC, VIC-II blanked, CIA1 TOD; 391 s unblanked). The retired in-tree on-chip copy took 242 s, measured the same way.
- [x] VIC-II blanking during the CPU-bound crypto — `src/vic.s`, scoped to the two X25519 scalar multiplies and the ECDSA verify so the on-screen handshake progress markers stay visible between phases. Worth **6.3-6.8%**, measured both in VICE at 1 MHz and on a U64E at 8/16/48 MHz; see the VIC-II blanking section of `CLAUDE.md`
- [x] HKDF-SHA256 — Extract, Expand, Expand-Label, Derive-Secret (RFC 5869 + TLS 1.3)
- [x] TLS 1.3 record layer — encrypt/decrypt with ChaCha20-Poly1305, nonce construction, sequence numbers
- [x] TLS 1.3 handshake — ClientHello builder (x25519 key_share, SNI; with `PQ_HYBRID=1` also the ML-KEM-768 key share), ServerHello parser (a streaming reader under `PQ_HYBRID=1`), streaming transcript hash
- [x] TLS 1.3 key schedule — early/handshake/master secrets, traffic key derivation, Finished MAC (RFC 8446 §7.1)
- [x] ECDHE x25519 key exchange — generate keypair, compute shared secret; with `PQ_HYBRID=1` (UCI) also ML-KEM-768 KeyGen/Decaps and the hybrid key schedule (`libs/mlkem`)
- [x] TLS 1.3 key schedule integration testing — all 9 HKDF steps verified against RFC 8448 + Finished MAC
- [x] Entropy/DRBG initialization — SID voice 3 noise + CIA timer seeding at boot, DRBG fills for TLS random values
- [x] X.509 certificate parsing — DER parser extracts TBS, public key, signature (r,s), curve ID (the live TLS path accepts P-256 only)
- [x] ECDSA P-256 signature verification — supplied by the `libs/nistcurves` submodule (`ecdsa_verify_256`), always resident under both backends; `src/crypto/ecdsa_verify.s` is a thin dispatcher that packs the big-endian input struct. P-384 verify is **not** built — see Known Issues.
- [x] HTTP/1.1 GET request — build GET, parse response (status + headers + body), plain HTTP end-to-end
- [x] **End-to-end HTTPS GET demo (both backends)** — TLS 1.3 handshake + HTTP GET completes against a local Python TLS listener (ECDSA-P256 cert). Returns `http_status=200`, body `"HELLO FROM TLS SERVER"`.
  - UCI: real Ultimate 64 Elite hardware at both 48 MHz turbo and stock 1 MHz. See `tools/uci/rig_https_local.py` (supports `TURBO_MHZ` env var).
  - ip65: VICE + RR-Net at stock 1 MHz, no warp. The bridge-rig script is `tests/rig_phase3_https_1mhz.py`; the hardware-free macOS feth/pcap rig is `tests/rig_vice_https_macos.py`, and that is where the wall-clock below was taken.
  - ip65 on **real RR-Net silicon — a first, 2026-09-05.** An RR-Net (CS8900a) cartridge in a cartridge port, on its own wired 10.0.66.0/24 segment, ran the whole path at **stock 1 MHz with no turbo and no REU**: DHCP (the C64 took the pinned lease, read back from its own `net_local_ip` rather than from the server's lease file), a DNS lookup over the cartridge, a 141-byte ClientHello with the correct SNI on the cable, application data both ways, and **HTTP 200** with the body byte-checked out of `http_resp_buf` and `net_last_error` `$00`. Every check the rig ran passed. They are not all wire checks: the wire assertions that attribute traffic to the cartridge discriminate it by Ethernet source address, the rest read the C64's own memory back over DMA or assert host-side preconditions, and `tests/rig_ip65_rrnet_hw.py` says which is which. **1,979 s (33.0 min)** from `G` to done, n=1 on both sides — faster than the same profile in VICE at honest 1 MHz, and by **at least** the ~8% the raw figures show, because the VICE number predates the current `libs/nistcurves` pin and the newer pin is slower (the first Known Issues bullet below carries both that figure and the pin caveat). Our first measurement of the real cartridge port. The "body never appears on the wire in clear" check passed *conclusively*, because its positive control — the SNI, which genuinely is in the clear in the ClientHello — was found, making that a claim about the wire rather than about the searcher. **Scope:** this is `ip65-onchip` against the bundled local listener. It does not exercise ip65 against a real internet server, it says nothing about the two UCI images, and it does not touch the chain-validation or name-validation caveats above — `ip65-onchip` still does neither.
  - The same cartridge at **48 MHz turbo, 2026-09-06.** `TURBO_MHZ=48` on the same rig, the same build configuration and the same `G`-to-`CONNECTION CLOSED` boundary: **43.1 s, a 46x speed-up** over the 1 MHz run above. That comparison is like-for-like — same rig, same cartridge, real silicon on both sides — and is a different kind of claim from the VICE comparison in the bullet above, which crosses a `libs/nistcurves` pin and therefore stays a lower bound. The open risk was CS8900a register timing at turbo, which is the reason the rig defaults to stock speed, and it did not materialise: DHCP completed on the automatic attempt with no retries, because ip65's ~15 s budget rides CIA2 timer B and the CIA timers run at real phi2 at every CPU clock (measured, with the negative control that separates that from a CPU still at 1 MHz, in `docs/engineering-notes.md`; reproducer `tools/probe_cia_timer_rate.py`). **24 of 25 checks passed, and the one that failed has to be read before this run is quoted.** `check_tls_connected` samples `tls_state` over DMA, and at 48 MHz the window in which that value exists — between the traffic-key derivation and `tls_close` — fits inside a single poll. So the handshake's completion at turbo is **inference from converging evidence** (HTTP 200 and the exact body out of the C64's own buffer, `TLS HANDSHAKE OK` on screen, application data both ways on the cable) **rather than the direct observation the 1 MHz run had.** It is the weaker of the two results and the check was left red rather than softened; `tests/rig_ip65_rrnet_hw.py` says why, and issue #204 tracks the fix. **Nothing else widens:** still one device, one cartridge, one local listener, the same port-only deviation from the shipped image, and still no server-name validation on ip65. This adds a second clock and no more.
- [x] **Real public-internet HTTPS (UCI, turbo)** — github.com, browserleaks.com and lwn.net all return `http_status=200` on real U64E hardware at 48 MHz. Needed three pieces of work over the local-listener path: a streaming handshake-message deframer (`src/tls_deframe.s`) for flights where handshake messages don't align with TLS records; a 2048 B `cert_buf` under UCI so larger real leaves fit; and — the last blocker — clamping the UCI adapter's `SOCKET_READ` request to the receive ring's free space, without which any flight over ~4 KB lost its tail to a ring-wrap drop. Build-time target is `make HTTPS_HOST=<host>` / `HTTPS_PATH=<path>`; the rig is `tools/uci/rig_https_live.py`.
  - **C64 Ultimate at 64 MHz, 2026-12-05.** Both UCI release images fetched en.wikipedia.org's Commodore 64 article (772,127 B, complete) and browserleaks.com, 3 of 3 each. browserleaks.com negotiated X25519MLKEM768; Wikipedia picked plain X25519 that day and X25519MLKEM768 again on 2026-12-09, so its choice must not be relied on. The device ran a development firmware build, so the timings are not a stock baseline. Figures and the post-quantum cost measurement: the C64 Ultimate sections at the end of `docs/engineering-notes.md`.
- [x] **Wikipedia article into REU + on-screen viewer (stretch goal, UCI/comb) — demonstrated.** `make BACKEND=uci USE_NISTCURVES_ONCHIP_COMB=1 HTTPS_HOST=en.wikipedia.org HTTPS_PATH='/w/index.php?title=Commodore_64&action=raw' HTTPS_BODY_TO_REU=1` streams the article body into REU bank 16 (`$10:0000`) and drops into a scroll viewer (`src/viewer.s`, CRSR/SPACE/F1/HOME/Q); the handshake, the GET and the viewer all work on a U64E @ 48 MHz. Rig: `tools/uci/rig_https_wiki.py`.

### Known Issues

- **The REU viewer build does not assemble with the trust store and the hybrid
  together.** `HTTPS_BODY_TO_REU=1` with `TRUST_STORE=1 PQ_HYBRID=1` stops at a
  branch range error in `src/boot.s`. Without `TRUST_STORE`, comb with
  `PQ_HYBRID=1` still does not link (`CRYPTO_HOT` overflows); onchip does.
- **A disk error at OPEN can look like a missing slot file.** The firmware
  answers it `FILE DOESN'T EXIST`. The trust store fails closed on a missing slot
  except in two cases it cannot tell from a normal store: `TRUSTED-HOSTS.B` at
  generation 2 missing beside `.A` at generation 1 (that reads as a first save,
  so the older slot is used), and no slot file found at all (an empty store, so
  every host is a first use). That a disk error is answered this way comes from
  reading the firmware source; it was not reproduced.
- **The key extractor bounds only where a match starts.** The BIT STRING
  length and the 64 public-key bytes are read without a check against the end of
  the certificate.
- **The handshake is slow, and the ECDSA P-256 verify dominates it.** Every figure here is quoted from the measurement record in `CLAUDE.md`. At the current pin (`libs/nistcurves` v0.18.0, U64E, n=3) a verify takes 11.6 s (`uci-onchip`) or 10.9 s (`uci-comb`) at 48 MHz and 34.1 s or 31.8 s at 16 MHz, and handshake + GET against the local listener takes 34.4 s or 33.7 s at 48 MHz (test builds with `HTTPS_SNI`). The rest of this bullet was taken at older pins, at the **`libs/nistcurves` v0.6.0 pin** except where noted, so treat it as history rather than as current. End-to-end handshake + GET against the local listener, U64E, master 2ceb5b1: **80.8 s** (REU profile, 48 MHz), **45.5 s** (onchip profile, 48 MHz), **1,157.7 s** (REU, stock 1 MHz). One point of that sweep has been carried forward: 48 MHz REU measures **82.1 s** at v0.9.1 and **82.4 s** at v0.10.1 (n=1 each, so the 0.4% step between them is noise; the 1.6% from v0.6.0 is the FIPS 186-5 public-key validation gate v0.7.0 added). No other point of that sweep has been re-measured. Newer handshake timings at the v0.15.0 pin (same PRG bytes as v0.17.0) exist for both UCI images: U64E at 48 MHz (`docs/release-notes-v0.6.0.md`) and C64 Ultimate at 64 MHz (end of `docs/engineering-notes.md`). They stop at client Finished, so they do not compare directly with the handshake + GET figures here. On the REU-less stock-C64 path (ip65 + onchip, no REU, honest 1 MHz in VICE) the whole run measured **2,159.7 s = 36.0 min**, of which the verify stretch alone was 1,416.7 s. That is fine for the local listener, which holds the connection open; it exceeds a typical 10-30 s real-world server handshake window.
- **P-384 is retired from the handshake.** (The CA check above verifies a P-384 CA signature after the connection is closed; that is separate.) In the handshake the client verifies ECDSA P-256 only: the ClientHello offers `ecdsa_secp256r1_sha256` (0x0403) alone, and a P-384, RSA or Ed25519 certificate, or a 0x0503 CertificateVerify, is refused (`tools/test_curve_refusal.py`). One caveat, because the key extractor scans rather than parses: a leaf that also carries a P-256 public-key pattern later in its bytes has THAT key extracted, and CertificateVerify is checked against it.
- **Real-server reach is UCI + turbo only, and has size limits.** The public-internet HTTPS above works on both UCI images (`uci-onchip` and `uci-comb`) at turbo, though lwn.net is on record for comb only; the stock-C64 ip65 path is far too slow for a real server's connection window (~26 min per fetch). Among real leaves, en.wikipedia.org's 1636 B leaf needs the 2048 B UCI `cert_buf` (fits); anything larger, or a server that ignores `max_fragment_length` and sends >548 B records (e.g. Cloudflare), is out of scope. Cloudflare additionally enforces a ~15 s connect-to-first-request deadline the C64 cannot meet and is deliberately unsupported.
- **The wikipedia stall was a client bug, now fixed.** Historical note for anyone bisecting: TLS flights larger than the ~4 KB UCI receive ring used to stall permanently, because `net_poll` requested a fixed 512 B and its fill loop dropped bytes past the ring's current free space (discarded as "delivered"). Fixed by clamping the `SOCKET_READ` request to ring free space (`src/net/uci/net.s`). It was never a firmware bug; github/browserleaks/lwn flights are under 4 KB and were unaffected.
- **VICE 3.9** previously appeared to crash on chained HMAC-SHA256 calls (backend-independent — affects the crypto-only test suites), but this was caused by hardcoded port numbers bypassing the test harness port allocator. With proper `ViceInstanceManager` usage (no hardcoded ports), all N=1..10 chained calls succeed reliably.

## Test Automation

`tools/run_all_tests.py` dispatches every suite named in `SUITE_ORDER` (that
tuple is the source of truth, and no count is quoted here because branches add
suites; `tools/test_runner_coverage.py` fails the build if a
`tools/test_*.py` defining `run_tests()` is missing from it). They use the
[`c64-test-harness`](https://github.com/JC-000/c64-test-harness) package to
drive VICE via its binary monitor protocol. VICE runs the **ip65 backend by
default** (the UCI backend targets real hardware — see the hardware section
below). The runner allocates a fresh VICE instance per suite, with `-reu
-reusize 512`, which the sibling P-256 code requires. All tests log VICE PID
and port for multi-agent safety.

Measured 2026-09-05 on an M-series Mac, on master and before this branch,
plain `python3 tools/run_all_tests.py` (so: the default ip65 REU-profile
build). Suites added since move the TOTAL, so re-run it rather than quoting
this:

```
TOTAL: 329/329 passed, 0 failed -- 1 suite(s) SKIPPED: hs_sequence
```

**Every dispatched suite ran but one: `hs_sequence` did not.** It needs `tls_deframe_pump`, which
only exists in a `TLS_STREAM_DEFRAME` (i.e. `BACKEND=uci`) build, so the runner
skips it *loudly* and prints a warning that the aggregate does not certify it.
Read the skip line, not just the TOTAL. The `x509` suite alone takes ~2 min and
sets the wall-clock floor for the whole run.

| suite | assertions |
|---|---:|
| `x25519` | 97 |
| `x25519_pin` | 2 (reads the submodule off disk) |
| `net` | 65 |
| `http` | 61 |
| `crypto` | 22 |
| `tls_handshake` | 21 |
| `finished_verify` | 18 |
| `tls_record` | 17 |
| `hkdf` | 12 |
| `x509` | 11 |
| `keyschedule` | 9 |
| `sha256` | 7 |
| `entropy` | 7 |
| `ecdh_zero_check` | 6 |
| `reu_row_abi` | REU profile only |
| `hs_sequence` | needs `BACKEND=uci` |

Suites added after that snapshot are not in the table, among them
`resp_display`, `curve_refusal`, `hs_gate_pins` and `certverify_der`;
`SUITE_ORDER` is the list. The P-384 policy and driver suites
(`tools/test_p384_policy.py`, `tools/test_p384_driver.py`, run directly) build
with a fixed ring date, so their verdicts do not move with the commit date.

```bash
tools/mkvenv.sh && . .venv-$(python3 -c 'import sys;print("%d.%d"%sys.version_info[:2])')/bin/activate

# Run every dispatched suite in parallel (one VICE instance per suite)
python3 tools/run_all_tests.py
python3 tools/run_all_tests.py --skip-slow   # drop the x509 suite (11 assertions, but ~2 min: the ECDSA verify)
python3 tools/run_all_tests.py --workers 6   # limit concurrent VICE instances

# Individual suites (assertion counts in the table above; run the suite for a current figure)
python3 tools/test_net.py               # ip65 integration, ZP save/restore, ring buffer, TCP recv callback
python3 tools/test_sha256.py            # NIST vectors, boundary cases, random inputs
python3 tools/test_crypto.py            # ChaCha20/Poly1305/AEAD RFC 7539 vectors + random
python3 tools/test_hkdf.py              # RFC 5869 vectors, TLS 1.3 key schedule, random
python3 tools/test_tls_record.py        # nonce, seq increment, encrypt/decrypt, roundtrips
python3 tools/test_x509.py              # DER parse P-256/P-384, ECDSA verify (valid+tampered+boundary)
python3 tools/test_tls_handshake.py     # transcript hash, ClientHello, ServerHello, key schedule (RFC 8448), Finished MAC
python3 tools/test_keyschedule_steps.py # key schedule step-by-step (RFC 8448 vectors)
python3 tools/test_entropy.py           # SID/CIA hardware init, DRBG seeding, output quality
python3 tools/test_http.py              # HTTP/1.1 GET builder, response parser, status codes
python3 tools/test_x25519.py            # fe25519 field ops, x25519_clamp, scalarmult + RFC 7748 vectors
python3 tools/test_x25519_pin.py        # libs/x25519 checkout is the reviewed pin (host-side, milliseconds)
python3 tools/test_finished_verify.py   # the server-Finished REJECTION path, driven over DMA
python3 tools/test_ecdh_zero_check.py   # the all-zero X25519 shared secret must abort the handshake
python3 tools/test_reu_row_abi.py       # reu_fetch_mul_row takes its row index where SPEC 8.2 says
                                        # (REU profile only — a bare `make`, which is what the runner builds)
python3 tools/test_hs_sequence.py       # BACKEND=uci only — skipped by the runner on an ip65 build

# Not dispatched by run_all_tests.py — run these directly
python3 tools/test_cold_bank.py        # comb cold bank on a 6502 model; builds its own comb image
python3 tools/test_cold_bank_vice.py   # the same bank under VICE, incl. a cut-short LOAD
python3 tools/test_tls_deframer.py     # streaming deframer; needs BACKEND=uci and minted cert fixtures.
                                       # Deliberately undispatched: its run_tests() has a different
                                       # signature and returns a 4-tuple (UNDISPATCHED_SUITES says why).
python3 tools/test_chained_hmac.py     # chained HMAC-SHA256 stability (N=1..10)
python3 tools/test_ecdsa_kat_oracle.py # ECDSA P-256 KAT, 3 valid + 3 negative CAVP. Speaks the
                                       # runner's interface but is deliberately undispatched:
                                       # six full VICE verifies is tens of minutes, and an
                                       # aggregate that slow is one nobody runs. See
                                       # UNDISPATCHED_SUITES, and C64_MAKE_ARGS in its docstring
                                       # to point it at a shipped profile.
python3 tools/test_pins.py             # each submodule checkout matches the gitlink (host-side,
                                       # under a second; also collected by pytest)
python3 tools/test_x509_name.py        # BACKEND=uci only — SAN dNSName matching + wildcards
python3 tools/test_package_verify.py   # pure-logic tests for the release gate (no VICE, no build)
python3 tools/test_pytest_boundary.py  # the pytest collection boundary below is intact

# Benchmark
python3 tools/bench_x25519.py         # X25519 basepoint multiply: 366 s C64 time (VIC blanked, CIA1 TOD)
python3 tools/bench_x25519.py --no-blank  # same multiply unblanked: 391 s — the badline A/B

# Integration tests (require the bridge/TAP rig + dnsmasq; see scripts/setup-bridge-tap.sh below)
python3 tools/test_dns.py             # 4 tests: DNS resolution via ip65 over TAP (label, known host, second host, unknown host)
python3 tools/test_http_integration.py # 5 tests: end-to-end plain HTTP GET over TAP (DNS + TCP + request/response)

# End-to-end bridge tests (require br-c64 bridge, RR-Net; see below)
sudo PYTHONPATH=tools python3 tests/rig_phase1_dhcp.py   # DHCP over RR-Net bridge
sudo PYTHONPATH=tools python3 tests/rig_phase2_http.py   # Plain HTTP GET over bridge
```

### `pytest` is not the runner here

Almost nothing in this repo is a pytest test, and the file names hide
that. The suites above are dispatched by `tools/run_all_tests.py`, which
allocates a VICE instance per suite and calls
`run_tests(transport, labels, seed)`; their `test_*` functions take
positional arguments rather than fixtures, so pytest can only ever report
`fixture 'transport' not found`. The scripts in `tests/`, `tools/uci/` and
several under `tools/` are `main()` programs with no `def test_` at all,
so pytest collects zero from them and says nothing about it.

The two rig directories are named `rig_*.py` for exactly that reason —
`tests/` since #111, `tools/uci/` since its follow-up. A rename is what
holds no matter which directory pytest is invoked from; `norecursedirs`
is what keeps a root-level run out of them. Both halves are pinned by the
guard.

`pytest.ini` therefore pins `testpaths` to the modules that really are
pure-logic and pytest-runnable — that list is the enumeration, so read it
in `pytest.ini` rather than trusting a count here — and `conftest.py`
prints the scope of the run in both the header and the summary. A bare
`pytest` at the repo root is green (exit 0), and says in the same breath
that this is not a statement about the C64 suites or the rig scripts.
`pytest tests/` and `pytest tools/uci/` both exit 5, "no tests ran", with
an explanation naming the right README.

**Some of those modules execute shipped 6502 bytes of a `BACKEND=uci` build**
(the `tools/test_uci_*.py` ones). `conftest.py` gives them a fresh private UCI
build, whatever `build/` holds, so a bare `pytest` needs `git`, cc65 and make.
If that build fails the run fails; `C64_UCI_TESTS_OPTIONAL=1` turns it into a
loud skip.

`testpaths` applies only when pytest is invoked from the rootdir, so from
a subdirectory you get that subdirectory instead — from `tools/`, the same
passes plus a wall of `fixture 'transport' not found` errors, exit 1. That
is the honest signal (pytest genuinely cannot run those modules) and it is
loud, which is the opposite of the problem being fixed here. No total is
quoted in either paragraph on purpose: it moves with `testpaths` and with
the build state, and the numbers that used to stand here were stale.

`tools/test_pytest_boundary.py` fails if the boundary drifts in any
direction — a pure-logic module missing from `testpaths`, a listed module
pytest cannot run, a `test_*.py` reappearing in `tests/` or `tools/uci/`,
or a rig directory dropping out of `norecursedirs`. See issue #109.

### End-to-End Bridge Tests (ip65 backend)

Full end-to-end tests that drive the real c64-https binary in VICE over a Linux bridge with RR-Net ethernet (the same pattern used by [`c64-test-harness` bridge networking](https://github.com/JC-000/c64-test-harness/blob/master/docs/bridge_networking.md)). These exercise the **ip65/RR-Net path only**: DHCP (phase1), plain HTTP (phase2), and HTTPS (phase3 via `tests/rig_phase3_https_1mhz.py`). VICE runs at **normal speed** (warp breaks RR-Net DHCP), so these tests need generous timeouts (~90-120s per phase).

The HTTPS phase is long. The nearest measured figure is from the
hardware-free macOS rig rather than this Linux bridge:
`tests/rig_vice_https_macos.py`, ip65 + onchip profile with no REU,
honest 1 MHz, **1,552.7 s = 25.9 min** from the fetch key to connection close
at v0.8.0 (one run; built with `HTTPS_PORT=4433`). Budget accordingly;
do not assume the bridge rig matches it exactly.

On macOS the equivalent rig uses a feth pair plus pcap instead of a
Linux bridge — brought up by a host-installed, sudo-allowlisted helper
(`sudo -n /usr/local/libexec/c64-harness/c64-https-rig-up.sh`; `tests/rig_vice_https_macos.py`
runs it itself when the rig is down), and a VICE built with
the pcap driver's `geteuid()==0` gate patched out, because stock macOS
VICE binaries reject unprivileged `-ethernetiodriver pcap`. See the
"VICE ip65 rig" section of `CLAUDE.md`.

**Setup:**

```bash
# Create the bridge, TAP interfaces, and start dnsmasq (DHCP + DNS)
sudo ./scripts/setup-bridge-tap.sh

# Tear down (also handles stale VICE processes, legacy tap-c64, vicerc files)
sudo ./scripts/cleanup-bridge-tap.sh
```

The setup script creates `br-c64` with `tap-c64-0`/`tap-c64-1`, assigns `10.0.65.1/24` to the bridge, and starts dnsmasq providing DHCP (pool 10.0.65.50-150) with DNS overrides (`zimmers.net` and `foo.invalid` → `10.0.65.1`; a dnsmasq `--address=/d/` answers for `d` and every subdomain, so `www.foo.invalid` is covered too). The `BridgeEnv` context manager in `tools/https_e2e/env.py` wraps both scripts for use in tests.

**Library:** `tools/https_e2e/` exposes a reusable public API:

| Module | Public API |
|--------|-----------|
| `env.py` | `BridgeEnv` (context manager), `check_prerequisites()` |
| `vice_on_bridge.py` | `launch_vice_on_bridge()` → `ViceHandle`, `shutdown_vice()` |
| `c64_menu.py` | `press_key()`, `wait_for_screen_text()`, `get_screen_text()` |
| `http_listener.py` | `start_http_listener()` → `HttpListenerHandle`, `stop_http_listener()` |
| `https_listener.py` | `start_https_listener()` → `HttpsListenerHandle`, `stop_https_listener()` |

### Ultimate 64 Elite / C64 Ultimate Hardware Tests (UCI backend)

Scripts under `tools/uci/` drive a real Ultimate 64 Elite or C64 Ultimate over
the network, exercising the **UCI backend only** (built with `make
BACKEND=uci`). They DMA the PRG into RAM, run the boot, and snapshot UCI/TLS
state on completion or timeout. These scripts do not run under VICE.

The device address comes from `U64_HOST`. Every rig script defaults it to
`192.168.1.81` if unset, but `tools/uci/_device_lock_helper.py` — the shared
device-queue helper — defaults to a different address, so **set `U64_HOST`
explicitly** rather than relying on a default agreeing with itself.

The device is shared — across sessions and across the `c64-*` repos — so every
script here queues for it, and the wait has **one** budget:
`C64_DEVICE_LOCK_TIMEOUT`, default **1800 s (30 min)**. Every rig takes the
lock through `acquire_device_lock()` in `tools/uci/_device_lock_helper.py`, and
`tools/test_device_lock_timeout.py` fails if any script grows a budget of its
own back. A malformed value (`30m`, `2 min`, `0`) is a hard error before the
device is touched rather than a silent fall back to the default; an empty value
falls back with a notice. While waiting, a progress line goes to **stderr**
every 30 s — elapsed, budget, holder PID, lockfile age (flagged stale past the
60 s progress window) and queue depth — so a half-hour block is distinguishable
from a hang. stdout stays parseable.

That budget is **not** the longest run you may queue behind. The harness
re-arms its deadline on every poll while the holder is alive and its lockfile
is fresh, so a waiter sits behind one long healthy holder indefinitely; the
budget bounds only the waits it refuses to extend — a dead or wedged holder,
and a **handoff chain**. Several lanes cycling one device is the case that
bites: after the **fourth** change of holder identity the harness stops
extending for the rest of that acquire (four, not three — `_MAX_HOLDER_HANDOFFS`
is 3 but extension survives `handoffs <= 3`), and from there the budget is
everything. Take that boundary from `tools/test_device_lock_timeout.py`, which
asserts it against the harness's real behaviour: the upstream docstring that
said three was fixed in c64-test-harness#232 and is now deliberately
literal-free, so there is no number there to check yours against. That is issue #212, and it
is why the old hardcoded 120 s could fail against a device that was merely
busy. Raise it when you know you are behind a long run:

```bash
C64_DEVICE_LOCK_TIMEOUT=7200 python3 tools/uci/rig_https_live.py   # queue for 2 h
```

**Prerequisite — `c64-test-harness` (same as the VICE suites above).** It is a separate public package, not vendored here; `requirements.txt` carries only `cryptography`. Without it every script in this directory dies at import with `ModuleNotFoundError: No module named 'c64_test_harness'`:

```bash
git clone https://github.com/JC-000/c64-test-harness    # sibling of this repo
tools/mkvenv.sh             # venv with the harness installed editable
```

Install it into the **same interpreter you run the scripts with** — if you use a virtualenv, `pip` and `python3` must both be that venv's, or the import fails despite the install appearing to succeed.

```bash
python3 tools/uci/boot_check.py              # UCI firmware detection
python3 tools/uci/phase2_check.py            # DHCP + local IP readback
python3 tools/uci/phase3_tcp_echo.py         # TCP connect/send/recv
python3 tools/uci/rig_http_local.py          # HTTP GET against local listener
python3 tools/uci/rig_http_live.py           # HTTP GET against a real server
python3 tools/uci/rig_https_local.py         # HTTPS GET (TLS 1.3 + ECDSA-P256)
python3 tools/uci/rig_https_live.py          # HTTPS against a real public server
python3 tools/uci/rig_https_wiki.py          # the Wikipedia fetch into the REU
python3 tools/uci/rig_https_banner.py        # the only rig that walks the menu into do_https_get
python3 tools/uci/rig_https_print_body.py    # wrapper: print the response body
python3 tools/uci/rig_https_bad_finished.py  # client must ABORT on a forged server Finished
python3 tools/uci/bench_ecdsa_u64e.py        # ECDSA verify wall-clock sweeps
```

`tools/uci/README.md` is the authoritative list. Note that every HTTPS rig
except `rig_https_banner.py` enters through a DMA'd `http_get` trampoline
rather than the on-screen menu, so the banner path has exactly one test.

These are `rig_*.py`, not `test_*.py`, for the same reason as `tests/`: a
hardware `main()` script named the pytest way gets walked by pytest, collects
zero, and reports nothing — which reads as coverage it does not have (issue
#109). `tools/uci/README.md` lists all of them; `tools/test_pytest_boundary.py`
fails if a `test_*.py` file reappears in either rig directory.

**Prerequisite — the REU, unless you build the on-chip profile.** The default
`make BACKEND=uci` image is the *REU profile*: X25519's field multiply and the
P-256 archive both fetch their multiply rows from REU banks by DMA. On a device
with **Settings → C64 and Cartridge Settings → RAM Expansion Unit → Disabled**
(the C64 Ultimate's factory setting) that DMA silently no-ops, the handshake
derives a wrong shared secret, and the client spins ~44 minutes on a screen
ending `KEYS ENC1 RX` — which reads as a lockup (issue #97). Either enable the
REU, or build the profile that needs none:

```bash
make clean && make BACKEND=uci USE_NISTCURVES_ONCHIP=1
```

Every script that exercises the crypto path (`rig_https_local.py`,
`rig_https_live.py`, `rig_https_wiki.py`, `rig_https_bad_finished.py`,
`bench_ecdsa_u64e.py`, and the `rig_https_print_body.py` wrapper,
which inherits it by importing
`rig_https_local`) now **preflights this in one
REST call and exits 4 in seconds** if a REU-profile build meets a device with no
REU. It **also exits 4 when it cannot read the setting at all** — the read
raised, the response had a shape it does not recognise, or the value came back
empty (issue #179). That is not a device verdict: nothing has been learned
about whether the REU is there, and the failure text lists the causes in order,
device reachability first. It used to warn and carry on, which meant the guard
could go missing without anyone noticing. On-chip builds skip the check
entirely — no REST call is made — so the REU-less configuration is unaffected.
The preflight never writes device config — the U64E is queue-shared and config
writes persist until power cycle, so enabling the REU is yours to do.
`C64_SKIP_REU_PREFLIGHT=1` bypasses it. Note `boot_check.py` is deliberately
not guarded, so it does not exercise this path.

`rig_https_bad_finished.py` is the negative path: it talks to
`tools/https_e2e/evil_listener.py`, a hand-rolled TLS 1.3 server that
flips one bit of the server Finished `verify_data` before encryption
(corrupting the ciphertext instead would be caught by Poly1305 and never
reach the Finished comparison). Run `FINISHED_MODE=good` first as the
control. `tools/test_finished_verify.py` is the VICE-only equivalent.

`rig_https_local.py` is the end-to-end HTTPS demo (UCI backend only): it boots the U64E at 48 MHz turbo, connects to a local Python TLS listener using the test cert under `tools/https_e2e/certs/`, and confirms a full TLS 1.3 handshake + HTTP GET. That cert is gitignored throwaway material — the directory is empty in a fresh clone and the pair is generated on first use, with no dependency beyond the standard library (`python3 tools/https_e2e/ensure_certs.py` mints it by hand). With `DEBUG_CAPTURE=1`, each run writes a timestamped artifact directory under `$UCI_DEBUG_DIR` (default `/tmp/uci_https_debug/`) with raw 6510 bus trace, TLS state snapshot, and listener result.

Environment variables honored by `rig_https_local.py`:

- `U64_HOST` (default `192.168.1.81`) — U64E address
- `C64_DEVICE_LOCK_TIMEOUT` (default `1800`) — seconds to queue for the shared device; see the paragraph above
- `TURBO_MHZ` (default `48`) — C64 CPU speed. `TURBO_MHZ=1` runs the test at stock 1 MHz with every wall-clock budget auto-scaled, and is validated end-to-end on real U64E hardware; the handshake + GET itself measured 1,157.7 s (~19 min) there, not the full budget.
- `HTTPS_PORT` (default `443`, falls back to `4433` if the bind fails)
- `SENTINEL_POLL_TIMEOUT`, `ACCEPT_TIMEOUT` — per-test overrides in seconds; default to `600 * max(1, 48 / TURBO_MHZ)`.
- `EXTERNAL_LISTENER=1` (plus `EXTERNAL_HOST`, `EXTERNAL_PORT`, default `4433`) — skip the inline listener and point the C64 at an out-of-band server, e.g. the `c64-https-listener.py` from a release.
- `DEBUG_CAPTURE` (default `1`) — set to `0` to disable the bounded 6510 bus stream.
- `KEEP_DEBUG_ON_PASS` (default `0`) — set to `1` to preserve artifacts on PASS runs.
- `UCI_DEBUG_DIR` (default `/tmp/uci_https_debug`) — base directory for run artifacts.

## Related Projects

Vendored as submodules and linked into the PRG:

- [c64-nist-curves](https://github.com/JC-000/c64-nist-curves) — `libs/nistcurves`, the ECDSA P-256 verify used for CertificateVerify
- [c64-mlkem](https://github.com/JC-000/c64-mlkem) — `libs/mlkem`, ML-KEM-768 for the X25519MLKEM768 hybrid; linked only under `PQ_HYBRID=1` (both shipped UCI images)
- [c64-x25519](https://github.com/JC-000/c64-x25519) — `libs/x25519`, the X25519 in every build since #245 (on-chip profile, via `tools/integration/build_x25519.sh`; lookup tables generated at runtime by `src/crypto/x25519_tables.s`).
- [ip65](https://github.com/cc65/ip65) — the TCP/IP stack behind the ip65 backend

Not vendored — origin of code that now lives in-tree, or tooling:

- [c64-wireguard](https://github.com/JC-000/c64-wireguard) — ChaCha20, Poly1305, ChaCha20-Poly1305 AEAD
- [c64-aes256-ecdsa](https://github.com/JC-000/c64-aes256-ecdsa) — AES-256, SHA-256, ECDSA P-256, HMAC-DRBG
- [c64-test-harness](https://github.com/JC-000/c64-test-harness) — VICE test automation framework
- [c64-lib-contract](https://github.com/JC-000/c64-lib-contract) — the segment-naming / manifest contract the crypto submodules follow

## License

See repository for license terms.
