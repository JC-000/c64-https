#!/usr/bin/env python3
"""rig_trust_policy.py -- the trust policy, end to end, on a real Ultimate (#155, L3).

tools/test_trust_policy_6502.py runs the shipped policy against models.
This walks the MENU on the U64E, the way a person does, with the store on
the firmware's real removable volume (/USB1 on the U64E) and a real TLS 1.3
server, and reads the result back through c64-test-harness's storage API
(tools/uci/_trust_storage.py, under the DeviceLock). Two modes:

LOCAL (default). A listener on this Mac serves a self-signed P-256 leaf
whose SAN dNSName is this Mac's LAN address, which is also what the rig
types at the HOST prompt (the firmware dials it; x509_name.s matches it).
Build with the test store directory and the listener's port:

    make clean && make BACKEND=uci USE_NISTCURVES_ONCHIP_COMB=1 TRUST_STORE=1 \\
        PQ_HYBRID=1 TRUST_STORE_DIR=/USB1/c64https-test HTTPS_PORT=4433
    U64_HOST=... python3 tools/uci/rig_trust_policy.py

  1  first use, EMPTY store, key K1      TRUST STORE EMPTY, NEW HOST; the
                                        check cannot run (no verifier file in
                                        the test directory), so the policy
                                        prints CA NOT VERIFIED 60 and asks
                                        TRUST THIS KEY? Y/N; Y: KEY RECORDED; TRUSTED-HOSTS.A =
                                        the mirror's TOFU record for (host, K1)
  2  same key                           KNOWN KEY; the GET completes; the
                                        store is not written
  3  listener RESTARTED with a NEW key  KEY CHANGED; the full hash; CA NOT
     K2; N, then N                      VERIFIED 60, ACCEPT? Y/N, then CONTINUE
                                        UNPINNED? Y/N; no client Finished (the
                                        listener never completes its
                                        handshake); store unchanged
  4  K2 again; Y (accept)               ACCEPT ARMED
  5  K2, 'G' again                      the GET completes; TRUSTED-HOSTS.B =
                                        ACCEPTED/K2, generation 2
  6  listener restarted with K1;        KEY CHANGED, then UNPINNED: the
     N, then Y                          rig sees a second connection that
                                        completes; the store is unchanged

The P-384 chain check's verifier file is deliberately NOT uploaded: this rig
certifies the policy's no-check arm on hardware. The check itself, with the
file, is rig_chain_check.py.

BUNDLE (RIG_MODE=bundle): the signed pin bundle, TRUSTED-HOSTS.P, on the
shipped-shape onchip image plus TRUST_BUNDLE=1 (no PQ_HYBRID: the pair does
not link, the Makefile says so). The test-only key signs, the rig puts the
file in the test directory with the harness storage API, the store is
emptied before every case (first use), and the screen plus the image's state
bytes (tb_verdict, tb_found, tp_bwarn; tb_loaded is 0 once trust_bundle has consumed the ring) are read after each:

    make clean && make BACKEND=uci USE_NISTCURVES_ONCHIP=1 TRUST_STORE=1 \\
        TRUST_BUNDLE=1 TRUST_STORE_DIR=/USB1/c64https-test HTTPS_PORT=4433
    RIG_MODE=bundle U64_HOST=... python3 tools/uci/rig_trust_policy.py

  a  good bundle, pin = the server's key   VERIFYING BUNDLE..., BUNDLE PIN
                                           <K1>, no mismatch; KEY RECORDED
  b  good bundle, a different pin          BUNDLE MISMATCH EXP <pin> GOT <K1>,
                                           the fetch completes, then RECORD
                                           KEY? A=YES: N records nothing; the
                                           same file again (cached verdict) and A
                                           records ACCEPTED/K1
  c  one signature byte flipped            BUNDLE BAD SIGNATURE; the (wrong)
                                           pin is NOT used: no BUNDLE PIN, no
                                           mismatch, tb_verdict = BAD
  d  signed, generation = floor - 1        BUNDLE OLD GEN; same: pin unused

Every case uses a different generation, so a different digest: the C64
caches a verdict per digest per boot (a trailer swapped under unchanged
content changes nothing it uses), and a reused body would hide a bad
signature behind an earlier good verdict. RIG_ONLY=a,c runs those cases;
RIG_RED=a serves case a a copy of its own bundle with one signature byte
flipped, RIG_RED=c serves case c a correctly signed copy: each must FAIL the
rig, which is what shows the check can go red.

LIVE (RIG_MODE=live): one GET of the build-time host, first use, on comb
with en.wikipedia.org built in. The REU viewer (HTTPS_BODY_TO_REU=1) is
left out: it does not assemble together with PQ_HYBRID=1 and TRUST_STORE=1.
The line below was only link-tested; it has not yet run on a device.

    make clean && make BACKEND=uci USE_NISTCURVES_ONCHIP_COMB=1 TRUST_STORE=1 \\
        PQ_HYBRID=1 TRUST_STORE_DIR=/USB1/c64https-test \\
        HTTPS_HOST=en.wikipedia.org HTTPS_PATH=/wiki/Commodore_64
    RIG_MODE=live U64_HOST=... python3 tools/uci/rig_trust_policy.py

  L  TRUST STORE EMPTY, NEW HOST; CA NOT VERIFIED 60, TRUST THIS KEY? Y; KEY
     RECORDED; TRUSTED-HOSTS.A holds en.wikipedia.org's record, whose first 4
     bytes are the ones shown on screen. The key this Mac sees for the
     host is printed beside it (informational: edges may differ).

Both modes work in /<volume>/c64https-test (the image's TRUST_STORE_DIR,
shared with rig_trust_store.py), which the rig creates if missing and in
which it only ever writes and deletes TRUSTED-HOSTS.A / TRUSTED-HOSTS.B, refuses if it
holds anything else (listing, plus TRUSTED-HOSTS.P by name), and removes at the
end. The volume must be in storage_writable_volumes(), and an explicit
TRUST_STORE_DIR in the environment must match the image; a device without
one (a C64U with no medium lists only Flash and Temp) is COULD NOT RUN,
exit 2, before the device is touched. Any other storage error (lock, FTP)
is a failure, exit 1. Every fetch is allowed to finish (or to refuse and
close) before the next key; the C64 is reset only at boot, before any
socket, and at the end after the close is confirmed.

Exit: 0 pass, 1 a check failed, 2 could not run, 3 lock timeout, 4 device
prep/preflight/load refused.
"""
from __future__ import annotations

import datetime
import hashlib
import json
import os
import socket
import ssl
import sys
import threading
import time
from pathlib import Path

HERE = Path(__file__).resolve().parent
REPO = HERE.parents[1]
sys.path.insert(0, str(HERE))
sys.path.insert(0, str(REPO / "tools"))

from c64_test_harness.backends.device_lock import DeviceLock, DeviceLockTimeout  # noqa: E402
from c64_test_harness.backends.ultimate64_client import Ultimate64Client          # noqa: E402
from c64_test_harness.uci_network import disable_uci, enable_uci                  # noqa: E402
from cryptography import x509                                                     # noqa: E402
from cryptography.hazmat.primitives import hashes, serialization                  # noqa: E402
from cryptography.hazmat.primitives.asymmetric import ec                          # noqa: E402
from cryptography.x509.oid import NameOID                                         # noqa: E402

from _device_lock_helper import LockTimeoutConfigError, acquire_device_lock        # noqa: E402
from _device_prep import DevicePrepError, prepare_device                          # noqa: E402
from _device_restore import restore_device_state                                    # noqa: E402
from _petscii_keys import push_keys, target_keys                                 # noqa: E402
from _chain_screen import open_prompt                                           # noqa: E402
from _prg_load import PrgLoadError, load_verified_and_run                         # noqa: E402
from _reu_preflight import ReuPreflightError, preflight_reu                       # noqa: E402
from _rig_lifecycle import guard_socket_teardown                                  # noqa: E402
from _skip_policy import cannot_run, verdict                                      # noqa: E402
from boot_check import decode_screen, screen_text                                 # noqa: E402
from _trust_storage import (CANNOT_RUN_ERRORS, StoreUnavailable, TrustFiles,   # noqa: E402
                            clean_up, final_exit, image_dir, select_store_dir)
from c64_test_harness import Ultimate64StorageError                              # noqa: E402
from rig_trust_store import image_store_path, load_labels                        # noqa: E402
import trust_store as ts                                                          # noqa: E402
import trust_bundle as tb                                                         # noqa: E402

HOST = os.environ.get("U64_HOST", "192.168.1.81")
MODE = os.environ.get("RIG_MODE", "local")
TURBO_MHZ = int(os.environ.get("TURBO_MHZ", "48"))
SCALE = max(1.0, 48.0 / TURBO_MHZ)
INIT_WAIT = float(os.environ.get("C64_INIT_WAIT", str(90 * SCALE)))
# live streams the ~750 KB Wikipedia demo body: 240 s did not cover it at
# 48 MHz (2026-10-06); 900 s is what rig_https_banner.py's runs of it use
FETCH_TIMEOUT = float(os.environ.get(
    "FETCH_TIMEOUT", str((900 if MODE == "live" else 240) * SCALE)))
PRG_PATH = REPO / "build" / "c64-https.prg"
LABELS_PATH = REPO / "build" / "labels.txt"
CERTIFIES = "the trust policy on the U64E (#155 phase 2, L3)"
NET_CONNECTED = 1
# done_msg (src/boot.s): printed whenever do_https_get closes the socket --
# after a completed fetch, but also after a send failure (boot.s, the
# send_fail_msg branch) and after a truncated body. Seeing it proves the
# fetch ENDED, not that it succeeded; the listener and store checks beside
# each await_closed() say whether it did.
CLOSED = "CONNECTION CLOSED"
RESPONSE = (b"HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\n"
            b"Content-Length: 19\r\nConnection: close\r\n\r\nHELLO TRUST POLICY\n")


# --- the listener ---------------------------------------------------------------

def make_leaf(name: str, out: Path):
    """(cert path, key path, SPKI SHA-256) of a fresh self-signed P-256 leaf
    whose only SAN is dNSName `name`."""
    key = ec.generate_private_key(ec.SECP256R1())
    subj = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, name)])
    now = datetime.datetime.now(datetime.timezone.utc)
    cert = (x509.CertificateBuilder().subject_name(subj).issuer_name(subj)
            .public_key(key.public_key()).serial_number(x509.random_serial_number())
            .not_valid_before(now - datetime.timedelta(days=1))
            .not_valid_after(now + datetime.timedelta(days=30))
            .add_extension(x509.SubjectAlternativeName([x509.DNSName(name)]), False)
            .sign(key, hashes.SHA256()))
    out.mkdir(parents=True, exist_ok=True)
    tag = hashlib.sha256(name.encode() + os.urandom(8)).hexdigest()[:8]
    cp, kp = out / f"leaf-{tag}.pem", out / f"leaf-{tag}.key"
    cp.write_bytes(cert.public_bytes(serialization.Encoding.PEM))
    kp.write_bytes(key.private_bytes(serialization.Encoding.PEM,
                                     serialization.PrivateFormat.PKCS8,
                                     serialization.NoEncryption()))
    spki = key.public_key().public_bytes(serialization.Encoding.DER,
                                         serialization.PublicFormat.SubjectPublicKeyInfo)
    return cp, kp, hashlib.sha256(spki).digest()


class Listener:
    """A TLS 1.3 server for one leaf; accepts connections until stopped and
    records, per connection, whether the handshake completed (i.e. the
    client Finished arrived) and the request it read."""

    def __init__(self, bind_ip, port, cert, key):
        self.ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        self.ctx.minimum_version = self.ctx.maximum_version = ssl.TLSVersion.TLSv1_3
        self.ctx.load_cert_chain(str(cert), str(key))
        self.srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self.srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self.srv.bind((bind_ip, port))
        self.srv.listen(2)
        self.srv.settimeout(0.5)
        self.conns: list[dict] = []
        self.stopping = False
        self.th = threading.Thread(target=self._run, daemon=True)
        self.th.start()

    def _run(self):
        while not self.stopping:
            try:
                raw, addr = self.srv.accept()
            except socket.timeout:
                continue
            except OSError:
                return
            rec = {"addr": addr[0], "handshake": False, "request": b""}
            self.conns.append(rec)
            raw.settimeout(FETCH_TIMEOUT)
            try:
                tls = self.ctx.wrap_socket(raw, server_side=True)
                rec["handshake"] = True     # the client Finished verified
                rec["request"] = tls.recv(1024)
                tls.sendall(RESPONSE)
                time.sleep(1.0)
                tls.close()
            except (ssl.SSLError, OSError) as exc:
                rec["error"] = f"{type(exc).__name__}: {exc}"
                try:
                    raw.close()
                except OSError:
                    pass

    def stop(self):
        self.stopping = True
        self.th.join(timeout=5)
        self.srv.close()


# --- the C64 ---------------------------------------------------------------------

class Run:
    def __init__(self, client, L):
        self.client, self.L = client, L
        self.passed, self.failed, self.notes = 0, [], {}
        self.seen = ""          # every screen since the last 'G' (lines scroll)

    def check(self, cond, what):
        if cond:
            self.passed += 1
            print(f"  ok    {what}")
        else:
            self.failed.append(what)
            print(f"  FAIL  {what}")

    def screen(self) -> str:
        s = screen_text(decode_screen(bytes(self.client.read_mem(0x0400, 1000))))
        self.seen += "\n" + s
        return s

    def r8(self, name):
        return self.client.read_mem(self.L[name], 1)[0]

    def wait(self, marker, budget, *, gone=None) -> str | None:
        end = time.monotonic() + budget
        while time.monotonic() < end:
            s = self.screen()
            if marker in s:
                return s
            time.sleep(0.5)
        print(f"  [timeout {budget:.0f}s waiting for {marker!r}]\n{self.screen()}")
        return None

    def keys(self, text):
        """Unshifted keys: target_keys sends "a" as the plain A key ($41),
        which is what the policy's questions compare; "A" would be SHIFT+A."""
        push_keys(self.client, target_keys(text))

    def settled(self, budget=60.0) -> bool:
        """do_https_get has returned: the socket is closed and trust_post
        is done (tp_mode back to NONE, nothing awaiting a key)."""
        end = time.monotonic() + budget
        while time.monotonic() < end:
            if (self.r8("net_tcp_state") != NET_CONNECTED and self.r8("tp_mode") == 0
                    and self.r8("tls_state") in (0, 0xFF)):
                time.sleep(1.0)
                return True
            time.sleep(0.5)
        return False

    def clear_screen(self):
        self.client.write_mem(0x0400, bytes([0x20]) * 1000)
        self.seen = ""


def answer_prompt(run, prompt_id: str, key: str, budget: float, what: str) -> bool:
    """Wait for the open prompt `prompt_id` (src/net/uci/trust_policy.s) and answer it
    once. A check either way: a question that never comes is a failure, not a hang."""
    end = time.monotonic() + budget
    while time.monotonic() < end:
        rows = decode_screen(bytes(run.client.read_mem(0x0400, 1000)))
        if open_prompt(rows) == prompt_id:
            run.seen += "\n" + screen_text(rows)   # the screen that asked is evidence too: keys() may scroll it away
            run.keys(key)
            run.check(True, f"{what}: asked {prompt_id}, answered {key!r}")
            return True
        run.screen()                      # keeps run.seen current
        time.sleep(0.25)
    run.check(False, f"{what}: the {prompt_id} question never appeared within {budget:.0f}s")
    return False


def await_closed(run, what) -> str | None:
    """Wait for done_msg and record the wait as a check: a fetch that never
    closes is a failure, not a silent 240 s timeout."""
    s = run.wait(CLOSED, FETCH_TIMEOUT)
    run.check(s is not None, f"{what}: {CLOSED}")
    return s


def record_of(ftp, host):
    return ts.lookup(ts.select(ftp.get(ftp.a), ftp.get(ftp.b)), host)


def phases_local(run, ftp, ip, port, out, listener_box, fetch_in_flight_box):
    """Phases 1-6; returns nothing, records checks on `run`."""
    c1, k1, h1 = make_leaf(ip, out)
    c2, k2, h2 = make_leaf(ip, out)
    run.notes.update(k1=h1.hex(), k2=h2.hex(), host=ip, port=port)
    hx = lambda h: h[:4].hex().upper()            # noqa: E731

    def restart(cert, key):
        if listener_box[0] is not None:
            listener_box[0].stop()
        listener_box[0] = Listener(ip, port, cert, key)
        return listener_box[0]

    def press_g(target_host):
        run.clear_screen()
        fetch_in_flight_box[0] = True
        run.client.send_text("G", finish_with_return=False)
        run.wait("HOST [", 20)
        run.keys(f"{target_host}\r\r")

    # 1 -- first use
    print("\n[1] first use, EMPTY store, K1")
    lst = restart(c1, k1)
    press_g(ip)
    answer_prompt(run, "nv_trust", "y", FETCH_TIMEOUT, "first use")
    s = run.wait("KEY RECORDED", 60)
    run.check(s is not None and "TRUST STORE EMPTY" in run.seen and "TRUST: NEW HOST" in run.seen,
              "first use: EMPTY + NEW HOST + KEY RECORDED on screen")
    run.check(s is not None and f"KEY RECORDED {hx(h1)}" in s, "first use: the recorded hash is K1's")
    run.check(run.settled(), "first use: settled")
    rec = record_of(ftp, ip)
    run.check(rec is not None and rec.spki == h1 and rec.mode == ts.MODE_TOFU,
              f"first use: the store on the device holds TOFU/K1 ({rec})")
    want = ts.save(None, None, ip, ts.Record.for_host(ip, h1))
    run.check(want[0] == 0 and ftp.get(ftp.a) == want[1],
              "first use: TRUSTED-HOSTS.A is byte-identical to the host mirror's")
    run.check(lst.conns and lst.conns[-1]["handshake"] and b"GET " in lst.conns[-1]["request"],
              "first use: the listener saw client Finished and the GET")
    snap = (ftp.get(ftp.a), ftp.get(ftp.b))

    # 2 -- match
    print("\n[2] same key")
    n0 = len(lst.conns)
    press_g(ip)
    s = await_closed(run, "match")
    run.check(f"TRUST: KNOWN KEY {hx(h1)}" in run.seen, "match: KNOWN KEY K1")
    run.check(run.settled(), "match: settled")
    run.check(len(lst.conns) == n0 + 1 and lst.conns[-1]["handshake"], "match: the GET completed")
    run.check((ftp.get(ftp.a), ftp.get(ftp.b)) == snap, "match: the store was not written")

    # 3 -- restarted with a NEW key: refused
    print("\n[3] listener restarted with K2; N, N")
    lst = restart(c2, k2)
    press_g(ip)
    answer_prompt(run, "nv_accept", "n", FETCH_TIMEOUT, "changed")
    s = run.seen
    full = h2.hex().upper()
    run.check(f"KEY CHANGED EXP {hx(h1)} GOT {hx(h2)}" in run.seen,
              "changed: KEY CHANGED EXP K1 GOT K2")
    run.check(full[:32] in s and full[32:] in s, "changed: the full hash shown")
    answer_prompt(run, "unpinned", "n", 30, "changed")
    run.check(run.settled(), "changed: settled")
    run.check(all(not c["handshake"] for c in lst.conns) and len(lst.conns) == 1,
              f"changed: no client Finished reached the listener ({lst.conns})")
    run.check((ftp.get(ftp.a), ftp.get(ftp.b)) == snap, "changed: the store was not written")

    # 4 -- arm the accept
    print("\n[4] K2 again; Y")
    press_g(ip)
    answer_prompt(run, "nv_accept", "y", FETCH_TIMEOUT, "accept")
    s = run.wait("ACCEPT ARMED: G, SAME HOST", 30)
    run.check(s is not None, "accept: ACCEPT ARMED")
    run.check(run.settled(), "accept: settled")
    run.check((ftp.get(ftp.a), ftp.get(ftp.b)) == snap, "accept: arming wrote nothing")

    # 5 -- retry: recorded
    print("\n[5] K2, retry")
    n0 = len(lst.conns)
    press_g(ip)
    s = run.wait("KEY RECORDED", FETCH_TIMEOUT)
    run.check(f"ACCEPT ARMED {hx(h2)}" in run.seen and f"KEY RECORDED {hx(h2)}" in run.seen,
              "retry: armed K2, recorded K2")
    run.check(run.settled(), "retry: settled")
    run.check(len(lst.conns) == n0 + 1 and lst.conns[-1]["handshake"], "retry: the GET completed")
    rec = record_of(ftp, ip)
    run.check(rec is not None and rec.spki == h2 and rec.mode == ts.MODE_ACCEPTED,
              f"retry: the store holds ACCEPTED/K2 ({rec})")
    b = ftp.get(ftp.b)
    run.check(b is not None and ts.decode(b)[0] == 2, "retry: written to TRUSTED-HOSTS.B, generation 2")
    snap = (ftp.get(ftp.a), ftp.get(ftp.b))

    # 6 -- override
    print("\n[6] listener restarted with K1; N, Y")
    lst = restart(c1, k1)
    press_g(ip)
    answer_prompt(run, "nv_accept", "n", FETCH_TIMEOUT, "override")
    answer_prompt(run, "unpinned", "y", 30, "override")
    s = await_closed(run, "override")
    run.check(run.seen.count("** UNPINNED: KEY NOT CHECKED **") >= 1, "override: UNPINNED banner")
    run.check(run.settled(), "override: settled")
    run.check(len(lst.conns) == 2 and not lst.conns[0]["handshake"] and lst.conns[1]["handshake"]
              and b"GET " in lst.conns[1]["request"],
              f"override: refused once, then one unpinned fetch ({lst.conns})")
    run.check((ftp.get(ftp.a), ftp.get(ftp.b)) == snap, "override: nothing recorded")
    rec = record_of(ftp, ip)
    run.check(rec is not None and rec.spki == h2, "override: the store still holds K2")


def read_floor() -> int:
    """TRUST_BUNDLE_GEN_FLOOR of the key .inc the image was built with."""
    import re  # noqa: PLC0415
    text = (REPO / "build" / "trust_key.inc").read_text()
    return int(re.search(r"TRUST_BUNDLE_GEN_FLOOR\s*=\s*\$([0-9A-Fa-f]+)", text).group(1), 16)


def flip_sig_byte(blob: bytes) -> bytes:
    """One byte of r changed: structure and generation untouched."""
    i = len(blob) - 64 + 5
    return blob[:i] + bytes([blob[i] ^ 0x01]) + blob[i + 1:]


def phases_bundle(run, ftp, ip, port, out, listener_box, fetch_in_flight_box):
    """Cases a-d of the module docstring (RIG_MODE=bundle)."""
    floor = read_floor()
    only = {c.strip() for c in os.environ.get("RIG_ONLY", "a,b,c,d").split(",") if c.strip()}
    red = os.environ.get("RIG_RED", "")
    if floor < 1:
        run.check(False, f"the test key's generation floor is {floor}: case d needs floor >= 1")
        return
    key = tb.load_private_key(tb.TEST_KEY_PATH)
    c1, k1, h1 = make_leaf(ip, out)
    wrong = hashlib.sha256(b"not the server's key " + os.urandom(8)).digest()
    hx = lambda h: h[:4].hex().upper()            # noqa: E731
    run.notes.update(k1=h1.hex(), wrong_pin=wrong.hex(), host=ip, port=port, floor=floor,
                     red=red or None)
    lst = Listener(ip, port, c1, k1)
    listener_box[0] = lst

    def signed(gen, pin):
        return tb.sign(key, gen, [tb.leaf_record(ip, pin)])

    blobs = {"a": signed(floor, h1), "b": signed(floor + 1, wrong),
             "c": flip_sig_byte(signed(floor + 2, wrong)), "d": signed(floor - 1, wrong)}
    # the host tool agrees with what each file is meant to be
    pub = key.public_key()
    for name in "ab":
        tb.verify(blobs[name], pub, floor)
    for name, why in (("c", "signature"), ("d", "floor")):
        try:
            tb.verify(blobs[name], pub, floor)
            run.check(False, f"case {name}: the host tool accepted the {why}-broken file")
        except tb.BundleError:
            pass
    if red == "a":
        blobs["a"] = flip_sig_byte(blobs["a"])
    if red == "c":
        blobs["c"] = signed(floor + 2, wrong)
    state = lambda: {n: run.r8(n) for n in ("tb_verdict", "tb_found", "tb_loaded", "tp_bwarn")}  # noqa: E731

    def fetch(case):
        ftp.delete_store_files()                    # first use, every case
        ftp.put_bundle(blobs[case])
        run.check(ftp.get(ftp.p) == blobs[case], f"case {case}: TRUSTED-HOSTS.P on the device is the file sent")
        run.clear_screen()
        fetch_in_flight_box[0] = True
        n0 = len(lst.conns)
        run.client.send_text("G", finish_with_return=False)
        run.wait("HOST [", 20)
        run.keys(f"{ip}\r\r")
        return n0

    if "a" in only:
        print("\n[a] good bundle, pin = K1")
        n0 = fetch("a")
        s = run.wait("KEY RECORDED", FETCH_TIMEOUT)
        run.check(s is not None, "a: KEY RECORDED")
        run.check(run.settled(), "a: settled")
        seen = run.seen
        run.check("VERIFYING BUNDLE" in seen, "a: VERIFYING BUNDLE...")
        run.check(f"BUNDLE PIN {hx(h1)}" in seen, f"a: BUNDLE PIN {hx(h1)} (the pin for this host)")
        run.check("BUNDLE MISMATCH" not in seen and "BUNDLE BAD" not in seen and "BUNDLE OLD" not in seen,
                  "a: no mismatch, no refusal")
        st = state()
        run.check(st == {"tb_verdict": 1, "tb_found": 1, "tb_loaded": 0, "tp_bwarn": 0},
                  f"a: state GOOD / found / ring consumed / no warning ({st})")
        run.check(len(lst.conns) == n0 + 1 and lst.conns[-1]["handshake"], "a: the GET completed")
        rec = record_of(ftp, ip)
        run.check(rec is not None and rec.spki == h1 and rec.mode == ts.MODE_TOFU,
                  f"a: the store holds TOFU/K1 ({rec})")

    if "b" in only:
        print("\n[b] good bundle, a different pin: BUNDLE MISMATCH")
        n0 = fetch("b")
        answer_prompt(run, "record_q", "n", FETCH_TIMEOUT, "b1")
        run.check(run.wait("KEY NOT RECORDED", 30) is not None, "b1: KEY NOT RECORDED")
        run.check(run.settled(), "b1: settled")
        seen = run.seen
        run.check(f"BUNDLE PIN {hx(wrong)}" in seen, f"b1: BUNDLE PIN {hx(wrong)}")
        # "BUNDLE MISMATCH EXP xxxxxxxx GOT yyyyyyyy" is 41 columns: the last digit
        # wraps onto the next row, so compare with the whitespace taken out
        flat = "".join(seen.split())
        run.check(f"BUNDLEMISMATCHEXP{hx(wrong)}GOT{hx(h1)}" in flat,
                  f"b1: BUNDLE MISMATCH EXP {hx(wrong)} GOT {hx(h1)}")
        st = state()
        run.check(st == {"tb_verdict": 1, "tb_found": 1, "tb_loaded": 0, "tp_bwarn": 1},
                  f"b1: state GOOD / found / ring consumed / WARNED ({st})")
        run.check(len(lst.conns) == n0 + 1 and lst.conns[-1]["handshake"]
                  and b"GET " in lst.conns[-1]["request"], "b1: the fetch finished (warn-only)")
        run.check(record_of(ftp, ip) is None and ftp.get(ftp.a) is None and ftp.get(ftp.b) is None,
                  "b1: N recorded nothing")
        print("[b2] the same file, verified again; A=YES")
        n0 = len(lst.conns)
        run.clear_screen()
        run.client.send_text("G", finish_with_return=False)
        run.wait("HOST [", 20)
        run.keys(f"{ip}\r\r")
        answer_prompt(run, "record_q", "a", FETCH_TIMEOUT, "b2")
        s = run.wait("KEY RECORDED", 60)
        run.check(s is not None and f"KEY RECORDED {hx(h1)}" in s, "b2: KEY RECORDED K1")
        run.check(run.settled(), "b2: settled")
        run.check("BUNDLE MISMATCH" in run.seen and "VERIFYING BUNDLE" not in run.seen,
                  "b2: mismatch again, no second verify (the digest was judged)")
        rec = record_of(ftp, ip)
        run.check(rec is not None and rec.spki == h1 and rec.mode == ts.MODE_ACCEPTED,
                  f"b2: the store holds ACCEPTED/K1 ({rec})")

    for case, msg, verdict in (("c", "BUNDLE BAD SIGNATURE", 2), ("d", "BUNDLE OLD GEN", 1)):
        if case not in only:
            continue
        print(f"\n[{case}] {msg}")
        n0 = fetch(case)
        s = run.wait("KEY RECORDED", FETCH_TIMEOUT)
        run.check(s is not None, f"{case}: KEY RECORDED (plain first use: the bundle was ignored)")
        run.check(run.settled(), f"{case}: settled")
        seen = run.seen
        run.check(msg in seen, f"{case}: {msg}")
        run.check("BUNDLE PIN" not in seen and "BUNDLE MISMATCH" not in seen,
                  f"{case}: the refused file's (wrong) pin was not used")
        st = state()
        run.check(st == {"tb_verdict": verdict, "tb_found": 0, "tb_loaded": 0, "tp_bwarn": 0},
                  f"{case}: state verdict {verdict} / nothing found / ring consumed / no warning ({st})")
        run.check(len(lst.conns) == n0 + 1 and lst.conns[-1]["handshake"], f"{case}: the GET completed")
        rec = record_of(ftp, ip)
        run.check(rec is not None and rec.spki == h1 and rec.mode == ts.MODE_TOFU,
                  f"{case}: recorded as TOFU/K1, not through the bundle ({rec})")


def phase_live(run, ftp, host, fetch_in_flight_box):
    print(f"\n[L] first use of {host}")
    run.clear_screen()
    fetch_in_flight_box[0] = True
    run.client.send_text("G", finish_with_return=False)
    run.wait("HOST [", 20)
    run.keys("\r\r")
    s = run.wait("TRUST: NEW HOST", 60)
    run.check(s is not None and "TRUST STORE EMPTY" in run.seen, "live: EMPTY + NEW HOST")
    # the policy decides (and may ask) before the body is shown (show_body_gated);
    # on a viewer image the viewer then opens and Q leaves it
    end = time.monotonic() + FETCH_TIMEOUT
    answered = False
    while time.monotonic() < end and "KEY RECORDED" not in run.screen():
        # the policy decides before the viewer opens: no verifier file here, so
        # the check cannot run and it asks whether to trust the key
        if not answered and open_prompt(decode_screen(bytes(run.client.read_mem(0x0400, 1000)))) == "nv_trust":
            run.keys("y")
            answered = True
            time.sleep(1)
            continue
        time.sleep(0.5)
    run.check(answered, "live: asked CA NOT VERIFIED nn / TRUST THIS KEY? Y/N, answered y")
    s = run.wait("KEY RECORDED", 30)
    run.check(s is not None, "live: KEY RECORDED")
    run.check(run.settled(), "live: settled")
    if run.r8("http_body_sink"):
        time.sleep(3)                   # the viewer opens after the policy; Q leaves it
        run.client.send_text("Q", finish_with_return=False)
        time.sleep(2)
    rec = record_of(ftp, host)
    shown = s.split("KEY RECORDED ", 1)[1][:8] if s else ""
    run.check(rec is not None and rec.mode == ts.MODE_TOFU and rec.spki[:4].hex().upper() == shown,
              f"live: TRUSTED-HOSTS.A holds TOFU for {host}, matching the screen ({shown})")
    if rec is not None:
        run.notes["live_spki"] = rec.spki.hex()
        try:
            import subprocess  # noqa: PLC0415
            p = subprocess.run([sys.executable, str(REPO / "tools" / "spki_pin.py"), host],
                               capture_output=True, text=True, timeout=60)
            run.notes["mac_sees"] = p.stdout.strip().splitlines()[-1]
            print(f"  (this Mac sees {run.notes['mac_sees']} for {host}; the C64 recorded "
                  f"{rec.spki.hex()})")
        except Exception as exc:        # noqa: BLE001 - informational only
            run.notes["mac_sees"] = f"unavailable: {exc}"


def main() -> int:
    if not PRG_PATH.is_file() or not LABELS_PATH.is_file():
        return cannot_run("build/c64-https.prg or labels.txt missing (see the docstring)",
                          certifies=CERTIFIES)
    L = load_labels()
    needed = ("trust_pre", "trust_post", "tp_mode", "net_tcp_state", "tls_state",
              "tls_reached_connected", "ts_name", "http_host_target")
    missing = [n for n in needed if n not in L]
    if missing:
        return cannot_run(f"not a TRUST_STORE=1 build with the policy (missing {missing})",
                          certifies=CERTIFIES)
    prg = PRG_PATH.read_bytes()
    path = image_store_path(prg, L)
    explicit = os.environ.get("TRUST_STORE_DIR")
    try:
        image_dir(path)
    except StoreUnavailable as exc:
        return cannot_run(str(exc), certifies=CERTIFIES)
    load = prg[0] | prg[1] << 8
    off = L["http_host_target"] - load + 2
    build_host = prg[off:prg.index(b"\0", off)].decode("ascii")
    port = int(os.environ.get("HTTPS_PORT", "4433"))
    sha = hashlib.sha256(prg).hexdigest()
    print(f"PRG sha256 {sha}\nmode {MODE}; build host {build_host}; device {HOST}; "
          f"{TURBO_MHZ} MHz; {'cold bank' if 'cold_call' in L else 'resident policy'}")
    if MODE not in ("local", "live", "bundle"):
        return cannot_run(f"RIG_MODE={MODE!r}: local, live or bundle", certifies=CERTIFIES)
    if MODE == "bundle":
        miss = [n for n in ("tb_verdict", "tb_found", "tb_loaded", "tp_bwarn") if n not in L]
        if miss or "cold_call" in L or not (REPO / "build" / "trust_key.inc").is_file():
            return cannot_run(f"not a TRUST_BUNDLE=1 uci-onchip image (missing {miss}; "
                              "comb cannot link the bundle)", certifies=CERTIFIES)

    lock = DeviceLock(HOST)
    try:
        acquire_device_lock(lock)
    except LockTimeoutConfigError as exc:
        # exit 2 for a malformed C64_DEVICE_LOCK_TIMEOUT predates the
        # storage port (_device_lock_helper.py), unchanged here
        print(f"[fatal] {exc}", file=sys.stderr)
        return 2
    except DeviceLockTimeout as exc:
        print(f"[fatal] DeviceLock({HOST}): {exc}", file=sys.stderr)
        return 3
    out = REPO / "build" / "rig_trust_policy" / time.strftime("%Y%m%d-%H%M%S")
    out.mkdir(parents=True, exist_ok=True)
    client = run = store = None
    uci_on = False
    device_before = None      # the lock-time config prepare_device found, restored at exit
    fetch_in_flight = False
    box = [False]
    listener_box = [None]
    try:
        # The store's volume first: a device with nowhere to write it is
        # COULD NOT RUN before anything on it is touched.
        try:
            store = TrustFiles(HOST, select_store_dir(HOST, path, explicit))
            store.prepare()
        except CANNOT_RUN_ERRORS as exc:
            # No writable volume, a directory that is not ours, or one that
            # cannot be removed (hidden entries): the device cannot host the
            # test store. Each names what it saw.
            store = None
            return cannot_run(f"trust store unavailable on {HOST}: {exc}",
                              certifies=CERTIFIES)
        except Ultimate64StorageError as exc:
            # Lock not held, FTP unreachable, a failed transfer: a real
            # failure, never "no volume".
            store = None
            print(f"[fatal] storage on {HOST}: {exc}", file=sys.stderr)
            return 1
        ftp = store
        print(f"store {store.dir} on {HOST}")
        # The harness sweeps /Temp itself for this client while the lock
        # is held (leak-prone firmware only): no private GC.
        client = Ultimate64Client(host=HOST, timeout=20.0)
        info = client.get_info()
        print(f"device /v1/info: {json.dumps(info)}")
        enable_uci(client)
        uci_on = True
        try:
            device_before = prepare_device(client, LABELS_PATH, turbo_mhz=TURBO_MHZ,
                                           artifact_dir=out).get("before")
            preflight_reu(client, LABELS_PATH)
        except (DevicePrepError, ReuPreflightError) as exc:
            if device_before is None:       # prep raised: a REU write may already have happened
                device_before = getattr(exc, "before", None)
            print(str(exc), file=sys.stderr)
            return 4
        except Exception as exc:        # noqa: BLE001 - a failing write: restore, then propagate
            if device_before is None:
                device_before = getattr(exc, "before", None)
            raise
        client.reset()
        time.sleep(2.5)
        try:
            load_verified_and_run(client, prg)
        except PrgLoadError as exc:
            print(f"[fatal] {exc}", file=sys.stderr)
            return 4
        run = Run(client, L)
        run.notes.update(prg_sha256=sha, firmware=info, mode=MODE)
        if run.wait("Q=QUIT", INIT_WAIT + 30) is None:
            run.failed.append("the menu never appeared")
            return 1
        client.send_text("I", finish_with_return=False)
        if run.wait("DHCP OK", 90 * SCALE) is None:
            run.failed.append("no DHCP")
            return 1
        try:
            if MODE in ("local", "bundle"):
                s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
                s.connect((HOST, 80))
                ip = s.getsockname()[0]
                s.close()
                fetch_in_flight = True      # #234: from here a socket may be live
                (phases_bundle if MODE == "bundle" else phases_local)(
                    run, ftp, ip, port, out, listener_box, box)
            else:
                fetch_in_flight = True      # #234: from here a socket may be live
                phase_live(run, ftp, build_host, box)
            if run.settled(5):
                fetch_in_flight = False
        except Exception as exc:        # noqa: BLE001 - any escape is a failed run
            run.failed.append(f"{type(exc).__name__}: {exc}")
            print(f"\n{type(exc).__name__}: {exc}")
    finally:
        if fetch_in_flight and client is not None:
            guard_socket_teardown(
                client.read_mem, L["net_tcp_state"],
                tls_addrs=(L["tls_state"], L["tls_reached_connected"]),
                nudge=lambda: client.send_text("Q", finish_with_return=False))
        if listener_box[0] is not None:
            listener_box[0].stop()
        if run is not None:
            for name in ("tp_mode", "tp_ovr_armed"):
                run.notes[name] = run.r8(name)
            (out / "result.json").write_text(json.dumps(
                {"passed": run.passed, "failed": run.failed, "notes": run.notes},
                indent=1, default=str))
            print(f"\nartifacts: {out}")
        cleanup = clean_up(store)
        print(cleanup[1])
        if client is not None:
            try:
                if uci_on:
                    disable_uci(client)
            except Exception as exc:    # noqa: BLE001
                print(f"WARNING: teardown: {exc}")
            if device_before is not None:
                try:
                    restore_device_state(client, device_before)
                except Exception as exc:    # noqa: BLE001
                    print(f"WARNING: device restore: {exc}")
        lock.release()
    print(f"\n{run.passed} passed, {len(run.failed)} failed")
    return final_exit(verdict(run.passed, len(run.failed), certifies=CERTIFIES), cleanup)


if __name__ == "__main__":
    sys.exit(main())
