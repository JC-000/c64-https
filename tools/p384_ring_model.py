"""p384_ring_model.py - host-side model and DER builders for the ring image.

Two things live here, both pure Python:

  * DER builders for synthetic certificates (and their hostile mutations),
    signed with the TEST anchor key (tools/p384_ring/make_test_anchor.py).
  * `ring_model()`: the verdict phase A (src/ring/ring.s) must reach, written
    from the design's steps 1-6, independently of the 6502 code. The suite
    asserts hand-written expectations AND this model for every case; neither
    is the oracle for the other. The verdicts that count come from the 6502
    code running in VICE.

Constants (verdicts, reason codes, interface addresses) are read from
src/ring/ring_iface.inc, never copied.
"""
import datetime
import hashlib
import os
import re

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.join(HERE, "..")


def iface():
    out = {}
    for line in open(os.path.join(ROOT, "src", "ring", "ring_iface.inc")):
        m = re.match(r"^([A-Z0-9_]+)\s*=\s*(\$[0-9A-Fa-f]+|\d+)", line)
        if m:
            v = m.group(2)
            out[m.group(1)] = int(v[1:], 16) if v.startswith("$") else int(v)
    return out


IF = iface()
RV_NAME = {IF["RV_CONTINUE"]: "CONTINUE", IF["RV_FAIL"]: "CHAIN FAIL", IF["RV_NOTCHECKED"]: "NOT CHECKED"}
REASON_NAME = {v: k for k, v in IF.items() if k.startswith(("RR_", "RN_"))}


# ---------------------------------------------------------------------------
# DER
# ---------------------------------------------------------------------------
def dlen(n):
    if n < 0x80:
        return bytes([n])
    if n < 0x100:
        return bytes([0x81, n])
    return bytes([0x82, n >> 8, n & 0xFF])


def tlv(tag, payload):
    return bytes([tag]) + dlen(len(payload)) + payload


def oid(h):
    return tlv(0x06, bytes.fromhex(h))


ALG384 = tlv(0x30, oid("2a8648ce3d040303"))
ALG256 = tlv(0x30, oid("2a8648ce3d040302"))


def rdn(o, s, tag=0x13):
    return tlv(0x31, tlv(0x30, oid(o) + tlv(tag, s.encode())))


def name(*rdns):
    return tlv(0x30, b"".join(rdns))


def read_tlv(buf, off):
    """Lenient header read for fixtures: (tag, header_end, value_end)."""
    tag, l0 = buf[off], buf[off + 1]
    if l0 < 0x80:
        return tag, off + 2, off + 2 + l0
    k = l0 & 0x7F
    n = int.from_bytes(buf[off + 2:off + 2 + k], "big")
    return tag, off + 2 + k, off + 2 + k + n


def pem_to_der(path):
    import base64
    txt = open(path).read()
    m = re.search(r"-----BEGIN CERTIFICATE-----(.*?)-----END CERTIFICATE-----", txt, re.S)
    return base64.b64decode("".join(m.group(1).split()))


def cert_parts(der):
    """tbs TLV, outer alg TLV, signature BIT STRING TLV, and tbs fields as TLV byte slices."""
    t, v, e = read_tlv(der, 0)
    t, tv, te = read_tlv(der, v)
    tbs = der[v:te]
    t2, av, ae = read_tlv(der, te)
    alg = der[te:ae]
    p = tv
    t, a, b = read_tlv(der, p)
    if t == 0xA0:
        p = b
        t, a, b = read_tlv(der, p)
    f = {"serial": der[p:b]}
    p = b
    for k in ("sigalg", "issuer", "validity", "subject", "spki"):
        t, a, b = read_tlv(der, p)
        f[k] = der[p:b]
        p = b
    return dict(tbs=tbs, outer_alg=alg, sig=der[ae:e], fields=f, tbs_start=v, tbs_end=te)


def der_name_of(path, which="subject"):
    return cert_parts(pem_to_der(path))["fields"][which]


def scanner_window(entry):
    """What the resident key scanner hashes into tp_got (src/tls_cert.s,
    src/cert_pin.s): it finds the FIRST adjacent pair  06 07 <ecPublicKey>
    06 08 <prime256v1>  anywhere in the entry, scans forward for the next
    BIT STRING tag (03), reads a short / 81 / 82 length, skips 00 04, takes
    Qx||Qy, and the hash covers the 91 bytes ENDING at the last byte of Qy.
    None if the scanner would refuse the entry."""
    pat = bytes.fromhex("06072a8648ce3d020106082a8648ce3d030107")
    i = entry.find(pat)
    if i < 0:
        return None
    k = entry.find(b"\x03", i + len(pat))
    if k < 0 or k + 4 > len(entry):
        return None
    hdr = 3 if entry[k + 1] == 0x81 else 4 if entry[k + 1] == 0x82 else 2
    if entry[k + hdr] != 0 or entry[k + hdr + 1] != 4:
        return None
    end = k + hdr + 2 + 64
    if end > len(entry):
        return None
    return entry[end - 91:end]


def tp_model(entry):
    w = scanner_window(entry)
    return hashlib.sha256(w).digest() if w else None


# ---------------------------------------------------------------------------
# The model of phase A
# ---------------------------------------------------------------------------
class Fail(Exception):
    def __init__(self, reason):
        self.reason = reason


def _rd(buf, off, lim):
    """Strict TLV at off inside [off, lim): (tag, value_start, value_end)."""
    if off + 2 > len(buf):
        raise Fail(None)
    tag, l0 = buf[off], buf[off + 1]
    if l0 < 0x80:
        n, h = l0, 2
    elif l0 == 0x81:
        if off + 3 > len(buf) or buf[off + 2] < 0x80:
            raise Fail(None)
        n, h = buf[off + 2], 3
    elif l0 == 0x82:
        if off + 4 > len(buf) or buf[off + 2] == 0:
            raise Fail(None)
        n, h = (buf[off + 2] << 8) | buf[off + 3], 4
    else:
        raise Fail(None)
    if off + h + n > lim:
        raise Fail(None)
    return tag, off + h, off + h + n


def _time(buf, off, lim):
    tag, vs, ve = _rd(buf, off, lim)
    v = buf[vs:ve]
    if tag == 0x17 and len(v) == 13:
        s = v.decode("latin1")
        yy = int(s[0:2]) if s[:12].isdigit() else None
        yyyy = None if yy is None else (2000 + yy if yy < 50 else 1900 + yy)
        md = s[2:6]
    elif tag == 0x18 and len(v) == 15:
        s = v.decode("latin1")
        yyyy = int(s[0:4]) if s[:14].isdigit() else None
        md = s[4:8]
    else:
        raise Fail("RR_DATE")
    if yyyy is None or not (v.endswith(b"Z") and v[:-1].isdigit()):
        raise Fail("RR_DATE")
    try:
        d = datetime.date(yyyy, int(md[:2]), int(md[2:4]))
    except ValueError:
        raise Fail("RR_DATE")
    return d, ve


def parse_clock(clock):
    if clock is None:
        return None
    if isinstance(clock, bytes):
        clock = clock.decode("latin1")
    if not re.fullmatch(r"\d{4}/\d{2}/\d{2} \d{2}:\d{2}:\d{2}", clock):
        return None
    try:
        return datetime.date(int(clock[:4]), int(clock[5:7]), int(clock[8:10]))
    except ValueError:
        return None


def _int(buf, off, lim, maxlen):
    try:
        tag, vs, ve = _rd(buf, off, lim)
    except Fail:
        raise Fail("RR_INT")
    if tag != 0x02:
        raise Fail("RR_INT")
    v = buf[vs:ve]
    if len(v) == 0 or v[0] & 0x80 or (len(v) > 1 and v[0] == 0 and not v[1] & 0x80):
        raise Fail("RR_INT")
    if v == b"\x00":
        raise Fail("RR_INT")
    if v[0] == 0:
        v = v[1:]
    if len(v) > maxlen:
        raise Fail("RR_INT")
    return v, ve


def ring_model(entry, tp, anchors, clock, build, stash_len=None):
    """entry: the stash bytes. anchors: [(name_der, kind, key64_or_96)].
    clock: 19 ASCII chars or None. build: datetime.date.
    Returns dict(verdict, reason, anchor, clockf, digest, r, s)."""
    out = dict(verdict="CONTINUE", reason=None, anchor=0xFF, clockf=0, digest=None, r=None, s=None, kind=0)
    n = len(entry) if stash_len is None else stash_len
    if n == 0:
        out.update(verdict="NOT CHECKED", reason="RN_NOSTASH")
        return out
    zr = "RR_LEN"
    try:
        if n > 2048:
            raise Fail(zr)
        zr = "RR_OUTER"
        try:
            tag, cv, ce = _rd(entry, 0, n)
            if tag != 0x30 or ce != n:
                raise Fail(zr)
            zr = "RR_TOP"
            t1, tv, te = _rd(entry, cv, ce)
            t2, av, ae = _rd(entry, te, ce)
            t3, sv, se = _rd(entry, ae, ce)
            if (t1, t2, t3) != (0x30, 0x30, 0x03) or se != ce:
                raise Fail(zr)
            tbs = entry[cv:te]
            outer_alg = entry[te:ae]
            zr = "RR_TBS"
            p = tv
            tg, a, b = _rd(entry, p, te)
            if tg == 0xA0:
                p = b
                tg, a, b = _rd(entry, p, te)
            if tg != 0x02:
                raise Fail(zr)
            p = b
            tg, a, b = _rd(entry, p, te)
            if tg != 0x30:
                raise Fail(zr)
            inner_alg = entry[p:b]
            p = b
            if outer_alg != inner_alg:
                raise Fail("RR_ALG")
            fields = []
            for _ in range(4):                       # issuer, validity, subject, spki
                tg, a, b = _rd(entry, p, te)
                if tg != 0x30:
                    raise Fail(zr)
                fields.append((p, a, b))
                p = b
        except Fail as f:
            if f.reason is None:
                raise Fail(zr)
            raise
        iss, val, subj, spki = fields
        if hashlib.sha256(entry[spki[0]:spki[2]]).digest() != tp:
            raise Fail("RR_BIND")
        issuer = entry[iss[0]:iss[2]]
        hit = None
        for i, (nm, kind, key) in enumerate(anchors):
            if nm == issuer:
                hit = (i, kind, key)
                break
        if hit is None:
            out.update(verdict="NOT CHECKED", reason="RN_NOANCHOR")
            return out
        i, kind, key = hit
        out.update(anchor=i, kind=kind)
        if inner_alg != (ALG384 if kind == 0 else ALG256):
            raise Fail("RR_ALGTYPE")
        today = parse_clock(clock)
        if today is None or today < build:
            out["clockf"] = 1                  # no usable clock: the BUILD DATE is today, notBefore untested
            today = build
        zr = "RR_DATE"
        try:
            nb, e1 = _time(entry, val[1], val[2])
            na, e2 = _time(entry, e1, val[2])
            if e2 != val[2]:
                raise Fail("RR_DATE")
        except Fail as f:
            raise Fail(f.reason or "RR_DATE")
        one = datetime.timedelta(days=1)
        if today > na + one:
            raise Fail("RR_EXPIRED")
        if not out["clockf"] and today + one < nb:
            raise Fail("RR_NOTYET")
        h = hashlib.sha384 if kind == 0 else hashlib.sha256
        out["digest"] = h(tbs).digest()
        zr = "RR_SIG"
        try:
            btag, bv, be = _rd(entry, ae, ce)
            if bv >= be or entry[bv] != 0:
                raise Fail("RR_SIG")
            stag, qv, qe = _rd(entry, bv + 1, be)
            if stag != 0x30 or qe != be:
                raise Fail("RR_SIG")
        except Fail as f:
            raise Fail(f.reason or "RR_SIG")
        mx = 48 if kind == 0 else 32
        r, q = _int(entry, qv, qe, mx)
        s, q = _int(entry, q, qe, mx)
        if q != qe:
            raise Fail("RR_INT")
        out.update(r=int.from_bytes(r, "big"), s=int.from_bytes(s, "big"))
        return out
    except Fail as f:
        out.update(verdict="CHAIN FAIL", reason=f.reason or zr, digest=out["digest"])
        return out
