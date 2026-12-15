#!/usr/bin/env python3
"""Generate the ring image's anchor table from CA certificates (PEM).

    p384_ring_anchors.py <out.inc> <ca.pem | test:ca.pem> [...]

An argument written `test:<pem>` keeps its Name and key in segment
RING_TESTDATA (loaded outside the image, at $E000, by the test build only);
its table row stays in the image. An argument written `ext:<pem>` keeps its
Name and key in segment RING_EXTDATA, the anchor extent: a separate file
record, linked at $A000 (cfg/p384-ring.cfg), loaded and SHA-256-checked by the
driver before phase A; the table row stays in the image.

Plain python3, standard library only (it runs inside `make`): the DER is
walked here, the subject Name is cut out of the certificate's own bytes (never
re-encoded), and the key is the uncompressed point of an id-ecPublicKey SPKI
on P-256 or P-384. Anything else is an error.

Each anchor becomes, in order of the arguments (the index the ring reports),
one 11-byte table row   name start, name end, algorithm start, algorithm end,
key, type   (words, words, words, words, word, byte; type 0 = P-384 key with
ecdsa-with-SHA384, 1 = P-256 key with ecdsa-with-SHA256), the table ends with
`.word 0`, and the Name TLV and the key (Qx || Qy, 96 or 64 B, big endian)
follow as labelled data. `alg384` / `alg256` are defined by src/ring/ring.s.
"""
import base64
import hashlib
import re
import sys

OID_EC_PUBKEY = bytes.fromhex("2a8648ce3d0201")
CURVES = {bytes.fromhex("2a8648ce3d030107"): (1, 32, "P-256"),
          bytes.fromhex("2b81040022"): (0, 48, "P-384")}


def pem_der(path):
    txt = open(path).read()
    m = re.search(r"-----BEGIN CERTIFICATE-----(.*?)-----END CERTIFICATE-----", txt, re.S)
    if not m:
        sys.exit("ERROR: %s holds no CERTIFICATE block" % path)
    return base64.b64decode("".join(m.group(1).split()))


def tlv(buf, off):
    """(tag, header_end, value_end) of the TLV at off. Strict short/0x81/0x82."""
    tag, l0 = buf[off], buf[off + 1]
    if l0 < 0x80:
        n, h = l0, 2
    elif l0 == 0x81:
        n, h = buf[off + 2], 3
    elif l0 == 0x82:
        n, h = (buf[off + 2] << 8) | buf[off + 3], 4
    else:
        sys.exit("ERROR: unsupported DER length form")
    return tag, off + h, off + h + n


def anchor_of(path):
    der = pem_der(path)
    t, v, e = tlv(der, 0)
    assert t == 0x30 and e == len(der), "outer SEQUENCE"
    t, tv, te = tlv(der, v)
    assert t == 0x30, "tbs"
    p = tv
    t, a, b = tlv(der, p)
    if t == 0xA0:
        p = b
        t, a, b = tlv(der, p)
    assert t == 0x02, "serial"
    p = b
    t, a, b = tlv(der, p); p = b      # signature
    t, a, b = tlv(der, p); p = b      # issuer
    t, a, b = tlv(der, p)             # validity
    validity = der[a:b]
    p = b
    t, a, b = tlv(der, p)
    assert t == 0x30, "subject"
    name = der[p:b]
    p = b
    t, a, b = tlv(der, p)
    assert t == 0x30, "spki"
    spki = der[p:b]
    # SPKI = SEQ { SEQ { OID ecPublicKey, OID curve }, BIT STRING 00 04 X Y }
    t, ah, ae = tlv(der, p + (a - p))
    t, oh, oe = tlv(der, ah)
    assert t == 0x06 and der[oh:oe] == OID_EC_PUBKEY, "%s: not an id-ecPublicKey key" % path
    t, ch, ce = tlv(der, oe)
    assert t == 0x06, "curve OID"
    curve = der[ch:ce]
    if curve not in CURVES:
        sys.exit("ERROR: %s: unsupported curve OID %s" % (path, curve.hex()))
    typ, size, cname = CURVES[curve]
    t, bh, be = tlv(der, ae)
    assert t == 0x03 and der[bh] == 0 and der[bh + 1] == 4, "point"
    point = der[bh + 2:be]
    assert len(point) == 2 * size, "%s: point is %d B, want %d" % (path, len(point), 2 * size)
    assert 2 + len(name) + len(point) <= 255, "anchor entry would not fit the ring's one-byte step"
    return dict(path=path, type=typ, name=name, key=point, curve=cname,
                spki_sha256=hashlib.sha256(spki).hexdigest(), validity=validity)


def main():
    if len(sys.argv) < 3:
        sys.exit(__doc__)
    out = sys.argv[1]
    body, table = [], []
    for i, arg in enumerate(sys.argv[2:]):
        test = arg.startswith("test:")      # data goes to RING_TESTDATA (outside the image)
        ext = arg.startswith("ext:")        # data goes to RING_EXTDATA (the anchor extent)
        path = arg[5:] if test else arg[4:] if ext else arg
        a = anchor_of(path)
        alg = "alg384" if a["type"] == 0 else "alg256"
        body.append("; anchor %d: %s, %s key, SPKI sha256 %s" % (
            i, path.split("/")[-1], a["curve"], a["spki_sha256"][:16]))
        if test:
            body.append('.segment "RING_TESTDATA"')
        elif ext:
            body.append('.segment "RING_EXTDATA"')
        body.append("anchor%d_name:" % i)
        for j in range(0, len(a["name"]), 16):
            body.append("    .byte " + ",".join("$%02X" % x for x in a["name"][j:j + 16]))
        body.append("anchor%d_name_end:" % i)
        body.append("anchor%d_key:" % i)
        for j in range(0, len(a["key"]), 16):
            body.append("    .byte " + ",".join("$%02X" % x for x in a["key"][j:j + 16]))
        if test or ext:
            body.append('.segment "RING_RODATA"')
        table.append("    .word anchor%d_name, anchor%d_name_end, %s, %s+12, anchor%d_key" % (i, i, alg, alg, i))
        table.append("    .byte %d" % a["type"])
    open(out, "w").write("\n".join(
        ["; generated by tools/p384_ring_anchors.py -- do not edit",
         "; table: 11 B per anchor (name start/end, algorithm TLV start/end, key, type), then .word 0"]
        + table + ["    .word 0"] + body) + "\n")
    print("%s: %d anchors" % (out, len(sys.argv) - 2))


if __name__ == "__main__":
    main()
