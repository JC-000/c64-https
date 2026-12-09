#!/usr/bin/env python3
"""Mint tools/p384_ring/test/test-anchor.pem: the TEST anchor of the ring image.

A self-signed P-384 CA "TYE2" whose private key is a fixed, public test
scalar (TEST_CA_SCALAR). tools/test_p384_ring.py signs its hostile and
date-table leaves with it; the `ring-test` image carries it as an extra
anchor and the production image never does. Run once; the PEM is committed
(ECDSA signatures are randomised, so re-running changes the file's bytes but
not its subject or key).
"""
import datetime
import os
import sys

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID

TEST_CA_SCALAR = 0xCA384
OUT = os.path.join(os.path.dirname(os.path.abspath(__file__)), "test", "test-anchor.pem")

key = ec.derive_private_key(TEST_CA_SCALAR, ec.SECP384R1())
name = x509.Name([
    x509.NameAttribute(NameOID.COUNTRY_NAME, "US"),
    x509.NameAttribute(NameOID.ORGANIZATION_NAME, "Test Encrypt"),
    x509.NameAttribute(NameOID.COMMON_NAME, "TYE2"),
])
t0 = datetime.datetime(2025, 1, 1)
cert = (x509.CertificateBuilder().subject_name(name).issuer_name(name)
        .public_key(key.public_key()).serial_number(0x7E57)
        .not_valid_before(t0).not_valid_after(t0 + datetime.timedelta(days=36500))
        .add_extension(x509.BasicConstraints(ca=True, path_length=0), critical=True)
        .sign(key, hashes.SHA384()))
os.makedirs(os.path.dirname(OUT), exist_ok=True)
open(OUT, "wb").write(cert.public_bytes(serialization.Encoding.PEM))
print("wrote", OUT, file=sys.stderr)
