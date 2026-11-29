#!/usr/bin/env python3
"""Recover candidate issuer public keys from a DUA leaf's ECDSA signature.

ST delivers the "ST CA 01 for STM32 Initial Attestation" certificate only under
licence, so the attestation trust anchor cannot be fetched. But a P-256 signature
plus the message it covers determines the signing key up to two candidates, and
the leaf carries both. So the anchor can be *derived* from silicon you own
instead of obtained.

One die is not enough: verifying a leaf against a key recovered from that same
leaf is circular, and both candidates "work" by construction. Two independently
purchased dies signed by the same CA give two candidate pairs whose intersection
is a single key — that is a determination, not a circularity. Feed as many packs
as you have; the script intersects across all of them.

    python3 recover_issuer.py leaf_a.pem leaf_b.pem [...]

Positive control: run the machinery on the DUA *user* leaf first, whose real root
IS published. If the recovered set for that leaf contains the published key, the
reconstruction and recovery are sound on this part, and the init-attestation
result can be believed.
"""
import argparse
import hashlib
import sys

from cryptography import x509
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.asymmetric.utils import decode_dss_signature

P = 2**256 - 2**224 + 2**192 + 2**96 - 1
N = 0xFFFFFFFF00000000FFFFFFFFFFFFFFFFBCE6FAADA7179E84F3B9CAC2FC632551
A = P - 3
B = 0x5AC635D8AA3A93E7B3EBBD55769886BC651D06B0CC53B0F63BCE3C3E27D2604B
G = (0x6B17D1F2E12C4247F8BCE6E563A440F277037D812DEB33A0F4A13945D898C296,
     0x4FE342E2FE1A7F9B8EE7EB4A7C0F9E162BCE33576B315ECECBB6406837BF51F5)


def inv(x, m):
    return pow(x, m - 2, m)


def add(p, q):
    if p is None:
        return q
    if q is None:
        return p
    if p[0] == q[0] and (p[1] + q[1]) % P == 0:
        return None
    lam = ((3 * p[0] * p[0] + A) * inv(2 * p[1], P) if p == q
           else (q[1] - p[1]) * inv(q[0] - p[0], P)) % P
    x = (lam * lam - p[0] - q[0]) % P
    return (x, (lam * (p[0] - x) - p[1]) % P)


def mul(k, p):
    r, k = None, k % N
    while k:
        if k & 1:
            r = add(r, p)
        p = add(p, p)
        k >>= 1
    return r


def recover(cert: x509.Certificate) -> set[str]:
    """The (at most two) public keys that could have produced this signature."""
    sig = cert.signature
    # ST's DUA PKI stores r||s raw in some paths and DER in others; accept both.
    if len(sig) == 64:
        r, s = int.from_bytes(sig[:32], "big"), int.from_bytes(sig[32:], "big")
    else:
        r, s = decode_dss_signature(sig)
    e = int.from_bytes(hashlib.sha256(cert.tbs_certificate_bytes).digest(), "big")

    out = set()
    # R is a point whose x-coordinate is r; y is either root of the curve equation.
    y2 = (r * r * r + A * r + B) % P
    y = pow(y2, (P + 1) // 4, P)
    if (y * y - y2) % P:
        return out  # r is not a valid x-coordinate
    rinv = inv(r, N)
    for yy in (y, P - y):
        Q = mul(rinv, add(mul(s, (r, yy)), mul(N - e, G)))
        if Q is None:
            continue
        pub = ec.EllipticCurvePublicNumbers(Q[0], Q[1], ec.SECP256R1())
        # Keep only candidates that actually verify — cheap sanity on the math.
        try:
            pub.public_key().verify(
                cert.signature if len(cert.signature) != 64 else
                __import__("cryptography.hazmat.primitives.asymmetric.utils",
                           fromlist=["encode_dss_signature"]).encode_dss_signature(r, s),
                cert.tbs_certificate_bytes,
                ec.ECDSA(cert.signature_hash_algorithm),
            )
        except Exception:
            continue
        out.add(f"04{Q[0]:064x}{Q[1]:064x}")
    return out


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__,
                                 formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("leaves", nargs="+", help="reconstructed leaf PEMs from DIFFERENT dies")
    args = ap.parse_args()

    common = None
    for path in args.leaves:
        cert = x509.load_pem_x509_certificate(open(path, "rb").read())
        cands = recover(cert)
        print(f"{path}")
        print(f"  subject : {cert.subject.rfc4514_string()}")
        print(f"  issuer  : {cert.issuer.rfc4514_string()}")
        for c in sorted(cands):
            print(f"  candidate {c[:34]}…")
        common = cands if common is None else (common & cands)

    print()
    if len(args.leaves) < 2:
        print("ONE die only: both candidates are consistent by construction.")
        print("This is a prediction, NOT a trust anchor. Add a second die to decide.")
        return 0
    print(f"intersection across {len(args.leaves)} dies: {len(common)} key(s)")
    for c in sorted(common):
        print(f"  {c}")
    if len(common) == 1:
        print("\nA single surviving key across independent dies determines the CA key.")
    else:
        print("\nNot decided — feed another die, or the leaves share an issuer they should not.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
