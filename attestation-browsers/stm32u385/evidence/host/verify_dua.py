#!/usr/bin/env python3
"""Verify an STM32U3 DUA attestation against the public ST root CA.

Two independent checks:

  chain  - the chip's DUA_USER certificate (+ any intermediates) chains up to
           "ST CA 01 for STM32 User" (the pinned, publicly-published ST root).
           Proves the part is genuine ST silicon with an ST-provisioned identity.

  sig    - a fresh host challenge was signed by the DUA key whose public half is
           in the leaf cert (ECDSA P-256 / SHA-256). Proves possession + freshness.
           PSA psa_sign_hash emits raw r||s (64 bytes); we re-encode to DER.

Trust anchor is pinned on the command line, never taken from the chip.
"""
import argparse
import datetime
from pathlib import Path

from cryptography import x509
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.asymmetric.utils import encode_dss_signature


def load_certs(path: str) -> list[x509.Certificate]:
    data = Path(path).read_bytes()
    if b"-----BEGIN" in data:
        return x509.load_pem_x509_certificates(data)
    return [x509.load_der_x509_certificate(data)]


def assert_signed_by(cert: x509.Certificate, issuer: x509.Certificate) -> None:
    pub = issuer.public_key()
    assert isinstance(pub, ec.EllipticCurvePublicKey), "ST DUA chain is all-EC"
    sig = cert.signature
    # ST's DUA PKI stores the ECDSA signature as raw r||s, not the DER
    # ECDSA-Sig-Value a standard X.509 verifier expects. Detect by length
    # (a DER P-256 sig is never exactly 2*coord bytes) and re-encode.
    coord = (pub.curve.key_size + 7) // 8
    if len(sig) == 2 * coord:
        sig = encode_dss_signature(
            int.from_bytes(sig[:coord], "big"), int.from_bytes(sig[coord:], "big")
        )
    pub.verify(sig, cert.tbs_certificate_bytes, ec.ECDSA(cert.signature_hash_algorithm))


def verify_chain(chip_chain: list[x509.Certificate], root: x509.Certificate) -> None:
    now = datetime.datetime.now(datetime.timezone.utc)
    # root sanity: self-signed trust anchor
    assert root.subject == root.issuer, "pinned root is not self-issued"
    assert_signed_by(root, root)
    chain = chip_chain + [root]
    for i, cert in enumerate(chain):
        assert cert.not_valid_before_utc <= now <= cert.not_valid_after_utc, (
            f"cert {i} ({cert.subject.rfc4514_string()}) outside validity window"
        )
        issuer = chain[i + 1] if i + 1 < len(chain) else cert
        assert cert.issuer == issuer.subject, (
            f"cert {i} issuer {cert.issuer.rfc4514_string()} != "
            f"{issuer.subject.rfc4514_string()}"
        )
        assert_signed_by(cert, issuer)
    leaf = chip_chain[0]
    print("CHAIN OK")
    print(f"  leaf subject : {leaf.subject.rfc4514_string()}")
    print(f"  leaf serial  : {leaf.serial_number:x}")
    print(f"  anchored to  : {root.subject.rfc4514_string()}")
    print(f"  chain depth  : {len(chain)} (incl. root)")


def verify_sig(leaf: x509.Certificate, challenge: bytes, raw_sig: bytes) -> None:
    assert len(raw_sig) == 64, f"expected 64-byte raw P-256 sig, got {len(raw_sig)}"
    r = int.from_bytes(raw_sig[:32], "big")
    s = int.from_bytes(raw_sig[32:], "big")
    leaf.public_key().verify(
        encode_dss_signature(r, s), challenge, ec.ECDSA(hashes.SHA256())
    )
    print("SIGNATURE OK")
    print(f"  challenge    : {challenge.hex()}")
    print(f"  signed by    : {leaf.subject.rfc4514_string()}")


def main() -> None:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--cert", required=True, help="chip DUA cert chain (PEM/DER, leaf first)")
    ap.add_argument("--root", required=True, help="pinned ST CA 01 root (PEM)")
    ap.add_argument("--challenge", help="hex of the host challenge that was signed")
    ap.add_argument("--signature", help="hex of the raw 64-byte ECDSA r||s")
    args = ap.parse_args()

    chip_chain = load_certs(args.cert)
    root = load_certs(args.root)[0]
    verify_chain(chip_chain, root)

    if args.challenge or args.signature:
        assert args.challenge and args.signature, "--challenge and --signature go together"
        verify_sig(chip_chain[0], bytes.fromhex(args.challenge), bytes.fromhex(args.signature))


if __name__ == "__main__":
    main()
