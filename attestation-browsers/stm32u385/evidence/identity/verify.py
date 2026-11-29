#!/usr/bin/env python3
"""Self-contained verifier for the captured STM32U385 publicly-rooted DUA identity.

Reproduces the claim: the device-unique attestation (DUA) leaf certificate read
from real NUCLEO-U385RG-Q silicon chains to STMicroelectronics' PUBLISHED
"ST CA 01 for STM32 User" root CA. No project tooling, no network, no hardware
needed — just `pip install cryptography`.

  python3 verify.py
"""
import hashlib
from cryptography import x509
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.asymmetric.utils import encode_dss_signature
from cryptography.hazmat.primitives.serialization import Encoding


def signed_by(cert, issuer):
    pub = issuer.public_key()
    sig = cert.signature
    # ST's DUA PKI stores ECDSA signatures as raw r||s, not the DER
    # ECDSA-Sig-Value a standard X.509 verifier expects; re-encode by length.
    coord = (pub.curve.key_size + 7) // 8
    if len(sig) == 2 * coord:
        sig = encode_dss_signature(int.from_bytes(sig[:coord], "big"),
                                   int.from_bytes(sig[coord:], "big"))
    pub.verify(sig, cert.tbs_certificate_bytes, ec.ECDSA(cert.signature_hash_algorithm))


leaf = x509.load_pem_x509_certificate(open("dua_fu_leaf_u385.pem", "rb").read())
root = x509.load_pem_x509_certificate(open("st_ca_01_root.pem", "rb").read())

# 1. issuer of the device leaf must be the ST root's subject
assert leaf.issuer == root.subject, "leaf issuer != root subject"
# 2. root is a self-signed trust anchor (sanity)
signed_by(root, root)
# 3. the ST root's key actually signed the device leaf  (the real check)
signed_by(leaf, root)

n = leaf.public_key().public_numbers()
print("CHAIN OK  — device leaf is signed by ST's published root\n")
print(f"  device serial : {leaf.serial_number:020x}")
print(f"  leaf subject  : {leaf.subject.rfc4514_string()}")
print(f"  leaf issuer   : {leaf.issuer.rfc4514_string()}")
print(f"  device pubkey : 04{n.x.to_bytes(32,'big').hex()}{n.y.to_bytes(32,'big').hex()}")
print(f"  leaf sig alg  : {leaf.signature_algorithm_oid._name}")
print(f"  root subject  : {root.subject.rfc4514_string()}")
print(f"  root SHA-256  : {hashlib.sha256(root.public_bytes(Encoding.DER)).hexdigest()}")
print(f"  chain depth   : 2 (device leaf -> ST root)")
