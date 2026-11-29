#!/usr/bin/env python3
"""Deterministic provisional P-256/HKDF/AES-GCM test vector, never live keys."""
import hashlib
import hmac
import json
from pathlib import Path

from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat


def main():
    recipient = ec.derive_private_key(101, ec.SECP256R1())
    ephemeral = ec.derive_private_key(202, ec.SECP256R1())
    scope = ec.derive_private_key(303, ec.SECP256R1())
    digest = hashlib.sha256(b"silabs-pixel-provisional-transfer-v1").digest()
    shared = ephemeral.exchange(ec.ECDH(), recipient.public_key())
    prk = hmac.digest(digest, shared, "sha256")
    aes_key = hmac.digest(prk, b"No-OEM scope-key transfer v1\x01", "sha256")
    nonce = bytes.fromhex("11" * 12)  # Fixed only to make this test reproducible.
    scalar = scope.private_numbers().private_value.to_bytes(32, "big")
    ciphertext = AESGCM(aes_key).encrypt(nonce, scalar, digest)
    recipient_pub = recipient.public_key().public_bytes(
        Encoding.X962, PublicFormat.UncompressedPoint)
    ephemeral_pub = ephemeral.public_key().public_bytes(
        Encoding.X962, PublicFormat.UncompressedPoint)
    scope_pub = scope.public_key().public_bytes(
        Encoding.X962, PublicFormat.UncompressedPoint)
    assert AESGCM(aes_key).decrypt(nonce, ciphertext, digest) == scalar
    result = {
        "synthetic": True,
        "format": "provisional-raw-p256-scalar-v1",
        "recipientPrivateScalar": "0x" + (101).to_bytes(32, "big").hex(),
        "recipientPublicKey": "0x" + recipient_pub.hex(),
        "ephemeralPrivateScalar": "0x" + (202).to_bytes(32, "big").hex(),
        "ephemeralPublicKey": "0x" + ephemeral_pub.hex(),
        "scopePrivateScalar": "0x" + scalar.hex(),
        "scopePublicKey": "0x" + scope_pub.hex(),
        "transcriptDigest": "0x" + digest.hex(),
        "ecdhSecret": "0x" + shared.hex(),
        "prk": "0x" + prk.hex(),
        "aesKey": "0x" + aes_key.hex(),
        "nonce": "0x" + nonce.hex(),
        "ciphertext": "0x" + ciphertext.hex(),
    }
    out = Path(__file__).with_name("scope-transfer-vector.json")
    out.write_text(json.dumps(result, indent=2) + "\n")
    print(out)


if __name__ == "__main__":
    main()
