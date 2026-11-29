#!/usr/bin/env python3
"""Build a synthetic P-256 chain/token for contract logic tests only.

These deterministic private scalars are test fixtures, not Silicon Labs keys.
The output proves parser/context behavior and is never device evidence.
"""
import hashlib
import json
from datetime import datetime, timedelta, timezone
from pathlib import Path

import cbor2
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, utils
from cryptography.x509.oid import NameOID
from eth_abi import encode


def cert(name, key, issuer_name, issuer_key, serial):
    return (x509.CertificateBuilder()
            .subject_name(name).issuer_name(issuer_name)
            .public_key(key.public_key()).serial_number(serial)
            .not_valid_before(datetime(2025, 1, 1, tzinfo=timezone.utc))
            .not_valid_after(datetime(2035, 1, 1, tzinfo=timezone.utc))
            .sign(issuer_key, hashes.SHA256())
            .public_bytes(serialization.Encoding.DER))


def main():
    keys = [ec.derive_private_key(i, ec.SECP256R1()) for i in (11, 12, 13, 14)]
    names = [x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, f"Synthetic {s}")])
             for s in ("Root", "Factory", "Batch", "Leaf")]
    root = cert(names[0], keys[0], names[0], keys[0], 11)
    factory = cert(names[1], keys[1], names[0], keys[0], 12)
    batch = cert(names[2], keys[2], names[1], keys[1], 13)
    leaf = cert(names[3], keys[3], names[2], keys[2], 14)
    context = bytes.fromhex("42" * 32)
    payload = cbor2.dumps({-75008: context, -75002: 0x3001,
                           -75006: [{1: "ARoT", 2: bytes.fromhex("53" * 32)}]})
    sig_input = cbor2.dumps(["Signature1", bytes.fromhex("a10126"), b"", payload])
    der_sig = keys[3].sign(sig_input, ec.ECDSA(hashes.SHA256()))
    r, s = utils.decode_dss_signature(der_sig)
    signature = r.to_bytes(32, "big") + s.to_bytes(32, "big")
    proof = encode(["bytes"] * 6, [leaf, batch, factory, root, payload, signature])
    key = keys[3].public_key().public_bytes(
        serialization.Encoding.X962, serialization.PublicFormat.UncompressedPoint)
    result = {"synthetic": True, "proof": "0x" + proof.hex(),
              "context": "0x" + context.hex(),
              "rootFingerprint": "0x" + hashlib.sha256(root).hexdigest(),
              "publicKey": "0x" + key.hex()}
    out = Path(__file__).resolve().parents[2] / "fixtures/silabs/synthetic-context.json"
    out.write_text(json.dumps(result, indent=2) + "\n")
    print(out)


if __name__ == "__main__":
    main()
