#!/usr/bin/env python3
"""Encode a raw SiLabs certificate chain and COSE_Sign1 token for SilabsVerifierStrict.

The builder does not make admission decisions. All chain, signature, and claim
checks are performed by the contract. Input token must be a definite COSE_Sign1
with protected header {1:-7}, empty unprotected header, and a 64-byte signature.
"""
import argparse
import json
from pathlib import Path
import cbor2
from eth_abi import encode
from cryptography import x509
from cryptography.hazmat.primitives import serialization

repo = Path(__file__).resolve().parents[1]
fix = repo / "data/silabs/identity"
ap = argparse.ArgumentParser()
ap.add_argument("--token", type=Path, help="file containing raw COSE token hex")
ap.add_argument("--capture", type=Path, help="JSON from host/attest_context.py")
ap.add_argument("--chain", nargs=4, type=Path, default=[fix / n for n in ("se.pem", "batch.pem", "factory-prod.pem", "device-root-prod.pem")])
ap.add_argument("--out", type=Path, help="proof JSON destination")
a = ap.parse_args()
if a.token and a.capture:
    ap.error("use --token or --capture, not both")
if a.capture:
    capture = json.loads(a.capture.read_text())
    token_hex = capture["token_hex"]
    context_hex = capture["context_hex"]
    if len(bytes.fromhex(context_hex)) != 32:
        ap.error("capture context must be 32 bytes")
    out = a.out or a.capture.with_suffix(".proof.json")
else:
    token_hex = (a.token or fix / "token-iat-AROT.hex").read_text().strip()
    context_hex = None
    out = a.out or repo / "fixtures/silabs/arot.json"
certs = [x509.load_pem_x509_certificate(p.read_bytes()).public_bytes(serialization.Encoding.DER) for p in a.chain]
message = cbor2.loads(bytes.fromhex(token_hex))
assert isinstance(message, cbor2.CBORTag) and message.tag == 18
protected, unprotected, payload, signature = message.value
assert protected == bytes.fromhex("a10126") and unprotected == {} and len(signature) == 64
proof = encode(["bytes"] * 6, [*certs, payload, signature])
result = {"proof":"0x" + proof.hex()}
if context_hex is not None:
    result["expectedContext"] = "0x" + context_hex
out.write_text(json.dumps(result, indent=2) + "\n")
print(out)
