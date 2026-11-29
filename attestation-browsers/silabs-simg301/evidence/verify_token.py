#!/usr/bin/env python3
"""Independently verify a SiLabs EAT: parse COSE_Sign1, verify the ES256
   signature against the SE device public key from se.pem, dump claims.
   No fallbacks — a bad signature raises."""
import sys, cbor2
from cryptography.x509 import load_pem_x509_certificate
from cryptography.hazmat.primitives.asymmetric import ec
from pycose.messages import Sign1Message
from pycose.keys import EC2Key
from pycose.keys.curves import P256

hexfile, certfile = sys.argv[1], sys.argv[2]
raw = bytes.fromhex(open(hexfile).read().strip())

# device public key from the SE leaf cert
cert = load_pem_x509_certificate(open(certfile, "rb").read())
nums = cert.public_key().public_numbers()
cose_key = EC2Key(crv=P256,
                  x=nums.x.to_bytes(32, "big"),
                  y=nums.y.to_bytes(32, "big"))

msg = Sign1Message.decode(raw)
msg.key = cose_key
ok = msg.verify_signature()
print(f"COSE_Sign1 ES256 signature valid against se.pem device key: {ok}")
if not ok:
    raise SystemExit("SIGNATURE INVALID")

claims = cbor2.loads(msg.payload)
print(f"\n{len(claims)} claims:")
SW = -75006
for k in sorted(claims, key=lambda x: (x != SW, x)):
    v = claims[k]
    if isinstance(v, bytes):
        v = v.hex()
    tag = "  <-- SOFTWARE COMPONENTS" if k == SW else ""
    print(f"  {k}: {v}{tag}")
