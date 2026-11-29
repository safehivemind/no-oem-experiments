#!/usr/bin/env python3
"""Recover the ELE attestation signer pubkey from >=2 i.MX93 ELE_ATTEST captures
(harness log), intersect the candidate sets, verify every capture against it,
and compare with the key recovered from the RT1180-EVK on 2026-05-20.

  ./recover_verify.py full_demo.out
"""
import re, sys, hashlib
from ecdsa import VerifyingKey, NIST384p, BadSignatureError
from ecdsa.util import sigdecode_string

RT1180 = bytes.fromhex(
 "7b4ed17d1f2f3041c275e02ab949385bed65657ab96ccfd42cc1b7f93e52c5c2"
 "68e34ec31163464b8f6be917fd81c27cfb7e3d3257f0530e5a1a5d0d28f5deb1"
 "7b2bbf32bdcf1423a6b7beef8c5f8182848b9c069a5e3ce966ca732731284b44")

log = open(sys.argv[1], errors="replace").read()
blobs = []
for m in re.finditer(r"ELE_ATTEST blob \((\d+) bytes\):\n((?:[0-9a-f]+\r?\n)+)", log):
    n = int(m.group(1)); b = bytes.fromhex("".join(m.group(2).split()))
    assert len(b) == n, (len(b), n)
    blobs.append(b)
print(f"{len(blobs)} capture(s)")
if len(blobs) < 2: sys.exit("need >=2 captures to disambiguate the recovered key")

cands = None
for i, b in enumerate(blobs):
    msg, sig = b[:-96], b[-96:]
    ks = VerifyingKey.from_public_key_recovery_with_digest(sig, hashlib.sha384(msg).digest(), NIST384p, sigdecode=sigdecode_string)
    s = {k.to_string() for k in ks}
    print(f"capture {i}: {len(b)} bytes, nonce@? sig r={sig[:8].hex()}… {len(s)} candidates")
    cands = s if cands is None else cands & s
assert len(cands) == 1, f"intersection has {len(cands)} keys"
pub = cands.pop()
vk = VerifyingKey.from_string(pub, NIST384p)
for i, b in enumerate(blobs):
    vk.verify_digest(b[-96:], hashlib.sha384(b[:-96]).digest(), sigdecode=sigdecode_string)
    print(f"capture {i}: signature verifies against recovered key")
print("recovered signer pubkey (P-384, uncompressed):\n04" + pub.hex())
print("SAME key as RT1180-EVK" if pub == RT1180 else "DIFFERENT key from RT1180-EVK -> per-die (or per-family) signer; chain depth >= 2")
open("imx93_ele_signer_p384.pem", "w").write(vk.to_pem().decode())
