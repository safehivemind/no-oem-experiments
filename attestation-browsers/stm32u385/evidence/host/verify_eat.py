#!/usr/bin/env python3
"""Verify a PSA EAT (COSE_Sign1) from the STM32U3 DUA and emit proof_bundle.json.

Three bound checks, per PROTOCOL.md:

  chain - the reconstructed DUA_USER_FU leaf chains up to the pinned, publicly
          published "ST CA 01 for STM32 User" root (verify_dua.verify_chain).
          Proves genuine ST silicon + ST-provisioned identity.

  cose  - the EAT's COSE_Sign1 signature (ES256, raw r||s) verifies over the
          Sig_structure under the DUA device P-256 key TAKEN FROM THE LEAF cert,
          never from the token itself.

  nonce - claim 10 in the signed payload equals the host's expected challenge.

Output is the canonical proof_bundle.json (PROTOCOL §3), consumed by the website
and the on-chain test, so every field is produced here.
"""
import argparse
import json
from pathlib import Path

import cbor2
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.asymmetric.utils import encode_dss_signature

from verify_dua import verify_chain, load_certs

# COSE / PSA EAT constants
COSE_SIGN1_TAG = 18
HDR_ALG, ALG_ES256 = 1, -7
CLAIM_NONCE, CLAIM_UEID, CLAIM_SW_COMPONENTS, CLAIM_PROFILE = 10, 256, 396, -75000
SWC_MEASUREMENT = 2  # element {1: type, 2: measurement}
PSA_PROFILE = "PSA_IOT_PROFILE_1"


def _sig_structure(phdr_encoded: bytes, payload: bytes) -> bytes:
    # RFC 8152 Sig_structure for COSE_Sign1: external_aad is empty.
    return cbor2.dumps(["Signature1", phdr_encoded, b"", payload])


def verify_eat(eat_cose: bytes, leaf_der: bytes, root_pem_path, expected_nonce: bytes) -> dict:
    leaf = x509.load_der_x509_certificate(leaf_der)
    root = load_certs(str(root_pem_path))[0]

    # 1. chain: leaf -> pinned ST root (raises on failure)
    verify_chain([leaf], root)

    # 2. parse the COSE_Sign1
    msg = cbor2.loads(eat_cose)
    assert isinstance(msg, cbor2.CBORTag) and msg.tag == COSE_SIGN1_TAG, "not a tagged COSE_Sign1"
    phdr_encoded, _uhdr, payload, raw_sig = msg.value
    assert cbor2.loads(phdr_encoded)[HDR_ALG] == ALG_ES256, "protected alg is not ES256"
    assert len(raw_sig) == 64, f"expected 64-byte raw r||s, got {len(raw_sig)}"

    # 3. cose: verify signature with the LEAF's device key over the Sig_structure
    pub = leaf.public_key()
    assert isinstance(pub, ec.EllipticCurvePublicKey), "leaf key is not EC"
    tbs = _sig_structure(phdr_encoded, payload)
    der_sig = encode_dss_signature(
        int.from_bytes(raw_sig[:32], "big"), int.from_bytes(raw_sig[32:], "big")
    )
    pub.verify(der_sig, tbs, ec.ECDSA(hashes.SHA256()))

    # 4. claims
    claims = cbor2.loads(payload)
    assert claims[CLAIM_PROFILE] == PSA_PROFILE, f"unexpected PSA profile {claims[CLAIM_PROFILE]!r}"

    nonce = claims[CLAIM_NONCE]
    assert nonce == expected_nonce, "EAT nonce != expected challenge"

    sw_components = claims[CLAIM_SW_COMPONENTS]
    assert len(sw_components) >= 1, "no SW components"
    measurement = sw_components[0][SWC_MEASUREMENT]
    assert len(measurement) == 32, f"measurement not 32 bytes (got {len(measurement)})"

    instance_id = claims[CLAIM_UEID]

    # device pubkey as uncompressed point (04 || X || Y), matches PROTOCOL §3
    pubkey_xy = pub.public_bytes(
        serialization.Encoding.X962, serialization.PublicFormat.UncompressedPoint
    )

    bundle = {
        "instance_id_hex": instance_id.hex(),
        "device_pubkey_xy": pubkey_xy.hex(),
        "dua_leaf_der_hex": leaf_der.hex(),
        "st_root_fingerprint": _sha256(root.public_bytes(serialization.Encoding.DER)),
        "nonce_hex": nonce.hex(),
        "measurement_hex": measurement.hex(),
        "eat_cose_hex": eat_cose.hex(),
        "cose_sig_rs_hex": raw_sig.hex(),
        "cose_tbs_hex": tbs.hex(),
        "verified": {"chain": True, "cose": True, "nonce": True},
    }
    return bundle


def _sha256(data: bytes) -> str:
    h = hashes.Hash(hashes.SHA256())
    h.update(data)
    return h.finalize().hex()


def main() -> None:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--eat", required=True, help="COSE_Sign1 EAT (hex file or raw .cose)")
    ap.add_argument("--leaf", required=True, help="reconstructed DUA leaf (DER or PEM)")
    ap.add_argument("--root", required=True, help="pinned ST CA 01 root (PEM)")
    ap.add_argument("--nonce", required=True, help="hex of the expected 32B challenge")
    ap.add_argument("--out", default="proof_bundle.json", help="output proof bundle")
    args = ap.parse_args()

    eat_raw = Path(args.eat).read_bytes()
    eat_cose = bytes.fromhex(eat_raw.decode().strip()) if _is_hex(eat_raw) else eat_raw

    leaf_data = Path(args.leaf).read_bytes()
    leaf_der = (
        load_certs(args.leaf)[0].public_bytes(serialization.Encoding.DER)
        if b"-----BEGIN" in leaf_data
        else leaf_data
    )

    bundle = verify_eat(eat_cose, leaf_der, args.root, bytes.fromhex(args.nonce))
    Path(args.out).write_text(json.dumps(bundle, indent=2) + "\n")
    print("EAT OK")
    print(f"  instance_id : {bundle['instance_id_hex']}")
    print(f"  measurement : {bundle['measurement_hex']}")
    print(f"  nonce       : {bundle['nonce_hex']}")
    print(f"  bundle -> {args.out}")


def _is_hex(data: bytes) -> bool:
    try:
        bytes.fromhex(data.decode().strip())
        return True
    except (ValueError, UnicodeDecodeError):
        return False


if __name__ == "__main__":
    main()
