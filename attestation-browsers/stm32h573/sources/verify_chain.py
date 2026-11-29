#!/usr/bin/env python3
"""Verify a live H573 EAT end-to-end, with no NDA-gated material.

    EAT (COSE_Sign1, carries SW_COMPONENTS measurements)
      -> signed by the IAK
         -> IAK lives in the DUA init-attest leaf (reconstructed from a SWD pack read)
            -> signed by "ST CA 01 for STM32 Initial Attestation"
               -> whose public key is RECOVERED, not obtained under licence

The CA public key comes from `recover_issuer.py` intersecting two independent
init-attest leaves: this die's, and the example die ST printed in UM3254 Rev 8
Figure 7. See FINDINGS.md 2026-08-23.

    python3 verify_chain.py eat_live_20260823.hex h573_dua_initattest_leaf.pem
"""
import argparse
import binascii
import sys

import cbor2
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.asymmetric.utils import encode_dss_signature

# PSA initial-attestation claim keys (arm's registered CBOR labels).
CLAIMS = {
    -75000: "PROFILE_DEFINITION",
    -75001: "CLIENT_ID",
    -75002: "SECURITY_LIFECYCLE",
    -75003: "IMPLEMENTATION_ID",
    -75004: "BOOT_SEED",
    -75005: "CERTIFICATION_REFERENCE",
    -75006: "SW_COMPONENTS",
    -75007: "NONCE",
    -75008: "UEID",
}
# PSA lifecycle: only SECURED means the measurement was taken in production.
LIFECYCLE = {
    0x1000: "ASSEMBLY_AND_TEST",
    0x2000: "PSA_ROT_PROVISIONING",
    0x3000: "SECURED",
    0x4000: "NON_PSA_ROT_DEBUG",
    0x5000: "RECOVERABLE_PSA_ROT_DEBUG",
    0x6000: "DECOMMISSIONED",
}
DEFAULT_CA = "st_ca_01_initattest_recovered_pub.pem"


def verify_eat(token: bytes, leaf: x509.Certificate) -> dict:
    msg = cbor2.loads(token)
    if getattr(msg, "tag", None) != 18:
        raise SystemExit(f"not a COSE_Sign1 (tag {getattr(msg, 'tag', None)})")
    protected, _unprotected, payload, sig = msg.value
    if len(sig) != 64:
        raise SystemExit(f"expected a 64-byte P-256 signature, got {len(sig)}")
    # COSE Sig_structure for a Sign1 with no external AAD.
    tbs = cbor2.dumps(["Signature1", protected, b"", payload])
    der = encode_dss_signature(int.from_bytes(sig[:32], "big"),
                               int.from_bytes(sig[32:], "big"))
    leaf.public_key().verify(der, tbs, ec.ECDSA(hashes.SHA256()))
    return cbor2.loads(payload)


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__,
                                 formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("token", help="EAT as hex (as dumped by the SMAK_Appli menu)")
    ap.add_argument("leaf", help="DUA init-attest leaf PEM for the same die")
    ap.add_argument("--ca", default=DEFAULT_CA, help=f"issuer public key PEM (default {DEFAULT_CA})")
    ap.add_argument("--require-secured", action="store_true",
                    help="fail unless SECURITY_LIFECYCLE == SECURED")
    ap.add_argument("--expect-nspe", help="required NSPE measurement, hex")
    args = ap.parse_args()

    token = binascii.unhexlify("".join(open(args.token).read().split()))
    leaf = x509.load_pem_x509_certificate(open(args.leaf, "rb").read())
    ca = serialization.load_pem_public_key(open(args.ca, "rb").read())

    claims = verify_eat(token, leaf)
    print(f"[1] EAT signature verifies against the IAK in\n"
          f"    {leaf.subject.rfc4514_string()}")

    ca.verify(leaf.signature, leaf.tbs_certificate_bytes, ec.ECDSA(hashes.SHA256()))
    print(f"[2] leaf verifies against {leaf.issuer.rfc4514_string().split(',')[0]}\n"
          f"    (key recovered from silicon + UM3254 Fig 7, no licence)")

    print("\nclaims:")
    components = {}
    for key, value in claims.items():
        name = CLAIMS.get(key, str(key))
        if name == "SW_COMPONENTS":
            print("  SW_COMPONENTS")
            for comp in value:
                kind, measurement, version = comp.get(1), comp.get(2), comp.get(4)
                components[kind] = measurement.hex()
                print(f"    {kind:<5} v{version:<8} {measurement.hex()}")
        elif name == "SECURITY_LIFECYCLE":
            print(f"  {name}: {value:#x} ({LIFECYCLE.get(value, 'unknown')})")
        elif isinstance(value, bytes):
            print(f"  {name}: {value.hex()}")
        else:
            print(f"  {name}: {value}")

    failures = []
    lifecycle = claims.get(-75002)
    if args.require_secured and lifecycle != 0x3000:
        failures.append(f"lifecycle is {LIFECYCLE.get(lifecycle, lifecycle)}, not SECURED")
    if args.expect_nspe and components.get("NSPE") != args.expect_nspe.lower():
        failures.append(f"NSPE measurement {components.get('NSPE')} != expected {args.expect_nspe.lower()}")

    if failures:
        print("\nREJECTED:")
        for f in failures:
            print(f"  - {f}")
        return 1

    print("\nchain OK")
    if lifecycle != 0x3000:
        print(f"  note: lifecycle is {LIFECYCLE.get(lifecycle, lifecycle)} — a production\n"
              f"        verifier must pass --require-secured and would reject this token.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
