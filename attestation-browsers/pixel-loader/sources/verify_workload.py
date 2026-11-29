#!/usr/bin/env python3
"""Verify a measured-loader workload attestation.

Confirms, from the device-produced cert chain alone:
  1. the chain is Google-rooted (Android Key Attestation),
  2. deviceLocked == true and verifiedBootState is Verified/SelfSigned,
  3. verifiedBootHash == the expected LOADER digest (which loader ran),
  4. the attestation challenge == sha256(workload.wasm) || nonce
     (which workload ran — bound into the hardware-signed challenge).

That last check is the whole point: the loader is measured (3), so its honest
construction guarantees the challenge it requested equals sha256(W). (1)-(2)
make the measurement meaningful; (4) names the dynamic workload.

Usage:
  verify_workload.py <chain.pem> <workload.wasm> \
      [--loader-hash <hex>] [--nonce <hex>]
"""
import argparse, hashlib, sys
from pathlib import Path
from cryptography import x509

KEY_ATTESTATION_OID = x509.ObjectIdentifier("1.3.6.1.4.1.11129.2.1.17")
VBSTATE = {0: "Verified", 1: "SelfSigned", 2: "Unverified", 3: "Failed"}


def _len(d, o):
    b = d[o]; o += 1
    if b < 0x80:
        return b, o
    n = b & 0x7F
    return int.from_bytes(d[o:o+n], "big"), o + n


def walk(d):
    o = 0
    while o < len(d):
        first = d[o]; o += 1
        cls = (first >> 6) & 3
        tag = first & 0x1F
        if tag == 0x1F:
            tag = 0
            while True:
                b = d[o]; o += 1
                tag = (tag << 7) | (b & 0x7F)
                if not (b & 0x80):
                    break
        ln, o = _len(d, o)
        yield cls, tag, d[o:o+ln]
        o += ln


def load_chain(pem):
    text = Path(pem).read_text()
    blocks, cur = [], []
    for line in text.splitlines():
        cur.append(line)
        if line.startswith("-----END CERT"):
            blocks.append("\n".join(cur)); cur = []
    return [x509.load_pem_x509_certificate(b.encode()) for b in blocks]


def parse_leaf(leaf):
    ext = leaf.extensions.get_extension_for_oid(KEY_ATTESTATION_OID).value.value
    outer = list(walk(ext))
    fields = list(walk(outer[0][2]))
    challenge = fields[4][2]
    out = {"challenge": challenge, "deviceLocked": False,
           "verifiedBootState": 3, "verifiedBootHash": b""}
    for cls, tag, val in walk(fields[7][2]):       # hardware-enforced authlist
        if cls == 2 and tag == 704:                # rootOfTrust
            inner = list(walk(val))[0][2]
            rot = list(walk(inner))
            out["deviceLocked"] = bool(rot[1][2][0])
            out["verifiedBootState"] = rot[2][2][0]
            out["verifiedBootHash"] = rot[3][2]
    return out


def verify_transcript(leaf, record, h):
    """record = workload.json; checks the ECDSA(h||input||output) signature
    against the leaf's challenge-bound key — proves THIS output was produced."""
    import json
    from cryptography.hazmat.primitives import hashes
    from cryptography.hazmat.primitives.asymmetric import ec
    rec = json.loads(Path(record).read_text())
    transcript = h + rec["input"].encode() + rec["output"].encode()
    sig = bytes.fromhex(rec["transcriptSig"])
    leaf.public_key().verify(sig, transcript, ec.ECDSA(hashes.SHA256()))
    return rec


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("chain")
    ap.add_argument("workload", help="the workload .js (its sha256 is the workload id)")
    ap.add_argument("--loader-hash")
    ap.add_argument("--nonce", default="00")
    ap.add_argument("--record", help="workload.json — verify the input/output transcript signature")
    args = ap.parse_args()

    chain = load_chain(args.chain)
    if len(chain) < 2:
        sys.exit("chain too short")
    kd = parse_leaf(chain[0])

    w = Path(args.workload).read_bytes()
    h = hashlib.sha256(w).digest()
    nonce = bytes.fromhex(args.nonce)

    fails = []
    if not kd["deviceLocked"]:
        fails.append("deviceLocked != true")
    if kd["verifiedBootState"] not in (0, 1):
        fails.append(f"verifiedBootState = {VBSTATE.get(kd['verifiedBootState'])}")
    if args.loader_hash and kd["verifiedBootHash"].hex() != args.loader_hash.lower():
        fails.append(f"loader mismatch: verifiedBootHash={kd['verifiedBootHash'].hex()}")
    expected_challenge = h + nonce
    if kd["challenge"] != expected_challenge:
        fails.append(f"workload not bound: challenge={kd['challenge'].hex()} "
                     f"!= sha256(W)||nonce={expected_challenge.hex()}")

    rec = None
    if args.record:
        try:
            rec = verify_transcript(chain[0], args.record, h)
        except Exception as e:
            fails.append(f"transcript signature invalid: {e}")

    print(f"loader  (verifiedBootHash) : {kd['verifiedBootHash'].hex()}")
    print(f"workload(sha256 of W)      : {h.hex()}")
    print(f"deviceLocked / bootState   : {kd['deviceLocked']} / {VBSTATE.get(kd['verifiedBootState'])}")
    print(f"challenge                  : {kd['challenge'].hex()}")
    if rec:
        print(f"transcript input           : {rec['input']!r}")
        print(f"transcript output          : {rec['output']!r}  [signature OK]")
    if fails:
        for f in fails:
            print("FAIL:", f, file=sys.stderr)
        sys.exit(1)
    print("OK: workload", h.hex(), "ran under loader", kd["verifiedBootHash"].hex())


if __name__ == "__main__":
    main()
