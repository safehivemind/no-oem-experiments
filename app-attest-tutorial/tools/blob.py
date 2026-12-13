"""The app's blob and the contract calls it makes.

blob = "attest-guestbook/1:" + base64(JSON) with keys chainid, contract, handle, chip, chipId, device,
keyId, and base64 fields cert (the attestation's leaf certificate), authData and clientData (what enroll
checks; the intermediate is endorsed on chain and the receipt is not sent), checkin (CBOR assertion), and, when
the user gave an address, to and claim.

python3 tools/blob.py BLOB_FILE INTERMEDIATE_ID   ->  JSON {blob fields..., enroll, checkIn, claim} as 0x calldata
"""
import base64, json, sys

import cbor2
from cryptography.hazmat.primitives.asymmetric.utils import decode_dss_signature
from eth_abi import encode
from eth_utils import keccak

PREFIX = "attest-guestbook/1:"


def call(sig, types, values):
    return "0x" + (keccak(text=sig)[:4] + encode(types, values)).hex()


def parse(text):
    text = text.strip()
    assert text.startswith(PREFIX), "not an attest-guestbook/1 blob"
    return json.loads(base64.b64decode(text[len(PREFIX):], validate=True))


def proof(key_id, assertion):
    m = cbor2.loads(assertion)
    r, s = decode_dss_signature(m["signature"])
    return encode(["bytes32", "bytes", "uint256", "uint256"], [key_id, m["authenticatorData"], r, s])


def calls(b, intermediate_id):
    d = lambda k: base64.b64decode(b[k], validate=True)
    x = lambda k: bytes.fromhex(b[k].removeprefix("0x"))
    kid = d("keyId")
    out = {"keyId": "0x" + kid.hex(),
           "enroll": call("enroll(bytes,bytes,bytes,bytes32)", ["bytes", "bytes", "bytes", "bytes32"],
                          [d("cert"), d("authData"), d("clientData"), intermediate_id]),
           "checkIn": call("checkIn(string,bytes32,uint32,bytes32,bytes)", ["string", "bytes32", "uint32", "bytes32", "bytes"],
                           [b["handle"], x("chip"), int(b["chipId"], 16), x("device"), proof(kid, d("checkin"))])}
    if "claim" in b:
        out["claim"] = call("claim(address,bytes32,uint32,bytes32,bytes)", ["address", "bytes32", "uint32", "bytes32", "bytes"],
                            [b["to"], x("chip"), int(b["chipId"], 16), x("device"), proof(kid, d("claim"))])
    return out


if __name__ == "__main__":
    b = parse(open(sys.argv[1]).read())
    json.dump({**{k: b[k] for k in ("chainid", "contract", "handle", "to") if k in b},
               **calls(b, bytes.fromhex(sys.argv[2].removeprefix("0x")))}, sys.stdout, indent=1)
