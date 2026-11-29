#!/usr/bin/env python3
"""Validate a phone's Pixel v2 export and assemble unsigned DemoV1.execute calldata.

This tool does not verify Android certificates or submit a transaction. The
on-chain Pixel adapter/verifier does that when the category is enabled.
"""

import argparse
import json
import time
from pathlib import Path

from eth_abi import decode, encode
from eth_account import Account
from eth_account.messages import encode_defunct
from eth_utils import keccak

CHAIN_ID = 11155111
APPLICATION = "0x6aA1136a52EC5f556834e35Bf8B558a53a0581a4"
PIXEL_CLAIMANT_OWNER = "0x694F0eC048A40DF1e377ef828e04Fa9b8dDaddB3"
PIXEL_CATEGORY = bytes.fromhex(
    "ac1caae3735b72f907f96a398ff72e8da701feba4e1a948ee812a2d9d1f94d8d"
)
REQUEST_TYPES = (
    "uint8,bytes32,address,address,bytes32,uint256,uint64,bytes32,uint64,"
    "uint256,uint256,bytes32,uint256,uint256"
)
REQUEST_TUPLE = f"({REQUEST_TYPES})"
EXECUTE_SIGNATURE = f"execute({REQUEST_TUPLE},bytes,bytes,bytes,bytes)"


def hex_bytes(value, length=None):
    if not isinstance(value, str) or not value.startswith("0x"):
        raise ValueError("expected 0x-prefixed hex")
    raw = bytes.fromhex(value[2:])
    if length is not None and len(raw) != length:
        raise ValueError(f"expected {length} bytes, got {len(raw)}")
    return raw


def field(wire, offset):
    if offset + 2 > len(wire):
        raise ValueError("truncated Pixel proof")
    length = int.from_bytes(wire[offset:offset + 2], "big")
    offset += 2
    if not length or offset + length > len(wire):
        raise ValueError("invalid Pixel proof field")
    return wire[offset:offset + length], offset + length


def build(export, member_signature, now=None):
    if export.get("version") != 2:
        raise ValueError("Pixel admission proof v2 required")
    if export.get("application", "").lower() != APPLICATION.lower():
        raise ValueError("wrong deployed DemoV1 application")
    request_abi = hex_bytes(export["request_abi"], 448)
    peer = hex_bytes(export["peer_point"], 65)
    node = hex_bytes(export["node_point"], 65)
    context = hex_bytes(export["context"], 32)
    proof = hex_bytes(export["proof"])
    signature = hex_bytes(member_signature, 65)
    if len(proof) > 32768 or proof[:1] != b"\x02":
        raise ValueError("invalid Pixel proof v2 header/size")
    embedded_request, offset = field(proof, 1)
    embedded_peer, _ = field(proof, offset)
    if embedded_request != request_abi or embedded_peer != peer:
        raise ValueError("export differs from embedded Pixel proof")
    if peer[0] != 4 or node[0] != 4:
        raise ValueError("P-256 raw65 points required")
    request = decode([REQUEST_TUPLE], request_abi)[0]
    if encode([REQUEST_TUPLE], [request]) != request_abi:
        raise ValueError("noncanonical DemoV1 request ABI")
    action, category, owner, signer, session_hash, nonce, valid_until = request[:7]
    if action not in (0, 1, 2, 3) or category != PIXEL_CATEGORY:
        raise ValueError("DemoV1 action under the planned Pixel category required")
    if session_hash != keccak(peer) or hex_bytes(export["session_key_hash"], 32) != session_hash:
        raise ValueError("process peer point differs from Request.sessionKeyHash")
    if export.get("action") != action or int(export.get("nonce", "-1")) != nonce:
        raise ValueError("request fields differ from export")
    if export.get("owner", "").lower() != owner.lower() or \
            export.get("member_signer", "").lower() != signer.lower() or \
            export.get("valid_until") != valid_until:
        raise ValueError("owner, signer or deadline differs from request")
    scope, epoch, key_x, key_y, envelope_digest, app_x, app_y = request[7:]
    if epoch != 1 or hex_bytes(export.get("scope", "0x" + "00" * 32), 32) != scope \
            or hex_bytes(export.get("envelope_digest", "0x" + "00" * 32), 32) != envelope_digest:
        raise ValueError("scope, epoch or envelope digest differs from request")
    group_signature = hex_bytes(export.get("group_signature", "0x"))
    app_signature = hex_bytes(export.get("app_signature", "0x"))
    if action in (0, 1):
        if scope != bytes(32) or any((key_x, key_y, app_x, app_y)) \
                or envelope_digest != bytes(32) or group_signature or app_signature:
            raise ValueError("Join/Claim must not carry scope proofs")
    else:
        if scope not in (bytes(32), PIXEL_CATEGORY) or not all(
                (key_x, key_y, app_x, app_y)
        ) or len(group_signature) != 64 or len(app_signature) != 64:
            raise ValueError("Bootstrap/Receipt scope points or proofs missing")
        if (action == 2 and envelope_digest != bytes(32)) or \
                (action == 3 and envelope_digest == bytes(32)):
            raise ValueError("wrong Bootstrap/Receipt envelope digest")
    expected_context = keccak(encode(
        ["string", "uint256", "address", REQUEST_TUPLE],
        ["NO_OEM_APPLICATION_V1", CHAIN_ID, APPLICATION, request],
    ))
    if expected_context != context:
        raise ValueError("DemoV1 context differs from phone export")
    recovered = Account.recover_message(encode_defunct(primitive=context), signature=signature)
    if recovered.lower() != signer.lower():
        raise ValueError("member signature does not recover Request.memberSigner")
    if (now if now is not None else time.time()) >= valid_until:
        raise ValueError("request already expired")
    subject = keccak(node)
    member_id = keccak(encode(["bytes32", "bytes32"], [category, subject]))
    calldata = keccak(text=EXECUTE_SIGNATURE)[:4] + encode(
        [REQUEST_TUPLE, "bytes", "bytes", "bytes", "bytes"],
        [request, proof, signature, group_signature, app_signature],
    )
    return {
        "application": APPLICATION,
        "context": "0x" + context.hex(),
        "member_id": "0x" + member_id.hex(),
        "owner": owner,
        "valid_until": valid_until,
        "calldata": "0x" + calldata.hex(),
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("phone_export", type=Path)
    parser.add_argument("--member-signature", required=True,
                        help="65-byte EIP-191 signature over exported context")
    parser.add_argument("--out", type=Path, required=True,
                        help="write unsigned execute calldata and checked metadata")
    args = parser.parse_args()
    export = json.loads(args.phone_export.read_text())
    result = build(export, args.member_signature)
    if export.get("action") in (0, 1) and result["owner"].lower() != PIXEL_CLAIMANT_OWNER.lower():
        raise ValueError("Pixel Join/Claim owner must be the selected experiment wallet")
    args.out.write_text(json.dumps(result, indent=2) + "\n")
    print(f"validated Pixel request {result['context']} for member {result['member_id']}")
    print(f"unsigned calldata: {args.out}")


if __name__ == "__main__":
    main()
