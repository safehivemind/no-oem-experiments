#!/usr/bin/env python3
"""Capture RPC-supplied Sepolia contract proofs for host regression tests.

The RPC's claim that a block is finalized is untrusted. The fixture only
tests proof consistency against its recorded state root; Android Helios must
authenticate that root before it can authorize a device action.
"""
import argparse
from datetime import datetime, timezone
import hashlib
import json
from pathlib import Path
import urllib.request

from eth_utils import keccak

CHAIN_ID = 11155111
REGISTRY = "0xe16d3ae695D23E4B06C76B075a70dF6d0aAa2F39"
CODE_HASH = "0x17f28457a93369f335138ffbf1e3ef4bccc06dfcb768c264522fd31666450e30"
BRIDGE = "0x8627818C94A6a5E792dAF9142F7fF36fA858459e"
BRIDGE_CODE_HASH = "0x39649b825c764bce2ef8f9debd9ce757db9dfaf7bdad4be038c961bafb697af3"


def rpc(url, method, params):
    payload = json.dumps({"jsonrpc": "2.0", "id": 1, "method": method,
                          "params": params}).encode()
    request = urllib.request.Request(url, data=payload,
                                     headers={"content-type": "application/json",
                                              "user-agent": "curl/8.0"})
    with urllib.request.urlopen(request, timeout=25) as response:
        result = json.load(response)
    if "error" in result:
        raise RuntimeError(f"{method}: {result['error']}")
    if result.get("result") is None:
        raise RuntimeError(f"{method}: missing result")
    return result["result"]


def slot(number):
    return "0x" + number.to_bytes(32, "big").hex()


def capture(url, contract, block_tag):
    chain = int(rpc(url, "eth_chainId", []), 16)
    if chain != CHAIN_ID:
        raise ValueError(f"wrong chain {chain}")
    block = rpc(url, "eth_getBlockByNumber", [block_tag, False])
    if contract == "app-registry":
        address, expected_hash = REGISTRY, CODE_HASH
        app_hash = bytes(32)  # absent-policy fixture; never an admission test
        allowed = keccak(app_hash + bytes(32))
        slots = ["0x" + allowed.hex(), slot(1), slot(2)]
    elif contract == "tee-bridge":
        address, expected_hash = BRIDGE, BRIDGE_CODE_HASH
        # Solidity layout: owner=0, allowedVerifiers=1, allowedCode=2,
        # _members=3. Zero verifier/code/member IDs are absent-policy controls.
        verifier = keccak(bytes(32) + (1).to_bytes(32, "big"))
        code_id = keccak(bytes(32) + (2).to_bytes(32, "big"))
        member_base = int.from_bytes(keccak(bytes(32) + (3).to_bytes(32, "big")), "big")
        slots = [slot(0), "0x" + verifier.hex(), "0x" + code_id.hex(),
                 slot(member_base), slot(member_base + 1), slot(member_base + 4)]
    else:
        raise ValueError(f"unknown contract {contract}")
    proof = rpc(url, "eth_getProof", [address, slots, block["number"]])
    code = bytes.fromhex(rpc(url, "eth_getCode", [address, block["number"]])[2:])
    code_hash = "0x" + keccak(code).hex()
    if code_hash != expected_hash or proof["codeHash"].lower() != expected_hash:
        raise ValueError(f"deployed {contract} runtime differs from frozen code hash")
    if proof["address"].lower() != address.lower():
        raise ValueError("proof names a different account")
    if {int(p["key"], 16) for p in proof["storageProof"]} != {int(x, 16) for x in slots}:
        raise ValueError("RPC omitted or changed a requested slot")
    return {
        "warning": "RPC-reported finality is untrusted; proof consistency fixture only",
        "observed_utc": datetime.now(timezone.utc).isoformat(),
        "source_rpc": url,
        "contract": contract,
        "chain_id": chain,
        "block_number": block["number"],
        "block_hash": block["hash"],
        "state_root": block["stateRoot"],
        "address": address,
        "runtime_code_hash": expected_hash,
        "runtime_code_sha256": hashlib.sha256(code).hexdigest(),
        "requested_slots": slots,
        "proof": proof,
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--rpc", default="https://ethereum-sepolia-rpc.publicnode.com")
    parser.add_argument("--contract", choices=["app-registry", "tee-bridge"],
                        default="app-registry")
    parser.add_argument("--block-tag", default="finalized",
                        help="finalized or a fixed hex block number")
    parser.add_argument("--out", type=Path, required=True)
    args = parser.parse_args()
    data = capture(args.rpc, args.contract, args.block_tag)
    args.out.write_text(json.dumps(data, indent=2, sort_keys=True) + "\n")
    print(f"saved {args.out} at block {data['block_number']} ({data['block_hash']})")


if __name__ == "__main__":
    main()
