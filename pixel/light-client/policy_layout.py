#!/usr/bin/env python3
"""AppRegistry storage keys/decoding for the finalized-proof adapter.

The values supplied here must first be verified by Helios against a finalized
state root. This module only selects and decodes slots; it is not a proof checker.
Solidity storage layout was checked with `forge inspect AppRegistry storageLayout`.
"""
from eth_utils import keccak

CHAIN_ID = 11155111
APP_REGISTRY = "0xe16d3ae695D23E4B06C76B075a70dF6d0aAa2F39"
RUNTIME_KECCAK = "17f28457a93369f335138ffbf1e3ef4bccc06dfcb768c264522fd31666450e30"


def slots(app_hash: bytes) -> dict[str, int]:
    if len(app_hash) != 32:
        raise ValueError("app hash must be 32 bytes")
    # Solidity mapping(bytes32 => bool) at slot 0.
    allowed_slot = int.from_bytes(keccak(app_hash + bytes(32)), "big")
    return {"allowed_app_hash": allowed_slot, "module_id": 1, "epoch_owner": 2}


def decode(allowed: bytes, module: bytes, packed: bytes) -> dict:
    if any(len(x) != 32 for x in (allowed, module, packed)):
        raise ValueError("each storage value must be exactly 32 bytes")
    if int.from_bytes(allowed, "big") not in (0, 1):
        raise ValueError("non-boolean allowlist value")
    return {
        "allowed": allowed[-1] == 1,
        "module_id": module.hex(),
        # uint64 epoch sits at offset 0 (least-significant 8 bytes) in slot 2.
        "epoch": int.from_bytes(packed[-8:], "big"),
    }
