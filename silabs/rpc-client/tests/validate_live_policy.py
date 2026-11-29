#!/usr/bin/env python3
"""Reject a signed live chip image whose pins differ from the selected run.

This is a build-time check. It does not decide whether the contract's policy is
complete or whether the image has passed hardware tests.
"""
import argparse
import json
from pathlib import Path
import re

from eth_abi import encode
from eth_utils import keccak

ROOT = Path(__file__).resolve().parents[3]
DEFAULT_POLICY = ROOT / "silabs/rpc-client/fw/policy.h"
DEFAULT_MANIFEST = ROOT / "config/experiment.json"
# EXACT-PARCEL-RECEIPT-DISPATCH: the manifest stays on V1 until migration, so the
# V2 policy and category are derived here from the dispatch's policy label.
SILABS_POLICY_LABEL = "NO_OEM_SILABS_SE_MEASURED_V2"


def definition(source: str, name: str) -> str:
    match = re.search(rf'^#define\s+{re.escape(name)}\s+(\S+)\s*$', source, re.M)
    if not match:
        raise ValueError(f"missing {name}")
    return match.group(1).strip('"')


def validate(policy: Path, manifest: Path) -> None:
    source = policy.read_text()
    config = json.loads(manifest.read_text())
    chain = int(definition(source, "RPC_CHAIN_ID").removesuffix("u"))
    if chain != config["chain_id"]:
        raise ValueError(f"RPC_CHAIN_ID {chain} != manifest {config['chain_id']}")
    app, cats = config["contracts"]["application"], config["planned_categories"]
    family = bytes.fromhex(cats["silabs"]["family"].removeprefix("0x"))
    policy_id = keccak(text=SILABS_POLICY_LABEL)
    category = keccak(encode(["uint256", "bytes32", "bytes32"], [1, family, policy_id]))
    for name, expected in (("RPC_APPLICATION", app["address"]),
                           ("RPC_APPLICATION_RUNTIME", app["runtime_keccak"]),
                           ("RPC_RUN_ID", config["run_id"]),
                           ("RPC_SILABS_CATEGORY", category.hex()),
                           ("RPC_SILABS_FAMILY", cats["silabs"]["family"]),
                           ("RPC_SILABS_POLICY", policy_id.hex()),
                           ("RPC_PIXEL_FAMILY", cats["pixel"]["family"]),
                           ("RPC_DSTACK_FAMILY", cats["dstack"]["family"])):
        if definition(source, name).lower() != expected.removeprefix("0x").lower():
            raise ValueError(f"{name} does not match the manifest")
    if "TEST FIXTURE BUILD" in source:
        raise ValueError("fixture policy cannot be signed as the live image")


def main() -> None:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--policy", type=Path, default=DEFAULT_POLICY)
    ap.add_argument("--manifest", type=Path, default=DEFAULT_MANIFEST)
    args = ap.parse_args()
    try:
        validate(args.policy, args.manifest)
    except (ValueError, KeyError, OSError, json.JSONDecodeError) as exc:
        ap.exit(1, f"live policy not ready: {exc}\n")
    print("live policy pins match the run manifest")


if __name__ == "__main__":
    main()
