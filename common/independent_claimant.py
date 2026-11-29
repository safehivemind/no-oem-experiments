"""A distinct wallet's recorded DemoV1 Claim under replayed admission.

This proves address separation from the selected governance/deployer account
within a trusted historical RPC view. It cannot prove separate human control.
"""
from __future__ import annotations

import re

from eth_abi import decode as abi_decode

from common.run_evidence import REQUEST_TYPE, ROLES


SCHEMA = "no-oem-independent-claimant-v1"
_ADDRESS = re.compile(r"0x[0-9a-fA-F]{40}\Z")
_HASH = re.compile(r"0x[0-9a-fA-F]{64}\Z")


def _hex(value, pattern, label):
    if not isinstance(value, str) or not pattern.fullmatch(value):
        raise ValueError(label + " invalid")
    return value.lower()


def check_independent_claimant(selected: dict, run: dict, measured_view,
                               *, deployment_admin: str) -> dict:
    """Replay one exact Claim and raw admission against the caller's chain view.

    ``measured_view.claim`` must replay the selected tx/receipt, exact execute
    calldata, Claim/NFT/token logs, historical NFT owner and selected raw
    platform admission. ``application_owner`` reads the same claim-block hash.
    """
    if not isinstance(selected, dict) or set(selected) != {
            "schema", "role", "member_id", "transaction_hash", "wallet", "governance_admin"} \
            or selected.get("schema") != SCHEMA:
        raise ValueError("independent claimant selector schema differs")
    role = selected["role"]
    if role not in ROLES:
        raise ValueError("independent claimant role invalid")
    member = _hex(selected["member_id"], _HASH, "selected claimant member")
    tx_hash = _hex(selected["transaction_hash"], _HASH, "selected claimant transaction")
    wallet = _hex(selected["wallet"], _ADDRESS, "selected claimant wallet")
    admin = _hex(selected["governance_admin"], _ADDRESS, "selected governance admin")
    if wallet == "0x" + "00" * 20 or wallet == admin:
        raise ValueError("claimant wallet is zero or governance admin")
    if admin != _hex(deployment_admin, _ADDRESS, "deployment admin"):
        raise ValueError("selected governance admin differs from deployment record")
    if not isinstance(run, dict) or not isinstance(run.get("participants"), dict) or \
            not isinstance(run.get("claims"), dict):
        raise ValueError("selected run lacks participant claims")
    participant = run["participants"].get(role)
    claim = run["claims"].get(role)
    if not isinstance(participant, dict) or not isinstance(claim, dict) or \
            not isinstance(claim.get("chain_evidence"), dict):
        raise ValueError("selected run claimant record absent")
    if _hex(participant.get("member_id"), _HASH, "run claimant member") != member or \
            _hex(claim["chain_evidence"].get("transaction_hash"), _HASH,
                 "run claimant transaction") != tx_hash:
        raise ValueError("independent claimant selector differs from run")
    if claim["chain_evidence"].get("test_only") is True:
        raise ValueError("test-only Claim cannot satisfy independent claimant")
    executed = measured_view.claim(role, claim, bytes.fromhex(member[2:]))
    if role not in measured_view.admission_results or not isinstance(executed, dict):
        raise ValueError("measured platform admission did not qualify Claim")
    request = abi_decode([REQUEST_TYPE], executed["request_abi"])[0]
    if request[0] != 1 or request[2].lower() != wallet:
        raise ValueError("Claim action/recipient differs from selected wallet")
    if measured_view.application_owner(executed["block_hash"]) != admin:
        raise ValueError("historical application governance owner differs")
    return {"role": role, "member_id": member, "transaction_hash": tx_hash,
            "wallet": wallet, "governance_admin": admin,
            "block_hash": "0x" + executed["block_hash"].hex(),
            "claim": "recorded action-1 Claim under replayed measured admission; "
                     "wallet address differs from governance/deployer address, "
                     "human/controller independence unproven"}
