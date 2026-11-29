"""Finalized DemoV1 Join replay for a previously claimed member.

The historical chain view supplies the same selected-block transaction, code,
and state checks used by Claim. Join refreshes admission; it does not mint a
second receipt or transfer another token.
"""

from eth_abi import decode as abi_decode, encode as abi_encode
from eth_utils import keccak

from common.run_evidence import REQUEST_TYPE


def replay_join(view, entry: dict, *, member: bytes, category: bytes,
                owner: bytes, session_key_hash: bytes) -> dict:
    if (not isinstance(entry, dict) or not isinstance(entry.get("chain_evidence"), dict)
            or any(not isinstance(x, bytes) or len(x) != n for x, n in
                   ((member, 32), (category, 32), (owner, 20), (session_key_hash, 32)))
            or not any(session_key_hash)):
        raise ValueError("Join selection or identity invalid")
    tx, _receipt, block, block_hash, logs = view._historical_transaction(
        entry["chain_evidence"], "recovery Join")
    if keccak(view._code(view.address, block_hash)) != view.runtime:
        raise ValueError("Join application runtime differs")
    request, proof, member_signature, group_signature, app_signature, context = \
        view._execute(tx, block, "recovery Join")
    (action, got_category, got_owner, _signer, got_key_hash, _nonce, _until,
     scope, epoch, key_x, key_y, envelope, app_x, app_y) = request
    if (action != 0 or got_category != category or got_owner.lower() != "0x" + owner.hex()
            or got_key_hash != session_key_hash or scope != bytes(32) or epoch != 1
            or key_x or key_y or envelope != bytes(32) or app_x or app_y
            or group_signature or app_signature):
        raise ValueError("recovery execute is not exact Join for selected member/key")
    topic_owner = owner.rjust(32, b"\x00")
    checked = keccak(text="Checked(bytes32,bytes32,address,bytes32,bytes32)")
    expected = {"checked": (
        view.address.lower(), [checked, member, category, topic_owner],
        abi_encode(["bytes32", "bytes32"], [context, session_key_hash]))}
    view._required_logs(logs, expected, "recovery Join")
    # execute(Join) emits exactly one application log. A Claim log or another
    # application event here would contradict the selected action.
    app_logs = [log for log in logs if log[0] == view.address.lower()]
    if len(app_logs) != 1:
        raise ValueError("recovery Join has unexpected application logs")
    member_owner, member_category, _last_checked, revoked = abi_decode(
        ["address", "bytes32", "uint64", "bool"],
        view._call("members(bytes32)", member, block_hash))
    selected_hash = abi_decode(["bytes32"],
                               view._call("memberSessionKeyHash(bytes32)", member, block_hash))[0]
    claimed = abi_decode(["bool"], view._call("claimed(bytes32)", member, block_hash))[0]
    if (member_owner.lower() != "0x" + owner.hex() or member_category != category
            or revoked or selected_hash != session_key_hash or not claimed):
        raise ValueError("Join did not preserve claimed owner/member and select new key")
    return {"request_abi": abi_encode([REQUEST_TYPE], [request]), "proof": proof,
            "member_signature": member_signature, "context": context,
            "block_hash": block_hash, "block_timestamp": block["timestamp"],
            "block_number": block["number"]}
