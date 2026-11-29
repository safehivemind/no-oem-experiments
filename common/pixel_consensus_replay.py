"""Offline Pixel proof replay for selected, untrusted relay bytes.

The tape proves what a host returned. The selected checkpoint is a separate
trust input; a signed run transcript binds the reviewed block, not the phone's
internal invocation of its light client.
"""

from __future__ import annotations

import base64
import hashlib
import json
from pathlib import Path, PurePosixPath
import subprocess
import tempfile
from typing import Callable

from eth_utils import keccak

from common.protocol import ACTION_PEER, ACTION_TRANSFER, decode_transcript


MAX_INDEX = 256 * 1024
MAX_TAPE = 128_000_000
MAX_ROWS = 512
MAX_PROOF = 4 * 1024 * 1024
MAX_CONSENSUS = 2 * 1024 * 1024


class MissingPixelCapture(Exception):
    """A selected source or offline Rust dependency is unavailable."""


def _unique(raw: bytes):
    def pairs(items):
        out = {}
        for key, value in items:
            if key in out:
                raise ValueError("duplicate JSON key")
            out[key] = value
        return out
    return json.loads(raw, object_pairs_hook=pairs)


def _hex(value, size: int, label: str) -> bytes:
    if not isinstance(value, str) or len(value) != 2 + 2 * size or not value.startswith("0x"):
        raise ValueError(label + " must be exact hex")
    try:
        return bytes.fromhex(value[2:])
    except ValueError as exc:
        raise ValueError(label + " invalid hex") from exc


def _file(root: Path, selected: dict, limit: int) -> bytes:
    if not isinstance(selected, dict) or set(selected) != {"path", "sha256"}:
        raise ValueError("selected file reference differs")
    name, digest = selected["path"], selected["sha256"]
    if not isinstance(name, str) or not isinstance(digest, str) or len(digest) != 64:
        raise ValueError("selected path or SHA-256 invalid")
    path = _safe_path(root, name)
    try:
        with path.open("rb") as source:
            raw = source.read(limit + 1)
    except FileNotFoundError as exc:
        raise MissingPixelCapture("selected Pixel capture absent: " + name) from exc
    if len(raw) > limit or hashlib.sha256(raw).hexdigest() != digest.lower():
        raise ValueError("selected Pixel capture size or SHA-256 differs: " + name)
    return raw


def _safe_path(root: Path, name: str) -> Path:
    if not isinstance(name, str):
        raise ValueError("unsafe selected path")
    posix = PurePosixPath(name)
    if posix.is_absolute() or ".." in posix.parts or str(posix) != name or not posix.parts:
        raise ValueError("unsafe selected path")
    path = root.joinpath(*posix.parts)
    if any(root.joinpath(*posix.parts[:i]).is_symlink() for i in range(1, len(posix.parts) + 1)):
        raise ValueError("selected path is symlink")
    return path


def _slot(base: int, offset: int = 0) -> str:
    return "0x" + ((base + offset) % (1 << 256)).to_bytes(32, "big").hex()


def _mapping(key: bytes, top: int) -> int:
    return int.from_bytes(keccak(key + top.to_bytes(32, "big")), "big")


def _member_slots(category: bytes, member: bytes) -> list[str]:
    c, m = _mapping(category, 2), _mapping(member, 3)
    return [_slot(1), *(_slot(c, i) for i in range(5)),
            *(_slot(m, i) for i in range(3)), _slot(_mapping(member, 11))]


def _scope_slots(scope: bytes) -> list[str]:
    c, a = _mapping(scope, 6), _mapping(scope, 7)
    return [*(_slot(c, i) for i in range(4)), *(_slot(a, i) for i in range(4))]


def _request_slots(row: dict, block_hash: str, address: str, slots: list[str]) -> dict:
    if (row.get("kind") != "execution" or row.get("method") != "POST"
            or row.get("request_target") != "/"):
        raise ValueError("selected proof row is not execution POST")
    raw = base64.b64decode(row["request_body_b64"], validate=True)
    request = _unique(raw)
    if (not isinstance(request, dict) or set(request) != {"jsonrpc", "id", "method", "params"}
            or request.get("jsonrpc") != "2.0" or request.get("method") != "eth_getProof"):
        raise ValueError("selected proof request differs")
    params = request.get("params")
    if (not isinstance(params, list) or len(params) != 3
            or not isinstance(params[0], str) or params[0].lower() != address.lower()
            or not isinstance(params[1], list) or not all(isinstance(s, str) for s in params[1])
            or len(params[1]) != len(slots)
            or len(set(s.lower() for s in params[1])) != len(slots)
            or set(s.lower() for s in params[1]) != set(s.lower() for s in slots)
            or params[2] not in ({"blockHash": block_hash, "requireCanonical": True},
                                 {"blockHash": block_hash})):
        raise ValueError("proof request address, slots or target block differs")
    return request


def _reply(row: dict, limit: int):
    if row.get("application_status") != "success" or row.get("response_status") != 200:
        raise ValueError("selected public proof response failed")
    raw = base64.b64decode(row["response_body_b64"], validate=True)
    if len(raw) > limit:
        raise ValueError("selected public response oversized")
    return _unique(raw)


def _tape(raw: bytes, operation: dict) -> list[dict]:
    rows = raw.splitlines()
    if not 2 <= len(rows) <= MAX_ROWS + 1:
        raise ValueError("relay tape row count invalid")
    header = _unique(rows[0])
    if (not isinstance(header, dict) or header.get("schema") != "pixel-untrusted-relay-capture-v1"
            or header.get("session") != operation.get("session")
            or header.get("operation") != operation.get("operation")
            or header.get("courier_call_index") != operation.get("courier_call_index")):
        raise ValueError("relay tape header/operation differs")
    out = []
    sequences = set()
    for line in rows[1:]:
        row = _unique(line)
        if (not isinstance(row, dict) or row.get("schema") != "pixel-untrusted-relay-call-v1"
                or row.get("session") != header["session"]
                or row.get("operation") != header["operation"]
                or row.get("courier_call_index") != header["courier_call_index"]
                or type(row.get("sequence")) is not int
                or not 1 <= row["sequence"] <= MAX_ROWS
                or row["sequence"] in sequences):
            raise ValueError("relay tape sequence/identity differs")
        sequences.add(row["sequence"])
        out.append(row)
    if sequences != set(range(1, len(out) + 1)):
        raise ValueError("relay tape sequence is not contiguous")
    return sorted(out, key=lambda row: row["sequence"])


def _one(rows: list[dict], kind: str, method: str, target: str) -> dict:
    matches = [row for row in rows if row.get("kind") == kind and row.get("method") == method
               and row.get("request_target") == target]
    if len(matches) != 1:
        raise ValueError("missing or ambiguous captured request: " + target)
    return matches[0]


def _consensus(rows: list[dict], checkpoint: str) -> dict:
    bootstrap = _reply(_one(rows, "beacon", "GET",
                            "/eth/v1/beacon/light_client/bootstrap/" + checkpoint), MAX_CONSENSUS)
    finality = _reply(_one(rows, "beacon", "GET",
                           "/eth/v1/beacon/light_client/finality_update"), MAX_CONSENSUS)
    updates = []
    for row in rows:
        if row.get("kind") == "beacon" and str(row.get("request_target", "")).startswith(
                "/eth/v1/beacon/light_client/updates?"):
            result = _reply(row, MAX_CONSENSUS)
            if not isinstance(result, list):
                raise ValueError("captured updates response is not array")
            updates.extend(result)
    if len(updates) > 16:
        raise ValueError("too many captured consensus updates")
    return {"bootstrap": bootstrap, "updates": updates, "finality": finality}


def _proof(rows: list[dict], block_hash: str, address: str, slots: list[str]) -> dict:
    matches = []
    for row in rows:
        if row.get("kind") != "execution":
            continue
        try:
            request = _request_slots(row, block_hash, address, slots)
        except ValueError:
            continue
        matches.append((row, request))
    if len(matches) != 1:
        raise ValueError("missing or ambiguous captured EIP-1186 proof")
    row, request = matches[0]
    reply = _reply(row, MAX_PROOF)
    if (not isinstance(reply, dict) or reply.get("jsonrpc") != "2.0"
            or reply.get("id") != request["id"] or not isinstance(reply.get("result"), dict)
            or set(reply) != {"jsonrpc", "id", "result"}):
        raise ValueError("captured EIP-1186 reply differs")
    return reply["result"]


def _run_rust(name: str, capture: dict, args: list[str], runner: Callable | None = None) -> None:
    crate = Path(__file__).resolve().parents[1] / "pixel/light-client/proof-gate/Cargo.toml"
    with tempfile.TemporaryDirectory(prefix="pixel-proof-replay-") as directory:
        path = Path(directory) / "capture.json"
        path.write_text(json.dumps(capture, separators=(",", ":")))
        command = ["cargo", "run", "--offline", "--locked", "--quiet", "--manifest-path",
                   str(crate), "--example", name, "--", str(path), *args]
        if name == "replay_capture":
            pins = Path(directory) / "pins.json"
            pins.write_text(json.dumps(_unique(args[0].encode()), separators=(",", ":")))
            command = command[:command.index("--") + 1] + ["--capture", str(path), "--pins", str(pins)]
        try:
            result = (runner or subprocess.run)(command, capture_output=True, text=True, timeout=600)
        except FileNotFoundError as exc:
            raise MissingPixelCapture("offline Cargo executable unavailable") from exc
        except subprocess.TimeoutExpired as exc:
            raise MissingPixelCapture("offline Rust proof replay timed out") from exc
        if result.returncode:
            message = (result.stderr or result.stdout or "offline proof replay failed")[:400]
            if "failed to download" in message or "no matching package" in message:
                raise MissingPixelCapture("locked offline Cargo dependency unavailable")
            raise ValueError(name + " rejected selected capture: " + message)


def verify_pixel_consensus(root: Path, manifest: dict, run: dict, *, runner=None) -> str:
    """Replay selected Pixel-relevant operations; return bounded scope detail.

    No selector raises MissingPixelCapture. A selected malformed tape raises
    ValueError. Successful replay remains host-associated supplied evidence.
    """
    selector = manifest.get("pixel_consensus_replay")
    if selector is None:
        raise MissingPixelCapture("no SHA-256-selected Pixel consensus index")
    index = _unique(_file(root, selector, MAX_INDEX))
    if (not isinstance(index, dict) or set(index) != {"schema", "operations"}
            or index["schema"] != "no-oem-pixel-consensus-replay-v1"
            or not isinstance(index["operations"], list)):
        raise ValueError("Pixel consensus index schema differs")
    peers = run.get("peer_decisions")
    scopes = run.get("scope_actions")
    if not isinstance(peers, list) or not isinstance(scopes, list):
        raise MissingPixelCapture("selected run has no Pixel peer/scope actions")
    required = {("peer", i) for i, p in enumerate(peers)
                if p.get("sender") == "pixel" or p.get("recipient") == "pixel"}
    for i, item in enumerate(scopes):
        transfer = item.get("transfer_evidence")
        if not isinstance(transfer, dict):
            continue
        if transfer.get("sender") == "pixel" or transfer.get("recipient") == "pixel":
            required.add(("transfer", i))
        if transfer.get("sender") == "pixel":
            required.update({("release_policy", i), ("release_scope", i)})
        if transfer.get("recipient") == "pixel":
            required.update({("import_scope", i), ("import_policy", i)})
    if not required:
        raise MissingPixelCapture("selected run has no Pixel operations")
    found = set()
    used_tape_rows = set()
    for operation in index["operations"]:
        if not isinstance(operation, dict) or set(operation) != {"kind", "run_index", "session",
                "operation", "courier_call_index", "tape", "checkpoint_selection",
                "target_state_root", "target_block_number", "target_block_hash", "sequences"}:
            raise ValueError("Pixel operation selection fields differ")
        if (type(operation["run_index"]) is not int or type(operation["courier_call_index"]) is not int
                or operation["run_index"] < 0 or not 0 <= operation["courier_call_index"] <= 1_000_000
                or not isinstance(operation["session"], str)
                or not isinstance(operation["operation"], str)):
            raise ValueError("Pixel operation index/host association invalid")
        selected_sequences = operation["sequences"]
        if (not isinstance(selected_sequences, list) or not selected_sequences
                or len(selected_sequences) > MAX_ROWS
                or any(type(number) is not int or not 1 <= number <= MAX_ROWS
                       for number in selected_sequences)
                or len(set(selected_sequences)) != len(selected_sequences)):
            raise ValueError("Pixel query row sequence selection invalid")
        tape_ref = operation["tape"]
        if not isinstance(tape_ref, dict) or set(tape_ref) != {"path", "sha256"}:
            raise ValueError("Pixel tape selection differs")
        row_ids = {(tape_ref["path"], tape_ref["sha256"], number)
                   for number in selected_sequences}
        if row_ids & used_tape_rows:
            raise ValueError("Pixel query reuses captured row in another selected operation")
        used_tape_rows.update(row_ids)
        key = (operation["kind"], operation["run_index"])
        if key not in required or key in found:
            raise ValueError("unexpected or duplicate Pixel operation selection")
        found.add(key)
        item = (peers if key[0] == "peer" else scopes)[key[1]]
        signed = item if key[0] == "peer" else item.get("transfer_evidence")
        if key[0] != "peer" and (not isinstance(signed, dict)
                or signed.get("sender") not in run["participants"]
                or signed.get("recipient") not in run["participants"]
                or signed.get("recipient") != item.get("participant")):
            raise ValueError("Pixel transfer direction differs from run receipt")
        if key[0] == "peer" and (item.get("sender") not in run["participants"]
                                 or item.get("recipient") not in run["participants"]):
            raise ValueError("Pixel peer direction differs from run")
        transcript = decode_transcript(_hex(signed.get("transcript"), 520, "Pixel transcript"))
        sender, recipient = signed["sender"], signed["recipient"]
        participant = run["participants"]
        if (transcript.chain_id != 11155111
                or transcript.application != _hex(run.get("application"), 20, "run application")
                or transcript.run_id != _hex(run.get("run_id"), 32, "run ID")
                or transcript.sender_member != _hex(participant[sender]["member_id"], 32, "sender member")
                or transcript.sender_category != _hex(participant[sender]["category_id"], 32, "sender category")
                or transcript.recipient_member != _hex(participant[recipient]["member_id"], 32, "recipient member")
                or transcript.recipient_category != _hex(participant[recipient]["category_id"], 32, "recipient category")
                or transcript.action != (ACTION_PEER if key[0] == "peer" else ACTION_TRANSFER)
                or (key[0] != "peer" and transcript.scope != _hex(item.get("scope"), 32, "transfer scope"))):
            raise ValueError("Pixel transcript differs from selected run identity/action")
        if key[0] in ("peer", "transfer"):
            block_number, block_hash = transcript.policy_block_number, transcript.policy_block_hash
        else:
            # Release/import queries are fresh host observations. The current
            # public protocol has no phone-signed block for these calls.
            block_number = operation["target_block_number"]
            block_hash = _hex(operation["target_block_hash"], 32, "fresh lookup block hash")
            if (type(block_number) is not int or block_number <= 0 or not any(block_hash)
                    or item.get("action") != "receipt"
                    or signed.get("recipient") != item.get("participant")
                    or block_number < transcript.policy_block_number):
                raise ValueError("fresh Pixel release/import target or receipt association differs")
        if (type(operation["target_block_number"]) is not int
                or operation["target_block_number"] != block_number
                or _hex(operation["target_block_hash"], 32, "target block hash") != block_hash):
            raise ValueError("Pixel operation target differs from selected run/call")
        selection = _unique(_file(root, operation["checkpoint_selection"], 16 * 1024))
        if (not isinstance(selection, dict) or set(selection) !=
                {"schema", "checkpoint_root", "observed_unix", "provenance"}
                or selection["schema"] != "no-oem-pixel-checkpoint-selection-v1"
                or type(selection["observed_unix"]) is not int
                or not isinstance(selection["provenance"], str)
                or not selection["provenance"].strip()):
            raise ValueError("independent Pixel checkpoint selection differs")
        checkpoint = "0x" + _hex(selection["checkpoint_root"], 32, "checkpoint").hex()
        state_root = "0x" + _hex(operation["target_state_root"], 32, "state root").hex()
        tape = _tape(_file(root, operation["tape"], MAX_TAPE), operation)
        wanted = set(selected_sequences)
        tape = [row for row in tape if row["sequence"] in wanted]
        if len(tape) != len(wanted):
            raise ValueError("selected Pixel query rows absent from tape")
        captured = _consensus(tape, checkpoint)
        _run_rust("replay_consensus", captured,
                  [checkpoint, str(selection["observed_unix"]), str(block_number),
                   operation["target_block_hash"], state_root], runner)
        # The policy-mode proof pins must be derived from the selected run and
        # independently selected deployment/admission profile, never the tape.
        _policy_proofs(root, tape, state_root, operation["target_block_hash"],
                       manifest, run, item, key[0], runner)
    if found != required:
        raise MissingPixelCapture("Pixel operation tapes missing: " + str(sorted(required - found)))
    return (f"Offline Helios finality and EIP-1186 policy replay passed for {len(found)} "
            "Pixel-linked signed-policy and fresh lookup operations; fresh release/import block association "
            "is host-observed only, and checkpoint/time provenance remains an assumption")


def _policy_proofs(root, rows, state_root, block_hash, manifest, run, item, kind, runner):
    app_record = manifest.get("contracts", {}).get("application", {})
    app = app_record.get("address")
    app_code = app_record.get("runtime_keccak")
    _hex(app, 20, "application")
    _hex(app_code, 32, "application runtime")
    if app.lower() != run.get("application", "").lower():
        raise ValueError("Pixel proof application differs from run")
    signed = item if kind == "peer" else item["transfer_evidence"]
    roles = ([signed["sender"], signed["recipient"]]
             if kind in ("peer", "transfer", "release_policy", "import_policy") else [])
    participants = run["participants"]
    profiles = manifest.get("measured_peer_evidence", {})
    for role in roles:
        member = _hex(participants[role]["member_id"], 32, "member")
        category = _hex(participants[role]["category_id"], 32, "category")
        peer = next((p for p in run["peer_decisions"] if p.get("sender") == role), None)
        if peer is None:
            raise MissingPixelCapture("member has no signed peer key")
        # All role peer keys must agree, including recipient acceptance keys.
        key = _hex(peer["peer_key"], 65 if role != "dstack" else 33, "peer key")
        for p in run["peer_decisions"]:
            if p.get("sender") == role and _hex(p["peer_key"], len(key), "peer key") != key:
                raise ValueError("member used multiple sender peer keys")
            if p.get("recipient") == role and _hex(p["acceptance_key"], len(key), "acceptance key") != key:
                raise ValueError("member acceptance key differs")
        profile = profiles.get(role)
        if not isinstance(profile, dict):
            raise MissingPixelCapture("selected member admission pins absent: " + role)
        # Owner is drawn from a SHA-selected measured profile, not proof RPC.
        pins_ref = {"path": profile.get("pins"), "sha256": profile.get("pins_sha256")}
        pin_record = _unique(_file(root, pins_ref, 1024 * 1024))
        if (not isinstance(pin_record, dict)
                or pin_record.get("schema") != "no-oem-measured-peer-pins-v1"
                or pin_record.get("role") != role
                or not isinstance(pin_record.get("pins"), dict)
                or pin_record["pins"].get("member_id", "").lower() != participants[role]["member_id"].lower()
                or pin_record["pins"].get("category", "").lower() != participants[role]["category_id"].lower()
                or pin_record["pins"].get("application", "").lower() != app.lower()):
            raise ValueError("selected member admission pins differ: " + role)
        owner = pin_record.get("pins", {}).get("owner")
        _hex(owner, 20, "member owner")
        cat = manifest.get("planned_categories", {}).get(role, {})
        adapter = manifest.get("contracts", {}).get(role + "_adapter", {})
        evidence = adapter.get("evidence")
        if not isinstance(evidence, list) or len(evidence) != 1:
            raise MissingPixelCapture("selected adapter deployment evidence absent: " + role)
        deployment_path = _safe_path(root, evidence[0])
        try:
            with deployment_path.open("rb") as source:
                deployment_raw = source.read(1024 * 1024 + 1)
        except FileNotFoundError as exc:
            raise MissingPixelCapture("selected adapter deployment absent: " + role) from exc
        if len(deployment_raw) > 1024 * 1024:
            raise ValueError("selected adapter deployment oversized")
        deployment = _unique(deployment_raw)
        if (deployment.get("address", "").lower() != adapter.get("address", "").lower()
                or deployment.get("runtime_keccak", "").lower() != adapter.get("runtime_keccak", "").lower()
                or deployment.get("category", "").lower() != participants[role]["category_id"].lower()
                or deployment.get("family", "").lower() != cat.get("family", "").lower()
                or deployment.get("policy", "").lower() != cat.get("policy", "").lower()):
            raise ValueError("selected adapter/category deployment differs: " + role)
        eligible = deployment.get("overall_eligible")
        if not isinstance(eligible, bool):
            raise MissingPixelCapture("selected category overall policy absent: " + role)
        for label, value, size in (("adapter", adapter.get("address"), 20),
                                   ("adapter runtime", adapter.get("runtime_keccak"), 32),
                                   ("family", cat.get("family"), 32),
                                   ("policy", cat.get("policy"), 32)):
            _hex(value, size, label)
        proof = _proof(rows, block_hash, app, _member_slots(category, member))
        adapter_proof = _proof(rows, block_hash, adapter["address"], [])
        selected = {"mode": "member_policy", "state_root": state_root, "address": app,
                    "runtime_code_hash": app_code, "category_id": participants[role]["category_id"],
                    "adapter": adapter["address"], "adapter_code_hash": adapter["runtime_keccak"],
                    "family": cat["family"], "policy": cat["policy"],
                    "overall_eligible": eligible, "member_id": participants[role]["member_id"],
                    "owner": owner, "session_key_hash": "0x" + keccak(key).hex()}
        _run_rust("replay_capture", {"proof": proof, "adapter_proof": adapter_proof},
                  [json.dumps(selected)], runner)
    if kind in ("release_scope", "import_scope"):
        scope = _hex(item["scope"], 32, "scope")
        custody = _hex(item["custody_public_key"], 65, "custody public key")
        application = _hex(item["application_public_key"], 65, "application public key")
        proof = _proof(rows, block_hash, app, _scope_slots(scope))
        selected = {"mode": "scope_keys", "state_root": state_root, "address": app,
                    "runtime_code_hash": app_code, "scope": item["scope"],
                    "custody_x": "0x" + custody[1:33].hex(), "custody_y": "0x" + custody[33:].hex(),
                    "application_x": "0x" + application[1:33].hex(),
                    "application_y": "0x" + application[33:].hex()}
        _run_rust("replay_capture", {"proof": proof}, [json.dumps(selected)], runner)
