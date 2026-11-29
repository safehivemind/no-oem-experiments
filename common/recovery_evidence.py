"""Reviewer replay of overall-scope recovery after a Pixel process restart.

The selected record is an index of public evidence, never an authority. Chain
reads, raw Pixel admission, and the measured baseline are replayed separately.
Courier refusals are exact host observations under the measured-source
assumption; they cannot independently prove what ran inside the phone.

The SHA-selected record has schema ``no-oem-overall-recovery-v1`` and exactly
``baseline`` (path/SHA of the original run), ``baseline_prepare`` (indexed
SHA-selected raw courier call issuing the old Pixel session), ``pixel`` (stable member/owner and
new process public point), ``join`` (finalized transaction reference and raw
proof path/SHA), ``transfer`` (the existing action-3 scope-action/transfer
shape), and ``receive``, ``stale_parcel``, ``stale_challenge`` (path/SHA of
exact courier request/response JSON). The separate baseline and recovery
chain views and Pixel pins are reviewer inputs. Recovery retains the deployed
run ID because Pixel's measured source pins it; a separate SHA-selected
courier archive and new challenges distinguish the later session. A one-holder
category is never claimed recovered here.
"""

from __future__ import annotations

import hashlib
import json
from pathlib import Path

from eth_abi import decode as abi_decode, encode as abi_encode
from eth_utils import keccak

from common.join_evidence import replay_join
from common.measured_profile import MissingProfileEvidence
from common.pixel_admission import verify_pixel_admission_proof
from common.pixel_build_profile import check_pixel_build_profile
from common.pixel_cache_history import replay_pixel_cache
from common.protocol import ACTION_TRANSFER, OVERALL_SCOPE, decode_transcript
from common.run_evidence import (Check, HistoricalReadUnavailable, MissingMeasuredEvidence,
                                 REQUEST_TYPE, _hex, verify_run)


SCHEMA = "no-oem-overall-recovery-v1"
MAX_RECORD = 256 * 1024
MAX_BASELINE = 2 * 1024 * 1024
MAX_COURIER = 8 * 1024 * 1024
MAX_PROOF = 32768


class MissingRecoveryEvidence(Exception):
    """A required selected byte source or authenticated reviewer view is absent."""


def _selected(root: Path, ref: object, limit: int, label: str) -> bytes:
    if not isinstance(ref, dict) or set(ref) != {"path", "sha256"}:
        raise ValueError(label + " SHA-256 selector invalid")
    path, digest = ref["path"], ref["sha256"]
    if (not isinstance(path, str) or not path or len(path) > 240
            or not isinstance(digest, str) or len(digest) != 64
            or any(c not in "0123456789abcdef" for c in digest)):
        raise ValueError(label + " SHA-256 selector invalid")
    base = root.resolve()
    candidate = base / path
    file = candidate.resolve()
    if not file.is_relative_to(base) or candidate.is_symlink():
        raise ValueError(label + " escapes evidence root")
    if file.exists() and not file.is_file():
        raise ValueError(label + " selected path is not a file")
    try:
        with file.open("rb") as source:
            raw = source.read(limit + 1)
    except FileNotFoundError as exc:
        raise MissingRecoveryEvidence(label + " selected file absent") from exc
    if len(raw) > limit or hashlib.sha256(raw).hexdigest() != digest:
        raise ValueError(label + " byte bound or SHA-256 differs")
    return raw


def _json(raw: bytes, label: str) -> dict:
    def unique(pairs):
        result = {}
        for key, value in pairs:
            if key in result:
                raise ValueError(label + " duplicate JSON field")
            result[key] = value
        return result
    try:
        value = json.loads(raw, object_pairs_hook=unique)
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise ValueError(label + " JSON invalid") from exc
    if not isinstance(value, dict):
        raise ValueError(label + " must be object")
    return value


def _old_pixel_key(baseline: dict) -> bytes:
    keys = {_hex(item.get("peer_key"), 65, "baseline Pixel key")
            for item in baseline.get("peer_decisions", [])
            if isinstance(item, dict) and item.get("sender") == "pixel"}
    if len(keys) != 1:
        raise ValueError("baseline Pixel sender key is ambiguous")
    return keys.pop()


def _old_parcel(baseline: dict) -> tuple[dict, object]:
    actions = [item for item in baseline.get("scope_actions", [])
               if isinstance(item, dict) and item.get("participant") == "pixel"
               and item.get("action") == "receipt" and item.get("scope") == "0x" + "00" * 32]
    if len(actions) != 1 or not isinstance(actions[0].get("transfer_evidence"), dict):
        raise ValueError("baseline Pixel overall receipt is ambiguous")
    transfer = actions[0]["transfer_evidence"]
    transcript = decode_transcript(_hex(transfer.get("transcript"), 520, "old parcel transcript"))
    if transcript.action != ACTION_TRANSFER or transcript.scope != OVERALL_SCOPE:
        raise ValueError("baseline old parcel scope differs")
    return transfer, transcript


def _baseline_receipt_block(view, baseline: dict) -> int:
    action = next(item for item in baseline["scope_actions"]
                  if item.get("participant") == "pixel"
                  and item.get("action") == "receipt"
                  and item.get("scope") == "0x" + "00" * 32)
    _tx, receipt, _selected, _hash, _logs = view._historical_transaction(
        action["chain_evidence"], "baseline Pixel overall receipt")
    number = receipt.get("blockNumber")
    if type(number) is not int or number <= 0:
        raise ValueError("authenticated baseline receipt block absent")
    return number


def _baseline_session(root: Path, ref: object, old_transcript) -> str:
    row = _call_row(root, ref, "baseline Pixel prepare", old_transcript)
    response = row["response"]
    if (row["operation"] != "peer/prepare" or row.get("status") != "RETURNED"
            or _hex(response.get("challenge"), 32, "old Pixel challenge") !=
            old_transcript.recipient_challenge
            or _hex(response.get("ephemeral"), 65, "old Pixel ephemeral") !=
            old_transcript.recipient_ephemeral
            or _hex(response.get("member"), 32, "old Pixel member") !=
            old_transcript.recipient_member):
        raise ValueError("baseline prepare does not issue old parcel session")
    session_id = response.get("session_id")
    _hex(session_id, 32, "old Pixel session ID")
    return session_id


def _call_row(root: Path, ref: object, label: str, context_transcript) -> dict:
    if not isinstance(ref, dict) or set(ref) != {"path", "sha256", "index"}:
        raise ValueError(label + " courier row selector invalid")
    index = ref["index"]
    if type(index) is not int or not 0 <= index < 128:
        raise ValueError(label + " courier index invalid")
    source = _json(_selected(root, {key: ref[key] for key in ("path", "sha256")},
                             MAX_COURIER, label + " courier"), label + " courier")
    context = source.get("context")
    if (not isinstance(context, dict) or context.get("chain_id") != 11155111
            or context.get("application") != "0x" + context_transcript.application.hex()
            or context.get("run_id") != "0x" + context_transcript.run_id.hex()):
        raise ValueError(label + " courier context differs from selected session")
    rows = source.get("raw_calls")
    if source.get("schema") != 1 or not isinstance(rows, list) or not index < len(rows):
        raise ValueError(label + " courier raw_calls absent")
    row = rows[index]
    if (not isinstance(row, dict) or row.get("role") != "pixel"
            or not isinstance(row.get("request"), dict)
            or not isinstance(row.get("response"), dict)
            or not isinstance(row.get("operation"), str)
            or not isinstance(row.get("raw_io"), dict)
            or set(row["raw_io"]) != {"request_wire_hex", "response_wire_hex"}):
        raise ValueError(label + " exact Pixel courier call absent")
    request_raw = _hex(row["raw_io"]["request_wire_hex"], None, label + " request wire")
    response_raw = _hex(row["raw_io"]["response_wire_hex"], None, label + " response wire")
    if (not request_raw.endswith(b"\n") or not response_raw.endswith(b"\n")
            or len(request_raw) > 65536 or len(response_raw) > 65536):
        raise ValueError(label + " wire frame invalid")
    request = _json(request_raw[:-1], label + " request")
    response = _json(response_raw[:-1], label + " response")
    if (request.pop("op", None) != row["operation"] or request != row["request"]
            or response != row["response"]):
        raise ValueError(label + " raw wire differs from courier record")
    return row


def _observation(root: Path, ref: object, *, kind: str, old: dict,
                 old_session_id: str, recovery_transcript) -> None:
    row = _call_row(root, ref, kind, recovery_transcript)
    request, response = row["request"], row["response"]
    expected_error = ("SecurityException: accepted transfer required" if kind == "stale_parcel"
                      else "SecurityException: session handle differs from local challenge")
    if (row.get("status") != "REJECTED" or response.get("ok") is not False
            or response.get("error") != expected_error):
        raise ValueError(kind + " did not observe measured-code refusal")
    if kind == "stale_parcel":
        expected = {"transcript": old.get("transcript"),
                    "envelope": old.get("envelope"),
                    "parcel_signature": old.get("parcel_signature")}
        if (row["operation"] != "scope/receive"
                or any(request.get(key) != value for key, value in expected.items())):
            raise ValueError("stale parcel request differs from baseline bytes")
    else:
        if (row["operation"] != "peer/accept"
                or request.get("transcript") != old.get("transcript")
                or request.get("session_id") != old_session_id):
            raise ValueError("old challenge request invalid")


def _receive_observation(root: Path, ref: object, transfer: dict,
                         recovery_transcript) -> None:
    row = _call_row(root, ref, "recovery receive", recovery_transcript)
    request, response = row["request"], row["response"]
    expected = {"transcript": transfer.get("transcript"),
                "envelope": transfer.get("envelope"),
                "parcel_signature": transfer.get("parcel_signature")}
    if (row["operation"] != "scope/receive" or row.get("status") != "RETURNED"
            or any(request.get(key) != value for key, value in expected.items())
            or response.get("ok") is not True
            or response.get("stored_in_process") is not True
            or response.get("envelope_digest") != transfer.get("envelope_digest")):
        raise ValueError("recovery receive differs from exact new parcel/digest")


def _linked_transfer(baseline: dict, participant: dict, member: bytes,
                     old_transcript, incoming: dict, new_key_hex: str):
    t = decode_transcript(_hex(incoming.get("transcript"), 520, "recovery transcript"))
    survivors = [baseline["participants"][role] for role in ("dstack", "silabs")]
    if not any(t.sender_member == _hex(item.get("member_id"), 32, "survivor member")
               and t.sender_category == _hex(item.get("category_id"), 32, "survivor category")
               for item in survivors):
        raise ValueError("recovery donor is not a surviving baseline holder")
    if (t.action != ACTION_TRANSFER or t.scope != OVERALL_SCOPE
            or t.recipient_member != member or t.recipient_category !=
            _hex(participant.get("category_id"), 32, "Pixel category")
            or t.application != _hex(baseline.get("application"), 20, "application")
            or t.run_id != _hex(baseline.get("run_id"), 32, "deployed run")
            or t.recipient_challenge == old_transcript.recipient_challenge
            or incoming.get("acceptance_key") != new_key_hex):
        raise ValueError("recovery parcel does not bind deployed run/new Pixel process")
    return t


def _admission(root: Path, chain, pin: dict, proof: bytes, executed: dict,
               member: bytes, new_key: bytes):
    cache = replay_pixel_cache(chain, root=root, pin=pin, proof=proof,
                               block_hash=executed["block_hash"],
                               block_timestamp=executed["block_timestamp"])
    admission = verify_pixel_admission_proof(
        proof, expected_context=executed["context"],
        expected_request_abi=executed["request_abi"],
        application=pin.get("application"), adapter=pin.get("adapter"),
        policy_digest=pin.get("policy_digest"), boot_hash=pin.get("boot_hash"),
        signing_cert_digest=pin.get("signing_cert_digest"),
        old_root_hash=cache.old_root_hash, new_root_hash=cache.new_root_hash,
        cache_records=cache.cache_records,
        revocation_snapshot=cache.revocation_snapshot,
        revocation_snapshot_sha256=cache.revocation_snapshot_sha256,
        observed_at=cache.observed_at, expected_member_id=member)
    if admission.process_peer_public != new_key:
        raise ValueError("Join process key differs from raw StrongBox admission")
    profile = check_pixel_build_profile(
        root, pin["profile_path"], pin["profile_sha256"],
        measured_artifact=admission.verified_boot_hash,
        admitted_signer_digest=admission.signing_cert_digest)
    if profile.source_integrity != "PASS" or profile.author_records != "CONSISTENT":
        raise MissingRecoveryEvidence("Pixel selected source/build profile incomplete")
    return admission


def verify_recovery(root: Path, selector: object, *, baseline_view=None,
                    recovery_view=None, pixel_pin: dict | None = None,
                    baseline_path: str | None = None) -> Check:
    """Return one scoped gate; no selector or missing trusted inputs stay MISSING.

    `baseline_view` must be the existing measured chain view for the original
    run. `recovery_view` is a separate historical view over the later evidence
    with the same measured-image run ID. Both are reviewer supplied.
    """
    if selector is None:
        return Check("run.recovery", "MISSING", "no SHA-selected recovery record")
    try:
        record = _json(_selected(root, selector, MAX_RECORD, "recovery"), "recovery")
        if (set(record) != {"schema", "baseline", "baseline_prepare", "pixel", "join", "transfer",
                           "receive", "stale_parcel", "stale_challenge"}
                or record["schema"] != SCHEMA):
            raise ValueError("recovery record schema differs")
        recovery_calls = [record[key] for key in ("receive", "stale_parcel", "stale_challenge")]
        if (not isinstance(record["baseline_prepare"], dict)
                or any(not isinstance(ref, dict) for ref in recovery_calls)
                or len({(ref.get("path"), ref.get("sha256")) for ref in recovery_calls}) != 1
                or len({ref.get("index") for ref in recovery_calls}) != 3
                or (recovery_calls[0].get("path"), recovery_calls[0].get("sha256")) ==
                (record["baseline_prepare"].get("path"),
                 record["baseline_prepare"].get("sha256"))):
            raise ValueError("recovery calls must use distinct rows in one later courier archive")
        if baseline_path is None:
            raise MissingRecoveryEvidence("selected original-run path absent")
        if (not isinstance(record["baseline"], dict)
                or record["baseline"].get("path") != baseline_path):
            raise ValueError("recovery baseline differs from selected original run")
        baseline = _json(_selected(root, record["baseline"], MAX_BASELINE, "baseline"), "baseline")
        pixel = record["pixel"]
        if not isinstance(pixel, dict) or set(pixel) != {"member", "owner", "new_process_key"}:
            raise ValueError("recovery Pixel selection invalid")
        participant = baseline.get("participants", {}).get("pixel", {})
        member = _hex(pixel["member"], 32, "recovery member")
        owner = _hex(pixel["owner"], 20, "recovery owner")
        new_key = _hex(pixel["new_process_key"], 65, "new process key")
        old_key = _old_pixel_key(baseline)
        old, old_transcript = _old_parcel(baseline)
        old_session_id = _baseline_session(root, record["baseline_prepare"], old_transcript)
        if (participant.get("member_id") != pixel["member"] or old_key == new_key
                or keccak(old_key) == keccak(new_key)):
            raise ValueError("Pixel member continuity or new process key differs")
        if not isinstance(record["join"], dict) or set(record["join"]) != {"chain_evidence", "proof"}:
            raise ValueError("recovery Join record invalid")
        proof = _selected(root, record["join"]["proof"], MAX_PROOF, "Join proof")
        transfer = record["transfer"]
        if not isinstance(transfer, dict) or transfer.get("participant") != "pixel" \
                or transfer.get("action") != "receipt" \
                or transfer.get("scope") != "0x" + "00" * 32:
            raise ValueError("recovery must be Pixel overall-scope receipt")
        incoming = transfer.get("transfer_evidence")
        if not isinstance(incoming, dict):
            raise ValueError("recovery exact parcel absent")
        t = _linked_transfer(baseline, participant, member, old_transcript,
                             incoming, pixel["new_process_key"])
        if incoming.get("envelope") == old.get("envelope"):
            raise ValueError("recovery parcel reuses old sealed bytes")
        _observation(root, record["stale_parcel"], kind="stale_parcel",
                     old=old, old_session_id=old_session_id,
                     recovery_transcript=t)
        _observation(root, record["stale_challenge"], kind="stale_challenge",
                     old=old, old_session_id=old_session_id,
                     recovery_transcript=t)
        _receive_observation(root, record["receive"], incoming, t)
        if baseline_view is None or recovery_view is None or pixel_pin is None:
            raise MissingRecoveryEvidence("baseline/recovery measured chain views or Pixel pins absent")
        baseline_result = verify_run(baseline, baseline_view)
        if baseline_result.status == "FAILED":
            raise ValueError("selected measured baseline replay failed")
        if baseline_result.status != "COMPLETE":
            raise MissingRecoveryEvidence("finalized measured baseline is incomplete")
        bootstrap = [item for item in baseline["scope_actions"]
                     if item.get("action") == "bootstrap"
                     and item.get("scope") == "0x" + "00" * 32]
        if len(bootstrap) != 1 or any(
                _hex(transfer.get(field), 65, "recovered " + field) !=
                _hex(bootstrap[0].get(field), 65, "baseline " + field)
                for field in ("custody_public_key", "application_public_key")):
            raise ValueError("recovered overall commitments differ from baseline")
        baseline_block = _baseline_receipt_block(baseline_view, baseline)
        if _hex(pixel_pin.get("owner"), 20, "selected owner") != owner \
                or _hex(pixel_pin.get("member_id"), 32, "selected member") != member:
            raise ValueError("selected Pixel owner/member differs from baseline")
        baseline_pin = getattr(baseline_view, "pins", {}).get("pixel")
        if (not isinstance(baseline_pin, dict)
                or _hex(baseline_pin.get("owner"), 20, "baseline owner") != owner
                or _hex(baseline_pin.get("member_id"), 32, "baseline member") != member):
            raise ValueError("baseline independently selected owner/member differs")
        executed = replay_join(recovery_view, record["join"], member=member,
                               category=_hex(participant["category_id"], 32, "Pixel category"),
                               owner=owner, session_key_hash=keccak(new_key))
        if executed["block_number"] <= baseline_block:
            raise ValueError("recovery Join does not follow finalized baseline receipt")
        if proof != executed["proof"]:
            raise ValueError("Join raw proof differs from finalized execute")
        _admission(root, recovery_view, pixel_pin, proof, executed, member, new_key)
        if (t.policy_block_number <= executed["block_number"]
                or t.policy_block_hash == executed["block_hash"] and
                t.policy_block_number != executed["block_number"]):
            raise ValueError("recovery parcel policy precedes finalized Join")
        recovered = recovery_view.transfer_public(transfer, member, OVERALL_SCOPE)
        if recovered["transcript"] != t or recovered["recipient"] != "pixel":
            raise ValueError("recovery parcel differs from authenticated receipt")
        receipt_tx, _receipt, receipt_block, receipt_hash, _logs = \
            recovery_view._historical_transaction(transfer["chain_evidence"], "recovery receipt")
        receipt_request, receipt_proof, _sig, _group, _app, receipt_context = \
            recovery_view._execute(receipt_tx, receipt_block, "recovery receipt")
        if (receipt_request[0] != 3 or receipt_request[2].lower() != "0x" + owner.hex()
                or receipt_request[4] != keccak(new_key)
                or receipt_request[7] != OVERALL_SCOPE
                or receipt_block["number"] <= executed["block_number"]):
            raise ValueError("recovery receipt does not retain new admitted Pixel key")
        receipt_key_hash = abi_decode(["bytes32"], recovery_view._call(
            "memberSessionKeyHash(bytes32)", member, receipt_hash))[0]
        if receipt_key_hash != keccak(new_key):
            raise ValueError("recovery receipt block member key differs from new process key")
        _admission(root, recovery_view, pixel_pin, receipt_proof,
                   {"request_abi": abi_encode([REQUEST_TYPE], [receipt_request]),
                    "context": receipt_context, "block_hash": receipt_hash,
                    "block_timestamp": receipt_block["timestamp"]},
                   member, new_key)
        return Check("run.recovery", "PASS",
                     "supplied-record overall recovery: baseline, finalized Join/raw Pixel admission, "
                     "new-key signed exact parcel/action-3 possession and host-observed stale refusals; "
                     "source-to-binary, courier chronology and phone invocation remain explicit assumptions")
    except (MissingRecoveryEvidence, MissingMeasuredEvidence, MissingProfileEvidence,
            HistoricalReadUnavailable) as exc:
        return Check("run.recovery", "MISSING", str(exc))
    except (ValueError, KeyError, TypeError) as exc:
        return Check("run.recovery", "FAIL", str(exc))
