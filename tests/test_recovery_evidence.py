"""Synthetic wiring/negative controls; these are not live restart evidence."""

import hashlib
import json
from dataclasses import replace
from pathlib import Path
import sys
import tempfile
import unittest

from eth_abi import encode as abi_encode
from eth_utils import keccak

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from common.join_evidence import replay_join  # noqa: E402
from common.recovery_evidence import (  # noqa: E402
    _baseline_receipt_block, _baseline_session, _json, _linked_transfer, _observation,
    _receive_observation, verify_recovery,
)
from common.protocol import ACTION_TRANSFER, decode_transcript, encode_transcript  # noqa: E402
sys.path.insert(0, str(Path(__file__).resolve().parent))
from test_run_evidence import sample_run  # noqa: E402


def selected(root, name, value):
    raw = json.dumps(value, separators=(",", ":")).encode()
    (root / name).write_bytes(raw)
    return {"path": name, "sha256": hashlib.sha256(raw).hexdigest()}


def selected_call(root, name, operation, request, response, status, transcript):
    request_wire = json.dumps({"op": operation, **request}, separators=(",", ":")).encode() + b"\n"
    response_wire = json.dumps(response, separators=(",", ":")).encode() + b"\n"
    row = {"role": "pixel", "operation": operation, "request": request,
           "status": status, "response": response,
           "raw_io": {"request_wire_hex": "0x" + request_wire.hex(),
                      "response_wire_hex": "0x" + response_wire.hex()}}
    context = {"chain_id": 11155111,
               "application": "0x" + transcript.application.hex(),
               "run_id": "0x" + transcript.run_id.hex()}
    return {**selected(root, name, {"schema": 1, "context": context,
                                    "raw_calls": [row]}), "index": 0}


class JoinView:
    def __init__(self):
        self.member, self.category = bytes([1]) * 32, bytes([2]) * 32
        self.owner, self.hash = bytes([3]) * 20, bytes([4]) * 32
        self.address = "0x" + "55" * 20
        self.runtime = keccak(b"runtime")
        self.context = bytes([6]) * 32
        self.request = (0, self.category, "0x" + self.owner.hex(),
                        "0x" + "07" * 20, self.hash, 2, 120, bytes(32), 1,
                        0, 0, bytes(32), 0, 0)
        self.log = (self.address, [keccak(text="Checked(bytes32,bytes32,address,bytes32,bytes32)"),
                                   self.member, self.category, self.owner.rjust(32, b"\x00")],
                    abi_encode(["bytes32", "bytes32"], [self.context, self.hash]))
        self.logs = [self.log]

    def _historical_transaction(self, evidence, label):
        self.evidence = evidence
        return {}, {}, {"number": 11, "timestamp": 100}, bytes([9]) * 32, self.logs

    def _code(self, address, block_hash):
        return b"runtime"

    def _execute(self, tx, block, label):
        return self.request, b"raw-proof", b"member-signature", b"", b"", self.context

    def _required_logs(self, logs, expected, label):
        assert logs == [expected["checked"]]

    def _call(self, signature, member, block_hash):
        assert member == self.member
        if signature == "members(bytes32)":
            return abi_encode(["address", "bytes32", "uint64", "bool"],
                              ["0x" + self.owner.hex(), self.category, 100, False])
        if signature == "memberSessionKeyHash(bytes32)":
            return abi_encode(["bytes32"], [self.hash])
        if signature == "claimed(bytes32)":
            return abi_encode(["bool"], [True])
        raise AssertionError(signature)


class RecoveryEvidenceTests(unittest.TestCase):
    def test_no_selected_recovery_is_missing(self):
        self.assertEqual(verify_recovery(Path("."), None).status, "MISSING")

    def test_baseline_chronology_uses_authenticated_receipt_not_host_number(self):
        baseline = {"scope_actions": [{"participant": "pixel", "action": "receipt",
                     "scope": "0x" + "00" * 32,
                     "chain_evidence": {"block_number": 1, "transaction_hash": "selected"}}]}
        class View:
            def _historical_transaction(self, evidence, label):
                return {}, {"blockNumber": 55}, {"number": 55}, bytes(32), []
        self.assertEqual(_baseline_receipt_block(View(), baseline), 55)

    def test_recovery_uses_measured_deployed_run_id_with_fresh_challenge(self):
        baseline, _, _, _ = sample_run()
        peer = next(item for item in baseline["peer_decisions"]
                    if item["sender"] == "dstack" and item["recipient"] == "pixel")
        t = decode_transcript(bytes.fromhex(peer["transcript"][2:]))
        new = replace(t, action=ACTION_TRANSFER,
                      recipient_challenge=bytes([0x99]) * 32)
        incoming = {"transcript": "0x" + encode_transcript(new).hex(),
                    "acceptance_key": peer["acceptance_key"]}
        member = bytes.fromhex(baseline["participants"]["pixel"]["member_id"][2:])
        self.assertEqual(_linked_transfer(baseline, baseline["participants"]["pixel"],
                     member, t, incoming, peer["acceptance_key"]), new)
        wrong = replace(new, run_id=bytes([0x88]) * 32)
        incoming["transcript"] = "0x" + encode_transcript(wrong).hex()
        with self.assertRaisesRegex(ValueError, "deployed run"):
            _linked_transfer(baseline, baseline["participants"]["pixel"],
                             member, t, incoming, peer["acceptance_key"])

    def test_selected_duplicate_json_and_changed_bytes_fail(self):
        with self.assertRaisesRegex(ValueError, "duplicate"):
            _json(b'{"schema":1,"schema":2}', "recovery")
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            ref = selected(root, "recovery.json", {"schema": "wrong"})
            (root / "recovery.json").write_text("{}")
            self.assertEqual(verify_recovery(root, ref).status, "FAIL")

    def test_finalized_join_reuses_claimed_member_without_mint(self):
        view = JoinView()
        result = replay_join(view, {"chain_evidence": {"transaction_hash": "selected"}},
                             member=view.member, category=view.category,
                             owner=view.owner, session_key_hash=view.hash)
        self.assertEqual(result["proof"], b"raw-proof")
        self.assertEqual(result["block_number"], 11)
        view.request = (1, *view.request[1:])
        with self.assertRaisesRegex(ValueError, "not exact Join"):
            replay_join(view, {"chain_evidence": {}}, member=view.member,
                        category=view.category, owner=view.owner,
                        session_key_hash=view.hash)

    def test_join_rejects_unexpected_app_event_and_wrong_state(self):
        view = JoinView()
        view.logs = [view.log, view.log]
        view._required_logs = lambda *args: None
        with self.assertRaisesRegex(ValueError, "unexpected application logs"):
            replay_join(view, {"chain_evidence": {}}, member=view.member,
                        category=view.category, owner=view.owner,
                        session_key_hash=view.hash)
        view = JoinView()
        view.hash = bytes([8]) * 32
        with self.assertRaisesRegex(ValueError, "not exact Join"):
            replay_join(view, {"chain_evidence": {}}, member=view.member,
                        category=view.category, owner=view.owner,
                        session_key_hash=view.hash)

    def test_old_parcel_and_challenge_refusals_bind_exact_requests(self):
        baseline, _, _, _ = sample_run()
        old = {"transcript": baseline["peer_decisions"][0]["transcript"],
               "envelope": "0x" + "aa" * 60,
               "parcel_signature": "0x" + "bb" * 64}
        t = decode_transcript(bytes.fromhex(old["transcript"][2:]))
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            prepare = selected_call(root, "prepare.json", "peer/prepare", {},
                                    {"ok": True, "session_id": "0x" + "44" * 32,
                                     "challenge": "0x" + t.recipient_challenge.hex(),
                                     "ephemeral": "0x" + t.recipient_ephemeral.hex(),
                                     "member": "0x" + t.recipient_member.hex()}, "RETURNED", t)
            old_session = _baseline_session(root, prepare, t)
            recovery_t = t  # The measured Pixel image pins the deployed run ID.
            request = dict(old)
            response = {"ok": False, "error": "SecurityException: accepted transfer required"}
            ref = selected_call(root, "parcel.json", "scope/receive", request, response, "REJECTED", recovery_t)
            _observation(root, ref, kind="stale_parcel", old=old,
                         old_session_id=old_session, recovery_transcript=recovery_t)
            wrong_t = type(t)(**{**t.__dict__, "run_id": bytes([0x88]) * 32})
            with self.assertRaisesRegex(ValueError, "courier context differs"):
                _observation(root, ref, kind="stale_parcel", old=old,
                             old_session_id=old_session, recovery_transcript=wrong_t)
            request["envelope"] = "0x" + "cc" * 60
            ref = selected_call(root, "changed.json", "scope/receive", request, response,
                                "REJECTED", recovery_t)
            with self.assertRaisesRegex(ValueError, "differs from baseline"):
                _observation(root, ref, kind="stale_parcel", old=old,
                             old_session_id=old_session, recovery_transcript=recovery_t)
            challenge_ref = selected_call(root, "challenge.json", "peer/accept",
                {"session_id": old_session, "transcript": old["transcript"]},
                {"ok": False, "error":
                 "SecurityException: session handle differs from local challenge"}, "REJECTED", recovery_t)
            _observation(root, challenge_ref, kind="stale_challenge",
                         old=old, old_session_id=old_session,
                         recovery_transcript=recovery_t)
            bogus = selected_call(root, "bogus.json", "peer/accept",
                {"session_id": "0x" + "99" * 32, "transcript": old["transcript"]},
                {"ok": False, "error":
                 "SecurityException: session handle differs from local challenge"}, "REJECTED", recovery_t)
            with self.assertRaisesRegex(ValueError, "old challenge request invalid"):
                _observation(root, bogus, kind="stale_challenge",
                             old=old, old_session_id=old_session,
                             recovery_transcript=recovery_t)

    def test_successful_receive_must_match_new_parcel_and_digest(self):
        baseline, _, _, _ = sample_run()
        t = decode_transcript(bytes.fromhex(baseline["peer_decisions"][0]["transcript"][2:]))
        transfer = {"transcript": "0x" + "11" * 520,
                    "envelope": "0x" + "22" * 60,
                    "parcel_signature": "0x" + "33" * 64,
                    "envelope_digest": "0x" + "44" * 32}
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            request = {**{k: transfer[k] for k in
                                          ("transcript", "envelope", "parcel_signature")}}
            response = {"ok": True, "stored_in_process": True,
                        "envelope_digest": transfer["envelope_digest"]}
            ref = selected_call(root, "receive.json", "scope/receive", request, response, "RETURNED", t)
            _receive_observation(root, ref, transfer, t)
            response["envelope_digest"] = "0x" + "55" * 32
            ref = selected_call(root, "wrong.json", "scope/receive", request, response, "RETURNED", t)
            with self.assertRaisesRegex(ValueError, "differs from exact new parcel"):
                _receive_observation(root, ref, transfer, t)


if __name__ == "__main__":
    unittest.main()
