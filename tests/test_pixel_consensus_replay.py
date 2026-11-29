"""Offline tape-selector controls; no network, phone, or Cargo execution."""

import base64
from dataclasses import replace
import hashlib
import json
from pathlib import Path
from subprocess import CompletedProcess
import sys
import tempfile
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from common.pixel_consensus_replay import (  # noqa: E402
    _consensus, _member_slots, _proof, _scope_slots, _tape, MissingPixelCapture,
    verify_pixel_consensus,
)
from common.protocol import decode_transcript, encode_transcript  # noqa: E402
sys.path.insert(0, str(Path(__file__).resolve().parent))
from test_run_evidence import sample_run  # noqa: E402


def b64(value):
    return base64.b64encode(json.dumps(value).encode()).decode()


def call(sequence, kind, method, target, request, response, *, status="success"):
    return {"schema": "pixel-untrusted-relay-call-v1", "session": "session", "operation": "peer.pixel",
            "courier_call_index": 0, "sequence": sequence, "kind": kind, "method": method,
            "request_target": target, "request_body_b64": b64(request) if request is not None else "",
            "response_body_b64": b64(response), "response_status": 200,
            "application_status": status}


class PixelConsensusReplayTests(unittest.TestCase):
    def write_selected(self, root, name, value):
        raw = json.dumps(value).encode()
        (root / name).write_bytes(raw)
        return {"path": name, "sha256": hashlib.sha256(raw).hexdigest()}

    def selected_index(self, directory, operations):
        root = Path(directory)
        path = root / "index.json"
        raw = json.dumps({"schema": "no-oem-pixel-consensus-replay-v1",
                          "operations": operations}).encode()
        path.write_bytes(raw)
        return root, {"pixel_consensus_replay": {"path": "index.json",
                "sha256": hashlib.sha256(raw).hexdigest()}}

    def test_unselected_capture_remains_missing(self):
        with self.assertRaisesRegex(MissingPixelCapture, "no SHA-256-selected"):
            verify_pixel_consensus(Path("."), {}, {})

    def test_missing_required_pixel_tapes_remain_missing(self):
        run, _, _, _ = sample_run()
        with tempfile.TemporaryDirectory() as directory:
            root, manifest = self.selected_index(directory, [])
            with self.assertRaisesRegex(MissingPixelCapture, "operation tapes missing"):
                verify_pixel_consensus(root, manifest, run)

    def test_signed_peer_target_mismatch_fails_before_tape_read(self):
        run, _, _, _ = sample_run()
        index = next(i for i, peer in enumerate(run["peer_decisions"])
                     if peer["sender"] == "pixel")
        operation = {"kind": "peer", "run_index": index, "session": "host-session",
                     "operation": "proposal.pixel", "courier_call_index": 0,
                     "tape": {"path": "absent.ndjson", "sha256": "0" * 64},
                     "checkpoint_selection": {"path": "absent.json", "sha256": "0" * 64},
                     "sequences": [1],
                     "target_state_root": "0x" + "22" * 32,
                     "target_block_number": 12345679,
                     "target_block_hash": "0x" + "44" * 32}
        with tempfile.TemporaryDirectory() as directory:
            root, manifest = self.selected_index(directory, [operation])
            with self.assertRaisesRegex(ValueError, "target differs"):
                verify_pixel_consensus(root, manifest, run)

    def test_peer_transfer_and_distinct_fresh_import_calls_map_to_rust(self):
        run, _, _, _ = sample_run()
        donor = next(p for p in run["peer_decisions"] if p["sender"] == "dstack" and p["recipient"] == "pixel")
        t = decode_transcript(bytes.fromhex(donor["transcript"][2:]))
        transfer = {"sender": "dstack", "recipient": "pixel",
                    "transcript": "0x" + encode_transcript(replace(t, action=2)).hex()}
        run["scope_actions"] = [{"participant": "pixel", "action": "receipt",
                                  "scope": "0x" + "00" * 32,
                                  "custody_public_key": "0x04" + "11" * 64,
                                  "application_public_key": "0x04" + "22" * 64,
                                  "transfer_evidence": transfer}]
        roles = ("dstack", "pixel", "silabs")
        block_hash = "0x" + "44" * 32
        state_root = "0x" + "55" * 32
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            app = run["application"]
            manifest = {"contracts": {"application": {"address": app,
                         "runtime_keccak": "0x" + "99" * 32}},
                        "planned_categories": {}, "measured_peer_evidence": {}}
            for number, role in enumerate(roles, 1):
                adapter = {"address": "0x" + f"{number:02x}" * 20,
                           "runtime_keccak": "0x" + f"{number + 10:02x}" * 32}
                family, policy = "0x" + f"{number + 20:02x}" * 32, "0x" + f"{number + 30:02x}" * 32
                manifest["planned_categories"][role] = {"family": family, "policy": policy}
                deployment = {**adapter, "category": run["participants"][role]["category_id"],
                              "family": family, "policy": policy, "overall_eligible": True}
                path = f"{role}-deployment.json"
                self.write_selected(root, path, deployment)
                manifest["contracts"][role + "_adapter"] = {**adapter, "evidence": [path]}
                pins = {"schema": "no-oem-measured-peer-pins-v1", "role": role,
                        "pins": {"member_id": run["participants"][role]["member_id"],
                                 "category": run["participants"][role]["category_id"],
                                 "application": app, "owner": "0x" + "aa" * 20}}
                ref = self.write_selected(root, f"{role}-pins.json", pins)
                manifest["measured_peer_evidence"][role] = {
                    "pins": ref["path"], "pins_sha256": ref["sha256"]}
            checkpoint = self.write_selected(root, "checkpoint.json", {
                "schema": "no-oem-pixel-checkpoint-selection-v1",
                "checkpoint_root": "0x" + "11" * 32,
                "observed_unix": 1790205529, "provenance": "separate selected checkpoint"})
            required = [("peer", i) for i, p in enumerate(run["peer_decisions"])
                        if "pixel" in (p["sender"], p["recipient"])]
            required += [("transfer", 0), ("import_scope", 0), ("import_policy", 0)]
            operations = []
            for call_index, (kind, run_index) in enumerate(required):
                target_number = 12345678 + (1 if kind == "import_scope" else 2 if kind == "import_policy" else 0)
                target_hash = ("0x" + f"{0x44 + (target_number - 12345678):02x}" * 32)
                operation = {"kind": kind, "run_index": run_index, "session": "host-session",
                             "operation": "pixel-call", "courier_call_index": call_index,
                             "checkpoint_selection": checkpoint, "target_state_root": state_root,
                             "target_block_number": target_number, "target_block_hash": target_hash}
                rows = [call(1, "beacon", "GET", "/eth/v1/beacon/light_client/bootstrap/" +
                             "0x" + "11" * 32, None, {"version": "fulu", "data": {}}),
                        call(2, "beacon", "GET", "/eth/v1/beacon/light_client/finality_update",
                             None, {"version": "fulu", "data": {}})]
                selected_roles = ([run["peer_decisions"][run_index][x] for x in ("sender", "recipient")]
                                  if kind == "peer" else ["dstack", "pixel"]
                                  if kind != "import_scope" else [])
                for role in selected_roles:
                    member = bytes.fromhex(run["participants"][role]["member_id"][2:])
                    category = bytes.fromhex(run["participants"][role]["category_id"][2:])
                    for address, slots in ((app, _member_slots(category, member)),
                                           (manifest["contracts"][role + "_adapter"]["address"], [])):
                        request = {"jsonrpc": "2.0", "id": len(rows), "method": "eth_getProof",
                                   "params": [address, slots, {"blockHash": target_hash,
                                                               "requireCanonical": True}]}
                        rows.append(call(len(rows) + 1, "execution", "POST", "/", request,
                                         {"jsonrpc": "2.0", "id": request["id"], "result": {"address": address}}))
                if kind == "import_scope":
                    request = {"jsonrpc": "2.0", "id": 30, "method": "eth_getProof",
                               "params": [app, _scope_slots(bytes(32)),
                                          {"blockHash": target_hash, "requireCanonical": True}]}
                    rows.append(call(len(rows) + 1, "execution", "POST", "/", request,
                                     {"jsonrpc": "2.0", "id": 30, "result": {"address": app}}))
                for row in rows:
                    row["session"] = "host-session"
                    row["operation"] = "pixel-call"
                    row["courier_call_index"] = call_index
                operation["sequences"] = list(range(1, len(rows) + 1))
                header = {"schema": "pixel-untrusted-relay-capture-v1",
                          "session": "host-session", "operation": "pixel-call",
                          "courier_call_index": call_index}
                raw = (json.dumps(header) + "\n" + "\n".join(json.dumps(row) for row in rows) + "\n").encode()
                tape_name = f"tape-{call_index}.ndjson"
                (root / tape_name).write_bytes(raw)
                operation["tape"] = {"path": tape_name, "sha256": hashlib.sha256(raw).hexdigest()}
                operations.append(operation)
            index_ref = self.write_selected(root, "index.json", {
                "schema": "no-oem-pixel-consensus-replay-v1", "operations": operations})
            manifest["pixel_consensus_replay"] = index_ref
            calls = []
            def fake_runner(command, **_kwargs):
                calls.append(command[command.index("--example") + 1])
                return CompletedProcess(command, 0, "PASS", "")
            detail = verify_pixel_consensus(root, manifest, run, runner=fake_runner)
            self.assertIn("7 Pixel-linked", detail)
            self.assertEqual(calls.count("replay_consensus"), 7)
            self.assertEqual(calls.count("replay_capture"), 13)
            stale = json.loads((root / "index.json").read_text())
            selected = next(op for op in stale["operations"] if op["kind"] == "import_scope")
            selected["target_block_number"] = 12345677
            bad_ref = self.write_selected(root, "stale-index.json", stale)
            with self.assertRaisesRegex(ValueError, "fresh Pixel release/import target"):
                verify_pixel_consensus(root, {**manifest, "pixel_consensus_replay": bad_ref},
                                       run, runner=fake_runner)

    def test_tape_identity_sequence_and_duplicate_key_rejected(self):
        operation = {"session": "session", "operation": "peer.pixel", "courier_call_index": 0}
        head = {"schema": "pixel-untrusted-relay-capture-v1", **operation}
        row = call(1, "beacon", "GET", "/eth/v1/beacon/light_client/finality_update", None, {})
        tape = (json.dumps(head) + "\n" + json.dumps(row) + "\n").encode()
        self.assertEqual(len(_tape(tape, operation)), 1)
        bad = dict(row, sequence=2)
        with self.assertRaisesRegex(ValueError, "sequence"):
            _tape((json.dumps(head) + "\n" + json.dumps(bad) + "\n").encode(), operation)
        with self.assertRaisesRegex(ValueError, "duplicate JSON"):
            _tape((json.dumps(head) + '\n{"schema":1,"schema":2}\n').encode(), operation)
        second = dict(row, sequence=2)
        reordered = (json.dumps(head) + "\n" + json.dumps(second) + "\n" +
                     json.dumps(row) + "\n").encode()
        self.assertEqual([r["sequence"] for r in _tape(reordered, operation)], [1, 2])
        with self.assertRaisesRegex(ValueError, "sequence"):
            _tape((json.dumps(head) + "\n" + json.dumps(row) + "\n" +
                   json.dumps(row) + "\n").encode(), operation)

    def test_exact_block_hash_slots_and_response_error(self):
        block = "0x" + "44" * 32
        address = "0x" + "21" * 20
        slots = ["0x" + "01" * 32]
        request = {"jsonrpc": "2.0", "id": 3, "method": "eth_getProof",
                   "params": [address, slots, {"blockHash": block, "requireCanonical": True}]}
        result = {"address": address, "accountProof": [], "storageProof": []}
        row = call(1, "execution", "POST", "/", request,
                   {"jsonrpc": "2.0", "id": 3, "result": result})
        self.assertEqual(_proof([row], block, address, slots), result)
        for altered in ("0x" + "45" * 32,):
            with self.assertRaisesRegex(ValueError, "missing or ambiguous"):
                _proof([row], altered, address, slots)
        with self.assertRaisesRegex(ValueError, "missing or ambiguous"):
            _proof([row], block, address, ["0x" + "02" * 32])
        with self.assertRaisesRegex(ValueError, "ambiguous"):
            _proof([row, row], block, address, slots)
        wrong_id = dict(row, response_body_b64=b64({"jsonrpc": "2.0", "id": 4, "result": result}))
        with self.assertRaisesRegex(ValueError, "reply differs"):
            _proof([wrong_id], block, address, slots)
        error = dict(row, application_status="application_error")
        with self.assertRaisesRegex(ValueError, "response failed"):
            _proof([error], block, address, slots)

    def test_beacon_bootstrap_and_finality_require_unique_successful_rows(self):
        root = "0x" + "11" * 32
        bootstrap = call(1, "beacon", "GET", "/eth/v1/beacon/light_client/bootstrap/" + root,
                         None, {"version": "fulu", "data": {}})
        finality = call(2, "beacon", "GET", "/eth/v1/beacon/light_client/finality_update",
                        None, {"version": "fulu", "data": {}})
        self.assertEqual(_consensus([bootstrap, finality], root)["updates"], [])
        with self.assertRaisesRegex(ValueError, "ambiguous"):
            _consensus([bootstrap, finality, finality], root)
        with self.assertRaisesRegex(ValueError, "response failed"):
            _consensus([bootstrap, dict(finality, application_status="http_error")], root)

    def test_member_slot_keys_match_solidity_mapping_fixture(self):
        keys = _member_slots(bytes.fromhex("22" * 32), bytes.fromhex("33" * 32))
        self.assertEqual(len(keys), 10)
        self.assertEqual(keys[1], "0x1c54164c696bc8cabd827c3a6abed64b17697aefce3a93fdcda16d1ae4235e34")
        self.assertEqual(keys[6], "0x72d7a5ee0dc635dff9aead0879cedfd39d08624c8d99e48c7895e7b26f45fbd8")


if __name__ == "__main__":
    unittest.main()
