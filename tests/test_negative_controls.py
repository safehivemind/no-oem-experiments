"""Synthetic vectors test verifier gates, never a first-hand device run."""
import json
import subprocess
from types import SimpleNamespace
from unittest.mock import patch
from dataclasses import replace
from pathlib import Path
import unittest

from eth_utils import keccak
from eth_abi import encode as abi_encode
from eth_account import Account
from eth_account.messages import encode_defunct
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, utils

from common.negative_controls import (NAMES, PolicyRejected, ProofRejected,
                                      RustExactProofReplay, SilabsMeasuredCodeReplay,
                                      TlsFreshSilabsDuplicateClaimReplay, TlsPolicyChain,
                                      check_negative_controls)
from common.peer import MemberState
from common.dstack_admission import REQUEST_TYPES
from common.protocol import P256_ORDER, decode_transcript, encode_transcript


ROOT = Path(__file__).resolve().parents[1]
PEER = json.loads((ROOT / "fixtures/protocol-v1.json").read_text())
PARCEL = json.loads((ROOT / "fixtures/parcel-receipt-v1.json").read_text())["cases"][0]


def hx(data):
    return "0x" + data.hex()


class Chain:
    """TEST ONLY, not an authenticated chain view."""
    def __init__(self, state):
        self.state = state
        self.revoked_block = None

    def resolve_active(self, member, transcript):
        if self.revoked_block == transcript.policy_block_hash:
            raise PolicyRejected("authenticated revoked state")
        return self.state[member] if isinstance(self.state, dict) else self.state


class Admission:
    def verified_measurement(self, role, proof, context):
        if context not in (b"\x11" * 32, b"\x12" * 32) or role != "silabs":
            raise ValueError("bad context")
        return {b"base": b"\x22" * 32, b"other": b"\x33" * 32}[proof]


class Proof:
    def verify_selected_proof(self, raw, pins):
        if pins != {"block_hash": "selected"} or raw != b"valid":
            raise ProofRejected("proof fails pinned replay")


class Duplicate:
    def verify_fresh_duplicate(self, baseline, attempt):
        if (baseline["transaction_hash"] != "0x" + "01" * 32
                or attempt["transaction_hash"] != "0x" + "02" * 32
                or attempt.get("fresh_prior_gates_replayed") is not True):
            raise ValueError("fresh pre-claim gates not independently replayed")


class NegativeControlTests(unittest.TestCase):
    def setUp(self):
        t = decode_transcript(bytes.fromhex(PEER["encoded_hex"]))
        key = bytes.fromhex(PEER["identity_p256_public_hex"])
        sig = bytes.fromhex(PEER["identity_p256_signature_raw_hex"])
        self.peer = {"transcript": hx(encode_transcript(t)), "member": hx(t.sender_member),
                     "public_key": hx(key), "signature": hx(sig)}
        self.chain = Chain(MemberState(t.sender_member, t.sender_category,
                            keccak(text="NO_OEM_SILABS_SE_FAMILY_V1"), keccak(key), True))
        self.t = t
        self.parcel = {"transcript": PARCEL["transcript"],
                       "member": hx(decode_transcript(bytes.fromhex(PARCEL["transcript"][2:])).sender_member),
                       "public_key": PARCEL["sender_public_key"],
                       "signature": PARCEL["sender_signature"],
                       "acceptance_signature": PARCEL["recipient_acceptance_signature"],
                       "parcel_signature": PARCEL["parcel_signature"],
                       "envelope": PARCEL["envelope"]}
        pt = decode_transcript(bytes.fromhex(PARCEL["transcript"][2:]))
        self.parcel["recipient_public_key"] = PARCEL["recipient_public_key"]
        self.parcel_chain = Chain({
            pt.sender_member: MemberState(pt.sender_member, pt.sender_category,
                keccak(text="NO_OEM_DSTACK_KMS_FAMILY_V1"),
                keccak(bytes.fromhex(PARCEL["sender_public_key"][2:])), True),
            pt.recipient_member: MemberState(pt.recipient_member, pt.recipient_category,
                keccak(text="NO_OEM_PIXEL_STRONGBOX_FAMILY_V1"),
                keccak(bytes.fromhex(PARCEL["recipient_public_key"][2:])), True),
        })

    def one(self, name, case, **kwargs):
        cases = {n: None for n in NAMES}
        cases[name] = case
        return {c.name: c for c in check_negative_controls(cases, **kwargs)}[name]

    def test_absent_and_host_boolean_cannot_pass(self):
        self.assertEqual(len(check_negative_controls(None)), 8)
        self.assertTrue(all(c.status == "MISSING" for c in check_negative_controls(None)))
        result = self.one("stale_challenge", {"passed": True}, peer_chain=self.chain)
        self.assertEqual(result.status, "FAIL")
        with self.assertRaisesRegex(ValueError, "exactly eight"):
            check_negative_controls({"changed_code": None})

    def test_wrong_key_and_category(self):
        other = ec.generate_private_key(ec.SECP256R1()).public_key().public_bytes(
            serialization.Encoding.X962, serialization.PublicFormat.UncompressedPoint)
        case = {"baseline": self.peer, "attempt": {"field": "key", "public_key": hx(other)}}
        self.assertEqual(self.one("wrong_key_category", case, peer_chain=self.chain).status, "PASS")
        case["attempt"]["public_key"] = self.peer["public_key"]
        self.assertEqual(self.one("wrong_key_category", case, peer_chain=self.chain).status, "FAIL")
        changed = replace(self.t, sender_category=b"\x47" * 32,
                          recipient_category=b"\x47" * 32, scope=b"\x47" * 32)
        case["attempt"] = {"field": "category", "transcript": hx(encode_transcript(changed))}
        self.assertEqual(self.one("wrong_key_category", case, peer_chain=self.chain).status, "PASS")

    def test_stale_challenge_and_revocation(self):
        case = {"baseline": self.peer, "fresh_recipient_challenge": hx(b"\x88" * 32)}
        self.assertEqual(self.one("stale_challenge", case, peer_chain=self.chain).status, "PASS")
        case["fresh_recipient_challenge"] = hx(self.t.recipient_challenge)
        self.assertEqual(self.one("stale_challenge", case, peer_chain=self.chain).status, "FAIL")
        # A real revoked attempt needs a fresh signature under its new block
        # reference. Reusing the baseline signature must fail *before* policy.
        new = replace(self.t, policy_block_hash=b"\x66" * 32,
                      policy_block_number=self.t.policy_block_number + 1)
        self.chain.revoked_block = new.policy_block_hash
        case = {"baseline": self.peer, "attempt": dict(self.peer, transcript=hx(encode_transcript(new)))}
        self.assertEqual(self.one("revoked_policy", case, peer_chain=self.chain).status, "FAIL")
        private = ec.generate_private_key(ec.SECP256R1())
        public = private.public_key().public_bytes(serialization.Encoding.X962,
                                                     serialization.PublicFormat.UncompressedPoint)
        def signed(transcript):
            der = private.sign(encode_transcript(transcript), ec.ECDSA(hashes.SHA256()))
            r, s = utils.decode_dss_signature(der)
            s = min(s, P256_ORDER - s)
            return {"transcript": hx(encode_transcript(transcript)), "member": hx(transcript.sender_member),
                    "public_key": hx(public), "signature": hx(r.to_bytes(32, "big") + s.to_bytes(32, "big"))}
        self.chain.state = replace(self.chain.state, session_key_hash=keccak(public))
        case = {"baseline": signed(self.t), "attempt": signed(new)}
        self.assertEqual(self.one("revoked_policy", case, peer_chain=self.chain).status, "PASS")

    def test_spoofed_donor_and_parcel_tamper(self):
        case = {"baseline": self.parcel, "claimed_donor_member": hx(b"\x99" * 32)}
        self.assertEqual(self.one("spoofed_onboard_sender", case, peer_chain=self.parcel_chain).status, "PASS")
        case["claimed_donor_member"] = self.parcel["member"]
        self.assertEqual(self.one("spoofed_onboard_sender", case, peer_chain=self.parcel_chain).status, "FAIL")
        envelope = bytearray.fromhex(self.parcel["envelope"][2:])
        envelope[0] ^= 1
        case = {"baseline": self.parcel, "tampered_envelope": hx(envelope)}
        self.assertEqual(self.one("ciphertext_tamper", case, peer_chain=self.parcel_chain).status, "PASS")
        case["tampered_envelope"] = self.parcel["envelope"]
        self.assertEqual(self.one("ciphertext_tamper", case, peer_chain=self.parcel_chain).status, "FAIL")

    def test_admission_and_proof_adapters(self):
        case = {"role": "silabs", "baseline_context": hx(b"\x11" * 32),
                "alternate_context": hx(b"\x12" * 32),
                "selected_measurement": hx(b"\x22" * 32),
                "baseline_proof": hx(b"base"), "alternate_proof": hx(b"other")}
        self.assertEqual(self.one("changed_code", case, admission_replay=Admission()).status, "PASS")
        self.assertEqual(self.one("changed_code", case).status, "MISSING")
        case["alternate_proof"] = case["baseline_proof"]
        self.assertEqual(self.one("changed_code", case, admission_replay=Admission()).status, "FAIL")
        case = {"pins": {"block_hash": "selected"},
                "baseline_capture": hx(b"valid"), "mutated_capture": hx(b"invalid")}
        self.assertEqual(self.one("rpc_proof_failure", case, proof_replay=Proof()).status, "PASS")
        case["mutated_capture"] = case["baseline_capture"]
        self.assertEqual(self.one("rpc_proof_failure", case, proof_replay=Proof()).status, "FAIL")

    def test_real_silabs_admission_adapter_on_signed_v2_capture(self):
        fixture = json.loads((ROOT / "fixtures/silabs/context-v2-renew-join-20260923.json").read_text())
        adapter = SilabsMeasuredCodeReplay(
            bytes.fromhex("6aA1136a52EC5f556834e35Bf8B558a53a0581a4"),
            bytes.fromhex("882c0c9ef17a6cfbbc7feaa449da7f92d32d13e64875614de503a9af5febfb89"),
            bytes.fromhex("dbf5f0b3b3fded073c5f19289548e626adcb1f8f5346b93351c2d5775fa72153"),
            0x3001,
            bytes.fromhex("dedb3511e0736a81277cec03530735d6eb07fd119a465b4da1762cd0da1ea2af"),
            1790195342)
        actual = adapter.verified_measurement("silabs", bytes.fromhex(fixture["proof"][2:]),
                                              bytes.fromhex(fixture["expectedContext"][2:]))
        self.assertEqual(actual.hex(), "dedb3511e0736a81277cec03530735d6eb07fd119a465b4da1762cd0da1ea2af")
        with self.assertRaisesRegex(ValueError, "nonce"):
            adapter.verified_measurement("silabs", bytes.fromhex(fixture["proof"][2:]), b"\x11" * 32)

    def test_real_rust_path_adapter_requires_one_proof_node_mutation(self):
        before = {"proof": {"accountProof": ["0xaabb"], "storageProof": []}}
        after = {"proof": {"accountProof": ["0xaabc"], "storageProof": []}}
        def runner(command, **kwargs):
            capture = json.loads(Path(command[command.index("--capture") + 1]).read_text())
            return subprocess.CompletedProcess(command, 0 if capture == before else 1,
                                               "", "Error: invalid account proof")
        adapter = RustExactProofReplay({"mode": "exact_slots"}, runner)
        case = {"pins": {"mode": "exact_slots"},
                "baseline_capture": hx(json.dumps(before).encode()),
                "mutated_capture": hx(json.dumps(after).encode())}
        self.assertEqual(self.one("rpc_proof_failure", case, proof_replay=adapter).status, "PASS")
        adapter = RustExactProofReplay({"mode": "exact_slots"}, runner)
        changed = {"proof": {"accountProof": ["0xaabc"], "storageProof": []}, "host_flag": True}
        case["mutated_capture"] = hx(json.dumps(changed).encode())
        self.assertEqual(self.one("rpc_proof_failure", case, proof_replay=adapter).status, "FAIL")
        adapter = RustExactProofReplay({"mode": "member_policy"}, runner)
        case["mutated_capture"] = hx(json.dumps(after).encode())
        self.assertEqual(self.one("rpc_proof_failure", case, proof_replay=adapter).status, "FAIL")

    def test_tls_policy_wrapper_classifies_only_authentic_revocation(self):
        category = self.t.sender_category
        family = keccak(text="NO_OEM_SILABS_SE_FAMILY_V1")
        policy = b"\x21" * 32
        class View:
            address = "0x" + "12" * 20
            runtime = keccak(b"app")
            categories = {"silabs": {"category": hx(category), "family": hx(family), "policy": hx(policy)}}
            _hash = staticmethod(lambda raw, _label: bytes.fromhex(raw[2:]))
            _selected_block = staticmethod(lambda _t: b"\x11" * 32)
            def resolve_active(self, _member, _t):
                raise ValueError("member inactive")
            def _code(self, address, _block):
                return b"app" if address == self.address else b"adapter"
            def _call(self, sig, _args, _block):
                if sig == "paused()": return abi_encode(["bool"], [False])
                if sig == "members(bytes32)":
                    return abi_encode(["address", "bytes32", "uint64", "bool"],
                                      ["0x" + "33" * 20, category, 1, True])
                if sig == "categories(bytes32)":
                    return abi_encode(["address", "bytes32", "bytes32", "bytes32", "bool", "bool"],
                                      ["0x" + "44" * 20, keccak(b"adapter"), family, policy, True, True])
                raise AssertionError(sig)
        with self.assertRaises(PolicyRejected):
            TlsPolicyChain(View()).resolve_active(self.t.sender_member, self.t)
        class BadView(View):
            runtime = b"\x00" * 32
        with self.assertRaisesRegex(ValueError, "member inactive"):
            TlsPolicyChain(BadView()).resolve_active(self.t.sender_member, self.t)

    def test_duplicate_requires_distinct_fresh_attempt_and_replay_adapter(self):
        case = {"baseline": {"transaction_hash": "0x" + "01" * 32},
                "attempt": {"transaction_hash": "0x" + "02" * 32, "fresh_prior_gates_replayed": True}}
        self.assertEqual(self.one("duplicate_claim", case, duplicate_claim_replay=Duplicate()).status, "PASS")
        self.assertEqual(self.one("duplicate_claim", case).status, "MISSING")
        case["attempt"]["transaction_hash"] = "0x" + "01" * 32
        self.assertEqual(self.one("duplicate_claim", case, duplicate_claim_replay=Duplicate()).status, "FAIL")

    def test_production_duplicate_adapter_checks_fresh_nonce_before_claimed(self):
        member = b"\x23" * 32
        category, family, policy = b"\x24" * 32, b"\x25" * 32, b"\x26" * 32
        owner_key = Account.create()
        app, adapter = "0x" + "11" * 20, "0x" + "12" * 20
        context = b"\x55" * 32
        signed = Account.sign_message(encode_defunct(primitive=context), owner_key.key).signature
        first, second = hx(b"\x01" * 32), hx(b"\x02" * 32)
        request = (1, category, owner_key.address, owner_key.address, b"\x27" * 32,
                   5, 1001, bytes(32), 1, 0, 0, bytes(32), 0, 0)
        class Eth:
            def get_transaction_receipt(self, txhash):
                if txhash == b"\x01" * 32:
                    return {"blockNumber": 10}
                return {"status": 0, "blockNumber": 12, "transactionIndex": 0,
                        "transactionHash": b"\x02" * 32, "blockHash": b"\x32" * 32,
                        "logs": [], "gasUsed": 100000}
            def get_transaction(self, _txhash):
                return {"blockNumber": 12, "transactionIndex": 0,
                        "hash": b"\x02" * 32, "blockHash": b"\x32" * 32,
                        "to": app, "from": owner_key.address, "gas": 1000000}
        class View:
            address = app
            runtime = keccak(b"app")
            categories = {"silabs": {"category": hx(category), "family": hx(family), "policy": hx(policy)}}
            w3 = SimpleNamespace(eth=Eth())
            nonce = 5
            _hash = staticmethod(lambda v, _label: bytes.fromhex(v[2:]) if isinstance(v, str) else v)
            _address = staticmethod(lambda v, _label: v.lower())
            _ref = staticmethod(lambda h: {"blockHash": hx(h), "requireCanonical": True})
            def claim(self, _role, _entry, _member):
                return {"proof": b"proof", "context": context,
                        "request_abi": abi_encode(REQUEST_TYPES, request)}
            def _finalized_block(self, number, _hash, _label):
                return {"parentHash": b"\x31" * 32, "timestamp": 1000}, _hash
            def _code(self, address, _block):
                return b"app" if address.lower() == app.lower() else b"adapter"
            def _execute(self, _tx, _selected, _label):
                return request, b"proof", signed, b"", b"", context
            def _call(self, sig, _args, _block):
                if sig == "nonces(address)": return abi_encode(["uint256"], [self.nonce])
                if sig == "paused()": return abi_encode(["bool"], [False])
                if sig == "categories(bytes32)":
                    return abi_encode(["address", "bytes32", "bytes32", "bytes32", "bool", "bool"],
                                      [adapter, keccak(b"adapter"), family, policy, True, True])
                if sig == "members(bytes32)":
                    return abi_encode(["address", "bytes32", "uint64", "bool"],
                                      [owner_key.address, category, 1, False])
                if sig == "claimed(bytes32)": return abi_encode(["bool"], [True])
                raise AssertionError(sig)
            def _rpc_bytes(self, _method, params):
                selector = params[0]["data"][:10]
                if selector == hx(keccak(text="application()")[:4]):
                    return abi_encode(["address"], [app])
                if selector == hx(keccak(text="firmwareMeasurement()")[:4]):
                    return abi_encode(["bytes32"], [b"\x29" * 32])
                return abi_encode(["bool"], [True])
        view = View()
        replay = TlsFreshSilabsDuplicateClaimReplay(
            view, member, adapter, keccak(b"adapter"), b"\x28" * 32, b"\x29" * 32, 0x3001)
        case = {"baseline": {"role": "silabs", "member_id": hx(member),
                             "transaction_hash": first, "session_public": hx(b"\x04" + b"\x01" * 64)},
                "attempt": {"role": "silabs", "member_id": hx(member),
                            "transaction_hash": second}}
        with patch("common.silabs_admission.verify_admission_proof",
                   return_value=SimpleNamespace(member_id=member)):
            self.assertEqual(self.one("duplicate_claim", case,
                                      duplicate_claim_replay=replay).status, "PASS")
            view.nonce = 6
            result = self.one("duplicate_claim", case, duplicate_claim_replay=replay)
            self.assertEqual(result.status, "FAIL")
            self.assertIn("nonce is stale", result.detail)
            view.nonce = 5
            view.w3.eth.get_transaction_receipt = lambda txhash: ({"blockNumber": 10}
                if txhash == b"\x01" * 32 else {"status": 0, "blockNumber": 12,
                "transactionIndex": 1})
            self.assertEqual(self.one("duplicate_claim", case,
                                      duplicate_claim_replay=replay).status, "MISSING")


if __name__ == "__main__":
    unittest.main()
