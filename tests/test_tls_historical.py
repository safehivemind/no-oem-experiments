"""Test-only RPC fixture for the bounded historical TLS peer-state check."""
from dataclasses import replace
import hashlib
import json
from pathlib import Path
import unittest

from eth_abi import decode as abi_decode, encode as abi_encode
from eth_utils import keccak
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, utils

from common.protocol import decode_transcript, graffiti_digest, possession_message
from common.nft_metadata import expected_receipt_token_uri
from common.run_evidence import EXECUTE_TYPES, REQUEST_TYPE, TlsHistoricalPeerView, verify_run


ROOT = Path(__file__).resolve().parents[1]
MANIFEST = json.loads((ROOT / "config/experiment.json").read_text())
FIXTURE = json.loads((ROOT / "fixtures/protocol-v1.json").read_text())


class _Eth:
    chain_id = 11155111

    def __init__(self, fixture):
        self.fixture = fixture

    def get_block(self, identifier):
        f = self.fixture
        if identifier == "finalized":
            return {"number": f.finalized, "hash": bytes([0x55]) * 32}
        if identifier == f.finalized:
            return {"number": f.finalized, "hash": bytes([0x55]) * 32}
        if identifier == f.number:
            return {"number": f.number, "hash": f.block_hash, "timestamp": 1000}
        raise ValueError("unexpected block lookup")

    def get_transaction(self, tx_hash):
        return self.fixture.transaction

    def get_transaction_receipt(self, tx_hash):
        return self.fixture.receipt


class _Provider:
    def __init__(self, fixture):
        self.fixture = fixture
        self.calls = []

    def make_request(self, method, params):
        f = self.fixture
        self.calls.append((method, params))
        if params[-1] != {"blockHash": "0x" + f.block_hash.hex(),
                          "requireCanonical": True}:
            return {"error": {"code": -32000, "message": "unbound block"}}
        if f.reject_eip1898:
            return {"error": {"code": -32000, "message": "EIP-1898 unsupported"}}
        if method == "eth_getCode":
            address = params[0].lower()
            code = ({f.application.lower(): f.app_code, f.token: f.token_code,
                     f.nft: f.nft_code}.get(address, f.adapter_code))
            return {"result": "0x" + code.hex()}
        if method != "eth_call":
            return {"error": {"code": -32000, "message": "unexpected method"}}
        data = bytes.fromhex(params[0]["data"][2:])
        replies = {
            keccak(text="paused()")[:4]: abi_encode(["bool"], [False]),
            keccak(text="members(bytes32)")[:4]: abi_encode(
                ["address", "bytes32", "uint64", "bool"],
                [f.owner, f.category, 1000, f.revoked_at_selected]),
            keccak(text="categories(bytes32)")[:4]: abi_encode(
                ["address", "bytes32", "bytes32", "bytes32", "bool", "bool"],
                [f.adapter, keccak(f.adapter_code), f.family, f.policy, True, True]),
            keccak(text="isActive(bytes32)")[:4]: abi_encode(["bool"], [not f.revoked_at_selected]),
            keccak(text="memberSessionKeyHash(bytes32)")[:4]: abi_encode(
                ["bytes32"], [f.session_key_hash]),
            keccak(text="token()")[:4]: abi_encode(["address"], [f.token]),
            keccak(text="receipt()")[:4]: abi_encode(["address"], [f.nft]),
            keccak(text="owner()")[:4]: abi_encode(["address"], [f.governance_admin]),
            keccak(text="claimed(bytes32)")[:4]: abi_encode(["bool"], [True]),
            keccak(text="ownerOf(uint256)")[:4]: abi_encode(["address"], [f.owner]),
            keccak(text="categoryOf(uint256)")[:4]: abi_encode(["bytes32"], [f.metadata_category]),
            keccak(text="tokenURI(uint256)")[:4]: abi_encode(["string"], [f.metadata_uri]),
            keccak(text="sharedKeys(bytes32)")[:4]: abi_encode(
                ["uint256", "uint256", "bytes32", "bool"],
                [f.key_x, f.key_y, f.scope_bootstrap, True]),
            keccak(text="applicationKeys(bytes32)")[:4]: abi_encode(
                ["uint256", "uint256", "bytes32", "uint64", "bool"],
                [f.app_x, f.app_y, f.scope_bootstrap, f.app_epoch, f.app_committed]),
        }
        if data[:4] not in replies:
            return {"error": {"code": -32000, "message": "unexpected selector"}}
        return {"result": "0x" + replies[data[:4]].hex()}


class _Web3:
    def __init__(self, fixture):
        self.eth = _Eth(fixture)
        self.provider = _Provider(fixture)


class _Fixture:
    def __init__(self):
        self.number = 100
        self.finalized = 120
        self.block_hash = bytes([0x44]) * 32
        self.application = MANIFEST["contracts"]["application"]["address"]
        self.app_code = b"\x60\x01\x60\x00"
        self.adapter_code = b"\x60\x02\x60\x00"
        self.adapter = "0x" + "ab" * 20
        self.owner = "0x" + "cd" * 20
        self.governance_admin = "0x" + "98" * 20
        planned = MANIFEST["planned_categories"]["pixel"]
        self.category = bytes.fromhex(planned["category"][2:])
        self.family = bytes.fromhex(planned["family"][2:])
        self.policy = bytes.fromhex(planned["policy"][2:])
        self.member = bytes([0x31]) * 32
        self.metadata_category = self.category
        self.metadata_uri = expected_receipt_token_uri(self.member, self.category)
        self.session_key_hash = keccak(bytes.fromhex(FIXTURE["identity_p256_public_hex"]))
        self.revoked_at_selected = False
        self.revoked_later = True  # deliberately unused: history is not latest state
        self.reject_eip1898 = False
        self.token = "0x" + "a1" * 20
        self.nft = "0x" + "a2" * 20
        self.token_code = b"\x60\x03\x60\x00"
        self.nft_code = b"\x60\x04\x60\x00"
        self.tx_hash = bytes([0x99]) * 32
        self.custody_private = ec.derive_private_key(11, ec.SECP256R1())
        self.application_private = ec.derive_private_key(13, ec.SECP256R1())
        self.custody_public = self.custody_private.public_key().public_bytes(
            serialization.Encoding.X962, serialization.PublicFormat.UncompressedPoint)
        self.application_public = self.application_private.public_key().public_bytes(
            serialization.Encoding.X962, serialization.PublicFormat.UncompressedPoint)
        self.key_x = int.from_bytes(self.custody_public[1:33], "big")
        self.key_y = int.from_bytes(self.custody_public[33:], "big")
        self.app_x = int.from_bytes(self.application_public[1:33], "big")
        self.app_y = int.from_bytes(self.application_public[33:], "big")
        self.app_epoch = 1
        self.app_committed = True
        self.scope_bootstrap = self.member
        self.make_claim()

    @staticmethod
    def sign(private, digest):
        der = private.sign(digest, ec.ECDSA(utils.Prehashed(hashes.SHA256())))
        r, s = utils.decode_dss_signature(der)
        return r.to_bytes(32, "big") + s.to_bytes(32, "big")

    def make_scope(self, kind="bootstrap", scope=None):
        scope = self.category if scope is None else scope
        action = 2 if kind == "bootstrap" else 3
        envelope = bytes(range(60)) if kind == "receipt" else None
        digest = hashlib.sha256(envelope).digest() if envelope is not None else bytes(32)
        self.scope_bootstrap = self.member if kind == "bootstrap" else bytes([0x42]) * 32
        request_type = "(uint8,bytes32,address,address,bytes32,uint256,uint64,bytes32,uint64,uint256,uint256,bytes32,uint256,uint256)"
        arg_types = [request_type, "bytes", "bytes", "bytes", "bytes"]
        request = (action, self.category, self.owner, "0x" + "ef" * 20,
                   self.session_key_hash, 0, 1010, scope, 1,
                   self.key_x, self.key_y, digest, self.app_x, self.app_y)
        context = keccak(abi_encode(["string", "uint256", "address", request_type],
                                    ["NO_OEM_APPLICATION_V1", 11155111, self.application, request]))
        group_sig = self.sign(self.custody_private, context)
        app_digest = graffiti_digest(possession_message(context), 11155111,
                                     bytes.fromhex(self.application[2:]), scope, 1)
        app_sig = self.sign(self.application_private, app_digest)
        selector = keccak(text="execute(" + ",".join(arg_types) + ")")[:4]
        self.transaction["input"] = selector + abi_encode(arg_types, [request, b"proof", b"signature", group_sig, app_sig])
        def topic_address(value):
            return bytes.fromhex(value[2:]).rjust(32, b"\x00")
        def log(topics, data=b""):
            return {"address": self.application, "topics": topics, "data": data}
        self.logs = [log([keccak(text="Checked(bytes32,bytes32,address,bytes32,bytes32)"),
                          self.member, self.category, topic_address(self.owner)],
                         abi_encode(["bytes32", "bytes32"], [context, self.session_key_hash]))]
        if kind == "bootstrap":
            self.logs.extend([
                log([keccak(text="Bootstrapped(bytes32,bytes32,uint256,uint256)"), scope, self.member],
                    abi_encode(["uint256", "uint256"], [self.key_x, self.key_y])),
                log([keccak(text="ApplicationKeyCommitted(bytes32,bytes32,uint64,uint256,uint256)"),
                     scope, self.member], abi_encode(["uint64", "uint256", "uint256"], [1, self.app_x, self.app_y])),
            ])
        else:
            self.logs.append(log([keccak(text="KeyReceipt(bytes32,bytes32,bytes32,bytes32)"),
                                  scope, self.member], abi_encode(["bytes32", "bytes32"], [digest, context])))
        for index, item in enumerate(self.logs):
            item.update(transactionHash=self.tx_hash, blockHash=self.block_hash,
                        blockNumber=self.number, transactionIndex=3,
                        logIndex=11 + index, removed=False)
        self.receipt["logs"] = self.logs
        result = {"participant": "pixel", "action": kind, "scope": "0x" + scope.hex(),
                  "epoch": 1, "custody_public_key": "0x" + self.custody_public.hex(),
                  "application_public_key": "0x" + self.application_public.hex(),
                  "chain_evidence": {"transaction_hash": "0x" + self.tx_hash.hex()}}
        if envelope is not None:
            result["envelope"] = "0x" + envelope.hex()
            result["envelope_digest"] = "0x" + digest.hex()
        return result

    def make_claim(self):
        request_type = "(uint8,bytes32,address,address,bytes32,uint256,uint64,bytes32,uint64,uint256,uint256,bytes32,uint256,uint256)"
        arg_types = [request_type, "bytes", "bytes", "bytes", "bytes"]
        request = (1, self.category, self.owner, "0x" + "ef" * 20,
                   self.session_key_hash, 0, 1010, bytes(32), 1, 0, 0, bytes(32), 0, 0)
        selector = keccak(text="execute(" + ",".join(arg_types) + ")")[:4]
        calldata = selector + abi_encode(arg_types, [request, b"proof", b"signature", b"", b""])
        context = keccak(abi_encode(["string", "uint256", "address", request_type],
                                    ["NO_OEM_APPLICATION_V1", 11155111, self.application, request]))
        def topic_address(value):
            return bytes.fromhex(value[2:]).rjust(32, b"\x00")
        def log(address, topics, data=b""):
            return {"address": address, "topics": topics, "data": data}
        transfer = keccak(text="Transfer(address,address,uint256)")
        self.logs = [
            log(self.application, [keccak(text="Checked(bytes32,bytes32,address,bytes32,bytes32)"),
                                   self.member, self.category, topic_address(self.owner)],
                abi_encode(["bytes32", "bytes32"], [context, self.session_key_hash])),
            log(self.nft, [transfer, bytes(32), topic_address(self.owner), self.member]),
            log(self.token, [transfer, topic_address(self.application), topic_address(self.owner)],
                abi_encode(["uint256"], [10**18])),
            log(self.application, [keccak(text="Claimed(bytes32,address)"),
                                   self.member, topic_address(self.owner)]),
        ]
        for index, item in enumerate(self.logs):
            item.update(transactionHash=self.tx_hash, blockHash=self.block_hash,
                        blockNumber=self.number, transactionIndex=3,
                        logIndex=11 + index, removed=False)
        self.transaction = {"hash": self.tx_hash, "to": self.application,
                            "from": self.owner, "input": calldata,
                            "blockNumber": self.number, "blockHash": self.block_hash,
                            "transactionIndex": 3}
        self.receipt = {"transactionHash": self.tx_hash, "status": 1,
                        "blockNumber": self.number, "blockHash": self.block_hash,
                        "transactionIndex": 3, "logs": self.logs}

    def manifest(self):
        value = json.loads(json.dumps(MANIFEST))
        value["contracts"]["application"]["runtime_keccak"] = "0x" + keccak(self.app_code).hex()
        value["contracts"]["application"]["claim_assets"] = {
            "token": {"address": self.token, "runtime_keccak": "0x" + keccak(self.token_code).hex()},
            "receipt": {"address": self.nft, "runtime_keccak": "0x" + keccak(self.nft_code).hex()},
        }
        return value

    def transcript(self):
        base = decode_transcript(bytes.fromhex(FIXTURE["encoded_hex"]))
        return replace(base, application=bytes.fromhex(self.application[2:]),
                       sender_member=self.member, sender_category=self.category,
                       policy_block_number=self.number, policy_block_hash=self.block_hash,
                       expiry=1900000000)


class TlsHistoricalPeerTests(unittest.TestCase):
    def setUp(self):
        self.f = _Fixture()
        self.w = _Web3(self.f)
        self.view = TlsHistoricalPeerView(self.w, self.f.manifest())

    def test_selected_finalized_block_binds_all_state_calls_and_preserves_history(self):
        state = self.view.resolve_active(self.f.member, self.f.transcript())
        self.assertEqual(state.session_key_hash, self.f.session_key_hash)
        self.assertEqual(state.category, self.f.category)
        self.assertTrue(self.f.revoked_later)  # no latest-state veto on a past decision
        self.assertGreaterEqual(len(self.w.provider.calls), 7)
        self.assertTrue(all(params[-1] == {"blockHash": "0x" + self.f.block_hash.hex(),
                                              "requireCanonical": True}
                            for _, params in self.w.provider.calls))

    def test_wrong_hash_unfinalized_block_and_missing_eip1898_fail_closed(self):
        with self.assertRaisesRegex(ValueError, "canonical"):
            self.view.resolve_active(self.f.member,
                                     replace(self.f.transcript(), policy_block_hash=bytes(32)))
        self.f.finalized = 99
        with self.assertRaisesRegex(ValueError, "finalized"):
            self.view.resolve_active(self.f.member, self.f.transcript())
        self.f.finalized = 120
        self.f.reject_eip1898 = True
        with self.assertRaisesRegex(ValueError, "historical block-hash"):
            self.view.resolve_active(self.f.member, self.f.transcript())

    def test_changed_runtime_policy_revocation_and_key_hash_reject(self):
        self.f.app_code = b"\x00"
        with self.assertRaisesRegex(ValueError, "runtime"):
            self.view.resolve_active(self.f.member, self.f.transcript())
        self.f.app_code = b"\x60\x01\x60\x00"
        self.f.revoked_at_selected = True
        with self.assertRaisesRegex(ValueError, "inactive"):
            self.view.resolve_active(self.f.member, self.f.transcript())
        self.f.revoked_at_selected = False
        self.f.session_key_hash = bytes(32)
        with self.assertRaisesRegex(ValueError, "peer key hash"):
            self.view.resolve_active(self.f.member, self.f.transcript())

    def test_finalized_claim_checks_calldata_logs_assets_and_historical_owner(self):
        # A later revoke in the same block cannot undo the successful receipt.
        self.f.revoked_at_selected = True
        replayed = self.view.claim("pixel", {"chain_evidence": {
            "transaction_hash": "0x" + self.f.tx_hash.hex(),
            "verified": False}}, self.f.member)
        decoded = abi_decode(EXECUTE_TYPES, self.f.transaction["input"][4:])
        self.assertEqual(replayed["request_abi"], abi_encode([REQUEST_TYPE], [decoded[0]]))
        self.assertEqual(replayed["proof"], decoded[1])
        self.assertEqual(replayed["member_signature"], decoded[2])
        self.assertEqual(replayed["block_hash"], self.f.block_hash)
        self.assertEqual(replayed["block_timestamp"], 1000)
        self.assertIn("pixel", self.view.metadata_results)
        metadata_calls = [params for method, params in self.w.provider.calls
                          if method == "eth_call" and params[0]["to"] == self.f.nft]
        self.assertEqual(len(metadata_calls), 3)  # owner, category and tokenURI
        self.assertTrue(self.f.revoked_later)
        self.assertTrue(all(params[-1] == {"blockHash": "0x" + self.f.block_hash.hex(),
                                              "requireCanonical": True}
                            for _, params in self.w.provider.calls))

    def test_claim_receipt_metadata_category_and_uri_fail_closed(self):
        reference = {"chain_evidence": {"transaction_hash": "0x" + self.f.tx_hash.hex()}}
        self.f.metadata_category = bytes(32)
        self.assertEqual(self.view.claim("pixel", reference, self.f.member)["proof"], b"proof")
        self.assertIn("categoryOf differs", self.view.metadata_failures["pixel"])
        self.assertIn("pixel", self.view.metadata_failures)
        self.f.metadata_category = self.f.category
        self.f.metadata_uri = expected_receipt_token_uri(self.f.member, bytes(32))
        self.assertEqual(self.view.claim("pixel", reference, self.f.member)["proof"], b"proof")
        self.assertIn("tokenURI", self.view.metadata_failures["pixel"])

    def test_unavailable_metadata_rpc_is_missing_without_erasing_claim(self):
        reference = {"chain_evidence": {"transaction_hash": "0x" + self.f.tx_hash.hex()}}
        original = self.w.provider.make_request

        def unavailable(method, params):
            if method == "eth_call" and params[0]["data"].startswith(
                    "0x" + keccak(text="tokenURI(uint256)")[:4].hex()):
                return {"error": {"code": -32000, "message": "historical state unavailable"}}
            return original(method, params)

        self.w.provider.make_request = unavailable
        self.assertEqual(self.view.claim("pixel", reference, self.f.member)["proof"], b"proof")
        self.assertIn("pixel", self.view.metadata_missing)
        self.assertNotIn("pixel", self.view.metadata_failures)

        self.w.provider.make_request = lambda method, params: (
            {"result": "0x00", "error": {"code": -32000, "message": "bad shape"}}
            if method == "eth_call" and params[0]["data"].startswith(
                "0x" + keccak(text="tokenURI(uint256)")[:4].hex())
            else original(method, params))
        self.view.claim("pixel", reference, self.f.member)
        self.assertIn("pixel", self.view.metadata_failures)

        self.w.provider.make_request = lambda method, params: (
            {"result": "0xzz"} if method == "eth_call" and
            params[0]["data"].startswith(
                "0x" + keccak(text="tokenURI(uint256)")[:4].hex())
            else original(method, params))
        self.view.claim("pixel", reference, self.f.member)
        self.assertIn("malformed hex", self.view.metadata_failures["pixel"])

    def test_supplied_receipt_cannot_override_failed_rpc_tx_or_noncanonical_calldata(self):
        ref = {"chain_evidence": {"transaction_hash": "0x" + self.f.tx_hash.hex(),
                                  "receipt": {"status": 1, "verified": True}}}
        self.f.receipt["status"] = True
        with self.assertRaisesRegex(ValueError, "failed"):
            self.view.claim("pixel", ref, self.f.member)
        self.f.receipt["status"] = 1
        self.f.receipt["blockHash"] = bytes(32)
        with self.assertRaisesRegex(ValueError, "block hash"):
            self.view.claim("pixel", ref, self.f.member)
        self.f.receipt["blockHash"] = self.f.block_hash
        self.f.transaction["input"] += b"\x00"
        with self.assertRaisesRegex(ValueError, "noncanonical"):
            self.view.claim("pixel", ref, self.f.member)

    def test_wrong_member_recipient_destination_and_transfer_reject(self):
        ref = {"chain_evidence": {"transaction_hash": "0x" + self.f.tx_hash.hex()}}
        with self.assertRaisesRegex(ValueError, "log"):
            self.view.claim("pixel", ref, bytes([0x30]) * 32)
        self.f.transaction["to"] = self.f.nft
        with self.assertRaisesRegex(ValueError, "destination"):
            self.view.claim("pixel", ref, self.f.member)
        self.f.transaction["to"] = self.f.application
        self.f.logs[2]["data"] = abi_encode(["uint256"], [2 * 10**18])
        with self.assertRaisesRegex(ValueError, "token log"):
            self.view.claim("pixel", ref, self.f.member)
        self.f.logs[2]["data"] = abi_encode(["uint256"], [10**18])
        self.f.logs[1]["topics"][2] = bytes([0x55]) * 32
        with self.assertRaisesRegex(ValueError, "nft log"):
            self.view.claim("pixel", ref, self.f.member)

    def test_wrong_claim_action_category_and_context_reject(self):
        ref = {"chain_evidence": {"transaction_hash": "0x" + self.f.tx_hash.hex()}}
        request_type = "(uint8,bytes32,address,address,bytes32,uint256,uint64,bytes32,uint64,uint256,uint256,bytes32,uint256,uint256)"
        types = [request_type, "bytes", "bytes", "bytes", "bytes"]
        calldata = self.f.transaction["input"]
        args = list(abi_decode(types, calldata[4:]))
        request = list(args[0])
        request[0] = 0
        args[0] = tuple(request)
        self.f.transaction["input"] = calldata[:4] + abi_encode(types, args)
        with self.assertRaisesRegex(ValueError, "execute Claim"):
            self.view.claim("pixel", ref, self.f.member)
        self.f.transaction["input"] = calldata
        request[0] = 1
        request[1] = bytes([0x77]) * 32
        args[0] = tuple(request)
        self.f.transaction["input"] = calldata[:4] + abi_encode(types, args)
        with self.assertRaisesRegex(ValueError, "execute Claim"):
            self.view.claim("pixel", ref, self.f.member)
        self.f.transaction["input"] = calldata
        self.f.logs[0]["data"] = abi_encode(["bytes32", "bytes32"], [bytes(32), self.f.session_key_hash])
        with self.assertRaisesRegex(ValueError, "checked log"):
            self.view.claim("pixel", ref, self.f.member)

    def test_receipt_log_provenance_rejects_moved_removed_or_duplicate_logs(self):
        ref = {"chain_evidence": {"transaction_hash": "0x" + self.f.tx_hash.hex()}}
        self.f.logs[0]["transactionHash"] = bytes([0x88]) * 32
        with self.assertRaisesRegex(ValueError, "provenance"):
            self.view.claim("pixel", ref, self.f.member)
        self.f.logs[0]["transactionHash"] = self.f.tx_hash
        self.f.logs[0]["removed"] = True
        with self.assertRaisesRegex(ValueError, "provenance"):
            self.view.claim("pixel", ref, self.f.member)
        self.f.logs[0]["removed"] = False
        self.f.logs[1]["logIndex"] = self.f.logs[0]["logIndex"]
        with self.assertRaisesRegex(ValueError, "provenance"):
            self.view.claim("pixel", ref, self.f.member)

    def test_child_pin_and_unfinalized_claim_reject(self):
        ref = {"chain_evidence": {"transaction_hash": "0x" + self.f.tx_hash.hex()}}
        self.f.token_code = b"\x00"
        with self.assertRaisesRegex(ValueError, "child address/runtime"):
            self.view.claim("pixel", ref, self.f.member)
        self.f.token_code = b"\x60\x03\x60\x00"
        self.f.token = "0x" + "b1" * 20
        with self.assertRaisesRegex(ValueError, "child address/runtime"):
            self.view.claim("pixel", ref, self.f.member)
        self.f.token = "0x" + "a1" * 20
        self.f.finalized = 99
        with self.assertRaisesRegex(ValueError, "finalized"):
            self.view.claim("pixel", ref, self.f.member)

    def test_scope_bootstrap_and_receipt_bind_possession_and_commitments(self):
        category = self.f.make_scope("bootstrap")
        self.f.revoked_at_selected = True  # possible later same-block revoke
        self.view.scope_action(category, self.f.member, self.f.category)
        overall = self.f.make_scope("receipt", bytes(32))
        self.view.scope_action(overall, self.f.member, bytes(32))
        self.assertTrue(all(params[-1] == {"blockHash": "0x" + self.f.block_hash.hex(),
                                              "requireCanonical": True}
                            for _, params in self.w.provider.calls))

    def test_scope_wrong_action_scope_and_member_log_reject(self):
        entry = self.f.make_scope("bootstrap")
        with self.assertRaisesRegex(ValueError, "log"):
            self.view.scope_action(entry, bytes([0x52]) * 32, self.f.category)
        with self.assertRaisesRegex(ValueError, "identity/reference"):
            self.view.scope_action(entry, self.f.member, bytes(32))
        self.f.logs[1]["topics"][1] = bytes(32)
        with self.assertRaisesRegex(ValueError, "bootstrap log"):
            self.view.scope_action(entry, self.f.member, self.f.category)
        self.f.make_scope("bootstrap")
        types = ["(uint8,bytes32,address,address,bytes32,uint256,uint64,bytes32,uint64,uint256,uint256,bytes32,uint256,uint256)",
                 "bytes", "bytes", "bytes", "bytes"]
        data = self.f.transaction["input"]
        args = list(abi_decode(types, data[4:]))
        request = list(args[0]); request[0] = 3; args[0] = tuple(request)
        self.f.transaction["input"] = data[:4] + abi_encode(types, args)
        with self.assertRaisesRegex(ValueError, "execute request"):
            self.view.scope_action(entry, self.f.member, self.f.category)

    def test_scope_bad_possession_context_or_distinct_keys_reject(self):
        entry = self.f.make_scope("bootstrap")
        calldata = self.f.transaction["input"]
        types = ["(uint8,bytes32,address,address,bytes32,uint256,uint64,bytes32,uint64,uint256,uint256,bytes32,uint256,uint256)",
                 "bytes", "bytes", "bytes", "bytes"]
        args = list(abi_decode(types, calldata[4:]))
        args[4] = b"\x00" * 64
        self.f.transaction["input"] = calldata[:4] + abi_encode(types, args)
        with self.assertRaisesRegex(ValueError, "possession signatures"):
            self.view.scope_action(entry, self.f.member, self.f.category)
        self.f.transaction["input"] = calldata
        entry["application_public_key"] = entry["custody_public_key"]
        with self.assertRaisesRegex(ValueError, "public keys"):
            self.view.scope_action(entry, self.f.member, self.f.category)

    def test_scope_receipt_envelope_and_commitment_mismatch_reject(self):
        entry = self.f.make_scope("receipt", bytes(32))
        entry["envelope"] = "0x" + (bytes([0x55]) * 60).hex()
        with self.assertRaisesRegex(ValueError, "envelope digest"):
            self.view.scope_action(entry, self.f.member, bytes(32))
        entry = self.f.make_scope("receipt", bytes(32))
        self.f.app_x += 1
        with self.assertRaisesRegex(ValueError, "commitments"):
            self.view.scope_action(entry, self.f.member, bytes(32))

    def test_bootstrap_member_may_later_submit_receipt_for_recovery(self):
        entry = self.f.make_scope("receipt", bytes(32))
        self.f.scope_bootstrap = self.f.member
        self.view.scope_action(entry, self.f.member, bytes(32))

    def test_envelope_digest_alone_does_not_establish_donor_transfer(self):
        from tests.test_run_evidence import sample_run
        record, _, _, _ = sample_run()
        for entry in record["scope_actions"]:
            if entry["action"] == "receipt":
                entry["transfer_evidence"] = {"verified": True}
        result = verify_run(record)
        missing = [check for check in result.checks
                   if check.name.endswith("donor transfer") and check.status == "MISSING"]
        self.assertEqual(len(missing), 2)

    def graffiti_reference(self):
        return {"participant": "pixel", "category_key": "0x" + self.f.application_public.hex(),
                "overall_key": "0x" + self.f.application_public.hex(),
                "chain_evidence": {"block_number": self.f.number,
                                   "block_hash": "0x" + self.f.block_hash.hex()}}

    def test_historical_graffiti_keys_use_pinned_block_and_survive_revocation(self):
        self.f.revoked_at_selected = True
        result = self.graffiti_reference()
        self.assertEqual(self.view.application_key(result, self.f.category, 1), self.f.application_public)
        self.assertEqual(self.view.application_key(result, bytes(32), 1), self.f.application_public)
        self.assertTrue(all(params[-1] == {"blockHash": "0x" + self.f.block_hash.hex(),
                                              "requireCanonical": True}
                            for _, params in self.w.provider.calls))

    def test_historical_graffiti_rejects_wrong_scope_key_epoch_and_block_runtime(self):
        result = self.graffiti_reference()
        with self.assertRaisesRegex(ValueError, "scope"):
            self.view.application_key(result, bytes([0x77]) * 32, 1)
        with self.assertRaisesRegex(ValueError, "epoch"):
            self.view.application_key(result, self.f.category, 2)
        result["category_key"] = "0x" + self.f.custody_public.hex()
        with self.assertRaisesRegex(ValueError, "recorded key"):
            self.view.application_key(result, self.f.category, 1)
        result = self.graffiti_reference()
        result["chain_evidence"]["block_hash"] = "0x" + bytes(32).hex()
        with self.assertRaisesRegex(ValueError, "canonical"):
            self.view.application_key(result, self.f.category, 1)
        result = self.graffiti_reference()
        self.f.app_code = b"\x00"
        with self.assertRaisesRegex(ValueError, "runtime"):
            self.view.application_key(result, self.f.category, 1)

    def test_historical_graffiti_rejects_uncommitted_or_wrong_key_epoch(self):
        result = self.graffiti_reference()
        self.f.app_epoch = 2
        with self.assertRaisesRegex(ValueError, "not committed"):
            self.view.application_key(result, self.f.category, 1)


if __name__ == "__main__":
    unittest.main()
