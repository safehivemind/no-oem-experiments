"""Offline exact-call replay against the historical peer-view fixture."""
import json
import unittest
from web3 import Web3

from common.rpc_archive import MAX_REQUEST, METHODS, RecordingProvider, ReplayProvider
from common.run_evidence import TlsHistoricalPeerView
from tests.test_tls_historical import _Fixture, _Provider


def _wire(value):
    if isinstance(value, bytes):
        return "0x" + value.hex()
    if isinstance(value, list):
        return [_wire(v) for v in value]
    if isinstance(value, dict):
        return {key: (hex(item) if key in {"number", "timestamp", "blockNumber",
                                                "transactionIndex", "logIndex", "status"}
                      and type(item) is int else _wire(item))
                for key, item in value.items()}
    return value


class _RawFixtureProvider:
    """Convert the existing test chain's Web3-shaped values to raw RPC replies."""

    def __init__(self, fixture):
        self.fixture = fixture
        self.calls = []
        self.state = _Provider(fixture)

    def make_request(self, method, params):
        self.calls.append((method, params))
        f = self.fixture
        if method == "eth_chainId":
            return {"jsonrpc": "2.0", "id": len(self.calls), "result": hex(11155111)}
        if method == "eth_getBlockByNumber":
            number = f.finalized if params[0] == "finalized" else int(params[0], 16)
            if number == f.finalized:
                block = {"number": number, "hash": bytes([0x55]) * 32, "timestamp": 1000}
            elif number == f.number:
                block = {"number": number, "hash": f.block_hash, "timestamp": 1000}
            else:
                return {"result": None}
            return {"jsonrpc": "2.0", "id": len(self.calls), "result": _wire(block)}
        if method == "eth_getTransactionByHash":
            return {"jsonrpc": "2.0", "id": len(self.calls), "result": _wire(f.transaction)}
        if method == "eth_getTransactionReceipt":
            return {"jsonrpc": "2.0", "id": len(self.calls), "result": _wire(f.receipt)}
        return {"jsonrpc": "2.0", "id": len(self.calls),
                **self.state.make_request(method, params)}


class RpcArchiveTests(unittest.TestCase):
    def setUp(self):
        self.fixture = _Fixture()
        self.delegate = _RawFixtureProvider(self.fixture)
        self.recorder = RecordingProvider(self.delegate)

    def _record_claim_and_state(self):
        view = TlsHistoricalPeerView(Web3(self.recorder), self.fixture.manifest())
        state = view.resolve_active(self.fixture.member, self.fixture.transcript())
        claim = view.claim("pixel", {"chain_evidence": {
            "transaction_hash": "0x" + self.fixture.tx_hash.hex()}}, self.fixture.member)
        return state, claim, view

    def test_real_web3_provider_round_trip_normalizes_transaction_and_logs(self):
        first = TlsHistoricalPeerView(Web3(self.recorder), self.fixture.manifest())
        state = first.resolve_active(self.fixture.member, self.fixture.transcript())
        reference = {"chain_evidence": {"transaction_hash": "0x" + self.fixture.tx_hash.hex()}}
        claim = first.claim("pixel", reference, self.fixture.member)
        tape = self.recorder.to_bytes()
        self.assertEqual(tape, ReplayProvider.from_bytes(tape).to_bytes())
        self.assertEqual({method for method, _params in self.delegate.calls}, METHODS)
        calls_before_replay = len(self.delegate.calls)
        replay = ReplayProvider.from_bytes(tape)
        second = TlsHistoricalPeerView(Web3(replay), self.fixture.manifest())
        self.assertEqual(second.resolve_active(self.fixture.member, self.fixture.transcript()), state)
        self.assertEqual(second.claim("pixel", reference, self.fixture.member), claim)
        self.assertEqual(second.metadata_results, first.metadata_results)
        replay.assert_all_used()
        self.assertEqual(len(self.delegate.calls), calls_before_replay)

    def test_missing_unknown_and_unused_calls_fail_closed(self):
        self._record_claim_and_state()
        replay = ReplayProvider.from_bytes(self.recorder.to_bytes())
        with self.assertRaisesRegex(ValueError, "missing exact request"):
            replay.make_request("eth_getTransactionByHash", ["0x" + "00" * 32])
        with self.assertRaisesRegex(ValueError, "unsupported"):
            replay.make_request("eth_blockNumber", [])
        with self.assertRaisesRegex(ValueError, "unused"):
            replay.assert_all_used()

    def test_conflicts_duplicate_keys_and_wrong_chain_rejected(self):
        self.recorder.make_request("eth_chainId", [])
        self.assertRaisesRegex(ValueError, "chain", ReplayProvider.from_bytes,
                               self.recorder.to_bytes(), expected_chain_id=1)
        obj = json.loads(self.recorder.to_bytes())
        obj["entries"].append(dict(obj["entries"][0]))
        obj["entries"][-1]["response"] = {"result": "0x1"}
        with self.assertRaisesRegex(ValueError, "conflicting duplicate"):
            ReplayProvider.from_bytes((json.dumps(obj, sort_keys=True, separators=(",", ":")) + "\n").encode())
        with self.assertRaisesRegex(ValueError, "duplicate archive JSON key"):
            ReplayProvider.from_bytes(b'{"schema":1,"schema":2}')
        self.delegate.make_request = lambda _method, _params: {"result": "0x1"}
        with self.assertRaisesRegex(ValueError, "chain ID differs"):
            self.recorder.make_request("eth_chainId", [])

    def test_transport_ids_can_change_but_result_and_finalized_head_cannot(self):
        first = self.recorder.make_request("eth_chainId", [])
        second = self.recorder.make_request("eth_chainId", [])
        self.assertNotEqual(first["id"], second["id"])
        self.recorder.make_request("eth_getBlockByNumber", ["finalized", False])
        self.fixture.finalized += 1
        with self.assertRaisesRegex(ValueError, "conflicting repeated"):
            self.recorder.make_request("eth_getBlockByNumber", ["finalized", False])
        self.assertEqual(len(self.recorder.entries), 2)
        self.delegate.make_request = lambda _method, _params: {"jsonrpc": "2.0", "id": 99,
                                                               "result": "0xaa36a8"}
        with self.assertRaisesRegex(ValueError, "chain ID differs"):
            self.recorder.make_request("eth_chainId", [])

    def test_errors_preserved_and_bounds(self):
        self.recorder.make_request("eth_chainId", [])
        error = {"jsonrpc": "2.0", "id": 9, "error": {"code": -32000,
                                                    "message": "EIP-1898 unsupported"}}
        self.delegate.make_request = lambda _method, _params: error
        params = [{"to": self.fixture.application, "data": "0x12345678"},
                  {"blockHash": "0x" + self.fixture.block_hash.hex(),
                   "requireCanonical": True}]
        self.assertEqual(self.recorder.make_request("eth_call", params), error)
        self.delegate.make_request = lambda _method, _params: {
            "jsonrpc": "2.0", "id": 10, "error": {"code": -32001, "message": "different failure"}}
        with self.assertRaisesRegex(ValueError, "conflicting repeated"):
            self.recorder.make_request("eth_call", params)
        replay = ReplayProvider.from_bytes(self.recorder.to_bytes())
        self.assertEqual(replay.make_request("eth_call", params)["error"], error["error"])
        with self.assertRaisesRegex(ValueError, "oversized"):
            replay.make_request("eth_call", [{"data": "0x" + "ab" * MAX_REQUEST}, params[1]])
        with self.assertRaisesRegex(ValueError, "oversized"):
            ReplayProvider.from_bytes(b" " * (16 * 1024 * 1024 + 2))
        with self.assertRaisesRegex(ValueError, "canonical serialization"):
            ReplayProvider.from_bytes(self.recorder.to_bytes().replace(b'"entries":', b' "entries":', 1))


if __name__ == "__main__":
    unittest.main()
