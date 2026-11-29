"""Synthetic raw Base KMS event archive; no network or old app is trusted here."""
import copy
import unittest

from eth_abi import encode
from eth_utils import keccak

from common import dstack_base_history as history


def hx(value):
    return "0x" + value.hex()


def fixture():
    app, manager, owner, impl = (bytes([n]) * 20 for n in (1, 2, 3, 4))
    compose, device = bytes([5]) * 32, bytes([6]) * 32
    hashes = [hx(bytes([n]) * 32) for n in (7, 8, 9)]
    blocks = [100, 110, 120]
    block_hashes = [hx(bytes([n]) * 32) for n in (10, 11, 12)]
    pins = dict(chain_id=8453, app_id=hx(app), kms_manager=hx(manager),
                kms_root=hx(bytes([14]) * 20), kms_manager_runtime_keccak=hx(keccak(b"manager")),
                compose_hash=hx(compose),
                device_id=hx(device), app_implementation=hx(impl),
                app_implementation_runtime_keccak=hx(keccak(b"implementation")),
                creation_txid=hashes[0], creation_block=100,
                checkpoint_block=130, checkpoint_hash=hx(bytes([13]) * 32))
    creation_input = history.FACTORY + encode(["address", "bool", "bool", "bytes32", "bytes32"],
                                              [hx(owner), False, False, device, compose])
    inputs = [creation_input, history.DISABLE, history.RENOUNCE]
    logs = []

    def event(index, name, value=b"", indexed=()):
        topic = next(topic for topic, candidate in history.EVENTS.items() if candidate == name)
        log = dict(address=hx(app), blockNumber=blocks[index], blockHash=block_hashes[index],
                   transactionHash=hashes[index], transactionIndex=0, logIndex=len(logs),
                   topics=[hx(topic), *(hx(bytes(12) + v) for v in indexed)], data=hx(value))
        logs.append(log)

    event(0, "Upgraded", indexed=(impl,))
    event(0, "DeviceAdded", device)
    event(0, "ComposeHashAdded", compose)
    event(0, "OwnershipTransferred", indexed=(bytes(20), owner))
    event(0, "Initialized", encode(["uint64"], [1]))
    event(1, "UpgradesDisabled")
    event(2, "OwnershipTransferred", indexed=(owner, bytes(20)))
    txs, receipts = {}, {}
    for i, txid in enumerate(hashes):
        txs[txid] = dict(hash=txid, **{"from": hx(owner), "to": hx(manager if i == 0 else app)},
                         input=hx(inputs[i]), chainId=8453, value=0)
        receipts[txid] = dict(transactionHash=txid, blockNumber=blocks[i], blockHash=block_hashes[i],
                             status=1, logs=[item for item in logs if item["transactionHash"] == txid])
    archive = dict(chain_id=8453, from_block=100, to_block=130,
                   checkpoint_hash=pins["checkpoint_hash"], creation_prior_code="0x",
                   creation_code="0x6000", implementation_runtime=hx(b"implementation"),
                   manager_runtime=hx(b"manager"),
                   logs=logs, transactions=txs, receipts=receipts)
    return pins, archive


class OfflineTests(unittest.TestCase):
    def test_replay_is_consistent_but_coverage_missing(self):
        pins, archive = fixture()
        self.assertEqual(history.check_offline(pins, archive)["status"], "MISSING")

    def test_prelock_policy_is_reviewable_without_claiming_lock(self):
        pins, archive = fixture()
        pins["expected_state"] = "prelock"
        archive["logs"] = archive["logs"][:5]
        archive["transactions"] = {pins["creation_txid"]: archive["transactions"][pins["creation_txid"]]}
        archive["receipts"] = {pins["creation_txid"]: archive["receipts"][pins["creation_txid"]]}
        self.assertIn("prelock", history.check_offline(pins, archive)["detail"])
        altered = copy.deepcopy(archive)
        altered["logs"].append(fixture()[1]["logs"][5])
        with self.assertRaisesRegex(ValueError, "transaction/receipt set"):
            history.check_offline(pins, altered)

    def test_foreign_compose_then_removed_is_rejected(self):
        pins, archive = fixture()
        archive["logs"][2]["data"] = hx(bytes([99]) * 32)
        archive["receipts"][pins["creation_txid"]]["logs"][2]["data"] = archive["logs"][2]["data"]
        with self.assertRaisesRegex(ValueError, "foreign compose"):
            history.check_offline(pins, archive)

    def test_omitted_receipt_log_is_rejected(self):
        pins, archive = fixture()
        archive["logs"].pop(2)
        with self.assertRaisesRegex(ValueError, "receipt logs differ"):
            history.check_offline(pins, archive)

    def test_creation_calldata_mismatch_rejected(self):
        pins, archive = fixture()
        archive["transactions"][pins["creation_txid"]]["input"] = hx(history.FACTORY)
        with self.assertRaisesRegex(ValueError, "factory call"):
            history.check_offline(pins, archive)

    def test_foreign_upgrade_rejected(self):
        pins, archive = fixture()
        bad = hx(bytes(12) + bytes([77]) * 20)
        archive["logs"][0]["topics"][1] = bad
        archive["receipts"][pins["creation_txid"]]["logs"][0]["topics"][1] = bad
        with self.assertRaisesRegex(ValueError, "initial upgrade"):
            history.check_offline(pins, archive)

    def test_live_requires_tls(self):
        pins, archive = fixture()
        class Provider:
            endpoint_uri = "http://localhost"
        class W3:
            provider = Provider()
        with self.assertRaisesRegex(ValueError, "TLS"):
            history.check_live(W3(), pins, archive)

    def test_unavailable_archive_is_missing(self):
        pins, archive = fixture()
        class Provider:
            endpoint_uri = "https://base.example"
        class Eth:
            chain_id = 8453
            def get_block(self, _block):
                raise RuntimeError("historical state not available")
        class W3:
            provider = Provider()
            eth = Eth()
        with self.assertRaisesRegex(history.MissingHistory, "historical state not available"):
            history.check_live(W3(), pins, archive)


if __name__ == "__main__":
    unittest.main()
