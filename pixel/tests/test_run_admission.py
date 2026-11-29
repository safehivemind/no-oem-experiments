#!/usr/bin/env python3
"""Finality gates for the host transaction handoff, without broadcasting."""

import sys
import unittest
from pathlib import Path
from types import SimpleNamespace

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tools"))
from run_admission import require_pixel_claimant, wait_finalized_receipt


class FakeEth:
    def __init__(self, status=1, final_number=11, canonical_hash=b"a" * 32):
        self.receipt = SimpleNamespace(status=status, blockNumber=12,
                                       blockHash=b"a" * 32)
        self.final_number = final_number
        self.canonical_hash = canonical_hash

    def get_transaction_receipt(self, _tx_hash):
        return self.receipt

    def get_block(self, block):
        if block == "finalized":
            self.final_number += 1
            return SimpleNamespace(number=self.final_number, hash=b"f" * 32)
        return SimpleNamespace(hash=self.canonical_hash)


class FinalityTest(unittest.TestCase):
    def test_first_join_claim_refuse_admin_owner(self):
        owner = "0x694F0eC048A40DF1e377ef828e04Fa9b8dDaddB3"
        admin = "0x97883cb4B2f21530277F86490d8881654E36E6aA"
        require_pixel_claimant(0, owner)
        require_pixel_claimant(1, owner)
        for action in (0, 1):
            with self.assertRaisesRegex(ValueError, "selected experiment wallet"):
                require_pixel_claimant(action, admin)

    def test_waits_for_finalized_success(self):
        eth = FakeEth()
        receipt, finalized = wait_finalized_receipt(
            SimpleNamespace(eth=eth), b"x" * 32, 2, 0.001)
        self.assertEqual(receipt.status, 1)
        self.assertGreaterEqual(finalized.number, receipt.blockNumber)

    def test_reverted_receipt_rejected(self):
        with self.assertRaisesRegex(RuntimeError, "reverted"):
            wait_finalized_receipt(SimpleNamespace(eth=FakeEth(status=0)),
                                   b"x" * 32, 1, 0.001)

    def test_orphaned_receipt_rejected(self):
        with self.assertRaisesRegex(RuntimeError, "not canonical"):
            wait_finalized_receipt(SimpleNamespace(eth=FakeEth(
                final_number=12, canonical_hash=b"b" * 32)),
                b"x" * 32, 1, 0.001)

    def test_unfinalized_receipt_cannot_confirm_bootstrap(self):
        with self.assertRaisesRegex(TimeoutError, "did not finalize"):
            wait_finalized_receipt(SimpleNamespace(eth=FakeEth(final_number=-100)),
                                   b"x" * 32, 0.005, 0.001)


if __name__ == "__main__":
    unittest.main()
