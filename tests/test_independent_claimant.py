"""Synthetic historical Claim fixture; never a live independent wallet claim."""
from types import SimpleNamespace
import unittest
from unittest.mock import patch
from eth_utils import keccak

from common.independent_claimant import SCHEMA, check_independent_claimant
from common.measured_peer_evidence import MeasuredPeerView
from common.run_evidence import TlsHistoricalPeerView
from tests.test_tls_historical import ROOT, _Fixture, _Web3


class IndependentClaimantTests(unittest.TestCase):
    def setUp(self):
        self.f = _Fixture()
        self.chain = TlsHistoricalPeerView(_Web3(self.f), self.f.manifest())
        self.member = '0x' + self.f.member.hex()
        self.tx = '0x' + self.f.tx_hash.hex()
        self.claim = {'chain_evidence': {'transaction_hash': self.tx}}
        self.run = {'participants': {'pixel': {'member_id': self.member}},
                    'claims': {'pixel': self.claim}}
        self.selected = {'schema': SCHEMA, 'role': 'pixel',
                         'member_id': self.member, 'transaction_hash': self.tx,
                         'wallet': self.f.owner,
                         'governance_admin': self.f.governance_admin}
        self.deployment_admin = self.f.governance_admin
        self.wrapper = MeasuredPeerView(
            self.chain, root=ROOT, pins={'pixel': {}},
            admissions={'pixel': {'proof': '0x70726f6f66'}}, run=self.run)
        executed = self.chain.claim('pixel', self.claim, self.f.member)
        self.wrapper._admission_replays['pixel'] = SimpleNamespace(
            context=executed['context'], request_abi=executed['request_abi'])

    def check(self):
        # The test patches only the platform parser input; production calls the
        # actual Pixel proof/cache/measurement replay in _admitted.
        with patch.object(self.wrapper, '_admitted', return_value=(self.f.member, b'', bytes(32))):
            return check_independent_claimant(
                self.selected, self.run, self.wrapper,
                deployment_admin=self.deployment_admin)

    def test_finalized_claim_wallet_and_historical_governance_binding(self):
        result = self.check()
        self.assertEqual(result['wallet'], self.f.owner)
        self.assertEqual(result['governance_admin'], self.f.governance_admin)
        self.assertIn('human/controller independence unproven', result['claim'])

    def test_wrong_wallet_admin_member_or_transaction_rejected(self):
        for field, wrong in (
            ('wallet', '0x' + 'ab' * 20),
            ('wallet', self.f.governance_admin),
            ('governance_admin', self.f.owner),
            ('member_id', '0x' + '12' * 32),
            ('transaction_hash', '0x' + '34' * 32),
        ):
            with self.subTest(field=field, wrong=wrong):
                original = self.selected[field]
                self.selected[field] = wrong
                with self.assertRaises(ValueError):
                    self.check()
                self.selected[field] = original
        self.f.governance_admin = '0x' + 'ab' * 20
        with self.assertRaisesRegex(ValueError, 'historical application governance owner'):
            self.check()

    def test_malformed_historical_governance_getter_rejected(self):
        original = self.chain.w3.provider.make_request
        owner_selector = '0x' + keccak(text='owner()')[:4].hex()
        def malformed(method, params):
            if method == 'eth_call' and params[0]['data'] == owner_selector:
                return {'result': '0x' + '01' * 32}
            return original(method, params)
        self.chain.w3.provider.make_request = malformed
        with self.assertRaisesRegex(ValueError, 'owner reply malformed'):
            self.check()

    def test_sender_mismatch_and_missing_qualifying_admission_rejected(self):
        self.f.transaction['from'] = '0x' + 'ab' * 20
        with self.assertRaisesRegex(ValueError, 'request identity'):
            self.check()
        self.f.make_claim()
        with self.assertRaises(Exception):
            check_independent_claimant(
                self.selected, self.run, self.wrapper,
                deployment_admin=self.deployment_admin)
        self.assertNotIn('pixel', self.wrapper.admission_results)

    def test_host_actor_flags_and_test_only_reference_rejected(self):
        self.selected['actor_verified'] = True
        with self.assertRaisesRegex(ValueError, 'schema differs'):
            self.check()
        del self.selected['actor_verified']
        self.claim['chain_evidence']['test_only'] = True
        with self.assertRaisesRegex(ValueError, 'test-only'):
            self.check()


if __name__ == '__main__':
    unittest.main()
