import copy
import hashlib
import importlib.util
import json
import shutil
import tempfile
import unittest
from types import SimpleNamespace
from pathlib import Path
from unittest.mock import Mock, patch
from hexbytes import HexBytes
from common.rpc_archive import RecordingProvider
from common.run_evidence import Check, Result

ROOT = Path(__file__).resolve().parents[1]
spec = importlib.util.spec_from_file_location('review_verify', ROOT / 'tools/verify.py')
v = importlib.util.module_from_spec(spec); spec.loader.exec_module(v)


class ReviewerChecks(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory(); self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name)
        for name in ('config', 'contracts'):
            shutil.copytree(ROOT / name, self.root / name)
        self.m = json.loads((self.root / 'config/experiment.json').read_text())

    def test_archives_do_not_imply_live_participants(self):
        report = v.verify(self.root, self.m)
        self.assertEqual(report['result'], 'INCOMPLETE')
        checks = {c['check']: c['status'] for c in report['checks']}
        self.assertEqual(checks['experiment.mutual_attestation'], 'MISSING')
        self.assertEqual(checks['experiment.completion'], 'MISSING')
        self.assertEqual(checks['run.nft_metadata'], 'MISSING')
        self.assertEqual(checks['run.nft_display'], 'MISSING')
        for gate in ('canary_controls', 'independent_claimant', 'nft_display', 'recovery'):
            self.assertEqual(checks['run.' + gate], 'MISSING')
        for role in ('dstack', 'pixel', 'silabs'):
            self.assertEqual(checks['participants.' + role + '.admission'], 'MISSING')
            self.assertEqual(checks['participants.' + role], 'MISSING')
        self.assertTrue(any(c['check'] == 'run.evidence' and c['status'] == 'MISSING'
                            for c in report['checks']))
        self.assertTrue(any(c['check'] == 'contracts.application.archive' and c['status'] == 'PASS'
                            for c in report['checks']))
        for node in self.m['cohort'].values():
            node.update(status='verified', evidence=['claimed-success.json'])
        report = v.verify(self.root, self.m)
        self.assertEqual(report['result'], 'INCOMPLETE')
        self.assertEqual(next(c['status'] for c in report['checks'] if
                              c['check'] == 'participants.pixel'), 'MISSING')

    def test_canary_controls_require_fresh_fixture_execution(self):
        with patch.object(v, 'ROOT', self.root), patch.object(
                v, 'capture_canary_controls', return_value={'schema': 'test-current-fixture'}) as fresh:
            report = v.verify(self.root, self.m, canary_controls=True)
        fresh.assert_called_once_with()
        checks = {c['check']: c['status'] for c in report['checks']}
        self.assertEqual(checks['run.canary_controls'], 'PASS')
        self.assertEqual(report['canary_fixture']['schema'], 'test-current-fixture')
        self.assertEqual(report['result'], 'INCOMPLETE')
        with patch.object(v, 'ROOT', self.root), patch.object(
                v, 'capture_canary_controls', side_effect=ValueError('fixture mismatch')):
            failed = v.verify(self.root, self.m, canary_controls=True)
        self.assertEqual(next(c['status'] for c in failed['checks'] if
                              c['check'] == 'run.canary_controls'), 'FAIL')
        with patch.object(v, 'ROOT', self.root), patch.object(
                v, 'capture_canary_controls', side_effect=FileNotFoundError('forge')):
            missing = v.verify(self.root, self.m, canary_controls=True)
        self.assertEqual(next(c['status'] for c in missing['checks'] if
                              c['check'] == 'run.canary_controls'), 'MISSING')

    def test_changed_source_or_bytecode_fails(self):
        source = self.root / 'contracts/TEEBridge.sol'; source.write_bytes(source.read_bytes() + b'\n')
        self.assertEqual(v.verify(self.root, self.m)['result'], 'FAIL')

        shutil.copyfile(ROOT / 'contracts/TEEBridge.sol', source)
        p = self.root / 'config/deployments/registry.bytecode.json'; b = json.loads(p.read_text()); b['runtime_hex'] = '0x00'; p.write_text(json.dumps(b))
        self.assertEqual(v.verify(self.root, self.m)['result'], 'FAIL')

    def test_archival_registry_cannot_replace_application(self):
        del self.m['contracts']['application']
        report = v.verify(self.root, self.m)
        self.assertTrue(any(c['check'] == 'contracts.application' and c['status'] == 'MISSING'
                            for c in report['checks']))

    def test_wrong_chain_and_receipt_fail(self):
        self.m['chain_id'] = 84532
        self.assertEqual(v.verify(self.root, self.m)['result'], 'FAIL')
        self.m['chain_id'] = 11155111
        p = self.root / 'config/deployments/registry.json'; r = json.loads(p.read_text()); r['receipt']['status'] = 0; p.write_text(json.dumps(r))
        self.assertEqual(v.verify(self.root, self.m)['result'], 'FAIL')

    def test_contract_roles_cannot_be_swapped(self):
        self.m['contracts']['registry'] = copy.deepcopy(self.m['contracts']['app_policy'])
        report = v.verify(self.root, self.m)
        self.assertEqual(report['result'], 'FAIL')
        self.assertTrue(any(c['check'] == 'contracts.registry' and 'wrong contract for role' in c['detail']
                            for c in report['checks']))

    def test_live_rpc_requires_https(self):
        report = v.verify(self.root, self.m, rpc='http://localhost:8545')
        self.assertEqual(report['result'], 'FAIL')
        self.assertTrue(any(c['check'] == 'rpc.chain' and 'HTTPS' in c['detail']
                            for c in report['checks']))

    def test_unsafe_or_symlink_evidence_rejected(self):
        for path in ('../README.md', '.local/secret', '/tmp/x'):
            with self.assertRaises(ValueError): v.local_file(self.root, path)
        (self.root / 'link').symlink_to(ROOT / 'README.md')
        with self.assertRaises(ValueError): v.local_file(self.root, 'link')

    def run_index(self):
        return {
            'schema': 'no-oem-run-evidence-v1', 'chain_id': 11155111,
            'application': self.m['contracts']['application']['address'].lower(),
            'run_id': self.m['run_id'],
            'participants': {
                role: {'member_id': '0x' + format(i + 1, '02x') * 32,
                       'category_id': self.m['planned_categories'][role]['category']}
                for i, role in enumerate(('dstack', 'pixel', 'silabs'))
            },
            'peer_decisions': [], 'graffiti': [], 'claims': {},
            'scope_actions': [],
            'verified': True,  # A claimed flag has no authority.
        }

    def test_optional_run_index_replays_offline_but_never_claims_chain_authority(self):
        self.m['run_evidence'] = 'run/index.json'
        (self.root / 'run').mkdir()
        (self.root / 'run/index.json').write_text(json.dumps(self.run_index()))
        report = v.verify(self.root, self.m)
        self.assertEqual(report['result'], 'INCOMPLETE')
        self.assertTrue(any(c['check'] == 'run.run_identity' and c['status'] == 'PASS'
                            for c in report['checks']))
        self.assertTrue(any(c['check'] == 'run.tls_historical_peer_state' and c['status'] == 'MISSING'
                            for c in report['checks']))
        self.assertTrue(any(c['check'] == 'run.pixel_consensus' and c['status'] == 'MISSING'
                            for c in report['checks']))
        self.assertFalse(any(c['check'] == 'run.evidence' and c['status'] == 'PASS'
                             for c in report['checks']))

    def test_selected_recovery_record_reaches_offline_replay(self):
        self.m['run_evidence'] = 'run/index.json'
        (self.root / 'run').mkdir()
        (self.root / 'run/index.json').write_text(json.dumps(self.run_index()))
        raw = b'{"schema":"wrong"}\n'
        (self.root / 'run/recovery.json').write_bytes(raw)
        self.m['recovery_evidence'] = {
            'path': 'run/recovery.json', 'sha256': hashlib.sha256(raw).hexdigest()}
        checks = [c for c in v.verify(self.root, self.m)['checks']
                  if c['check'] == 'run.recovery']
        self.assertEqual(len(checks), 1)
        self.assertEqual(checks[0]['status'], 'FAIL')
        self.assertIn('schema differs', checks[0]['detail'])

    def test_selected_negative_controls_reach_named_offline_gates(self):
        self.m['run_evidence'] = 'run/index.json'
        (self.root / 'run').mkdir()
        (self.root / 'run/index.json').write_text(json.dumps(self.run_index()))
        cases = {name: None for name in v.NEGATIVE_NAMES}
        raw = json.dumps({'schema': 'no-oem-negative-controls-v1',
                          'cases': cases}).encode()
        (self.root / 'run/negative.json').write_bytes(raw)
        self.m['negative_controls'] = {
            'path': 'run/negative.json', 'sha256': hashlib.sha256(raw).hexdigest()}
        report = v.verify(self.root, self.m)
        rows = [c for c in report['checks'] if c['check'].startswith('run.negative_control.')]
        self.assertEqual(len(rows), 8)
        self.assertTrue(all(c['status'] == 'MISSING' for c in rows))
        aggregate = [c for c in report['checks'] if c['check'] == 'run.negative_controls']
        self.assertEqual(len(aggregate), 1)
        self.assertEqual(aggregate[0]['status'], 'MISSING')
        self.m['negative_controls']['sha256'] = '00' * 32
        failed = [c for c in v.verify(self.root, self.m)['checks']
                  if c['check'] == 'run.negative_controls']
        self.assertEqual(len(failed), 1)
        self.assertEqual(failed[0]['status'], 'FAIL')

    def test_negative_peer_baseline_must_match_selected_run(self):
        from common.protocol import decode_transcript
        fixture = json.loads((ROOT / 'fixtures/protocol-v1.json').read_text())
        transcript = '0x' + fixture['encoded_hex']
        t = decode_transcript(bytes.fromhex(fixture['encoded_hex']))
        signature = '0x' + fixture['identity_p256_signature_raw_hex']
        key = '0x' + fixture['identity_p256_public_hex']
        baseline = {'transcript': transcript, 'signature': signature,
                    'public_key': key}
        cases = {name: None for name in v.NEGATIVE_NAMES}
        cases['wrong_key_category'] = {'baseline': baseline}
        run = {'run_id': '0x' + t.run_id.hex(), 'participants': {
            'pixel': {'member_id': '0x' + t.sender_member.hex(),
                      'category_id': '0x' + t.sender_category.hex()},
            'silabs': {'member_id': '0x' + t.recipient_member.hex(),
                       'category_id': '0x' + t.recipient_category.hex()}},
            'peer_decisions': [{'transcript': transcript, 'signature': signature,
                                'peer_key': key}], 'scope_actions': [], 'claims': {}}
        v.check_negative_baseline_selection(cases, run)
        run['run_id'] = '0x' + '00' * 32
        with self.assertRaisesRegex(ValueError, 'differs from selected run'):
            v.check_negative_baseline_selection(cases, run)

    def test_independent_claimant_selector_needs_live_claim_and_admission(self):
        self.m['run_evidence'] = 'run/index.json'
        (self.root / 'run').mkdir()
        (self.root / 'run/index.json').write_text(json.dumps(self.run_index()))
        selected = {'schema': 'no-oem-independent-claimant-v1', 'role': 'pixel',
                    'member_id': '0x' + '02' * 32,
                    'transaction_hash': '0x' + '33' * 32,
                    'wallet': '0x' + '44' * 20,
                    'governance_admin': '0x' + '55' * 20}
        raw = (json.dumps(selected) + '\n').encode()
        (self.root / 'run/claimant.json').write_bytes(raw)
        self.m['independent_claimant'] = {'path': 'run/claimant.json',
                                          'sha256': hashlib.sha256(raw).hexdigest()}
        report = v.verify(self.root, self.m)
        self.assertEqual(next(c['status'] for c in report['checks'] if c['check'] ==
                              'run.independent_claimant'), 'MISSING')
        self.m['independent_claimant']['sha256'] = '00' * 32
        report = v.verify(self.root, self.m)
        self.assertEqual(next(c['status'] for c in report['checks'] if c['check'] ==
                              'run.independent_claimant'), 'FAIL')

    def test_selected_raw_archive_is_pinned_and_never_promotes_live_run(self):
        self.m['run_evidence'] = 'run/index.json'
        (self.root / 'run').mkdir()
        (self.root / 'run/index.json').write_text(json.dumps(self.run_index()))
        class ChainIdProvider:
            def make_request(self, method, params):
                return {'jsonrpc': '2.0', 'id': 1, 'result': '0xaa36a7'}
        recorder = RecordingProvider(ChainIdProvider())
        recorder.make_request('eth_chainId', [])
        tape = recorder.to_bytes()
        (self.root / 'run/chain.json').write_bytes(tape)
        self.m['run_chain_archive'] = {'path': 'run/chain.json',
                                       'sha256': hashlib.sha256(tape).hexdigest()}
        names = ([f'peer[{i}] authority' for i in range(6)] +
                 [f'peer[{i}] acceptance authority' for i in range(6)] +
                 [f'claim[{role}]' for role in ('dstack', 'pixel', 'silabs')] +
                 [f'scope_action[{i}]' for i in range(6)])
        archived = Result('INCOMPLETE', tuple(Check(name, 'PASS', 'fixture') for name in names))
        offline = Result('INCOMPLETE', (Check('run identity', 'PASS', 'fixture'),))
        def fake_replay(run, view=None):
            if view is not None:
                view.metadata_results = {role: True for role in ('dstack', 'pixel', 'silabs')}
                return archived
            return offline
        with patch.object(v, 'verify_run', side_effect=fake_replay):
            report = v.verify(self.root, self.m)
        checks = {c['check']: c['status'] for c in report['checks']}
        self.assertEqual(checks['run.archive_consistency'], 'PASS')
        self.assertEqual(checks['run.archive.claim[dstack]'], 'PASS')
        self.assertEqual(checks['run.evidence'], 'MISSING')
        self.assertEqual(checks['run.tls_historical_peer_state'], 'MISSING')
        self.assertEqual(checks['participants.pixel.admission'], 'MISSING')
        self.assertEqual(report['result'], 'INCOMPLETE')
        self.assertEqual(report['mode'], 'offline-archive')
        self.m['run_chain_archive']['sha256'] = '00' * 32
        bad = v.verify(self.root, self.m)
        self.assertEqual(next(c['status'] for c in bad['checks'] if c['check'] ==
                              'run.archive_consistency'), 'FAIL')

    def test_run_archive_selector_rejects_missing_and_unselected_calls(self):
        self.m['run_evidence'] = 'run/index.json'
        (self.root / 'run').mkdir()
        (self.root / 'run/index.json').write_text(json.dumps(self.run_index()))
        self.m['run_chain_archive'] = {'path': 'run/missing.json', 'sha256': '11' * 32}
        report = v.verify(self.root, self.m)
        self.assertEqual(next(c['status'] for c in report['checks'] if c['check'] ==
                              'run.archive_consistency'), 'MISSING')
        self.m['run_chain_archive']['path'] = '../escape'
        report = v.verify(self.root, self.m)
        self.assertEqual(next(c['status'] for c in report['checks'] if c['check'] ==
                              'run.archive_consistency'), 'FAIL')

    def test_archive_historical_unavailability_does_not_become_failure(self):
        names = ([f'peer[{i}] authority' for i in range(6)] +
                 [f'peer[{i}] acceptance authority' for i in range(6)] +
                 [f'claim[{role}]' for role in ('dstack', 'pixel', 'silabs')] +
                 [f'scope_action[{i}]' for i in range(6)])
        checks = [Check(name, 'PASS', 'fixture') for name in names]
        checks[0] = Check(names[0], 'MISSING', 'historical state unavailable')
        self.assertEqual(v._chain_archive_status(Result('INCOMPLETE', tuple(checks))),
                         'MISSING')
        checks[0] = Check(names[0], 'FAIL', 'malformed historical reply')
        self.assertEqual(v._chain_archive_status(Result('FAILED', tuple(checks))),
                         'FAIL')

    def test_complete_synthetic_archive_can_feed_bounded_offline_checks_only(self):
        self.m['run_evidence'] = 'run/index.json'
        (self.root / 'run').mkdir()
        (self.root / 'run/index.json').write_text(json.dumps(self.run_index()))
        class ChainIdProvider:
            def make_request(self, method, params):
                return {'jsonrpc': '2.0', 'id': 1, 'result': '0xaa36a7'}
        recorder = RecordingProvider(ChainIdProvider())
        recorder.make_request('eth_chainId', [])
        tape = recorder.to_bytes()
        (self.root / 'run/chain.json').write_bytes(tape)
        self.m['run_chain_archive'] = {'path': 'run/chain.json',
                                       'sha256': hashlib.sha256(tape).hexdigest()}
        names = ([f'peer[{i}] authority' for i in range(6)] +
                 [f'peer[{i}] acceptance authority' for i in range(6)] +
                 [f'claim[{role}]' for role in ('dstack', 'pixel', 'silabs')] +
                 [f'scope_action[{i}]' for i in range(6)])
        complete = Result('COMPLETE', tuple(Check(name, 'PASS', 'synthetic fixture') for name in names))
        incomplete = Result('INCOMPLETE', (Check('run identity', 'PASS', 'synthetic fixture'),))
        class SyntheticMeasuredView:
            def __init__(self, chain, **_kwargs):
                self.chain = chain
                self.admission_results = {role: 'synthetic exact finalized execute' for role in
                                          ('dstack', 'pixel', 'silabs')}
                self.admission_failures = {}
                self.profile_results = {role: SimpleNamespace(
                    assumption='synthetic author record', artifact_byte_integrity='MISSING',
                    independent_rebuild='MISSING') for role in ('dstack', 'pixel', 'silabs')}
                self.metadata_results = {role: True for role in ('dstack', 'pixel', 'silabs')}
                self.metadata_failures = {}
        with patch.object(v, 'selected_measured_peer_evidence', return_value=(
                {'pixel': {}, 'dstack': {}, 'silabs': {}}, {})), \
             patch.object(v, 'MeasuredPeerView', SyntheticMeasuredView), \
             patch.object(v, 'verify_run', side_effect=lambda run, view=None:
                          complete if view is not None else incomplete):
            report = v.verify(self.root, self.m)
        checks = {c['check']: c['status'] for c in report['checks']}
        for name in ('run.archive_consistency', 'run.evidence', 'run.nft_metadata',
                     'builds.measured_binary_reconciliation',
                     'participants.pixel.admission'):
            self.assertEqual(checks[name], 'PASS', name)
        self.assertEqual(checks['run.tls_canonical_observation'], 'MISSING')
        self.assertEqual(checks['run.pixel_consensus'], 'MISSING')
        self.assertEqual(checks['run.negative_controls'], 'MISSING')
        self.assertEqual(checks['run.recovery'], 'MISSING')
        self.assertEqual(report['result'], 'INCOMPLETE')
        self.assertIn('supplied archive only', next(c['detail'] for c in report['checks']
                      if c['check'] == 'participants.pixel.admission'))

        # A supplied tape without the required metadata remains MISSING; a
        # contradiction or signature failure cannot become an offline PASS.
        class MissingMetadata(SyntheticMeasuredView):
            def __init__(self, chain, **kwargs):
                super().__init__(chain, **kwargs)
                self.metadata_results = {}
        with patch.object(v, 'selected_measured_peer_evidence', return_value=(
                {'pixel': {}, 'dstack': {}, 'silabs': {}}, {})), \
             patch.object(v, 'MeasuredPeerView', MissingMetadata), \
             patch.object(v, 'verify_run', side_effect=lambda run, view=None:
                          complete if view is not None else incomplete):
            missing = v.verify(self.root, self.m)
        by_name = {c['check']: c['status'] for c in missing['checks']}
        self.assertEqual(by_name['run.archive_consistency'], 'MISSING')
        self.assertEqual(by_name['run.evidence'], 'MISSING')
        failed = Result('FAILED', (Check('peer[0] signature', 'FAIL',
                                         'synthetic invalid signature'),))
        with patch.object(v, 'selected_measured_peer_evidence', return_value=(
                {'pixel': {}, 'dstack': {}, 'silabs': {}}, {})), \
             patch.object(v, 'MeasuredPeerView', SyntheticMeasuredView), \
             patch.object(v, 'verify_run', return_value=failed):
            invalid = v.verify(self.root, self.m)
        by_name = {c['check']: c['status'] for c in invalid['checks']}
        self.assertEqual(by_name['run.archive_consistency'], 'FAIL')
        self.assertEqual(by_name['run.evidence'], 'FAIL')

    def test_measured_peer_selectors_are_explicit_and_fail_closed(self):
        self.m['measured_peer_evidence'] = {'dstack': {
            'pins': 'data/missing-pins.json', 'pins_sha256': '0x' + '11' * 32,
            'admission': 'data/missing-admission.json', 'admission_sha256': '0x' + '22' * 32}}
        report = v.verify(self.root, self.m)
        self.assertEqual(next(c['status'] for c in report['checks'] if
                              c['check'] == 'run.measured_evidence_selection'), 'MISSING')
        (self.root / 'data').mkdir()
        pins = {'schema': 'no-oem-measured-peer-pins-v1', 'role': 'dstack',
                'pins': {'verified': True}}
        admission = {'schema': 'no-oem-measured-peer-admission-v1', 'role': 'dstack',
                     'admission': {}}
        for name, record in (('pins', pins), ('admission', admission)):
            data = (json.dumps(record) + '\n').encode()
            (self.root / 'data' / (name + '.json')).write_bytes(data)
            self.m['measured_peer_evidence']['dstack'][name] = 'data/' + name + '.json'
            self.m['measured_peer_evidence']['dstack'][name + '_sha256'] = (
                '0x' + hashlib.sha256(data).hexdigest())
        report = v.verify(self.root, self.m)
        self.assertEqual(report['result'], 'FAIL')
        self.assertTrue(any(c['check'] == 'run.measured_evidence_selection' and
                            c['status'] == 'FAIL' and 'verdict flags' in c['detail']
                            for c in report['checks']))

    def test_complete_run_replay_can_pass_its_own_gate_without_promoting_missing_verifiers(self):
        self.m['run_evidence'] = 'run/index.json'
        (self.root / 'run').mkdir()
        (self.root / 'run/index.json').write_text(json.dumps(self.run_index()))
        replay = v.verify_run(self.run_index())
        with patch.object(v, 'verify_run', return_value=type(replay)('COMPLETE', tuple())):
            report = v.verify(self.root, self.m)
        checks = {c['check']: c['status'] for c in report['checks']}
        self.assertEqual(checks['run.evidence'], 'PASS')
        self.assertEqual(checks['participants.dstack.admission'], 'MISSING')
        self.assertEqual(checks['participants.pixel.admission'], 'MISSING')
        self.assertEqual(checks['participants.silabs.admission'], 'MISSING')
        self.assertEqual(checks['run.pixel_consensus'], 'MISSING')
        self.assertEqual(checks['run.negative_controls'], 'MISSING')
        self.assertEqual(checks['experiment.mutual_attestation'], 'MISSING')

    def test_run_index_rejects_wrong_manifest_binding_and_unsafe_path(self):
        self.m['run_evidence'] = 'run/index.json'
        (self.root / 'run').mkdir()
        run = self.run_index()
        run['application'] = '0x' + '11' * 20
        (self.root / 'run/index.json').write_text(json.dumps(run))
        report = v.verify(self.root, self.m)
        self.assertEqual(report['result'], 'FAIL')
        self.assertTrue(any('run application differs' in c['detail'] for c in report['checks']))
        self.assertEqual(next(c['status'] for c in report['checks'] if
                              c['check'] == 'experiment.mutual_attestation'), 'FAIL')
        run = self.run_index()
        run['participants']['pixel']['category_id'] = '0x' + '22' * 32
        (self.root / 'run/index.json').write_text(json.dumps(run))
        self.assertTrue(any('run category differs' in c['detail']
                            for c in v.verify(self.root, self.m)['checks']))
        run = self.run_index()
        self.m['cohort']['dstack']['member_id'] = '0x' + 'ab' * 32
        (self.root / 'run/index.json').write_text(json.dumps(run))
        self.assertTrue(any('run participant differs' in c['detail']
                            for c in v.verify(self.root, self.m)['checks']))
        self.m['run_evidence'] = '../outside.json'
        self.assertTrue(any(c['check'] == 'run.evidence' and c['status'] == 'FAIL'
                            for c in v.verify(self.root, self.m)['checks']))

    def test_run_index_duplicate_keys_and_missing_file(self):
        self.m['run_evidence'] = 'run/index.json'
        self.assertTrue(any(c['check'] == 'run.evidence' and c['status'] == 'MISSING'
                            for c in v.verify(self.root, self.m)['checks']))
        (self.root / 'run').mkdir()
        (self.root / 'run/index.json').write_text('{"schema":1,"schema":2}')
        self.assertTrue(any(c['check'] == 'run.evidence' and c['status'] == 'FAIL'
                            and 'duplicate JSON key' in c['detail']
                            for c in v.verify(self.root, self.m)['checks']))

    def test_dstack_quote_requires_independent_baseline_and_adapter_pins(self):
        files = json.loads((ROOT / self.m['dstack_measurement']).read_text())['files']
        for rel in files.values():
            (self.root / rel).parent.mkdir(parents=True, exist_ok=True)
            shutil.copyfile(ROOT / rel, self.root / rel)
        with patch.object(v, 'verify_capture', return_value={'status': 'PASS'}) as replay:
            report = v.verify(self.root, self.m)
            self.assertTrue(any(c['check'] == 'participants.dstack.quote' and c['status'] == 'PASS'
                                for c in report['checks']))
            replay.assert_called_once()
        baseline = self.root / files['boot_baseline']
        baseline.write_bytes(baseline.read_bytes() + b' ')
        with patch.object(v, 'verify_capture') as replay:
            report = v.verify(self.root, self.m)
            self.assertTrue(any(c['check'] == 'participants.dstack.quote' and c['status'] == 'FAIL'
                                and 'baseline hash' in c['detail'] for c in report['checks']))
            replay.assert_not_called()
        shutil.copyfile(ROOT / files['boot_baseline'], baseline)
        [adapter_rel] = self.m['contracts']['dstack_adapter']['evidence']
        adapter = self.root / adapter_rel
        record = json.loads(adapter.read_text())
        record['constructor_args'][2] = '0x' + '11' * 20
        adapter.write_text(json.dumps(record))
        with patch.object(v, 'verify_capture') as replay:
            report = v.verify(self.root, self.m)
            self.assertTrue(any(c['check'] == 'participants.dstack.quote' and c['status'] == 'FAIL'
                                and 'app policy mismatch' in c['detail'] for c in report['checks']))
            replay.assert_not_called()

    def test_base_history_distinguishes_archive_from_live_rpc(self):
        selected = self.m['dstack_base_history']
        (self.root / 'data/dstack').mkdir(parents=True)
        for rel in (self.m['dstack_measurement'], selected['pins'], selected['archive']):
            shutil.copyfile(ROOT / rel, self.root / rel)
        report = v.verify(self.root, self.m)
        checks = {c['check']: c for c in report['checks']}
        self.assertEqual(checks['participants.dstack.base_history.archive']['status'], 'PASS')
        self.assertEqual(checks['participants.dstack.base_history.live']['status'], 'MISSING')
        with patch.object(v, 'check_base_history_live', return_value={'status': 'PASS', 'detail': 'verified'}) as replay:
            report = v.verify(self.root, self.m, base_rpc='https://base.example')
        self.assertEqual(next(c['status'] for c in report['checks'] if
                              c['check'] == 'participants.dstack.base_history.live'), 'PASS')
        replay.assert_called_once()
        pins_path = self.root / selected['pins']
        pins = json.loads(pins_path.read_text())
        pins['expected_state'] = 'prelock'
        pins_path.write_text(json.dumps(pins))
        report = v.verify(self.root, self.m)
        self.assertTrue(any(c['check'] == 'participants.dstack.base_history.archive' and
                            c['status'] == 'FAIL' and 'requires locked Base history' in c['detail']
                            for c in report['checks']))
        del pins['expected_state']
        pins['compose_hash'] = '0x' + 'aa' * 32
        pins_path.write_text(json.dumps(pins))
        report = v.verify(self.root, self.m)
        self.assertTrue(any(c['check'] == 'participants.dstack.base_history.archive' and
                            c['status'] == 'FAIL' for c in report['checks']))

    def test_live_substitution_and_reorg_rejected(self):
        r, creation, runtime = v.check_archive(self.root, self.m, 'registry')
        w = Mock(); receipt = copy.deepcopy(r['receipt'])
        block = {'number': receipt['blockNumber'], 'hash': HexBytes(receipt['blockHash'])}
        w.eth.get_transaction_receipt.return_value = receipt
        w.eth.get_block.return_value = block
        w.eth.get_transaction.return_value = dict(hash=HexBytes(r['transaction_hash']), chainId=11155111, to=None, value=0, nonce=r['nonce'], input=creation, **{'from':r['deployer']})
        w.eth.get_code.return_value = runtime
        w.eth.call.return_value = b'\0'*12 + bytes.fromhex(r['deployer'][2:])
        v.check_live(w,r,creation,runtime,block)
        w.eth.get_code.return_value = b'\x00'
        with self.assertRaisesRegex(ValueError,'runtime'): v.check_live(w,r,creation,runtime,block)
        w.eth.get_code.return_value = runtime
        w.eth.get_block.return_value = dict(number=block['number'], hash=b'\0'*32)
        with self.assertRaisesRegex(ValueError,'RPC block'): v.check_live(w,r,creation,runtime,block)


if __name__ == '__main__': unittest.main()
