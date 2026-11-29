"""Reviewer-facing dstack deployment replay failure cases."""

import copy
import json
import shutil
import tempfile
import unittest
from pathlib import Path
from unittest.mock import Mock

from common.dstack_deployment import HistoricalStateUnavailable, _rpc_bytes, check_offline
from tools.verify import local_file


ROOT = Path(__file__).resolve().parents[2]


class DstackDeploymentReplay(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name)
        shutil.copytree(ROOT / 'config', self.root / 'config')
        shutil.copytree(ROOT / 'contracts', self.root / 'contracts')
        self.manifest = json.loads((self.root / 'config/experiment.json').read_text())
        [record] = self.manifest['contracts']['dstack_adapter']['evidence']
        self.record_path = self.root / record

    def replay(self):
        return check_offline(self.root, self.manifest, local_file)

    def test_reconstructs_selected_constructor_and_runtime(self):
        record, creation, runtime = self.replay()
        self.assertEqual(len(creation), 3272)
        self.assertEqual(len(runtime), 2813)
        self.assertEqual(record['finalized_observation']['block_number'], 11772294)

    def test_changed_source_or_artifact_fails(self):
        source = self.root / 'contracts/dstack/DstackAdmissionV1.sol'
        source.write_bytes(source.read_bytes() + b'\n')
        with self.assertRaisesRegex(ValueError, 'source hash mismatch'):
            self.replay()
        shutil.copyfile(ROOT / 'contracts/dstack/DstackAdmissionV1.sol', source)
        artifact = self.root / 'config/deployments/dstack_adapter.artifact.json'
        artifact.write_bytes(artifact.read_bytes() + b' ')
        with self.assertRaisesRegex(ValueError, 'artifact hash mismatch'):
            self.replay()

    def test_wrong_constructor_category_or_checkpoint_fails(self):
        original = json.loads(self.record_path.read_text())
        cases = (
            ('constructor_args', ['0x' + '11' * 20, *original['constructor_args'][1:]], 'wrong application'),
            ('category', '0x' + '22' * 32, 'category'),
            ('finalized_observation', {**original['finalized_observation'], 'application_paused': False},
             'checkpoint'),
        )
        for key, bad, message in cases:
            with self.subTest(key=key):
                record = copy.deepcopy(original)
                record[key] = bad
                self.record_path.write_text(json.dumps(record))
                with self.assertRaisesRegex(ValueError, message):
                    self.replay()

    def test_missing_historical_state_is_distinct_from_invalid_response(self):
        w3 = Mock()
        w3.provider.make_request.return_value = {
            'error': {'code': -32000, 'message': 'historical state not available'}}
        with self.assertRaises(HistoricalStateUnavailable):
            _rpc_bytes(w3, 'eth_call', [{}, {'blockHash': '0x' + '00' * 32}])
        w3.provider.make_request.return_value = {'result': 'not hex'}
        with self.assertRaisesRegex(ValueError, 'malformed hex'):
            _rpc_bytes(w3, 'eth_call', [{}, {'blockHash': '0x' + '00' * 32}])


if __name__ == '__main__':
    unittest.main()
