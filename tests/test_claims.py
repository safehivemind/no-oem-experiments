import importlib.util
import json
import re
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / 'tools'))


def load(name, path):
    spec = importlib.util.spec_from_file_location(name, path)
    m = importlib.util.module_from_spec(spec); spec.loader.exec_module(m)
    return m


DOC = json.loads((ROOT / 'claims.json').read_text())


def norm(check_id): return re.sub(r'\[[^\]]*\]', '[*]', check_id)


class Claims(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        v = load('claims_verify', ROOT / 'tools/verify.py')
        manifest = json.loads((ROOT / 'config/experiment.json').read_text())
        cls.verify = {}
        for c in v.verify(ROOT, manifest)['checks']:
            cls.verify.setdefault(norm(c['check']), set()).add(c['status'])
        cls.verify_data = {c['check']: {c['status']} for c in load('claims_data', ROOT / 'tools/verify_data.py').verify(ROOT)['checks']}
        cls.pages = {p['id'] for p in json.loads((ROOT / 'attestation-browsers/catalog.json').read_text())['pages']}

    def test_evidence_paths_exist(self):
        paths = [e for c in DOC['claims'] for e in c['evidence']]
        paths += [p for d in DOC['devices'] for p in d['data'] + [e['path'] for e in d['evidence']]]
        self.assertEqual([p for p in paths if not (ROOT / p).exists()], [])

    def test_check_ids_exist(self):
        missing = []
        for c in DOC['claims']:
            for k in c['checks']:
                t = k['tool']
                if t == 'browser':
                    ok = [k['id'] in self.pages and (ROOT / 'attestation-browsers' / k['id'] / 'check.py').is_file()]
                elif t == 'script':
                    ok = [(ROOT / k['id']).exists()]
                else:
                    known = self.verify if t == 'verify' else self.verify_data
                    ok = [norm(i) in known for i in k['ids']]
                missing += [(c['id'], k) for o in ok if not o]
        self.assertEqual(missing, [])

    def test_checked_claims_pass_offline(self):
        bad = [(c['id'], i, got) for c in DOC['claims'] if c['status'] == 'checked-by-script'
               for k in c['checks'] if k['tool'] in ('verify', 'verify_data') and k.get('offline', True)
               for i in k['ids'] for got in [(self.verify if k['tool'] == 'verify' else self.verify_data)[norm(i)]]
               if got != {k.get('expect', 'PASS')}]
        self.assertEqual(bad, [])

    def test_vocabulary_and_devices(self):
        voc, devices = DOC['vocabulary'], {d['id'] for d in DOC['devices']}
        self.assertEqual(len({c['id'] for c in DOC['claims']}), len(DOC['claims']))
        for c in DOC['claims']:
            self.assertIn(c['status'], voc['status']); self.assertIn(c['type'], voc['type'])
            self.assertIn(c['basis']['kind'], voc['basis']); self.assertTrue(set(c['basis']['devices']) <= devices, c['id'])
            self.assertTrue(set(c['basis']['docs']) <= set(DOC['references']), c['id'])

    def test_claims_md_is_generated(self):
        md = load('claims_md', ROOT / 'tools/claims_md.py')
        self.assertEqual((ROOT / 'CLAIMS.md').read_text(), md.render(DOC))


if __name__ == '__main__':
    unittest.main()
