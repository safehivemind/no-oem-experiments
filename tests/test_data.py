import importlib.util
import json
import hashlib
import os
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch
ROOT=Path(__file__).resolve().parents[1]
sys.path.insert(0,str(ROOT/'tools'))
spec=importlib.util.spec_from_file_location('collected_data',ROOT/'tools/verify_data.py');v=importlib.util.module_from_spec(spec);spec.loader.exec_module(v)

class DataChecks(unittest.TestCase):
    def test_index_and_real_nxp_inputs(self):
        self.assertGreater(v.inventory(ROOT),180)
        self.assertIn('no manufacturer endorsement',v.nxp(ROOT))

    def test_repeated_or_mixed_board_capture_not_recovery(self):
        base=ROOT/'data/nxp';a=bytes.fromhex((base/'evk/a.hex').read_text());b=bytes.fromhex((base/'frdm-rt1186/b.hex').read_text())
        for raws in ([a,a],[a,b]):
            with self.assertRaises(ValueError):v.recover(raws)

    def test_tampered_signed_token_rejected(self):
        p=ROOT/'data/silabs/identity';raw=bytearray.fromhex((p/'token-iat-AROT.hex').read_text());key=v.cert(p/'se.pem').public_key()
        v.cose(bytes(raw),key);raw[-1]^=1
        with self.assertRaises(Exception):v.cose(bytes(raw),key)

    def test_u3_nonce_and_pack2_leaf_are_independent_inputs(self):
        self.assertIn('rebuilt from PACK2',v.st_u3(ROOT))
        with tempfile.TemporaryDirectory() as tmp:
            r=Path(tmp);(r/'data').mkdir()
            import shutil
            shutil.copytree(ROOT/'data/stm32u3',r/'data/stm32u3');shutil.copytree(ROOT/'attestation-browsers/stm32u385',r/'attestation-browsers/stm32u385')
            nonce=r/'data/stm32u3/nonce_board1.hex';good=nonce.read_text()
            nonce.write_text(('00' if good[:2]!='00' else '11')+good[2:])
            with self.assertRaisesRegex(ValueError,'retained challenge'):v.st_u3(r)
            nonce.write_text(good);pack2=r/'data/stm32u3/pack2_board1.bin';raw=bytearray(pack2.read_bytes());raw[20]^=1;pack2.write_bytes(bytes(raw))
            with self.assertRaisesRegex(ValueError,'PACK2 does not rebuild'):v.st_u3(r)

    def test_modified_or_unsafe_inventory_rejected(self):
        with tempfile.TemporaryDirectory() as tmp:
            r=Path(tmp);(r/'data').mkdir();(r/'data/x').write_bytes(b'modified')
            item=dict(path='data/x',sha256='0'*64,bytes=8,kind='observation')
            for name in ['data/x','../escape','/tmp/escape']:
                item['path']=name;(r/'data/index.json').write_text(json.dumps({'files':[item]}))
                with self.assertRaises(ValueError):v.inventory(r)

    def test_unindexed_data_rejected(self):
        with tempfile.TemporaryDirectory() as tmp:
            r=Path(tmp);(r/'data').mkdir()
            for name in ('README.md','verification.json'):(r/'data'/name).write_text('')
            (r/'data/x').write_bytes(b'capture')
            (r/'data/index.json').write_text(json.dumps({'files':[dict(path='data/x',sha256=hashlib.sha256(b'capture').hexdigest(),bytes=7,kind='observation')]}))
            self.assertEqual(v.inventory(r),1)
            (r/'data/unindexed').write_bytes(b'extra')
            with self.assertRaisesRegex(ValueError,'unindexed'):v.inventory(r)

    def test_indexed_relative_duplicate_link_and_escape(self):
        with tempfile.TemporaryDirectory() as tmp:
            r=Path(tmp);(r/'data/a').mkdir(parents=True);(r/'data/b').mkdir()
            raw=b'original captured bytes';(r/'data/a/probe').write_bytes(raw)
            (r/'data/b/probe').symlink_to('../a/probe')
            entries=[dict(path=f'data/{part}/probe',sha256=hashlib.sha256(raw).hexdigest(),bytes=len(raw),kind='observation') for part in ('a','b')]
            for name in ('README.md','verification.json'):(r/'data'/name).write_text('')
            (r/'data/index.json').write_text(json.dumps({'files':entries}))
            self.assertEqual(v.inventory(r),2)
            (r/'data/b/probe').unlink();(r/'data/b/probe').symlink_to('../../../outside')
            with self.assertRaisesRegex(ValueError,'unsafe or unindexed'):v.inventory(r)
            (r/'data/b/probe').unlink();(r/'data/b/probe').symlink_to('../a/probe')
            entries[1]['sha256']='0'*64
            (r/'data/index.json').write_text(json.dumps({'files':entries}))
            with self.assertRaisesRegex(ValueError,'unsafe or unindexed'):v.inventory(r)

    def test_replay_assertions_survive_pythonoptimize(self):
        with tempfile.TemporaryDirectory() as tmp:
            script=Path(tmp)/'must-fail.py';script.write_text('assert False, "check was skipped"\n')
            with patch.dict(os.environ,{'PYTHONOPTIMIZE':'1'}):
                with self.assertRaisesRegex(ValueError,'check was skipped'):
                    v.replay_command(ROOT,[script])

if __name__=='__main__':unittest.main()
