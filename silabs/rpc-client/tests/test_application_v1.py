"""Conformance of the chip's DemoV1 ABI and graffiti hashes to shared fixtures."""
import ctypes as C
import json
from pathlib import Path
import subprocess
import tempfile
import unittest

from eth_abi import encode

ROOT = Path(__file__).resolve().parents[1]
SHARED = ROOT.parents[1]


class ApplicationV1(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.temp = tempfile.TemporaryDirectory()
        stub = Path(cls.temp.name) / 'sha.c'
        stub.write_text('''#include <openssl/sha.h>\n#include "psa/crypto.h"\n
int psa_hash_compute(uint32_t alg, const uint8_t *in, size_t n, uint8_t *out,
                     size_t cap, size_t *used) {
  if (alg != PSA_ALG_SHA_256 || cap < 32) return -1;
  SHA256(in, n, out); *used = 32; return PSA_SUCCESS;
}\n''')
        out = Path(cls.temp.name) / 'app.so'
        subprocess.run(['cc', '-shared', '-fPIC', '-Wall', '-Wextra', '-Werror',
                        '-I'+str(ROOT/'tests/mock_psa'), '-I'+str(ROOT/'fw'),
                        str(ROOT/'fw/application_v1.c'), str(ROOT/'fw/protocol.c'),
                        str(stub), '-lcrypto', '-o', str(out)], check=True)
        cls.lib = C.CDLL(str(out))
        cls.fixture = json.loads((SHARED/'fixtures/application-v1.json').read_text())
        cls.protocol = json.loads((SHARED/'fixtures/protocol-v1.json').read_text())
        cls.lib.application_v1_context_hash.argtypes = [C.c_char_p, C.c_char_p, C.c_size_t, C.c_void_p]
        cls.lib.application_v1_graffiti_digest.argtypes = [C.c_char_p, C.c_char_p, C.c_uint64, C.c_char_p, C.c_size_t, C.c_void_p]
        cls.lib.application_v1_possession_message.argtypes = [C.c_char_p, C.c_void_p]

    @classmethod
    def tearDownClass(cls):
        cls.temp.cleanup()

    def test_request_context_and_possession(self):
        f = self.fixture
        values = [bytes.fromhex(v[2:]) if isinstance(v, str) and len(v) == 66 else v
                  for v in f['request']]
        raw = encode([f['request_abi_type']], [tuple(values)])
        app = bytes.fromhex(f['application'][2:])
        out = C.create_string_buffer(32)
        self.assertEqual(self.lib.application_v1_context_hash(app, raw, len(raw), out), 0)
        self.assertEqual(out.raw.hex(), f['context_hash'][2:])
        possession = C.create_string_buffer(96)
        self.assertEqual(self.lib.application_v1_possession_message(out.raw, possession), 0)
        self.assertEqual(possession.raw.hex(), f['possession_raw'][2:])
        for bad in (raw[:-1], b'\1'+raw[1:]):
            self.assertNotEqual(self.lib.application_v1_context_hash(app, bad, len(bad), out), 0)

    def test_graffiti_and_possession_digest(self):
        p = self.protocol
        app = bytes.fromhex(p['fields']['application'])
        scope = bytes.fromhex(p['fields']['scope'])
        for raw_hex, want in ((p['graffiti_raw_hex'], p['graffiti_digest_hex']),
                              (p['possession_raw_hex'], p['possession_digest_hex'])):
            raw = bytes.fromhex(raw_hex)
            out = C.create_string_buffer(32)
            self.assertEqual(self.lib.application_v1_graffiti_digest(app, scope, 1, raw, len(raw), out), 0)
            self.assertEqual(out.raw.hex(), want)
        forbidden = bytes.fromhex(self.fixture['forbidden_raw'][2:])
        self.assertNotEqual(self.lib.application_v1_graffiti_digest(app, scope, 1, forbidden, len(forbidden), out), 0)
        self.assertNotEqual(self.lib.application_v1_graffiti_digest(app, scope, 2, raw, len(raw), out), 0)


if __name__ == '__main__':
    unittest.main()
