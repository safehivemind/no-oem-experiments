"""Leaf SPKI pin against the captured live publicnode.com chain (public certs)."""
import ctypes as C
import os
from pathlib import Path
import subprocess
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]
MBEDTLS = Path(os.environ.get('MBEDTLS_DIR', Path.home() / 'installing/mbedtls-3.6.2'))
CHAIN = (ROOT / 'tests/rpc-publicnode-chain-20260923.pem').read_text()


class TlsPin(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.temp = tempfile.TemporaryDirectory()
        tmp = Path(cls.temp.name)
        (tmp / 'harness.c').write_text('''#include "tls_pin.h"
#include "psa/crypto.h"
#include <string.h>
int check(const char *pem) {
  mbedtls_x509_crt crt;
  mbedtls_x509_crt_init(&crt);
  int rc = psa_crypto_init() || mbedtls_x509_crt_parse(&crt, (const unsigned char *)pem, strlen(pem) + 1)
      ? -2 : tls_pin_leaf(&crt);
  mbedtls_x509_crt_free(&crt);
  return rc;
}
int check_null(void) { return tls_pin_leaf(0); }
''')
        subprocess.run(['cc', '-shared', '-fPIC', '-Wall', '-Wextra', '-Werror', f'-I{MBEDTLS / "include"}',
                        f'-I{ROOT / "fw"}', str(tmp / 'harness.c'), str(ROOT / 'fw/tls_pin.c'),
                        str(ROOT / 'fw/protocol.c'), str(MBEDTLS / 'library/libmbedx509.a'),
                        str(MBEDTLS / 'library/libmbedcrypto.a'), '-o', str(tmp / 'pin.so')], check=True)
        cls.lib = C.CDLL(str(tmp / 'pin.so'))

    @classmethod
    def tearDownClass(cls):
        cls.temp.cleanup()

    def test_live_leaf_passes_and_other_keys_fail(self):
        leaf, intermediate = ['-----BEGIN' + p for p in CHAIN.split('-----BEGIN')[1:]]
        self.assertEqual(self.lib.check(leaf.encode()), 0)
        self.assertEqual(self.lib.check(intermediate.encode()), -1)
        self.assertEqual(self.lib.check_null(), -1)


if __name__ == '__main__':
    unittest.main()
