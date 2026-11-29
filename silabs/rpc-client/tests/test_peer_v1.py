"""Check the chip transcript parser against the frozen peer fixture."""
import ctypes as C
import json
from pathlib import Path
import subprocess
import tempfile
import unittest
from cryptography.hazmat.primitives.asymmetric.utils import decode_dss_signature

ROOT = Path(__file__).resolve().parents[1]
SHARED = ROOT.parents[1]


class PeerV1(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.temp = tempfile.TemporaryDirectory()
        stub = Path(cls.temp.name) / 'psa.c'
        stub.write_text('''#include <openssl/ec.h>\n#include <openssl/ecdsa.h>\n#include <openssl/obj_mac.h>\n#include <openssl/sha.h>\n#include <string.h>\n#include "psa/crypto.h"\n
static uint8_t imported_public[65];
static int imported_curve;
void psa_set_key_type(psa_key_attributes_t *a, uint32_t v) { a->type=v; }
void psa_set_key_bits(psa_key_attributes_t *a, uint32_t v) { a->bits=v; }
void psa_set_key_usage_flags(psa_key_attributes_t *a, uint32_t v) { a->usage=v; }
void psa_set_key_algorithm(psa_key_attributes_t *a, uint32_t v) { a->alg=v; }
void psa_reset_key_attributes(psa_key_attributes_t *a) { *a=(psa_key_attributes_t){0}; }
int psa_import_key(const psa_key_attributes_t *a, const uint8_t *p, size_t n, psa_key_id_t *id) {
  int curve=a->type==PSA_KEY_TYPE_ECC_PUBLIC_KEY(PSA_ECC_FAMILY_SECP_R1)
      ?NID_X9_62_prime256v1:a->type==PSA_KEY_TYPE_ECC_PUBLIC_KEY(PSA_ECC_FAMILY_SECP_K1)
      ?NID_secp256k1:0;
  if (!curve || n != 65) return -1;
  EC_GROUP *g=EC_GROUP_new_by_curve_name(curve);
  EC_POINT *point=EC_POINT_new(g);
  int ok=EC_POINT_oct2point(g,point,p,n,0) && EC_POINT_is_on_curve(g,point,0)==1;
  EC_POINT_free(point); EC_GROUP_free(g); *id=ok?1:0;
  if(ok){memcpy(imported_public,p,65);imported_curve=curve;}
  return ok?0:-1;
}
int psa_destroy_key(psa_key_id_t id) { if(id!=1)return -1;imported_curve=0;return 0; }
int psa_verify_hash(psa_key_id_t id,uint32_t alg,const uint8_t *digest,size_t n,
                    const uint8_t *sig,size_t sig_len) {
  if(id!=1||!imported_curve||alg!=PSA_ALG_ECDSA(PSA_ALG_SHA_256)||n!=32||sig_len!=64)return -1;
  EC_KEY *key=EC_KEY_new_by_curve_name(imported_curve);
  const EC_GROUP *group=EC_KEY_get0_group(key);
  EC_POINT *point=EC_POINT_new(group);
  ECDSA_SIG *s=ECDSA_SIG_new();
  BIGNUM *r=BN_bin2bn(sig,32,0),*v=BN_bin2bn(sig+32,32,0);
  int ok=EC_POINT_oct2point(group,point,imported_public,65,0)&&
         EC_KEY_set_public_key(key,point)&&ECDSA_SIG_set0(s,r,v);
  if(ok){r=0;v=0;ok=ECDSA_do_verify(digest,32,s,key)==1;}
  BN_free(r);BN_free(v);ECDSA_SIG_free(s);EC_POINT_free(point);EC_KEY_free(key);
  return ok?0:-1;
}
int psa_hash_compute(uint32_t alg, const uint8_t *p, size_t n, uint8_t *out, size_t cap, size_t *used) {
  if (alg!=PSA_ALG_SHA_256 || cap<32) return -1;
  SHA256(p,n,out); *used=32; return 0;
}\n''')
        out = Path(cls.temp.name) / 'peer.so'
        subprocess.run(['cc', '-shared', '-fPIC', '-Wall', '-Wextra', '-Werror',
                        '-Wno-deprecated-declarations', '-I'+str(ROOT/'tests/mock_psa'),
                        '-I'+str(ROOT/'fw'), str(ROOT/'fw/peer_v1.c'), str(stub),
                        '-lcrypto', '-o', str(out)], check=True)
        cls.lib = C.CDLL(str(out))
        cls.lib.peer_v1_hash.argtypes = [C.c_char_p, C.c_size_t, C.c_char_p, C.c_void_p]
        cls.lib.peer_v1_verify_identity.argtypes = [C.c_char_p, C.c_size_t,
            C.c_char_p, C.c_char_p, C.c_int, C.c_char_p]
        cls.fixture = json.loads((SHARED/'fixtures/protocol-v1.json').read_text())

    @classmethod
    def tearDownClass(cls):
        cls.temp.cleanup()

    def check(self, raw, application):
        out = C.create_string_buffer(32)
        rc = self.lib.peer_v1_hash(raw, len(raw), application, out)
        return rc, out.raw

    def test_fixture_and_rejections(self):
        f = self.fixture
        raw = bytes.fromhex(f['encoded_hex'])
        app = bytes.fromhex(f['fields']['application'])
        self.assertEqual(len(raw), 520)
        self.assertEqual(self.check(raw, app), (0, bytes.fromhex(f['transcript_sha256'])))
        for at in (0, 54, 57, 301, 366, 510):
            bad = bytearray(raw)
            bad[at] ^= 1
            self.assertNotEqual(self.check(bytes(bad), app)[0], 0, at)
        for start, length in ((77, 32), (237, 32), (269, 32), (431, 32)):
            bad = bytearray(raw)
            bad[start:start+length] = bytes(length)
            self.assertNotEqual(self.check(bytes(bad), app)[0], 0, start)
        bad = bytearray(raw)
        bad[519] = 9
        self.assertNotEqual(self.check(bytes(bad), app)[0], 0)
        bad = bytearray(raw)
        bad[471] ^= 1
        self.assertNotEqual(self.check(bytes(bad), app)[0], 0)
        self.assertNotEqual(self.check(raw[:-1], app)[0], 0)
        self.assertNotEqual(self.check(raw, bytes(20))[0], 0)

    def test_identity_signature_math_and_tamper(self):
        f = self.fixture
        raw = bytes.fromhex(f['encoded_hex'])
        app = bytes.fromhex(f['fields']['application'])
        p256 = bytes.fromhex(f['identity_p256_public_hex'])
        sig = bytes.fromhex(f['identity_p256_signature_raw_hex'])
        verify = self.lib.peer_v1_verify_identity
        self.assertEqual(verify(raw, len(raw), app, p256, 0, sig), 0)
        self.assertNotEqual(verify(raw, len(raw), app, p256, 1, sig), 0)
        changed = bytearray(raw)
        changed[237] ^= 1
        self.assertNotEqual(verify(bytes(changed), len(changed), app, p256, 0, sig), 0)
        bad_sig = bytearray(sig)
        bad_sig[4] ^= 1
        self.assertNotEqual(verify(raw, len(raw), app, p256, 0, bytes(bad_sig)), 0)
        k1 = bytes.fromhex(f['identity_k1_public_hex'])
        r, s = decode_dss_signature(bytes.fromhex(f['identity_k1_signature_der_hex']))
        k1_sig = r.to_bytes(32, 'big') + s.to_bytes(32, 'big')
        self.assertEqual(verify(raw, len(raw), app, k1, 1, k1_sig), 0)
        self.assertNotEqual(verify(raw, len(raw), app, k1, 0, k1_sig), 0)


if __name__ == '__main__':
    unittest.main()
