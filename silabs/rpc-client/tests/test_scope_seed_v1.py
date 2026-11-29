"""Check the chip's seed HKDF and public points against protocol-v1."""
import ctypes as C
import json
from pathlib import Path
import subprocess
import tempfile
import unittest

ROOT=Path(__file__).resolve().parents[1]
SHARED=ROOT.parents[1]


class ScopeSeedV1(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.temp=tempfile.TemporaryDirectory()
        stub=Path(cls.temp.name)/'psa.c'
        stub.write_text('''#include <openssl/ec.h>\n#include <openssl/obj_mac.h>\n#include <openssl/hmac.h>\n#include <openssl/sha.h>\n#include <string.h>\n#include "psa/crypto.h"\n
static uint8_t key[32],scalar[32];
void psa_set_key_type(psa_key_attributes_t *a,uint32_t v){a->type=v;}
void psa_set_key_bits(psa_key_attributes_t *a,uint32_t v){a->bits=v;}
void psa_set_key_usage_flags(psa_key_attributes_t *a,uint32_t v){a->usage=v;}
void psa_set_key_algorithm(psa_key_attributes_t *a,uint32_t v){a->alg=v;}
void psa_reset_key_attributes(psa_key_attributes_t *a){*a=(psa_key_attributes_t){0};}
int psa_import_key(const psa_key_attributes_t *a,const uint8_t *p,size_t n,psa_key_id_t *id){
  if(n!=32)return -1;
  if(a->type==PSA_KEY_TYPE_HMAC){memcpy(key,p,32);*id=1;return 0;}
  if(a->type==PSA_KEY_TYPE_ECC_KEY_PAIR(PSA_ECC_FAMILY_SECP_R1)){
    memcpy(scalar,p,32);*id=2;return 0;
  }
  return -1;
}
int psa_mac_compute(psa_key_id_t id,uint32_t alg,const uint8_t *p,size_t n,
                    uint8_t *out,size_t cap,size_t *used){
  if(id!=1||alg!=PSA_ALG_HMAC(PSA_ALG_SHA_256)||cap<32)return -1;
  unsigned len=0;if(!HMAC(EVP_sha256(),key,32,p,n,out,&len)||len!=32)return -1;
  *used=32;return 0;
}
int psa_hash_compute(uint32_t alg,const uint8_t *p,size_t n,uint8_t *out,
                     size_t cap,size_t *used){
  if(alg!=PSA_ALG_SHA_256||cap<32)return -1;
  SHA256(p,n,out);*used=32;return 0;
}
int psa_export_public_key(psa_key_id_t id,uint8_t *out,size_t cap,size_t *used){
  if(id!=2||cap<65)return -1;
  EC_GROUP *g=EC_GROUP_new_by_curve_name(NID_X9_62_prime256v1);
  EC_POINT *point=EC_POINT_new(g);BIGNUM *k=BN_bin2bn(scalar,32,0);
  int ok=EC_POINT_mul(g,point,k,0,0,0)==1;
  size_t n=ok?EC_POINT_point2oct(g,point,POINT_CONVERSION_UNCOMPRESSED,out,cap,0):0;
  BN_free(k);EC_POINT_free(point);EC_GROUP_free(g);*used=n;return n==65?0:-1;
}
int psa_destroy_key(psa_key_id_t id){if(id==1)memset(key,0,32);if(id==2)memset(scalar,0,32);return 0;}
''')
        out=Path(cls.temp.name)/'seed.so'
        subprocess.run(['cc','-shared','-fPIC','-Wall','-Wextra','-Werror',
                        '-Wno-deprecated-declarations','-I'+str(ROOT/'tests/mock_psa'),
                        '-I'+str(ROOT/'fw'),str(ROOT/'fw/scope_seed_v1.c'),
                        str(stub),'-lcrypto','-o',str(out)],check=True)
        cls.lib=C.CDLL(str(out))
        cls.lib.scope_seed_v1_derive.argtypes=[C.c_char_p,C.c_char_p,C.c_char_p,
                                                C.c_int,C.c_void_p,C.c_void_p]
        cls.fixture=json.loads((SHARED/'fixtures/protocol-v1.json').read_text())

    @classmethod
    def tearDownClass(cls):cls.temp.cleanup()

    def test_custody_and_application_points(self):
        f=self.fixture
        seed=bytes.fromhex(f['test_only_scope_seed_hex'])
        app=bytes.fromhex(f['fields']['application'])
        scope=bytes.fromhex(f['fields']['scope'])
        self.assertEqual(len(seed),32)
        for purpose,want in ((1,f['custody_public_hex']),
                             (2,f['application_public_hex'])):
            scalar=C.create_string_buffer(32);pub=C.create_string_buffer(65)
            self.assertEqual(self.lib.scope_seed_v1_derive(seed,app,scope,purpose,
                                                            scalar,pub),0)
            self.assertEqual(pub.raw.hex(),want)
            self.assertNotEqual(scalar.raw,bytes(32))
        self.assertNotEqual(self.lib.scope_seed_v1_derive(bytes(32),app,scope,1,
                                                           scalar,pub),0)
        self.assertNotEqual(self.lib.scope_seed_v1_derive(seed,app,scope,3,
                                                           scalar,pub),0)


if __name__=='__main__':unittest.main()
