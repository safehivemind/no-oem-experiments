"""Exercise chip preflight with a real secp256k1 DemoV1 Join signature."""
import ctypes as C
from pathlib import Path
import subprocess
import tempfile
import unittest

from coincurve import PrivateKey
from Crypto.Hash import keccak
from eth_abi import encode

ROOT = Path(__file__).resolve().parents[1]
APPLICATION = bytes.fromhex('6aa1136a52ec5f556834e35bf8b558a53a0581a4')
REQUEST_TYPES = ['uint8','bytes32','address','address','bytes32','uint256',
                 'uint64','bytes32','uint64','uint256','uint256','bytes32',
                 'uint256','uint256']


def kh(data):
    return keccak.new(digest_bits=256, data=data).digest()


class AdmissionV1(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.temp = tempfile.TemporaryDirectory()
        stub = Path(cls.temp.name) / 'psa.c'
        stub.write_text('''#include <openssl/ec.h>\n#include <openssl/ecdsa.h>\n#include <openssl/obj_mac.h>\n#include <openssl/sha.h>\n#include <string.h>\n#include "psa/crypto.h"\n
static EC_KEY *pub;
void psa_set_key_type(psa_key_attributes_t *a,uint32_t v){a->type=v;}
void psa_set_key_bits(psa_key_attributes_t *a,uint32_t v){a->bits=v;}
void psa_set_key_usage_flags(psa_key_attributes_t *a,uint32_t v){a->usage=v;}
void psa_set_key_algorithm(psa_key_attributes_t *a,uint32_t v){a->alg=v;}
void psa_reset_key_attributes(psa_key_attributes_t *a){*a=(psa_key_attributes_t){0};}
int psa_import_key(const psa_key_attributes_t *a,const uint8_t *p,size_t n,psa_key_id_t *id){
  if(a->type!=PSA_KEY_TYPE_ECC_PUBLIC_KEY(PSA_ECC_FAMILY_SECP_K1)||n!=65)return -1;
  pub=EC_KEY_new_by_curve_name(NID_secp256k1);
  const unsigned char *q=p;
  if(!o2i_ECPublicKey(&pub,&q,n)||q!=p+n){EC_KEY_free(pub);pub=0;return -1;}
  *id=1;return 0;
}
int psa_verify_hash(psa_key_id_t id,uint32_t alg,const uint8_t *h,size_t hn,
                    const uint8_t *sig,size_t sn){
  if(id!=1||!pub||alg!=PSA_ALG_ECDSA(PSA_ALG_SHA_256)||hn!=32||sn!=64)return -1;
  ECDSA_SIG *s=ECDSA_SIG_new();
  BIGNUM *r=BN_bin2bn(sig,32,0),*v=BN_bin2bn(sig+32,32,0);
  ECDSA_SIG_set0(s,r,v);
  int ok=ECDSA_do_verify(h,32,s,pub);
  ECDSA_SIG_free(s);return ok==1?0:-1;
}
int psa_destroy_key(psa_key_id_t id){if(id!=1)return -1;EC_KEY_free(pub);pub=0;return 0;}
int psa_hash_compute(uint32_t alg,const uint8_t *in,size_t n,uint8_t *out,
                     size_t cap,size_t *used){
  if(alg!=PSA_ALG_SHA_256||cap<32)return -1;
  SHA256(in,n,out);*used=32;return 0;
}
''')
        out = Path(cls.temp.name) / 'admission.so'
        subprocess.run(['cc','-shared','-fPIC','-Wall','-Wextra','-Werror',
                        '-Wno-deprecated-declarations','-I'+str(ROOT/'tests/mock_psa'),
                        '-I'+str(ROOT/'fw'),str(ROOT/'fw/admission_v1.c'),
                        str(ROOT/'fw/application_v1.c'),str(ROOT/'fw/protocol.c'),
                        str(stub),'-lcrypto','-o',str(out)],check=True)
        cls.lib=C.CDLL(str(out))
        cls.lib.admission_v1_validate.argtypes=[C.c_char_p,C.c_size_t,C.c_char_p,
                                                 C.c_char_p,C.c_char_p,C.c_void_p]

    @classmethod
    def tearDownClass(cls):
        cls.temp.cleanup()

    def test_signed_join_and_rejections(self):
        signer=PrivateKey.from_int(3)
        signer_pub=signer.public_key.format(compressed=False)
        signer_address=kh(signer_pub[1:])[-20:]
        session_pub=PrivateKey.from_int(7).public_key.format(compressed=False)
        request=(0,bytes.fromhex('55'*32),bytes.fromhex('33'*20),signer_address,
                 kh(session_pub),0,1900000060,bytes(32),1,0,0,bytes(32),0,0)
        raw=encode(REQUEST_TYPES,request)
        context=kh(encode(['string','uint256','address','('+','.join(REQUEST_TYPES)+')'],
                          ['NO_OEM_APPLICATION_V1',11155111,APPLICATION,request]))
        digest=kh(b'\x19Ethereum Signed Message:\n32'+context)
        signature=signer.sign_recoverable(digest,hasher=None)[:64]
        out=C.create_string_buffer(32)
        check=lambda r,s,p=session_pub,k=signer_pub: self.lib.admission_v1_validate(
            r,len(r),p,k,s,out)
        self.assertEqual(check(raw,signature),0)
        self.assertEqual(out.raw,context)
        self.assertNotEqual(check(raw,bytes(64)),0)
        changed=bytearray(raw);changed[160+31]=1
        self.assertNotEqual(check(bytes(changed),signature),0)
        self.assertNotEqual(check(raw,signature,PrivateKey.from_int(8).public_key.format(compressed=False)),0)
        self.assertNotEqual(check(raw,signature,k=PrivateKey.from_int(9).public_key.format(compressed=False)),0)
        bootstrap=bytearray(raw);bootstrap[31]=2
        self.assertNotEqual(check(bytes(bootstrap),signature),0)


if __name__=='__main__':unittest.main()
