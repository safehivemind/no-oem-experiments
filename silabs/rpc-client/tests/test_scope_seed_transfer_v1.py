"""Exercise the chip's seed envelope against protocol-v1's exact bytes."""
import ctypes as C
import json
from pathlib import Path
import subprocess
import tempfile
import unittest

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

ROOT=Path(__file__).resolve().parents[1]
SHARED=ROOT.parents[1]


class SeedTransferV1(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.temp=tempfile.TemporaryDirectory()
        stub=Path(cls.temp.name)/'psa.c'
        stub.write_text('''#include <openssl/evp.h>\n#include <string.h>\n#include "scope_session.h"\n#include "psa/crypto.h"\n
static uint8_t aes[32],pub[65],nonce[12];
void set_material(const uint8_t *k,const uint8_t *p,const uint8_t *iv){
  memcpy(aes,k,32);memcpy(pub,p,65);memcpy(nonce,iv,12);
}
int scope_session_receiver(psa_key_id_t own,const uint8_t peer[65],
                           const uint8_t digest[32],psa_key_id_t *id){
  if((own!=1&&own!=2)||peer[0]!=4||!digest[0])return -1;
  *id=55;return 0;
}
int psa_export_public_key(psa_key_id_t id,uint8_t *out,size_t cap,size_t *n){
  if(id!=1||cap<65)return -1;
  memcpy(out,pub,65);*n=65;return 0;
}
int psa_destroy_key(psa_key_id_t id){return id==55?0:-1;}
int psa_generate_random(uint8_t *out,size_t n){if(n!=12)return -1;memcpy(out,nonce,12);return 0;}
int psa_aead_encrypt(psa_key_id_t id,uint32_t alg,const uint8_t *iv,size_t ivn,
    const uint8_t *aad,size_t aadn,const uint8_t *in,size_t in_n,
    uint8_t *out,size_t cap,size_t *used){
  if(id!=55||alg!=PSA_ALG_GCM||ivn!=12||aadn!=32||in_n!=32||cap<48)return -1;
  EVP_CIPHER_CTX *c=EVP_CIPHER_CTX_new();int n=0,w=0,ok=0;
  if(!c)return -1;
  ok=EVP_EncryptInit_ex(c,EVP_aes_256_gcm(),0,0,0)==1 &&
     EVP_EncryptInit_ex(c,0,0,aes,iv)==1 &&
     EVP_EncryptUpdate(c,0,&n,aad,32)==1 &&
     EVP_EncryptUpdate(c,out,&w,in,32)==1 &&
     EVP_EncryptFinal_ex(c,out+w,&n)==1 &&
     EVP_CIPHER_CTX_ctrl(c,EVP_CTRL_GCM_GET_TAG,16,out+32)==1;
  EVP_CIPHER_CTX_free(c);*used=ok?48:0;return ok?0:-1;
}
int psa_aead_decrypt(psa_key_id_t id,uint32_t alg,const uint8_t *iv,size_t ivn,
    const uint8_t *aad,size_t aadn,const uint8_t *in,size_t in_n,
    uint8_t *out,size_t cap,size_t *used){
  if(id!=55||alg!=PSA_ALG_GCM||ivn!=12||aadn!=32||in_n!=48||cap<32)return -1;
  EVP_CIPHER_CTX *c=EVP_CIPHER_CTX_new();int n=0,w=0,ok=0;
  if(!c)return -1;
  ok=EVP_DecryptInit_ex(c,EVP_aes_256_gcm(),0,0,0)==1 &&
     EVP_DecryptInit_ex(c,0,0,aes,iv)==1 &&
     EVP_DecryptUpdate(c,0,&n,aad,32)==1 &&
     EVP_DecryptUpdate(c,out,&w,in,32)==1 &&
     EVP_CIPHER_CTX_ctrl(c,EVP_CTRL_GCM_SET_TAG,16,(void *)(in+32))==1 &&
     EVP_DecryptFinal_ex(c,out+w,&n)==1;
  EVP_CIPHER_CTX_free(c);*used=ok?32:0;return ok?0:-1;
}
''')
        out=Path(cls.temp.name)/'transfer.so'
        subprocess.run(['cc','-shared','-fPIC','-Wall','-Wextra','-Werror',
                        '-I'+str(ROOT/'tests/mock_psa'),'-I'+str(ROOT/'fw'),
                        str(ROOT/'fw/scope_seed_transfer.c'),str(stub),
                        '-lcrypto','-o',str(out)],check=True)
        cls.lib=C.CDLL(str(out))
        cls.lib.set_material.argtypes=[C.c_char_p,C.c_char_p,C.c_char_p]
        cls.lib.scope_seed_transfer_seal.argtypes=[C.c_uint32,C.c_char_p,C.c_char_p,
                                                    C.c_char_p,C.c_char_p,C.c_void_p]
        cls.lib.scope_seed_transfer_open.argtypes=[C.c_uint32,C.c_char_p,C.c_char_p,
                                                    C.c_char_p,C.c_void_p]
        cls.fixture=json.loads((SHARED/'fixtures/protocol-v1.json').read_text())

    @classmethod
    def tearDownClass(cls):cls.temp.cleanup()

    def test_exact_envelope_and_tamper(self):
        f=self.fixture
        sender=ec.derive_private_key(f['test_only_sender_ephemeral_scalar'],ec.SECP256R1())
        recipient=ec.EllipticCurvePublicKey.from_encoded_point(
            ec.SECP256R1(),bytes.fromhex(f['fields']['recipient_ephemeral']))
        shared=sender.exchange(ec.ECDH(),recipient)
        digest=bytes.fromhex(f['transcript_sha256'])
        aes=HKDF(algorithm=hashes.SHA256(),length=32,salt=digest,
                 info=b'No-OEM scope-key transfer v1').derive(shared)
        sender_pub=bytes.fromhex(f['fields']['sender_ephemeral'])
        recipient_pub=bytes.fromhex(f['fields']['recipient_ephemeral'])
        nonce=bytes.fromhex(f['test_only_nonce_hex'])
        seed=bytes.fromhex(f['test_only_scope_seed_hex'])
        self.lib.set_material(aes,sender_pub,nonce)
        envelope=C.create_string_buffer(60)
        self.assertEqual(self.lib.scope_seed_transfer_seal(1,sender_pub,seed,
                                                            recipient_pub,digest,envelope),0)
        self.assertEqual(envelope.raw.hex(),f['envelope_hex'])
        opened=C.create_string_buffer(32)
        self.assertEqual(self.lib.scope_seed_transfer_open(2,sender_pub,digest,
                                                            envelope.raw,opened),0)
        self.assertEqual(opened.raw,seed)
        tampered=bytearray(envelope.raw);tampered[12]^=1
        self.assertNotEqual(self.lib.scope_seed_transfer_open(2,sender_pub,digest,
                                                               bytes(tampered),opened),0)
        self.assertEqual(opened.raw,bytes(32))


if __name__=='__main__':unittest.main()
