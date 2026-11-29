import types
import unittest

from eth_keys import keys
from eth_utils import keccak

from common.protocol import ACTION_TRANSFER, PeerTranscript, ScopeContext
from dstack.policy import REQUEST_FIELDS, Web3ChainPolicy
from dstack.participant import Denied


class Function:
    def __init__(self, value, calls):
        self.value,self.calls=value,calls
    def call(self, *, block_identifier):
        self.calls.append(block_identifier)
        return self.value


class Functions:
    def __init__(self, calls):self.calls=calls
    def paused(self):return Function(False,self.calls)
    def nonces(self, _owner):return Function(0,self.calls)
    def categories(self, _category):
        return Function(('0x'+'11'*20,b'\x22'*32,b'\x33'*32,b'\x44'*32,True,True),self.calls)
    def contextHash(self, _request):return Function(b'\xaa'*32,self.calls)


class Web3PolicyTests(unittest.TestCase):
    def setUp(self):
        self.calls=[]
        self.policy=Web3ChainPolicy('https://example.invalid',b'\x55'*20,b'\x66'*32,
                                    b'\x77'*32,b'\x88'*32,b'\x99'*20,clock=lambda:1000)
        self.policy.contract=types.SimpleNamespace(functions=Functions(self.calls))
        self.policy._finalized=lambda:types.SimpleNamespace(number=50,timestamp=900)
        self.request=dict.fromkeys(REQUEST_FIELDS,0)
        self.request.update(action=0,category=b'\x88'*32,owner=b'\x99'*20,
                            member_signer=b'\xbb'*20,session_key_hash=b'\xcc'*32,
                            nonce=0,valid_until=1030,scope=b'\x00'*32,epoch=1,
                            envelope_digest=b'\x00'*32)

    def test_request_uses_local_deadline_and_integer_block_identifier(self):
        self.assertEqual(self.policy.admission_context(self.request,b'\xbb'*20),b'\xaa'*32)
        self.assertTrue(self.calls)
        self.assertEqual(set(self.calls),{50,'latest'})
        self.request['valid_until']=1061
        with self.assertRaisesRegex(Denied,'deadline'):
            self.policy.admission_context(self.request,b'\xbb'*20)

    def test_unreviewed_fields_and_non_tls_rpc_fail(self):
        self.request['host_supplied_policy']=True
        with self.assertRaisesRegex(Denied,'noncanonical'):
            self.policy.admission_context(self.request,b'\xbb'*20)
        with self.assertRaises(Denied):
            Web3ChainPolicy('http://example.invalid',b'\x55'*20,b'\x66'*32,
                            b'\x77'*32,b'\x88'*32,b'\x99'*20)

    def test_peer_key_requires_retained_hash_at_selected_and_latest_blocks(self):
        peer_public=keys.PrivateKey((3).to_bytes(32,'big')).public_key.to_compressed_bytes()
        local=b'\xaa'*32; peer=b'\xbb'*32; category=b'\x88'*32
        class PeerFunctions:
            def __init__(self):
                self.latest_hash=keccak(peer_public)
                self.local_hash=b'\x01'*32
                self.peer_category=category
            def categories(self,_category):
                family=keccak(text='NO_OEM_DSTACK_KMS_FAMILY_V1')
                return Function(('0x'+'11'*20,b'\x22'*32,family,b'\x44'*32,True,True),[])
            def members(self,member):
                return Function(('0x'+'99'*20,self.peer_category if member==peer else category,900,False),[])
            def isActive(self,_member):return Function(True,[])
            def sharedKeys(self,_scope):return Function((0,0,b'\x00'*32,False),[])
            def applicationKeys(self,_scope):return Function((0,0,b'\x00'*32,0,False),[])
            def memberSessionKeyHash(self,member):
                class AtBlock:
                    def call(inner,*,block_identifier):
                        if member==local:return self.local_hash
                        return self.latest_hash if block_identifier==50 else keccak(peer_public)
                return AtBlock()
        functions=PeerFunctions()
        self.policy.contract=types.SimpleNamespace(functions=functions)
        self.policy.bind_local_member(local,b'\x01'*32)
        self.policy.w3=types.SimpleNamespace(eth=types.SimpleNamespace(
            get_block=lambda number:types.SimpleNamespace(number=number,timestamp=900,hash=b'\x45'*32)))
        t=PeerTranscript(11155111,b'\x55'*20,b'\x77'*32,local,peer,category,category,
                         b'\x01'*32,b'\x02'*32,b'\x04'+b'\x03'*64,b'\x04'+b'\x04'*64,
                         b'\x45'*32,49,category,1,1100,ACTION_TRANSFER)
        self.assertEqual(self.policy.peer_key(t,local,peer_public),(peer_public,'secp256k1'))
        functions.peer_category=b'\x90'*32
        cross=PeerTranscript(**{**t.__dict__,'recipient_category':functions.peer_category})
        with self.assertRaisesRegex(Denied,'category seed transfer'):
            self.policy.peer_key(cross,local,peer_public)
        functions.peer_category=category
        with self.assertRaisesRegex(Denied,'retained'):
            self.policy.peer_key(t,local,b'\x02'+b'\x01'*32)
        functions.latest_hash=b'\x02'*32
        with self.assertRaisesRegex(Denied,'retained'):
            self.policy.peer_key(t,local,peer_public)
        functions.latest_hash=keccak(peer_public)
        self.assertIsNone(self.policy.authorize_scope(
            ScopeContext(11155111,b'\x55'*20,category,1),bootstrap=True))
        functions.local_hash=b'\x02'*32
        with self.assertRaisesRegex(Denied,'local member key'):
            self.policy.authorize_scope(ScopeContext(11155111,b'\x55'*20,category,1),bootstrap=True)


if __name__=='__main__':unittest.main()
