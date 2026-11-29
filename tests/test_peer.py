import json
from pathlib import Path
from dataclasses import replace
import unittest
from eth_utils import keccak
from common.protocol import decode_transcript
from common.peer import MemberState, verify_peer_signature

F=json.loads((Path(__file__).resolve().parents[1]/'fixtures/protocol-v1.json').read_text())

class FixtureChain:
    """TEST ONLY: does not authenticate Ethereum state."""
    def __init__(self,state):self.state=state
    def resolve_active(self,member,transcript):return self.state

class PeerTests(unittest.TestCase):
    def setUp(self):
        self.t=decode_transcript(bytes.fromhex(F['encoded_hex']))
        self.key=bytes.fromhex(F['identity_p256_public_hex'])
        self.sig=bytes.fromhex(F['identity_p256_signature_raw_hex'])
        self.state=MemberState(self.t.sender_member,self.t.sender_category,
            keccak(text='NO_OEM_SILABS_SE_FAMILY_V1'),keccak(self.key),True)
    def verify(self,t=None,state=None,key=None,sig=None):
        return verify_peer_signature(t or self.t,sig or self.sig,key or self.key,
            self.t.sender_member,FixtureChain(state or self.state))
    def test_admitted_key_without_member_allowlist(self):
        self.assertEqual(self.verify().member,self.t.sender_member)
    def test_changed_key_or_authenticated_binding(self):
        with self.assertRaisesRegex(ValueError,'storage'):
            self.verify(state=replace(self.state,session_key_hash=bytes(32)))
        with self.assertRaisesRegex(ValueError,'category'):
            self.verify(state=replace(self.state,category=bytes(32)))
        with self.assertRaisesRegex(ValueError,'family'):
            self.verify(state=replace(self.state,family=bytes(32)))
    def test_changed_challenge_fails_signature(self):
        with self.assertRaisesRegex(ValueError,'signature'):
            self.verify(t=replace(self.t,sender_challenge=b'\x99'*32))
    def test_unavailable_chain_cannot_be_replaced_by_claimed_snapshot(self):
        class Unavailable:
            def resolve_active(self,*args):raise ValueError('missing authenticated chain')
        with self.assertRaisesRegex(ValueError,'authenticated chain'):
            verify_peer_signature(self.t,self.sig,self.key,self.t.sender_member,Unavailable())

if __name__=='__main__':unittest.main()
