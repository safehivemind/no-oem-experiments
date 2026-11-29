import hashlib
import unittest

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec, utils
from eth_abi import decode as abi_decode
from eth_keys import keys
from eth_utils import keccak

from common.parcel_receipt import verify_donor_parcel_signature
from common.protocol import (ACTION_TRANSFER, GRAFFITI_PREFIX, OVERALL_SCOPE,
                             P256_ORDER, PeerTranscript, ScopeContext, acceptance_bytes,
                             decode_transcript, encode_transcript,
                             graffiti_digest, public_p256)
from dstack.participant import DstackIdentity, Denied, MemoryScopeStore, Participant
from dstack.agent import _wire, create_app

APP = bytes.fromhex('ab' * 20)
RUN = bytes.fromhex('cd' * 32)
CATEGORY = bytes.fromhex('ef' * 32)
OWNER = bytes.fromhex('44' * 20)


def identity(n):
    derived = keys.PrivateKey(n.to_bytes(32, 'big'))
    app = keys.PrivateKey((n + 10).to_bytes(32, 'big'))
    kms = keys.PrivateKey((99).to_bytes(32, 'big'))
    derived_pub = derived.public_key.to_compressed_bytes()
    app_pub = app.public_key.to_compressed_bytes()
    app_sig = bytes(app.sign_msg_hash(keccak(b'ethereum:' + derived_pub.hex().encode())))
    kms_sig = bytes(kms.sign_msg_hash(keccak(b'dstack-kms-issued:' + APP + app_pub)))
    return DstackIdentity(n.to_bytes(32, 'big'), APP, app_sig, kms_sig,
                          kms.public_key.to_canonical_address())


class FixturePolicy:
    """Only test code installs these public-key and scope commitments."""
    chain_id, application, run_id, category = 11155111, APP, RUN, CATEGORY

    def __init__(self):
        self.peers = {}
        self.committed = {}
        self.enabled = True

    def admission_context(self, request, signer):
        if not self.enabled or request.get('member_signer',request.get('signer')) != signer or request.get('owner') != OWNER:
            raise Denied('fixture request not authorized')
        return hashlib.sha256(request['challenge'] + bytes((request['action'],))).digest()

    def peer_key(self, t, local_member, public_key):
        if not self.enabled:
            raise Denied('fixture peer policy disabled')
        peer = t.recipient_member if t.sender_member == local_member else t.sender_member
        peer_category = t.recipient_category if t.sender_member == local_member else t.sender_category
        if peer_category != self.category:
            raise Denied('fixture peer category denied')
        if self.peers[peer] != public_key:
            raise Denied('fixture retained peer key differs')
        return public_key, 'secp256k1'

    def authorize_scope(self, context, *, bootstrap):
        return self.committed.get(context.scope)


class ParticipantTests(unittest.TestCase):
    def setUp(self):
        self.policy = FixturePolicy()
        self.a = Participant(identity(1), self.policy, MemoryScopeStore())
        self.b = Participant(identity(2), self.policy, MemoryScopeStore())
        self.policy.peers = {self.a.member_id: self.a.identity.derived_public,
                             self.b.member_id: self.b.identity.derived_public}

    def transcript(self, a, b, action=ACTION_TRANSFER, scope=CATEGORY):
        return PeerTranscript(11155111, APP, RUN, self.a.member_id, self.b.member_id,
                              CATEGORY, CATEGORY, bytes.fromhex(a['challenge'].removeprefix('0x')),
                              bytes.fromhex(b['challenge'].removeprefix('0x')), bytes.fromhex(a['ephemeral'].removeprefix('0x')),
                              bytes.fromhex(b['ephemeral'].removeprefix('0x')), b'\x77' * 32, 100, scope, 1,
                              9999999999, action)

    def test_admission_proof_is_fresh_and_policy_gated(self):
        req={'owner':OWNER,'member_signer':self.a.identity.signer_address,'action':0,
             'session_key_hash':keccak(self.a.identity.derived_public),'challenge':b'one'}
        one=self.a.admission_proof(req)
        req['challenge']=b'two';two=self.a.admission_proof(req)
        self.assertNotEqual(one['context'],two['context'])
        proof=abi_decode(['(bytes,bytes,bytes,bytes,bytes)'],bytes.fromhex(one['proof']))[0]
        self.assertIn(proof[4][64],(27,28))
        sig=proof[4][:64]+bytes((proof[4][64]-27,))
        recovered=keys.Signature(sig).recover_public_key_from_msg_hash(
            keccak(b'\x19Ethereum Signed Message:\n32'+bytes.fromhex(one['context'])))
        self.assertEqual(recovered.to_canonical_address(),self.a.identity.signer_address)
        self.policy.enabled=False
        with self.assertRaises(Denied):self.a.admission_proof(req)

    def test_fresh_peer_transfer_and_dual_graffiti(self):
        a=self.a.prepare_peer();b=self.b.prepare_peer();t=self.transcript(a,b)
        raw=encode_transcript(t)
        sa=bytes.fromhex(self.a.propose_peer(bytes.fromhex(a['session_id']),raw,self.b.identity.derived_public)['signature'])
        sb=bytes.fromhex(self.b.propose_peer(bytes.fromhex(b['session_id']),raw,self.a.identity.derived_public)['signature'])
        self.a.accept_peer(bytes.fromhex(a['session_id']),raw,sb,self.b.identity.derived_public)
        accepted_b=self.b.accept_peer(bytes.fromhex(b['session_id']),raw,sa,self.a.identity.derived_public)
        boot=self.a.bootstrap(CATEGORY)
        self.assertEqual(self.a.bootstrap(CATEGORY),boot)
        self.policy.committed[CATEGORY]=(bytes.fromhex(boot['custody_public']),bytes.fromhex(boot['application_public']))
        receipt=bytes.fromhex(accepted_b['acceptance_signature'])
        ec.EllipticCurvePublicKey.from_encoded_point(ec.SECP256K1(),self.b.identity.derived_public).verify(
            receipt,acceptance_bytes(t,self.b.member_id,sa),ec.ECDSA(hashes.SHA256()))
        with self.assertRaisesRegex(Denied,'acceptance'):
            self.a.transfer(raw,receipt[:-1]+bytes([receipt[-1]^1]))
        parcel=self.a.transfer(raw,receipt)
        envelope=bytes.fromhex(parcel['envelope'])
        self.b.receive(raw,envelope,bytes.fromhex(parcel['parcel_signature']))
        all_boot=self.a.bootstrap(OVERALL_SCOPE)
        self.policy.committed[OVERALL_SCOPE]=(bytes.fromhex(all_boot['custody_public']),bytes.fromhex(all_boot['application_public']))
        result=self.a.sign_graffiti(CATEGORY,'hello 🌍')
        message=bytes.fromhex(result['raw'])
        self.assertTrue(message.startswith(GRAFFITI_PREFIX))
        for name,scope in [('category',CATEGORY),('overall',OVERALL_SCOPE)]:
            sig=bytes.fromhex(result['signatures'][name]['signature'])
            r,s=int.from_bytes(sig[:32],'big'),int.from_bytes(sig[32:],'big')
            self.assertLessEqual(s,P256_ORDER//2)
            pub=self.policy.committed[scope][1]
            key=ec.EllipticCurvePublicKey.from_encoded_point(ec.SECP256R1(),pub)
            key.verify(utils.encode_dss_signature(r,s),graffiti_digest(message,11155111,APP,scope,1),
                       ec.ECDSA(utils.Prehashed(hashes.SHA256())))

    def test_replay_wrong_challenge_tamper_and_uncommitted_scope(self):
        a=self.a.prepare_peer();b=self.b.prepare_peer();t=self.transcript(a,b)
        raw=encode_transcript(t)
        wrong=PeerTranscript(**{**t.__dict__,'sender_challenge':b'\x44'*32})
        with self.assertRaises(Denied):self.a.propose_peer(bytes.fromhex(a['session_id']),encode_transcript(wrong),self.b.identity.derived_public)
        sig=bytes.fromhex(self.b.propose_peer(bytes.fromhex(b['session_id']),raw,self.a.identity.derived_public)['signature'])
        with self.assertRaises(Denied):self.a.accept_peer(bytes.fromhex(a['session_id']),raw,sig,self.b.identity.derived_public)
        self.a.propose_peer(bytes.fromhex(a['session_id']),raw,self.b.identity.derived_public)
        with self.assertRaises(Denied):self.a.accept_peer(bytes.fromhex(a['session_id']),raw,sig[:-1]+b'\0',self.b.identity.derived_public)
        self.a.accept_peer(bytes.fromhex(a['session_id']),raw,sig,self.b.identity.derived_public)
        with self.assertRaises(Denied):self.a.accept_peer(bytes.fromhex(a['session_id']),raw,sig,self.b.identity.derived_public)
        with self.assertRaises(Denied):self.a.sign_graffiti(CATEGORY,'x')

    def test_scope_action_never_signs_arbitrary_digest(self):
        boot=self.a.bootstrap(CATEGORY)
        pub=bytes.fromhex(boot['custody_public']);app=bytes.fromhex(boot['application_public'])
        req={'action':2,'epoch':1,'scope':CATEGORY,'owner':OWNER,
             'member_signer':self.a.identity.signer_address,'challenge':b'bootstrap',
             'session_key_hash':keccak(self.a.identity.derived_public),
             'key_x':int.from_bytes(pub[1:33],'big'),'key_y':int.from_bytes(pub[33:],'big'),
             'app_key_x':int.from_bytes(app[1:33],'big'),'app_key_y':int.from_bytes(app[33:],'big')}
        result=self.a.action_signatures(req)
        self.assertIn('custody_signature',result)
        self.assertIn('application_signature',result)
        raw=bytes.fromhex(result['possession_raw'])
        self.assertTrue(raw.startswith(GRAFFITI_PREFIX))
        for sig_name,point,digest in (
            ('custody_signature',pub,bytes.fromhex(result['context'])),
            ('application_signature',app,graffiti_digest(raw,11155111,APP,CATEGORY,1)),
        ):
            sig=bytes.fromhex(result[sig_name]);r=int.from_bytes(sig[:32],'big');s=int.from_bytes(sig[32:],'big')
            self.assertLessEqual(s,P256_ORDER//2)
            key=ec.EllipticCurvePublicKey.from_encoded_point(ec.SECP256R1(),point)
            key.verify(utils.encode_dss_signature(r,s),digest,
                       ec.ECDSA(utils.Prehashed(hashes.SHA256())))
        req['app_key_x']+=1
        with self.assertRaises(Denied):self.a.action_signatures(req)

    def test_wrong_categories_and_revocation_before_seed_release(self):
        a=self.a.prepare_peer();b=self.b.prepare_peer();t=self.transcript(a,b)
        wrong_own=PeerTranscript(**{**t.__dict__,'action':1,'sender_category':b'\x01'*32})
        with self.assertRaises(Denied):self.a.propose_peer(bytes.fromhex(a['session_id']),encode_transcript(wrong_own),self.b.identity.derived_public)
        wrong_peer=PeerTranscript(**{**t.__dict__,'action':1,'recipient_category':b'\x01'*32})
        with self.assertRaises(Denied):self.a.propose_peer(bytes.fromhex(a['session_id']),encode_transcript(wrong_peer),self.b.identity.derived_public)
        raw=encode_transcript(t)
        self.a.propose_peer(bytes.fromhex(a['session_id']),raw,self.b.identity.derived_public)
        sb=bytes.fromhex(self.b.propose_peer(bytes.fromhex(b['session_id']),raw,self.a.identity.derived_public)['signature'])
        self.a.accept_peer(bytes.fromhex(a['session_id']),raw,sb,self.b.identity.derived_public)
        boot=self.a.bootstrap(CATEGORY)
        self.policy.committed[CATEGORY]=(bytes.fromhex(boot['custody_public']),bytes.fromhex(boot['application_public']))
        self.policy.enabled=False
        with self.assertRaises(Denied):self.a.transfer(raw,b'bad')

    def test_http_api_has_structured_policy_gate_not_fixed_proof(self):
        app=create_app(self.a.identity,self.policy,MemoryScopeStore())
        client=app.test_client()
        self.assertEqual(client.get('/proof').status_code,404)
        self.assertEqual(client.get('/info').status_code,200)
        request={'action':0,'owner':'0x'+OWNER.hex(),
                 'member_signer':'0x'+self.a.identity.signer_address.hex(),
                 'session_key_hash':'0x'+keccak(self.a.identity.derived_public).hex(),
                 'challenge':'0x6f6e65'}
        first=client.post('/admission/proof',json={'request':request})
        self.assertEqual(first.status_code,200)
        request['action']=2
        self.assertEqual(client.post('/admission/proof',json={'request':request}).status_code,403)
        self.policy.enabled=False
        request['action']=0
        self.assertEqual(client.post('/admission/proof',json={'request':request}).status_code,403)

    def test_http_peer_roundtrip_uses_prefixed_hex(self):
        client_a=create_app(self.a.identity,self.policy,MemoryScopeStore()).test_client()
        client_b=create_app(self.b.identity,self.policy,MemoryScopeStore()).test_client()
        a=client_a.post('/peer/prepare').get_json()
        b=client_b.post('/peer/prepare').get_json()
        for item in (a,b):
            for field in ('session_id','challenge','ephemeral','member'):
                self.assertTrue(item[field].startswith('0x'))
        t=self.transcript(a,b)
        wire='0x'+encode_transcript(t).hex()
        pa=client_a.post('/peer/propose',json={'session_id':a['session_id'],
            'transcript':wire,'peer_public_key':'0x'+self.b.identity.derived_public.hex()})
        pb=client_b.post('/peer/propose',json={'session_id':b['session_id'],
            'transcript':wire,'peer_public_key':'0x'+self.a.identity.derived_public.hex()})
        self.assertEqual((pa.status_code,pb.status_code),(200,200))
        accepted=client_a.post('/peer/accept',json={'session_id':a['session_id'],
            'transcript':wire,'peer_signature':pb.get_json()['signature'],
            'peer_public_key':'0x'+self.b.identity.derived_public.hex()})
        self.assertEqual(accepted.status_code,200)
        self.assertTrue(accepted.get_json()['signature'].startswith('0x'))
        self.assertTrue(accepted.get_json()['acceptance_signature'].startswith('0x'))
        self.assertEqual(_wire({'envelope_digest':'abcd'})['envelope_digest'],'0xabcd')
        self.assertEqual(_wire({'parcel_signature':'abcd'})['parcel_signature'],'0xabcd')
        self.assertEqual(client_b.post('/scope/receive',json={
            'transcript': wire, 'envelope': '0x' + '00' * 60}).status_code,403)

    def test_peer_session_capacity_is_bounded_and_expired_sessions_prune(self):
        now=[1000]
        participant=Participant(self.a.identity,self.policy,MemoryScopeStore(),clock=lambda:now[0])
        for _ in range(128):
            participant.prepare_peer()
        with self.assertRaisesRegex(Denied,'capacity'):
            participant.prepare_peer()
        now[0]+=121
        self.assertTrue(participant.prepare_peer()['session_id'])

    def _released_parcel(self):
        a = self.a.prepare_peer(); b = self.b.prepare_peer()
        transcript = self.transcript(a, b)
        raw = encode_transcript(transcript)
        sa = bytes.fromhex(self.a.propose_peer(bytes.fromhex(a['session_id']), raw,
                                                     self.b.identity.derived_public)['signature'])
        sb = bytes.fromhex(self.b.propose_peer(bytes.fromhex(b['session_id']), raw,
                                                     self.a.identity.derived_public)['signature'])
        self.a.accept_peer(bytes.fromhex(a['session_id']), raw, sb, self.b.identity.derived_public)
        accepted_b = self.b.accept_peer(bytes.fromhex(b['session_id']), raw, sa,
                                        self.a.identity.derived_public)
        bootstrap = self.a.bootstrap(CATEGORY)
        self.policy.committed[CATEGORY] = (bytes.fromhex(bootstrap['custody_public']),
                                           bytes.fromhex(bootstrap['application_public']))
        acceptance = bytes.fromhex(accepted_b['acceptance_signature'])
        parcel = self.a.transfer(raw, acceptance)
        return raw, acceptance, parcel

    def test_parcel_signature_binds_exact_envelope_and_recipient_acceptance(self):
        raw, acceptance, parcel = self._released_parcel()
        envelope = bytes.fromhex(parcel['envelope'])
        signature = bytes.fromhex(parcel['parcel_signature'])
        self.assertEqual(parcel['digest'], hashlib.sha256(envelope).hexdigest())
        self.assertTrue(verify_donor_parcel_signature(raw, envelope, acceptance, signature,
                        self.a.identity.derived_public, 'secp256k1', 'der'))
        changed = envelope[:-1] + bytes((envelope[-1] ^ 1,))
        self.assertFalse(verify_donor_parcel_signature(raw, changed, acceptance, signature,
                         self.a.identity.derived_public, 'secp256k1', 'der'))
        self.assertFalse(verify_donor_parcel_signature(raw, envelope, acceptance + b'\x00',
                         signature, self.a.identity.derived_public, 'secp256k1', 'der'))
        self.assertFalse(verify_donor_parcel_signature(raw, envelope, acceptance, signature,
                         self.b.identity.derived_public, 'secp256k1', 'der'))
        self.assertEqual(self.a.transfer(raw, acceptance), parcel)
        with self.assertRaisesRegex(Denied, 'retry differs'):
            self.a.transfer(raw, acceptance + b'\x00')
        self.a.clock = lambda: 10000000000
        self.assertEqual(self.a.transfer(raw, acceptance), parcel)
        with self.assertRaisesRegex(Denied, 'retry differs'):
            self.a.transfer(raw, acceptance + b'\x00')

    def test_receive_requires_signed_actual_parcel_and_exact_retry(self):
        raw, acceptance, parcel = self._released_parcel()
        envelope = bytes.fromhex(parcel['envelope'])
        signature = bytes.fromhex(parcel['parcel_signature'])
        with self.assertRaisesRegex(Denied, 'donor parcel'):
            self.b.receive(raw, envelope, signature[:-1] + bytes((signature[-1] ^ 1,)))
        self.assertIsNone(self.b.store.get(CATEGORY))
        changed = envelope[:-1] + bytes((envelope[-1] ^ 1,))
        with self.assertRaisesRegex(Denied, 'donor parcel'):
            self.b.receive(raw, changed, signature)
        self.assertIsNone(self.b.store.get(CATEGORY))
        wrong_recipient = self.a.identity.sign_parcel_receipt(
            decode_transcript(raw), envelope, acceptance + b'\x00')
        with self.assertRaisesRegex(Denied, 'donor parcel'):
            self.b.receive(raw, envelope, wrong_recipient)
        wrong_donor = self.b.identity.sign_parcel_receipt(
            decode_transcript(raw), envelope, acceptance)
        with self.assertRaisesRegex(Denied, 'donor parcel'):
            self.b.receive(raw, envelope, wrong_donor)
        self.assertIsNone(self.b.store.get(CATEGORY))
        result = self.b.receive(raw, envelope, signature)
        self.assertEqual(result['envelope_digest'], hashlib.sha256(envelope).hexdigest())
        self.assertEqual(self.b.receive(raw, envelope, signature), result)
        with self.assertRaisesRegex(Denied, 'retry differs'):
            self.b.receive(raw, changed, signature)
        with self.assertRaisesRegex(Denied, 'retry differs'):
            self.b.receive(raw, envelope, signature + b'\x00')
        self.b.clock = lambda: 10000000000
        self.assertEqual(self.b.receive(raw, envelope, signature), result)
        with self.assertRaisesRegex(Denied, 'retry differs'):
            self.b.receive(raw, changed, signature)

    def test_receipt_action_uses_only_imported_envelope_digest(self):
        raw, _, parcel = self._released_parcel()
        envelope = bytes.fromhex(parcel['envelope'])
        signature = bytes.fromhex(parcel['parcel_signature'])
        custody_pub, app_pub = self.policy.committed[CATEGORY]
        req = {'action': 3, 'epoch': 1, 'scope': CATEGORY, 'owner': OWNER,
               'member_signer': self.b.identity.signer_address, 'challenge': b'receipt',
               'session_key_hash': keccak(self.b.identity.derived_public),
               'key_x': int.from_bytes(custody_pub[1:33], 'big'),
               'key_y': int.from_bytes(custody_pub[33:], 'big'),
               'app_key_x': int.from_bytes(app_pub[1:33], 'big'),
               'app_key_y': int.from_bytes(app_pub[33:], 'big'),
               'envelope_digest': hashlib.sha256(envelope).digest()}
        with self.assertRaisesRegex(Denied, 'receipt digest'):
            self.b.action_signatures(req)
        self.b.receive(raw, envelope, signature)
        wrong = dict(req, envelope_digest=b'\x99' * 32)
        with self.assertRaisesRegex(Denied, 'receipt digest'):
            self.b.action_signatures(wrong)
        donor_request = dict(req, member_signer=self.a.identity.signer_address,
                             session_key_hash=keccak(self.a.identity.derived_public))
        with self.assertRaisesRegex(Denied, 'receipt digest'):
            self.a.action_signatures(donor_request)
        self.assertIn('custody_signature', self.b.action_signatures(req))
        # Signing does not consume the measured digest: an expired or failed
        # chain request must be safely retryable with a fresh request context.
        req['challenge'] = b'receipt-again'
        self.assertIn('custody_signature', self.b.action_signatures(req))


if __name__=='__main__':unittest.main()
