#!/usr/bin/env python3
"""Chip peer exchange against the deployed DemoV1 runtime on a local anvil chain.

The firmware's peer_exchange_v1.c runs natively with upstream mbedTLS 3.6.2 PSA
crypto (MBEDTLS_DIR, default ~/installing/mbedtls-3.6.2, built with `make lib`).
Anvil (chain 11155111) replays the recorded DemoV1 creation transaction from the
same deployer nonce, so address and runtime Keccak equal the Sepolia pins. The
impersonated owner adds the three planned categories with a TEST-ONLY
unchecked adapter. The peers are the
real dstack Participant/Web3ChainPolicy and a P-256 endpoint built from
common/protocol.py. This is host evidence, not an on-chip or live-chain run.
"""
import ctypes as C
import hashlib
from dataclasses import replace
import json
import os
from pathlib import Path
import socket
import subprocess
import sys
import tempfile
import time
import unittest

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec, utils
from eth_abi import encode
from eth_keys import keys
from eth_utils import keccak
from web3 import Web3

ROOT = Path(__file__).resolve().parents[1]
WORKSPACE = ROOT.parents[1]
sys.path.insert(0, str(WORKSPACE))
from common.protocol import (OVERALL_SCOPE, P256_ORDER, PeerTranscript, ScopeContext,  # noqa: E402
                             derive_scope_keypair, derive_scope_public_keys,
                             encode_transcript, graffiti_digest, possession_message, public_p256, seal_scope_seed,
                             verify_acceptance_signature, verify_identity_signature)
from common.parcel_receipt import parcel_receipt_bytes, verify_donor_parcel_signature  # noqa: E402
from dstack.participant import DstackIdentity, MemoryScopeStore, Participant  # noqa: E402
from dstack.policy import ABI as POLICY_ABI, Web3ChainPolicy  # noqa: E402

MBEDTLS = Path(os.environ.get('MBEDTLS_DIR', Path.home() / 'installing/mbedtls-3.6.2'))
CONFIG = json.loads((WORKSPACE / 'config/experiment.json').read_text())
APP = Web3.to_checksum_address(CONFIG['contracts']['application']['address'])
RUN = bytes.fromhex(CONFIG['run_id'][2:])
ADMIN = Web3.to_checksum_address('0x97883cb4B2f21530277F86490d8881654E36E6aA')
DEPLOYMENT = json.loads((WORKSPACE / 'config/deployments/application.json').read_text())
CATS = {k: v for k, v in CONFIG['planned_categories'].items()}
TYPES = ['uint8', 'bytes32', 'address', 'address', 'bytes32', 'uint256', 'uint64',
         'bytes32', 'uint64', 'uint256', 'uint256', 'bytes32', 'uint256', 'uint256']
SOURCES = ['peer_exchange_v1.c', 'chain_view_v1.c', 'admission_v1.c', 'application_v1.c',
           'peer_v1.c', 'protocol.c', 'scope_custody_v1.c', 'scope_seed_v1.c',
           'scope_seed_transfer.c', 'scope_session.c', 'application_sign.c', 'graffiti.c']
P = C.c_char_p
CALL = C.CFUNCTYPE(C.c_int, C.c_void_p, C.c_char_p, C.c_void_p, C.c_void_p, C.c_size_t,
                   C.c_void_p, C.c_size_t, C.POINTER(C.c_size_t))
MS = C.CFUNCTYPE(C.c_uint64, C.c_void_p)


class Env(C.Structure):
    _fields_ = [('eth_call', CALL), ('ms', MS), ('ctx', C.c_void_p)]


def artifact(name):
    return json.loads((WORKSPACE / f'out/{name}.sol/{name}.json').read_text())


# EXACT-PARCEL-RECEIPT-DISPATCH: the chip image is the Silicon Labs V2 policy.
_SILABS_V2_POLICY = keccak(text='NO_OEM_SILABS_SE_MEASURED_V2')
CATS['silabs'] = dict(CATS['silabs'], policy='0x' + _SILABS_V2_POLICY.hex(), category='0x' + keccak(encode(
    ['uint256', 'bytes32', 'bytes32'], [1, bytes.fromhex(CATS['silabs']['family'][2:]), _SILABS_V2_POLICY])).hex())


def cat(name):
    return bytes.fromhex(CATS[name]['category'][2:])


def raw64(der):
    r, s = utils.decode_dss_signature(der)
    return r.to_bytes(32, 'big') + min(s, P256_ORDER - s).to_bytes(32, 'big')


class Rejected(Exception):
    pass


class Chip:
    """ctypes view of the firmware module; one global chip per process."""
    def __init__(self, lib, w3):
        self.lib, self.w3, self.clock = lib, w3, 0
        self.env = Env(CALL(self._call), MS(lambda _ctx: self.clock), None)

    def _call(self, _ctx, tag, block_hash, data, n, out, cap, out_len):
        block = ({'blockHash': '0x' + C.string_at(block_hash, 32).hex(), 'requireCanonical': True}
                 if block_hash else tag.decode())
        reply = self.w3.provider.make_request('eth_call', [{'data': '0x' + C.string_at(data, n).hex()}, block])
        if 'result' not in reply:
            return -1
        raw = bytes.fromhex(reply['result'][2:])
        if len(raw) > cap:
            return -1
        C.memmove(out, raw, len(raw))
        out_len[0] = len(raw)
        return 0

    def run(self, name, *args, outs=()):
        buffers = [C.create_string_buffer(n) for n in outs]
        why = getattr(self.lib, name)(*args, *buffers)
        if why:
            raise Rejected(why.decode())
        return [b.raw for b in buffers]

    def renew(self):
        self.public = self.run('px_identity_renew', outs=(65,))[0]
        return self.public

    def admission(self, request, signer, sig):
        return self.run('px_admission', C.byref(self.env), request, len(request), signer, sig, outs=(32,))[0]

    def prepare(self, member):
        out = self.run('px_prepare', C.byref(self.env), member, outs=(161,))[0]
        return out[:32], out[32:64], out[64:129]

    def propose(self, sid, t, key):
        return self.run('px_propose', C.byref(self.env), sid, t, key, len(key), outs=(32, 64))

    def accept(self, sid, t, key, sig):
        return self.run('px_accept', C.byref(self.env), sid, t, key, len(key), sig, len(sig),
                        outs=(32, 64, 64))

    def transfer(self, t, acceptance):
        return self.run('px_transfer', C.byref(self.env), t, acceptance, len(acceptance), outs=(60, 32, 64))

    def receive(self, t, envelope, parcel):
        return self.run('px_receive', C.byref(self.env), t, envelope, parcel, len(parcel), outs=(32,))[0]

    def bootstrap(self, member, scope):
        return self.run('px_bootstrap', C.byref(self.env), member, scope, outs=(65, 65))

    def scope_action(self, member, request, signer, sig):
        return self.run('px_scope_action', C.byref(self.env), member, request, len(request),
                        signer, sig, outs=(32, 64, 64))

    def graffiti(self, member, suffix):
        return self.run('px_graffiti', C.byref(self.env), member, suffix, len(suffix), outs=(64, 64))


class P256Peer:
    """Minimal Pixel/second-chip endpoint from the protocol reference."""
    def __init__(self, category):
        self.key = ec.generate_private_key(ec.SECP256R1())
        self.public = public_p256(self.key)
        self.category = category

    def prepare(self):
        self.ephemeral = ec.generate_private_key(ec.SECP256R1())
        self.challenge = os.urandom(32)
        return self.challenge, public_p256(self.ephemeral)

    def sign(self, message):
        return raw64(self.key.sign(message, ec.ECDSA(hashes.SHA256())))


class PeerExchangeV1(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.temp = tempfile.TemporaryDirectory()
        tmp = Path(cls.temp.name)
        (tmp / 'sl_psa_values.h').write_text(
            '#define SL_PSA_KEY_LOCATION_WRAPPED PSA_KEY_LOCATION_LOCAL_STORAGE\n')
        lib = tmp / 'chip.so'
        subprocess.run(['cc', '-shared', '-fPIC', '-Wall', '-Wextra', '-Werror', f'-I{tmp}',
                        f'-I{MBEDTLS / "include"}', f'-I{ROOT / "fw"}',
                        *[str(ROOT / 'fw' / s) for s in SOURCES],
                        str(MBEDTLS / 'library/libmbedcrypto.a'), '-o', str(lib)], check=True)
        subprocess.run(['forge', 'build', 'contracts/silabs/SilabsPolicyReaderV1.sol',
                        'tests/silabs/UncheckedAdmissionV1.sol', 'tests/application/P256Verifier.sol'],
                       cwd=WORKSPACE, check=True, capture_output=True)
        subprocess.run([sys.executable, str(ROOT / 'gen_policy_reader.py'), '--check'], check=True)
        with socket.socket() as s:
            s.bind(('127.0.0.1', 0))
            port = s.getsockname()[1]
        cls.anvil = subprocess.Popen(['anvil', '--port', str(port), '--silent', '--chain-id', '11155111'])
        cls.w3 = Web3(Web3.HTTPProvider(f'http://127.0.0.1:{port}', request_kwargs={'timeout': 60}))
        for _ in range(100):
            if cls.w3.is_connected():
                break
            time.sleep(0.1)
        os.chdir(tmp)  # mbedTLS persistent-key files
        cls.so = C.CDLL(str(lib))
        assert cls.so.psa_crypto_init() == 0
        V, N, E = C.c_void_p, C.c_size_t, C.c_void_p
        for name, args in (('px_identity_renew', [V]), ('px_admission', [E, V, N, V, V, V]),
                           ('px_prepare', [E, V, V]), ('px_propose', [E, V, V, V, N, V, V]),
                           ('px_accept', [E, V, V, V, N, V, N, V, V, V]),
                           ('px_transfer', [E, V, V, N, V, V, V]), ('px_receive', [E, V, V, V, N, V]),
                           ('px_bootstrap', [E, V, V, V, V]),
                           ('px_scope_action', [E, V, V, N, V, V, V, V, V]),
                           ('px_graffiti', [E, V, V, N, V, V])):
            getattr(cls.so, name).restype = P
            getattr(cls.so, name).argtypes = args
        cls.chip = Chip(cls.so, cls.w3)
        cls.setup_chain()

    @classmethod
    def tearDownClass(cls):
        cls.anvil.terminate()
        cls.anvil.wait()
        cls.temp.cleanup()

    # ---- chain helpers ----
    @classmethod
    def rpc(cls, method, *params):
        reply = cls.w3.provider.make_request(method, list(params))
        if 'error' in reply:
            raise RuntimeError(reply['error'])
        return reply.get('result')

    @classmethod
    def send(cls, sender, fn):
        tx = fn.transact({'from': sender})
        receipt = cls.w3.eth.wait_for_transaction_receipt(tx)
        if receipt.status != 1:
            raise RuntimeError('transaction reverted')
        return receipt

    @classmethod
    def finalize(cls):
        cls.rpc('anvil_mine', hex(70))

    @classmethod
    def setup_chain(cls):
        w3 = cls.w3
        cls.accounts = w3.eth.accounts
        cls.rpc('anvil_impersonateAccount', ADMIN)
        cls.rpc('anvil_setBalance', ADMIN, hex(10**20))
        cls.rpc('anvil_setNonce', ADMIN, hex(DEPLOYMENT['nonce']))
        creation = json.loads((WORKSPACE / DEPLOYMENT['bytecode_file']).read_text())['creation_hex']
        deployed = w3.eth.wait_for_transaction_receipt(w3.eth.send_transaction(
            {'from': ADMIN, 'data': creation, 'gas': 10_000_000})).contractAddress
        assert deployed == APP and w3.keccak(w3.eth.get_code(APP)).hex().removeprefix('0x') == \
            DEPLOYMENT['runtime_keccak'].removeprefix('0x')
        cls.demo = w3.eth.contract(address=APP, abi=artifact('DemoV1')['abi'])
        verifier = artifact('P256Verifier')['deployedBytecode']['object']
        cls.rpc('anvil_setCode', '0x0000000000000000000000000000000000000100', verifier)
        adapter = w3.eth.contract(abi=artifact('UncheckedAdmissionV1')['abi'],
                                  bytecode=artifact('UncheckedAdmissionV1')['bytecode']['object'])
        address = w3.eth.wait_for_transaction_receipt(
            adapter.constructor().transact({'from': cls.accounts[0]})).contractAddress
        for name in ('dstack', 'pixel', 'silabs'):
            c = CATS[name]
            cls.send(ADMIN, cls.demo.functions.addCategory(c['family'], c['policy'], address, True))
            cls.send(ADMIN, cls.demo.functions.setCategoryEnabled(c['category'], True))
            assert cls.demo.functions.categories(c['category']).call()[0] == address
        cls.send(ADMIN, cls.demo.functions.setPaused(False))
        cls.finalize()

    def now(self):
        return self.w3.eth.get_block('latest').timestamp

    def request(self, action, category, owner, signer, session_hash, scope=bytes(32),
                keys_=(0, 0, 0, 0), envelope=bytes(32)):
        return (action, category, owner, signer, session_hash, self.demo.functions.nonces(owner).call(),
                self.now() + 50, scope, 1, keys_[0], keys_[1], envelope, keys_[2], keys_[3])

    def member_signature(self, key, context):
        sig = key.sign_msg_hash(keccak(b'\x19Ethereum Signed Message:\n32' + context))
        return sig.to_bytes()[:64], sig.to_bytes()[:64] + bytes([sig.v + 27])

    def execute(self, r, subject, member_sig, group=b'', app=b''):
        self.send(r[2], self.demo.functions.execute(r, encode(['bytes32'], [subject]), member_sig, group, app))
        return keccak(encode(['bytes32', 'bytes32'], [r[1], subject]))

    def join_chip(self, subject, owner):
        signer = keys.PrivateKey(os.urandom(32))
        public = self.chip.renew()
        r = self.request(0, cat('silabs'), owner, signer.public_key.to_checksum_address(), keccak(public))
        raw = encode(TYPES, r)
        context = self.demo.functions.contextHash(r).call()
        chip_sig, eth_sig = self.member_signature(signer, context)
        self.assertEqual(self.chip.admission(raw, b'\x04' + signer.public_key.to_bytes(), chip_sig), context)
        with self.assertRaisesRegex(Rejected, 'admission request rejected'):
            self.chip.admission(raw, b'\x04' + signer.public_key.to_bytes(), bytes(64))
        for until in (self.now(), self.now() + 3600):
            early = r[:6] + (until,) + r[7:]
            early_sig = self.member_signature(signer, self.demo.functions.contextHash(early).call())[0]
            with self.assertRaisesRegex(Rejected, 'outside its validity window'):
                self.chip.admission(encode(TYPES, early), b'\x04' + signer.public_key.to_bytes(), early_sig)
        other = r[:1] + (cat('dstack'),) + r[2:]
        other_sig = self.member_signature(signer, self.demo.functions.contextHash(other).call())[0]
        with self.assertRaisesRegex(Rejected, 'admission request rejected'):
            self.chip.admission(encode(TYPES, other), b'\x04' + signer.public_key.to_bytes(), other_sig)
        return self.execute(r, subject, eth_sig), signer

    def join_p256(self, peer, name, owner):
        signer = keys.PrivateKey(os.urandom(32))
        r = self.request(0, cat(name), owner, signer.public_key.to_checksum_address(), keccak(peer.public))
        _, eth_sig = self.member_signature(signer, self.demo.functions.contextHash(r).call())
        peer.member = self.execute(r, keccak(peer.public), eth_sig)
        peer.signer, peer.owner = signer, owner

    def dstack(self, owner):
        derived = keys.PrivateKey(os.urandom(32))
        app_key, kms = keys.PrivateKey(os.urandom(32)), keys.PrivateKey(os.urandom(32))
        app_id = bytes(20)
        derived_pub = derived.public_key.to_compressed_bytes()
        app_sig = bytes(app_key.sign_msg_hash(keccak(b'ethereum:' + derived_pub.hex().encode())))
        kms_sig = bytes(kms.sign_msg_hash(keccak(b'dstack-kms-issued:' + app_id +
                                                 app_key.public_key.to_compressed_bytes())))
        identity = DstackIdentity(derived.to_bytes(), app_id, app_sig, kms_sig,
                                  kms.public_key.to_canonical_address())
        c = CATS['dstack']
        policy = Web3ChainPolicy('https://unused.invalid', bytes.fromhex(APP[2:]),
                                 bytes.fromhex(CONFIG['contracts']['application']['runtime_keccak'][2:]),
                                 RUN, cat('dstack'), bytes.fromhex(owner[2:]),
                                 clock=self.now, family=bytes.fromhex(c['family'][2:]),
                                 category_policy=bytes.fromhex(c['policy'][2:]), overall_eligible=True)
        policy.w3 = self.w3
        policy.contract = self.w3.eth.contract(address=APP, abi=POLICY_ABI)
        participant = Participant(identity, policy, MemoryScopeStore(), clock=self.now)
        fields = dict(zip(('action', 'category', 'owner', 'member_signer', 'session_key_hash', 'nonce',
                           'valid_until', 'scope', 'epoch', 'key_x', 'key_y', 'envelope_digest',
                           'app_key_x', 'app_key_y'),
                          self.request(0, cat('dstack'), owner, identity.signer_address, keccak(derived_pub))))
        fields['owner'] = bytes.fromhex(owner[2:])
        out = participant.admission_proof(fields)
        r = tuple(Web3.to_checksum_address(v) if k in ('owner', 'member_signer') else v
                  for k, v in fields.items())
        self.assertEqual(self.execute(r, identity.subject, bytes.fromhex(out['member_signature'])),
                         participant.member_id)
        return participant, derived_pub

    def transcript(self, sender, recipient, scope, action, block=None, expiry=None, run=RUN):
        block = block or self.w3.eth.get_block('finalized')
        return PeerTranscript(11155111, bytes.fromhex(APP[2:]), run, sender[0], recipient[0], sender[1],
                              recipient[1], sender[2], recipient[2], sender[3], recipient[3],
                              bytes(block.hash), block.number, scope, 1,
                              expiry or self.now() + 300, action)

    def chip_bootstrap(self, scope, owner, signer):
        return self.chip_scope_request(2, scope, owner, signer, *self.chip.bootstrap(self.member, scope))

    def chip_scope_request(self, action, scope, owner, signer, custody, application, envelope=bytes(32)):
        coords = (int.from_bytes(custody[1:33], 'big'), int.from_bytes(custody[33:], 'big'),
                  int.from_bytes(application[1:33], 'big'), int.from_bytes(application[33:], 'big'))
        r = self.request(action, cat('silabs'), owner, signer.public_key.to_checksum_address(),
                         keccak(self.chip.public), scope, coords, envelope)
        late = r[:6] + (self.now() + 600,) + r[7:]
        late_sig = self.member_signature(signer, self.demo.functions.contextHash(late).call())[0]
        with self.assertRaisesRegex(Rejected, 'outside its validity window'):
            self.chip.scope_action(self.member, encode(TYPES, late), b'\x04' + signer.public_key.to_bytes(),
                                   late_sig)
        context = self.demo.functions.contextHash(r).call()
        chip_sig, eth_sig = self.member_signature(signer, context)
        got, custody_sig, app_sig = self.chip.scope_action(self.member, encode(TYPES, r),
                                                           b'\x04' + signer.public_key.to_bytes(), chip_sig)
        self.assertEqual(got, context)
        self.execute(r, self.subject, eth_sig, custody_sig, app_sig)
        return r, context, chip_sig

    # ---- the run ----
    def test_exchange(self):
        chip, a = self.chip, self.accounts
        self.subject = keccak(b'test chip SE leaf key')
        self.member, chip_signer = self.join_chip(self.subject, a[1])
        dstack, dstack_pub = self.dstack(a[2])
        pixel, silabs2 = P256Peer(cat('pixel')), P256Peer(cat('silabs'))
        self.join_p256(pixel, 'pixel', a[3])
        self.join_p256(silabs2, 'silabs', a[4])
        self.finalize()

        def chip_side():
            sid, challenge, ephemeral = chip.prepare(self.member)
            return sid, (self.member, cat('silabs'), challenge, ephemeral)

        def dstack_side():
            p = dstack.prepare_peer()
            return p['session_id'], (dstack.member_id, cat('dstack'), bytes.fromhex(p['challenge']),
                                     bytes.fromhex(p['ephemeral']))

        # Directed peer checks, both ways, chip <-> dstack.
        for chip_sends in (True, False):
            sid, mine = chip_side()
            dsid, theirs = dstack_side()
            t = self.transcript(*((mine, theirs) if chip_sends else (theirs, mine)), OVERALL_SCOPE, 1)
            raw = encode_transcript(t)
            _, chip_sig = chip.propose(sid, raw, dstack_pub)
            self.assertTrue(verify_identity_signature(t, chip.public, chip_sig, 'p256', 'raw'))
            dstack_sig = bytes.fromhex(dstack.propose_peer(bytes.fromhex(dsid), raw, chip.public)['signature'])
            bad = bytearray(dstack_sig)
            bad[-1] ^= 1
            with self.assertRaisesRegex(Rejected, 'peer identity signature rejected'):
                chip.accept(sid, raw, dstack_pub, bytes(bad))
            _, _, chip_receipt = chip.accept(sid, raw, dstack_pub, dstack_sig)
            self.assertTrue(verify_acceptance_signature(t, self.member, dstack_sig, chip_receipt,
                                                        chip.public, 'p256', 'raw'))
            with self.assertRaisesRegex(Rejected, 'consumed'):
                chip.accept(sid, raw, dstack_pub, dstack_sig)
            dstack_receipt = dstack.accept_peer(bytes.fromhex(dsid), raw, chip_sig, chip.public)
            self.assertTrue(verify_acceptance_signature(
                t, dstack.member_id, chip_sig, bytes.fromhex(dstack_receipt['acceptance_signature']),
                b'\x04' + keys.PublicKey.from_compressed_bytes(dstack_pub).to_bytes(), 'secp256k1', 'der'))

        # Peer check chip -> Pixel-profile P-256 endpoint.
        sid, mine = chip_side()
        pixel_side = (pixel.member, pixel.category, *pixel.prepare())
        t = self.transcript(mine, pixel_side, OVERALL_SCOPE, 1)
        raw = encode_transcript(t)
        chip.propose(sid, raw, pixel.public)
        with self.assertRaisesRegex(Rejected, 'peer key not retained'):
            chip.propose(sid, raw, silabs2.public)
        pixel_sig = pixel.sign(raw)
        _, _, receipt = chip.accept(sid, raw, pixel.public, pixel_sig)
        self.assertTrue(verify_acceptance_signature(t, self.member, pixel_sig, receipt,
                                                    chip.public, 'p256', 'raw'))

        # Negative transcript controls (each changes one field from a valid one).
        sid, mine = chip_side()
        good = self.transcript(mine, pixel_side, OVERALL_SCOPE, 1)
        cases = {
            'local challenge': replace(good, sender_challenge=os.urandom(32)),
            'outside pinned run': replace(good, run_id=os.urandom(32)),
            'transcript expired': replace(good, expiry=self.now()),
            'policy block not finalized': self.transcript(mine, pixel_side, OVERALL_SCOPE, 1,
                                                          block=self.w3.eth.get_block('latest')),
            'local member missing': replace(good, sender_member=os.urandom(32)),
        }
        for reason, t in cases.items():
            with self.assertRaisesRegex(Rejected, reason):
                chip.propose(sid, encode_transcript(t), pixel.public)

        # Chip is first holder of the overall scope; DemoV1 checks its possession proofs.
        r, _, _ = self.chip_bootstrap(OVERALL_SCOPE, a[1], chip_signer)
        committed = self.demo.functions.sharedKeys(OVERALL_SCOPE).call()
        self.assertTrue(committed[3])
        self.finalize()
        with self.assertRaisesRegex(Rejected, 'already committed'):
            chip.bootstrap(self.member, OVERALL_SCOPE)

        # silabs2 (another SiLabs-category holder) bootstraps the category scope.
        seed = os.urandom(32)
        context = ScopeContext(11155111, bytes.fromhex(APP[2:]), cat('silabs'), 1)
        custody, application = derive_scope_public_keys(seed, context)
        coords = tuple(int.from_bytes(p[i:i + 32], 'big') for p in (custody, application) for i in (1, 33))
        r = self.request(2, cat('silabs'), silabs2.owner, silabs2.signer.public_key.to_checksum_address(),
                         keccak(silabs2.public), cat('silabs'), (coords[0], coords[1], coords[2], coords[3]))
        ctx = self.demo.functions.contextHash(r).call()
        group = raw64(derive_scope_keypair(seed, context, 'custody').sign(
            ctx, ec.ECDSA(utils.Prehashed(hashes.SHA256()))))
        app_sig = raw64(derive_scope_keypair(seed, context, 'application').sign(
            graffiti_digest(possession_message(ctx), 11155111, bytes.fromhex(APP[2:]), cat('silabs'), 1),
            ec.ECDSA(utils.Prehashed(hashes.SHA256()))))
        self.execute(r, keccak(silabs2.public), self.member_signature(silabs2.signer, ctx)[1], group, app_sig)
        self.finalize()

        # Overall seed: chip -> dstack, released only after dstack's receipt.
        sid, mine = chip_side()
        dsid, theirs = dstack_side()
        t = self.transcript(mine, theirs, OVERALL_SCOPE, 2)
        raw = encode_transcript(t)
        _, chip_sig = chip.propose(sid, raw, dstack_pub)
        dstack_sig = bytes.fromhex(dstack.propose_peer(bytes.fromhex(dsid), raw, chip.public)['signature'])
        chip.accept(sid, raw, dstack_pub, dstack_sig)
        receipt = bytes.fromhex(dstack.accept_peer(bytes.fromhex(dsid), raw, chip_sig,
                                                   chip.public)['acceptance_signature'])
        with self.assertRaisesRegex(Rejected, 'recipient acceptance signature invalid'):
            chip.transfer(raw, dstack_sig)
        released = chip.transfer(raw, receipt)
        envelope, digest, parcel = released
        self.assertEqual(digest, hashlib.sha256(envelope).digest())
        self.assertTrue(verify_donor_parcel_signature(t, envelope, receipt, parcel, chip.public, 'p256', 'raw'))
        self.assertEqual(chip.transfer(raw, receipt), released)  # lost response: same bytes, no reseal
        with self.assertRaisesRegex(Rejected, 'differs from released parcel'):
            chip.transfer(raw, receipt[:-1] + bytes([receipt[-1] ^ 1]))
        with self.assertRaisesRegex(Exception, 'donor parcel receipt invalid'):
            dstack.receive(raw, envelope, parcel[:-1] + bytes([parcel[-1] ^ 1]))
        self.assertEqual(bytes.fromhex(dstack.receive(raw, envelope, parcel)['envelope_digest']), digest)
        old_transfer = (raw, receipt)
        chain_keys = dstack.policy.authorize_scope(ScopeContext(11155111, bytes.fromhex(APP[2:]),
                                                                OVERALL_SCOPE, 1), bootstrap=False)
        self.assertEqual(derive_scope_public_keys(dstack.store.get(OVERALL_SCOPE), t), chain_keys)

        # Category seed: silabs2 -> chip. Tampered parcel is refused before import.
        sid, mine = chip_side()
        challenge, ephemeral = silabs2.prepare()
        t = self.transcript((silabs2.member, cat('silabs'), challenge, ephemeral), mine, cat('silabs'), 2)
        raw = encode_transcript(t)
        _, chip_sig = chip.propose(sid, raw, silabs2.public)
        silabs2_sig = silabs2.sign(raw)
        _, _, receipt = chip.accept(sid, raw, silabs2.public, silabs2_sig)
        self.assertTrue(verify_acceptance_signature(t, self.member, silabs2_sig, receipt,
                                                    chip.public, 'p256', 'raw'))
        self.assertTrue(verify_identity_signature(t, chip.public, chip_sig, 'p256', 'raw'))
        envelope = seal_scope_seed(t, silabs2.ephemeral, seed)
        preimage = parcel_receipt_bytes(t, envelope, receipt)
        parcel = silabs2.sign(preimage)
        tampered = envelope[:-1] + bytes([envelope[-1] ^ 1])
        high = parcel[:32] + (P256_ORDER - int.from_bytes(parcel[32:], 'big')).to_bytes(32, 'big')
        der = utils.encode_dss_signature(int.from_bytes(parcel[:32], 'big'), int.from_bytes(parcel[32:], 'big'))
        for reason, args in (
                ('altered envelope', (tampered, parcel)),
                ('signature over another envelope', (envelope, silabs2.sign(parcel_receipt_bytes(t, tampered, receipt)))),
                ('high-S', (envelope, high)),
                ('DER for a raw profile', (envelope, der)),
                ('other acceptance', (envelope, silabs2.sign(parcel_receipt_bytes(t, envelope, chip_sig)))),
                ('other donor key', (envelope, pixel.sign(preimage))),
                ('missing receipt', (envelope, b''))):
            with self.assertRaisesRegex(Rejected, 'donor parcel receipt invalid', msg=reason):
                chip.receive(raw, *args)
        imported = chip.receive(raw, envelope, parcel)
        self.assertEqual(imported, hashlib.sha256(envelope).digest())
        self.assertEqual(chip.receive(raw, envelope, parcel), imported)  # exact retry, no second import
        old_receive = (raw, envelope, parcel)
        with self.assertRaisesRegex(Rejected, 'differs from imported parcel'):
            chip.receive(raw, envelope, silabs2.sign(preimage))
        self.finalize()

        # Action-3 Receipt binds the digest actually imported, never a host-selected one.
        keys_ = self.demo.functions.sharedKeys(cat('silabs')).call(), self.demo.functions.applicationKeys(cat('silabs')).call()
        custody = b'\x04' + keys_[0][0].to_bytes(32, 'big') + keys_[0][1].to_bytes(32, 'big')
        application = b'\x04' + keys_[1][0].to_bytes(32, 'big') + keys_[1][1].to_bytes(32, 'big')
        with self.assertRaisesRegex(Rejected, 'commitment state differs'):
            self.chip_scope_request(3, cat('silabs'), a[1], chip_signer, custody, application, os.urandom(32))
        self.chip_scope_request(3, cat('silabs'), a[1], chip_signer, custody, application, imported)
        logs = self.demo.events.KeyReceipt().get_logs(from_block=0)
        self.assertEqual(bytes(logs[-1].args.envelopeDigest), imported)

        # Graffiti under both committed scopes; DemoV1's canary refuses prefixed bytes.
        suffix = 'from the chip ✓'.encode()
        cat_sig, overall_sig = chip.graffiti(self.member, suffix)
        message = b'No-OEM Graffiti: ' + suffix
        for scope, sig in ((cat('silabs'), cat_sig), (OVERALL_SCOPE, overall_sig)):
            x, y = self.demo.functions.applicationKeys(scope).call()[:2]
            key = ec.EllipticCurvePublicKey.from_encoded_point(
                ec.SECP256R1(), b'\x04' + x.to_bytes(32, 'big') + y.to_bytes(32, 'big'))
            key.verify(utils.encode_dss_signature(int.from_bytes(sig[:32], 'big'), int.from_bytes(sig[32:], 'big')),
                       graffiti_digest(message, 11155111, bytes.fromhex(APP[2:]), scope, 1),
                       ec.ECDSA(utils.Prehashed(hashes.SHA256())))
            self.assertLessEqual(int.from_bytes(sig[32:], 'big'), P256_ORDER // 2)
            with self.assertRaises(Exception):
                self.demo.functions.provideBug(scope, 1, message, sig).call()
        with self.assertRaisesRegex(Rejected, 'graffiti signing failed'):
            chip.graffiti(self.member, b'\xff')

        # Revocation, pause, stale view, session expiry and identity renewal.
        sid, mine = chip_side()
        pixel_side = (pixel.member, pixel.category, *pixel.prepare())
        t = encode_transcript(self.transcript(mine, pixel_side, OVERALL_SCOPE, 1))
        chip.clock += 121_000
        with self.assertRaisesRegex(Rejected, 'missing or expired'):
            chip.propose(sid, t, pixel.public)
        self.send(ADMIN, self.demo.functions.revoke(pixel.member))
        self.finalize()
        sid, mine = chip_side()
        t = encode_transcript(self.transcript(mine, pixel_side, OVERALL_SCOPE, 1))
        with self.assertRaisesRegex(Rejected, 'peer key not retained'):
            chip.propose(sid, t, pixel.public)
        old = self.w3.eth.get_block('finalized')
        self.rpc('evm_increaseTime', hex(1300))
        self.finalize()
        sid, mine = chip_side()
        dsid, theirs = dstack_side()
        with self.assertRaisesRegex(Rejected, 'policy view stale'):
            chip.propose(sid, encode_transcript(self.transcript(mine, theirs, OVERALL_SCOPE, 1, block=old)),
                         dstack_pub)
        self.send(ADMIN, self.demo.functions.setPaused(True))
        with self.assertRaisesRegex(Rejected, 'paused'):
            chip.propose(sid, encode_transcript(self.transcript(mine, theirs, OVERALL_SCOPE, 1)), dstack_pub)
        self.send(ADMIN, self.demo.functions.setPaused(False))
        self.finalize()
        chip.propose(sid, encode_transcript(self.transcript(mine, theirs, OVERALL_SCOPE, 1)), dstack_pub)
        chip.renew()
        with self.assertRaisesRegex(Rejected, 'missing or expired'):
            chip.propose(sid, encode_transcript(self.transcript(mine, theirs, OVERALL_SCOPE, 1)), dstack_pub)
        sid, mine = chip_side()
        with self.assertRaisesRegex(Rejected, 'local member key not active'):
            chip.propose(sid, encode_transcript(self.transcript(mine, theirs, OVERALL_SCOPE, 1)), dstack_pub)

        # Renewal drops parcel results and import digests made under the old identity.
        with self.assertRaisesRegex(Rejected, 'lacks fresh accepted peer'):
            chip.transfer(*old_transfer)
        with self.assertRaisesRegex(Rejected, 'lacks fresh accepted peer'):
            chip.receive(*old_receive)
        member, chip_signer = self.join_chip(self.subject, a[1])
        self.assertEqual(member, self.member)
        self.finalize()
        with self.assertRaisesRegex(Rejected, 'commitment state differs'):
            self.chip_scope_request(3, cat('silabs'), a[1], chip_signer, custody, application, imported)


if __name__ == '__main__':
    unittest.main()
