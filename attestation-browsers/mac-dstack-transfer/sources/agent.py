"""Measured, memory-only paper-demo peer. No key export or arbitrary-digest API."""
import base64
import hashlib
import threading
import time

import requests
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, utils
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from eth_abi import encode, decode
from eth_keys import keys
from eth_utils import keccak

REGISTRY = '0xCea3a2E7cBec98d0f2672E1b885f72B2705a24F6'
OWNER = '0x97883cb4B2f21530277F86490d8881654E36E6aA'
RPC = 'https://sepolia.base.org'
REQUEST_TYPE = '(uint8,bytes32,address,address,bytes32,uint256,uint64,bytes32,uint256,uint256,bytes32)'
ZERO = bytes(32)


def require(condition, reason):
    if not condition:
        raise ValueError(reason)


def unhex(value, size=None):
    require(isinstance(value, str) and value.startswith('0x') and len(value) <= 65538, 'hex encoding')
    result = bytes.fromhex(value[2:])
    require(size is None or len(result) == size, 'hex width')
    return result


def public(key):
    return key.public_key().public_bytes(serialization.Encoding.X962, serialization.PublicFormat.UncompressedPoint)


class Chain:
    # Deliberate v1 trust model: TLS-authenticated fixed RPC, no light client.
    def rpc(self, method, params):
        r = requests.post(RPC, json={'jsonrpc': '2.0', 'id': 1, 'method': method, 'params': params}, timeout=20)
        r.raise_for_status()
        result = r.json()
        require('error' not in result and 'result' in result, 'RPC error')
        return result['result']

    def call(self, signature, args=b''):
        return unhex(self.rpc('eth_call', [{'to': REGISTRY, 'data': '0x' + (keccak(text=signature)[:4] + args).hex()}, 'latest']))

    def group(self, scope):
        data = self.call('sharedKeys(bytes32)', scope)
        require(len(data) == 128 and int.from_bytes(data[96:], 'big') == 1, 'group not committed')
        return b'\x04' + data[:64]

    def eligible(self, member, category, scope):
        require(int.from_bytes(self.call('isActive(bytes32)', member), 'big') == 1, 'inactive peer')
        if scope == ZERO:
            data = self.call('categories(bytes32)', category)
            require(len(data) == 192 and int.from_bytes(data[128:160], 'big') == 1, 'overall ineligible')
        else:
            require(scope == category, 'wrong category')

    def checked(self, tx):
        unhex(tx, 32)
        receipt = self.rpc('eth_getTransactionReceipt', [tx])
        require(receipt and int(receipt['status'], 16) == 1, 'unmined/failed receipt')
        block = self.rpc('eth_getBlockByNumber', [receipt['blockNumber'], False])
        require(block and block['hash'] == receipt['blockHash'], 'reorged receipt')
        timestamp = int(block['timestamp'], 16)
        require(timestamp <= time.time() + 5 and time.time() < timestamp + 60, 'stale check-in')
        require(int(self.rpc('eth_blockNumber', []), 16) >= int(receipt['blockNumber'], 16), 'future receipt')
        topic = '0x' + keccak(text='Checked(bytes32,bytes32,address,bytes32,bytes32)').hex()
        logs = [x for x in receipt['logs'] if x['address'].lower() == REGISTRY.lower() and x['topics'][0] == topic]
        require(len(logs) == 1 and len(logs[0]['topics']) == 4, 'ambiguous check-in')
        log = logs[0]
        data = unhex(log['data'], 64)
        return {'member': unhex(log['topics'][1], 32), 'category': unhex(log['topics'][2], 32), 'context': data[:32], 'session': data[32:], 'logs': receipt['logs']}

    def release(self, tx, parcel, scope):
        peer = self.checked(tx)
        self.eligible(peer['member'], peer['category'], scope)
        require(peer['session'] == keccak(parcel[:65]), 'sender session')
        topics = ['0x' + keccak(text='KeyReceipt(bytes32,bytes32,bytes32,bytes32)').hex(), '0x' + scope.hex(), '0x' + peer['member'].hex()]
        matches = [x for x in peer['logs'] if x['address'].lower() == REGISTRY.lower() and x['topics'] == topics]
        require(len(matches) == 1 and unhex(matches[0]['data']) == keccak(parcel) + peer['context'], 'release commitment')


class Peer:
    def __init__(self, chain, identity, app_id, app_signature, kms_signature, app_public, kms_root):
        self.chain, self.identity = chain, identity
        self.app_id, self.app_signature, self.kms_signature = app_id, app_signature, kms_signature
        self.app_public, self.kms_root = app_public, kms_root
        self.session = ec.generate_private_key(ec.SECP256R1())
        self.held = {}
        self.lock = threading.Lock()

    @property
    def subject(self):
        return keccak(self.identity.public_key.to_compressed_bytes())

    def info(self):
        return {'appId': '0x' + self.app_id.hex(), 'kmsRoot': self.kms_root,
                'memberSigner': self.identity.public_key.to_checksum_address(),
                'subject': '0x' + self.subject.hex(), 'sessionPublic': '0x' + public(self.session).hex(),
                'registry': REGISTRY, 'owner': OWNER, 'purpose': 'ethereum',
                'chainStateTrust': 'HTTPS sepolia.base.org; no light client'}

    def operation(self, value):
        with self.lock:
            return self._operation(value)

    def _operation(self, value):
        action = value['action']
        category = unhex(value['category'], 32)
        scope = unhex(value.get('scope', '0x' + ZERO.hex()), 32)
        me = keccak(encode(['bytes32', 'bytes32'], [category, self.subject]))
        envelope, group, parcel = ZERO, None, None
        associated = lambda recipient, pub: b'TEE_INTEROP_PARCEL_V1' + encode(['uint256', 'address'], [84532, REGISTRY]) + scope + recipient + pub
        if action == 'export':
            pub = unhex(value['recipientPublic'], 65)
            peer = self.chain.checked(value['recipientTransaction'])
            require(peer['session'] == keccak(pub), 'recipient session')
            self.chain.eligible(peer['member'], peer['category'], scope)
            self.chain.eligible(me, category, scope)
            group = self.held[scope]
            require(public(group) == self.chain.group(scope), 'local key commitment')
            aad = associated(peer['member'], pub)
            shared = self.session.exchange(ec.ECDH(), ec.EllipticCurvePublicKey.from_encoded_point(ec.SECP256R1(), pub))
            transport = HKDF(algorithm=hashes.SHA256(), length=32, salt=hashlib.sha256(aad).digest(), info=b'TEE_INTEROP_PARCEL_V1').derive(shared)
            import os
            nonce = os.urandom(12)
            raw = group.private_numbers().private_value.to_bytes(32, 'big')
            box = nonce + AESGCM(transport).encrypt(nonce, raw, aad)
            parcel = public(self.session) + pub + peer['member'] + scope + box
            envelope, number = keccak(parcel), 3
        elif action == 'import':
            parcel = unhex(value['parcel'], 254)
            require(parcel[65:130] == public(self.session) and parcel[130:162] == me and parcel[162:194] == scope, 'parcel recipient/scope')
            self.chain.eligible(me, category, scope)
            self.chain.release(value['senderTransaction'], parcel, scope)
            aad = associated(me, public(self.session))
            shared = self.session.exchange(ec.ECDH(), ec.EllipticCurvePublicKey.from_encoded_point(ec.SECP256R1(), parcel[:65]))
            transport = HKDF(algorithm=hashes.SHA256(), length=32, salt=hashlib.sha256(aad).digest(), info=b'TEE_INTEROP_PARCEL_V1').derive(shared)
            raw = AESGCM(transport).decrypt(parcel[194:206], parcel[206:], aad)
            group = ec.derive_private_key(int.from_bytes(raw, 'big'), ec.SECP256R1())
            require(public(group) == self.chain.group(scope), 'imported key commitment')
            self.held[scope] = group
            envelope, number = keccak(parcel), 3
        elif action == 'bootstrap':
            require(scope in (ZERO, category), 'bootstrap scope')
            state = self.chain.call('sharedKeys(bytes32)', scope)
            require(len(state) == 128 and int.from_bytes(state[96:], 'big') == 0, 'already bootstrapped')
            group = self.held.get(scope)
            if group is None:
                group = ec.generate_private_key(ec.SECP256R1())
                self.held[scope] = group
            number = 2
        else:
            require(action in ('join', 'claim'), 'unsupported action')
            number = 0 if action == 'join' else 1
            scope = ZERO
        point = public(group) if group else bytes(65)
        nonce = int.from_bytes(self.chain.call('nonces(address)', encode(['address'], [OWNER])), 'big')
        fields = (number, category, OWNER, self.identity.public_key.to_checksum_address(), keccak(public(self.session)), nonce, int(time.time()) + 55, scope, int.from_bytes(point[1:33], 'big'), int.from_bytes(point[33:], 'big'), envelope)
        context = keccak(encode(['string', 'uint256', 'address', REQUEST_TYPE], ['TEE_INTEROP_DEMO_V1', 84532, REGISTRY, fields]))
        signature = self.identity.sign_msg_hash(keccak(b'\x19Ethereum Signed Message:\n32' + context)).to_bytes()
        proof = encode(['bytes32', '(bytes32,bytes,bytes,bytes,bytes,bytes,string)'], [self.app_id + bytes(12), (context, signature, self.app_signature, self.kms_signature, self.identity.public_key.to_compressed_bytes(), self.app_public, 'ethereum')])
        names = ['action', 'category', 'owner', 'memberSigner', 'sessionKeyHash', 'nonce', 'validUntil', 'scope', 'keyX', 'keyY', 'envelopeDigest']
        request = {name: '0x' + v.hex() if isinstance(v, bytes) else v for name, v in zip(names, fields)}
        result = {'request': request, 'context': '0x' + context.hex(), 'proof': '0x' + proof.hex(), 'memberSignature': '0x' + signature.hex(), 'memberId': '0x' + me.hex(), 'groupSignature': '0x', 'sessionPublic': '0x' + public(self.session).hex()}
        if group:
            r, s = utils.decode_dss_signature(group.sign(context, ec.ECDSA(utils.Prehashed(hashes.SHA256()))))
            result['groupSignature'] = '0x' + (r.to_bytes(32, 'big') + s.to_bytes(32, 'big')).hex()
        if parcel:
            result['parcel'] = '0x' + parcel.hex()
        return result


def main():
    from dstack_sdk import DstackClient
    from flask import Flask, jsonify, request
    client = DstackClient()
    info = client.info()
    material = client.get_key('/paper-demo/v1/identity', 'ethereum')
    identity = keys.PrivateKey(bytes.fromhex(material.key.removeprefix('0x'))[:32])
    app_sig, kms_sig = [bytes.fromhex(x.removeprefix('0x')) for x in material.signature_chain[:2]]
    def normalize(sig):
        return sig[:64] + bytes([sig[64] - 27 if sig[64] >= 27 else sig[64]])
    app_sig, kms_sig = normalize(app_sig), normalize(kms_sig)
    app_public = keys.Signature(app_sig).recover_public_key_from_msg_hash(keccak(text='ethereum:' + identity.public_key.to_compressed_bytes().hex())).to_compressed_bytes()
    app_id = bytes.fromhex(info.app_id.removeprefix('0x'))
    require(len(app_id) == 20, 'app id width')
    root = keys.Signature(kms_sig).recover_public_key_from_msg_hash(keccak(b'dstack-kms-issued:' + app_id + app_public)).to_checksum_address()
    chain = Chain()
    require(int(chain.rpc('eth_chainId', []), 16) == 84532, 'wrong chain')
    peer = Peer(chain, identity, app_id, app_sig, kms_sig, app_public, root)
    app = Flask(__name__)
    app.config['MAX_CONTENT_LENGTH'] = 32768
    @app.get('/info')
    def get_info():
        return jsonify(peer.info())
    @app.post('/operation')
    def operation():
        try:
            return jsonify(peer.operation(request.get_json()))
        except Exception as e:
            # Never serialize exception arguments or tracebacks containing key material.
            return jsonify({'error': type(e).__name__}), 400
    app.run(host='0.0.0.0', port=8080, threaded=False, debug=False)


if __name__ == '__main__':
    main()
