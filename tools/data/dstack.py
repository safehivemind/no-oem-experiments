"""Offline replay of the real KMS/app/member signature chain."""
import json
from pathlib import Path
from eth_abi import decode
from eth_keys import keys
from eth_utils import keccak
E=Path(__file__).resolve().parents[2]/'data/dstack/historical-20260916'
p=json.loads((E/'dstack-policy.json').read_text())
records=[json.loads((E/'dstack-live-admission-check.json').read_text())['response']]
for f in E.glob('*.response.json'):
 a=json.loads(f.read_text())
 if 'proof' in a and (E/f.name.replace('.response.json','.receipt.json')).exists():records.append(a)
for a in records:
 ctx=bytes.fromhex(a['context'][2:])
 code,v=decode(['bytes32','(bytes32,bytes,bytes,bytes,bytes,bytes,string)'],bytes.fromhex(a['proof'][2:]));message,ms,aps,ks,derived,app,purpose=v
 assert message==ctx and code==bytes.fromhex(p['appId'][2:])+bytes(12) and purpose==p['purpose']
 def sig(s):return keys.Signature(s[:64]+bytes([s[64]-27 if s[64]>=27 else s[64]]))
 ap=keys.PublicKey.from_compressed_bytes(app);dp=keys.PublicKey.from_compressed_bytes(derived)
 assert sig(aps).recover_public_key_from_msg_hash(keccak(text=purpose+':'+derived.hex()))==ap
 assert sig(ks).recover_public_key_from_msg_hash(keccak(b'dstack-kms-issued:'+code[:20]+app)).to_checksum_address()==p['kmsRoot']
 assert sig(ms).recover_public_key_from_msg_hash(keccak(b'\x19Ethereum Signed Message:\n32'+ctx))==dp
 assert dp.to_checksum_address()==a['request']['memberSigner']
 assert keccak(bytes.fromhex(a['sessionPublic'][2:])).hex()==a['request']['sessionKeyHash'][2:]
 # Relay parity conversion preserves signer while satisfying OpenZeppelin v=27/28.
 s=bytes.fromhex(a['memberSignature'][2:]);standard=s[:64]+bytes([s[-1]+27 if s[-1]<27 else s[-1]])
 assert standard[-1] in (27,28) and sig(standard).recover_public_key_from_msg_hash(keccak(b'\x19Ethereum Signed Message:\n32'+ctx))==dp
 r=a['request']
 from eth_abi import encode
 fields=(int(r['action']),bytes.fromhex(r['category'][2:]),r['owner'],r['memberSigner'],bytes.fromhex(r['sessionKeyHash'][2:]),int(r['nonce']),int(r['validUntil']),bytes.fromhex(r['scope'][2:]),int(r['keyX']),int(r['keyY']),bytes.fromhex(r['envelopeDigest'][2:]))
 assert keccak(encode(['string','uint256','address','(uint8,bytes32,address,address,bytes32,uint256,uint64,bytes32,uint256,uint256,bytes32)'],['TEE_INTEROP_DEMO_V1',84532,'0xCea3a2E7cBec98d0f2672E1b885f72B2705a24F6',fields]))==ctx
 if a['groupSignature']!='0x':
  from cryptography.hazmat.primitives import hashes
  from cryptography.hazmat.primitives.asymmetric import ec,utils
  raw=bytes.fromhex(a['groupSignature'][2:]);key=ec.EllipticCurvePublicNumbers(int(r['keyX']),int(r['keyY']),ec.SECP256R1()).public_key();key.verify(utils.encode_dss_signature(int.from_bytes(raw[:32],'big'),int.from_bytes(raw[32:],'big')),ctx,ec.ECDSA(utils.Prehashed(hashes.SHA256())))
 if 'parcel' in a:assert keccak(bytes.fromhex(a['parcel'][2:])).hex()==r['envelopeDigest'][2:]
print(f'PASS: {len(records)} historical KMS/app/member proof chains and exact request/session bindings (group signatures checked only where present). Root trust derives from the recorded KMS manager; this is not independent DCAP quote validation.')
