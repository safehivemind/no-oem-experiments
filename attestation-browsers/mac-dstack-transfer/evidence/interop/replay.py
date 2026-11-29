"""Offline cryptographic replay. Does not prove consensus inclusion of receipts."""
import base64,hashlib,json,sys
from pathlib import Path
from eth_abi import encode
from eth_utils import keccak
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec,utils
HERE=Path(__file__).resolve().parent
# Both workspace and archived layout include this verifier beside the evidence.
sys.path.insert(0,str(HERE/'apple-verifier'))
if not (HERE/'apple-verifier').exists():sys.path.insert(0,str(HERE.parent/'ios-app-attest'))
from verifier.core import Policy,verify_attestation,verify_assertion,Reject
E=HERE/'evidence';root=HERE/'apple-root.pem'
if not root.exists():root=HERE.parent/'ios-app-attest/trust/apple-app-attestation-root.pem'
policy=json.loads((E/'mac-policy.json').read_text());cfg=json.loads((E/'mac-category.json').read_text())
p=Policy(app_id=policy['appId'],environment='production',cdhashes=(bytes.fromhex(policy['cdhash']),),require_macos_acl=True)
assert keccak(json.dumps(policy,sort_keys=True,separators=(',',':')).encode()).hex()==cfg['policyHash'][2:]
keys={};counters={}
runs=['run-a','run-b']+(['run-c'] if (E/'run-c').exists() else [])
for run in runs:
 b=E/run;ready=json.loads((b/'ready.json').read_text());v=verify_attestation((b/'attestation.cbor').read_bytes(),ready['keyId'],(b/'enrollment.context').read_bytes(),p,root.read_bytes(),at_time=1789591200)
 keys[ready['keyId']]=v['public_key'];counters[ready['keyId']]=0
b=E/'run-modified';ready=json.loads((b/'ready.json').read_text())
try:verify_attestation((b/'attestation.cbor').read_bytes(),ready['keyId'],(b/'enrollment.context').read_bytes(),p,root.read_bytes(),at_time=1789591200)
except Reject as e:assert str(e)=='cdhash_policy_failed',str(e)
else:raise AssertionError('modified code accepted')
flows=[]
for f in E.glob('*.response.json'):
 receipt=E/(f.name.replace('.response.json','.receipt.json'))
 if receipt.exists() and 'assertion' in json.loads(f.read_text()):flows.append((json.loads(receipt.read_text())['blockNumber'],f))
for _,f in sorted(flows):
 a=json.loads(f.read_text());r=a['request']
 def num(n):return int(r[n],16) if isinstance(r[n],str) and r[n].startswith('0x') else int(r[n])
 def raw(n):return bytes.fromhex(r[n][2:])
 req=(num('action'),raw('category'),r['owner'],r['memberSigner'],raw('sessionKeyHash'),num('nonce'),num('validUntil'),raw('scope'),num('keyX'),num('keyY'),raw('envelopeDigest'))
 ctx=keccak(encode(['string','uint256','address','(uint8,bytes32,address,address,bytes32,uint256,uint64,bytes32,uint256,uint256,bytes32)'],['TEE_INTEROP_DEMO_V1',84532,'0xCea3a2E7cBec98d0f2672E1b885f72B2705a24F6',req]));assert ctx.hex()==a['context'][2:]
 assert keccak(bytes.fromhex(a['sessionPublic'][2:]))==raw('sessionKeyHash')
 v=verify_assertion(base64.b64decode(a['assertion']),ctx,keys[a['keyId']],counters[a['keyId']],p);counters[a['keyId']]=v['counter']
 if a['groupSignature']!='0x':
  sig=bytes.fromhex(a['groupSignature'][2:]);key=ec.EllipticCurvePublicNumbers(num('keyX'),num('keyY'),ec.SECP256R1()).public_key();key.verify(utils.encode_dss_signature(int.from_bytes(sig[:32],'big'),int.from_bytes(sig[32:],'big')),ctx,ec.ECDSA(utils.Prehashed(hashes.SHA256())))
 if 'parcel' in a:assert keccak(bytes.fromhex(a['parcel'][2:]))==raw('envelopeDigest')
print(f'PASS: {len(runs)} Apple chains, modified-code rejection, {len(flows)} signed operations, session bindings, group possession proofs and ciphertext commitments. Receipts are archived RPC evidence, not an offline consensus proof.')
