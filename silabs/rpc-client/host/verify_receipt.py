#!/usr/bin/env python3
"""Offline verification of chip acceptance receipts. No signing key needed.

Verifies the hardware token signature, explicit certificate chain/root pin,
ARoT, exact receipt commitment, and (when present) the fixture peer signature.
Historical evidence check, not revocation/freshness or current chain validation.
"""
import argparse
import hashlib
import json
from pathlib import Path

import cbor2
from Crypto.Hash import keccak
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, utils

ROOT_PIN='dbf5f0b3b3fded073c5f19289548e626adcb1f8f5346b93351c2d5775fa72153'


def verify(record, chain, expected_arot, allow_debug=False):
    receipt=bytes.fromhex(record['receipt_hex']);statement=bytes.fromhex(record['statement_hex'])
    signature=bytes.fromhex(record['signature_hex'])
    if len(statement)!=200 or len(signature)!=64 or len(receipt)!=288:
        raise ValueError('record shape')
    if receipt[:16]!=b'chip-accept-v1\0\0' or receipt[16:216]!=statement or receipt[216:280]!=signature:
        raise ValueError('acceptance transcript mismatch')
    if statement[:16]!=b'chip-peer-v1\0\0\0\0':raise ValueError('challenge domain')
    if int.from_bytes(statement[16:24],'big')!=11155111:raise ValueError('chain mismatch')
    if int.from_bytes(receipt[280:],'big')<int.from_bytes(statement[44:52],'big'):raise ValueError('block rollback')
    if 'member' in record and statement[52:84].hex()!=record['member']:raise ValueError('member mismatch')
    if 'action_sha256' in record and statement[168:200].hex()!=record['action_sha256']:raise ValueError('action mismatch')
    if 'peer' in record:
        peer=record['peer'];raw=bytes.fromhex(peer['key'])
        if keccak.new(digest_bits=256,data=raw).digest()!=statement[52:84]:raise ValueError('peer ID mismatch')
        if bytes.fromhex(peer['code'])!=statement[84:116] or bytes.fromhex(peer['verifier'])!=statement[116:136]:raise ValueError('peer policy mismatch')
        pub=serialization.load_der_public_key(raw) if len(raw)==91 else ec.EllipticCurvePublicKey.from_encoded_point(ec.SECP256K1() if peer['curve']=='k1' else ec.SECP256R1(),raw)
        pub.verify(utils.encode_dss_signature(int.from_bytes(signature[:32],'big'),int.from_bytes(signature[32:],'big')),statement,ec.ECDSA(hashes.SHA256()))
    certs=[x509.load_pem_x509_certificate(Path(p).read_bytes()) for p in chain]
    if len(certs)!=4:raise ValueError('expected SE, batch, factory, root chain')
    if hashlib.sha256(certs[-1].public_bytes(serialization.Encoding.DER)).hexdigest()!=ROOT_PIN:raise ValueError('root pin')
    for i,c in enumerate(certs):
        parent=certs[min(i+1,len(certs)-1)]
        if c.issuer!=parent.subject:raise ValueError('issuer name')
        parent.public_key().verify(c.signature,c.tbs_certificate_bytes,ec.ECDSA(c.signature_hash_algorithm))
        if i>0 and not c.extensions.get_extension_for_class(x509.BasicConstraints).value.ca:raise ValueError('issuer not CA')
    raw=bytes.fromhex(record['token_hex']);tag=cbor2.loads(raw)
    if not isinstance(tag,cbor2.CBORTag) or tag.tag!=18 or len(tag.value)!=4:raise ValueError('COSE_Sign1 expected')
    protected,unprotected,payload,sig=tag.value
    if cbor2.loads(protected).get(1)!=-7 or len(sig)!=64:raise ValueError('ES256 expected')
    signed=cbor2.dumps(['Signature1',protected,b'',payload])
    certs[0].public_key().verify(utils.encode_dss_signature(int.from_bytes(sig[:32],'big'),int.from_bytes(sig[32:],'big')),signed,ec.ECDSA(hashes.SHA256()))
    claims=cbor2.loads(payload)
    if claims[-75008]!=hashlib.sha256(receipt).digest():raise ValueError('IAT receipt commitment')
    arot=[c[2] for c in claims[-75006] if c[1]=='ARoT']
    if arot!=[bytes.fromhex(expected_arot)]:raise ValueError('ARoT does not match selected image')
    lifecycle=claims[-75002]
    if not allow_debug and lifecycle>>12!=3:raise ValueError(f'non-production lifecycle {lifecycle:#x}; explicit --allow-debug required')
    return {'verified':True,'arot':arot[0].hex(),'lifecycle':hex(lifecycle),
            'peer_signature_checked':'peer' in record,'fixture':record.get('fixture','unspecified')}


if __name__=='__main__':
    ap=argparse.ArgumentParser(description=__doc__)
    ap.add_argument('record',type=Path);ap.add_argument('--chain',type=Path,nargs=4,required=True)
    ap.add_argument('--expected-arot',required=True);ap.add_argument('--allow-debug',action='store_true')
    args=ap.parse_args();data=json.loads(args.record.read_text())
    records=data if isinstance(data,list) else [data]
    checked=[verify(r,args.chain,args.expected_arot,args.allow_debug) for r in records if r.get('accepted')]
    if not checked:raise SystemExit('no accepted records to verify')
    print(json.dumps(checked,indent=2))
