#!/usr/bin/env python3
"""Offline check of a consensus-state IAT, including independent image ARoT pin.

Certificate signature links/root pin are checked; this is historical evidence,
not a revocation service, trusted-time source, or claim of latest chain state.
"""
import argparse,hashlib,json
from pathlib import Path
import cbor2
from cryptography import x509
from cryptography.hazmat.primitives import hashes,serialization
from cryptography.hazmat.primitives.asymmetric import ec,utils

ROOT_PIN='dbf5f0b3b3fded073c5f19289548e626adcb1f8f5346b93351c2d5775fa72153'
def verify(r,chain,expected_arot,allow_debug=False):
    receipt=bytes.fromhex(r['receipt_hex']);a=r['accepted']
    if len(receipt)!=168 or receipt[:16]!=b'chip-final-v1\0\0\0':raise ValueError('receipt domain/length')
    if int.from_bytes(receipt[16:24],'big')!=11155111:raise ValueError('chain')
    for got,want in [(receipt[24:56].hex(),r['checkpoint']),(int.from_bytes(receipt[56:64],'big'),a['slot']),(receipt[64:96].hex(),a['root']),(int.from_bytes(receipt[96:104],'big'),a['block']),(receipt[104:136].hex(),a['state_root']),(receipt[136:].hex(),r['challenge_hex'])]:
        if got!=want:raise ValueError('receipt fields/challenge')
    certs=[x509.load_pem_x509_certificate(Path(p).read_bytes()) for p in chain]
    if len(certs)!=4 or hashlib.sha256(certs[-1].public_bytes(serialization.Encoding.DER)).hexdigest()!=ROOT_PIN:raise ValueError('root pin')
    for i,c in enumerate(certs):
        parent=certs[min(i+1,3)]
        if c.issuer!=parent.subject:raise ValueError('issuer')
        parent.public_key().verify(c.signature,c.tbs_certificate_bytes,ec.ECDSA(c.signature_hash_algorithm))
        if i and not c.extensions.get_extension_for_class(x509.BasicConstraints).value.ca:raise ValueError('not CA')
    tag=cbor2.loads(bytes.fromhex(r['token_hex']))
    if not isinstance(tag,cbor2.CBORTag) or tag.tag!=18 or len(tag.value)!=4:raise ValueError('COSE')
    protected,_,payload,sig=tag.value
    if cbor2.loads(protected).get(1)!=-7 or len(sig)!=64:raise ValueError('ES256')
    certs[0].public_key().verify(utils.encode_dss_signature(int.from_bytes(sig[:32],'big'),int.from_bytes(sig[32:],'big')),cbor2.dumps(['Signature1',protected,b'',payload]),ec.ECDSA(hashes.SHA256()))
    claims=cbor2.loads(payload)
    if claims[-75008]!=hashlib.sha256(receipt).digest():raise ValueError('receipt commitment')
    arot=[c[2].hex() for c in claims[-75006] if c[1]=='ARoT']
    if arot!=[expected_arot]:raise ValueError('image measurement')
    lifecycle=claims[-75002]
    if not allow_debug and lifecycle>>12!=3:raise ValueError('debug lifecycle')
    return {'verified':True,'arot':arot[0],'lifecycle':hex(lifecycle),'slot':a['slot'],'block':a['block'],'state_root':a['state_root']}
if __name__=='__main__':
    p=argparse.ArgumentParser();p.add_argument('record',type=Path);p.add_argument('--chain',type=Path,nargs=4,required=True);p.add_argument('--expected-arot',required=True);p.add_argument('--allow-debug',action='store_true');a=p.parse_args();print(json.dumps(verify(json.loads(a.record.read_text()),a.chain,a.expected_arot,a.allow_debug),indent=2))
