#!/usr/bin/env python3
"""Check collected-file integrity and selected offline cryptographic experiments.
These are historical results, not fresh admission into the L1 demonstration.
"""
import argparse
import hashlib
import json
import os
import re
import subprocess
import sys
from pathlib import Path, PurePosixPath

import cbor2
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, utils
from data.nxp import recover

ROOT = Path(__file__).resolve().parents[1]


def require(ok, why):
    if not ok: raise ValueError(why)


def inventory(root):
    index = json.loads((root/'data/index.json').read_text())
    indexed = {item['path']: item for item in index['files']}
    require(len(indexed)==len(index['files']), 'duplicate data file')
    seen = set()
    for item in index['files']:
        name = item['path']; p = PurePosixPath(name)
        require(p.parts and p.parts[0]=='data' and not p.is_absolute() and '..' not in p.parts and str(p)==name, 'unsafe data path')
        require(name not in seen, 'duplicate data file'); seen.add(name)
        require(all(not root.joinpath(*p.parts[:i]).is_symlink() for i in range(1,len(p.parts))), 'symlink data directory')
        path=root/name
        if path.is_symlink():
            link=path.readlink()
            require(not link.is_absolute(), 'absolute data symlink: '+name)
            # Each logical capture retains its own indexed path/hash. The link
            # may only reuse an indexed regular file with identical bytes, and
            # must use the canonical relative path to that file.
            targets=[other for other,meta in indexed.items()
                     if other!=name and meta.get('sha256')==item.get('sha256')
                     and meta.get('bytes')==item.get('bytes')
                     and os.path.relpath(root/other,path.parent)==str(link)]
            require(len(targets)==1 and (root/targets[0]).is_file()
                    and not (root/targets[0]).is_symlink(),
                    'unsafe or unindexed data symlink: '+name)
            require((root/targets[0]).resolve().is_relative_to((root/'data').resolve()),
                    'data symlink leaves collection: '+name)
        b=path.read_bytes()
        require(not re.search(rb'-----BEGIN [A-Z ]*PRIVATE KEY-----',b), 'private key in data')
        require(hashlib.sha256(b).hexdigest()==item['sha256'] and len(b)==item['bytes'], 'data hash/size mismatch: '+name)
        if item['kind']=='certificate':require(bool(x509.load_pem_x509_certificates(b)), 'not a certificate')
        if item['kind']=='public-key':serialization.load_pem_public_key(b)
    allowed_unindexed = {'data/index.json', 'data/README.md', 'data/verification.json'}
    # The V4 run is selected and checked by tools/verify.py, not this
    # historical-collection index. Keep strict inventory coverage everywhere
    # else so an unrelated unindexed capture still fails this check.
    selected_v4_prefixes = ('data/run/', 'data/pixel/runtime-v4/',
                            'data/dstack/live-20260924/')
    selected_v4_files = {'data/dstack/base-history-v3-archive-20260924.json',
                         'data/dstack/base-history-v3-pins-20260924.json'}
    actual = {name for p in (root/'data').rglob('*') if p.is_file()
              for name in [p.relative_to(root).as_posix()]
              if name not in selected_v4_files
              and not name.startswith(selected_v4_prefixes)}
    require(actual == seen | allowed_unindexed, 'unindexed or missing data file: '+', '.join(sorted(actual ^ (seen | allowed_unindexed))))
    return len(seen)


def cert(path):return x509.load_pem_x509_certificate(path.read_bytes())


def signature(c, key):
    raw=c.signature; size=(key.curve.key_size+7)//8
    if len(raw)==2*size:
        raw=utils.encode_dss_signature(int.from_bytes(raw[:size],'big'),int.from_bytes(raw[size:],'big'))
    key.verify(raw,c.tbs_certificate_bytes,ec.ECDSA(c.signature_hash_algorithm))


def cose(raw, key):
    msg=cbor2.loads(raw)
    require(isinstance(msg,cbor2.CBORTag) and msg.tag==18 and len(msg.value)==4,'COSE Sign1 required')
    protected,_,payload,sig=msg.value
    require(cbor2.loads(protected).get(1)==-7 and len(sig)==64,'ES256 required')
    key.verify(utils.encode_dss_signature(int.from_bytes(sig[:32],'big'),int.from_bytes(sig[32:],'big')),cbor2.dumps(['Signature1',protected,b'',payload]),ec.ECDSA(hashes.SHA256()))
    return cbor2.loads(payload)


def nxp(root):
    keys=[]
    for board,names,pem in [('evk',['a.hex','b.hex'],'recovered-public-key.pem'),('frdm-rt1186',['a.hex','b.hex'],'recovered-public-key.pem'),
                            ('imx93',['imx93_deadbeef.hex','imx93_cafe1234.hex'],'imx93_ele_signer_p384.pem')]:
        p=root/'data/nxp'/board
        algo,key=recover([bytes.fromhex((p/n).read_text()) for n in names])
        require(algo=='sha384' and key.to_pem()==(p/pem).read_bytes(),'recovered NXP key mismatch: '+board)
        keys.append(key.to_string())
    require(len(set(keys))==3,'expected three different observed signers')
    return 'Two captures per board (RT1189 EVK, FRDM-RT1186, i.MX 93) verify under three distinct recovered P-384 keys; tautological, since each key is recovered from the signatures it verifies; no manufacturer endorsement or global per-die uniqueness is established'


def silabs(root):
    p=root/'data/silabs/identity'
    chain=[cert(p/n) for n in ['se.pem','batch.pem','factory-prod.pem','device-root-prod.pem']]
    pin=hashlib.sha256(chain[-1].public_bytes(serialization.Encoding.DER)).hexdigest()
    require(pin=='dbf5f0b3b3fded073c5f19289548e626adcb1f8f5346b93351c2d5775fa72153','SiLabs root pin')
    for i,c in enumerate(chain):
        parent=chain[min(i+1,len(chain)-1)];require(c.issuer==parent.subject,'issuer mismatch');signature(c,parent.public_key())
    for name in ['token-iat-AROT.hex','token-iat-AROT-2.hex']:
        claims=cose(bytes.fromhex((p/name).read_text()),chain[0].public_key())
        require(any(c.get(1)=='ARoT' for c in claims[-75006]),'ARoT absent: '+name)
    return 'Pinned-root certificate signature links and two archived ARoT token signatures pass; historical, without current revocation/freshness or image reconstruction'


def st_h573(root):
    p=root/'data/stm32h573';key=serialization.load_pem_public_key((p/'recovered-issuer.pem').read_bytes())
    leaf=cert(p/'h573_dua_initattest_leaf.pem')
    signature(leaf,key);signature(cert(p/'manual-reference-leaf.pem'),key)
    for name in ['eat_closed_20260823.hex','eat_live_20260823.hex','eat_nonced_20260823.hex']:
        cose(bytes.fromhex((p/name).read_text()),leaf.public_key())
    return 'Collected and manual-reference leaves verify under recovered issuer key; three token signatures pass. Recovery does not supply a CA certificate or its constraints'


def st_u3(root):
    p=root/'data/stm32u3'
    for leaf_name,root_name in [('dua_fu_leaf_u385.pem','st_ca_01_root.pem'),('dua_fu_leaf_board1.pem','st_ca_01_root.pem'),('dua_fu_leaf_u3c5.pem','u3c5-root.pem')]:
        leaf,anchor=cert(p/leaf_name),cert(p/root_name)
        require(leaf.issuer==anchor.subject,'ST issuer mismatch');signature(anchor,anchor.public_key());signature(leaf,anchor.public_key())
    page=root/'attestation-browsers/stm32u385'
    sys.path.insert(0,str(page/'evidence/host'));import reconstruct_cert
    der=reconstruct_cert.reconstruct_fu((p/'pack2_board1.bin').read_bytes(),reconstruct_cert.load_template_fu(page/'sources/stm32_cert.c'))
    require(der==cert(p/'dua_fu_leaf_board1.pem').public_bytes(serialization.Encoding.DER),'PACK2 does not rebuild dua_fu_leaf_board1.pem')
    leaf=x509.load_der_x509_certificate(der);signature(leaf,cert(p/'st_ca_01_root.pem').public_key())
    r=json.loads((p/'proof_bundle.json').read_text());eat=bytes.fromhex((p/'eat_board1.hex').read_text().strip())
    require(r['eat_cose_hex']==eat.hex(),'proof_bundle.json EAT differs from eat_board1.hex')
    claims=cose(eat,leaf.public_key())
    require(claims[10]==bytes.fromhex((p/'nonce_board1.hex').read_text().strip()),'EAT nonce differs from the retained challenge nonce_board1.hex')
    return 'Three reconstructed leaves verify under their packaged ST roots; board1 leaf rebuilt from PACK2 with ST\'s stm32_cert.c template; U385 token signature and nonce against the retained challenge pass. Application self-measurement is not independent measurement'


def apple(root, custody=False):
    tool='verify_custody.py' if custody else 'replay_matrix.py'
    args=[sys.executable,'-E',str(root/'tools/data/apple'/tool)]
    args+= [str(root/'data/macos/custody'),'--at-time','1789581600'] if custody else ['--at-time','1789567200']
    r=subprocess.run(args,capture_output=True,text=True,timeout=60)
    require(r.returncode==0,'Apple replay failed: '+r.stderr[-1500:])
    code='CDHash taken from the coordinator record' if custody else 'CDHash from retained CodeDirectory blobs'
    return f'Archived Apple-rooted signatures replay at explicit capture-time validity; {code}, executables not published so code pages are not re-checked; same-team scope and historical challenges, not live admission'


def replay_command(root, args):
    r=subprocess.run([sys.executable,'-E']+[str(x) for x in args],cwd=root,capture_output=True,text=True,timeout=60)
    require(r.returncode==0,'Replay failed: '+r.stderr[-1000:]+r.stdout[-1000:])


def pixel(root):
    replay_command(root,[root/'pixel/supervisor/tools/verify_capture.py',root/'data/pixel/measured-supervisor'])
    return 'Archived transcript/signatures and node/image links pass under packaged Google roots; no fresh externally chosen challenge or independently pinned approved image is supplied'


def dstack(root):
    replay_command(root,[root/'tools/data/dstack.py'])
    return 'Historical KMS/app/member signatures and exact Base-Sepolia request/session context pass under the recorded KMS policy; not independent DCAP or the fresh L1 run'


def finality_receipt(root):
    p=root/'data/silabs/identity'
    replay_command(root,[root/'silabs/light-client/host/verify_receipt.py',root/'data/silabs/finality/follow/receipt.json','--chain',*[p/n for n in ['se.pem','batch.pem','factory-prod.pem','device-root-prod.pem']],'--expected-arot','6a0fcb9bd20ece8888186ad00f34fee56ad0308c416d829b8c4f9a589c03940f','--allow-debug'])
    return 'Hardware token commits the archived finality receipt under the selected historical ARoT; development/debug lifecycle explicitly accepted; no current freshness or complete consensus replay'


def verify(root):
    results=[]
    checks=[('inventory',lambda: f'{inventory(root)} original/derived data files match the indexed bytes'),('nxp.signer-recovery',lambda:nxp(root)),('silabs.identity',lambda:silabs(root)),('stm32h573.signatures',lambda:st_h573(root)),('stm32u3.signatures',lambda:st_u3(root)),('macos.cdhash',lambda:apple(root)),('macos.custody',lambda:apple(root,True)),('pixel.capture-bindings',lambda:pixel(root)),('dstack.identity-chain',lambda:dstack(root)),('silabs.finality-receipt',lambda:finality_receipt(root))]
    for name,fn in checks:
        try: results.append(dict(check=name,status='PASS',detail=fn()))
        except Exception as e:results.append(dict(check=name,status='FAIL',detail=type(e).__name__+': '+str(e)))
    for name in ['pixel.full-policy','dstack.historical-network','silabs.finality-full-replay']:
        results.append(dict(check=name,status='PENDING',detail='Captured inputs are indexed; complete policy/experiment replay is not wired into this data checker'))
    return dict(schema=1,result='FAIL' if any(x['status']=='FAIL' for x in results) else 'PARTIAL',checks=results,scope='Historical collected data; incomplete paper coverage, not fresh-demo acceptance. Certificate links alone are not a full current PKI validity/revocation check.')


if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__);p.add_argument('--json',type=Path);a=p.parse_args();r=verify(ROOT)
    for c in r['checks']:print(f"[{c['status']}] {c['check']}: {c['detail']}")
    print('RESULT:',r['result'])
    if a.json:a.json.parent.mkdir(parents=True,exist_ok=True);a.json.write_text(json.dumps(r,indent=2)+'\n')
    raise SystemExit(1 if r['result']=='FAIL' else 2)
