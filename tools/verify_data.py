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


def nxp_key_export(root):
    p=root/'data/nxp/key-export';exports=[]
    for board,log in [('evk','evk-pubexp.log'),('frdm-rt1186','frdm-pubexp.log')]:
        text=(p/log).read_bytes().decode('latin-1').replace('\r','')
        reports=[bytes.fromhex(h) for h in re.findall(r'ATTEST_BEGIN k=\d status=0\n([0-9a-f]+)\n',text)]
        require(len(reports)==2 and recover(reports)[1].to_pem()==(root/'data/nxp'/board/'recovered-public-key.pem').read_bytes(),'key-export log signer differs from recovered key: '+board)
        probes={int(i,16):(s,n,k) for i,s,n,k in re.findall(r'PUBKEY_BEGIN id=\s*([0-9a-f]+) status=(\d) outSize=(\d+)\n([0-9a-f]*)\n',text)}
        require(len(probes)==26 and all((s,n,k)==('1','0','') for i,(s,n,k) in probes.items() if i!=0x70000000) and probes[0x70000000][:2]==('0','64'),'unexpected key-export probe results: '+board)
        exports.append(probes[0x70000000][2])
    require(len(set(exports))==1,'0x70000000 export differs between boards')
    return 'Recorded UART logs: on both RT1180 boards 25 of 26 probed key IDs refuse export; 0x70000000 exports one 64-byte P-256 key identical on both boards; same-boot reports recover each board\'s known, different P-384 signer. Does not show that no key ID holds the report signer'


def _excerpt(root,rel):
    return {e['line']:e for e in json.loads((root/rel).read_text())['entries']}


def pixel_helios_gate(root):
    import ast
    e=_excerpt(root,'data/pixel/helios-gate-v4-run/transcript-excerpt.json');t=lambda n:e[n]['text'].strip()
    run=json.loads((root/'data/run/live-v4-20260924.json').read_text())
    claim=run['claims']['pixel']['chain_evidence']['transaction_hash']
    boot=[a['chain_evidence']['transaction_hash'] for a in run['scope_actions'] if a['participant']=='pixel' and a['action']=='bootstrap']
    receipts={x['params'][0].lower():int(x['response']['result']['blockNumber'],16) for x in json.loads((root/'data/run/live-v4-chain-archive-20260924.json').read_text())['entries'] if x['method']=='eth_getTransactionReceipt'}
    props=t(11958).split('\n')
    require(props[1:4]==['1','yellow',json.loads((root/'data/run/pixel-measured-pins-v4.json').read_text())['pins']['boot_hash'][2:]],'phone was not the locked run image')
    require(claim in e[12090]['text'] and ast.literal_eval(t(12093))['block']==receipts[claim.lower()],'Claim differs from run')
    require(t(12100).endswith('RuntimeError: SecurityException: peer membership proof failed'),'no refusal')
    require(ast.literal_eval(t(12424))['finalized']<receipts[claim.lower()]<=ast.literal_eval(t(12501).split('\n')[1])['beacon_finalized_execution_block'],'finality order differs')
    require(len(boot)==1 and json.loads(t(12604))['transaction_hash']==boot[0][2:] and ast.literal_eval(t(12618))['block']==receipts[boot[0].lower()],'Bootstrap differs from run')
    require([e[n]['timestamp'] for n in sorted(e)]==sorted(e[n]['timestamp'] for n in e),'excerpt out of order')
    return 'Transcript excerpt, not a signed capture: the locked phone on the run image refused Bootstrap ("peer membership proof failed") while RPC finality was below the run Claim block, and the Bootstrap in the run archive followed once the Beacon finality update covered it; the phone\'s own finalized view and any Helios output are not recorded'


def pixel_pvm(root):
    log=(root/'data/pixel/pvm-pixel9pro/run.log').read_text()
    e=_excerpt(root,'data/pixel/pvm-pixel9pro/transcript-excerpt.json')
    require(e[272]['result'].split('\n')[:2]==['Pixel 9 Pro','caiman'] and 'flash.locked = 1' in e[272]['result'] and 'protected_vm.supported = 1' in e[272]['result'],'device props differ')
    require('vm run-app -p --debug full' in e[431]['command'] and 'EDGETEE_PVM: requestAttestation status=-10003' in log and '[INFO] pVM firmware' in log and 'DICE derivation for payload' in log,'pVM log differs')
    return 'Recorded console of a debuggable protected VM on the locked Pixel 9 Pro: payload DICE-derived, requestAttestation returns -10003; device identity from a transcript excerpt'


def silabs_zktls_bench(root):
    rows=[json.loads(l) for e in _excerpt(root,'data/silabs/zktls-bench/transcript-excerpt.json').values() if 'result' in e for l in e['result'].split('\n') if l.startswith('{"size"')]
    hs=[r['t_handshake'] for r in rows if 't_handshake' in r];att=[r['t_attest'] for r in rows if 't_upload' in r]
    require(hs and att,'no bench rows')
    return f'Transcript excerpt of host-timed bench rows: t_handshake (chip NET_OPEN, host TCP connect, to the chip\'s first TLS byte; not a full TLS handshake) {min(hs):.3f}-{max(hs):.3f} s; t_attest (response end to token) {min(att):.3f}-{max(att):.3f} s'


def silabs_custody_test(root):
    p=root/'data/silabs/custody-test-2026-12-10/logs';se=cert(root/'data/silabs/identity/se.pem').public_key()
    arot={}
    for n in ['04-writer-IW','07-reader-IVR']:
        c=cose(bytes.fromhex((p/(n+'.iat.hex')).read_text()),se)
        require(c[-75002]==0x4001,'lifecycle '+hex(c[-75002]));arot[n]=next(x[2] for x in c[-75006] if x.get(1)=='ARoT').hex()
    require(arot['04-writer-IW']!=arot['07-reader-IVR'],'writer and reader ARoT equal')
    kv=lambda n:re.findall(r'^(id=0x\w+ get_attributes=.*|hmac=\w+|export_sha256=\w+)$',(p/n).read_text(),re.M)
    nvm=lambda n:re.findall(r'^nvm3 .*$',(p/n).read_text(),re.M)
    w,r=kv('05-writer-R-after-reset.log'),kv('07-reader-IVR.log')
    require(len(w)==6 and w==r,'writer and reader read paths differ')
    seeds=re.findall(r'^seed_sha256=(\w+)$',(p/'04-writer-IW.log').read_text(),re.M)
    require(seeds==[x.split('=')[1] for x in w if x.startswith('export_sha256')],'exported seed hash differs from imported')
    require(all(' lifetime=0x00000101 ' in x and ' usage=0x00000401 ' in x for x in w if 'get_attributes' in x),'not persistent wrapped exportable')
    require(nvm('02-erasedevice.log')[-1].split()[3]=='all_ff=True','erase did not clear NVM3')
    after=[nvm(n)[-1].split()[2] for n in ['04-writer-IW.log','05-writer-R-after-reset.log','06-flash-reader-no-erase.log','07-reader-IVR.log']]
    require(len(set(after))==1,'NVM3 changed across the reader flash')
    require('psa_import_key' not in (p/'10-nm-symbols.log').read_text().split('== reader')[1],'reader links psa_import_key')
    return f'Two SE-signed IATs (lifecycle 0x4001) with writer ARoT {arot["04-writer-IW"][:8]}… and reader ARoT {arot["07-reader-IVR"][:8]}…; reader log shows the same attributes (lifetime 0x101, usage 0x401), HMACs and exported-seed hashes for 0x7120/0x7121 as the writer, export hashes equal the import hashes, NVM3 hash unchanged across the no-erase flash, erase leaves NVM3 all 0xFF; console logs are host-recorded, not device-signed; power removal and a debug-locked board not tested'


def verify(root):
    results=[]
    checks=[('inventory',lambda: f'{inventory(root)} original/derived data files match the indexed bytes'),('nxp.signer-recovery',lambda:nxp(root)),('silabs.identity',lambda:silabs(root)),('stm32h573.signatures',lambda:st_h573(root)),('stm32u3.signatures',lambda:st_u3(root)),('macos.cdhash',lambda:apple(root)),('macos.custody',lambda:apple(root,True)),('pixel.capture-bindings',lambda:pixel(root)),('dstack.identity-chain',lambda:dstack(root)),('silabs.finality-receipt',lambda:finality_receipt(root)),('nxp.key-export-logs',lambda:nxp_key_export(root)),('pixel.helios-gate-log',lambda:pixel_helios_gate(root)),('pixel.pvm-log',lambda:pixel_pvm(root)),('silabs.zktls-bench-log',lambda:silabs_zktls_bench(root)),('silabs.custody-test',lambda:silabs_custody_test(root))]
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
