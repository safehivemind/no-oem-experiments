#!/usr/bin/env python3
"""Actual C verifier against captured live Sepolia data and adversarial variants."""
import argparse,ctypes,json
from pathlib import Path

def main(a):
    lib=ctypes.CDLL(str(a.library));lib.lc_error.restype=ctypes.c_char_p
    for f in [lib.lc_bootstrap,lib.lc_update]:
        f.argtypes=[ctypes.c_void_p,ctypes.c_void_p,ctypes.c_void_p,ctypes.c_size_t,ctypes.c_uint64]
    cfg=json.loads((a.data/'consensus-config.json').read_text());config=bytes.fromhex(cfg['checkpoint']+cfg['genesis_root']);now=cfg['build_slot']
    # Oversized, aligned storage avoids mirroring the C ABI's trailing padding.
    store=ctypes.create_string_buffer(120000)
    boot=(a.data/'bootstrap.bin').read_bytes();updates=[(a.data/f'update-{i}.bin').read_bytes() for i in range(2)];last=(a.data/'finality.bin').read_bytes()
    records=[]
    def call(label,data,ok,bootstrap=False,clock=now):
        before=bytes(store);code=(lib.lc_bootstrap if bootstrap else lib.lc_update)(store,config,data,len(data),clock)
        assert (code==0)==ok,(label,code,lib.lc_error(code))
        if not ok:assert bytes(store)==before,('state mutated on rejection',label)
        records.append({'name':label,'code':code,'reason':lib.lc_error(code).decode()})
    def changed(b,i):v=bytearray(b);v[i]^=1;return bytes(v)
    call('before-bootstrap',last,False)
    call('wrong-checkpoint',changed(boot,16),False,True)
    call('bad-committee-proof',changed(boot,len(boot)-1),False,True)
    call('substituted-committee-key',changed(boot,112),False,True)
    call('future-bootstrap',boot,False,True,clock=0)
    call('bootstrap',boot,True,True)
    call('duplicate-bootstrap',boot,False,True)
    call('skip-committee',last,False)
    for i,u in enumerate(updates):
        for label,index in [('signature',535),('finality-branch',250),('next-committee',650),('next-branch',617+24624),('execution-root',len(u)-520),('state-root',len(u)-360),('block-number',len(u)-168)]:
            call(f'update-{i}-bad-{label}',changed(u,index),False)
        call(f'update-{i}-truncated',u[:-1],False)
        call(f'update-{i}-trailing',u+b'\0',False)
        v=bytearray(u);v[456:520]=bytes(64);call(f'update-{i}-no-quorum',bytes(v),False)
        call(f'update-{i}-future',u,False,clock=1)
        call(f'update-{i}',u,True)
        call(f'update-{i}-replay',u,False)
    call('finality-bad-signature',changed(last,539),False)
    call('finality-bad-execution',changed(last,len(last)-1),False)
    call('finality',last,True)
    call('finality-replay',last,False)
    call('rollback',updates[0],False)
    # Every prefix and extra byte is rejected before verification/state changes.
    before=bytes(store)
    for n in range(len(last)):
        assert lib.lc_update(store,config,last[:n],n,now)!=0
    assert bytes(store)==before
    records.append({'name':'all-truncated-finality-prefixes','count':len(last)})
    if a.output:a.output.write_text(json.dumps(records,indent=2)+'\n')
    print(f'{len(records)} checks passed; real committee rotation and finality verified')
if __name__=='__main__':
    p=argparse.ArgumentParser();p.add_argument('--library',type=Path,required=True);p.add_argument('--data',type=Path,required=True);p.add_argument('--output',type=Path);main(p.parse_args())
