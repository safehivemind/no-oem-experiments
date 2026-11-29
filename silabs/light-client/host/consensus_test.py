#!/usr/bin/env python3
"""Hardware checkpoint/committee-rotation/finality tests using captured live data."""
import argparse,hashlib,json,time
from pathlib import Path
from benchmark import Board,upload

def main(a):
    records=[];b=Board(a.port);previous=None
    def test(name,data,ok,command=45):
        nonlocal previous
        upload(b,data);t0=time.monotonic();b.send(command);typ,p=b.receive(timeout=600);assert typ==46,(typ,p)
        r=json.loads(p);r.update(name=name,input_sha256=hashlib.sha256(data).hexdigest(),wall_seconds=round(time.monotonic()-t0,3))
        records.append(r);a.output.write_text(json.dumps(records,indent=2)+'\n');print(json.dumps(r),flush=True)
        assert (r['code']==0)==ok and r['stack_guard'],r
        state={k:r[k] for k in ['slot','block','root','state_root','next_known']}
        if not ok and previous:assert state==previous,('rejection changed state',r)
        previous=state
    def mutate(data,i):v=bytearray(data);v[i]^=1;return bytes(v)
    try:
        boot=(a.data/'bootstrap.bin').read_bytes();last=(a.data/'finality.bin').read_bytes()
        test('before-bootstrap',last,False)
        test('wrong-checkpoint',mutate(boot,16),False,44)
        test('bad-bootstrap-committee-proof',mutate(boot,len(boot)-1),False,44)
        test('bootstrap',boot,True,44)
        test('skip-committee',last,False)
        for i in range(2):
            u=(a.data/f'update-{i}.bin').read_bytes()
            test(f'update-{i}-bad-signature',mutate(u,540),False)
            test(f'update-{i}-bad-next-committee',mutate(u,650),False)
            test(f'update-{i}',u,True)
            test(f'update-{i}-replay',u,False)
        for name,index in [('bad-finality-proof',250),('bad-state-root',len(last)-360),('bad-block-number',len(last)-168),('bad-execution-proof',len(last)-1),('bad-signature',540)]:
            test(name,mutate(last,index),False)
        v=bytearray(last);v[456:520]=bytes(64);test('insufficient-quorum',bytes(v),False)
        test('truncated',last[:-1],False);test('extra-byte',last+b'\0',False)
        test('finality',last,True);test('finality-replay',last,False)
        test('rollback',(a.data/'update-0.bin').read_bytes(),False)
        print(f'{len(records)} hardware consensus cases passed',flush=True)
    finally:b.close()
if __name__=='__main__':
    p=argparse.ArgumentParser();p.add_argument('--port',default='/dev/ttyACM0');p.add_argument('--data',type=Path,required=True);p.add_argument('--output',type=Path,required=True);main(p.parse_args())
