#!/usr/bin/env python3
"""Run real Sepolia aggregate BLS cases on the attached MCU; save measurements."""
import argparse,json,sys,time,hashlib
from pathlib import Path
ROOT=Path(__file__).resolve().parents[1]
sys.path.insert(0,str(ROOT.parent/'rpc-client/host'))
from client import Board

def upload(b,data):
    for off in range(0,len(data),1024):
        b.send(40,off.to_bytes(4,'big')+data[off:off+1024])
        t,p=b.receive()
        if t!=41:raise RuntimeError((t,p))

def main(a):
    original=a.vector.read_bytes();assert len(original)==24768
    records=[]
    with a.output.open('w') as output:
        b=Board(a.port)
        try:
            cases=[('real-sepolia',original,True)]
            for name,index in [('changed-message',24736),('changed-signature',24655),('changed-participants',24576),('invalid-pubkey',0)]:
                v=bytearray(original);v[index]^=1;cases.append((name,bytes(v),False))
            v=bytearray(original);v[24576:24640]=bytes(64);cases.append(('no-participants',bytes(v),False))
            v=bytearray(original);v[24640:24736]=b'\xc0'+bytes(95);cases.append(('infinity-signature',bytes(v),False))
            v=bytearray(original);v[:48]=b'\xc0'+bytes(47);cases.append(('infinity-pubkey',bytes(v),False))
            # x=4 decompresses to an on-curve point outside the prime-order G1 subgroup.
            v=bytearray(original);v[:48]=b'\x80'+bytes(46)+b'\x04';cases.append(('non-subgroup-pubkey',bytes(v),False))
            for name,vector,expected in cases:
                upload(b,vector);t0=time.monotonic();b.send(42);typ,p=b.receive(timeout=600)
                assert typ==43,(typ,p)
                result=json.loads(p);result.update(name=name,wall_seconds=round(time.monotonic()-t0,3),input_sha256=hashlib.sha256(vector).hexdigest())
                records.append(result);output.seek(0);json.dump(records,output,indent=2);output.truncate();output.flush()
                print(json.dumps(result),flush=True)
                assert bool(result['valid'])==expected and result['stack_guard'],result
        finally:b.close()

if __name__=='__main__':
    p=argparse.ArgumentParser();p.add_argument('--port',default='/dev/ttyACM0');p.add_argument('--vector',type=Path,required=True);p.add_argument('--output',type=Path,required=True);main(p.parse_args())
