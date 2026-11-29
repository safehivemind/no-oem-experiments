#!/usr/bin/env python3
"""Bootstrap the prototype, catch up, follow new finality, request a hardware IAT.

Firmware verifies the host's data; the receipt attests accepted historical state.
It does not establish that the host has delivered the newest possible state.
"""
import argparse,hashlib,json,secrets,time
from pathlib import Path
from benchmark import Board,upload
from fetch import get,beacon_root
from pack import update

def main(a):
    records=json.loads((a.output/'updates.json').read_text()) if a.resume else []
    b=Board(a.port,reset=not a.resume)
    def apply(name,data,command=45,allow_future=False):
        upload(b,data);b.send(command);typ,p=b.receive(timeout=600);assert typ==46,(typ,p)
        r=json.loads(p);r.update(name=name,input_sha256=hashlib.sha256(data).hexdigest());records.append(r)
        (a.output/'updates.json').write_text(json.dumps(records,indent=2)+'\n');print(json.dumps(r),flush=True)
        assert r['code']==0 or (allow_future and r['code']==3),r;return r
    a.output.mkdir(parents=True,exist_ok=True)
    try:
        if a.resume:
            accepted=next(r for r in reversed(records) if r['code']==0)
        else:
            apply('bootstrap',(a.data/'bootstrap.bin').read_bytes(),44)
            for i in range(2):apply(f'committee-{i}',(a.data/f'update-{i}.bin').read_bytes())
            accepted=apply('captured-finality',(a.data/'finality.bin').read_bytes())
        for i in range(a.count):
            deadline=time.monotonic()+a.wait
            while True:
                raw=get(a.endpoint,'/eth/v1/beacon/light_client/finality_update');d=raw['data']
                if int(d['finalized_header']['beacon']['slot'])>accepted['slot']:break
                if time.monotonic()>deadline:raise TimeoutError('No newer finalized header before deadline')
                time.sleep(15)
            (a.output/f'live-{i}.json').write_text(json.dumps(raw,indent=2)+'\n')
            data=update(d);(a.output/f'live-{i}.bin').write_bytes(data)
            # Retain immutable inputs across resume/retry runs as well.
            identity=hashlib.sha256(data).hexdigest()
            (a.output/(identity+'.bin')).write_bytes(data)
            (a.output/(identity+'.json')).write_text(json.dumps(raw,indent=2)+'\n')
            # Build-pinned time is conservative: compilation/flashing/reset can
            # leave the MCU clock behind wall time. Hold this SAME update until
            # its signature slot is no longer future; never set time from RPC.
            deadline=time.monotonic()+a.wait
            while True:
                accepted=apply(f'live-finality-{i}',data,allow_future=True)
                if accepted['code']==0:break
                if time.monotonic()>deadline:raise TimeoutError('Firmware time/fork gate did not accept held update')
                time.sleep(15)
            assert accepted['root']==beacon_root(d['finalized_header']['beacon']).hex()
            assert accepted['state_root']==d['finalized_header']['execution']['state_root'][2:]
        challenge=secrets.token_bytes(32);b.send(47,challenge)
        typ,receipt=b.receive();assert typ==48,(typ,receipt)
        typ,token=b.receive();assert typ==7,(typ,token)
        record={'receipt_hex':receipt.hex(),'token_hex':token.hex(),'challenge_hex':challenge.hex(),'accepted':accepted,'checkpoint':json.loads((a.data/'consensus-config.json').read_text())['checkpoint']}
        (a.output/'receipt.json').write_text(json.dumps(record,indent=2)+'\n');print('Hardware receipt captured',flush=True)
    finally:b.close()
if __name__=='__main__':
    p=argparse.ArgumentParser();p.add_argument('--port',default='/dev/serial/by-id/usb-Silicon_Labs_J-Link_OB_000440360992-if00');p.add_argument('--data',type=Path,required=True);p.add_argument('--output',type=Path,required=True);p.add_argument('--count',type=int,default=1);p.add_argument('--wait',type=int,default=900);p.add_argument('--resume',action='store_true',help='continue existing board RAM state without reset');p.add_argument('--endpoint',default='https://ethereum-sepolia-beacon-api.publicnode.com');main(p.parse_args())
