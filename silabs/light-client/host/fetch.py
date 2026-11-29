#!/usr/bin/env python3
"""Fetch PUBLIC Sepolia data. The bootstrap root is an explicit trust anchor.

This fetcher is not a verifier. Firmware must authenticate every input. A freshly
downloaded checkpoint is trusted for this experiment and is pinned in its build.
"""
import argparse, hashlib, json, struct
from pathlib import Path
import requests

def h(b): return hashlib.sha256(b).digest()
def hx(s): return bytes.fromhex(s.removeprefix('0x'))
def u64(n): return int(n).to_bytes(8,'little')
def merkle(leaves):
    v=list(leaves);v += [bytes(32)]*((1<<(len(v)-1).bit_length())-len(v))
    while len(v)>1:v=[h(v[i]+v[i+1]) for i in range(0,len(v),2)]
    return v[0]
def beacon_bytes(b):return u64(b['slot'])+u64(b['proposer_index'])+hx(b['parent_root'])+hx(b['state_root'])+hx(b['body_root'])
def beacon_root(b):return merkle([u64(b['slot'])+bytes(24),u64(b['proposer_index'])+bytes(24),hx(b['parent_root']),hx(b['state_root']),hx(b['body_root'])])
def committee_bytes(c):return b''.join(hx(k) for k in c['pubkeys'])+hx(c['aggregate_pubkey'])
def signing_root(b,version,genesis):
    forkroot=h(version+bytes(28)+genesis)
    domain=bytes.fromhex('07000000')+forkroot[:28]
    return h(beacon_root(b)+domain)
def get(base,path):
    r=requests.get(base+path,timeout=45);r.raise_for_status();return r.json()
def fetch(out,base):
    out.mkdir(parents=True,exist_ok=True)
    finality=get(base,'/eth/v1/beacon/light_client/finality_update')
    d=finality['data'];root=beacon_root(d['finalized_header']['beacon'])
    bootstrap=get(base,'/eth/v1/beacon/light_client/bootstrap/0x'+root.hex())
    genesis=get(base,'/eth/v1/beacon/genesis')
    forks=get(base,'/eth/v1/config/fork_schedule')
    spec=get(base,'/eth/v1/config/spec')
    sig_epoch=(int(d['signature_slot'])-1)//32
    fork=max((f for f in forks['data'] if int(f['epoch'])<=sig_epoch),key=lambda f:int(f['epoch']))
    assert int(d['signature_slot'])//8192==int(bootstrap['data']['header']['beacon']['slot'])//8192,'retry outside committee boundary'
    message=signing_root(d['attested_header']['beacon'],hx(fork['current_version']),hx(genesis['data']['genesis_validators_root']))
    packet=committee_bytes(bootstrap['data']['current_sync_committee'])[:24576]+hx(d['sync_aggregate']['sync_committee_bits'])+hx(d['sync_aggregate']['sync_committee_signature'])+message
    assert len(packet)==24768
    (out/'bls.bin').write_bytes(packet)
    for name,obj in [('finality',finality),('bootstrap',bootstrap),('genesis',genesis),('forks',forks),('spec',spec)]:
        (out/(name+'.json')).write_text(json.dumps(obj,indent=2)+'\n')
    metadata={'endpoint':base,'trusted_checkpoint':'0x'+root.hex(),'signature_slot':d['signature_slot'],'fork':fork,'participants':sum(x.bit_count() for x in packet[24576:24640]),'bls_sha256':h(packet).hex()}
    (out/'manifest.json').write_text(json.dumps(metadata,indent=2)+'\n');print(json.dumps(metadata,indent=2))
if __name__=='__main__':
    p=argparse.ArgumentParser();p.add_argument('--out',type=Path,required=True);p.add_argument('--endpoint',default='https://ethereum-sepolia-beacon-api.publicnode.com');a=p.parse_args();fetch(a.out,a.endpoint)
