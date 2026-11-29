#!/usr/bin/env python3
"""Encode beacon API data into bounded firmware messages; never a trust authority.

The firmware independently hashes headers/committees and verifies every supplied
branch. Execution field branches are derived here solely to reduce wire size.
"""
import argparse,json,time
from pathlib import Path
from fetch import get,h,hx,u64,merkle,beacon_bytes,beacon_root,committee_bytes

def proof(leaves,index):
    v=list(leaves);v += [bytes(32)]*((1<<(len(v)-1).bit_length())-len(v));out=[]
    while len(v)>1:
        out.append(v[index^1]);index//=2;v=[h(v[i]+v[i+1]) for i in range(0,len(v),2)]
    return b''.join(out)
def execution(header):
    e=header['execution']
    def chunks(data):return [data[i:i+32].ljust(32,b'\0') for i in range(0,len(data),32)]
    leaves=[hx(e['parent_hash']),hx(e['fee_recipient']).ljust(32,b'\0'),hx(e['state_root']),hx(e['receipts_root']),merkle(chunks(hx(e['logs_bloom']))),hx(e['prev_randao'])]
    leaves += [u64(e[k])+bytes(24) for k in ['block_number','gas_limit','gas_used','timestamp']]
    extra=hx(e['extra_data']);assert len(extra)<=32
    leaves += [h(extra.ljust(32,b'\0')+len(extra).to_bytes(32,'little')),int(e['base_fee_per_gas']).to_bytes(32,'little'),hx(e['block_hash']),hx(e['transactions_root']),hx(e['withdrawals_root'])]
    leaves += [u64(e[k])+bytes(24) for k in ['blob_gas_used','excess_blob_gas']]
    assert len(leaves)==17 and len(header['execution_branch'])==4
    return merkle(leaves)+b''.join(map(hx,header['execution_branch']))+leaves[2]+proof(leaves,2)+u64(e['block_number'])+proof(leaves,6)
def bootstrap(d):
    assert len(d['current_sync_committee_branch'])==6
    return beacon_bytes(d['header']['beacon'])+committee_bytes(d['current_sync_committee'])+b''.join(map(hx,d['current_sync_committee_branch']))
def update(d):
    assert len(d['finality_branch'])==7
    nextc=d.get('next_sync_committee')
    b=beacon_bytes(d['attested_header']['beacon'])+beacon_bytes(d['finalized_header']['beacon'])+b''.join(map(hx,d['finality_branch']))+u64(d['signature_slot'])+hx(d['sync_aggregate']['sync_committee_bits'])+hx(d['sync_aggregate']['sync_committee_signature'])+bytes([bool(nextc)])
    if nextc:
        assert len(d['next_sync_committee_branch'])==6
        b+=committee_bytes(nextc)+b''.join(map(hx,d['next_sync_committee_branch']))
    return b+execution(d['finalized_header'])
def main(a):
    p=a.directory;p.mkdir(parents=True,exist_ok=True)
    previous=json.loads((p/'consensus-config.json').read_text()) if (p/'consensus-config.json').exists() else {}
    if a.fetch:
        finality=get(a.endpoint,'/eth/v1/beacon/light_client/finality_update');period=int(finality['data']['signature_slot'])//8192
        updates=get(a.endpoint,f'/eth/v1/beacon/light_client/updates?start_period={period-1}&count=2')
        assert len(updates)==2
        root=beacon_root(updates[0]['data']['finalized_header']['beacon'])
        boot=get(a.endpoint,'/eth/v1/beacon/light_client/bootstrap/0x'+root.hex())
        for name,obj in [('consensus-bootstrap',boot),('sequence',updates),('consensus-finality',finality)]:
            (p/(name+'.json')).write_text(json.dumps(obj,indent=2)+'\n')
    boot=json.loads((p/'consensus-bootstrap.json').read_text())['data']
    updates=json.loads((p/'sequence.json').read_text());finality=json.loads((p/'consensus-finality.json').read_text())['data']
    (p/'bootstrap.bin').write_bytes(bootstrap(boot))
    for i,u in enumerate(updates):(p/f'update-{i}.bin').write_bytes(update(u['data']))
    (p/'finality.bin').write_bytes(update(finality))
    root=beacon_root(boot['header']['beacon']);genesis=bytes.fromhex('d8ea171f3c94aea21ebc42a1ed61052acf3f9209c00e4efbaaddac09ed9b8078')
    unix=int(time.time());slot=(unix-1655733600)//12
    source=a.endpoint if a.fetch else previous.get('checkpoint_source','unspecified local capture')
    metadata={'chain_id':11155111,'genesis_root':genesis.hex(),'checkpoint':root.hex(),'build_unix':unix,'build_slot':slot,'checkpoint_source':source,'checkpoint_trust':'operator-selected HTTPS source; pinned at build, not independently consensus-verified','scope':'Sepolia Fulu finalized-only prototype; RAM state, no durable anti-rollback'}
    (p/'consensus-config.json').write_text(json.dumps(metadata,indent=2)+'\n')
    def carr(b):return '{'+','.join('0x%02x'%x for x in b)+'}'
    header='#ifndef LC_NETWORK_H\n#define LC_NETWORK_H\n#include "consensus.h"\n'
    header+='static const lc_config network={'+carr(root)+','+carr(genesis)+'};\n'
    header+=f'#define LC_BUILD_SLOT {slot}ULL\n#endif\n'
    # Build-local configuration: no automatic network checkpoint refresh at boot.
    (p/'network.h').write_text(header)
    print(json.dumps(metadata,indent=2))
if __name__=='__main__':
    p=argparse.ArgumentParser();p.add_argument('--directory',type=Path,required=True);p.add_argument('--fetch',action='store_true');p.add_argument('--endpoint',default='https://ethereum-sepolia-beacon-api.publicnode.com');main(p.parse_args())
