#!/usr/bin/env python3
import argparse,copy,json,sys
from pathlib import Path
sys.path.insert(0,str(Path(__file__).resolve().parents[1]/'host'))
from verify_receipt import verify
def main(a):
    r=json.loads(a.record.read_text());assert verify(r,a.chain,a.expected_arot,True)['verified'];results=[]
    def reject(name,record=r,arot=a.expected_arot,debug=True,chain=a.chain):
        try:verify(record,chain,arot,debug)
        except Exception as e:results.append({'name':name,'rejected':True,'reason':type(e).__name__});return
        raise AssertionError(name+' accepted')
    reject('wrong-image',arot='00'*32);reject('debug-policy',debug=False);reject('wrong-chain-order',chain=list(reversed(a.chain)))
    for field in ['challenge_hex','checkpoint']:
        v=copy.deepcopy(r);v[field]='00'*32;reject(field,record=v)
    v=copy.deepcopy(r);data=bytearray.fromhex(v['receipt_hex']);data[104]^=1;v['receipt_hex']=data.hex();v['accepted']['state_root']=data[104:136].hex();reject('altered-root-and-consistent-receipt',record=v)
    v=copy.deepcopy(r);t=bytearray.fromhex(v['token_hex']);t[-1]^=1;v['token_hex']=t.hex();reject('altered-IAT-signature',record=v)
    v=copy.deepcopy(r);v['accepted']['block']+=1;reject('altered-block',record=v)
    a.output.write_text(json.dumps(results,indent=2)+'\n');print(len(results),'receipt negative controls passed')
if __name__=='__main__':
    p=argparse.ArgumentParser();p.add_argument('record',type=Path);p.add_argument('--chain',type=Path,nargs=4,required=True);p.add_argument('--expected-arot',required=True);p.add_argument('--output',type=Path,required=True);main(p.parse_args())
