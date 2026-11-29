import sys,json,base64,subprocess,time
from pathlib import Path
sys.path.insert(0,'demo-integration');sys.path.insert(0,'ios-app-attest')
from control import *
from mac_ipc import operation,BASE
from verifier.core import decode
w,a=client();cfg=json.loads((EVIDENCE/'mac-category.json').read_text());cat=cfg['category'];adapter=load_contract(w,cfg['adapter'],EVIDENCE/'MacAppAttestV1.artifact.json')
for run in ['run-b','run-modified']:
 local=EVIDENCE/run;local.mkdir(exist_ok=True)
 for name in ['attestation.cbor','enrollment.context','ready.json']:
  data=subprocess.check_output(['ssh','mini',f'cat {BASE}/{run}/{name}']);(local/name).write_bytes(data)
 obj=decode((local/'attestation.cbor').read_bytes());fn=adapter.functions.enroll(obj['attStmt']['x5c'][0],obj['authData'],(local/'enrollment.context').read_bytes());kid=base64.b64decode(json.loads((local/'ready.json').read_text())['keyId'])
 if run=='run-b':
  if not adapter.functions.keys(kid).call()[-1]:send(w,a,fn,'mac-b-enroll')
 else:
  try:fn.call({'from':a.address})
  except Exception as e:
   assert 'CDHash' in str(e),str(e)
   (EVIDENCE/'mac-modified-rejected.json').write_text(json.dumps({'rejected':True,'error':str(e)},indent=2)+'\n')
  else:raise AssertionError('modified code admitted')
results=[]
for scope in [cat,'0x'+'00'*32]:
 tag='category' if scope==cat else 'overall'
 ar=operation({'action':'join','category':cat});execute(w,a,ar,'mac-a-refresh-'+tag)
 br=operation({'action':'join','category':cat},'run-b');btx=execute(w,a,br,'mac-b-join-'+tag)
 ex=operation({'action':'export','category':cat,'scope':scope,'recipientPublic':br['sessionPublic'],'recipientTransaction':btx})
 etx=execute(w,a,ex,'mac-a-export-'+tag)
 im=operation({'action':'import','category':cat,'scope':scope,'parcel':ex['parcel'],'senderTransaction':etx},'run-b')
 itx=execute(w,a,im,'mac-b-import-'+tag)
 assert (ex['request']['keyX'],ex['request']['keyY'])==(im['request']['keyX'],im['request']['keyY'])
 results.append({'scope':scope,'export':etx,'import':itx,'samePublicKey':True,'physicalDevices':1,'processes':2})
(EVIDENCE/'mac-transfer-results.json').write_text(json.dumps(results,indent=2)+'\n');print('Both group keys transferred between independent Mac processes, with on-chain possession receipts')
