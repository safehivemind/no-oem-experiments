import sys,json
sys.path.insert(0,'demo-integration');from control import *
from mac_ipc import operation
w,a=client();cat=json.loads((EVIDENCE/'mac-category.json').read_text())['category']
b=operation({'action':'join','category':cat},'run-b');execute(w,a,b,'restart-mac-b-renew')
c=operation({'action':'join','category':cat},'run-c');ctx=execute(w,a,c,'restart-mac-c-renew')
ex=operation({'action':'export','category':cat,'scope':cat,'recipientPublic':c['sessionPublic'],'recipientTransaction':ctx},'run-b');etx=execute(w,a,ex,'restart-mac-b-export-category')
im=operation({'action':'import','category':cat,'scope':cat,'parcel':ex['parcel'],'senderTransaction':etx},'run-c');itx=execute(w,a,im,'restart-mac-c-import-category')
assert ex['request']['keyX']==im['request']['keyX'] and ex['request']['keyY']==im['request']['keyY']
p=EVIDENCE/'restart-recovery.json';record=json.loads(p.read_text());record['categoryRecovery']={'donorRun':'run-b','recipientRun':'run-c','export':etx,'import':itx,'sameCategoryPublicKey':True};p.write_text(json.dumps(record,indent=2)+'\n');print('Restarted Mac recovered its category key from the surviving same-category process')
