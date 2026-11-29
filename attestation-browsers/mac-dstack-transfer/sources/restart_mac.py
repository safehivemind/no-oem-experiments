"""Kill one measured Mac holder, then recover through fresh dstack admission."""
import sys,json,subprocess,shlex,time,base64
from pathlib import Path
sys.path.insert(0,'demo-integration');sys.path.insert(0,'ios-app-attest')
from control import *
from dstack_ipc import operation as dop
from mac_ipc import operation as mop,BASE
from verifier.core import decode
w,a=client();mc=json.loads((EVIDENCE/'mac-category.json').read_text());dc=json.loads((EVIDENCE/'dstack-category.json').read_text());cat=mc['category'];dcat=dc['category'];zero='0x'+'00'*32
assert (EVIDENCE/'interop-live-flow.json').exists()
# Save an envelope addressed to the old A session before killing it.
old=mop({'action':'join','category':cat});oldtx=execute(w,a,old,'restart-old-mac-check')
dr=dop({'action':'join','category':dcat});execute(w,a,dr,'restart-dstack-check')
parcel=dop({'action':'export','category':dcat,'scope':zero,'recipientPublic':old['sessionPublic'],'recipientTransaction':oldtx});ptx=execute(w,a,parcel,'restart-old-session-envelope')
# Kill only the process whose command and saved PID match the isolated demo run.
remote="import pathlib,json,subprocess,os,signal; p=pathlib.Path("+repr(BASE+'/run-a/ready.json')+"); pid=json.loads(p.read_text())['pid']; cmd=subprocess.check_output(['ps','-p',str(pid),'-o','command='],text=True); assert 'PaperDemo.app/Contents/MacOS/' in cmd and "+repr(BASE+'/run-a')+" in cmd; os.kill(pid,signal.SIGKILL); print('Killed isolated demo process',pid)"
print(subprocess.check_output(['ssh','mini','python3 -c '+shlex.quote(remote)],text=True),flush=True)
subprocess.run(['ssh','mini',f'open -n {BASE}/build/honest/PaperDemo.app --args {BASE}/run-c {a.address}'],check=True)
remote="import pathlib,time; p=pathlib.Path("+repr(BASE+'/run-c/ready.json')+"); end=time.time()+100\nwhile not p.exists() and time.time()<end: time.sleep(.2)\nprint(p.read_text())"
ready=json.loads(subprocess.check_output(['ssh','mini','python3 -c '+shlex.quote(remote)],text=True,timeout=110));assert ready['sessionPublic']!=old['sessionPublic'];assert ready['keyId']!=old['keyId']
local=EVIDENCE/'run-c';local.mkdir(exist_ok=True)
for name in ['ready.json','attestation.cbor','enrollment.context']:(local/name).write_bytes(subprocess.check_output(['ssh','mini',f'cat {BASE}/run-c/{name}']))
negative=mop({'action':'import','category':cat,'scope':zero,'parcel':parcel['parcel'],'senderTransaction':ptx},'run-c');assert 'parcel recipient/scope' in negative.get('error',''),negative
(EVIDENCE/'restart-stale-envelope-rejected.json').write_text(json.dumps(negative,indent=2)+'\n')
obj=decode((local/'attestation.cbor').read_bytes());adapter=load_contract(w,mc['adapter'],EVIDENCE/'MacAppAttestV1.artifact.json');send(w,a,adapter.functions.enroll(obj['attStmt']['x5c'][0],obj['authData'],(local/'enrollment.context').read_bytes()),'restart-mac-enroll')
# New instance cannot get a release without its own fresh successful check-in.
fresh=mop({'action':'join','category':cat},'run-c');ftx=execute(w,a,fresh,'restart-fresh-mac-check')
dr=dop({'action':'join','category':dcat});execute(w,a,dr,'restart-dstack-renew')
ex=dop({'action':'export','category':dcat,'scope':zero,'recipientPublic':fresh['sessionPublic'],'recipientTransaction':ftx});etx=execute(w,a,ex,'restart-dstack-export-overall')
im=mop({'action':'import','category':cat,'scope':zero,'parcel':ex['parcel'],'senderTransaction':etx},'run-c');itx=execute(w,a,im,'restart-mac-import-overall')
assert ex['request']['keyX']==int(im['request']['keyX'],16);assert ex['request']['keyY']==int(im['request']['keyY'],16)
(EVIDENCE/'restart-recovery.json').write_text(json.dumps({'killedRun':'run-a','newRun':'run-c','freshSession':True,'freshAppAttestKey':True,'staleParcelRejected':True,'freshJoin':ftx,'donorExport':etx,'recipientImport':itx,'sameOverallPublicKey':True,'donorPlatform':'dstack','recipientPlatform':'Mac'},indent=2)+'\n');print('Mac process kill → stale envelope rejected → fresh attested join → same overall key recovered from dstack')
