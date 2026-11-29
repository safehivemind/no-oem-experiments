"""Real Mac/dstack demo flow; policy lock is an activation precondition."""
import sys,json
from pathlib import Path
sys.path.insert(0,'demo-integration')
from control import *
from dstack_ipc import operation as doperation,info
from mac_ipc import operation as moperation
w,a=client();r=registry(w);d=json.loads((EVIDENCE/'dstack-category.json').read_text());m=json.loads((EVIDENCE/'mac-category.json').read_text());dc=d['category'];mc=m['category'];zero='0x'+'00'*32
review=json.loads((EVIDENCE/'dstack-policy-review.json').read_text());main=Web3(Web3.HTTPProvider('https://mainnet.base.org'));assert main.eth.chain_id==8453
app=main.eth.contract(address=review['app'],abi=json.loads(json.loads((EVIDENCE/'dstack-app-implementation-source.json').read_text())['ABI']))
assert app.functions.owner().call()=='0x0000000000000000000000000000000000000000'
assert app.functions.allowedComposeHashes(bytes.fromhex(review['composeHash'])).call()
assert not app.functions.allowedComposeHashes(bytes.fromhex('f03381d2338c21abebc4b1cf921b3f6948c72e8dc9caf13ff4fff77edf3f8ab9')).call()
assert (EVIDENCE/'dstack-policy-locked.json').exists()
if not r.functions.categories(bytes.fromhex(dc[2:])).call()[-1]:send(w,a,r.functions.setCategoryEnabled(bytes.fromhex(dc[2:]),True),'dstack-category-enable')
assert not r.functions.paused().call()
for label,action,scope in [('dstack-join','join',None),('dstack-claim','claim',None),('dstack-bootstrap-category','bootstrap',dc)]:
 if (EVIDENCE/(label+'.receipt.json')).exists():continue
 request={'action':action,'category':dc}
 if scope:request['scope']=scope
 execute(w,a,doperation(request),label)
# Fresh checks on both ends, then authenticated encrypted overall-key transfer.
mr=moperation({'action':'join','category':mc});mtx=execute(w,a,mr,'interop-mac-refresh')
dr=doperation({'action':'join','category':dc});dtx=execute(w,a,dr,'interop-dstack-refresh')
# Same fresh dstack check-in cannot authorize a Mac-category key release.
negative=moperation({'action':'export','category':mc,'scope':mc,'recipientPublic':dr['sessionPublic'],'recipientTransaction':dtx})
assert 'wrong recipient category' in negative.get('error',''),negative
(EVIDENCE/'interop-cross-category-rejected.json').write_text(json.dumps(negative,indent=2)+'\n')
export=moperation({'action':'export','category':mc,'scope':zero,'recipientPublic':dr['sessionPublic'],'recipientTransaction':dtx});etx=execute(w,a,export,'interop-mac-export-overall')
received=doperation({'action':'import','category':dc,'scope':zero,'parcel':export['parcel'],'senderTransaction':etx});itx=execute(w,a,received,'interop-dstack-import-overall')
assert int(export['request']['keyX'],16)==received['request']['keyX'];assert int(export['request']['keyY'],16)==received['request']['keyY']
(EVIDENCE/'interop-live-flow.json').write_text(json.dumps({'macExport':etx,'dstackImport':itx,'sameOverallPublicKey':True,'crossCategoryReleaseRejected':True,'macCategory':mc,'dstackCategory':dc},indent=2)+'\n');print('Real Mac→dstack overall key transfer and possession proof complete; cross-category release rejected')
