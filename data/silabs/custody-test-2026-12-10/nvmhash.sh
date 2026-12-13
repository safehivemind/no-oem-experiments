#!/usr/bin/env bash
# Dump NVM3 region 0x01385000-0x0138f000 to a temp file, print sha256 + whether all 0xFF, delete the dump.
set -euo pipefail
C=${SILABS_COMMANDER:-commander}
F=$(mktemp ~/silabs-custody-test/nvm.XXXX.bin)
$C readmem --range 0x01385000:0x0138f000 --outfile "$F" --serialno 440360992 >/dev/null
python3 -c "
import sys,hashlib;b=open(sys.argv[1],'rb').read()
print('nvm3 len=%d sha256=%s all_ff=%s nonff_bytes=%d'%(len(b),hashlib.sha256(b).hexdigest(),all(x==255 for x in b),sum(x!=255 for x in b)))" "$F"
rm -f "$F"
