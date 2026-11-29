#!/usr/bin/env python3
"""Read-only AHAB IV/quote comparison. Run at repo root; argument is retained container."""
import hashlib,json,pathlib,struct,sys
p=pathlib.Path(sys.argv[1]);d=p.read_bytes()
assert len(d)==76080
assert hashlib.sha256(d).hexdigest()=='736d3d231cf8b52173b1f821c85a8ead30d8431686666bfd44167b31f638ad1e'
# AHAB header is16 bytes, image entry IV is +0x60; NXP SPSDK ImageArrayEntry.
off,size=struct.unpack_from('<II',d,16);flags=struct.unpack_from('<I',d,40)[0]
assert flags&2048 # encrypted
iv=d[112:144];cipherhash=hashlib.sha256(d[off:off+size]).digest()
assert cipherhash==d[48:80]
for name in ['deadbeef','cafe1234']:
 b=bytes.fromhex(pathlib.Path('imx93-ele/imx93_'+name+'.hex').read_text())
 assert b[60:92]==iv
print(json.dumps({'container_sha256':hashlib.sha256(d).hexdigest(),'plaintext_digest_IV':iv.hex(),'ciphertext_digest':cipherhash.hex(),'both_quote_sha_fw_match_IV':True}))
