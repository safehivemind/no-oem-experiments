"""Sec. 7.1 run facts (application, run id, block range, claim gas, admitted pins) from the recorded run and its RPC tape."""
import json
from pathlib import Path

R = Path(__file__).resolve().parents[2] / 'data/run'
run = json.loads((R / 'live-v4-20260924.json').read_text())
tape = json.loads((R / 'live-v4-chain-archive-20260924.json').read_text())['entries']
receipts = {e['params'][0].lower(): e['response']['result'] for e in tape if e['method'] == 'eth_getTransactionReceipt'}
limits = {int(b['number'], 16): int(b['gasLimit'], 16) for e in tape if e['method'] == 'eth_getBlockByNumber' for b in [e['response'].get('result')] if b}

print(f"application {run['application']}; run {run['run_id']}; chain {run['chain_id']}")
blocks = []
for role, c in sorted(run['claims'].items()):
    r = receipts[c['chain_evidence']['transaction_hash'].lower()]
    blocks.append(int(r['blockNumber'], 16))
    gas, limit = int(r['gasUsed'], 16), limits[blocks[-1]]
    print(f"claim[{role}] gasUsed {gas:,} block {blocks[-1]:,} gasLimit {limit:,} ({gas / limit:.2%})")
last = max(g['chain_evidence']['block_number'] for g in run['graffiti'])
print(f"blocks {min(blocks):,} (first claim) to {last:,} (graffiti)")
pins = {r: json.loads((R / f'{r}-measured-pins-v4.json').read_text())['pins'] for r in ('pixel', 'silabs', 'dstack')}
print(f"pixel boot_hash {pins['pixel']['boot_hash']}; silabs ARoT {pins['silabs']['firmware_measurement']}; "
      f"dstack compose_hash {pins['dstack']['compose_hash']} os_image_hash {pins['dstack']['quote']['os_image_hash']}")
