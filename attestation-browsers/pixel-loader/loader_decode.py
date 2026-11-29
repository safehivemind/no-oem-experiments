"""Repository decoders for the Pixel measured-loader companion (no platform semantics).

Key Attestation chains, JSON and AVB text are decoded by ../pixel6a/decode.py.
This file adds small views: repository records whose values are quoted from pinned text files, the workload file's hash, Run A's resolve
transactions (JSON-RPC fields, ABI-decoded calldata, receipt log), and a session-log excerpt.
"""
import hashlib
import json
import re

from decode import leaf
from tree import hex_bytes, json_tree

# (path, key, regex with one group, source name). Captured text has runs of whitespace
# collapsed to one space (the notes are hard-wrapped); nothing else is changed.
IMAGE_A_ROWS = (
    ('/verifiedBootHash', 'on-chain codeId / verifiedBootHash', r'\n  = ([0-9a-f]{64})\n', 'repro-MANIFEST.md'),
    ('/digest_of', 'computed as', r'= (sha256\(vbmeta_a partition bytes\))', 'repro-MANIFEST.md'),
    ('/system_contains', 'system_a contains', r'system_a contains (/system/priv-app/com\.edgetee\.attest/base\.apk)', 'repro-MANIFEST.md'),
    ('/apk_sha256', 'sha256(base.apk extracted FROM the image via debugfs)', r'\n\s+= ([0-9a-f]{64})\n\s+\[matches', 'repro-MANIFEST.md'),
    ('/base_os', 'base OS: bluejay-install-2026052400.zip', r'2026052400\.zip` \(GrapheneOS factory\) \| `([0-9a-f]{64})`', 'repro-MANIFEST.md'),
    ('/avb_key', 'AVB public key our_avb_pkmd.bin', r'\(flashed to `avb_custom_key`\) \| `([0-9a-f]{64})`', 'repro-MANIFEST.md'),
    ('/rebuild', 'rebuild', r'(15/15 runs reproduce the hash)', 'repro-MANIFEST.md'),
    ('/flashed', 'flashed', r'kiosk image `fa7ba3c6…` \(flashed ([0-9-]{10})\)', 'repro-MANIFEST.md'))


def record_tree(texts, rows, note):
    """Values quoted from pinned text files; each regex must match exactly once."""
    kids = []
    for p, k, rx, src in rows:
        found = re.findall(rx, texts[src])
        if len(found) != 1:
            raise ValueError(f'Expected exactly one {p} in {src}: {found}')
        kids.append(leaf(p, k, ' '.join(found[0].split())))
    return {'p': '', 'o': '{', 'e': '}', 'm': note, 'c': kids}


def workload_tree(name, data, nonce_hex):
    h = hashlib.sha256(data).hexdigest()
    return {'p': '', 'o': '{', 'e': '}', 'm': 'repository view of the workload file; derived rows are marked', 'c': [
        leaf('/file', 'file', name), leaf('/bytes', 'bytes', str(len(data))),
        leaf('/sha256', 'SHA-256(file)', h),
        leaf('/challenge', 'SHA-256(file) || AUCTION_NONCE', h + nonce_hex, m='derived')]}


RESOLVE = 'resolve(uint256,uint256,uint256,bytes)'  # SealedBidAuction at bridge-repo cbcb126
TX_FIELDS = ('hash', 'blockNumber', 'blockHash', 'blockTimestamp', 'transactionIndex', 'from', 'to', 'type', 'chainId', 'nonce')


def resolve_args(calldata):
    """Strict ABI decode of resolve(uint256,uint256,uint256,bytes): selector, three words, offset, length, padded bytes."""
    word = lambda i: int.from_bytes(calldata[4 + 32 * i:36 + 32 * i], 'big')
    if word(3) != 128:
        raise ValueError('record offset is not 0x80')
    n = word(4)
    if len(calldata) != 4 + 160 + -(-n // 32) * 32 or any(calldata[164 + n:]):
        raise ValueError('calldata length or padding is not canonical ABI')
    return calldata[:4], word(0), word(1), word(2), calldata[164:164 + n]


def resolve_view(tx, receipt):
    """JSON-RPC transaction fields, the ABI-decoded call with its JSON record, and the receipt's log."""
    selector, aid, winner, price, record = resolve_args(bytes.fromhex(tx['input'][2:]))
    log = receipt['logs'][0]
    return {'transaction': {k: tx[k] for k in TX_FIELDS},
            RESOLVE: {'selector': '0x' + selector.hex(), 'id': aid, 'winner': winner, 'price': price,
                      'record': json.loads(record)},
            'receipt': {'status': receipt['status'], 'logs[0]': {k: log[k] for k in ('address', 'topics', 'data', 'logIndex')}}}


def fold_long(value):
    """Fold long hex (default rule) and long text (the PEM chain and the bid bundle) by byte length."""
    return hex_bytes(value) or (len(value.encode()) if isinstance(value, str) and len(value) > 160 else None)


def resolve_tree(tx, receipt):
    return json_tree(resolve_view(tx, receipt), fold=fold_long)


def log_tree(excerpt):
    """The session-log excerpt with the verify output split into lines (index = line number - 1)."""
    view = dict(excerpt, result=dict(excerpt['result'], output=excerpt['result']['output'].split('\n')))
    return json_tree(view, fold=fold_long)
