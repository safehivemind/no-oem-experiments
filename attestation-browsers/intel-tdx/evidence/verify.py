#!/usr/bin/env python3
"""Offline checks for the explanation draft; no network, accounts or hardware."""
import argparse
import hashlib
import json
from pathlib import Path
import struct
import sys


def digest(data):
    return hashlib.sha256(data).hexdigest()


def replay(events, index):
    value = bytes(48)
    for event in events:
        if event['register'] == index:
            measurement = bytes.fromhex(event['digest'])
            if len(measurement) != 48:
                raise ValueError('Event digest must be SHA-384 sized')
            value = hashlib.sha384(value + measurement).digest()
    return value


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument('--crypto', action='store_true', help='Also check the quote signature; needs cryptography')
    ap.add_argument('--claim', help='Look up one claim after checking the bundle')
    ap.add_argument('--originals', type=Path, help='Repository root containing recorded source originals and extractions')
    args = ap.parse_args()
    root = Path(__file__).resolve().parent
    manifest = json.loads((root / 'manifest.json').read_text())
    for name, expected in manifest['files'].items():
        path = (root / name).resolve()
        if not path.is_relative_to(root):
            raise ValueError('Manifest path escapes bundle')
        if digest(path.read_bytes()) != expected['sha256']:
            raise ValueError('Hash mismatch: ' + name)
    claims = json.loads((root / 'claims.json').read_text())
    sources = json.loads((root / 'sources.json').read_text())
    known = {c['id'] for c in claims} | {'INTEL-CAPTURE-001'}
    if args.claim and args.claim not in known:
        raise ValueError('Unknown claim: ' + args.claim)
    if len(known) != len(claims) + 1:
        raise ValueError('Duplicate claim ID')
    for c in claims:
        s = sources[c['source']]
        excerpt = (root / c['excerpt_file']).read_text()
        if c['quote'] != excerpt or digest(excerpt.encode()) != c['excerpt_sha256']:
            raise ValueError('Excerpt mismatch: ' + c['id'])
        if args.originals:
            original = args.originals / s['original_path']
            extracted = args.originals / s['extracted_path']
            if digest(original.read_bytes()) != s['original_sha256']:
                raise ValueError('Original mismatch: ' + c['source'])
            text = extracted.read_text()
            if digest(extracted.read_bytes()) != s['extracted_sha256']:
                raise ValueError('Extraction mismatch: ' + c['source'])
            if text[c['start']:c['end']] != c['quote']:
                raise ValueError('Original quote locator mismatch: ' + c['id'])
    q = (root / 'raw/tdx-quote.bin').read_bytes()
    if len(q) < 764 or struct.unpack_from('<HHI', q) != (4, 2, 0x81):
        raise ValueError('Only the archived version-4 ECDSA TDX quote is supported')
    declared_end = 636 + struct.unpack_from('<I', q, 632)[0]
    if declared_end > len(q) or declared_end < 764:
        raise ValueError('Inconsistent quote signature-data length')
    # Preserve the original capture, including its 70 zero trailing bytes.
    # This is not an assertion that a general-purpose DCAP parser accepts it.
    trailing = q[declared_end:]
    if trailing != bytes(70):
        raise ValueError('Unexpected suffix for this archived capture')
    events = json.loads((root / 'raw/boot-digests.json').read_text())
    results = []
    for index in range(3):
        expected = q[376 + index * 48:424 + index * 48]
        if replay(events, index) != expected:
            raise ValueError('RTMR replay mismatch: ' + str(index))
        bad = [dict(e) for e in events]
        entry = next(e for e in bad if e['register'] == index)
        changed = bytearray.fromhex(entry['digest'])
        changed[0] ^= 1
        entry['digest'] = changed.hex()
        if replay(bad, index) == expected:
            raise ValueError('Invalid event digest accepted')
        results.append({'register': index, 'result': 'pass', 'value': expected.hex(), 'changed_digest_rejected': True})
    crypto = 'not requested'
    if args.crypto:
        from cryptography.exceptions import InvalidSignature
        from cryptography.hazmat.primitives import hashes
        from cryptography.hazmat.primitives.asymmetric import ec, utils
        signature, key = q[636:700], q[700:764]
        pub = ec.EllipticCurvePublicNumbers(int.from_bytes(key[:32], 'big'), int.from_bytes(key[32:], 'big'), ec.SECP256R1()).public_key()
        der = utils.encode_dss_signature(int.from_bytes(signature[:32], 'big'), int.from_bytes(signature[32:], 'big'))
        pub.verify(der, q[:632], ec.ECDSA(hashes.SHA256()))
        invalid = bytearray(q[:632])
        invalid[184] ^= 1
        try:
            pub.verify(der, bytes(invalid), ec.ECDSA(hashes.SHA256()))
        except InvalidSignature:
            crypto = {'embedded_key_signature': 'pass', 'changed_body_rejected': True}
        else:
            raise ValueError('Invalid quote body accepted')
    output = {
        'integrity': 'pass', 'files': len(manifest['files']),
        'excerpt_consistency': 'pass',
        'original_source_check': 'pass' if args.originals else 'not requested; packaged excerpts alone do not authenticate their source',
        'boot_digest_replay': results, 'quote_signature': crypto,
        'capture_format_caveat': '70 zero bytes follow the declared quote length; preserved, not covered by the quote-body signature. Strict-parser acceptance is untested.',
        'scope': 'Archived digest replay and optional embedded-key signature only. No Intel endorsement, TCB, freshness, hardware-version attribution, event completeness, or firmware rebuild check.',
    }
    if args.claim:
        output['selected_claim'] = next((c for c in claims if c['id'] == args.claim), {'id': 'INTEL-CAPTURE-001', 'claim': output['scope']})
    print(json.dumps(output, indent=2))


if __name__ == '__main__':
    try:
        main()
    except Exception as exc:
        print(json.dumps({'result': 'fail', 'error': str(exc)}))
        sys.exit(1)
