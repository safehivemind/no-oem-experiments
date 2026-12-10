#!/usr/bin/env python3
"""Check the Intel TDX page and its evidence in place.

python3 check.py           page consistency (stdlib only): embedded model, hashes, annotations, source
                           excerpts; the quote, RTMR3 events and compose document re-derived from the
                           archived dstack record; the dcap-qvl decode compared with the raw quote bytes;
                           RTMR3 replay of the archived event digests.
python3 check.py --crypto  also (needs cryptography): certificates re-decoded from the quote, the unchanged
                           research-repo verifier evidence/verify.py (RTMR0-2 replay, quote signature under
                           its embedded key), and negative controls that must be rejected.
"""
import argparse
import hashlib
import json
from pathlib import Path
import subprocess
import sys

sys.dont_write_bytecode = True
HERE = Path(__file__).resolve().parent
sys.path[:0] = [str(HERE), str(HERE.parent / 'common')]
import check_page  # noqa: E402
from tree import json_tree  # noqa: E402

RECORD = '../../data/dstack/tdx-sample-20260923/attestation.json'
FILES = {'quote': 'evidence/raw/tdx-quote.bin', 'boot': 'evidence/raw/boot-digests.json', 'compose': 'evidence/compose.json',
         'dcap': 'evidence/dcap-qvl-decode.json', 'events': 'decoded/rtmr3-event-digests.json',
         'certs': 'decoded/pck-certificates.json'}
KEPT = ('app-id', 'compose-hash', 'instance-id', 'os-image-hash')
SPANS = {'tee_tcb_svn': (48, 64), 'mr_seam': (64, 112), 'mr_signer_seam': (112, 160), 'seam_attributes': (160, 168),
         'td_attributes': (168, 176), 'xfam': (176, 184), 'mr_td': (184, 232), 'mr_config_id': (232, 280),
         'mr_owner': (280, 328), 'mr_owner_config': (328, 376), 'rt_mr0': (376, 424), 'rt_mr1': (424, 472),
         'rt_mr2': (472, 520), 'rt_mr3': (520, 568), 'report_data': (568, 632)}


def sha256(data):
    return hashlib.sha256(data).hexdigest()


def record(root):
    """The dstack attestation record: quote, event log, compose document."""
    rec = json.loads((root / RECORD).read_text())
    events = rec['tcb_info']['event_log']
    events = json.loads(events) if isinstance(events, str) else events
    raw = bytes.fromhex(rec['app_certificates'][0]['quote'].removeprefix('0x'))
    if raw[520:568].hex() != rec['tcb_info']['rtmr3'].removeprefix('0x'):
        raise ValueError('Event log record is not paired with this quote')
    return raw, events, rec['compose_file'].encode()


def event_digest(event_type, name, payload):
    return hashlib.sha384(int(event_type).to_bytes(4, 'little') + b':' + name.encode() + b':' + payload).digest()


def rtmr3_events(events):
    """Ordered RTMR3 events with digests recomputed from payloads; only the KEPT payloads are retained."""
    rows = []
    for e in events:
        if e.get('imr') != 3:
            continue
        digest = event_digest(e['event_type'], e['event'], bytes.fromhex(e['event_payload']))
        if e['digest'] and digest.hex() != e['digest']:
            raise ValueError('RTMR3 event payload digest mismatch')
        rows.append({'event': e['event'], 'event_type': e['event_type'], 'digest': digest.hex(),
                     **({'event_payload': e['event_payload']} if e['event'] in KEPT else {})})
    return rows


def boot_digests(events):
    return [{'original_index': i, 'register': e['imr'], 'digest': e['digest'].removeprefix('0x')}
            for i, e in enumerate(events) if e['imr'] in (0, 1, 2)]


def replay(rows):
    value = bytes(48)
    for row in rows:
        if 'event_payload' in row and event_digest(row['event_type'], row['event'], bytes.fromhex(row['event_payload'])).hex() != row['digest']:
            raise ValueError('Kept payload does not produce its digest: ' + row['event'])
        value = hashlib.sha384(value + bytes.fromhex(row['digest'])).digest()
    return value


def check_dcap(obj, raw):
    """The unchanged dcap-qvl-cli output agrees with the raw quote bytes."""
    if list(obj) != ['header', 'report', 'auth_data'] or list(obj['report']) != ['TD10'] or list(obj['auth_data']) != ['V4']:
        raise ValueError('Unexpected dcap-qvl decoder hierarchy')
    h = obj['header']
    if (h['version'], h['attestation_key_type'], h['tee_type']) != (4, 2, 129) or h['qe_svn'] != int.from_bytes(raw[8:10], 'little') \
            or h['pce_svn'] != int.from_bytes(raw[10:12], 'little') or h['qe_vendor_id'] != raw[12:28].hex() or h['user_data'] != raw[28:48].hex():
        raise ValueError('Decoded quote header differs from raw bytes')
    for key, (a, b) in SPANS.items():
        if obj['report']['TD10'][key] != raw[a:b].hex():
            raise ValueError('Decoded report field differs from raw bytes: ' + key)
    auth = obj['auth_data']['V4']
    end = 636 + int.from_bytes(raw[632:636], 'little')
    if auth['ecdsa_signature'] != raw[636:700].hex() or auth['ecdsa_attestation_key'] != raw[700:764].hex() \
            or auth['certification_data']['cert_type'] != 6 or auth['certification_data']['body'] != raw[770:end].hex():
        raise ValueError('Decoded signature data differs from raw bytes')
    if raw[end:] != bytes(70):
        raise ValueError('Expected the archived 70-byte zero suffix')
    qe = raw[770:1154]
    if (qe[:16].hex(), qe[64:96].hex(), qe[128:160].hex(), qe[256:258], qe[258:260], raw[1218:1220]) != (
            '05050a0a05ff00020000000000000000', 'e5a3a7b5d830c2953b98534c6c59a3a34fdc34e933f7f5898f0a85cf08846bca',
            'dc9e2a7c6f948f17474e34a7fc43ed030f7c1563f1babddf6340c82e0e54a8c5', b'\x02\x00', b'\x06\x00', b'\x20\x00') \
            or auth['qe_report_data']['qe_report'] != qe.hex() or qe[320:384] != hashlib.sha256(raw[700:764] + raw[1220:1252]).digest() + bytes(32):
        raise ValueError('QE report fields or report data (SHA-256 of attestation key and QE authentication data) differ')


def read(root, key):
    return (root / FILES[key]).read_bytes()


def validate(root):
    model, summary = check_page.validate(root)
    objs = {o['id']: o for o in model['objects']}
    raw, events, compose = record(root)
    rows = rtmr3_events(events)
    if read(root, 'quote') != raw or json.loads(read(root, 'boot')) != boot_digests(events) or read(root, 'compose') != compose:
        raise ValueError('Evidence files differ from the archived dstack record')
    if json.loads(read(root, 'events')) != rows:
        raise ValueError('RTMR3 event file differs from the archived event log')
    if sha256(compose) != next(r['event_payload'] for r in rows if r['event'] == 'compose-hash'):
        raise ValueError('compose.json does not hash to the compose-hash payload')
    if replay(rows) != raw[520:568]:
        raise ValueError('RTMR3 replay differs from the signed register')
    dcap = json.loads(read(root, 'dcap'))
    check_dcap(dcap, raw)
    for key, name in (('quote', 'dcap'), ('events', 'events'), ('certs', 'certs')):
        if objs[key]['tree'] != json_tree(json.loads(read(root, name))):
            raise ValueError('Displayed tree differs from its decoder output: ' + key)
    summary['record'] = 'pass: quote, boot digests, compose document and RTMR3 events re-derived from ' + RECORD
    summary['dcap_decode_vs_raw'] = 'pass: header, 15 TD report fields, signature, key and certification body; QE report CPUSVN, MRENCLAVE, MRSIGNER, ISV ProdID 2, ISV SVN 6, report data = SHA-256(attestation key ‖ QE authentication data)'
    summary['rtmr3_replay'] = f'pass: {len(rows)} event digests replay to the signed RTMR3; compose.json SHA-256 = compose-hash payload'
    return model, summary


def crypto(root):
    from cryptography.exceptions import InvalidSignature
    from cryptography.hazmat.primitives import hashes
    from cryptography.hazmat.primitives.asymmetric import ec, utils
    import decode

    raw, events, compose = record(root)
    rows = rtmr3_events(events)
    if decode.decode_quote_certificates(raw) != json.loads(read(root, 'certs')):
        raise ValueError('PCK certificates differ from the decode of the quote')
    proc = subprocess.run([sys.executable, str(root / 'evidence/verify.py'), '--crypto'], capture_output=True, text=True, check=True)
    existing = json.loads(proc.stdout)

    def signature_ok(body):
        pub = ec.EllipticCurvePublicNumbers(int.from_bytes(raw[700:732], 'big'), int.from_bytes(raw[732:764], 'big'), ec.SECP256R1()).public_key()
        pub.verify(utils.encode_dss_signature(int.from_bytes(raw[636:668], 'big'), int.from_bytes(raw[668:700], 'big')), body, ec.ECDSA(hashes.SHA256()))

    def require(ok, msg):
        if not ok:
            raise ValueError(msg)

    def rejects(fn):
        try:
            fn()
        except (ValueError, InvalidSignature, KeyError) as exc:
            return f'rejected: {type(exc).__name__} {exc}'.strip()
        raise ValueError('Negative control was accepted')

    def flip(b, i):
        b = bytearray(b)
        b[i] ^= 1
        return bytes(b)

    signature_ok(raw[:632])
    at = raw.index(b'-----BEGIN CERTIFICATE-----') + 200
    pem_changed = raw[:at] + (b'A' if raw[at:at + 1] != b'A' else b'B') + raw[at + 1:]
    changed = [dict(r) for r in rows]
    changed[4]['digest'] = flip(bytes.fromhex(changed[4]['digest']), 0).hex()
    dcap = json.loads(read(root, 'dcap'))
    dcap['report']['TD10']['mr_td'] = flip(bytes.fromhex(dcap['report']['TD10']['mr_td']), 0).hex()
    payload = [dict(r) for r in rows]
    payload[2]['event_payload'] = flip(bytes.fromhex(payload[2]['event_payload']), 0).hex()
    negative = {
        'rtmr3_event_digest_byte_flipped': rejects(lambda: require(replay(changed) == raw[520:568], 'RTMR3 replay mismatch')),
        'rtmr3_events_reordered': rejects(lambda: require(replay(rows[1:2] + rows[:1] + rows[2:]) == raw[520:568], 'RTMR3 replay mismatch')),
        'rtmr3_event_omitted': rejects(lambda: require(replay(rows[:-1]) == raw[520:568], 'RTMR3 replay mismatch')),
        'compose_hash_payload_byte_flipped': rejects(lambda: replay(payload)),
        'compose_document_byte_flipped': rejects(lambda: require(sha256(flip(compose, 10)) == rows[2]['event_payload'], 'compose hash mismatch')),
        'quote_rtmr3_byte_flipped_vs_signature': rejects(lambda: signature_ok(flip(raw[:632], 530))),
        'quote_report_data_byte_flipped_vs_signature': rejects(lambda: signature_ok(flip(raw[:632], 600))),
        'dcap_decode_mr_td_altered': rejects(lambda: check_dcap(dcap, raw)),
        'pck_certificate_base64_char_changed': rejects(lambda: require(decode.decode_quote_certificates(pem_changed) == json.loads(
            read(root, 'certs')), 'certificate decode differs')),
    }
    return {
        'pck_certificates': 'pass: decode.py decode of the quote equals decoded/pck-certificates.json (no chain, CRL or root check)',
        'existing_verify_py': existing,
        'embedded_key_signature': 'pass: quote bytes [0, 632) under the embedded P-256 attestation key',
        'negative_controls': negative,
        'not_checked': ['Intel endorsement of the attestation key (QE report, PCK chain, pinned Intel root, CRLs)',
                        'Intel collateral freshness and TCB status: no TCBInfo, QE identity or CRLs were retained; dstack fetches '
                        'them per verification (Intel PCS by default at dcap-qvl 0.3.0 when pccs_url is unset)',
                        'REPORTDATA binding to an RA-TLS certificate key', 'MRTD/RTMR0-2 against a rebuilt OS image',
                        'Phala KMS auth decision for the app ID, compose hash, OS image and device ID (no KMS or app contract; policy not captured)',
                        'strict DCAP parser acceptance of the 70 trailing zero bytes'],
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument('--crypto', action='store_true')
    args = parser.parse_args()
    _, result = validate(HERE)
    if args.crypto:
        result['crypto'] = crypto(HERE)
    print(json.dumps(result, indent=2))


if __name__ == '__main__':
    main()
