#!/usr/bin/env python3
"""Check the NXP ELE page and its evidence in place.

python3 check.py           page consistency: embedded model, hashes, annotations, source excerpts,
                           and re-decoding of every displayed object into its tree.
python3 check.py --crypto  also: signer recovery with the existing nxp.py and recover_verify.py,
                           independent P-384 signature checks, cross-device key separation,
                           comparisons with NXP's published RT1180 values and the retained
                           i.MX 93 firmware-container record, negative controls, and a
                           demonstration that a self-generated key passes the same checks.
"""
import argparse
import hashlib
import json
from pathlib import Path
import re
import subprocess
import sys
import tempfile

sys.dont_write_bytecode = True
HERE = Path(__file__).resolve().parent
sys.path[:0] = [str(HERE), str(HERE.parent / 'common')]
import check_page  # noqa: E402
import decode  # noqa: E402

VERIFIER = RECORDS = 'evidence/'
DEVICES = {  # object id -> (directory, capture names, signer PEM)
    'imx93': ('../../data/nxp/imx93/', ['imx93_deadbeef.hex', 'imx93_cafe1234.hex'], 'imx93_ele_signer_p384.pem'),
    'rt1189': ('../../data/nxp/evk/', ['a.hex', 'b.hex'], 'recovered-public-key.pem'),
    'rt1186': ('../../data/nxp/frdm-rt1186/', ['a.hex', 'b.hex'], 'recovered-public-key.pem'),
}
KEY_TEXT = {'rt1189': 'evidence/rt1189/board1_evk_signing_key.txt', 'rt1186': 'evidence/rt1186/board2_frdm1186_signing_key.txt'}
SHOWN = ('imx93', 'rt1189')  # report objects on the page; rt1186 is checked but not displayed
CONTAINER = RECORDS + 'imx93-firmware-hash-comparison.json'
RT_CHECK = RECORDS + 'rt1189-rt1186-signature-check.json'
SESIP = 'sources/rt1180-sesip-security-target.txt'


def path(key, i=None):
    d, names, pem = DEVICES[key]
    return d + (pem if i is None else names[i])


def report(root, key, i=0):
    return bytes.fromhex((root / path(key, i)).read_text())


def pkey_text(p):
    return subprocess.run(['openssl', 'pkey', '-pubin', '-in', str(p), '-text', '-noout'], capture_output=True, text=True, check=True).stdout


def validate(root):
    model, summary = check_page.validate(root)
    objs = {o['id']: o for o in model['objects']}
    for key in SHOWN:
        tree = decode.report_tree(report(root, key))
        if tree != objs[key]['tree'] or (root / objs[key]['decoder']['output']).read_text() != '\n'.join(decode.diag_text(tree)) + '\n':
            raise ValueError('Displayed report differs from the re-decoded capture: ' + key)
    texts = [pkey_text(root / path(k)) for k in DEVICES]
    if (root / objs['signers']['decoder']['output']).read_text().split('\f\n') != texts:
        raise ValueError('Signer decoder output differs from openssl')
    if [n['c'] for n in objs['signers']['tree']['c']] != [decode.pkey_tree(t, f'/{i}') for i, t in enumerate(texts)]:
        raise ValueError('Displayed signer tree differs from openssl output')
    if objs['container']['tree'] != decode.json_tree(json.loads((root / CONTAINER).read_text())):
        raise ValueError('Displayed container record differs from the retained JSON')
    return model, summary


def table10(root):
    """NXP's expected GET INFO values for RT1180 (Security Target Rev. 1.3, Table 10)."""
    text = (root / SESIP).read_text()
    block = text[text.index('Table 10. Get Info expected values'):text.index('[1]   Byte stream representation')]
    digests = re.findall(r'\b[0-9a-f]{64}\b', block)
    if len(digests) != 5:
        raise ValueError('Table 10 extraction changed')
    rev, sid = (int(re.search(rf'{f}\s+Soc \w+\s+(?:number\s+)?(0x[0-9A-F]+)', block).group(1), 16) for f in ('Soc_rev', 'Soc_id'))
    return {'soc_rev': rev, 'soc_id': sid, 'sha_rom_patch': bytes.fromhex(digests[0]), 'sha_fw': [bytes.fromhex(d) for d in digests[1:]]}


def crypto(root):
    from cryptography.exceptions import InvalidSignature
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import ec, utils
    from ecdsa import NIST384p, SigningKey
    sys.path.insert(0, str(root / VERIFIER))
    import nxp as existing  # experiment-workspace/tools/data/nxp.py, unchanged

    def require(ok, msg):
        if not ok:
            raise ValueError(msg)

    def flip(b, i):
        b = bytearray(b)
        b[i] ^= 1
        return bytes(b)

    def verify(raw, pub):
        """Independent of nxp.py: ECDSA P-384 over SHA-384(bytes [0,176)), raw r||s."""
        sig = utils.encode_dss_signature(int.from_bytes(raw[176:224], 'big'), int.from_bytes(raw[224:], 'big'))
        pub.verify(sig, raw[:decode.SIGNED], ec.ECDSA(hashes.SHA384()))

    def rejects(fn):
        try:
            fn()
        except (ValueError, InvalidSignature, AssertionError) as exc:
            return f'rejected: {type(exc).__name__} {exc}'.strip()
        raise ValueError('Negative control was accepted')

    reports = {k: [report(root, k, i) for i in (0, 1)] for k in DEVICES}
    pems = {k: (root / path(k)).read_bytes() for k in DEVICES}
    pubs = {k: serialization.load_pem_public_key(pems[k]) for k in DEVICES}
    points = {k: pubs[k].public_bytes(serialization.Encoding.X962, serialization.PublicFormat.UncompressedPoint)[1:] for k in DEVICES}
    for k, raws in reports.items():
        algo, key = existing.recover(raws)
        require(algo == 'sha384' and key.to_pem() == pems[k], f'nxp.py recovery differs from the retained key: {k}')
        for raw in raws:
            verify(raw, pubs[k])
        require(raws[0][:160] == raws[1][:160] and raws[0][176:] != raws[1][176:], f'captures of {k} differ outside nounce/signature')
    require(len({points[k] for k in DEVICES}) == 3, 'expected three different recovered keys')
    require(len({decode.fields(r[0])['uid'] for r in reports.values()}) == 3, 'expected three different UIDs')

    for k, name in KEY_TEXT.items():
        xy = re.search(r'pubkey\(x\|\|y hex\) = ([0-9a-f]+)', (root / name).read_text()).group(1)
        require(bytes.fromhex(xy) == points[k], f'{name} differs from the recovered key')
    rt = {r['uid']: r for r in json.loads((root / RT_CHECK).read_text())}
    for k in KEY_TEXT:
        rec = rt[decode.fields(reports[k][0])['uid'].hex()]
        require(bytes.fromhex(rec['public_key_x_y']) == points[k] and rec['signature_valid'], f'2026-09-22 record differs: {k}')

    with tempfile.TemporaryDirectory() as tmp:
        log = Path(tmp) / 'harness.log'
        log.write_text(''.join(f'ELE_ATTEST blob (272 bytes):\n{(root / path("imx93", i)).read_text()}' for i in (0, 1)))
        out = subprocess.run([sys.executable, '-B', str(root / VERIFIER / 'recover_verify.py'), str(log)],
                             capture_output=True, text=True, check=True, cwd=tmp).stdout
        require((Path(tmp) / 'imx93_ele_signer_p384.pem').read_bytes() == pems['imx93'], 'recover_verify.py key differs')
        require(out.count('signature verifies against recovered key') == 2, 'recover_verify.py did not verify both captures')
    embedded = re.search(r'RT1180 = bytes\.fromhex\(\s*((?:"[0-9a-f]+"\s*)+)\)', (root / VERIFIER / 'recover_verify.py').read_text()).group(1)
    require(bytes.fromhex(''.join(re.findall(r'[0-9a-f]+', embedded))) == points['rt1189'], 'recover_verify.py RT1180 constant is not the RT1189 key')

    t10 = table10(root)
    for k in ('rt1189', 'rt1186'):
        f = decode.fields(reports[k][0])
        require((f['soc_id'], f['soc_rev'], f['sha_rom_patch']) == (t10['soc_id'], t10['soc_rev'], t10['sha_rom_patch']), f'{k} differs from Table 10')
        require(f['sha_fw'] not in t10['sha_fw'], f'{k} sha_fw unexpectedly matches Table 10')
    container = json.loads((root / CONTAINER).read_text())
    iv = bytes.fromhex(container['iv_plaintext_sha256'])
    require(all(decode.fields(r)['sha_fw'] == iv for r in reports['imx93']) and container['matching_retained_quotes'] == ['imx93_deadbeef', 'imx93_cafe1234'],
            'i.MX 93 sha_fw differs from the container record')
    nonce = {'imx93': bytes.fromhex('deadbeef'.rjust(32, '0')), 'rt1189': (1).to_bytes(16, 'big')}
    for k, n in nonce.items():
        require(decode.fields(reports[k][0])['nounce'] == n, f'{k} nounce differs from the requested value')
    require(decode.fields(reports['imx93'][1])['nounce'] == bytes.fromhex('cafe1234'.rjust(32, '0')), 'cafe1234 nounce differs')

    imx, evk, frdm = reports['imx93'][0], reports['rt1189'][0], reports['rt1186'][0]
    negative = {
        'imx93_nounce_byte_flipped': rejects(lambda: verify(flip(imx, 175), pubs['imx93'])),
        'imx93_sha_fw_byte_flipped': rejects(lambda: verify(flip(imx, 60), pubs['imx93'])),
        'imx93_signature_byte_flipped': rejects(lambda: verify(flip(imx, 271), pubs['imx93'])),
        'rt1189_uid_byte_flipped': rejects(lambda: verify(flip(evk, 12), pubs['rt1189'])),
        'rt1186_oem_srkh_byte_flipped': rejects(lambda: verify(flip(frdm, 92), pubs['rt1186'])),
        'imx93_report_under_rt1189_key': rejects(lambda: verify(imx, pubs['rt1189'])),
        'rt1189_report_under_rt1186_key': rejects(lambda: verify(evk, pubs['rt1186'])),
        'rt1186_report_under_rt1189_key': rejects(lambda: verify(frdm, pubs['rt1189'])),
        'nxp_py_duplicate_capture': rejects(lambda: existing.recover([imx, imx])),
        'nxp_py_mixed_devices': rejects(lambda: existing.recover([evk, frdm])),
        'nxp_py_one_altered_capture': rejects(lambda: existing.recover([flip(imx, 100), reports['imx93'][1]])),
        'expected_sha_fw_altered': rejects(lambda: require(decode.fields(imx)['sha_fw'] == flip(iv, 0), 'sha_fw differs from altered reference')),
        'table10_rom_patch_altered': rejects(lambda: require(decode.fields(evk)['sha_rom_patch'] == flip(t10['sha_rom_patch'], 0), 'rom patch differs from altered reference')),
        'expected_nounce_altered': rejects(lambda: require(decode.fields(imx)['nounce'] == flip(nonce['imx93'], 15), 'nounce differs from altered reference')),
    }

    forger = SigningKey.from_secret_exponent(int.from_bytes(hashlib.sha384(b'not an NXP key').digest(), 'big') % NIST384p.order, NIST384p, hashlib.sha384)
    forged = []
    for n in (b'\x01', b'\x02'):
        body = imx[:160] + n.rjust(16, b'\0')
        forged.append(body + forger.sign_deterministic(body, hashfunc=hashlib.sha384, extra_entropy=n))
    algo, key = existing.recover(forged)
    forged_pub = serialization.load_pem_public_key(key.to_pem())
    for raw in forged:
        verify(raw, forged_pub)
    require(key.to_string() == forger.get_verifying_key().to_string() and decode.fields(forged[0])['uid'] == decode.fields(imx)['uid'],
            'forgery demonstration returned an unexpected key')
    gaps = {'self_generated_key_passes_recovery_and_verification': (
        f"accepted: two reports with the i.MX 93 UID {decode.fields(imx)['uid'].hex()[:12]}…, sha_fw and lifecycle, signed by a key "
        f"generated in check.py; nxp.py recovers that key ({key.to_string().hex()[:16]}…) and both signatures verify. Signature math "
        "alone cannot tell this from the device.")}

    return {
        'signer_recovery': 'pass: nxp.py (unchanged) recovers one P-384/SHA-384 key per device from its two captures; each equals the retained PEM (self-consistency only: the key is derived from the signatures it verifies)',
        'signatures': 'pass: all six captures verify with cryptography (ECDSA P-384, SHA-384 over bytes [0,176), raw r||s) under their device key',
        'existing_recover_verify_py': 'pass: imx93-ele/recover_verify.py (unchanged) on a log rebuilt from the two .hex files writes the retained i.MX 93 PEM; its embedded RT1180 key is the RT1189 EVK key',
        'capture_pairs': 'pass: within each device, bytes [0,160) are identical and signatures differ',
        'separate_devices': 'pass: three different UIDs and three different recovered keys',
        'retained_key_records': 'pass: board1/board2 key text files and the 2026-09-22 signature-check record name the same keys and UIDs',
        'rt_table10': 'pass: both RT boards report soc_id 0x1180, soc_rev 0xc000 and the Table 10 ROM-patch hash; neither sha_fw is one of the four Table 10 values',
        'imx93_sha_fw_vs_container_record': 'pass: both i.MX 93 sha_fw fields equal iv_plaintext_sha256 in the 2026-09-17 record (the container itself is not included)',
        'nounce': 'pass: i.MX 93 nounces equal the ele_attest arguments right-aligned (deadbeef, cafe1234); RT1189 nounce = 0x…01; RT1186 has no retained request',
        'gap_demonstrations': gaps,
        'negative_controls': negative,
        'not_checked': ['any NXP binding between a UID and a signer key: no certificate, database record or NXP-signed statement is retained',
                        'per-die versus per-part key scope: the two RT boards are different part numbers',
                        'the i.MX 93 firmware container: not included; its descriptor, NXP signature and plaintext were not re-read here',
                        'which ELE firmware the RT1186 ran (its sha_fw matches no Table 10 value) and why the RT1189 sha_fw is zero',
                        'who chose the RT1186 nounce and when (the ele_crypto_baseline_api run is not retained)',
                        'harness logs for the i.MX 93 and RT1189 captures (only the extracted hex is retained)',
                        'host application code: no field in this report measures it'],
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
