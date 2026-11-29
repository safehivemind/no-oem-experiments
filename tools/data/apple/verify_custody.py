"""Independent public-transcript checks for a completed custody experiment."""
import argparse
import base64
import hashlib
import json
from pathlib import Path
import re
import sys
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.asymmetric.utils import Prehashed

sys.path.insert(0, str(Path(__file__).resolve().parent))
from check_evidence import policy, root
from core import verify_attestation


PARCELS = Path(__file__).resolve().parents[3] / 'attestation-browsers/macos-custody/evidence/public-parcels.json'
# Not published: probe executables, codesign output, launch configs, parcel/data ciphertexts, build/coordinator scripts.
WITHHELD = re.compile(r'(.*/probe|.*/codesign\.txt|.*\.config\.json|.*parcel-\d\.json|.*sealed\.bin|stored-ciphertext\.bin|sources/(build\.sh|run_experiment\.py))')


def verify(folder, at_time=None, parcels=PARCELS):
    """CDHashes are the coordinator's summary.json record (checked against each attestation), not re-extracted from executables."""
    summary = json.loads((folder / 'summary.json').read_text())
    manifest = json.loads((folder / 'manifest.json').read_text())
    for name, digest in manifest.items():
        if WITHHELD.fullmatch(name): continue
        path = (folder / name).resolve()
        if not path.is_relative_to(folder.resolve()): raise ValueError('manifest path escape')
        if hashlib.sha256(path.read_bytes()).hexdigest() != digest: raise ValueError('manifest mismatch: ' + name)
    digests = {d['step']: bytes.fromhex(d['cdhash']) for d in summary['decisions']}
    fields = {}
    for step in ('persist-store', 'persist-replaced', 'volatile-first', 'volatile-restart', 'volatile-modified'):
        capture = folder / step
        data = (capture / 'clientData.bin').read_bytes()
        fields[step] = json.loads(data)
        verify_attestation((capture / 'attestation.cbor').read_bytes(),
            (capture / 'keyId.txt').read_text(), data, policy(digests[step]), root(), at_time)
    assert digests['persist-store'] != digests['persist-replaced']
    assert digests['volatile-first'] == digests['volatile-restart'] != digests['volatile-modified']
    assert fields['volatile-first']['ephemeral_public_key'] != fields['volatile-restart']['ephemeral_public_key']
    assert fields['persist-store']['public_key'] == fields['persist-replaced']['public_key']
    persistent = ec.EllipticCurvePublicKey.from_encoded_point(ec.SECP256R1(), base64.b64decode(fields['persist-store']['public_key']))
    for step in ('persist-store', 'persist-replaced'):
        persistent.verify((folder / step / 'signature.der').read_bytes(), fields[step]['nonce'].encode(), ec.ECDSA(hashes.SHA256()))
    category = ec.EllipticCurvePublicKey.from_encoded_point(ec.SECP256R1(), base64.b64decode(summary['category_public_key']))
    authority = ec.EllipticCurvePublicKey.from_encoded_point(ec.SECP256R1(), base64.b64decode(summary['authority_public_key']))
    record = {p['delivered_to']: p for p in json.loads(parcels.read_text())['parcels']}
    for step, index in (('volatile-first', 1), ('volatile-restart', 2)):
        result = json.loads((folder / step / ('result-' + str(index) + '.json')).read_text())
        assert result['accepted'] and result['public_key'] == summary['category_public_key']
        category.verify(base64.b64decode(result['signature']), fields[step]['nonce'].encode(), ec.ECDSA(hashes.SHA256()))
        parcel = record[step + '/parcel-' + str(index) + '.json']
        assert parcel['authorized_session'] == fields[step]['session']
        # Ciphertext is withheld; the authority signature is checked over the recorded message digest.
        authority.verify(base64.b64decode(parcel['authorization']), bytes.fromhex(parcel['signed_message_sha256']),
                         ec.ECDSA(Prehashed(hashes.SHA256())))
    original = record['volatile-first/parcel-1.json']
    for step in ('volatile-restart', 'volatile-modified'):
        result = json.loads((folder / step / 'result-1.json').read_text())
        assert not result['accepted'] and not result['category_key_present']
        replay = record[step + '/parcel-1.json']
        assert replay['sender_public_key'] == original['sender_public_key']
        assert replay['ciphertext']['sha256'] == original['ciphertext']['sha256']
        if step == 'volatile-restart' and summary.get('old_ciphertext_reauthorized_for_new_session_still_rejected'):
            assert result['stage'] == 'transport_decryption'
            assert replay['authorized_session'] == fields[step]['session']
            authority.verify(base64.b64decode(replay['authorization']), bytes.fromhex(replay['signed_message_sha256']),
                             ec.ECDSA(Prehashed(hashes.SHA256())))
        else:
            assert replay['file_sha256'] == original['file_sha256']
    return {'status': 'public_transcript_verified', 'captures': 5,
            'persistent_replacement_signature': 'valid_under_original_key',
            'volatile_fresh_checkin_signature': 'valid_under_same_category_key',
            'restart_and_denied_release': 'recorded_lab_observations_not_cryptographic_erasure_proof'}


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('folder', type=Path)
    parser.add_argument('--at-time', type=int)
    parser.add_argument('--parcels', type=Path, default=PARCELS)
    args = parser.parse_args()
    print(json.dumps(verify(args.folder, args.at_time, args.parcels), indent=2))
