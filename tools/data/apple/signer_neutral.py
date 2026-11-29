"""Signer-neutral Mac App Attest admission.

Admit an attestation because the ATTESTED CODE equals the reviewed code, under
ANY Apple team, instead of pinning one exact (app ID, CDHash) pair. Soundness:

1. Bind the submitted signed executable to Apple's measurement: recompute its
   CodeDirectory hash from the file (verifying every code-page hash) and require
   the attestation's `apple_cd_hash_hash_01` to equal it (via the base verifier).
   So "the code we inspect" is exactly "what Apple attested".
2. Code equivalence: the executable's hashed code region must match the reviewed
   build's, ignoring only the signature-container size fields (macho_normalize).
   A modified binary has a different code region and is rejected; LC_UUID and
   layout are NOT normalized, so this does not silently accept a different build.
3. Identity is a controlled variant, not a free-for-all: the entitlements
   embedded in the signature must be exactly the reviewed key set with only the
   team-derived values substituted (app-attest opt-in = [CDhash], no extra keys),
   and the base verifier still pins RP ID, Mac ACL, environment and validation
   category from the attestation itself.

The reviewed code baseline is supplied by the operator, never by the claimant.
"""
import plistlib
import struct

from core import Policy, Reject, require, verify_assertion, verify_attestation
from check_evidence import code_directory_hash, root, MACOS_VALIDATION_CATEGORY
from macho_normalize import code_equivalent

ENT_KEYS = {'com.apple.application-identifier', 'com.apple.developer.team-identifier',
            'com.apple.developer.devicecheck.app-attest-opt-in', 'keychain-access-groups'}
ENV_KEY = 'com.apple.developer.devicecheck.appattest-environment'


def _superblob(binary):
    n = struct.unpack_from('<I', binary, 16)[0]
    off = 32
    for _ in range(n):
        cmd, size = struct.unpack_from('<II', binary, off)
        if cmd == 0x1d:  # LC_CODE_SIGNATURE
            dataoff, datasize = struct.unpack_from('<II', binary, off + 8)
            return binary[dataoff:dataoff + datasize]
        off += size
    raise Reject('unsigned_macho')


def embedded_entitlements(binary):
    """The entitlements plist (blob 0xfade7171) from the embedded signature."""
    sb = _superblob(binary)
    require(len(sb) >= 12 and int.from_bytes(sb[:4], 'big') == 0xfade0cc0, 'bad_superblob')
    count = int.from_bytes(sb[8:12], 'big')
    for i in range(count):
        blob = int.from_bytes(sb[16 + 8 * i:20 + 8 * i], 'big')
        magic = int.from_bytes(sb[blob:blob + 4], 'big')
        if magic == 0xfade7171:
            length = int.from_bytes(sb[blob + 4:blob + 8], 'big')
            return plistlib.loads(sb[blob + 8:blob + length])
    raise Reject('missing_entitlements')


def check_entitlements(binary, app_id):
    """Require the reviewed key set with only team-derived values substituted."""
    team = app_id.split('.')[0]
    ent = embedded_entitlements(binary)
    # The four reviewed keys are required; appattest-environment is the only optional
    # extra (dev vs prod). Any other key is rejected.
    require(ENT_KEYS <= set(ent) <= ENT_KEYS | {ENV_KEY}, 'unexpected_entitlement_keys')
    if ENV_KEY in ent:
        require(ent[ENV_KEY] in ('development', 'production'), 'bad_appattest_environment')
    require(ent['com.apple.application-identifier'] == app_id, 'entitlement_app_id_mismatch')
    require(ent['com.apple.developer.team-identifier'] == team, 'entitlement_team_mismatch')
    require(ent['com.apple.developer.devicecheck.app-attest-opt-in'] == ['CDhash'], 'entitlement_optin_mismatch')
    require(ent['keychain-access-groups'] == [team + '.*'], 'entitlement_keychain_mismatch')


def verify_signer_neutral(candidate_probe, approved_probe, app_id, attestation, key_id,
                          enroll_challenge, assertion, assertion_challenge,
                          category=MACOS_VALIDATION_CATEGORY, environment='production', at_time=None):
    """Admit iff candidate's attested code == approved code, under app_id's identity."""
    require(code_equivalent(candidate_probe, approved_probe), 'code_not_equivalent')
    check_entitlements(candidate_probe, app_id)
    cd = code_directory_hash(candidate_probe)          # binds file <-> attestation below
    policy = Policy(app_id, environment=environment, cdhashes=(cd,),
                    categories=(category,), require_macos_acl=True)
    attested = verify_attestation(attestation, key_id, enroll_challenge, policy, root(), at_time)
    checked = verify_assertion(assertion, assertion_challenge, attested['public_key'], 0, policy)
    return {'admitted': True, 'app_id': app_id, 'cdhash': cd.hex(),
            'code_equivalent_to_reviewed': True, 'assertion_counter': checked['counter'],
            'basis': 'signer-neutral code equivalence (not an exact-pair pin)'}
