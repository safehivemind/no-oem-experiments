"""Recover the signer of two local ELE captures; no manufacturer endorsement is inferred.

The key is computed from the same two signatures it then verifies, so the verification
is tautological: it shows only that both captures share one signer, not that the signer
is an NXP ELE.
"""
import hashlib
from ecdsa import NIST384p, VerifyingKey
from ecdsa.util import sigdecode_string


def recover(raws):
    if len(raws) < 2 or any(len(r) != 272 for r in raws):
        raise ValueError('Need two 272-byte ELE captures')
    if len({r[176:] for r in raws}) < 2:
        raise ValueError('Need distinct signatures, not a duplicate capture')
    if len({r[12:28] for r in raws}) != 1:
        raise ValueError('Captures name different device UIDs')
    for name, hf in [('sha384', hashlib.sha384), ('sha256', hashlib.sha256)]:
        candidates = []
        for raw in raws:
            keys = VerifyingKey.from_public_key_recovery_with_digest(raw[176:], hf(raw[:176]).digest(), NIST384p, sigdecode=sigdecode_string, allow_truncate=True)
            candidates.append({k.to_string() for k in keys})
        common = set.intersection(*candidates)
        if len(common) == 1:
            key = VerifyingKey.from_string(common.pop(), curve=NIST384p)
            for raw in raws:
                key.verify_digest(raw[176:], hf(raw[:176]).digest(), sigdecode=sigdecode_string, allow_truncate=True)
            return name, key
    raise ValueError('No unique shared signer recovered')
