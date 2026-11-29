"""Fixed public bytes for a donor's signed encrypted-scope release receipt.

The signer must be the admitted donor identity inside measured code, after
checking the recipient's signed 121-byte acceptance and sealing the actual
60-byte envelope. This codec does not assert those local state transitions.
"""
from __future__ import annotations

import hashlib

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec, utils

from common.protocol import (ACTION_TRANSFER, P256_ORDER, PeerTranscript,
                             decode_transcript, encode_transcript)


PARCEL_RECEIPT_DOMAIN = b"No-OEM donor parcel receipt v1"
PARCEL_RECEIPT_SIZE = 126


def parcel_receipt_bytes(transcript: PeerTranscript | bytes, envelope: bytes,
                         recipient_acceptance_signature: bytes) -> bytes:
    """Domain30 || SHA256(transcript520) || SHA256(envelope60) || SHA256(receipt)."""
    if isinstance(transcript, PeerTranscript):
        transcript = encode_transcript(transcript)
    else:
        transcript = encode_transcript(decode_transcript(transcript))
    if transcript[-1] != ACTION_TRANSFER:
        raise ValueError("donor parcel receipt requires action-2 transcript")
    if not isinstance(envelope, bytes) or len(envelope) != 60:
        raise ValueError("encrypted scope envelope must be 60 bytes")
    if (not isinstance(recipient_acceptance_signature, bytes)
            or not 8 <= len(recipient_acceptance_signature) <= 80):
        raise ValueError("exact recipient acceptance signature required")
    preimage = (PARCEL_RECEIPT_DOMAIN + hashlib.sha256(transcript).digest()
                + hashlib.sha256(envelope).digest()
                + hashlib.sha256(recipient_acceptance_signature).digest())
    assert len(preimage) == PARCEL_RECEIPT_SIZE
    return preimage


def verify_donor_parcel_signature(transcript: PeerTranscript | bytes, envelope: bytes,
                                  recipient_acceptance_signature: bytes,
                                  donor_signature: bytes, donor_public_key: bytes,
                                  family: str, encoding: str) -> bool:
    """Check ECDSA/SHA-256 math; caller authenticates the donor key and code."""
    if (family, encoding) not in (("secp256k1", "der"), ("p256", "raw")):
        raise ValueError("donor signature profile unsupported")
    preimage = parcel_receipt_bytes(transcript, envelope, recipient_acceptance_signature)
    if not isinstance(donor_signature, bytes):
        raise ValueError("donor signature must be bytes")
    if encoding == "raw":
        if len(donor_signature) != 64:
            raise ValueError("P-256 donor signature must be raw64")
        r = int.from_bytes(donor_signature[:32], "big")
        s = int.from_bytes(donor_signature[32:], "big")
        if not 0 < r < P256_ORDER or not 0 < s <= P256_ORDER // 2:
            raise ValueError("P-256 donor signature is not low-S")
        signature = utils.encode_dss_signature(r, s)
    else:
        try:
            r, s = utils.decode_dss_signature(donor_signature)
        except ValueError as exc:
            raise ValueError("noncanonical donor DER signature") from exc
        if utils.encode_dss_signature(r, s) != donor_signature:
            raise ValueError("noncanonical donor DER signature")
        signature = donor_signature
    curve = ec.SECP256K1() if family == "secp256k1" else ec.SECP256R1()
    expected_length = 33 if family == "secp256k1" else 65
    if not isinstance(donor_public_key, bytes) or len(donor_public_key) != expected_length:
        raise ValueError("donor public key has wrong profile")
    key = ec.EllipticCurvePublicKey.from_encoded_point(curve, donor_public_key)
    try:
        key.verify(signature, preimage, ec.ECDSA(hashes.SHA256()))
        return True
    except InvalidSignature:
        return False
