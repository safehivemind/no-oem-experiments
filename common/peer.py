"""Peer signatures bound to an independently authenticated chain view.

A ChainView is a verifier boundary, not a deserializer for a supplied snapshot.
Implementations verify finalized storage proofs or explicitly trust their own
HTTPS RPC. A reviewer without either must report missing chain authentication.
"""
from dataclasses import dataclass
from typing import Protocol

from eth_utils import keccak
from common.protocol import PeerTranscript, verify_identity_signature

FAMILIES = {
    keccak(text='NO_OEM_DSTACK_KMS_FAMILY_V1'): ('secp256k1', 33, 'der'),
    keccak(text='NO_OEM_PIXEL_STRONGBOX_FAMILY_V1'): ('p256', 65, 'raw'),
    keccak(text='NO_OEM_SILABS_SE_FAMILY_V1'): ('p256', 65, 'raw'),
}

@dataclass(frozen=True)
class MemberState:
    member: bytes
    category: bytes
    family: bytes
    session_key_hash: bytes
    overall_eligible: bool

class ChainView(Protocol):
    def resolve_active(self, member: bytes, transcript: PeerTranscript) -> MemberState:
        """Verify application runtime, block/finality, category/adapter policy,
        active membership and latest key binding; reject revoked/stale state.
        The caller must not construct this result from unverified JSON.
        """
        ...

@dataclass(frozen=True)
class BoundPeer:
    member: bytes
    category: bytes
    public_key: bytes
    algorithm: str


def verify_peer_signature(transcript: PeerTranscript, signature: bytes,
                          public_key: bytes, peer_member: bytes,
                          chain: ChainView) -> BoundPeer:
    """Verify one endpoint signature; local challenge/replay checks are separate.

    No member allowlist is used. The category's admitted code must enforce that
    the stored session-key hash names a key under its own custody.
    """
    if peer_member == transcript.sender_member:
        expected_category = transcript.sender_category
    elif peer_member == transcript.recipient_member:
        expected_category = transcript.recipient_category
    else:
        raise ValueError('peer is not a transcript endpoint')
    state = chain.resolve_active(peer_member, transcript)
    if state.member != peer_member or state.category != expected_category:
        raise ValueError('authenticated member/category mismatch')
    profile = FAMILIES.get(state.family)
    if profile is None:
        raise ValueError('unsupported authenticated category family')
    algorithm, size, encoding = profile
    if len(public_key) != size or (size == 65 and public_key[0] != 4) or (size == 33 and public_key[0] not in (2,3)):
        raise ValueError('peer public key encoding differs from category profile')
    if keccak(public_key) != state.session_key_hash:
        raise ValueError('peer key does not match authenticated storage')
    if transcript.scope == bytes(32):
        if not state.overall_eligible:
            raise ValueError('category not eligible for overall scope')
    elif transcript.scope != state.category:
        raise ValueError('category not eligible for requested scope')
    if not verify_identity_signature(transcript, public_key, signature, algorithm, encoding):
        raise ValueError('invalid peer transcript signature')
    return BoundPeer(state.member, state.category, public_key, algorithm)
