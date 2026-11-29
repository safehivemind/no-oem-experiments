"""No-OEM peer transcript v1 and testable cryptographic wire primitives.

Identity admission and chain-policy verification are separate prerequisites. A
valid signature from an unauthenticated key is not a peer-admission decision.
"""

from dataclasses import dataclass
import hashlib
import os

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, utils
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF


DOMAIN = b"No-OEM peer transcript v1"
ACCEPTANCE_DOMAIN = b"No-OEM peer acceptance v1"
TRANSFER_INFO = b"No-OEM scope-key transfer v1"
DERIVE_INFO = b"No-OEM scope seed derive v1"
GRAFFITI_DOMAIN = b"No-OEM Graffiti v1"
GRAFFITI_PREFIX = b"No-OEM Graffiti: "
POSSESSION_PREFIX = b"No-OEM Graffiti: key possession "
ACTION_PEER = 1
ACTION_TRANSFER = 2
ACTION_POSSESSION = 3
OVERALL_SCOPE = bytes(32)
P256_ORDER = int("ffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632551", 16)
U64_MAX = (1 << 64) - 1
U256_MAX = (1 << 256) - 1


def _fixed(name: str, value: bytes, size: int) -> bytes:
    if not isinstance(value, bytes) or len(value) != size:
        raise ValueError(f"{name} must be {size} bytes")
    return value


def _integer(name: str, value: int, limit: int) -> int:
    if type(value) is not int or not 0 <= value <= limit:
        raise ValueError(f"{name} out of range")
    return value


def _p256_point(name: str, value: bytes) -> bytes:
    _fixed(name, value, 65)
    if value[0] != 4:
        raise ValueError(f"{name} must be uncompressed P-256")
    ec.EllipticCurvePublicKey.from_encoded_point(ec.SECP256R1(), value)
    return value


def _scope_seed(seed: bytes) -> bytes:
    _fixed("scope seed", seed, 32)
    if not any(seed):
        raise ValueError("scope seed must not be all zero")
    return seed


def public_p256(private_key: ec.EllipticCurvePrivateKey) -> bytes:
    if not isinstance(private_key.curve, ec.SECP256R1):
        raise ValueError("expected P-256 private key")
    return private_key.public_key().public_bytes(
        serialization.Encoding.X962, serialization.PublicFormat.UncompressedPoint
    )


@dataclass(frozen=True)
class PeerTranscript:
    chain_id: int
    application: bytes
    run_id: bytes
    sender_member: bytes
    recipient_member: bytes
    sender_category: bytes
    recipient_category: bytes
    sender_challenge: bytes
    recipient_challenge: bytes
    sender_ephemeral: bytes
    recipient_ephemeral: bytes
    policy_block_hash: bytes
    policy_block_number: int
    scope: bytes
    epoch: int
    expiry: int
    action: int


@dataclass(frozen=True)
class ScopeContext:
    chain_id: int
    application: bytes
    scope: bytes
    epoch: int = 1


def encode_transcript(t: PeerTranscript) -> bytes:
    """Fixed-width canonical encoding; no optional or caller-defined fields."""
    if not isinstance(t, PeerTranscript):
        raise TypeError("expected PeerTranscript")
    chain = _integer("chain_id", t.chain_id, U256_MAX)
    if chain != 11155111:
        raise ValueError("v1 requires Sepolia chain 11155111")
    block = _integer("policy_block_number", t.policy_block_number, U64_MAX)
    epoch = _integer("epoch", t.epoch, U64_MAX)
    if epoch != 1:
        raise ValueError("v1 has epoch 1 only; migration needs a new deployment")
    expiry = _integer("expiry", t.expiry, U64_MAX)
    action = _integer("action", t.action, 255)
    if action not in (ACTION_PEER, ACTION_TRANSFER, ACTION_POSSESSION):
        raise ValueError("unknown action")
    fields = (
        _fixed("application", t.application, 20),
        _fixed("run_id", t.run_id, 32),
        _fixed("sender_member", t.sender_member, 32),
        _fixed("recipient_member", t.recipient_member, 32),
        _fixed("sender_category", t.sender_category, 32),
        _fixed("recipient_category", t.recipient_category, 32),
        _fixed("sender_challenge", t.sender_challenge, 32),
        _fixed("recipient_challenge", t.recipient_challenge, 32),
        _p256_point("sender_ephemeral", t.sender_ephemeral),
        _p256_point("recipient_ephemeral", t.recipient_ephemeral),
        _fixed("policy_block_hash", t.policy_block_hash, 32),
    )
    scope = _fixed("scope", t.scope, 32)
    if action == ACTION_TRANSFER and scope != OVERALL_SCOPE:
        if scope != t.sender_category or scope != t.recipient_category:
            raise ValueError("category transfer needs members of that category")
    if t.sender_member == t.recipient_member:
        raise ValueError("sender and recipient must differ")
    if not any(t.sender_challenge) or not any(t.recipient_challenge):
        raise ValueError("both challenges must be nonzero")
    if not any(t.run_id) or not any(t.policy_block_hash):
        raise ValueError("run and policy block must be selected")
    return (DOMAIN + chain.to_bytes(32, "big") + b"".join(fields)
            + block.to_bytes(8, "big") + scope + epoch.to_bytes(8, "big")
            + expiry.to_bytes(8, "big") + bytes((action,)))


TRANSCRIPT_SIZE = len(DOMAIN) + 32 + 20 + 8 * 32 + 2 * 65 + 8 + 32 + 8 + 8 + 1


def decode_transcript(raw: bytes) -> PeerTranscript:
    if not isinstance(raw, bytes) or len(raw) != TRANSCRIPT_SIZE or not raw.startswith(DOMAIN):
        raise ValueError("wrong transcript length or domain")
    pos = len(DOMAIN)

    def take(size: int) -> bytes:
        nonlocal pos
        part = raw[pos:pos + size]
        pos += size
        return part

    chain = int.from_bytes(take(32), "big")
    values = [take(n) for n in (20, 32, 32, 32, 32, 32, 32, 32, 65, 65, 32)]
    block = int.from_bytes(take(8), "big")
    scope = take(32)
    epoch = int.from_bytes(take(8), "big")
    expiry = int.from_bytes(take(8), "big")
    action = take(1)[0]
    t = PeerTranscript(chain, *values, block, scope, epoch, expiry, action)
    if encode_transcript(t) != raw:
        raise ValueError("noncanonical transcript")
    return t


def transcript_hash(t: PeerTranscript) -> bytes:
    return hashlib.sha256(encode_transcript(t)).digest()


def acceptance_bytes(t: PeerTranscript, accepting_member: bytes,
                     peer_signature: bytes) -> bytes:
    """Canonical endpoint receipt preimage; not a second peer proposal.

    An endpoint emits a signature over these bytes only after authenticating
    the other endpoint and atomically consuming its own challenge. This codec
    cannot itself establish that ordering or that measured code ran. A directed
    sender-to-recipient run record specifically requires the recipient's receipt.
    """
    member = _fixed("accepting member", accepting_member, 32)
    if member not in (t.sender_member, t.recipient_member):
        raise ValueError("accepting member is not a transcript endpoint")
    if not isinstance(peer_signature, bytes) or not peer_signature:
        raise ValueError("peer signature required")
    return (ACCEPTANCE_DOMAIN + transcript_hash(t) + member
            + hashlib.sha256(peer_signature).digest())


def verify_acceptance_signature(t: PeerTranscript, accepting_member: bytes,
                                peer_signature: bytes, acceptance_signature: bytes,
                                public_key: bytes, family: str,
                                encoding: str = "der") -> bool:
    """Verify recipient receipt math; caller must authenticate recipient key."""
    curves = {"p256": ec.SECP256R1(), "secp256k1": ec.SECP256K1()}
    if family not in curves or encoding not in ("der", "raw"):
        raise ValueError("unsupported signature family or encoding")
    if encoding == "raw":
        _fixed("raw acceptance signature", acceptance_signature, 64)
        acceptance_signature = utils.encode_dss_signature(
            int.from_bytes(acceptance_signature[:32], "big"),
            int.from_bytes(acceptance_signature[32:], "big"),
        )
    key = ec.EllipticCurvePublicKey.from_encoded_point(curves[family], public_key)
    try:
        key.verify(acceptance_signature,
                   acceptance_bytes(t, accepting_member, peer_signature),
                   ec.ECDSA(hashes.SHA256()))
        return True
    except InvalidSignature:
        return False


def verify_identity_signature(t: PeerTranscript, public_key: bytes, signature: bytes,
                              family: str, encoding: str = "der") -> bool:
    """Check a v1 transcript signature; caller must authenticate the family key."""
    curves = {"p256": ec.SECP256R1(), "secp256k1": ec.SECP256K1()}
    if family not in curves or encoding not in ("der", "raw"):
        raise ValueError("unsupported signature family or encoding")
    if encoding == "raw":
        _fixed("raw signature", signature, 64)
        signature = utils.encode_dss_signature(
            int.from_bytes(signature[:32], "big"), int.from_bytes(signature[32:], "big")
        )
    key = ec.EllipticCurvePublicKey.from_encoded_point(curves[family], public_key)
    try:
        key.verify(signature, encode_transcript(t), ec.ECDSA(hashes.SHA256()))
        return True
    except InvalidSignature:
        return False


def _transfer_key(t: PeerTranscript, private_key: ec.EllipticCurvePrivateKey,
                  peer_public: bytes) -> bytes:
    peer = ec.EllipticCurvePublicKey.from_encoded_point(ec.SECP256R1(), peer_public)
    shared = private_key.exchange(ec.ECDH(), peer)
    return HKDF(algorithm=hashes.SHA256(), length=32, salt=transcript_hash(t),
                info=TRANSFER_INFO).derive(shared)


def seal_scope_seed(t: PeerTranscript, sender_private: ec.EllipticCurvePrivateKey,
                    seed: bytes, nonce: bytes | None = None) -> bytes:
    if t.action != ACTION_TRANSFER or public_p256(sender_private) != t.sender_ephemeral:
        raise ValueError("wrong transfer action or sender ephemeral key")
    _scope_seed(seed)
    nonce = os.urandom(12) if nonce is None else _fixed("AES-GCM nonce", nonce, 12)
    return nonce + AESGCM(_transfer_key(t, sender_private, t.recipient_ephemeral)).encrypt(
        nonce, seed, transcript_hash(t)
    )


def open_scope_seed(t: PeerTranscript, recipient_private: ec.EllipticCurvePrivateKey,
                    envelope: bytes) -> bytes:
    if t.action != ACTION_TRANSFER or public_p256(recipient_private) != t.recipient_ephemeral:
        raise ValueError("wrong transfer action or recipient ephemeral key")
    if not isinstance(envelope, bytes) or len(envelope) != 12 + 32 + 16:
        raise ValueError("scope envelope must contain nonce, seed and tag")
    nonce, ciphertext = envelope[:12], envelope[12:]
    seed = AESGCM(_transfer_key(t, recipient_private, t.sender_ephemeral)).decrypt(
        nonce, ciphertext, transcript_hash(t)
    )
    return _scope_seed(seed)


def derive_scope_keypair(seed: bytes, context: ScopeContext | PeerTranscript,
                         purpose: str) -> ec.EllipticCurvePrivateKey:
    """Derive distinct P-256 keys from a 32-byte scope seed by rejection sampling."""
    _scope_seed(seed)
    if purpose not in ("custody", "application"):
        raise ValueError("unknown scope-key purpose")
    if context.chain_id != 11155111 or context.epoch != 1:
        raise ValueError("v1 scope keys require Sepolia and epoch 1")
    app = _fixed("application", context.application, 20)
    scope = _fixed("scope", context.scope, 32)
    preimage = (context.chain_id.to_bytes(32, "big") + app + scope
                + context.epoch.to_bytes(8, "big"))
    salt = hashlib.sha256(preimage).digest()
    for counter in range(256):
        candidate = HKDF(algorithm=hashes.SHA256(), length=32, salt=salt,
                         info=DERIVE_INFO + b"/" + purpose.encode("ascii")
                         + bytes((counter,))).derive(seed)
        scalar = int.from_bytes(candidate, "big")
        if 1 <= scalar < P256_ORDER:
            return ec.derive_private_key(scalar, ec.SECP256R1())
    raise ValueError("scope scalar derivation exhausted")


def derive_scope_public_keys(seed: bytes, context: ScopeContext | PeerTranscript) -> tuple[bytes, bytes]:
    """Return (custody P-256 SEC1 point, application P-256 SEC1 point)."""
    return (public_p256(derive_scope_keypair(seed, context, "custody")),
            public_p256(derive_scope_keypair(seed, context, "application")))


def graffiti_digest(raw: bytes, chain_id: int, application: bytes,
                    scope: bytes, epoch: int) -> bytes:
    if not isinstance(raw, bytes):
        raise TypeError("raw message must be bytes")
    _integer("chain_id", chain_id, U256_MAX)
    _integer("epoch", epoch, U64_MAX)
    if chain_id != 11155111 or epoch != 1:
        raise ValueError("v1 requires Sepolia and epoch 1")
    preimage = (GRAFFITI_DOMAIN + chain_id.to_bytes(32, "big")
                + _fixed("application", application, 20) + _fixed("scope", scope, 32)
                + epoch.to_bytes(8, "big") + hashlib.sha256(raw).digest())
    return hashlib.sha256(preimage).digest()


def possession_message(context_hash: bytes) -> bytes:
    return POSSESSION_PREFIX + _fixed("context hash", context_hash, 32).hex().encode("ascii")
