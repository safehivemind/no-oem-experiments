"""CVM-side participant core. Chain/KMS authority is injected, never inferred from HTTP.

The local policy fake used by tests is not a live authorization source. A live
deployment must provide a policy client that independently verifies the selected
chain view, adapter admission and member/scope commitments before enabling any
action that uses a key.
"""
from __future__ import annotations

from dataclasses import dataclass
import hashlib
import os
import threading
import time
from typing import Protocol

from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, utils
from eth_abi import encode as abi_encode
from eth_keys import keys
from eth_utils import keccak

from common.parcel_receipt import parcel_receipt_bytes, verify_donor_parcel_signature
from common.protocol import (
    ACTION_TRANSFER, GRAFFITI_PREFIX, OVERALL_SCOPE, P256_ORDER, PeerTranscript,
    ScopeContext, decode_transcript, derive_scope_keypair,
    derive_scope_public_keys, encode_transcript, graffiti_digest,
    open_scope_seed, public_p256, seal_scope_seed, transcript_hash,
    verify_identity_signature, possession_message, acceptance_bytes,
)


class Denied(ValueError):
    pass


def _fixed(value: bytes, size: int, name: str) -> bytes:
    if not isinstance(value, bytes) or len(value) != size:
        raise Denied(f"{name} must be {size} bytes")
    return value


def _utf8_suffix(value: str) -> bytes:
    if not isinstance(value, str):
        raise Denied("suffix must be UTF-8 text")
    raw = value.encode("utf-8", errors="strict")
    if len(raw) > 512 or "\x00" in value:
        raise Denied("suffix too long or contains NUL")
    return raw


class ChainPolicy(Protocol):
    chain_id: int
    application: bytes
    run_id: bytes
    category: bytes

    def admission_context(self, request: dict, signer: bytes) -> bytes: ...
    def peer_key(self, transcript: PeerTranscript, local_member: bytes,
                 peer_public_key: bytes) -> tuple[bytes, str]: ...
    def authorize_scope(self, context: ScopeContext, *, bootstrap: bool) -> tuple[bytes, bytes] | None: ...


class ScopeStore(Protocol):
    def get(self, scope: bytes) -> bytes | None: ...
    def put_new(self, scope: bytes, seed: bytes) -> None: ...


class MemoryScopeStore:
    """Memory-only custody. Restart loses a scope without a surviving holder."""
    def __init__(self):
        self._seeds: dict[bytes, bytes] = {}

    def get(self, scope: bytes) -> bytes | None:
        return self._seeds.get(scope)

    def put_new(self, scope: bytes, seed: bytes) -> None:
        _fixed(scope, 32, "scope"); _fixed(seed, 32, "seed")
        if scope in self._seeds:
            raise Denied("scope already initialized")
        self._seeds[scope] = seed


class DstackIdentity:
    """Validates the fixed KMS chain once; signs only structured internal inputs."""
    def __init__(self, derived_secret: bytes, app_id: bytes, app_signature: bytes,
                 kms_signature: bytes, expected_kms_root: bytes):
        _fixed(derived_secret, 32, "derived secret")
        self.app_id = _fixed(app_id, 20, "app ID")
        self.expected_kms_root = _fixed(expected_kms_root, 20, "KMS root")
        self._key = keys.PrivateKey(derived_secret)
        self.derived_public = self._key.public_key.to_compressed_bytes()
        self.app_signature = _fixed(app_signature, 65, "app signature")
        self.kms_signature = _fixed(kms_signature, 65, "KMS signature")
        app_hash = keccak(b"ethereum:" + self.derived_public.hex().encode("ascii"))
        app_public = keys.Signature(self.app_signature).recover_public_key_from_msg_hash(app_hash)
        self.app_public = app_public.to_compressed_bytes()
        kms_hash = keccak(b"dstack-kms-issued:" + app_id + self.app_public)
        kms_public = keys.Signature(self.kms_signature).recover_public_key_from_msg_hash(kms_hash)
        if kms_public.to_canonical_address() != expected_kms_root:
            raise Denied("KMS signature chain does not match pinned root")
        self.signer_address = self._key.public_key.to_canonical_address()
        self.subject = keccak(self.derived_public)
        self._ec_key = ec.derive_private_key(int.from_bytes(derived_secret, "big"), ec.SECP256K1())

    @classmethod
    def from_sdk(cls, client, expected_app_id: bytes, expected_kms_root: bytes):
        """Read the CVM KMS chain; caller must independently pin app/policy."""
        info = client.info()
        app_id = bytes.fromhex(info.app_id.removeprefix("0x"))
        if app_id != _fixed(expected_app_id, 20, "expected app ID"):
            raise Denied("CVM app ID differs from policy")
        result = client.get_key("/bridge", "ethereum")
        secret = bytes.fromhex(result.key.removeprefix("0x"))
        if len(secret) != 32 or len(result.signature_chain) != 2:
            raise Denied("unexpected KMS key or signature chain")
        def normalize_signature(raw: str) -> bytes:
            value = bytearray(bytes.fromhex(raw.removeprefix("0x")))
            if len(value) != 65 or value[64] not in (0, 1, 27, 28):
                raise Denied("unexpected KMS signature format")
            if value[64] >= 27:
                value[64] -= 27
            return bytes(value)
        return cls(secret, app_id,
                   normalize_signature(result.signature_chain[0]),
                   normalize_signature(result.signature_chain[1]),
                   expected_kms_root)

    def admission_proof(self, context: bytes) -> bytes:
        sig = self.sign_context(context)
        return abi_encode(["(bytes,bytes,bytes,bytes,bytes)"], [(
            self.derived_public, self.app_public, self.app_signature,
            self.kms_signature, sig,
        )])

    def sign_context(self, context: bytes) -> bytes:
        _fixed(context, 32, "request context")
        digest = keccak(b"\x19Ethereum Signed Message:\n32" + context)
        sig = bytearray(bytes(self._key.sign_msg_hash(digest)))
        sig[64] += 27  # OpenZeppelin ECDSA in DemoV1 requires 27/28.
        return bytes(sig)

    def sign_transcript(self, transcript: PeerTranscript) -> bytes:
        return self._ec_key.sign(encode_transcript(transcript), ec.ECDSA(hashes.SHA256()))

    def sign_acceptance(self, preimage: bytes) -> bytes:
        if not isinstance(preimage, bytes) or len(preimage) != 121:
            raise Denied("invalid peer acceptance preimage")
        return self._ec_key.sign(preimage, ec.ECDSA(hashes.SHA256()))

    def sign_parcel_receipt(self, transcript: PeerTranscript, envelope: bytes,
                            recipient_acceptance_signature: bytes) -> bytes:
        """Sign only the exact encrypted release constructed by the participant."""
        preimage = parcel_receipt_bytes(transcript, envelope, recipient_acceptance_signature)
        return self._ec_key.sign(preimage, ec.ECDSA(hashes.SHA256()))


@dataclass
class _Session:
    private: ec.EllipticCurvePrivateKey
    challenge: bytes
    expiry: int
    proposal_hash: bytes | None = None
    peer_public_key: bytes | None = None
    proposal_signature: bytes | None = None
    acceptance_signature: bytes | None = None


class Participant:
    def __init__(self, identity: DstackIdentity, policy: ChainPolicy, store: ScopeStore,
                 clock=time.time):
        if policy.chain_id != 11155111 or len(policy.application) != 20 or len(policy.run_id) != 32:
            raise Denied("incomplete fixed Sepolia policy")
        self.identity, self.policy, self.store, self.clock = identity, policy, store, clock
        self.member_id = keccak(abi_encode(["bytes32", "bytes32"], [policy.category, identity.subject]))
        bind = getattr(policy, "bind_local_member", None)
        if callable(bind):
            bind(self.member_id, keccak(identity.derived_public))
        self._sessions: dict[bytes, _Session] = {}
        self._accepted: dict[bytes, tuple[PeerTranscript, _Session]] = {}
        # Bounded public-output caches make a lost HTTP response retryable
        # without generating a second encrypted release or importing twice.
        self._sent: dict[bytes, tuple[bytes, bytes, dict]] = {}
        self._received: dict[bytes, tuple[bytes, bytes, bytes, dict]] = {}
        self._imported_digest: dict[bytes, bytes] = {}
        self._session_lock = threading.Lock()

    def _prune_sessions(self) -> None:
        now = self.clock()
        self._sessions = {key: session for key, session in self._sessions.items()
                          if session.expiry >= now}
        self._accepted = {key: item for key, item in self._accepted.items()
                          if item[0].expiry >= now}

    @staticmethod
    def _cache_result(cache: dict, digest: bytes, value: tuple) -> None:
        if len(cache) >= 128:
            cache.pop(next(iter(cache)))
        cache[digest] = value

    def admission_proof(self, request: dict) -> dict:
        if request.get("action") not in (0, 1):
            raise Denied("scope actions require installed-key proofs")
        self._check_session_key(request)
        context = self.policy.admission_context(request, self.identity.signer_address)
        _fixed(context, 32, "authorized request context")
        return {"context": context.hex(), "proof": self.identity.admission_proof(context).hex(),
                "member_signature": self.identity.sign_context(context).hex(),
                "subject": self.identity.subject.hex()}

    def _check_session_key(self, request: dict) -> None:
        if request.get("session_key_hash") != keccak(self.identity.derived_public):
            raise Denied("request session key differs from CVM identity")

    def prepare_peer(self) -> dict:
        with self._session_lock:
            self._prune_sessions()
            if len(self._sessions) >= 128 or len(self._accepted) >= 128:
                raise Denied("peer session capacity reached")
            key = ec.generate_private_key(ec.SECP256R1())
            session_id, challenge = os.urandom(32), os.urandom(32)
            self._sessions[session_id] = _Session(key, challenge, int(self.clock()) + 120)
        return {"session_id": session_id.hex(), "challenge": challenge.hex(),
                "ephemeral": public_p256(key).hex(), "member": self.member_id.hex()}

    def _local_session(self, session_id: bytes, transcript_raw: bytes) -> tuple[PeerTranscript, _Session]:
        _fixed(session_id, 32, "session ID")
        session = self._sessions.get(session_id)
        if session is None or session.expiry < self.clock():
            raise Denied("missing or expired local challenge")
        transcript = decode_transcript(transcript_raw)
        if transcript.chain_id != self.policy.chain_id or transcript.application != self.policy.application \
                or transcript.run_id != self.policy.run_id or transcript.expiry < self.clock():
            raise Denied("wrong or expired peer context")
        own_sender = transcript.sender_member == self.member_id
        own_recipient = transcript.recipient_member == self.member_id
        if own_sender == own_recipient:
            raise Denied("local member not uniquely bound")
        own_category = transcript.sender_category if own_sender else transcript.recipient_category
        if own_category != self.policy.category:
            raise Denied("wrong local category")
        local_challenge = transcript.sender_challenge if own_sender else transcript.recipient_challenge
        local_ephemeral = transcript.sender_ephemeral if own_sender else transcript.recipient_ephemeral
        if local_challenge != session.challenge or local_ephemeral != public_p256(session.private):
            raise Denied("local fresh challenge or ephemeral mismatch")
        return transcript, session

    def propose_peer(self, session_id: bytes, transcript_raw: bytes,
                     peer_public_key: bytes) -> dict:
        """Sign a bounded proposal; this alone never authorizes a scope release."""
        transcript, session = self._local_session(session_id, transcript_raw)
        self.policy.peer_key(transcript, self.member_id, peer_public_key)
        digest = transcript_hash(transcript)
        if session.proposal_hash is not None and session.proposal_hash != digest:
            raise Denied("session already proposed another transcript")
        if session.peer_public_key is not None and session.peer_public_key != peer_public_key:
            raise Denied("session already proposed another peer key")
        session.proposal_hash = digest
        session.peer_public_key = peer_public_key
        if session.proposal_signature is None:
            session.proposal_signature = self.identity.sign_transcript(transcript)
        return {"transcript_hash": digest.hex(),
                "signature": session.proposal_signature.hex()}

    def accept_peer(self, session_id: bytes, transcript_raw: bytes,
                    peer_signature: bytes, peer_public_key: bytes) -> dict:
        transcript, session = self._local_session(session_id, transcript_raw)
        digest = transcript_hash(transcript)
        if session.proposal_hash != digest or session.peer_public_key != peer_public_key:
            raise Denied("local proposal missing or changed")
        peer_public, family = self.policy.peer_key(transcript, self.member_id, peer_public_key)
        if not verify_identity_signature(transcript, peer_public, peer_signature, family,
                                         "raw" if family == "p256" else "der"):
            raise Denied("peer identity signature rejected")
        receipt = acceptance_bytes(transcript, self.member_id, peer_signature)
        local_acceptance = self.identity.sign_acceptance(receipt)
        with self._session_lock:
            if self._sessions.get(session_id) is not session or session.expiry < self.clock():
                raise Denied("peer challenge already consumed or expired")
            self._prune_sessions()
            if transcript.action == ACTION_TRANSFER and len(self._accepted) >= 128:
                raise Denied("accepted peer capacity reached")
            self._sessions.pop(session_id)
            if transcript.action == ACTION_TRANSFER:
                session.acceptance_signature = local_acceptance
                self._accepted[digest] = (transcript, session)
        result = {"transcript_hash": digest.hex(), "signature": session.proposal_signature.hex()}
        result["acceptance_signature"] = local_acceptance.hex()
        return result

    def _accepted_transfer(self, transcript_raw: bytes, *, sender: bool) -> tuple[PeerTranscript, _Session]:
        transcript = decode_transcript(transcript_raw)
        if transcript.action != ACTION_TRANSFER:
            raise Denied("not a transfer transcript")
        item = self._accepted.get(transcript_hash(transcript))
        if item is None or item[0] != transcript or transcript.expiry < self.clock():
            raise Denied("transfer lacks fresh accepted peer")
        if (transcript.sender_member == self.member_id) != sender:
            raise Denied("wrong transfer direction")
        # An accepted peer transcript is not an evergreen authorization to
        # release a seed: recheck selected-chain eligibility at use time.
        session = item[1]
        if session.peer_public_key is None:
            raise Denied("accepted peer key missing")
        self.policy.peer_key(transcript, self.member_id, session.peer_public_key)
        return item

    def _context(self, scope: bytes) -> ScopeContext:
        _fixed(scope, 32, "scope")
        return ScopeContext(self.policy.chain_id, self.policy.application, scope, 1)

    def bootstrap(self, scope: bytes) -> dict:
        context = self._context(scope)
        if self.policy.authorize_scope(context, bootstrap=True) is not None:
            raise Denied("scope already committed on chain")
        seed = self.store.get(scope)
        if seed is None:
            seed = os.urandom(32)
            self.store.put_new(scope, seed)
        custody, application = derive_scope_public_keys(seed, context)
        return {"scope": scope.hex(), "epoch": 1,
                "custody_public": custody.hex(), "application_public": application.hex()}

    def action_signatures(self, request: dict) -> dict:
        """Sign only a policy-authorized Bootstrap/Receipt request, never a raw hash."""
        if request.get("action") not in (2, 3) or request.get("epoch") != 1:
            raise Denied("unsupported scope action or epoch")
        self._check_session_key(request)
        scope = _fixed(request.get("scope"), 32, "scope")
        context = _fixed(self.policy.admission_context(request, self.identity.signer_address),
                         32, "authorized request context")
        scope_context = self._context(scope)
        committed = self.policy.authorize_scope(scope_context, bootstrap=request["action"] == 2)
        if request["action"] == 2 and committed is not None:
            raise Denied("scope already committed")
        if request["action"] == 3 and committed is None:
            raise Denied("scope commitment missing")
        if request["action"] == 3:
            imported = self._imported_digest.get(scope)
            if imported is None or request.get("envelope_digest") != imported:
                raise Denied("receipt digest differs from imported envelope")
        seed = self._seed(scope)
        custody = derive_scope_keypair(seed, scope_context, "custody")
        application = derive_scope_keypair(seed, scope_context, "application")
        custody_pub, app_pub = public_p256(custody), public_p256(application)
        if committed is not None and (custody_pub, app_pub) != committed:
            raise Denied("scope seed differs from commitment")
        if (int.from_bytes(custody_pub[1:33], "big"), int.from_bytes(custody_pub[33:], "big"),
            int.from_bytes(app_pub[1:33], "big"), int.from_bytes(app_pub[33:], "big")) != (
            request.get("key_x"), request.get("key_y"),
            request.get("app_key_x"), request.get("app_key_y")):
            raise Denied("request public keys differ from installed scope keys")
        custody_der = custody.sign(context, ec.ECDSA(utils.Prehashed(hashes.SHA256())))
        possession = possession_message(context)
        app_digest = graffiti_digest(possession, self.policy.chain_id,
                                     self.policy.application, scope, 1)
        app_der = application.sign(app_digest, ec.ECDSA(utils.Prehashed(hashes.SHA256())))
        def raw64(der: bytes) -> str:
            r, s = utils.decode_dss_signature(der)
            s = min(s, P256_ORDER - s)
            return (r.to_bytes(32,"big") + s.to_bytes(32,"big")).hex()
        return {"context": context.hex(), "proof": self.identity.admission_proof(context).hex(),
                "member_signature": self.identity.sign_context(context).hex(),
                "custody_signature": raw64(custody_der),
                "application_signature": raw64(app_der),
                "possession_raw": possession.hex()}

    def _seed(self, scope: bytes) -> bytes:
        seed = self.store.get(scope)
        if seed is None:
            raise Denied("scope key not installed")
        return _fixed(seed, 32, "scope seed")

    def _checked_keys(self, scope: bytes) -> tuple[ec.EllipticCurvePrivateKey, ec.EllipticCurvePrivateKey]:
        context = self._context(scope)
        expected = self.policy.authorize_scope(context, bootstrap=False)
        if expected is None:
            raise Denied("scope commitment not active")
        seed = self._seed(scope)
        custody = derive_scope_keypair(seed, context, "custody")
        application = derive_scope_keypair(seed, context, "application")
        if (public_p256(custody), public_p256(application)) != expected:
            raise Denied("installed seed differs from chain commitment")
        return custody, application

    def transfer(self, transcript_raw: bytes, acceptance_signature: bytes) -> dict:
        with self._session_lock:
            transcript = decode_transcript(transcript_raw)
            digest = transcript_hash(transcript)
            if transcript.sender_member != self.member_id:
                raise Denied("wrong-direction transfer")
            cached = self._sent.get(digest)
            if cached is not None:
                if cached[:2] != (transcript_raw, acceptance_signature):
                    raise Denied("transfer retry differs from released parcel")
                return dict(cached[2])
            if transcript.expiry < self.clock():
                raise Denied("expired transfer")
            transcript, session = self._accepted_transfer(transcript_raw, sender=True)
            peer_public, family = self.policy.peer_key(transcript, self.member_id, session.peer_public_key)
            receipt = acceptance_bytes(transcript, transcript.recipient_member, session.proposal_signature)
            try:
                key = ec.EllipticCurvePublicKey.from_encoded_point(
                    ec.SECP256K1() if family == "secp256k1" else ec.SECP256R1(), peer_public)
                signature_to_verify = acceptance_signature
                if family == "p256":
                    if len(acceptance_signature) != 64:
                        raise Denied("recipient acceptance signature invalid")
                    r = int.from_bytes(acceptance_signature[:32], "big")
                    s = int.from_bytes(acceptance_signature[32:], "big")
                    signature_to_verify = utils.encode_dss_signature(r, s)
                key.verify(signature_to_verify, receipt, ec.ECDSA(hashes.SHA256()))
            except Exception as exc:
                raise Denied("recipient acceptance signature invalid") from exc
            self._checked_keys(transcript.scope)
            envelope = seal_scope_seed(transcript, session.private, self._seed(transcript.scope))
            parcel_signature = self.identity.sign_parcel_receipt(transcript, envelope, acceptance_signature)
            result = {"envelope": envelope.hex(), "digest": hashlib.sha256(envelope).hexdigest(),
                      "parcel_signature": parcel_signature.hex()}
            self._cache_result(self._sent, digest, (transcript_raw, acceptance_signature, result))
            self._accepted.pop(digest, None)
            return dict(result)

    def receive(self, transcript_raw: bytes, envelope: bytes, parcel_signature: bytes) -> dict:
        with self._session_lock:
            transcript = decode_transcript(transcript_raw)
            digest = transcript_hash(transcript)
            if transcript.recipient_member != self.member_id:
                raise Denied("wrong-direction transfer")
            cached = self._received.get(digest)
            if cached is not None:
                if cached[:3] != (transcript_raw, envelope, parcel_signature):
                    raise Denied("receive retry differs from imported parcel")
                return dict(cached[3])
            if transcript.expiry < self.clock():
                raise Denied("expired transfer")
            transcript, session = self._accepted_transfer(transcript_raw, sender=False)
            if session.acceptance_signature is None:
                raise Denied("recipient acceptance missing")
            donor_public, family = self.policy.peer_key(transcript, self.member_id, session.peer_public_key)
            try:
                valid = verify_donor_parcel_signature(
                    transcript, envelope, session.acceptance_signature, parcel_signature,
                    donor_public, family, "raw" if family == "p256" else "der")
            except ValueError as exc:
                raise Denied("donor parcel receipt invalid") from exc
            if not valid:
                raise Denied("donor parcel receipt invalid")
            context = self._context(transcript.scope)
            expected = self.policy.authorize_scope(context, bootstrap=False)
            if expected is None or self.store.get(transcript.scope) is not None:
                raise Denied("scope not eligible or already installed")
            seed = open_scope_seed(transcript, session.private, envelope)
            if derive_scope_public_keys(seed, context) != expected:
                raise Denied("transferred seed does not match commitment")
            self.store.put_new(transcript.scope, seed)
            envelope_digest = hashlib.sha256(envelope).digest()
            self._imported_digest[transcript.scope] = envelope_digest
            result = {"scope": transcript.scope.hex(), "epoch": 1,
                      "envelope_digest": envelope_digest.hex()}
            self._cache_result(self._received, digest, (transcript_raw, envelope, parcel_signature, result))
            self._accepted.pop(digest, None)
            return dict(result)

    def sign_graffiti(self, category_scope: bytes, suffix: str) -> dict:
        _fixed(category_scope, 32, "category scope")
        if category_scope == OVERALL_SCOPE:
            raise Denied("category scope required")
        raw = GRAFFITI_PREFIX + _utf8_suffix(suffix)
        signatures = {}
        for name, scope in (("category", category_scope), ("overall", OVERALL_SCOPE)):
            _, key = self._checked_keys(scope)
            digest = graffiti_digest(raw, self.policy.chain_id, self.policy.application, scope, 1)
            der = key.sign(digest, ec.ECDSA(utils.Prehashed(hashes.SHA256())))
            r, s = utils.decode_dss_signature(der)
            s = min(s, P256_ORDER - s)
            signatures[name] = {"scope": scope.hex(), "signature": (r.to_bytes(32,"big") + s.to_bytes(32,"big")).hex()}
        return {"raw": raw.hex(), "epoch": 1, "signatures": signatures}
