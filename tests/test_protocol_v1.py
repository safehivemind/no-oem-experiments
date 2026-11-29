"""Cross-language reference vectors for the frozen No-OEM peer wire v1."""

from dataclasses import replace
import hashlib
import json
from pathlib import Path
import sys
import unittest

from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, utils

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from common.protocol import (  # noqa: E402
    ACCEPTANCE_DOMAIN, ACTION_PEER, ACTION_TRANSFER, PeerTranscript, ScopeContext,
    TRANSCRIPT_SIZE, acceptance_bytes, verify_acceptance_signature,
    decode_transcript, derive_scope_keypair, derive_scope_public_keys,
    encode_transcript, graffiti_digest,
    open_scope_seed, possession_message, public_p256, seal_scope_seed,
    transcript_hash, verify_identity_signature,
)


FIXTURE = json.loads((Path(__file__).resolve().parents[1] /
                      "fixtures/protocol-v1.json").read_text())


def transcript():
    binary = {"application", "run_id", "sender_member", "recipient_member",
              "sender_category", "recipient_category", "sender_challenge",
              "recipient_challenge", "sender_ephemeral", "recipient_ephemeral",
              "policy_block_hash", "scope"}
    fields = {k: bytes.fromhex(v) if k in binary else v
              for k, v in FIXTURE["fields"].items()}
    return PeerTranscript(**fields)


class ProtocolV1Tests(unittest.TestCase):
    def setUp(self):
        self.t = transcript()
        self.seed = bytes.fromhex(FIXTURE["test_only_scope_seed_hex"])
        self.sender = ec.derive_private_key(FIXTURE["test_only_sender_ephemeral_scalar"],
                                            ec.SECP256R1())
        self.recipient = ec.derive_private_key(FIXTURE["test_only_recipient_ephemeral_scalar"],
                                               ec.SECP256R1())
        self.envelope = bytes.fromhex(FIXTURE["envelope_hex"])

    def test_fixed_canonical_transcript(self):
        encoded = encode_transcript(self.t)
        self.assertEqual(len(encoded), TRANSCRIPT_SIZE)
        self.assertEqual(encoded.hex(), FIXTURE["encoded_hex"])
        self.assertEqual(transcript_hash(self.t).hex(), FIXTURE["transcript_sha256"])
        self.assertEqual(decode_transcript(encoded), self.t)
        for wrong in (encoded[1:], encoded + b"\0", b"x" + encoded[1:]):
            with self.assertRaises(ValueError):
                decode_transcript(wrong)

    def test_identity_signatures_bind_both_challenges_and_recipient(self):
        p256 = bytes.fromhex(FIXTURE["identity_p256_public_hex"])
        k1 = bytes.fromhex(FIXTURE["identity_k1_public_hex"])
        der = bytes.fromhex(FIXTURE["identity_p256_signature_der_hex"])
        raw = bytes.fromhex(FIXTURE["identity_p256_signature_raw_hex"])
        k1_der = bytes.fromhex(FIXTURE["identity_k1_signature_der_hex"])
        self.assertTrue(verify_identity_signature(self.t, p256, der, "p256"))
        self.assertTrue(verify_identity_signature(self.t, p256, raw, "p256", "raw"))
        self.assertTrue(verify_identity_signature(self.t, k1, k1_der, "secp256k1"))
        for changed in (
            replace(self.t, sender_challenge=b"\x01" * 32),
            replace(self.t, recipient_challenge=b"\x02" * 32),
            replace(self.t, recipient_member=b"\x03" * 32),
            replace(self.t, action=ACTION_PEER),
        ):
            self.assertFalse(verify_identity_signature(changed, p256, der, "p256"))

    def test_seed_transfer_and_purpose_separation(self):
        self.assertEqual(seal_scope_seed(self.t, self.sender, self.seed,
                         bytes.fromhex(FIXTURE["test_only_nonce_hex"])), self.envelope)
        self.assertEqual(open_scope_seed(self.t, self.recipient, self.envelope), self.seed)
        custody = derive_scope_keypair(self.seed, self.t, "custody")
        app = derive_scope_keypair(self.seed, self.t, "application")
        self.assertEqual(public_p256(custody).hex(), FIXTURE["custody_public_hex"])
        self.assertEqual(public_p256(app).hex(), FIXTURE["application_public_hex"])
        self.assertNotEqual(public_p256(custody), public_p256(app))
        first_holder = ScopeContext(self.t.chain_id, self.t.application, self.t.scope)
        self.assertEqual(derive_scope_public_keys(self.seed, first_holder),
                         (public_p256(custody), public_p256(app)))
        with self.assertRaises(ValueError):
            derive_scope_public_keys(self.seed, replace(first_holder, epoch=2))
        with self.assertRaises(ValueError):
            derive_scope_public_keys(bytes(32), first_holder)

    def test_transfer_rejects_wrong_context_key_and_tamper(self):
        for changed in (
            replace(self.t, recipient_member=b"\x01" * 32),
            replace(self.t, recipient_challenge=b"\x02" * 32),
            replace(self.t, policy_block_hash=b"\x03" * 32),
            replace(self.t, scope=b"\x04" * 32, sender_category=b"\x04" * 32,
                    recipient_category=b"\x04" * 32),
        ):
            with self.assertRaises(Exception):
                open_scope_seed(changed, self.recipient, self.envelope)
        with self.assertRaises(ValueError):
            open_scope_seed(self.t, ec.derive_private_key(8, ec.SECP256R1()), self.envelope)
        altered = bytearray(self.envelope)
        altered[-1] ^= 1
        with self.assertRaises(Exception):
            open_scope_seed(self.t, self.recipient, bytes(altered))
        with self.assertRaises(ValueError):
            encode_transcript(replace(self.t, epoch=2))
        with self.assertRaises(ValueError):
            encode_transcript(replace(self.t, scope=b"\x04" * 32))
        with self.assertRaises(ValueError):
            seal_scope_seed(self.t, self.sender, bytes(32), bytes(12))

    def test_graffiti_and_possession_digest(self):
        raw = bytes.fromhex(FIXTURE["graffiti_raw_hex"])
        self.assertTrue(raw.startswith(b"No-OEM Graffiti: "))
        self.assertEqual(graffiti_digest(raw, self.t.chain_id, self.t.application,
                         self.t.scope, 1).hex(), FIXTURE["graffiti_digest_hex"])
        context = bytes.fromhex(FIXTURE["possession_context_hash_hex"])
        pop = possession_message(context)
        self.assertEqual(pop.hex(), FIXTURE["possession_raw_hex"])
        self.assertEqual(graffiti_digest(pop, self.t.chain_id, self.t.application,
                         self.t.scope, 1).hex(), FIXTURE["possession_digest_hex"])
        self.assertNotEqual(graffiti_digest(raw, self.t.chain_id, self.t.application,
                            self.t.scope, 1), graffiti_digest(raw + b"!", self.t.chain_id,
                                                               self.t.application, self.t.scope, 1))
        self.assertNotEqual(graffiti_digest(raw, self.t.chain_id, self.t.application,
                            self.t.scope, 1), graffiti_digest(raw, self.t.chain_id,
                                                               self.t.application, bytes(32), 1))


    def test_recipient_acceptance_receipt_binds_verified_peer_signature(self):
        peer_signature = bytes.fromhex(FIXTURE["identity_k1_signature_der_hex"])
        recipient = self.t.recipient_member
        expected = (ACCEPTANCE_DOMAIN + bytes.fromhex(FIXTURE["transcript_sha256"])
                    + recipient + hashlib.sha256(peer_signature).digest())
        self.assertEqual(len(ACCEPTANCE_DOMAIN), 25)
        self.assertEqual(len(expected), 121)
        self.assertEqual(acceptance_bytes(self.t, recipient, peer_signature), expected)

        p256 = ec.derive_private_key(13, ec.SECP256R1())  # test-only
        public = p256.public_key().public_bytes(
            serialization.Encoding.X962, serialization.PublicFormat.UncompressedPoint)
        der = p256.sign(expected, ec.ECDSA(hashes.SHA256()))
        r, s = utils.decode_dss_signature(der)
        raw = r.to_bytes(32, "big") + s.to_bytes(32, "big")
        self.assertTrue(verify_acceptance_signature(
            self.t, recipient, peer_signature, raw, public, "p256", "raw"))
        self.assertFalse(verify_acceptance_signature(
            self.t, recipient, peer_signature + b"x", raw, public, "p256", "raw"))
        self.assertFalse(verify_acceptance_signature(
            replace(self.t, sender_challenge=b"\x01" * 32), recipient,
            peer_signature, raw, public, "p256", "raw"))
        self.assertNotEqual(acceptance_bytes(self.t, self.t.sender_member,
                                             peer_signature), expected)
        with self.assertRaises(ValueError):
            acceptance_bytes(self.t, bytes([0xee]) * 32, peer_signature)
        with self.assertRaises(ValueError):
            acceptance_bytes(self.t, recipient, b"")

        k1 = ec.derive_private_key(17, ec.SECP256K1())  # test-only
        k1_public = k1.public_key().public_bytes(
            serialization.Encoding.X962, serialization.PublicFormat.CompressedPoint)
        k1_der = k1.sign(expected, ec.ECDSA(hashes.SHA256()))
        self.assertTrue(verify_acceptance_signature(
            self.t, recipient, peer_signature, k1_der, k1_public, "secp256k1"))


if __name__ == "__main__":
    unittest.main()
