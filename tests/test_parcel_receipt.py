"""Synthetic public cross-platform vectors; no device or chain claim."""
import hashlib
import json
from pathlib import Path
import unittest
from eth_utils import keccak

from common.parcel_receipt import (
    PARCEL_RECEIPT_DOMAIN, PARCEL_RECEIPT_SIZE, parcel_receipt_bytes,
    verify_donor_parcel_signature,
)
from common.protocol import (PeerTranscript, acceptance_bytes, decode_transcript,
                             encode_transcript, verify_acceptance_signature,
                             verify_identity_signature)
from common.peer import MemberState
from common.run_evidence import MissingMeasuredEvidence, TlsHistoricalPeerView


FIXTURE = json.loads((Path(__file__).resolve().parents[1] /
                      "fixtures/parcel-receipt-v1.json").read_text())


def raw(value):
    return bytes.fromhex(value[2:])


class ParcelReceiptTests(unittest.TestCase):
    def test_historical_reviewer_binds_signed_parcel_to_action3(self):
        case = FIXTURE["cases"][0]
        t = decode_transcript(raw(case["transcript"]))
        view = TlsHistoricalPeerView.__new__(TlsHistoricalPeerView)
        view.address = "0x" + t.application.hex()
        view.run_id = t.run_id
        view.categories = {
            "dstack": {"category": "0x" + t.sender_category.hex()},
            "pixel": {"category": "0x" + t.recipient_category.hex()},
        }
        members = {
            t.sender_member: MemberState(t.sender_member, t.sender_category,
                keccak(text="NO_OEM_DSTACK_KMS_FAMILY_V1"),
                keccak(raw(case["sender_public_key"])), True),
            t.recipient_member: MemberState(t.recipient_member, t.recipient_category,
                keccak(text="NO_OEM_PIXEL_STRONGBOX_FAMILY_V1"),
                keccak(raw(case["recipient_public_key"])), True),
        }
        view.resolve_active = lambda member, transcript: members[member]
        checked = []
        view.scope_action = lambda entry, member, scope: checked.append((entry, member, scope))
        transfer = {
            "sender": "dstack", "recipient": "pixel",
            "transcript": case["transcript"],
            "peer_key": case["sender_public_key"],
            "signature": case["sender_signature"],
            "acceptance_key": case["recipient_public_key"],
            "acceptance_signature": case["recipient_acceptance_signature"],
            "parcel_signature": case["parcel_signature"],
            "envelope": case["envelope"],
            "envelope_digest": case["envelope_digest"],
        }
        entry = {"participant": "pixel", "action": "receipt",
                 "envelope": case["envelope"],
                 "envelope_digest": case["envelope_digest"],
                 "transfer_evidence": transfer}
        result = view.transfer_public(entry, t.recipient_member, t.scope)
        self.assertEqual(result["digest"], raw(case["envelope_digest"]))
        self.assertEqual(checked, [(entry, t.recipient_member, t.scope)])
        with self.assertRaises(MissingMeasuredEvidence):
            view.scope_transfer(entry, t.recipient_member, t.scope)
        altered = dict(entry, transfer_evidence=dict(transfer, parcel_signature="0x" + "00" * 71))
        with self.assertRaisesRegex(ValueError, "donor DER signature"):
            view.transfer_public(altered, t.recipient_member, t.scope)
        altered = dict(entry, envelope_digest="0x" + "00" * 32)
        with self.assertRaisesRegex(ValueError, "differs from finalized"):
            view.transfer_public(altered, t.recipient_member, t.scope)

    def test_public_k1_and_p256_vectors(self):
        self.assertEqual(PARCEL_RECEIPT_DOMAIN, b"No-OEM donor parcel receipt v1")
        self.assertEqual(len(PARCEL_RECEIPT_DOMAIN), 30)
        self.assertEqual(len(FIXTURE["cases"]), 2)
        for case in FIXTURE["cases"]:
            with self.subTest(donor=case["donor"]):
                t = decode_transcript(raw(case["transcript"]))
                donor_key = raw(case["sender_public_key"])
                donor_sig = raw(case["sender_signature"])
                recipient_key = raw(case["recipient_public_key"])
                acceptance = raw(case["recipient_acceptance_signature"])
                envelope = raw(case["envelope"])
                family, encoding = case["donor_family"], case["donor_encoding"]
                self.assertEqual(len(encode_transcript(t)), 520)
                self.assertEqual(len(acceptance_bytes(t, t.recipient_member, donor_sig)), 121)
                self.assertTrue(verify_identity_signature(t, donor_key, donor_sig,
                                                          family, encoding))
                self.assertTrue(verify_acceptance_signature(
                    t, t.recipient_member, donor_sig, acceptance, recipient_key,
                    "p256", "raw"))
                self.assertEqual(len(envelope), 60)
                self.assertEqual(hashlib.sha256(envelope).digest(), raw(case["envelope_digest"]))
                preimage = parcel_receipt_bytes(t, envelope, acceptance)
                self.assertEqual(len(preimage), PARCEL_RECEIPT_SIZE)
                self.assertEqual(preimage, raw(case["preimage"]))
                self.assertEqual(hashlib.sha256(preimage).digest(), raw(case["preimage_sha256"]))
                self.assertTrue(verify_donor_parcel_signature(
                    t, envelope, acceptance, raw(case["parcel_signature"]),
                    donor_key, family, encoding))

    def test_exact_envelope_acceptance_and_context_are_signed(self):
        case = FIXTURE["cases"][0]
        t, envelope = raw(case["transcript"]), raw(case["envelope"])
        acceptance = raw(case["recipient_acceptance_signature"])
        signature, key = raw(case["parcel_signature"]), raw(case["sender_public_key"])
        changed_envelope = bytes((envelope[0] ^ 1,)) + envelope[1:]
        self.assertFalse(verify_donor_parcel_signature(
            t, changed_envelope, acceptance, signature, key, "secp256k1", "der"))
        changed_acceptance = acceptance[:-1] + bytes((acceptance[-1] ^ 1,))
        self.assertFalse(verify_donor_parcel_signature(
            t, envelope, changed_acceptance, signature, key, "secp256k1", "der"))
        altered = bytearray(t)
        altered[-2] ^= 1  # expiry byte; still a canonical action-2 transcript
        self.assertFalse(verify_donor_parcel_signature(
            bytes(altered), envelope, acceptance, signature, key, "secp256k1", "der"))
        self.assertNotEqual(parcel_receipt_bytes(t, envelope, acceptance),
                            b"No-OEM peer acceptance v1" + raw(case["preimage"])[30:])

    def test_width_action_and_signature_profile_rejections(self):
        case = FIXTURE["cases"][1]
        t, envelope = raw(case["transcript"]), raw(case["envelope"])
        acceptance = raw(case["recipient_acceptance_signature"])
        signature, key = raw(case["parcel_signature"]), raw(case["sender_public_key"])
        with self.assertRaisesRegex(ValueError, "60 bytes"):
            parcel_receipt_bytes(t, envelope[:-1], acceptance)
        peer = PeerTranscript(**{**decode_transcript(t).__dict__, "action": 1})
        with self.assertRaisesRegex(ValueError, "action-2"):
            parcel_receipt_bytes(peer, envelope, acceptance)
        with self.assertRaisesRegex(ValueError, "profile"):
            verify_donor_parcel_signature(t, envelope, acceptance, signature, key,
                                          "secp256k1", "raw")
        with self.assertRaisesRegex(ValueError, "low-S"):
            verify_donor_parcel_signature(t, envelope, acceptance, bytes(64), key,
                                          "p256", "raw")
        self.assertFalse(verify_donor_parcel_signature(t, envelope, acceptance,
                                                       bytes([1]) + signature[1:], key,
                                                       "p256", "raw"))


if __name__ == "__main__":
    unittest.main()
