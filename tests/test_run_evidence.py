"""Test-only keys check record replay; these are never live run evidence."""
from copy import deepcopy
import hashlib
from pathlib import Path
import sys
import unittest

from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, utils
from eth_utils import keccak

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from common.peer import FAMILIES, MemberState  # noqa: E402
from common.protocol import (PeerTranscript, acceptance_bytes, encode_transcript,
                             graffiti_digest)  # noqa: E402
from common.run_evidence import HistoricalReadUnavailable, verify_run  # noqa: E402


def hx(raw):
    return "0x" + raw.hex()


def pub(private, compressed=False):
    return private.public_key().public_bytes(
        serialization.Encoding.X962,
        serialization.PublicFormat.CompressedPoint if compressed
        else serialization.PublicFormat.UncompressedPoint,
    )


def raw_sign(private, digest):
    der = private.sign(digest, ec.ECDSA(utils.Prehashed(hashes.SHA256())))
    r, s = utils.decode_dss_signature(der)
    return r.to_bytes(32, "big") + s.to_bytes(32, "big")


def sample_run():
    """Fully synthetic crypto-valid record with intentionally absent chain proof."""
    roles = ("dstack", "pixel", "silabs")
    application = bytes.fromhex("21b45162c8016ef9faf90e79ef0e7def87ec9568")
    run_id = bytes([0x11]) * 32
    identities = {role: (bytes([i + 1]) * 32, bytes([i + 0x21]) * 32)
                  for i, role in enumerate(roles)}
    private = {
        "dstack": ec.derive_private_key(5, ec.SECP256K1()),
        "pixel": ec.derive_private_key(7, ec.SECP256R1()),
        "silabs": ec.derive_private_key(9, ec.SECP256R1()),
    }
    peers = []
    for a in roles:
        for b in roles:
            if a == b:
                continue
            t = PeerTranscript(
                11155111, application, run_id,
                identities[a][0], identities[b][0],
                identities[a][1], identities[b][1],
                hashlib.sha256(f"sender {a}->{b}".encode()).digest(),
                hashlib.sha256(f"recipient {a}->{b}".encode()).digest(),
                pub(ec.derive_private_key(17 + roles.index(a), ec.SECP256R1())),
                pub(ec.derive_private_key(27 + roles.index(b), ec.SECP256R1())),
                bytes([0x44]) * 32, 12345678, bytes(32), 1, 1900000000, 1,
            )
            wire = encode_transcript(t)
            sig = private[a].sign(wire, ec.ECDSA(hashes.SHA256()))
            if a != "dstack":
                r, s = utils.decode_dss_signature(sig)
                sig = r.to_bytes(32, "big") + s.to_bytes(32, "big")
            acceptance = private[b].sign(
                acceptance_bytes(t, identities[b][0], sig), ec.ECDSA(hashes.SHA256()))
            if b != "dstack":
                r, s = utils.decode_dss_signature(acceptance)
                acceptance = r.to_bytes(32, "big") + s.to_bytes(32, "big")
            peers.append({
                "sender": a, "recipient": b, "transcript": hx(wire),
                "peer_key": hx(pub(private[a], a == "dstack")),
                "signature": hx(sig),
                "acceptance_key": hx(pub(private[b], b == "dstack")),
                "acceptance_signature": hx(acceptance),
                "family": "secp256k1" if a == "dstack" else "p256",
                "encoding": "der" if a == "dstack" else "raw",
                "chain_evidence": {"test_only": True, "verified": True},
            })
    app_keys = {role: ec.derive_private_key(31 + i, ec.SECP256R1())
                for i, role in enumerate(roles)}
    overall = ec.derive_private_key(41, ec.SECP256R1())
    graffiti = []
    for role in roles:
        raw = b"No-OEM Graffiti: test " + role.encode()
        category = identities[role][1]
        graffiti.append({
            "participant": role, "raw": hx(raw),
            "category_key": hx(pub(app_keys[role])),
            "category_signature": hx(raw_sign(app_keys[role], graffiti_digest(
                raw, 11155111, application, category, 1))),
            "overall_key": hx(pub(overall)),
            "overall_signature": hx(raw_sign(overall, graffiti_digest(
                raw, 11155111, application, bytes(32), 1))),
            "chain_evidence": {"test_only": True, "verified": True},
        })
    return {
        "schema": "no-oem-run-evidence-v1", "chain_id": 11155111,
        "application": hx(application), "run_id": hx(run_id),
        "participants": {role: {"member_id": hx(identities[role][0]),
                                "category_id": hx(identities[role][1])}
                         for role in roles},
        "peer_decisions": peers, "graffiti": graffiti,
        "claims": {role: {"chain_evidence": {"test_only": True, "verified": True}}
                   for role in roles},
        "scope_actions": [
            *[{"participant": role, "action": "bootstrap",
               "scope": hx(identities[role][1]),
               "chain_evidence": {"test_only": True}}
              for role in roles],
            {"participant": "dstack", "action": "bootstrap",
             "scope": hx(bytes(32)), "chain_evidence": {"test_only": True}},
            *[{"participant": role, "action": "receipt", "scope": hx(bytes(32)),
               "chain_evidence": {"test_only": True}}
              for role in ("pixel", "silabs")],
        ],
    }, private, app_keys, overall


class _TestOnlyChainView:
    """A local test double, never an independent Sepolia or Pixel proof."""
    def __init__(self, record, app_keys, overall):
        self.record, self.app_keys, self.overall = record, app_keys, overall
        self.by_member = {}
        for role, participant in record["participants"].items():
            peer = next(p for p in record["peer_decisions"] if p["sender"] == role)
            self.by_member[bytes.fromhex(participant["member_id"][2:])] = (
                bytes.fromhex(participant["category_id"][2:]),
                keccak(bytes.fromhex(peer["peer_key"][2:])), role,
            )

    def resolve_active(self, member, transcript):
        category, key_hash, role = self.by_member[member]
        label = {"dstack": "NO_OEM_DSTACK_KMS_FAMILY_V1",
                 "pixel": "NO_OEM_PIXEL_STRONGBOX_FAMILY_V1",
                 "silabs": "NO_OEM_SILABS_SE_FAMILY_V1"}[role]
        family = keccak(text=label)
        assert family in FAMILIES
        return MemberState(member, category, family, key_hash, True)

    def application_key(self, result, scope, epoch):
        if scope == bytes(32):
            return pub(self.overall)
        return pub(self.app_keys[result["participant"]])


class RunEvidenceTests(unittest.TestCase):
    def test_historical_rpc_unavailable_is_missing_but_malformed_reply_fails(self):
        record, _, app_keys, overall = sample_run()
        for peer in record['peer_decisions']:
            peer['chain_evidence'] = {'block_hash': '0x' + '44' * 32}

        class Unavailable(_TestOnlyChainView):
            def resolve_active(self, member, transcript):
                raise HistoricalReadUnavailable('TLS RPC eth_call rejected historical block-hash read')

        class Malformed(_TestOnlyChainView):
            def resolve_active(self, member, transcript):
                raise ValueError('TLS RPC eth_call returned malformed hex')

        unavailable = verify_run(record, Unavailable(record, app_keys, overall))
        malformed = verify_run(record, Malformed(record, app_keys, overall))
        authority = lambda result: next(c for c in result.checks if c.name == 'peer[0] authority')
        self.assertEqual(authority(unavailable).status, 'MISSING')
        self.assertEqual(unavailable.status, 'INCOMPLETE')
        self.assertEqual(authority(malformed).status, 'FAIL')
        self.assertEqual(malformed.status, 'FAILED')

    def test_unsigned_decision_metadata_cannot_promote_local_acceptance(self):
        record, _, app_keys, overall = sample_run()
        for peer in record["peer_decisions"]:
            peer["decision_evidence"] = {"verified": True, "anything": 1}
        result = verify_run(record, _TestOnlyChainView(record, app_keys, overall))
        self.assertTrue(all(c.status == "MISSING" for c in result.checks
                            if c.name.endswith("local decision")))

        class NeverCallMissingReceipt(_TestOnlyChainView):
            def device_decision(self, *_args):
                raise AssertionError("missing acceptance must not call platform verifier")

        missing = deepcopy(record)
        del missing["peer_decisions"][0]["acceptance_signature"]
        checked = verify_run(missing, NeverCallMissingReceipt(missing, app_keys, overall))
        local = next(c for c in checked.checks
                     if c.name == "peer[0] local decision")
        self.assertEqual(local.status, "MISSING")

    def test_crypto_valid_synthetic_record_still_incomplete_without_chain_proof(self):
        record, _, _, _ = sample_run()
        result = verify_run(record)
        self.assertEqual(result.status, "INCOMPLETE")
        self.assertGreaterEqual(result.counts()["PASS"], 10)
        self.assertGreater(result.counts()["MISSING"], 0)
        self.assertFalse(any(c.status == "PASS" and "authority" in c.name
                             for c in result.checks))

    def test_changed_transcript_signature_context_and_graffiti_rejected(self):
        record, _, _, _ = sample_run()
        changed = deepcopy(record)
        changed["peer_decisions"][0]["signature"] = hx(bytes(64))
        self.assertEqual(verify_run(changed).status, "FAILED")
        changed = deepcopy(record)
        raw = bytearray.fromhex(changed["peer_decisions"][0]["transcript"][2:])
        raw[109] ^= 1  # recipient member
        changed["peer_decisions"][0]["transcript"] = hx(raw)
        self.assertEqual(verify_run(changed).status, "FAILED")
        changed = deepcopy(record)
        changed["graffiti"][0]["raw"] = hx(b"test dstack")
        self.assertEqual(verify_run(changed).status, "FAILED")
        changed = deepcopy(record)
        changed["graffiti"][0]["overall_signature"] = changed["graffiti"][0]["category_signature"]
        self.assertEqual(verify_run(changed).status, "FAILED")

    def test_authenticated_key_binding_rejects_forged_peer_key(self):
        record, _, app_keys, overall = sample_run()
        authority = _TestOnlyChainView(record, app_keys, overall)
        # A test-only chain view checks the adapter API, not a live run claim.
        self.assertTrue(any(c.status == "PASS" and "authority" in c.name
                            for c in verify_run(record, authority).checks))
        changed = deepcopy(record)
        other = ec.derive_private_key(55, ec.SECP256K1())
        p = changed["peer_decisions"][0]
        p["peer_key"] = hx(pub(other, True))
        wire = bytes.fromhex(p["transcript"][2:])
        p["signature"] = hx(other.sign(wire, ec.ECDSA(hashes.SHA256())))
        result = verify_run(changed, authority)
        self.assertEqual(result.status, "FAILED")
        self.assertTrue(any("peer key does not match" in c.detail for c in result.checks))

    def test_missing_edge_and_claim_not_completed(self):
        record, _, _, _ = sample_run()
        record["peer_decisions"].pop()
        record["claims"].pop("pixel")
        result = verify_run(record)
        self.assertEqual(result.status, "INCOMPLETE")
        self.assertTrue(any("silabs->pixel" in c.detail for c in result.checks))
        self.assertTrue(any(c.name == "claim[pixel]" and c.status == "MISSING"
                            for c in result.checks))

    def test_reused_challenge_and_wrong_scope_are_not_directed_acceptance(self):
        record, _, _, _ = sample_run()
        changed = deepcopy(record)
        first = changed["peer_decisions"][0]
        second = changed["peer_decisions"][1]
        second_t = bytearray.fromhex(second["transcript"][2:])
        first_t = bytes.fromhex(first["transcript"][2:])
        second_t[237:269] = first_t[237:269]  # same dstack sender challenge
        second["transcript"] = hx(second_t)
        self.assertEqual(verify_run(changed).status, "FAILED")
        changed = deepcopy(record)
        changed["scope_actions"][0]["scope"] = hx(bytes([0x77]) * 32)
        self.assertEqual(verify_run(changed).status, "FAILED")

    def test_second_proposal_is_not_recipient_acceptance(self):
        record, _, _, _ = sample_run()
        changed = deepcopy(record)
        changed["peer_decisions"][0]["acceptance_signature"] = (
            changed["peer_decisions"][0]["signature"])
        result = verify_run(changed)
        self.assertEqual(result.status, "FAILED")
        self.assertTrue(any(c.name == "peer[0] acceptance" and c.status == "FAIL"
                            for c in result.checks))
        changed = deepcopy(record)
        changed["peer_decisions"][0].pop("acceptance_signature")
        self.assertEqual(verify_run(changed).status, "INCOMPLETE")


if __name__ == "__main__":
    unittest.main()
