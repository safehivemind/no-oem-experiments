"""Synthetic wiring tests; test-double build verifier is not a live profile proof."""
from pathlib import Path
from unittest.mock import patch
import hashlib
import json
import re
import tempfile
import unittest
from types import SimpleNamespace

from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, utils
from eth_abi import encode as abi_encode
from eth_utils import keccak

from common.measured_peer_evidence import MeasuredPeerView
from common.measured_profile import REQUIRED_SOURCE, check_profile
from common.peer import MemberState
from common.protocol import (PeerTranscript, acceptance_bytes, public_p256,
                             encode_transcript, P256_ORDER)
from common.run_evidence import HistoricalReadUnavailable, MissingMeasuredEvidence
from tests.dstack.test_admission_offline import (
    APP, APP_ID, CATEGORY, KMS_ROOT, OWNER, DERIVED, fixture as dstack_fixture,
)
from tests.silabs.test_admission_offline import (
    AROT, APP as SILABS_APP, CATEGORY as SILABS_CATEGORY, FIXTURE as SILABS_FIXTURE,
    LIFECYCLE, REQUEST, ROOT_PIN, SESSION,
)
from common.dstack_admission import REQUEST_TYPES, _request_values


ROOT = Path(__file__).resolve().parents[1]


def hx(data):
    return "0x" + data.hex()


def raw_p256_signature(key, message):
    r, s = utils.decode_dss_signature(key.sign(message, ec.ECDSA(hashes.SHA256())))
    s = min(s, P256_ORDER - s)
    return r.to_bytes(32, "big") + s.to_bytes(32, "big")


class Chain:
    def __init__(self, member, category, key):
        self.member, self.category, self.key = member, category, key

    def resolve_active(self, member, _transcript):
        if member != self.member:
            raise ValueError("wrong member")
        return MemberState(member, self.category,
                           keccak(text="NO_OEM_DSTACK_KMS_FAMILY_V1"),
                           keccak(self.key), True)


class MeasuredPeerEvidenceTests(unittest.TestCase):
    def test_silabs_renewal_requires_signed_key_and_earlier_finalized_join(self):
        from common.silabs_admission import verify_admission_proof
        admitted = verify_admission_proof(
            SILABS_FIXTURE['proof'], expected_context=SILABS_FIXTURE['expectedContext'],
            application=SILABS_APP, category=SILABS_CATEGORY,
            root_fingerprint=ROOT_PIN, firmware_measurement=AROT,
            lifecycle=LIFECYCLE, evidence_time=REQUEST[6],
            request_abi=hx(abi_encode(REQUEST_TYPES, REQUEST)),
            session_public=hx(SESSION))
        signature = bytes([7]) * 65
        block_hash = bytes([8]) * 32
        renewal = {
            'proof': SILABS_FIXTURE['proof'],
            'expected_context': SILABS_FIXTURE['expectedContext'],
            'request_abi': hx(abi_encode(REQUEST_TYPES, REQUEST)),
            'session_public': hx(SESSION), 'member_signature': hx(signature),
            'transaction_hash': hx(bytes([9]) * 32),
            'receipt_block': 10, 'receipt_block_hash': hx(block_hash)}

        class FinalizedJoin:
            def _historical_transaction(self, _ref, _label):
                return {}, {'blockNumber': 10}, {}, block_hash, []

            def _execute(self, _tx, _block, _label):
                return (REQUEST, bytes.fromhex(SILABS_FIXTURE['proof'][2:]),
                        signature, b'', b'', admitted.context)

        pin = {'application': SILABS_APP, 'category': SILABS_CATEGORY,
               'root_fingerprint': ROOT_PIN, 'firmware_measurement': AROT,
               'lifecycle': LIFECYCLE, 'member_id': hx(admitted.member_id)}
        view = MeasuredPeerView(FinalizedJoin(), root=ROOT, pins={'silabs': pin},
                                admissions={'silabs': {'renewals': [renewal]}})
        view._silabs_renewal(admitted.member_id, SESSION,
                             SimpleNamespace(policy_block_number=11))
        with self.assertRaisesRegex(ValueError, 'before peer decision'):
            view._silabs_renewal(admitted.member_id, SESSION,
                                 SimpleNamespace(policy_block_number=9))
        renewal['proof'] = hx(bytes.fromhex(renewal['proof'][2:])[:-1] + b'\x00')
        with self.assertRaises(ValueError):
            view._silabs_renewal(admitted.member_id, SESSION,
                                 SimpleNamespace(policy_block_number=11))

    def test_pixel_profile_uses_replayed_boot_and_apk_signer_not_host_pin(self):
        boot, signer = bytes([0x31]) * 32, bytes([0x42]) * 32
        pin = {'profile_path': 'data/pixel-profile.json',
               'profile_sha256': '0x' + '55' * 32}
        view = MeasuredPeerView(None, root=ROOT, pins={'pixel': pin}, admissions={})
        view._admission_replays['pixel'] = SimpleNamespace(
            verified_boot_hash=boot, signing_cert_digest=signer)
        with patch('common.measured_peer_evidence.check_pixel_build_profile',
                   return_value='checked-profile') as replay:
            view._profile('pixel', boot)
            replay.assert_called_once_with(
                ROOT, pin['profile_path'], pin['profile_sha256'],
                measured_artifact=boot, admitted_signer_digest=signer)
            self.assertEqual(view.profile_results['pixel'], 'checked-profile')
            with self.assertRaisesRegex(ValueError, 'boot digest differs'):
                view._profile('pixel', bytes(32))
            replay.assert_called_once()
        del pin['profile_path']
        with self.assertRaises(MissingMeasuredEvidence):
            view._profile('pixel', boot)

    def test_historical_read_unavailable_does_not_mark_admission_invalid(self):
        class ClaimView:
            def claim(self, *_args):
                return dict(request_abi=b'', proof=b'', member_signature=b'',
                            context=b'', block_hash=b'', block_timestamp=0)

        view = MeasuredPeerView(ClaimView(), root=ROOT, pins={}, admissions={})
        with patch.object(view, '_admitted', side_effect=HistoricalReadUnavailable(
                'TLS RPC eth_call rejected historical block-hash read')):
            with self.assertRaises(HistoricalReadUnavailable):
                view.claim('pixel', {'chain_evidence': {}}, bytes(32))
        self.assertNotIn('pixel', view.admission_failures)

    def test_required_closure_covers_all_authored_build_inputs(self):
        docker = (ROOT / "dstack/Dockerfile").read_text()
        copied = {part for line in docker.splitlines() if line.startswith("COPY ")
                  for part in line.split()[1:-1]}
        self.assertLessEqual(copied, REQUIRED_SOURCE["dstack"])
        project = (ROOT / "silabs/rpc-client/fw/rpc_client.slcp").read_text()
        listed = {"silabs/rpc-client/fw/" + name for name in
                  re.findall(r"^\s*- path: (\S+)$", project, re.MULTILINE)
                  if name != "."}
        self.assertLessEqual(listed, REQUIRED_SOURCE["silabs"])

    def test_silabs_profile_keeps_arot_operator_binding_explicit(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            sources = {}
            for name in REQUIRED_SOURCE["silabs"]:
                path = root / name
                path.parent.mkdir(parents=True, exist_ok=True)
                path.write_bytes((ROOT / name).read_bytes())
                sources[name] = hashlib.sha256(path.read_bytes()).hexdigest()
            report = {"schema": "no-oem-peer-author-build-v1", "role": "silabs",
                      "source_sha256": sources, "measured_output": AROT,
                      "command": "synthetic signed build", "toolchain": "test-only",
                      "artifact": {"sha256": "0x" + "99" * 32, "path": None},
                      "measurement_relation": "operator_observed_signed_image_arot",
                      "signed_image_sha256": "0x" + "99" * 32}
            report_raw = (json.dumps(report, sort_keys=True) + "\n").encode()
            (root / "report.json").write_bytes(report_raw)
            profile = {"schema": "no-oem-measured-peer-profile-v1", "role": "silabs",
                       "measurement": AROT, "source_sha256": sources,
                       "author_build": {"path": "report.json",
                                        "sha256": hx(hashlib.sha256(report_raw).digest())}}
            profile_raw = (json.dumps(profile, sort_keys=True) + "\n").encode()
            (root / "profile.json").write_bytes(profile_raw)
            selected = hx(hashlib.sha256(profile_raw).digest())
            result = check_profile(root, "profile.json", selected, role="silabs",
                                   measured_artifact=bytes.fromhex(AROT[2:]))
            self.assertIn("operator-observed", result.assumption)
            self.assertEqual(result.independent_rebuild, "MISSING")
            with self.assertRaisesRegex(ValueError, "measurement differs"):
                check_profile(root, "profile.json", selected, role="silabs",
                              measured_artifact=bytes([1]) * 32)
            (root / "silabs/rpc-client/fw/protocol.c").write_text("tampered\n")
            with self.assertRaisesRegex(ValueError, "selected source differs"):
                check_profile(root, "profile.json", selected, role="silabs",
                              measured_artifact=bytes.fromhex(AROT[2:]))
            (root / "silabs/rpc-client/fw/protocol.c").write_bytes(
                (ROOT / "silabs/rpc-client/fw/protocol.c").read_bytes())
            report["measurement_relation"] = "self_asserted_verified"
            changed = (json.dumps(report, sort_keys=True) + "\n").encode()
            (root / "report.json").write_bytes(changed)
            with self.assertRaisesRegex(ValueError, "report differs"):
                check_profile(root, "profile.json", selected, role="silabs",
                              measured_artifact=bytes.fromhex(AROT[2:]))

    def test_raw_silabs_eat_replays_but_build_gap_remains_missing(self):
        from common.silabs_admission import verify_admission_proof
        admission = verify_admission_proof(
            SILABS_FIXTURE["proof"], expected_context=SILABS_FIXTURE["expectedContext"],
            application=SILABS_APP, category=SILABS_CATEGORY,
            root_fingerprint=ROOT_PIN, firmware_measurement=AROT,
            lifecycle=LIFECYCLE, evidence_time=REQUEST[6],
            request_abi=abi_encode(REQUEST_TYPES, REQUEST),
            session_public=SESSION)
        pins = {"silabs": {"application": SILABS_APP, "category": SILABS_CATEGORY,
                           "member_id": hx(admission.member_id),
                           "root_fingerprint": ROOT_PIN, "firmware_measurement": AROT,
                           "lifecycle": LIFECYCLE}}
        evidence = {"silabs": {"proof": SILABS_FIXTURE["proof"],
                               "expected_context": SILABS_FIXTURE["expectedContext"],
                               "request_abi": hx(abi_encode(REQUEST_TYPES, REQUEST)),
                               "session_public": hx(SESSION)}}
        view = MeasuredPeerView(object(), root=ROOT, pins=pins, admissions=evidence)
        member, key, measurement = view._admitted("silabs")
        self.assertEqual((member, key, measurement),
                         (admission.member_id, SESSION, bytes.fromhex(AROT[2:])))

        class FinalizedClaim:
            def __init__(self, replay):
                self.replay = replay

            def claim(self, role, entry, selected_member):
                self.called = (role, entry, selected_member)
                return self.replay

        request_abi = abi_encode(REQUEST_TYPES, REQUEST)
        replay = {"request_abi": request_abi,
                  "proof": bytes.fromhex(SILABS_FIXTURE["proof"][2:]),
                  "member_signature": bytes(64),
                  "context": bytes.fromhex(SILABS_FIXTURE["expectedContext"][2:]),
                  "block_hash": bytes([0x45]) * 32, "block_timestamp": 1790195342}
        chain = FinalizedClaim(replay)
        selected = MeasuredPeerView(chain, root=ROOT, pins=pins, admissions=evidence)
        selected.claim("silabs", {"chain_evidence": {"transaction_hash": "test-only"}},
                       admission.member_id)
        self.assertIn("silabs", selected.admission_results)
        self.assertEqual(chain.called[2], admission.member_id)
        changed = FinalizedClaim(dict(replay, proof=bytes(len(replay["proof"]))))
        with self.assertRaisesRegex(ValueError, "Request/proof differs"):
            MeasuredPeerView(changed, root=ROOT, pins=pins,
                             admissions=evidence).claim("silabs", {}, admission.member_id)
        changed_action = list(REQUEST)
        changed_action[0] = 1 if REQUEST[0] == 0 else 0
        changed = FinalizedClaim(dict(replay, request_abi=abi_encode(
            REQUEST_TYPES, changed_action)))
        with self.assertRaisesRegex(ValueError, "Request/proof differs"):
            MeasuredPeerView(changed, root=ROOT, pins=pins,
                             admissions=evidence).claim("silabs", {}, admission.member_id)
        changed = FinalizedClaim(dict(replay, context=bytes(32)))
        with self.assertRaisesRegex(ValueError, "context differs"):
            MeasuredPeerView(changed, root=ROOT, pins=pins,
                             admissions=evidence).claim("silabs", {}, admission.member_id)
        missing = MeasuredPeerView(FinalizedClaim(None), root=ROOT,
                                   pins=pins, admissions=evidence)
        with self.assertRaisesRegex(MissingMeasuredEvidence, "finalized execute"):
            missing.claim("silabs", {}, admission.member_id)
        no_proof = MeasuredPeerView(FinalizedClaim(replay), root=ROOT,
                                    pins=pins, admissions={})
        with self.assertRaisesRegex(MissingMeasuredEvidence, "independent pins/raw admission"):
            no_proof.claim("silabs", {}, admission.member_id)
        self.assertFalse(no_proof.admission_results)
        with self.assertRaisesRegex(MissingMeasuredEvidence, "source/build profile"):
            view._profile("silabs", measurement)
        changed = dict(evidence["silabs"], session_public=hx(public_p256(
            ec.derive_private_key(101, ec.SECP256R1()))))
        with self.assertRaises(ValueError):
            MeasuredPeerView(object(), root=ROOT, pins=pins,
                             admissions={"silabs": changed})._admitted("silabs")

    @patch("tools.verify_dstack_quote.verify_capture", return_value={"status": "PASS"})
    def test_signed_dstack_acceptance_requires_raw_admission_quote_and_build(self, quote):
        request, response = dstack_fixture()
        member = keccak(abi_encode(["bytes32", "bytes32"], [CATEGORY, keccak(DERIVED)]))
        sender = ec.derive_private_key(19, ec.SECP256R1())
        sender_public = public_p256(sender)
        t = PeerTranscript(11155111, APP, bytes([0x22]) * 32,
                           bytes([0x31]) * 32, member,
                           bytes([0x32]) * 32, CATEGORY,
                           bytes([0x33]) * 32, bytes([0x34]) * 32,
                           public_p256(ec.derive_private_key(21, ec.SECP256R1())),
                           public_p256(ec.derive_private_key(23, ec.SECP256R1())),
                           bytes([0x44]) * 32, 100, bytes(32), 1, 1900000000, 1)
        signature = raw_p256_signature(sender, encode_transcript(t))
        acceptance = ec.derive_private_key(1, ec.SECP256K1()).sign(
            acceptance_bytes(t, member, signature), ec.ECDSA(hashes.SHA256()))
        pins = {"dstack": {"application": hx(APP), "category": hx(CATEGORY),
                           "owner": hx(OWNER), "app_id": hx(APP_ID),
                           "compose_hash": "0x" + "55" * 32,
                           "kms_root": hx(KMS_ROOT), "member_id": hx(member),
                           "quote": {"attestation": "dstack/agent.py",
                                     "collateral": "dstack/agent.py", "compose": "dstack/agent.py",
                                     "prelaunch": "dstack/agent.py", "boot_baseline": "dstack/agent.py",
                                     "verified_at_unix": 1, "app_id": hx(APP_ID),
                                     "compose_hash": "0x" + "55" * 32,
                                     "os_image_hash": "0x" + "66" * 32,
                                     "image": "fixture@sha256:" + "77" * 32}}}
        evidence = {"dstack": {"request": request, "response": response}}
        chain = Chain(member, CATEGORY, DERIVED)
        decision = {"acceptance_key": hx(DERIVED), "signature": hx(signature),
                    "acceptance_signature": hx(acceptance)}
        view = MeasuredPeerView(chain, root=ROOT, pins=pins, admissions=evidence)
        with self.assertRaisesRegex(MissingMeasuredEvidence, "source/build profile"):
            view.device_decision(decision, t, "dstack")
        self.assertTrue(quote.called)
        with tempfile.TemporaryDirectory() as temp:
            selected_root = Path(temp)
            sources = {}
            for name in REQUIRED_SOURCE["dstack"]:
                path = selected_root / name
                path.parent.mkdir(parents=True, exist_ok=True)
                path.write_bytes((ROOT / name).read_bytes())
                sources[name] = hashlib.sha256(path.read_bytes()).hexdigest()
            report = {"schema": "no-oem-peer-author-build-v1", "role": "dstack",
                      "source_sha256": sources, "measured_output": "0x" + "77" * 32,
                      "command": "synthetic fixture build", "toolchain": "test-only",
                      "artifact": {"sha256": "0x" + "88" * 32, "path": None},
                      "measurement_relation": "oci_manifest_digest_in_quote_compose",
                      "registry_manifest_digest": "0x" + "77" * 32}
            report_raw = (json.dumps(report, sort_keys=True) + "\n").encode()
            (selected_root / "report.json").write_bytes(report_raw)
            profile = {"schema": "no-oem-measured-peer-profile-v1", "role": "dstack",
                       "measurement": "0x" + "77" * 32, "source_sha256": sources,
                       "author_build": {"path": "report.json",
                                        "sha256": hx(hashlib.sha256(report_raw).digest())}}
            profile_raw = (json.dumps(profile, sort_keys=True) + "\n").encode()
            (selected_root / "profile.json").write_bytes(profile_raw)
            pins["dstack"]["profile_path"] = "profile.json"
            pins["dstack"]["profile_sha256"] = hx(hashlib.sha256(profile_raw).digest())
            result = check_profile(selected_root, "profile.json", pins["dstack"]["profile_sha256"],
                                   role="dstack", measured_artifact=bytes([0x77]) * 32)
            self.assertEqual((result.source_integrity, result.author_records,
                              result.artifact_byte_integrity, result.independent_rebuild),
                             ("PASS", "CONSISTENT", "MISSING", "MISSING"))
            incomplete = dict(profile, source_sha256={
                name: digest for name, digest in sources.items()
                if name != "dstack/participant.py"})
            incomplete_raw = (json.dumps(incomplete, sort_keys=True) + "\n").encode()
            (selected_root / "incomplete.json").write_bytes(incomplete_raw)
            with self.assertRaisesRegex(ValueError, "source closure absent"):
                check_profile(selected_root, "incomplete.json",
                              hx(hashlib.sha256(incomplete_raw).digest()),
                              role="dstack", measured_artifact=bytes([0x77]) * 32)
            view = MeasuredPeerView(chain, root=selected_root, pins=pins, admissions=evidence)
            view.device_decision(decision, t, "dstack")
            executed = {"request_abi": abi_encode(REQUEST_TYPES, _request_values(request)),
                        "proof": bytes.fromhex(response["proof"][2:]),
                        "member_signature": bytes.fromhex(response["member_signature"][2:]),
                        "context": bytes.fromhex(response["context"][2:]),
                        "block_hash": bytes([0x45]) * 32, "block_timestamp": 1790195342}

            class FinalizedClaim:
                def claim(self, role, entry, selected_member):
                    self.called = (role, entry, selected_member)
                    return executed

            claim_chain = FinalizedClaim()
            bound = MeasuredPeerView(claim_chain, root=selected_root,
                                     pins=pins, admissions=evidence)
            bound.claim("dstack", {}, member)
            self.assertIn("dstack", bound.admission_results)
            self.assertEqual(claim_chain.called[2], member)
            changed_claim = FinalizedClaim()
            changed_claim.claim = lambda *_: dict(
                executed, member_signature=bytes(len(executed["member_signature"])))
            with self.assertRaisesRegex(ValueError, "member signature differs"):
                MeasuredPeerView(changed_claim, root=selected_root,
                                 pins=pins, admissions=evidence).claim("dstack", {}, member)
            changed = dict(decision, acceptance_signature=hx(acceptance[:-1] + b"\x00"))
            with self.assertRaises(ValueError):
                view.device_decision(changed, t, "dstack")
            (selected_root / "dstack/participant.py").write_text("tampered\n")
            with self.assertRaisesRegex(ValueError, "selected source differs"):
                view.device_decision(decision, t, "dstack")
            (selected_root / "dstack/participant.py").write_bytes(
                (ROOT / "dstack/participant.py").read_bytes())
            (selected_root / "dstack/adapter-runtime.json").write_text("{}\n")
            with self.assertRaisesRegex(ValueError, "selected source differs"):
                view.device_decision(decision, t, "dstack")
        with self.assertRaisesRegex(MissingMeasuredEvidence, "pixel"):
            view.device_decision(dict(decision, acceptance_key=hx(sender_public)), t, "pixel")


if __name__ == "__main__":
    unittest.main()
