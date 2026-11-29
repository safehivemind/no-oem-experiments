"""Platform-proof gate for signed local peer and exact-parcel decisions.

The chain view authenticates historical member/session-key state. This wrapper
replays raw dstack/SiLabs admission proofs and the dstack quote; Pixel remains
missing until its StrongBox/OTA proof replay exists. A separate reviewer-owned
binary/source verifier is required before any local device-path PASS. A JSON
``verified`` flag or courier response never satisfies that boundary.
"""
from __future__ import annotations

from pathlib import Path

from eth_abi import encode as abi_encode
from eth_utils import keccak

from common.dstack_admission import REQUEST_TYPES, _request_values, verify_admission_response
from common.measured_profile import MissingProfileEvidence, check_profile
from common.pixel_build_profile import check_pixel_build_profile
from common.pixel_admission import verify_pixel_admission_proof
from common.pixel_cache_history import replay_pixel_cache
from common.protocol import PeerTranscript, verify_acceptance_signature
from common.run_evidence import HistoricalReadUnavailable, MissingMeasuredEvidence, ROLES
from common.peer import FAMILIES
from common.silabs_admission import request_valid_until, verify_admission_proof


def raw(value, size: int, label: str) -> bytes:
    if not isinstance(value, str) or not value.startswith("0x"):
        raise ValueError(label + " must be 0x hex")
    try:
        data = bytes.fromhex(value[2:])
    except ValueError as exc:
        raise ValueError(label + " invalid hex") from exc
    if len(data) != size:
        raise ValueError(label + " wrong width")
    return data


class MeasuredPeerView:
    """Compose a historical chain view with independently selected platform proof.

    ``pins`` and ``admissions`` are reviewer inputs independent of the courier
    record. Pins select the approved app/member/category/roots/measurements;
    admissions contain raw Request/proof/quote evidence, not status booleans.
    """

    def __init__(self, chain_view, *, root: Path, pins: dict, admissions: dict,
                 run: dict | None = None):
        self.chain = chain_view
        self.root = root.resolve()
        self.pins = pins
        self.admissions = admissions
        self.run = run
        self._bound = {}
        self._admission_replays = {}
        self._claim_executions = {}
        self.admission_results = {}
        self.admission_failures = {}
        self.profile_results = {}

    def __getattr__(self, name):
        return getattr(self.chain, name)

    def _path(self, value: str) -> Path:
        if not isinstance(value, str):
            raise ValueError("evidence path invalid")
        path = (self.root / value).resolve()
        if not path.is_relative_to(self.root) or path.is_symlink() or not path.is_file():
            raise MissingMeasuredEvidence("selected raw platform evidence file absent")
        return path

    def _quote(self, pin: dict) -> bytes:
        quote = pin.get("quote")
        if not isinstance(quote, dict):
            raise MissingMeasuredEvidence("dstack raw TDX quote/collateral absent")
        needed = ("attestation", "collateral", "boot_baseline",
                  "verified_at_unix", "app_id", "compose_hash", "os_image_hash", "image")
        if any(quote.get(k) is None for k in needed):
            raise MissingMeasuredEvidence("dstack raw quote replay input absent")
        if (raw(quote["app_id"], 20, "quoted app ID") != raw(pin.get("app_id"), 20, "selected app ID")
                or raw(quote["compose_hash"], 32, "quoted compose") !=
                raw(pin.get("compose_hash"), 32, "selected compose")):
            raise ValueError("dstack quote differs from selected app/compose")
        from tools.verify_dstack_quote import verify_capture
        result = verify_capture(
            self._path(quote["attestation"]), self._path(quote["collateral"]),
            verified_at=quote["verified_at_unix"], app_id=quote["app_id"],
            compose_hash=quote["compose_hash"], os_image_hash=quote["os_image_hash"],
            boot_baseline_path=self._path(quote["boot_baseline"]),
            device_id=pin.get("device_id"))
        if result.get("status") != "PASS":
            raise ValueError("dstack TDX quote replay failed")
        image = quote["image"]
        if not isinstance(image, str) or "@sha256:" not in image:
            raise ValueError("dstack selected image digest absent")
        return raw("0x" + image.rsplit("@sha256:", 1)[1], 32, "selected dstack image digest")

    def _admitted(self, role: str) -> tuple[bytes, bytes, bytes]:
        if role in self._bound:
            return self._bound[role]
        pin, evidence = self.pins.get(role), self.admissions.get(role)
        if not isinstance(pin, dict) or not isinstance(evidence, dict):
            raise MissingMeasuredEvidence(role + " independent pins/raw admission absent")
        if role == "pixel":
            if not isinstance(self.run, dict) or not isinstance(self.run.get("claims"), dict):
                raise MissingMeasuredEvidence("Pixel finalized Claim reference absent")
            entry = self.run["claims"].get("pixel")
            if not isinstance(entry, dict) or not isinstance(entry.get("chain_evidence"), dict):
                raise MissingMeasuredEvidence("Pixel finalized Claim reference absent")
            selected_member = raw(pin.get("member_id"), 32, "selected Pixel member")
            executed = self._claim_execution("pixel", entry, selected_member)
            if evidence.get("proof") is None:
                raise MissingMeasuredEvidence("Pixel raw two-chain admission proof absent")
            proof = raw(evidence["proof"], len(executed["proof"]), "Pixel proof")
            if proof != executed["proof"]:
                raise ValueError("Pixel raw proof differs from finalized execute")
            try:
                cache = replay_pixel_cache(
                    self.chain, root=self.root, pin=pin, proof=proof,
                    block_hash=executed["block_hash"],
                    block_timestamp=executed["block_timestamp"])
            except MissingProfileEvidence as exc:
                raise MissingMeasuredEvidence(str(exc)) from exc
            admission = verify_pixel_admission_proof(
                proof, expected_context=executed["context"],
                expected_request_abi=executed["request_abi"],
                application=pin.get("application"), adapter=pin.get("adapter"),
                policy_digest=pin.get("policy_digest"),
                boot_hash=pin.get("boot_hash"),
                signing_cert_digest=pin.get("signing_cert_digest"),
                old_root_hash=cache.old_root_hash,
                new_root_hash=cache.new_root_hash,
                cache_records=cache.cache_records,
                revocation_snapshot=cache.revocation_snapshot,
                revocation_snapshot_sha256=cache.revocation_snapshot_sha256,
                observed_at=cache.observed_at,
                expected_member_id=selected_member)
            member, identity, measured = (admission.member_id,
                                          admission.process_peer_public,
                                          admission.verified_boot_hash)
        elif role == "dstack":
            measured = self._quote(pin)
            request, response = evidence.get("request"), evidence.get("response")
            if not isinstance(request, dict) or not isinstance(response, dict):
                raise MissingMeasuredEvidence("dstack raw Request/proof response absent")
            admission = verify_admission_response(
                request, response,
                application=raw(pin.get("application"), 20, "application"),
                category=raw(pin.get("category"), 32, "category"),
                owner=raw(pin.get("owner"), 20, "owner"),
                expected_app_id=raw(pin.get("app_id"), 20, "app ID"),
                expected_kms_root=raw(pin.get("kms_root"), 20, "KMS root"),
                expected_member_id=raw(pin.get("member_id"), 32, "member ID"))
            identity = admission.derived_public
            member = admission.member_id
        elif role == "silabs":
            needed = ("proof", "expected_context", "request_abi", "session_public")
            if any(evidence.get(k) is None for k in needed):
                raise MissingMeasuredEvidence("SiLabs signed EAT/Request/session proof absent")
            admission = verify_admission_proof(
                evidence["proof"], expected_context=evidence["expected_context"],
                application=pin.get("application"), category=pin.get("category"),
                root_fingerprint=pin.get("root_fingerprint"),
                firmware_measurement=pin.get("firmware_measurement"),
                lifecycle=pin.get("lifecycle"),
                evidence_time=request_valid_until(evidence["request_abi"]),
                request_abi=evidence["request_abi"],
                session_public=evidence["session_public"],
                expected_member_id=pin.get("member_id"))
            member, identity, measured = (admission.member_id,
                                          raw(evidence["session_public"], 65, "session key"),
                                          admission.firmware_measurement)
        else:
            raise ValueError("unknown measured peer role")
        result = (member, identity, measured)
        self._bound[role] = result
        self._admission_replays[role] = admission
        return result

    def _claim_execution(self, role: str, entry: dict, member_id: bytes) -> dict:
        cached = self._claim_executions.get(role)
        if cached is not None:
            original_entry, original_member, executed = cached
            if original_entry != entry or original_member != member_id:
                raise ValueError(role + " Claim reference changed during replay")
            return executed
        executed = self.chain.claim(role, entry, member_id)
        if not isinstance(executed, dict) or set(executed) != {
                "request_abi", "proof", "member_signature", "context",
                "block_hash", "block_timestamp"}:
            raise MissingMeasuredEvidence("finalized execute Request/proof bytes unavailable")
        self._claim_executions[role] = (entry, member_id, executed)
        return executed

    def claim(self, role: str, entry: dict, member_id: bytes) -> None:
        """Bind selected raw platform admission to the finalized execute bytes.

        The chain view first authenticates canonical transaction/receipt,
        runtime, Claim logs and member state. Only then do selected raw proof
        and Request bytes count toward a named admission result.
        """
        executed = self._claim_execution(role, entry, member_id)
        try:
            admitted_member, _key, _measurement = self._admitted(role)
            if admitted_member != member_id:
                raise ValueError(role + " admission member differs from finalized Claim")
            admission = self._admission_replays[role]
            evidence = self.admissions[role]
            if admission.context != executed["context"]:
                raise ValueError(role + " signed admission context differs from finalized execute")
            if role == "dstack":
                expected_request = abi_encode(REQUEST_TYPES, _request_values(evidence["request"]))
                response = evidence["response"]
                expected_proof = raw(response.get("proof"), len(executed["proof"]), "dstack proof")
                expected_signature = raw(response.get("member_signature"),
                                         len(executed["member_signature"]), "dstack member signature")
                if expected_signature != executed["member_signature"]:
                    raise ValueError("dstack member signature differs from finalized execute")
            elif role == "silabs":
                expected_request = raw(evidence.get("request_abi"), 448, "SiLabs Request")
                expected_proof = raw(evidence.get("proof"), len(executed["proof"]), "SiLabs proof")
            elif role == "pixel":
                expected_request = admission.request_abi
                expected_proof = raw(evidence.get("proof"), len(executed["proof"]), "Pixel proof")
            else:
                raise ValueError("unknown platform admission role")
            if expected_request != executed["request_abi"] or expected_proof != executed["proof"]:
                raise ValueError(role + " raw Request/proof differs from finalized execute")
            self.admission_results[role] = (
                "Raw platform proof, independently selected measurement/member pins and exact "
                "finalized execute Request/context/proof bytes matched; TLS-RPC finality and "
                "platform root/cache provenance remain stated trust inputs")
            return executed
        except (HistoricalReadUnavailable, MissingMeasuredEvidence):
            raise
        except Exception as exc:
            self.admission_failures[role] = str(exc)
            raise

    def _profile(self, role: str, measured: bytes) -> None:
        pin = self.pins[role]
        if not isinstance(pin.get("profile_path"), str) or not isinstance(pin.get("profile_sha256"), str):
            raise MissingMeasuredEvidence(role + " selected measured source/build profile absent")
        try:
            if role == "pixel":
                admission = self._admission_replays.get("pixel")
                if admission is None:
                    raise MissingMeasuredEvidence("Pixel raw admission proof not yet replayed")
                if measured != admission.verified_boot_hash:
                    raise ValueError("Pixel profile boot digest differs from replayed admission")
                self.profile_results[role] = check_pixel_build_profile(
                    self.root, pin["profile_path"], pin["profile_sha256"],
                    measured_artifact=admission.verified_boot_hash,
                    admitted_signer_digest=admission.signing_cert_digest)
            else:
                self.profile_results[role] = check_profile(
                    self.root, pin["profile_path"], pin["profile_sha256"],
                    role=role, measured_artifact=measured)
        except MissingProfileEvidence as exc:
            raise MissingMeasuredEvidence(str(exc)) from exc

    def _silabs_renewal(self, member: bytes, key: bytes,
                        transcript: PeerTranscript) -> None:
        """Bind a renewed volatile board key to signed EAT and finalized Join."""
        evidence = self.admissions.get("silabs", {})
        renewals = evidence.get("renewals")
        if not isinstance(renewals, list):
            raise MissingMeasuredEvidence("SiLabs signed renewal evidence absent")
        matches = [item for item in renewals if isinstance(item, dict)
                   and item.get("session_public") == "0x" + key.hex()]
        if len(matches) != 1:
            raise MissingMeasuredEvidence("SiLabs selected renewal key absent or ambiguous")
        selected = matches[0]
        pin = self.pins["silabs"]
        renewed = verify_admission_proof(
            selected.get("proof"), expected_context=selected.get("expected_context"),
            application=pin.get("application"), category=pin.get("category"),
            root_fingerprint=pin.get("root_fingerprint"),
            firmware_measurement=pin.get("firmware_measurement"),
            lifecycle=pin.get("lifecycle"),
            evidence_time=request_valid_until(selected.get("request_abi")),
            request_abi=selected.get("request_abi"),
            session_public=selected.get("session_public"),
            expected_member_id=pin.get("member_id"))
        if renewed.member_id != member or renewed.firmware_measurement != raw(
                pin.get("firmware_measurement"), 32, "SiLabs firmware measurement"):
            raise ValueError("SiLabs renewal changed member or measurement")
        tx, _receipt, _block, block_hash, _logs = self.chain._historical_transaction(
            {"transaction_hash": selected.get("transaction_hash")}, "SiLabs renewal")
        request, proof, member_signature, _group, _app, context = self.chain._execute(
            tx, _block, "SiLabs renewal")
        if (request[0] != 0 or abi_encode(REQUEST_TYPES, request) !=
                raw(selected.get("request_abi"), 448, "SiLabs renewal Request")
                or proof != raw(selected.get("proof"), len(proof), "SiLabs renewal proof")
                or member_signature != raw(selected.get("member_signature"),
                                            len(member_signature), "SiLabs renewal signature")
                or context != renewed.context
                or block_hash != raw(selected.get("receipt_block_hash"), 32,
                                     "SiLabs renewal block hash")
                or _receipt["blockNumber"] != selected.get("receipt_block")
                or _receipt["blockNumber"] > transcript.policy_block_number):
            raise ValueError("SiLabs renewal differs from finalized Join before peer decision")

    def _member_key(self, role: str, member: bytes, key: bytes,
                    transcript: PeerTranscript) -> None:
        admitted_member, admitted_key, measurement = self._admitted(role)
        if admitted_member != member:
            raise ValueError(role + " peer member differs from replayed platform admission")
        if admitted_key != key:
            if role != "silabs":
                raise ValueError(role + " peer key differs from replayed platform admission")
            self._silabs_renewal(member, key, transcript)
        selected = self.pins[role]
        if (raw(selected.get("application"), 20, "selected application") != transcript.application
                or raw(selected.get("category"), 32, "selected category") !=
                (transcript.sender_category if member == transcript.sender_member
                 else transcript.recipient_category)):
            raise ValueError(role + " platform pin differs from transcript")
        state = self.chain.resolve_active(member, transcript)
        expected_family = ("secp256k1", 33, "der") if role == "dstack" else ("p256", 65, "raw")
        expected_category = (transcript.sender_category if member == transcript.sender_member
                             else transcript.recipient_category)
        if (state.member != member or state.category != expected_category
                or FAMILIES.get(state.family) != expected_family
                or state.session_key_hash != keccak(key)):
            raise ValueError(role + " key differs from finalized member state")
        self._profile(role, measurement)

    def device_decision(self, decision: dict, transcript: PeerTranscript,
                        recipient: str) -> None:
        if recipient not in ROLES:
            raise ValueError("unknown peer recipient")
        member = transcript.recipient_member
        key = raw(decision.get("acceptance_key"), 33 if recipient == "dstack" else 65,
                  "recipient acceptance key")
        self._member_key(recipient, member, key, transcript)
        signature = bytes.fromhex(decision["signature"][2:])
        acceptance = bytes.fromhex(decision["acceptance_signature"][2:])
        family, encoding = ("secp256k1", "der") if recipient == "dstack" else ("p256", "raw")
        if not verify_acceptance_signature(transcript, member, signature,
                                           acceptance, key, family, encoding):
            raise ValueError("recipient signed acceptance invalid")

    def scope_transfer(self, entry: dict, member_id: bytes, scope: bytes) -> None:
        public = self.chain.transfer_public(entry, member_id, scope)
        transfer = entry["transfer_evidence"]
        transcript = public["transcript"]
        self._member_key(public["donor"], transcript.sender_member,
                         bytes.fromhex(transfer["peer_key"][2:]), transcript)
        self._member_key(public["recipient"], transcript.recipient_member,
                         bytes.fromhex(transfer["acceptance_key"][2:]), transcript)
        # Approved source profiles must enforce the donor's post-seal signature
        # and recipient's pre-import verification/digest retention. Chain
        # action-3 is checked by transfer_public against those exact bytes.
