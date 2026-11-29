"""Replay the eight selected DemoV1 negative-control gates.

The caller selects and hashes the capture files. This module checks bytes and
authenticated views, never a capture's ``passed``/``rejected`` assertion.
Host-observed device refusal remains a separately labelled observation.
"""
from __future__ import annotations

from dataclasses import dataclass, replace
import hashlib
import json
from typing import Any, Protocol

import cbor2
from eth_abi import decode as abi_decode, encode as abi_encode
from eth_account import Account
from eth_account.messages import encode_defunct
from cryptography.hazmat.primitives.asymmetric import ec
from eth_utils import keccak

from common.parcel_receipt import verify_donor_parcel_signature
from common.peer import FAMILIES, ChainView, verify_peer_signature
from common.protocol import decode_transcript, verify_acceptance_signature, verify_identity_signature


NAMES = ("changed_code", "wrong_key_category", "stale_challenge",
         "revoked_policy", "spoofed_onboard_sender", "ciphertext_tamper",
         "rpc_proof_failure", "duplicate_claim")


@dataclass(frozen=True)
class ControlCheck:
    name: str
    status: str                 # PASS, FAIL, MISSING
    detail: str
    scope: str = "replayed gate; device refusal host-observed separately"


class AdmissionReplay(Protocol):
    def verified_measurement(self, role: str, raw_proof: bytes,
                             context: bytes) -> bytes:
        """Verify raw platform evidence/chain/context; return measured code hash."""


class ProofReplay(Protocol):
    def verify_selected_proof(self, raw_capture: bytes, pins: dict[str, Any]) -> None:
        """Run the selected real consensus/account/storage proof verifier.
        Raise ProofRejected only when the proof is invalid under the same pins;
        missing inputs, process errors and timeouts are other errors.
        """


class DuplicateClaimReplay(Protocol):
    def verify_fresh_duplicate(self, baseline: dict[str, Any],
                               attempt: dict[str, Any]) -> None:
        """Authenticate finalized receipts and same subject, prior claimed=true,
        fresh nonce/time/context/member signature/adapter proof, all earlier
        execute gates, and reverted attempt. Exact old-calldata replay fails.
        """


class MissingDependency(Exception):
    """A required independent verifier was not supplied."""


class ProofRejected(ValueError):
    """Pinned proof runner completed and rejected the supplied proof bytes."""


class PolicyRejected(ValueError):
    """Authenticated view proved member revocation or policy disablement."""


@dataclass(frozen=True)
class TlsPolicyChain:
    """Classify only authenticated DemoV1 revocation/disablement as policy rejection."""
    view: Any                   # TlsHistoricalPeerView or checked archive equivalent

    def resolve_active(self, member: bytes, transcript):
        try:
            return self.view.resolve_active(member, transcript)
        except ValueError as original:
            block_hash = self.view._selected_block(transcript)
            if (keccak(self.view._code(self.view.address, block_hash)) != self.view.runtime
                    or abi_decode(["bool"], self.view._call("paused()", b"", block_hash))[0]):
                raise
            owner, category, _checked, revoked = abi_decode(
                ["address", "bytes32", "uint64", "bool"],
                self.view._call("members(bytes32)", member, block_hash))
            planned = next((item for item in self.view.categories.values()
                            if isinstance(item, dict) and item.get("category") == "0x" + category.hex()), None)
            if planned is None:
                raise
            adapter, code, family, policy, _eligible, enabled = abi_decode(
                ["address", "bytes32", "bytes32", "bytes32", "bool", "bool"],
                self.view._call("categories(bytes32)", category, block_hash))
            if (family != self.view._hash(planned["family"], "planned family")
                    or policy != self.view._hash(planned["policy"], "planned policy")
                    or adapter == "0x" + "00" * 20
                    or keccak(self.view._code(adapter, block_hash)) != code):
                raise
            if revoked and owner != "0x" + "00" * 20:
                raise PolicyRejected("finalized DemoV1 member revoked") from original
            if owner != "0x" + "00" * 20 and not enabled:
                raise PolicyRejected("finalized DemoV1 category disabled") from original
            raise


@dataclass(frozen=True)
class SilabsMeasuredCodeReplay:
    """Verify two genuine signed EATs against independently selected pins."""
    application: bytes
    category: bytes
    root_fingerprint: bytes
    lifecycle: int
    selected_measurement: bytes
    evidence_time: int

    def verified_measurement(self, role: str, raw_proof: bytes,
                             context: bytes) -> bytes:
        from common.silabs_admission import verify_admission_proof
        if role != "silabs":
            raise ValueError("Silicon Labs admission adapter received other role")
        if not raw_proof or len(raw_proof) > 32768:
            raise ValueError("Silicon Labs proof length invalid")
        # This extraction selects a candidate value only. The platform
        # verifier subsequently authenticates it inside signed canonical EAT.
        parts = abi_decode(["bytes"] * 6, raw_proof)
        if len(parts) != 6:
            raise ValueError("Silicon Labs proof ABI invalid")
        eat = cbor2.loads(parts[4])
        if not isinstance(eat, dict) or not isinstance(eat.get(-75006), list):
            raise ValueError("EAT components absent")
        measurements = [item[2] for item in eat[-75006]
                        if isinstance(item, dict) and item.get(1) in ("ARoT", b"ARoT")
                        and isinstance(item.get(2), bytes) and len(item[2]) == 32]
        if len(measurements) != 1:
            raise ValueError("EAT ARoT measurement absent or duplicated")
        result = verify_admission_proof(
            raw_proof, expected_context=context, application=self.application,
            category=self.category, root_fingerprint=self.root_fingerprint,
            firmware_measurement=measurements[0], lifecycle=self.lifecycle,
            evidence_time=self.evidence_time)
        return result.firmware_measurement


class RustExactProofReplay:
    """Replay exact EIP-1186 nodes with the pinned Rust example.

    The same selected pins are used for both captures. The altered capture
    must differ in exactly one proof-node byte string, not arbitrary metadata.
    """
    def __init__(self, selected_pins: dict[str, Any], runner=None):
        if not isinstance(selected_pins, dict) or not selected_pins:
            raise ValueError("independently selected proof pins required")
        self.selected_pins = selected_pins
        self.runner = runner
        self._baseline: dict[str, Any] | None = None

    @staticmethod
    def _decode(raw: bytes) -> dict[str, Any]:
        from common.pixel_consensus_replay import _unique, MAX_PROOF
        if len(raw) > MAX_PROOF:
            raise ValueError("proof capture oversized")
        data = _unique(raw)
        if not isinstance(data, dict) or not isinstance(data.get("proof"), dict):
            raise ValueError("EIP-1186 proof capture malformed")
        return data

    @staticmethod
    def _one_node_changed(before: dict[str, Any], after: dict[str, Any]) -> bool:
        changes = []
        def walk(a, b, path):
            if type(a) is not type(b):
                changes.append((path, a, b)); return
            if isinstance(a, dict):
                if set(a) != set(b):
                    changes.append((path, a, b)); return
                for key in a:
                    walk(a[key], b[key], path + (key,))
            elif isinstance(a, list):
                if len(a) != len(b):
                    changes.append((path, a, b)); return
                for i, (x, y) in enumerate(zip(a, b)):
                    walk(x, y, path + (i,))
            elif a != b:
                changes.append((path, a, b))
        walk(before, after, ())
        if len(changes) != 1:
            return False
        path, old, new = changes[0]
        if (not isinstance(old, str) or not isinstance(new, str)
                or len(old) != len(new) or len(old) < 4
                or not old.startswith("0x") or not new.startswith("0x")):
            return False
        try:
            bytes.fromhex(old[2:]); bytes.fromhex(new[2:])
        except ValueError:
            return False
        return (len(path) >= 3 and path[0] in ("proof", "adapter_proof")
                and ("accountProof" in path or "storageProof" in path)
                and path[-1] != "key")

    def verify_selected_proof(self, raw_capture: bytes, pins: dict[str, Any]) -> None:
        from common.pixel_consensus_replay import MissingPixelCapture, _run_rust
        if pins != self.selected_pins:
            raise ValueError("capture proof pins differ from independent selection")
        captured = self._decode(raw_capture)
        if self._baseline is None:
            try:
                _run_rust("replay_capture", captured, [json.dumps(self.selected_pins)], self.runner)
            except MissingPixelCapture as exc:
                raise MissingDependency(str(exc)) from exc
            self._baseline = captured
            return
        if not self._one_node_changed(self._baseline, captured):
            raise ValueError("proof mutation changes more than one node")
        try:
            _run_rust("replay_capture", captured, [json.dumps(self.selected_pins)], self.runner)
        except MissingPixelCapture as exc:
            raise MissingDependency(str(exc)) from exc
        except ValueError as exc:
            if str(exc).startswith("replay_capture rejected selected capture: Error:"):
                raise ProofRejected("altered proof node rejected by pinned Rust replay") from exc
            raise


@dataclass(frozen=True)
class TlsFreshSilabsDuplicateClaimReplay:
    """Historical first-in-block duplicate Claim replay over authenticated RPC.

    The first-in-block restriction makes the parent block hash the exact
    pre-transaction state. Later transaction indices require an independently
    verified transaction trace/prestate and remain MISSING here.
    """
    view: Any                    # TlsHistoricalPeerView or checked archive equivalent
    selected_member_id: bytes
    adapter_address: str         # independently selected deployed adapter
    adapter_runtime_keccak: bytes
    root_fingerprint: bytes
    firmware_measurement: bytes
    lifecycle: int

    def verify_fresh_duplicate(self, baseline: dict[str, Any],
                               attempt: dict[str, Any]) -> None:
        from common.silabs_admission import request_valid_until, verify_admission_proof
        role = baseline.get("role")
        if role != "silabs" or attempt.get("role") != role:
            raise ValueError("this production duplicate adapter requires Silicon Labs Claim")
        member = _bytes(baseline.get("member_id"), "claimed member", 32)
        if member != self.selected_member_id or attempt.get("member_id") != baseline.get("member_id"):
            raise ValueError("second Claim member differs")
        selected_category = self.view._hash(self.view.categories[role]["category"], "selected category")
        if not isinstance(self.root_fingerprint, bytes) or len(self.root_fingerprint) != 32:
            raise ValueError("selected Silicon Labs root missing")
        if (self.view._address(self.adapter_address, "selected Silicon Labs adapter")
                == "0x" + "00" * 20 or not isinstance(self.adapter_runtime_keccak, bytes)
                or len(self.adapter_runtime_keccak) != 32):
            raise ValueError("independently selected adapter address/runtime missing")
        if not isinstance(self.firmware_measurement, bytes) or len(self.firmware_measurement) != 32:
            raise ValueError("selected Silicon Labs firmware missing")
        first = self.view.claim(role, {"chain_evidence": {
            "transaction_hash": baseline["transaction_hash"]}}, member)
        verify_admission_proof(
            first["proof"], expected_context=first["context"],
            application=bytes.fromhex(self.view.address[2:]),
            category=selected_category, root_fingerprint=self.root_fingerprint,
            firmware_measurement=self.firmware_measurement, lifecycle=self.lifecycle,
            evidence_time=request_valid_until(first["request_abi"]),
            request_abi=first["request_abi"],
            session_public=_bytes(baseline.get("session_public"), "baseline session key", 65),
            expected_member_id=member)
        prior_receipt = self.view.w3.eth.get_transaction_receipt(_bytes(baseline["transaction_hash"],
                                                                 "baseline Claim transaction", 32))
        tx_hash = _bytes(attempt["transaction_hash"], "second Claim transaction", 32)
        tx = self.view.w3.eth.get_transaction(tx_hash)
        receipt = self.view.w3.eth.get_transaction_receipt(tx_hash)
        number = receipt.get("blockNumber")
        if (type(receipt.get("status")) is not int or receipt["status"] != 0
                or type(number) is not int or number <= prior_receipt.get("blockNumber")
                or tx.get("blockNumber") != number or receipt.get("transactionIndex") != 0
                or tx.get("transactionIndex") != 0):
            if receipt.get("transactionIndex") != 0:
                raise MissingDependency("second Claim needs authenticated exact prestate/trace when not first in block")
            raise ValueError("second Claim failed-receipt/ordering invalid")
        if (self.view._hash(tx.get("hash"), "second transaction hash") != tx_hash
                or self.view._hash(receipt.get("transactionHash"), "second receipt transaction hash") != tx_hash):
            raise ValueError("second Claim transaction hash differs")
        block_hash = self.view._hash(receipt.get("blockHash"), "second Claim block")
        if self.view._hash(tx.get("blockHash"), "second transaction block") != block_hash:
            raise ValueError("second Claim block differs")
        selected, _ = self.view._finalized_block(number, block_hash, "second Claim")
        parent_hash = self.view._hash(selected.get("parentHash"), "second Claim parent")
        self.view._finalized_block(number - 1, parent_hash, "second Claim prestate")
        if (self.view._address(tx.get("to"), "second Claim destination") != self.view.address.lower()
                or keccak(self.view._code(self.view.address, parent_hash)) != self.view.runtime
                or receipt.get("logs") not in ([], ())):
            raise ValueError("second Claim destination/runtime/revert logs invalid")
        gas_used, gas_limit = receipt.get("gasUsed"), tx.get("gas")
        if (type(gas_used) is not int or type(gas_limit) is not int
                or not 21000 < gas_used < gas_limit):
            raise ValueError("second Claim may be out of gas")
        request, proof, member_sig, group_sig, app_sig, context = self.view._execute(
            tx, selected, "second Claim")
        (action, category, owner, signer, session_hash, nonce, _valid_until,
         scope, epoch, key_x, key_y, envelope, app_x, app_y) = request
        owner = owner.lower()
        if (action != 1 or category != selected_category or scope != bytes(32)
                or key_x or key_y or app_x or app_y or envelope != bytes(32)
                or group_sig or app_sig or not session_hash or epoch != 1 or len(proof) > 32768):
            raise ValueError("second Claim request fails before claimed guard")
        if self.view._address(tx.get("from"), "second Claim sender") != owner:
            raise ValueError("second Claim owner differs from sender")
        try:
            recovered = Account.recover_message(encode_defunct(primitive=context), signature=member_sig)
        except Exception as exc:
            raise ValueError("second Claim member signature invalid") from exc
        if recovered.lower() != signer.lower():
            raise ValueError("second Claim member signature invalid")
        actual_nonce = abi_decode(["uint256"], self.view._call(
            "nonces(address)", abi_encode(["address"], [owner]), parent_hash))[0]
        if nonce != actual_nonce:
            raise ValueError("second Claim nonce is stale; does not prove claim guard")
        if abi_decode(["bool"], self.view._call("paused()", b"", parent_hash))[0]:
            raise ValueError("second Claim application paused")
        adapter, adapter_code, family, policy, _eligible, enabled = abi_decode(
            ["address", "bytes32", "bytes32", "bytes32", "bool", "bool"],
            self.view._call("categories(bytes32)", category, parent_hash))
        plan = self.view.categories[role]
        if (not enabled or adapter == "0x" + "00" * 20
                or adapter.lower() != self.adapter_address.lower()
                or adapter_code != self.adapter_runtime_keccak
                or family != self.view._hash(plan["family"], "selected family")
                or policy != self.view._hash(plan["policy"], "selected policy")
                or keccak(self.view._code(adapter, parent_hash)) != adapter_code):
            raise ValueError("second Claim category/adapter inactive")
        def adapter_call(signature: str, args: bytes = b"") -> bytes:
            return self.view._rpc_bytes("eth_call", [
                {"to": adapter, "data": "0x" + (keccak(text=signature)[:4] + args).hex()},
                self.view._ref(parent_hash)])
        if (abi_decode(["address"], adapter_call("application()"))[0].lower() != self.view.address.lower()
                or abi_decode(["bytes32"], adapter_call("firmwareMeasurement()"))[0]
                    != self.firmware_measurement
                or not abi_decode(["bool"], adapter_call("allowedRootFingerprints(bytes32)",
                    self.root_fingerprint))[0]
                or not abi_decode(["bool"], adapter_call("allowedLifecycle(uint32)",
                    abi_encode(["uint32"], [self.lifecycle])))[0]):
            raise ValueError("second Claim adapter policy differs at prestate")
        admission = verify_admission_proof(
            proof, expected_context=context, application=bytes.fromhex(self.view.address[2:]),
            category=category, root_fingerprint=self.root_fingerprint,
            firmware_measurement=self.firmware_measurement, lifecycle=self.lifecycle,
            evidence_time=_valid_until, expected_member_id=member)
        if admission.member_id != member:
            raise ValueError("second Claim adapter subject differs")
        prior_owner, prior_category, _checked, revoked = abi_decode(
            ["address", "bytes32", "uint64", "bool"],
            self.view._call("members(bytes32)", member, parent_hash))
        if (revoked or prior_category != category
                or prior_owner.lower() != owner):
            raise ValueError("second Claim member owner/revocation gate fails first")
        if not abi_decode(["bool"], self.view._call("claimed(bytes32)", member, parent_hash))[0]:
            raise ValueError("second Claim prior claimed state missing")


def _bytes(value: Any, label: str, size: int | None = None) -> bytes:
    if not isinstance(value, str) or not value.startswith("0x") or len(value) % 2:
        raise ValueError(label + " must be 0x hex")
    try:
        raw = bytes.fromhex(value[2:])
    except ValueError as exc:
        raise ValueError(label + " must be 0x hex") from exc
    if size is not None and len(raw) != size:
        raise ValueError(label + " has wrong size")
    return raw


def _peer(value: dict[str, Any], chain: ChainView):
    if not isinstance(value, dict):
        raise ValueError("peer capture missing")
    t = decode_transcript(_bytes(value.get("transcript"), "transcript", 520))
    member = _bytes(value.get("member"), "member", 32)
    signature = _bytes(value.get("signature"), "signature")
    key = _bytes(value.get("public_key"), "public key")
    bound = verify_peer_signature(t, signature, key, member, chain)
    return t, member, signature, key, bound


def _parcel(value: dict[str, Any], chain: ChainView):
    if not isinstance(value, dict):
        raise ValueError("parcel capture missing")
    t, member, signature, key, bound = _peer(value, chain)
    if member != t.sender_member or t.action != 2:
        raise ValueError("parcel baseline requires signed action-2 donor")
    envelope = _bytes(value.get("envelope"), "envelope", 60)
    acceptance = _bytes(value.get("acceptance_signature"), "acceptance signature")
    recipient_key = _bytes(value.get("recipient_public_key"), "recipient public key")
    recipient_state = chain.resolve_active(t.recipient_member, t)
    if (recipient_state.member != t.recipient_member
            or recipient_state.category != t.recipient_category
            or keccak(recipient_key) != recipient_state.session_key_hash):
        raise ValueError("recipient acceptance key differs from authenticated admission")
    profile = FAMILIES.get(recipient_state.family)
    if profile is None or len(recipient_key) != profile[1]:
        raise ValueError("recipient acceptance key profile invalid")
    if not verify_acceptance_signature(t, t.recipient_member, signature,
                                       acceptance, recipient_key, profile[0], profile[2]):
        raise ValueError("baseline recipient acceptance signature invalid")
    receipt = _bytes(value.get("parcel_signature"), "parcel signature")
    encoding = "der" if bound.algorithm == "secp256k1" else "raw"
    if not verify_donor_parcel_signature(t, envelope, acceptance, receipt,
                                         key, bound.algorithm, encoding):
        raise ValueError("baseline donor parcel signature invalid")
    return t, member, signature, key, bound, envelope, acceptance, receipt


def _rejected(call, label: str, expected: type[Exception]) -> None:
    try:
        call()
    except expected:
        return
    raise ValueError(label + " unexpectedly accepted")


def _check(name: str, value: dict[str, Any], *, chain: ChainView | None,
           admission: AdmissionReplay | None, proof: ProofReplay | None,
           duplicate: DuplicateClaimReplay | None) -> str:
    if name == "changed_code":
        if admission is None:
            raise MissingDependency("platform admission verifier unavailable")
        role = value["role"]
        if role not in ("dstack", "pixel", "silabs"):
            raise ValueError("unsupported platform role")
        context = _bytes(value["baseline_context"], "baseline admission context", 32)
        alternate_context = _bytes(value["alternate_context"], "alternate admission context", 32)
        selected = _bytes(value["selected_measurement"], "selected measurement", 32)
        if (isinstance(admission, SilabsMeasuredCodeReplay)
                and selected != admission.selected_measurement):
            raise ValueError("capture measurement differs from independent selection")
        baseline_proof = _bytes(value["baseline_proof"], "baseline proof")
        alternate_proof = _bytes(value["alternate_proof"], "alternate proof")
        if baseline_proof == alternate_proof:
            raise ValueError("alternate proof equals baseline")
        original = admission.verified_measurement(role, baseline_proof, context)
        altered = admission.verified_measurement(role, alternate_proof, alternate_context)
        if (not isinstance(original, bytes) or not isinstance(altered, bytes)
                or len(original) != 32 or len(altered) != 32 or original != selected
                or altered == selected):
            raise ValueError("authentic alternate code measurement not established")
        return "both signed platform attestations verify under their selected contexts; measured code differs"

    if name in ("wrong_key_category", "stale_challenge", "revoked_policy",
                "spoofed_onboard_sender", "ciphertext_tamper"):
        if chain is None:
            raise MissingDependency("authenticated peer chain view unavailable")
        baseline = value["baseline"]
        if name in ("spoofed_onboard_sender", "ciphertext_tamper"):
            t, member, sig, key, bound, envelope, acceptance, receipt = _parcel(baseline, chain)
        else:
            t, member, sig, key, bound = _peer(baseline, chain)
        if name == "wrong_key_category":
            attempt = value["attempt"]
            changed = attempt.get("field")
            if changed == "key":
                wrong = _bytes(attempt.get("public_key"), "wrong key")
                family = ec.SECP256K1() if bound.algorithm == "secp256k1" else ec.SECP256R1()
                ec.EllipticCurvePublicKey.from_encoded_point(family, wrong)
                if wrong == key or keccak(wrong) == chain.resolve_active(member, t).session_key_hash:
                    raise ValueError("wrong key equals admitted key")
                # A valid point with a different authenticated hash fails the
                # peer verifier's key-binding gate deterministically.
            elif changed == "category":
                other = decode_transcript(_bytes(attempt.get("transcript"), "wrong-category transcript", 520))
                allowed = replace(t, sender_category=other.sender_category,
                                  recipient_category=other.recipient_category, scope=other.scope)
                if (other == t or other != allowed
                        or ((member == t.sender_member and other.sender_category == t.sender_category)
                            or (member == t.recipient_member and other.recipient_category == t.recipient_category))):
                    raise ValueError("category mutation not established")
                wanted = other.sender_category if member == other.sender_member else other.recipient_category
                if bound.category == wanted:
                    raise ValueError("attempt category remains authenticated")
            else:
                raise ValueError("wrong-key/category field invalid")
            return "admitted member/key/category baseline passes; changed binding rejects"
        if name == "stale_challenge":
            fresh = _bytes(value["fresh_recipient_challenge"], "fresh recipient challenge", 32)
            if not any(fresh) or fresh == t.recipient_challenge:
                raise ValueError("distinct fresh challenge missing")
            # The old signature remains valid only for the old transcript. Its
            # challenge cannot be silently replaced by the courier.
            changed = replace(t, recipient_challenge=fresh)
            if verify_identity_signature(changed, key, sig, bound.algorithm,
                                         "der" if bound.algorithm == "secp256k1" else "raw"):
                raise ValueError("old signature unexpectedly valid for fresh challenge")
            return "old signed transcript passes; fresh recipient challenge invalidates it"
        if name == "revoked_policy":
            attempt = value["attempt"]
            changed = decode_transcript(_bytes(attempt.get("transcript"), "revoked transcript", 520))
            changed_key = _bytes(attempt.get("public_key"), "revoked public key")
            changed_sig = _bytes(attempt.get("signature"), "revoked signature")
            if (changed.run_id != t.run_id or changed.application != t.application
                    or changed.sender_member != t.sender_member
                    or changed.recipient_member != t.recipient_member
                    or changed.sender_category != t.sender_category
                    or changed.recipient_category != t.recipient_category
                    or changed.scope != t.scope or changed.action != t.action
                    or changed_key != key
                    or changed.policy_block_number <= t.policy_block_number
                    or changed.policy_block_hash == t.policy_block_hash):
                raise ValueError("later policy checkpoint missing")
            if not verify_identity_signature(changed, changed_key, changed_sig,
                                             bound.algorithm,
                                             "der" if bound.algorithm == "secp256k1" else "raw"):
                raise ValueError("revoked attempt signature invalid before policy gate")
            # Generic RPC/parse failures are not evidence of policy revocation.
            _rejected(lambda: verify_peer_signature(changed, changed_sig, changed_key,
                                                     member, chain), "revoked policy",
                      PolicyRejected)
            return "fresh signed attempt passes signature math; authenticated changed policy rejects"
        if name == "spoofed_onboard_sender":
            claimed = _bytes(value["claimed_donor_member"], "claimed donor", 32)
            if claimed in (t.sender_member, t.recipient_member):
                raise ValueError("spoofed donor is a signed endpoint")
            _rejected(lambda: verify_peer_signature(t, sig, key, claimed, chain),
                      "spoofed donor", ValueError)
            return "signed parcel donor baseline passes; substituted courier donor is not its endpoint"
        changed = _bytes(value["tampered_envelope"], "tampered envelope", 60)
        if changed == envelope or hashlib.sha256(changed).digest() == hashlib.sha256(envelope).digest():
            raise ValueError("envelope mutation missing")
        if verify_donor_parcel_signature(t, changed, acceptance, receipt, key,
                                         bound.algorithm,
                                         "der" if bound.algorithm == "secp256k1" else "raw"):
            raise ValueError("tampered parcel unexpectedly has valid donor receipt")
        return "actual signed envelope baseline passes; changed envelope fails donor receipt"

    if name == "rpc_proof_failure":
        if proof is None:
            raise MissingDependency("consensus/storage proof replay unavailable")
        pins = value["pins"]
        if not isinstance(pins, dict) or not pins:
            raise ValueError("independently selected proof pins missing")
        baseline = _bytes(value["baseline_capture"], "baseline proof capture")
        changed = _bytes(value["mutated_capture"], "mutated proof capture")
        if baseline == changed:
            raise ValueError("proof mutation missing")
        proof.verify_selected_proof(baseline, pins)
        _rejected(lambda: proof.verify_selected_proof(changed, pins), "mutated proof",
                  ProofRejected)
        return "same selected pins accept baseline and reject altered consensus/storage proof"

    if name == "duplicate_claim":
        if duplicate is None:
            raise MissingDependency("fresh failed-Claim historical replay unavailable")
        baseline, attempt = value["baseline"], value["attempt"]
        if not isinstance(baseline, dict) or not isinstance(attempt, dict):
            raise ValueError("claim transaction references required")
        before = _bytes(baseline.get("transaction_hash"), "baseline Claim transaction", 32)
        after = _bytes(attempt.get("transaction_hash"), "second Claim transaction", 32)
        if before == after:
            raise ValueError("distinct claim transaction references required")
        # The adapter must replay *all* prior execute gates and claimed prestate.
        # A receipt status=0 or replayed old nonce alone cannot establish this.
        duplicate.verify_fresh_duplicate(baseline, attempt)
        return "fresh otherwise-valid second Claim reaches claimed[id] and reverts"
    raise ValueError("unknown negative control")


def check_negative_controls(cases: dict[str, Any] | None, *,
                            peer_chain: ChainView | None = None,
                            admission_replay: AdmissionReplay | None = None,
                            proof_replay: ProofReplay | None = None,
                            duplicate_claim_replay: DuplicateClaimReplay | None = None
                            ) -> tuple[ControlCheck, ...]:
    """Return fixed named gates; absent captures stay MISSING, bad ones FAIL.

    This function does not establish a device's refusal or chain finality from
    JSON. Injected views must independently authenticate those observations.
    """
    if cases is not None and (not isinstance(cases, dict) or set(cases) != set(NAMES)):
        raise ValueError("negative controls must name exactly eight cases")
    results = []
    for name in NAMES:
        value = None if cases is None else cases[name]
        if value is None:
            results.append(ControlCheck(name, "MISSING", "selected capture absent"))
            continue
        if not isinstance(value, dict):
            results.append(ControlCheck(name, "FAIL", "control capture must be an object"))
            continue
        try:
            detail = _check(name, value, chain=peer_chain,
                            admission=admission_replay, proof=proof_replay,
                            duplicate=duplicate_claim_replay)
            results.append(ControlCheck(name, "PASS", detail))
        except MissingDependency as exc:
            results.append(ControlCheck(name, "MISSING", str(exc)))
        except Exception as exc:
            from common.run_evidence import HistoricalReadUnavailable
            if isinstance(exc, HistoricalReadUnavailable):
                results.append(ControlCheck(name, "MISSING", str(exc)))
            elif isinstance(exc, (ValueError, KeyError, TypeError, IndexError)):
                results.append(ControlCheck(name, "FAIL", type(exc).__name__ + ": " + str(exc)))
            else:
                # Third-party decoder/provider errors must not turn into PASS
                # or disclose raw upstream text in a public reviewer report.
                results.append(ControlCheck(name, "FAIL", type(exc).__name__))
    return tuple(results)
