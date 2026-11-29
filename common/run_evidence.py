"""Bounded offline replay of one No-OEM three-participant run record.

JSON is an evidence index, not a trust root. Cryptographic checks can run
offline; chain-dependent checks remain MISSING until an independently
authenticated chain-view implementation is supplied. In particular, a JSON
snapshot or `verified: true` field never establishes finalized state.
"""

from __future__ import annotations

from dataclasses import dataclass
import hashlib
from typing import Any, Protocol

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec, utils
from eth_abi import decode as abi_decode, encode as abi_encode
from eth_utils import keccak

from common.peer import ChainView, FAMILIES, verify_peer_signature
from common.parcel_receipt import verify_donor_parcel_signature
from common.nft_metadata import verify_receipt_token_uri
from common.protocol import (
    ACTION_PEER, ACTION_TRANSFER, GRAFFITI_PREFIX, OVERALL_SCOPE, PeerTranscript, decode_transcript,
    graffiti_digest, possession_message, verify_acceptance_signature,
    verify_identity_signature,
)


ROLES = ("dstack", "pixel", "silabs")
SCHEMA = "no-oem-run-evidence-v1"
REQUEST_TYPE = "(uint8,bytes32,address,address,bytes32,uint256,uint64,bytes32,uint64,uint256,uint256,bytes32,uint256,uint256)"
EXECUTE_TYPES = [REQUEST_TYPE, "bytes", "bytes", "bytes", "bytes"]


@dataclass(frozen=True)
class Check:
    name: str
    status: str  # PASS, FAIL, MISSING
    detail: str


@dataclass(frozen=True)
class Result:
    status: str  # COMPLETE, FAILED, INCOMPLETE
    checks: tuple[Check, ...]

    def counts(self) -> dict[str, int]:
        return {s: sum(c.status == s for c in self.checks)
                for s in ("PASS", "FAIL", "MISSING")}


class MissingMeasuredEvidence(Exception):
    """Public math/chain checks may pass while device-origin proof is absent."""


class HistoricalReadUnavailable(ValueError):
    """Selected RPC explicitly rejected a historical block-hash state read."""


class AuthenticatedChainView(ChainView, Protocol):
    """Implemented by the proof-checking chain adapter, never by JSON fields.

    Every method must verify its own chain checkpoint, application runtime,
    category/adapter policy and relevant state. TLS-RPC is an explicit trusted
    provider assumption; Pixel requires consensus plus account/storage proofs.
    The return values below are the *authenticated* expected values.
    """

    def application_key(self, result: dict[str, Any], scope: bytes,
                        epoch: int) -> bytes:
        """Return committed uncompressed P-256 application key for this scope."""

    def claim(self, role: str, entry: dict[str, Any], member_id: bytes) -> dict[str, Any]:
        """Raise on missing/invalid finalized claim and asset owner."""

    def scope_action(self, entry: dict[str, Any], member_id: bytes,
                     scope: bytes) -> None:
        """Raise on missing/invalid bootstrap or receipt chain record."""

    def scope_transfer(self, entry: dict[str, Any], member_id: bytes,
                       scope: bytes) -> None:
        """Verify measured donor release, recipient acceptance and parcel binding."""

    def device_decision(self, decision: dict[str, Any],
                        transcript: PeerTranscript, recipient: str) -> None:
        """Verify measured recipient verdict, issued challenge and replay consume."""


class TlsHistoricalPeerView:
    """Historical DemoV1 peer membership through one explicitly trusted RPC.

    This establishes selected-block contract state and bounded claim history under the HTTPS provider's
    canonical/finalized view. It is not Ethereum consensus verification, raw
    platform admission replay, independent transaction/log inclusion, or device acceptance.
    No latest-state read is used to retroactively invalidate a past decision.
    The provider must support EIP-1898 blockHash plus requireCanonical; failure
    is reported rather than falling back to an unbound block number.
    """

    def __init__(self, web3, manifest: dict[str, Any]):
        self.w3 = web3
        if manifest.get("chain_id") != 11155111 or web3.eth.chain_id != 11155111:
            raise ValueError("TLS RPC chain ID differs from Sepolia")
        app = manifest.get("contracts", {}).get("application", {})
        address = app.get("address")
        runtime = app.get("runtime_keccak")
        if (not isinstance(address, str) or not address.startswith("0x") or len(address) != 42
                or not isinstance(runtime, str) or not runtime.startswith("0x") or len(runtime) != 66):
            raise ValueError("selected application address/runtime pin missing")
        self.address = address
        self.runtime = bytes.fromhex(runtime[2:])
        self.categories = manifest.get("planned_categories", {})
        if not isinstance(self.categories, dict):
            raise ValueError("planned category policy missing")
        self.claim_assets = app.get("claim_assets", {})
        self.run_id = _hex(manifest.get("run_id"), 32, "selected run ID")
        self.metadata_results: dict[str, Any] = {}
        self.metadata_failures: dict[str, str] = {}
        self.metadata_missing: dict[str, str] = {}

    @staticmethod
    def _block_value(block: Any, key: str) -> Any:
        return block[key]

    @staticmethod
    def _hash(value: Any, label: str) -> bytes:
        if isinstance(value, str):
            if not value.startswith("0x") or len(value) != 66:
                raise ValueError(label + " must be 32-byte hash")
            return bytes.fromhex(value[2:])
        if not isinstance(value, (bytes, bytearray)):
            raise ValueError(label + " must be 32-byte hash")
        raw = bytes(value)
        if len(raw) != 32:
            raise ValueError(label + " must be 32-byte hash")
        return raw

    def _rpc_bytes(self, method: str, params: list[Any]) -> bytes:
        reply = self.w3.provider.make_request(method, params)
        if isinstance(reply, dict) and "error" in reply:
            error = reply["error"]
            if ("result" not in reply and isinstance(error, dict) and
                    type(error.get("code")) is int and isinstance(error.get("message"), str)):
                raise HistoricalReadUnavailable("TLS RPC " + method + " rejected historical block-hash read")
            raise ValueError("TLS RPC " + method + " returned malformed historical error")
        if not isinstance(reply, dict) or not isinstance(reply.get("result"), str):
            raise ValueError("TLS RPC " + method + " returned malformed historical reply")
        result = reply["result"]
        if not result.startswith("0x") or len(result) % 2:
            raise ValueError("TLS RPC " + method + " returned malformed hex")
        try:
            return bytes.fromhex(result[2:])
        except ValueError as exc:
            raise ValueError("TLS RPC " + method + " returned malformed hex") from exc

    def _ref(self, block_hash: bytes) -> dict[str, Any]:
        return {"blockHash": "0x" + block_hash.hex(), "requireCanonical": True}

    def _call(self, function: str, args: bytes, block_hash: bytes) -> bytes:
        data = keccak(text=function)[:4] + args
        return self._rpc_bytes("eth_call", [{"to": self.address, "data": "0x" + data.hex()},
                                             self._ref(block_hash)])

    def _code(self, address: str, block_hash: bytes) -> bytes:
        return self._rpc_bytes("eth_getCode", [address, self._ref(block_hash)])

    def _finalized_block(self, number: int, expected_hash: bytes, label: str):
        if type(number) is not int or number < 0 or not isinstance(expected_hash, bytes) or len(expected_hash) != 32:
            raise ValueError(label + " block reference invalid")
        selected = self.w3.eth.get_block(number)
        finalized = self.w3.eth.get_block("finalized")
        finalized_number = self._block_value(finalized, "number")
        selected_number = self._block_value(selected, "number")
        selected_hash = self._hash(self._block_value(selected, "hash"), label + " block hash")
        if (type(finalized_number) is not int or type(selected_number) is not int
                or selected_number != number or finalized_number < number
                or selected_hash != expected_hash):
            raise ValueError(label + " block is not canonical under finalized TLS RPC head")
        finalized_canonical = self.w3.eth.get_block(finalized_number)
        if self._hash(self._block_value(finalized_canonical, "hash"), "finalized block hash") \
                != self._hash(self._block_value(finalized, "hash"), "finalized block hash"):
            raise ValueError("finalized head differs from canonical block at its height")
        return selected, selected_hash

    def _selected_block(self, transcript: PeerTranscript) -> bytes:
        if transcript.chain_id != 11155111 or transcript.application != bytes.fromhex(self.address[2:]):
            raise ValueError("transcript names wrong chain/application")
        selected, selected_hash = self._finalized_block(
            transcript.policy_block_number, transcript.policy_block_hash, "selected")
        # The trusted provider's canonical block at this historical height is
        # an ancestor of its finalized head. EIP-1898 binds every following
        # state read to that exact hash and rejects noncanonical replacements.
        if transcript.expiry <= self._block_value(selected, "timestamp"):
            raise ValueError("peer transcript expired at selected policy block")
        return selected_hash

    def resolve_active(self, member: bytes, transcript: PeerTranscript):
        from common.peer import MemberState

        if not isinstance(member, bytes) or len(member) != 32:
            raise ValueError("member ID must be 32 bytes")
        block_hash = self._selected_block(transcript)
        if keccak(self._code(self.address, block_hash)) != self.runtime:
            raise ValueError("application runtime differs at selected historical block")
        paused = abi_decode(["bool"], self._call("paused()", b"", block_hash))[0]
        owner, category, _last_checked, revoked = abi_decode(
            ["address", "bytes32", "uint64", "bool"],
            self._call("members(bytes32)", member, block_hash))
        if paused or owner == "0x" + "00" * 20 or revoked:
            raise ValueError("member inactive at selected historical block")
        if category not in (transcript.sender_category, transcript.recipient_category):
            raise ValueError("member category differs from transcript")
        expected_role = next((role for role, item in self.categories.items()
                              if isinstance(item, dict) and item.get("category") == "0x" + category.hex()), None)
        if expected_role is None:
            raise ValueError("member category is absent from selected manifest policy")
        planned = self.categories[expected_role]
        adapter, pinned_code, family, policy, overall_eligible, enabled = abi_decode(
            ["address", "bytes32", "bytes32", "bytes32", "bool", "bool"],
            self._call("categories(bytes32)", category, block_hash))
        if (not enabled or adapter == "0x" + "00" * 20 or
                family.hex() != planned.get("family", "")[2:] or
                policy.hex() != planned.get("policy", "")[2:]):
            raise ValueError("category disabled or differs from selected semantic policy")
        if keccak(abi_encode(["uint256", "bytes32", "bytes32"], [1, family, policy])) != category:
            raise ValueError("category ID differs from DemoV1 derivation")
        if keccak(self._code(adapter, block_hash)) != pinned_code:
            raise ValueError("adapter runtime differs from on-chain category pin")
        active = abi_decode(["bool"], self._call("isActive(bytes32)", member, block_hash))[0]
        if not active:
            raise ValueError("DemoV1 reports member inactive at selected block")
        key_hash = abi_decode(["bytes32"], self._call(
            "memberSessionKeyHash(bytes32)", member, block_hash))[0]
        if key_hash == bytes(32):
            raise ValueError("member lacks admitted peer key hash")
        return MemberState(member, category, family, key_hash, overall_eligible)

    def application_key(self, result: dict[str, Any], scope: bytes, epoch: int) -> bytes:
        """Read one historical application commitment at a selected finalized block.

        The committed key authenticates graffiti signature math, not which
        participant held it or when the raw bytes were signed. Revocation and
        category disablement after commitment do not erase historical evidence.
        """
        role = result.get("participant")
        if role not in ROLES or type(epoch) is not int or epoch != 1:
            raise ValueError("graffiti participant/epoch differs from selected run")
        category = self._hash(self.categories[role]["category"], "selected category")
        if not isinstance(scope, bytes) or scope not in (category, bytes(32)):
            raise ValueError("graffiti scope differs from selected category/overall")
        evidence = result.get("chain_evidence")
        if not isinstance(evidence, dict) or evidence.get("test_only") is True:
            raise ValueError("graffiti historical block reference missing")
        block_hash = self._hash(evidence.get("block_hash"), "graffiti block hash")
        number = evidence.get("block_number")
        self._finalized_block(number, block_hash, "graffiti")
        if keccak(self._code(self.address, block_hash)) != self.runtime:
            raise ValueError("application runtime differs at graffiti block")
        planned = self.categories[role]
        adapter, pinned_code, family, policy, overall_eligible, _enabled = abi_decode(
            ["address", "bytes32", "bytes32", "bytes32", "bool", "bool"],
            self._call("categories(bytes32)", category, block_hash))
        if (adapter == "0x" + "00" * 20 or family != self._hash(planned["family"], "planned family")
                or policy != self._hash(planned["policy"], "planned policy")
                or keccak(abi_encode(["uint256", "bytes32", "bytes32"], [1, family, policy])) != category
                or keccak(self._code(adapter, block_hash)) != pinned_code
                or (scope == bytes(32) and not overall_eligible)):
            raise ValueError("graffiti category/adapter differs from selected policy")
        key_x, key_y, bootstrap_member, key_epoch, committed = abi_decode(
            ["uint256", "uint256", "bytes32", "uint64", "bool"],
            self._call("applicationKeys(bytes32)", scope, block_hash))
        if not committed or key_epoch != epoch or bootstrap_member == bytes(32):
            raise ValueError("graffiti application key not committed at selected block/epoch")
        bootstrap_owner, bootstrap_category, _last_checked, _revoked = abi_decode(
            ["address", "bytes32", "uint64", "bool"],
            self._call("members(bytes32)", bootstrap_member, block_hash))
        if bootstrap_owner == "0x" + "00" * 20 or (scope != bytes(32) and bootstrap_category != scope):
            raise ValueError("graffiti bootstrap member/category differs at selected block")
        key = b"\x04" + key_x.to_bytes(32, "big") + key_y.to_bytes(32, "big")
        try:
            ec.EllipticCurvePublicKey.from_encoded_point(ec.SECP256R1(), key)
        except ValueError as exc:
            raise ValueError("graffiti committed key is not a P-256 point") from exc
        recorded_key = result.get("overall_key" if scope == bytes(32) else "category_key")
        if recorded_key is not None and _hex(recorded_key, 65, "graffiti recorded key") != key:
            raise ValueError("graffiti recorded key differs from historical commitment")
        return key

    @staticmethod
    def _address(value: Any, label: str) -> str:
        if not isinstance(value, str) or len(value) != 42 or not value.startswith("0x"):
            raise ValueError(label + " must be an address")
        try:
            bytes.fromhex(value[2:])
        except ValueError as exc:
            raise ValueError(label + " must be an address") from exc
        return value.lower()

    @staticmethod
    def _bytes(value: Any, label: str) -> bytes:
        if isinstance(value, str):
            if not value.startswith("0x") or len(value) % 2:
                raise ValueError(label + " must be hex")
            try:
                return bytes.fromhex(value[2:])
            except ValueError as exc:
                raise ValueError(label + " must be hex") from exc
        if isinstance(value, (bytes, bytearray)):
            return bytes(value)
        raise ValueError(label + " must be bytes")

    def _claim_assets(self, block_hash: bytes) -> tuple[str, str]:
        """Pin both constructor-created children before interpreting their logs."""
        result = []
        for name in ("token", "receipt"):
            asset = self.claim_assets.get(name) if isinstance(self.claim_assets, dict) else None
            if not isinstance(asset, dict):
                raise ValueError("claim asset address/runtime pins missing")
            address = self._address(asset.get("address"), name + " address")
            runtime = self._hash(asset.get("runtime_keccak"), name + " runtime hash")
            actual = abi_decode(["address"], self._call(name + "()", b"", block_hash))[0].lower()
            if actual != address or keccak(self._code(address, block_hash)) != runtime:
                raise ValueError(name + " child address/runtime differs from selected pins")
            result.append(address)
        if result[0] == result[1] or self.address.lower() in result:
            raise ValueError("claim asset addresses overlap")
        return result[0], result[1]

    def application_owner(self, block_hash: bytes) -> str:
        """Read DemoV1's immutable governance owner at a checked claim block."""
        if not isinstance(block_hash, bytes) or len(block_hash) != 32:
            raise ValueError("claim block hash invalid")
        answer = self._call("owner()", b"", block_hash)
        if len(answer) != 32 or answer[:12] != bytes(12):
            raise ValueError("historical governance owner reply malformed")
        return "0x" + answer[12:].hex()

    def _historical_transaction(self, evidence: dict[str, Any], label: str):
        tx_hash = self._hash(evidence.get("transaction_hash"), label + " transaction hash")
        receipt = self.w3.eth.get_transaction_receipt(tx_hash)
        tx = self.w3.eth.get_transaction(tx_hash)
        if type(receipt.get("status")) is not int or receipt["status"] != 1:
            raise ValueError(label + " transaction failed")
        if (self._hash(receipt.get("transactionHash"), "receipt transaction hash") != tx_hash
                or self._hash(tx.get("hash"), "transaction hash") != tx_hash):
            raise ValueError(label + " transaction/receipt hash mismatch")
        number = receipt.get("blockNumber")
        if type(number) is not int or number < 0 or tx.get("blockNumber") != number:
            raise ValueError(label + " block number mismatch")
        block_hash = self._hash(receipt.get("blockHash"), label + " block hash")
        if self._hash(tx.get("blockHash"), "transaction block hash") != block_hash:
            raise ValueError(label + " block hash mismatch")
        tx_index = receipt.get("transactionIndex")
        if type(tx_index) is not int or tx_index < 0 or tx.get("transactionIndex") != tx_index:
            raise ValueError(label + " transaction index mismatch")
        selected, _ = self._finalized_block(number, block_hash, label)
        if keccak(self._code(self.address, block_hash)) != self.runtime:
            raise ValueError("application runtime differs at " + label + " block")
        if self._address(tx.get("to"), label + " destination") != self.address.lower():
            raise ValueError(label + " transaction destination differs from application")
        logs = receipt.get("logs")
        if not isinstance(logs, (list, tuple)):
            raise ValueError(label + " receipt logs missing")
        normalized = []
        last_log_index = -1
        for log in logs:
            log_index = log.get("logIndex")
            if (self._hash(log.get("transactionHash"), label + " log transaction hash") != tx_hash
                    or self._hash(log.get("blockHash"), label + " log block hash") != block_hash
                    or log.get("blockNumber") != number or type(log.get("blockNumber")) is not int
                    or log.get("transactionIndex") != tx_index or type(log.get("transactionIndex")) is not int
                    or type(log_index) is not int or log_index <= last_log_index
                    or log.get("removed") is not False):
                raise ValueError(label + " receipt log provenance mismatch")
            last_log_index = log_index
            normalized.append((self._address(log.get("address"), label + " log address"),
                               [self._hash(item, label + " log topic") for item in log.get("topics", [])],
                               self._bytes(log.get("data"), label + " log data")))
        return tx, receipt, selected, block_hash, normalized

    def _execute(self, tx: Any, selected: Any, label: str):
        sender = self._address(tx.get("from"), label + " sender")
        data = self._bytes(tx.get("input"), label + " calldata")
        signature = "execute(" + ",".join(EXECUTE_TYPES) + ")"
        if data[:4] != keccak(text=signature)[:4]:
            raise ValueError(label + " is not DemoV1.execute")
        try:
            decoded = abi_decode(EXECUTE_TYPES, data[4:])
            if abi_encode(EXECUTE_TYPES, decoded) != data[4:]:
                raise ValueError("noncanonical " + label + " calldata")
        except Exception as exc:
            raise ValueError("noncanonical " + label + " calldata") from exc
        request, proof, member_signature, group_signature, app_signature = decoded
        if (request[2].lower() != sender or request[3] == "0x" + "00" * 20
                or request[4] == bytes(32) or request[8] != 1
                or not proof or not member_signature):
            raise ValueError(label + " request identity/epoch/proof invalid")
        timestamp = selected.get("timestamp")
        if type(timestamp) is not int or not timestamp < request[6] <= timestamp + 60:
            raise ValueError(label + " request expiry differs from block")
        context = keccak(abi_encode(["string", "uint256", "address", REQUEST_TYPE],
                                    ["NO_OEM_APPLICATION_V1", 11155111, self.address, request]))
        return request, proof, member_signature, group_signature, app_signature, context

    def _required_logs(self, logs: list[Any], expected: dict[str, tuple[Any, Any, Any]], label: str):
        found: set[str] = set()
        for address, topics, body in logs:
            for name, (wanted_address, wanted_topics, wanted_body) in expected.items():
                if address == wanted_address and topics and topics[0] == wanted_topics[0]:
                    if name in found or topics != wanted_topics or body != wanted_body:
                        raise ValueError(label + " " + name + " log mismatch")
                    found.add(name)
        if found != set(expected):
            raise ValueError(label + " receipt lacks exact app/asset logs: " + ",".join(sorted(set(expected) - found)))

    def claim(self, role: str, entry: dict[str, Any], member_id: bytes) -> None:
        """Check one historical claim through the selected trusted HTTPS RPC.

        This is a provider-backed transaction/receipt observation, not an
        independent receipt inclusion or Pixel consensus proof. Caller-supplied
        receipt fields and booleans are never used as authority.
        """
        if role not in ROLES or not isinstance(member_id, bytes) or len(member_id) != 32:
            raise ValueError("claim role/member invalid")
        evidence = entry.get("chain_evidence")
        if not isinstance(evidence, dict):
            raise ValueError("claim transaction reference missing")
        expected_category = self._hash(self.categories[role]["category"], "selected category")
        tx, _receipt, selected, block_hash, logs = self._historical_transaction(evidence, "claim")
        token, nft = self._claim_assets(block_hash)
        request, proof, member_signature, group_signature, app_signature, context = self._execute(tx, selected, "claim")
        (action, category, owner, signer, session_hash, nonce, valid_until, scope,
         epoch, key_x, key_y, envelope, app_x, app_y) = request
        owner = owner.lower()
        if (action != 1 or category != expected_category
                or scope != bytes(32) or key_x or key_y or envelope != bytes(32)
                or app_x or app_y or group_signature or app_signature):
            raise ValueError("claim request differs from selected execute Claim policy")
        def topic(value: bytes) -> bytes:
            return value.rjust(32, b"\x00")
        checked_sig = keccak(text="Checked(bytes32,bytes32,address,bytes32,bytes32)")
        claimed_sig = keccak(text="Claimed(bytes32,address)")
        transfer_sig = keccak(text="Transfer(address,address,uint256)")
        expected = {
            "checked": (self.address.lower(), [checked_sig, member_id, category, topic(bytes.fromhex(owner[2:]))],
                        abi_encode(["bytes32", "bytes32"], [context, session_hash])),
            "claimed": (self.address.lower(), [claimed_sig, member_id, topic(bytes.fromhex(owner[2:]))], b""),
            "nft": (nft, [transfer_sig, bytes(32), topic(bytes.fromhex(owner[2:])), member_id], b""),
            "token": (token, [transfer_sig, topic(bytes.fromhex(self.address[2:])), topic(bytes.fromhex(owner[2:]))],
                      abi_encode(["uint256"], [10**18])),
        }
        self._required_logs(logs, expected, "claim")
        # At the historical claim block, require the same member and owner.
        member_owner, member_category, _checked, _revoked = abi_decode(
            ["address", "bytes32", "uint64", "bool"], self._call("members(bytes32)", member_id, block_hash))
        # A later revoke in the same block must not erase a successful claim.
        if member_owner.lower() != owner or member_category != category:
            raise ValueError("claim member/category/owner differs at claim block")
        if not abi_decode(["bool"], self._call("claimed(bytes32)", member_id, block_hash))[0]:
            raise ValueError("claim state missing at claim block")
        nft_owner = abi_decode(["address"], self._rpc_bytes("eth_call", [
            {"to": nft, "data": "0x" + (keccak(text="ownerOf(uint256)")[:4] + member_id).hex()},
            self._ref(block_hash)]))[0]
        if nft_owner.lower() != owner:
            raise ValueError("claim NFT owner differs at claim block")
        try:
            category_reply = self._rpc_bytes("eth_call", [
                {"to": nft, "data": "0x" +
                 (keccak(text="categoryOf(uint256)")[:4] + member_id).hex()},
                self._ref(block_hash)])
            if abi_decode(["bytes32"], category_reply)[0] != category:
                raise ValueError("claim receipt categoryOf differs from selected category")
            uri_reply = self._rpc_bytes("eth_call", [
                {"to": nft, "data": "0x" +
                 (keccak(text="tokenURI(uint256)")[:4] + member_id).hex()},
                self._ref(block_hash)])
            if len(uri_reply) > 8192:
                raise ValueError("claim receipt tokenURI reply oversized")
            token_uri = abi_decode(["string"], uri_reply)[0]
            self.metadata_results[role] = verify_receipt_token_uri(
                token_uri, expected_member_id=member_id,
                expected_category_id=category)
        except HistoricalReadUnavailable as exc:
            self.metadata_missing[role] = str(exc)
        except ValueError as exc:
            self.metadata_failures[role] = str(exc)
        except Exception as exc:
            self.metadata_failures[role] = str(exc)
        return {"request_abi": abi_encode([REQUEST_TYPE], [request]),
                "proof": proof, "member_signature": member_signature,
                "context": context, "block_hash": block_hash,
                "block_timestamp": selected["timestamp"]}

    def scope_action(self, entry: dict[str, Any], member_id: bytes, scope: bytes) -> None:
        """Check a finalized DemoV1 bootstrap/receipt, including possession math.

        The record carries epoch, both uncompressed scope public keys and, for
        receipts, the encrypted envelope plus its SHA-256 digest. A successful
        on-chain receipt proves key possession at execution, but the selected
        RPC cannot establish measured local transfer or Pixel consensus.
        """
        role, kind = entry.get("participant"), entry.get("action")
        if (role not in ROLES or kind not in ("bootstrap", "receipt")
                or not isinstance(member_id, bytes) or len(member_id) != 32
                or not isinstance(scope, bytes) or len(scope) != 32
                or _hex(entry.get("scope"), 32, "scope") != scope):
            raise ValueError("scope action identity/reference invalid")
        category = self._hash(self.categories[role]["category"], "selected category")
        if scope not in (bytes(32), category) or type(entry.get("epoch")) is not int or entry["epoch"] != 1:
            raise ValueError("scope action scope/epoch differs from selected policy")
        evidence = entry.get("chain_evidence")
        if not isinstance(evidence, dict):
            raise ValueError("scope action transaction reference missing")
        tx, _receipt, selected, block_hash, logs = self._historical_transaction(evidence, "scope action")
        request, _proof, _member_signature, group_signature, app_signature, context = self._execute(
            tx, selected, "scope action")
        (action, tx_category, owner, _signer, session_hash, _nonce, _valid_until,
         tx_scope, epoch, key_x, key_y, envelope_digest, app_x, app_y) = request
        if action != (2 if kind == "bootstrap" else 3) or tx_category != category or tx_scope != scope:
            raise ValueError("scope action execute request differs from selected role/scope")
        custody = b"\x04" + key_x.to_bytes(32, "big") + key_y.to_bytes(32, "big")
        application = b"\x04" + app_x.to_bytes(32, "big") + app_y.to_bytes(32, "big")
        if (custody == application
                or _hex(entry.get("custody_public_key"), 65, "custody_public_key") != custody
                or _hex(entry.get("application_public_key"), 65, "application_public_key") != application):
            raise ValueError("scope action public keys differ or are not distinct")
        if kind == "bootstrap":
            if envelope_digest != bytes(32) or entry.get("envelope") is not None or entry.get("envelope_digest") is not None:
                raise ValueError("bootstrap must not carry an envelope")
        else:
            raw_envelope = _hex(entry.get("envelope"), 60, "envelope")
            recorded_digest = _hex(entry.get("envelope_digest"), 32, "envelope_digest")
            if (envelope_digest == bytes(32) or envelope_digest != recorded_digest
                    or hashlib.sha256(raw_envelope).digest() != envelope_digest):
                raise ValueError("scope receipt envelope digest differs from record/calldata")
        group_digest = context
        app_digest = graffiti_digest(possession_message(context), 11155111,
                                     bytes.fromhex(self.address[2:]), scope, epoch)
        if (not _app_signature(custody, group_digest, group_signature)
                or not _app_signature(application, app_digest, app_signature)):
            raise ValueError("scope possession signatures differ from request context")
        def topic(value: bytes) -> bytes:
            return value.rjust(32, b"\x00")
        owner = owner.lower()
        expected = {
            "checked": (self.address.lower(), [keccak(text="Checked(bytes32,bytes32,address,bytes32,bytes32)"),
                        member_id, category, topic(bytes.fromhex(owner[2:]))],
                        abi_encode(["bytes32", "bytes32"], [context, session_hash])),
        }
        if kind == "bootstrap":
            expected["bootstrap"] = (
                self.address.lower(), [keccak(text="Bootstrapped(bytes32,bytes32,uint256,uint256)"), scope, member_id],
                abi_encode(["uint256", "uint256"], [key_x, key_y]))
            expected["application_key"] = (
                self.address.lower(), [keccak(text="ApplicationKeyCommitted(bytes32,bytes32,uint64,uint256,uint256)"),
                                       scope, member_id],
                abi_encode(["uint64", "uint256", "uint256"], [epoch, app_x, app_y]))
        else:
            expected["key_receipt"] = (
                self.address.lower(), [keccak(text="KeyReceipt(bytes32,bytes32,bytes32,bytes32)"), scope, member_id],
                abi_encode(["bytes32", "bytes32"], [envelope_digest, context]))
        self._required_logs(logs, expected, "scope action")
        member_owner, member_category, _last_checked, _revoked = abi_decode(
            ["address", "bytes32", "uint64", "bool"], self._call("members(bytes32)", member_id, block_hash))
        if member_owner.lower() != owner or member_category != category:
            raise ValueError("scope member/category/owner differs at action block")
        planned = self.categories[role]
        adapter, pinned_code, family, policy, overall_eligible, _enabled = abi_decode(
            ["address", "bytes32", "bytes32", "bytes32", "bool", "bool"],
            self._call("categories(bytes32)", category, block_hash))
        if (adapter == "0x" + "00" * 20 or family != self._hash(planned["family"], "planned family")
                or policy != self._hash(planned["policy"], "planned policy")
                or keccak(abi_encode(["uint256", "bytes32", "bytes32"], [1, family, policy])) != category
                or keccak(self._code(adapter, block_hash)) != pinned_code
                or (scope == bytes(32) and not overall_eligible)):
            raise ValueError("scope category/adapter policy differs at action block")
        custody_x, custody_y, custody_bootstrap, custody_committed = abi_decode(
            ["uint256", "uint256", "bytes32", "bool"], self._call("sharedKeys(bytes32)", scope, block_hash))
        app_key_x, app_key_y, app_bootstrap, app_epoch, app_committed = abi_decode(
            ["uint256", "uint256", "bytes32", "uint64", "bool"],
            self._call("applicationKeys(bytes32)", scope, block_hash))
        if (not custody_committed or not app_committed or custody_x != key_x or custody_y != key_y
                or app_key_x != app_x or app_key_y != app_y or app_epoch != epoch
                or custody_bootstrap != app_bootstrap
                or (kind == "bootstrap" and custody_bootstrap != member_id)):
            raise ValueError("scope commitments differ from checked calldata/action")

    def transfer_public(self, entry: dict[str, Any], member_id: bytes,
                        scope: bytes) -> dict[str, Any]:
        """Replay exact parcel signatures and finalized action-3 chain binding.

        This validates public cryptography and TLS-RPC history only. It does
        not establish that measured donor/recipient code performed the local
        release/import, or that Pixel verified finalized consensus.
        """
        transfer = _dict(entry.get("transfer_evidence"), "transfer_evidence")
        sender, recipient = transfer.get("sender"), transfer.get("recipient")
        if (sender not in ROLES or recipient not in ROLES or sender == recipient
                or recipient != entry.get("participant")):
            raise ValueError("transfer direction differs from scope recipient")
        t = decode_transcript(_hex(transfer.get("transcript"), 520, "transfer transcript"))
        if (t.action != ACTION_TRANSFER or t.chain_id != 11155111
                or t.application != bytes.fromhex(self.address[2:])
                or t.run_id != self.run_id or t.scope != scope
                or t.recipient_member != member_id
                or t.sender_category != self._hash(self.categories[sender]["category"], "donor category")
                or t.recipient_category != self._hash(self.categories[recipient]["category"],
                                                      "recipient category")):
            raise ValueError("transfer transcript differs from selected run/policy/receipt")
        donor_key = _hex(transfer.get("peer_key"), None, "donor peer key")
        donor_signature = _hex(transfer.get("signature"), None, "donor transcript signature")
        donor = verify_peer_signature(t, donor_signature, donor_key, t.sender_member, self)
        donor_profile = ("secp256k1", "der") if sender == "dstack" else ("p256", "raw")
        if donor.algorithm != donor_profile[0]:
            raise ValueError("donor family differs from selected role")
        recipient_key = _hex(transfer.get("acceptance_key"), None, "recipient peer key")
        recipient_signature = _hex(transfer.get("acceptance_signature"), None,
                                   "recipient acceptance signature")
        recipient_profile = ("secp256k1", 33, "der") if recipient == "dstack" else ("p256", 65, "raw")
        state = self.resolve_active(member_id, t)
        if (state.member != member_id or state.category != t.recipient_category
                or FAMILIES.get(state.family) != recipient_profile
                or len(recipient_key) != recipient_profile[1]
                or keccak(recipient_key) != state.session_key_hash):
            raise ValueError("recipient acceptance key differs from admitted member")
        if not verify_acceptance_signature(t, member_id, donor_signature,
                                           recipient_signature, recipient_key,
                                           recipient_profile[0], recipient_profile[2]):
            raise ValueError("recipient acceptance signature invalid")
        envelope = _hex(transfer.get("envelope"), 60, "transfer envelope")
        digest = hashlib.sha256(envelope).digest()
        if (digest != _hex(transfer.get("envelope_digest"), 32, "transfer envelope digest")
                or digest != _hex(entry.get("envelope_digest"), 32, "scope receipt digest")
                or envelope != _hex(entry.get("envelope"), 60, "scope receipt envelope")):
            raise ValueError("transfer parcel differs from finalized action-3 record")
        parcel_signature = _hex(transfer.get("parcel_signature"), None, "donor parcel signature")
        if not verify_donor_parcel_signature(t, envelope, recipient_signature,
                                              parcel_signature, donor_key,
                                              donor_profile[0], donor_profile[1]):
            raise ValueError("donor parcel signature invalid")
        self.scope_action(entry, member_id, scope)
        return {"transcript": t, "donor": sender, "recipient": recipient,
                "digest": digest, "envelope": envelope,
                "parcel_signature": parcel_signature}

    def scope_transfer(self, entry: dict[str, Any], member_id: bytes,
                       scope: bytes) -> None:
        self.transfer_public(entry, member_id, scope)
        raise MissingMeasuredEvidence(
            "measured donor release/recipient import and source-to-binary profile replay absent")


def _hex(value: Any, size: int | None, label: str) -> bytes:
    if (not isinstance(value, str) or not value.startswith("0x") or len(value) % 2
            or any(c not in "0123456789abcdef" for c in value[2:])):
        raise ValueError(f"{label}: expected 0x-prefixed hex")
    try:
        raw = bytes.fromhex(value[2:])
    except ValueError as exc:
        raise ValueError(f"{label}: invalid hex") from exc
    if size is not None and len(raw) != size:
        raise ValueError(f"{label}: expected {size} bytes")
    return raw


def _dict(value: Any, label: str) -> dict[str, Any]:
    if not isinstance(value, dict):
        raise ValueError(f"{label}: expected object")
    return value


def _items(value: Any, label: str) -> list[dict[str, Any]]:
    if not isinstance(value, list):
        raise ValueError(f"{label}: expected list")
    return [_dict(v, f"{label}[{i}]") for i, v in enumerate(value)]


def _app_signature(key: bytes, digest: bytes, signature: bytes) -> bool:
    if len(key) != 65 or key[0] != 4 or len(signature) != 64:
        return False
    try:
        public = ec.EllipticCurvePublicKey.from_encoded_point(ec.SECP256R1(), key)
        der = utils.encode_dss_signature(int.from_bytes(signature[:32], "big"),
                                         int.from_bytes(signature[32:], "big"))
        public.verify(der, digest, ec.ECDSA(utils.Prehashed(hashes.SHA256())))
        return True
    except (InvalidSignature, ValueError):
        return False


def verify_run(record: dict[str, Any],
               chain_view: AuthenticatedChainView | None = None) -> Result:
    """Replay record structure and signatures; never accept claimed chain flags.

    Required JSON fields: schema, chain_id, application, run_id, participants
    (exact dstack/pixel/silabs), peer_decisions (six directed), graffiti (one
    dual-scope output per participant), claims (one per participant), and
    scope_actions (three category bootstraps, one overall bootstrap, and two
    overall receipts). Every chain-dependent item includes an opaque
    `chain_evidence` object for the supplied authenticated chain view.
    """
    checks: list[Check] = []

    def add(name: str, status: str, detail: str) -> None:
        checks.append(Check(name, status, detail))

    try:
        r = _dict(record, "run")
        if r.get("schema") != SCHEMA or type(r.get("chain_id")) is not int \
                or r["chain_id"] != 11155111:
            raise ValueError("wrong schema or Sepolia chain")
        application = _hex(r.get("application"), 20, "application")
        run_id = _hex(r.get("run_id"), 32, "run_id")
        if not any(run_id):
            raise ValueError("zero run ID")
        participants = _dict(r.get("participants"), "participants")
        if set(participants) != set(ROLES):
            raise ValueError("expected exactly dstack, pixel, silabs")
        identities: dict[str, tuple[bytes, bytes]] = {}
        for role in ROLES:
            p = _dict(participants[role], role)
            identities[role] = (_hex(p.get("member_id"), 32, f"{role}.member_id"),
                                _hex(p.get("category_id"), 32, f"{role}.category_id"))
        if len({v[0] for v in identities.values()}) != 3:
            raise ValueError("repeated member ID")
        add("run identity", "PASS", "three distinct selected members and one Sepolia run")
    except (ValueError, KeyError) as exc:
        add("run identity", "FAIL", str(exc))
        return Result("FAILED", tuple(checks))

    expected_edges = {(a, b) for a in ROLES for b in ROLES if a != b}
    seen_edges: set[tuple[str, str]] = set()
    seen_challenges: set[tuple[str, bytes]] = set()
    try:
        peers = _items(r.get("peer_decisions"), "peer_decisions")
    except ValueError as exc:
        peers = []
        add("six directed transcripts", "FAIL", str(exc))
    for i, p in enumerate(peers):
        label = f"peer[{i}]"
        try:
            sender, recipient = p.get("sender"), p.get("recipient")
            edge = (sender, recipient)
            if edge not in expected_edges or edge in seen_edges:
                raise ValueError("unexpected or duplicate directed edge")
            t = decode_transcript(_hex(p.get("transcript"), 520, "transcript"))
            if (t.chain_id != 11155111 or t.application != application or
                t.run_id != run_id or
                (t.sender_member, t.sender_category) != identities[sender] or
                (t.recipient_member, t.recipient_category) != identities[recipient]):
                raise ValueError("transcript differs from selected run/member/category")
            if t.action != ACTION_PEER:
                raise ValueError("directed peer check must use action 1")
            challenge_ids = ((sender, t.sender_challenge),
                             (recipient, t.recipient_challenge))
            if any(item in seen_challenges for item in challenge_ids):
                raise ValueError("challenge reused across directed checks")
            key = _hex(p.get("peer_key"), None, "peer_key")
            signature = _hex(p.get("signature"), None, "signature")
            family, encoding = p.get("family"), p.get("encoding")
            if (family, encoding) != (("secp256k1", "der") if sender == "dstack"
                                      else ("p256", "raw")):
                raise ValueError("signature family/encoding differs from selected role")
            if not verify_identity_signature(t, key, signature, family, encoding):
                raise ValueError("invalid transcript signature")
            seen_edges.add(edge)
            seen_challenges.update(challenge_ids)
            add(label + " signature", "PASS", "canonical transcript and ECDSA math verified")
            if not isinstance(p.get("chain_evidence"), dict) or not p["chain_evidence"]:
                add(label + " chain reference", "MISSING", "peer chain evidence absent")
            elif p["chain_evidence"].get("test_only") is True:
                add(label + " chain reference", "MISSING", "test-only evidence cannot prove a live run")
            if chain_view is None:
                add(label + " authority", "MISSING", "no authenticated chain view")
            else:
                try:
                    bound = verify_peer_signature(t, signature, key,
                                                  identities[sender][0], chain_view)
                    if bound.member != identities[sender][0] or bound.category != identities[sender][1]:
                        raise ValueError("authenticated member/category differs from run")
                    if bound.algorithm != family:
                        raise ValueError("declared family differs from authenticated category")
                    add(label + " authority", "PASS", "member/key hash and policy checked by chain view")
                except HistoricalReadUnavailable as exc:
                    add(label + " authority", "MISSING", str(exc))
                except Exception as exc:
                    add(label + " authority", "FAIL", str(exc))
            receipt_sig_hex = p.get("acceptance_signature")
            receipt_key_hex = p.get("acceptance_key")
            if receipt_sig_hex is None or receipt_key_hex is None:
                add(label + " acceptance", "MISSING", "recipient acceptance receipt absent")
            else:
                try:
                    receipt_sig = _hex(receipt_sig_hex, None, "acceptance_signature")
                    receipt_key = _hex(receipt_key_hex, None, "acceptance_key")
                    receipt_family, receipt_encoding = (("secp256k1", "der")
                                                        if recipient == "dstack"
                                                        else ("p256", "raw"))
                    if not verify_acceptance_signature(t, identities[recipient][0],
                                                       signature, receipt_sig, receipt_key,
                                                       receipt_family, receipt_encoding):
                        raise ValueError("invalid recipient acceptance signature")
                    add(label + " acceptance math", "PASS", "receipt binds peer signature and recipient")
                    if chain_view is None:
                        add(label + " acceptance authority", "MISSING", "no authenticated chain view")
                    else:
                        state = chain_view.resolve_active(identities[recipient][0], t)
                        profile = FAMILIES.get(state.family)
                        if (state.member != identities[recipient][0] or
                            state.category != identities[recipient][1] or
                            profile != (receipt_family, len(receipt_key), receipt_encoding) or
                            keccak(receipt_key) != state.session_key_hash):
                            raise ValueError("recipient receipt key differs from authenticated member")
                        add(label + " acceptance authority", "PASS", "recipient key checked by chain view")
                except HistoricalReadUnavailable as exc:
                    add(label + " acceptance authority", "MISSING", str(exc))
                except Exception as exc:
                    add(label + " acceptance", "FAIL", str(exc))
            if receipt_sig_hex is None or receipt_key_hex is None:
                add(label + " local decision", "MISSING", "signed recipient acceptance absent")
            elif chain_view is None or not hasattr(chain_view, "device_decision"):
                add(label + " local decision", "MISSING", "no recipient-decision verifier")
            else:
                try:
                    chain_view.device_decision(p, t, recipient)
                    add(label + " local decision", "PASS",
                        "signed recipient acceptance under replayed admission/measurement and selected source profile; authored source-to-image provenance remains an explicit assumption")
                except HistoricalReadUnavailable as exc:
                    add(label + " local decision", "MISSING", str(exc))
                except MissingMeasuredEvidence as exc:
                    add(label + " local decision", "MISSING", str(exc))
                except Exception as exc:
                    add(label + " local decision", "FAIL", str(exc))
        except (ValueError, KeyError, TypeError) as exc:
            add(label + " signature", "FAIL", str(exc))
    missing_edges = expected_edges - seen_edges
    if missing_edges:
        add("six directed transcripts", "MISSING", ", ".join(f"{a}->{b}" for a, b in sorted(missing_edges)))
    elif len(peers) == 6:
        add("six directed transcripts", "PASS", "all ordered pairs present")

    seen_graffiti: set[str] = set()
    try:
        graffiti = _items(r.get("graffiti"), "graffiti")
    except ValueError as exc:
        graffiti = []
        add("graffiti outputs", "FAIL", str(exc))
    for i, g in enumerate(graffiti):
        label = f"graffiti[{i}]"
        try:
            role = g.get("participant")
            if role not in ROLES or role in seen_graffiti:
                raise ValueError("unexpected or duplicate participant")
            seen_graffiti.add(role)
            raw = _hex(g.get("raw"), None, "raw")
            if not raw.startswith(GRAFFITI_PREFIX):
                raise ValueError("raw graffiti lacks exact prefix")
            raw[len(GRAFFITI_PREFIX):].decode("utf-8", "strict")
            for name, scope in (("category", identities[role][1]),
                                ("overall", OVERALL_SCOPE)):
                key = _hex(g.get(name + "_key"), 65, name + "_key")
                sig = _hex(g.get(name + "_signature"), 64, name + "_signature")
                digest = graffiti_digest(raw, 11155111, application, scope, 1)
                if not _app_signature(key, digest, sig):
                    raise ValueError(f"invalid {name} application signature")
                reference = g.get("chain_evidence")
                if not isinstance(reference, dict) or not reference:
                    add(label + f" {name} commitment", "MISSING", "graffiti historical block reference absent")
                elif reference.get("test_only") is True:
                    add(label + f" {name} commitment", "MISSING", "test-only graffiti reference cannot prove a live run")
                elif chain_view is None or not hasattr(chain_view, "application_key"):
                    add(label + f" {name} commitment", "MISSING", "no authenticated chain view")
                else:
                    try:
                        if key != chain_view.application_key(g, scope, 1):
                            raise ValueError("key differs from authenticated commitment")
                        add(label + f" {name} commitment", "PASS", "application key checked by chain view")
                    except HistoricalReadUnavailable as exc:
                        add(label + f" {name} commitment", "MISSING", str(exc))
                    except Exception as exc:
                        add(label + f" {name} commitment", "FAIL", str(exc))
            add(label + " signatures", "PASS", "same prefixed raw verified under both scopes")
        except (ValueError, KeyError, UnicodeDecodeError) as exc:
            add(label + " signatures", "FAIL", str(exc))
    absent_graffiti = set(ROLES) - seen_graffiti
    if absent_graffiti:
        add("graffiti outputs", "MISSING", ", ".join(sorted(absent_graffiti)))
    elif len(graffiti) == 3:
        add("graffiti outputs", "PASS", "one dual-scope result per participant")

    claims = r.get("claims")
    if not isinstance(claims, dict):
        add("claims", "MISSING", "claim evidence absent")
    else:
        if set(claims) - set(ROLES):
            add("claims", "FAIL", "unknown claimant role")
        for role in ROLES:
            label = f"claim[{role}]"
            entry = claims.get(role)
            if not isinstance(entry, dict) or not entry.get("chain_evidence"):
                add(label, "MISSING", "claim transaction/proof reference absent")
            elif isinstance(entry["chain_evidence"], dict) and entry["chain_evidence"].get("test_only") is True:
                add(label, "MISSING", "test-only claim cannot prove a live run")
            elif chain_view is None or not hasattr(chain_view, "claim"):
                add(label, "MISSING", "claim reference is not an authenticated chain proof")
            else:
                try:
                    chain_view.claim(role, entry, identities[role][0])
                    add(label, "PASS", "claim checked by chain view")
                except HistoricalReadUnavailable as exc:
                    add(label, "MISSING", str(exc))
                except MissingMeasuredEvidence as exc:
                    add(label, "MISSING", str(exc))
                except Exception as exc:
                    add(label, "FAIL", str(exc))

    actions = r.get("scope_actions")
    if not isinstance(actions, list):
        add("scope actions", "MISSING", "bootstrap/receipt references absent")
    else:
        category_bootstraps: set[str] = set()
        overall_bootstraps: list[str] = []
        overall_receipts: set[str] = set()
        seen_actions: set[tuple[str, str, bytes]] = set()
        for i, raw_action in enumerate(actions):
            label = f"scope_action[{i}]"
            try:
                entry = _dict(raw_action, label)
                role, kind = entry.get("participant"), entry.get("action")
                if role not in ROLES or kind not in ("bootstrap", "receipt"):
                    raise ValueError("unknown participant/action")
                scope = _hex(entry.get("scope"), 32, "scope")
                if scope not in (OVERALL_SCOPE, identities[role][1]):
                    raise ValueError("scope not eligible for named participant")
                action_id = (role, kind, scope)
                if action_id in seen_actions:
                    raise ValueError("duplicate scope action")
                seen_actions.add(action_id)
                if scope == OVERALL_SCOPE and kind == "bootstrap":
                    overall_bootstraps.append(role)
                elif scope == OVERALL_SCOPE:
                    overall_receipts.add(role)
                elif kind == "bootstrap":
                    category_bootstraps.add(role)
                if not entry.get("chain_evidence"):
                    add(label, "MISSING", "scope action reference absent")
                elif isinstance(entry["chain_evidence"], dict) and entry["chain_evidence"].get("test_only") is True:
                    add(label, "MISSING", "test-only scope action cannot prove a live run")
                elif chain_view is None or not hasattr(chain_view, "scope_action"):
                    add(label, "MISSING", "scope action reference is not an authenticated proof")
                else:
                    try:
                        chain_view.scope_action(entry, identities[role][0], scope)
                        add(label, "PASS", "scope action checked by chain view")
                    except HistoricalReadUnavailable as exc:
                        add(label, "MISSING", str(exc))
                    except Exception as exc:
                        add(label, "FAIL", str(exc))
                if kind == "receipt":
                    transfer = entry.get("transfer_evidence")
                    if not isinstance(transfer, dict) or not transfer:
                        add(label + " donor transfer", "MISSING", "authenticated donor release and recipient acceptance absent")
                    elif transfer.get("test_only") is True:
                        add(label + " donor transfer", "MISSING", "test-only transfer cannot prove a live run")
                    elif chain_view is None or not hasattr(chain_view, "scope_transfer"):
                        add(label + " donor transfer", "MISSING", "no measured transfer verifier")
                    else:
                        try:
                            chain_view.scope_transfer(entry, identities[role][0], scope)
                            add(label + " donor transfer", "PASS",
                                "signed donor/recipient exact parcel and action-3 digest checked under replayed measured profiles; authored source-to-image provenance remains an explicit assumption")
                        except HistoricalReadUnavailable as exc:
                            add(label + " donor transfer", "MISSING", str(exc))
                        except MissingMeasuredEvidence as exc:
                            add(label + " donor transfer", "MISSING", str(exc))
                        except Exception as exc:
                            add(label + " donor transfer", "FAIL", str(exc))
            except (ValueError, KeyError) as exc:
                add(label, "FAIL", str(exc))
        if (len(category_bootstraps) != 3 or len(overall_bootstraps) != 1
                or overall_receipts != set(ROLES) - set(overall_bootstraps)):
            add("scope actions", "MISSING", "need three category bootstraps, one overall bootstrap and two other-member overall receipts")
        else:
            add("scope actions", "PASS", "required scope-action references present")

    statuses = {c.status for c in checks}
    status = "FAILED" if "FAIL" in statuses else "INCOMPLETE" if "MISSING" in statuses else "COMPLETE"
    return Result(status, tuple(checks))
