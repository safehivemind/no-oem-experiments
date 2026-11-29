"""Offline replay of the deployed DstackAdmissionV1 proof, without a CVM key.

The caller supplies app ID and KMS root from independent evidence. This proves
the exact request's signature chain; it does not prove compose enforcement,
chain inclusion, KMS governance, or device liveness.
"""
from __future__ import annotations

from dataclasses import dataclass
from typing import Any, Mapping

from cryptography.hazmat.primitives.asymmetric import ec
from eth_abi import decode as abi_decode, encode as abi_encode
from eth_keys import keys
from eth_utils import keccak

REQUEST_FIELDS = (
    "action", "category", "owner", "member_signer", "session_key_hash", "nonce",
    "valid_until", "scope", "epoch", "key_x", "key_y", "envelope_digest",
    "app_key_x", "app_key_y",
)
REQUEST_TYPES = (
    "uint8", "bytes32", "address", "address", "bytes32", "uint256", "uint64",
    "bytes32", "uint64", "uint256", "uint256", "bytes32", "uint256", "uint256",
)
REQUEST_TYPE = "(" + ",".join(REQUEST_TYPES) + ")"
PROOF_TYPE = "(bytes,bytes,bytes,bytes,bytes)"
SECP256K1_ORDER = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141
HALF_ORDER = SECP256K1_ORDER // 2


@dataclass(frozen=True)
class Admission:
    context: bytes
    subject: bytes
    member_id: bytes
    member_signer: bytes
    derived_public: bytes
    app_public: bytes


def _hex(value: Any, size: int, label: str) -> bytes:
    if not isinstance(value, str) or not value.startswith("0x"):
        raise ValueError(label + " must be 0x hex")
    try:
        raw = bytes.fromhex(value[2:])
    except ValueError as exc:
        raise ValueError(label + " invalid hex") from exc
    if len(raw) != size:
        raise ValueError(label + " wrong width")
    return raw


def _compressed(value: bytes, label: str) -> bytes:
    if len(value) != 33 or value[0] not in (2, 3):
        raise ValueError(label + " not a compressed secp256k1 key")
    try:
        ec.EllipticCurvePublicKey.from_encoded_point(ec.SECP256K1(), value)
    except ValueError as exc:
        raise ValueError(label + " invalid secp256k1 point") from exc
    return value


def _address(public: bytes) -> bytes:
    return keys.PublicKey.from_compressed_bytes(public).to_canonical_address()


def _recover(digest: bytes, signature: bytes, label: str, *, external: bool = False) -> bytes:
    if len(signature) != 65:
        raise ValueError(label + " signature wrong width")
    r, s, v = int.from_bytes(signature[:32], "big"), int.from_bytes(signature[32:64], "big"), signature[64]
    if external and v not in (27, 28):
        raise ValueError(label + " external member signature requires v=27/28")
    if v in (0, 1):
        v += 27
    if v not in (27, 28) or not 0 < r < SECP256K1_ORDER or not 0 < s <= HALF_ORDER:
        raise ValueError(label + " signature violates adapter low-S or recovery rules")
    try:
        return keys.Signature(vrs=(v - 27, r, s)).recover_public_key_from_msg_hash(digest).to_canonical_address()
    except Exception as exc:
        raise ValueError(label + " signature cannot recover") from exc


def _request_values(request: Mapping[str, Any]) -> tuple[Any, ...]:
    if not isinstance(request, Mapping) or set(request) != set(REQUEST_FIELDS):
        raise ValueError("noncanonical DemoV1 request fields")
    values = []
    for name, typ in zip(REQUEST_FIELDS, REQUEST_TYPES):
        value = request[name]
        if typ == "address":
            value = "0x" + _hex(value, 20, name).hex()
        elif typ == "bytes32":
            value = _hex(value, 32, name)
        elif type(value) is not int or value < 0 or value >= (1 << int(typ[4:])):
            raise ValueError(name + " invalid integer")
        values.append(value)
    if values[0] not in (0, 1, 2, 3) or values[8] != 1:
        raise ValueError("unsupported DemoV1 action or epoch")
    return tuple(values)


def verify_admission_response(
    request: Mapping[str, Any], response: Mapping[str, Any], *,
    application: bytes, category: bytes, owner: bytes,
    expected_app_id: bytes, expected_kms_root: bytes,
    expected_member_id: bytes | None = None, chain_id: int = 11155111,
) -> Admission:
    """Replay `/admission/proof` or `/scope/action` against independent pins.

    The `request` is the exact snake_case HTTP request (or decoded on-chain
    Request mapped to those names); `response` carries `proof`, `context`, and
    `member_signature` as the CVM API returns them. A scope response may omit
    `subject`. The caller must also check the corresponding finalized execute
    transaction and adapter runtime via its selected chain view.
    """
    if (len(application) != 20 or len(category) != 32 or len(owner) != 20 or
            len(expected_app_id) != 20 or len(expected_kms_root) != 20 or
            not any(expected_app_id) or not any(expected_kms_root) or
            type(chain_id) is not int or chain_id != 11155111):
        raise ValueError("independent dstack app, category, owner, KMS, or chain pin missing")
    if not isinstance(response, Mapping):
        raise ValueError("CVM admission response missing")
    values = _request_values(request)
    if values[1] != category or values[2].lower() != "0x" + owner.hex():
        raise ValueError("request category/owner differs from selected run")
    context = keccak(abi_encode(["string", "uint256", "address", REQUEST_TYPE],
                                ["NO_OEM_APPLICATION_V1", chain_id,
                                 "0x" + application.hex(), values]))
    if context == bytes(32) or _hex(response.get("context"), 32, "context") != context:
        raise ValueError("response context differs from exact DemoV1 request")
    proof_hex = response.get("proof")
    if not isinstance(proof_hex, str) or not proof_hex.startswith("0x"):
        raise ValueError("proof must be 0x hex")
    try:
        proof = bytes.fromhex(proof_hex[2:])
        if not proof or len(proof) > 4096:
            raise ValueError("proof outside adapter length bound")
        decoded = abi_decode([PROOF_TYPE], proof)[0]
        if abi_encode([PROOF_TYPE], [decoded]) != proof:
            raise ValueError("noncanonical adapter proof ABI")
    except Exception as exc:
        raise ValueError("invalid or noncanonical adapter proof ABI") from exc
    derived, app_public, app_sig, kms_sig, context_sig = decoded
    derived = _compressed(derived, "derived")
    app_public = _compressed(app_public, "app")
    derived_signer, app_signer = _address(derived), _address(app_public)
    if _recover(keccak(b"ethereum:" + derived.hex().encode("ascii")), app_sig, "app") != app_signer:
        raise ValueError("app signature does not authenticate derived key")
    if _recover(keccak(b"dstack-kms-issued:" + expected_app_id + app_public),
                kms_sig, "KMS") != expected_kms_root:
        raise ValueError("KMS signature does not authenticate selected app ID")
    signed_context = keccak(b"\x19Ethereum Signed Message:\n32" + context)
    if _recover(signed_context, context_sig, "context") != derived_signer:
        raise ValueError("adapter context signature differs from derived key")
    member_sig = _hex(response.get("member_signature"), 65, "member signature")
    if _recover(signed_context, member_sig, "member", external=True) != derived_signer:
        raise ValueError("DemoV1 member signature differs from derived key")
    if values[3].lower() != "0x" + derived_signer.hex() or values[4] != keccak(derived):
        raise ValueError("member signer or session key hash differs from derived key")
    subject = keccak(derived)
    if "subject" in response and _hex(response["subject"], 32, "subject") != subject:
        raise ValueError("CVM subject differs from authenticated derived key")
    member_id = keccak(abi_encode(["bytes32", "bytes32"], [category, subject]))
    if expected_member_id is not None and member_id != expected_member_id:
        raise ValueError("member ID differs from selected run")
    return Admission(context, subject, member_id, derived_signer, derived, app_public)
