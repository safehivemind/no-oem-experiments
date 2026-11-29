"""Claim-block Pixel issuer-cache and adapter replay over the selected chain view.

This authenticates contract state through the caller's canonical EIP-1898
historical view. The selected external CRL snapshot and authored runtime
artifacts remain explicit trust inputs; a cache digest alone does not prove
Google's revocation list was complete or fresh.
"""
from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime, timezone
import hashlib
from pathlib import Path

from eth_abi import decode as abi_decode, encode as abi_encode
from eth_utils import keccak

from common.measured_profile import MissingProfileEvidence, _file
from common.pixel_admission import FAMILY, _ca, _leaf, _proof, _validity


@dataclass(frozen=True)
class PixelCacheInputs:
    old_root_hash: bytes
    new_root_hash: bytes
    cache_records: dict[bytes, tuple[bytes, bytes]]
    revocation_snapshot: bytes
    revocation_snapshot_sha256: bytes
    observed_at: datetime
    assumption: str


def _raw(value, width: int, label: str) -> bytes:
    if not isinstance(value, str) or not value.startswith("0x"):
        raise ValueError(label + " must be 0x hex")
    try:
        data = bytes.fromhex(value[2:])
    except ValueError as exc:
        raise ValueError(label + " invalid hex") from exc
    if len(data) != width:
        raise ValueError(label + " wrong width")
    return data


def _address(value, label: str) -> str:
    return "0x" + _raw(value, 20, label).hex()


def _selected_file(root: Path, ref: dict, label: str, limit: int) -> bytes:
    if not isinstance(ref, dict) or not {"path", "sha256"} <= set(ref):
        raise ValueError(label + " path/SHA-256 selector absent")
    try:
        path = _file(root, ref["path"])
    except MissingProfileEvidence as exc:
        raise MissingProfileEvidence(label + " selected bytes absent") from exc
    if path.stat().st_size > limit:
        raise ValueError(label + " exceeds size bound")
    data = path.read_bytes()
    if hashlib.sha256(data).digest() != _raw(ref["sha256"], 32, label + " SHA-256"):
        raise ValueError(label + " differs from selected SHA-256")
    return data


def _call(view, address: str, signature: str, args: tuple, out: list[str], block_hash: bytes):
    encoded = keccak(text=signature)[:4] + abi_encode(
        ["bytes32"] * len(args), args)
    reply = view._rpc_bytes("eth_call", [
        {"to": address, "data": "0x" + encoded.hex()}, view._ref(block_hash)])
    try:
        values = abi_decode(out, reply)
        if abi_encode(out, values) != reply:
            raise ValueError("noncanonical historical call result")
    except Exception as exc:
        raise ValueError("Pixel " + signature + " historical result invalid") from exc
    return values


def _getter(view, address: str, signature: str, kind: str, block_hash: bytes):
    return _call(view, address, signature, (), [kind], block_hash)[0]


def _runtime(view, root: Path, selected: dict, block_hash: bytes, label: str) -> str:
    if not isinstance(selected, dict):
        raise ValueError(label + " runtime selector absent")
    address = _address(selected.get("address"), label + " address")
    expected = _selected_file(root, selected.get("runtime"), label + " runtime", 65536)
    if not expected or view._code(address, block_hash) != expected:
        raise ValueError(label + " code differs from selected runtime artifact")
    return address


def _record(view, cache: str, table: str, key: bytes, block_hash: bytes):
    out = ["bytes32", "bytes32", "bytes32", "uint64", "uint64", "bool", "bool"]
    return _call(view, cache, table + "(bytes32)", (key,), out, block_hash)


def replay_pixel_cache(view, *, root: Path, pin: dict, proof: bytes,
                       block_hash: bytes, block_timestamp: int) -> PixelCacheInputs:
    """Replay selected Pixel route/cache state at a finalized Claim block.

    ``view`` must be the historical chain view which already checked that
    Claim transaction's canonical block, application runtime and receipt.
    """
    if (not isinstance(pin, dict) or not isinstance(proof, bytes)
            or not isinstance(block_hash, bytes) or len(block_hash) != 32
            or type(block_timestamp) is not int or block_timestamp <= 0):
        raise ValueError("Pixel cache replay inputs invalid")
    selected = pin.get("pixel_chain")
    if not isinstance(selected, dict):
        raise MissingProfileEvidence("selected Pixel adapter/verifier/cache records absent")
    application = _address(pin.get("application"), "Pixel application")
    category = _raw(pin.get("category"), 32, "Pixel category")
    policy = _raw(pin.get("policy_digest"), 32, "Pixel policy")
    if category != keccak(abi_encode(["uint256", "bytes32", "bytes32"], [1, FAMILY, policy])):
        raise ValueError("Pixel selected category formula differs")
    adapter = _runtime(view, root, selected.get("adapter"), block_hash, "Pixel adapter")
    verifier = _runtime(view, root, selected.get("verifier"), block_hash, "Pixel verifier")
    cache = _runtime(view, root, selected.get("cache"), block_hash, "Pixel issuer cache")
    if adapter != _address(pin.get("adapter"), "Pixel selected adapter"):
        raise ValueError("Pixel adapter differs from selected pin")
    route = view._call("categories(bytes32)", category, block_hash)
    routed_adapter, pinned_code, family, routed_policy, _eligible, enabled = abi_decode(
        ["address", "bytes32", "bytes32", "bytes32", "bool", "bool"], route)
    if (routed_adapter.lower() != adapter or pinned_code != keccak(view._code(adapter, block_hash))
            or family != FAMILY or routed_policy != policy or not enabled):
        raise ValueError("Pixel category route differs at Claim block")
    if (_getter(view, adapter, "application()", "address", block_hash).lower() != application
            or _getter(view, adapter, "evidenceVerifier()", "address", block_hash).lower() != verifier
            or _getter(view, adapter, "verifierCodeHash()", "bytes32", block_hash) != keccak(view._code(verifier, block_hash))
            or _getter(view, adapter, "acceptedBootHash()", "bytes32", block_hash) != _raw(pin.get("boot_hash"), 32, "boot hash")
            or _getter(view, adapter, "acceptedPolicyDigest()", "bytes32", block_hash) != policy):
        raise ValueError("Pixel adapter immutable policy differs")
    if (_getter(view, verifier, "application()", "address", block_hash).lower() != application
            or _getter(view, verifier, "issuerCache()", "address", block_hash).lower() != cache
            or _getter(view, verifier, "issuerCacheCodeHash()", "bytes32", block_hash) != keccak(view._code(cache, block_hash))
            or _getter(view, verifier, "acceptedBootHash()", "bytes32", block_hash) != _raw(pin.get("boot_hash"), 32, "boot hash")
            or _getter(view, verifier, "acceptedSigningCertDigest()", "bytes32", block_hash) != _raw(pin.get("signing_cert_digest"), 32, "APK signer")
            or _getter(view, verifier, "acceptedPolicyDigest()", "bytes32", block_hash) != policy):
        raise ValueError("Pixel verifier immutable policy differs")
    old_root = _getter(view, cache, "oldFactoryRootHash()", "bytes32", block_hash)
    new_root = _getter(view, cache, "newRkpRootHash()", "bytes32", block_hash)
    snapshot_hash = _getter(view, cache, "revocationSnapshotSha256()", "bytes32", block_hash)
    if (old_root != _raw(pin.get("old_root_hash"), 32, "old Google root")
            or new_root != _raw(pin.get("new_root_hash"), 32, "new Google root")
            or not any(old_root) or old_root == new_root):
        raise ValueError("Pixel cache root pins differ")
    old_root_der = _selected_file(root, selected.get("old_root_der"),
                                  "old Google root DER", 8192)
    if keccak(old_root_der) != old_root:
        raise ValueError("old Google root DER differs from selected cache pin")
    if any(new_root):
        new_root_der = _selected_file(root, selected.get("new_root_der"),
                                      "new Google root DER", 8192)
        if keccak(new_root_der) != new_root:
            raise ValueError("new Google root DER differs from selected cache pin")
    elif selected.get("new_root_der") is not None:
        raise ValueError("new Google root DER selected for disabled RKP root")
    snapshot_ref = selected.get("revocation_snapshot")
    if not isinstance(snapshot_ref, dict):
        raise MissingProfileEvidence("selected Pixel revocation snapshot absent")
    snapshot = _selected_file(root, snapshot_ref, "Pixel revocation snapshot", 1048576)
    if hashlib.sha256(snapshot).digest() != snapshot_hash:
        raise ValueError("Pixel cache snapshot digest differs")
    observed = snapshot_ref.get("observed_at_unix")
    max_age = snapshot_ref.get("max_age_seconds")
    if (type(observed) is not int or type(max_age) is not int or max_age <= 0
            or not 0 <= block_timestamp - observed <= max_age):
        raise ValueError("Pixel selected revocation snapshot freshness policy differs")
    _request, _peer, node_chain, image_chain, _signatures = _proof(proof)
    records: dict[bytes, tuple[bytes, bytes]] = {}
    for chain in (node_chain, image_chain):
        hashes = [keccak(cert) for cert in chain]
        _leaf_cert, leaf_serial, *_ = _leaf(chain[0])
        _ca1, serial1, path1, _i1, _s1, validity1 = _ca(chain[1])
        _ca2, serial2, path2, _i2, _s2, validity2 = _ca(chain[2])
        _root_cert, root_serial, root_path, *_ = _ca(chain[3])
        if (path1 < 0 or path2 < 1 or root_path < 2
                or hashes[3] not in (old_root, new_root)):
            raise ValueError("Pixel certificate path/root differs from cache")
        old = hashes[3] == old_root
        for table, key, parent, serial, validity in (
                ("tier1", hashes[1], hashes[2], serial1, validity1),
                ("tier2", hashes[2], hashes[3], serial2, validity2)):
            found = _record(view, cache, table, key, block_hash)
            before, after = _validity(validity)
            if (not found[6] or found[0] != parent or found[1] != keccak(serial)
                    or found[2] != keccak(root_serial)
                    or found[3] != int(before.timestamp())
                    or found[4] != int(after.timestamp()) or found[5] != old):
                raise ValueError("Pixel " + table + " cache record differs from signed DER")
        if not _call(view, cache, "isTrustedTier1(bytes32)", (hashes[1],),
                     ["bool"], block_hash)[0]:
            raise ValueError("Pixel issuer tier1 not trusted at Claim block")
        for serial in (leaf_serial, serial1, serial2, root_serial):
            if _call(view, cache, "revokedSerialHash(bytes32)", (keccak(serial),),
                     ["bool"], block_hash)[0]:
                raise ValueError("Pixel certificate serial revoked at Claim block")
        records[hashes[1]] = (hashes[2], hashes[3])
    return PixelCacheInputs(old_root, new_root, records, snapshot, snapshot_hash,
                            datetime.fromtimestamp(block_timestamp, tz=timezone.utc),
                            "selected external revocation snapshot freshness/source is an audited assumption")
