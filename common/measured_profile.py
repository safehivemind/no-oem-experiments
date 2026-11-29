"""Offline source/build-record integrity for a selected measured peer image.

This checks included bytes and author-record consistency. It does not prove
that a compiler produced an image from the listed source, or that an optional
independent rebuild matched. Those are separate claims.
"""
from __future__ import annotations

from dataclasses import dataclass
import hashlib
import json
from pathlib import Path, PurePosixPath


REQUIRED_SOURCE = {
    "dstack": frozenset((
        "common/protocol.py", "common/parcel_receipt.py", "common/peer.py",
        "dstack/participant.py", "dstack/policy.py", "dstack/agent.py",
        "dstack/live.py", "dstack/Dockerfile", "dstack/requirements.lock",
        "dstack/live-policy.json", "dstack/adapter-runtime.json",
    )),
    "silabs": frozenset((
        "silabs/rpc-client/fw/protocol.h",
        "silabs/rpc-client/fw/protocol.c",
        "silabs/rpc-client/fw/app_init.c",
        "silabs/rpc-client/fw/app_init.h",
        "silabs/rpc-client/fw/graffiti.c",
        "silabs/rpc-client/fw/graffiti.h",
        "silabs/rpc-client/fw/app_se_manager_attestation.c",
        "silabs/rpc-client/fw/app_se_manager_attestation.h",
        "silabs/rpc-client/fw/app_se_manager_macro.h",
        "silabs/rpc-client/fw/policy_reader.h",
        "silabs/rpc-client/fw/peer_v1.c",
        "silabs/rpc-client/fw/peer_v1.h",
        "silabs/rpc-client/fw/peer_exchange_v1.c",
        "silabs/rpc-client/fw/peer_exchange_v1.h",
        "silabs/rpc-client/fw/scope_custody_v1.c",
        "silabs/rpc-client/fw/scope_custody_v1.h",
        "silabs/rpc-client/fw/scope_seed_transfer.c",
        "silabs/rpc-client/fw/scope_seed_transfer.h",
        "silabs/rpc-client/fw/scope_seed_v1.c",
        "silabs/rpc-client/fw/scope_seed_v1.h",
        "silabs/rpc-client/fw/scope_session.c",
        "silabs/rpc-client/fw/scope_session.h",
        "silabs/rpc-client/fw/scope_keys.c",
        "silabs/rpc-client/fw/scope_keys.h",
        "silabs/rpc-client/fw/application_v1.c",
        "silabs/rpc-client/fw/application_v1.h",
        "silabs/rpc-client/fw/application_sign.c",
        "silabs/rpc-client/fw/application_sign.h",
        "silabs/rpc-client/fw/app_process.c", "silabs/rpc-client/fw/policy.h",
        "silabs/rpc-client/fw/app_process.h",
        "silabs/rpc-client/fw/admission_v1.c",
        "silabs/rpc-client/fw/admission_v1.h",
        "silabs/rpc-client/fw/chain_view_v1.c",
        "silabs/rpc-client/fw/chain_view_v1.h",
        "silabs/rpc-client/fw/tls_pin.c",
        "silabs/rpc-client/fw/tls_pin.h",
        "silabs/rpc-client/fw/rpc_root.h",
        "silabs/rpc-client/fw/scope_selftest.c",
        "silabs/rpc-client/fw/scope_selftest.h",
        "silabs/rpc-client/fw/rpc_client.slcp",
    )),
}


class MissingProfileEvidence(Exception):
    """Selected source, report, or measured artifact reference is unavailable."""


@dataclass(frozen=True)
class ProfileResult:
    role: str
    measurement: bytes
    source_integrity: str
    author_records: str
    artifact_byte_integrity: str
    independent_rebuild: str
    assumption: str


def _digest(value, label: str) -> bytes:
    if not isinstance(value, str):
        raise ValueError(label + " must be SHA-256 hex")
    value = value.removeprefix("0x").removeprefix("sha256:")
    if len(value) != 64:
        raise ValueError(label + " wrong digest width")
    try:
        return bytes.fromhex(value)
    except ValueError as exc:
        raise ValueError(label + " invalid digest hex") from exc


def _file(root: Path, name: str) -> Path:
    if not isinstance(name, str):
        raise ValueError("profile path must be relative")
    part = PurePosixPath(name)
    if (part.is_absolute() or ".." in part.parts or "." in part.parts
            or any(item in (".git", ".local") or item.startswith(".env") for item in part.parts)
            or str(part) != name or not part.parts):
        raise ValueError("unsafe profile path")
    path = root.joinpath(*part.parts)
    if any(root.joinpath(*part.parts[:i]).is_symlink() for i in range(1, len(part.parts) + 1)):
        raise ValueError("profile path traverses symlink")
    if not path.is_file():
        raise MissingProfileEvidence("selected profile file missing: " + name)
    return path


def _read(root: Path, name: str) -> bytes:
    path = _file(root, name)
    if path.stat().st_size > 16 * 1024 * 1024:
        raise ValueError("profile metadata/source file too large: " + name)
    return path.read_bytes()


def _file_sha256(root: Path, name: str) -> bytes:
    digest = hashlib.sha256()
    with _file(root, name).open("rb") as stream:
        while chunk := stream.read(1024 * 1024):
            digest.update(chunk)
    return digest.digest()


def _json(data: bytes, label: str) -> dict:
    def unique(pairs):
        result = {}
        for key, value in pairs:
            if key in result:
                raise ValueError(label + " has duplicate JSON key")
            result[key] = value
        return result
    try:
        value = json.loads(data, object_pairs_hook=unique)
    except (UnicodeError, ValueError) as exc:
        raise ValueError(label + " is not unique JSON") from exc
    if not isinstance(value, dict):
        raise ValueError(label + " must be JSON object")
    return value


def check_profile(root: Path, profile_path: str, profile_sha256: str,
                  *, role: str, measured_artifact: bytes) -> ProfileResult:
    """Replay one selected profile and report against independently measured bytes.

    The profile digest and measured artifact must be selected outside the
    courier/author report. Missing optional raw image bytes are recorded, not
    mistaken for an independent rebuild.
    """
    if role not in REQUIRED_SOURCE or not isinstance(measured_artifact, bytes) or len(measured_artifact) != 32:
        raise ValueError("unsupported measured profile or measurement")
    root = root.resolve()
    profile_raw = _read(root, profile_path)
    if hashlib.sha256(profile_raw).digest() != _digest(profile_sha256, "selected profile"):
        raise ValueError("profile differs from selected digest")
    profile = _json(profile_raw, "profile")
    if (profile.get("schema") != "no-oem-measured-peer-profile-v1"
            or profile.get("role") != role
            or _digest(profile.get("measurement"), "profile measurement") != measured_artifact):
        raise ValueError("profile measurement differs from selected quote/EAT")
    sources = profile.get("source_sha256")
    if not isinstance(sources, dict) or not REQUIRED_SOURCE[role] <= set(sources):
        raise ValueError("required measured peer source closure absent")
    for path, expected in sources.items():
        if hashlib.sha256(_read(root, path)).digest() != _digest(expected, "source " + path):
            raise ValueError("selected source differs: " + path)
    report_ref = profile.get("author_build")
    if not isinstance(report_ref, dict) or set(report_ref) != {"path", "sha256"}:
        raise ValueError("authored build report reference absent")
    report_raw = _read(root, report_ref["path"])
    if hashlib.sha256(report_raw).digest() != _digest(report_ref["sha256"], "build report"):
        raise ValueError("authored build report differs from selected digest")
    report = _json(report_raw, "author build report")
    if (report.get("schema") != "no-oem-peer-author-build-v1"
            or report.get("role") != role or report.get("source_sha256") != sources
            or _digest(report.get("measured_output"), "author measured output") != measured_artifact
            or not isinstance(report.get("command"), str) or not report["command"]
            or not isinstance(report.get("toolchain"), str) or not report["toolchain"]):
        raise ValueError("author build record differs from selected source/measurement")
    artifact = report.get("artifact")
    if not isinstance(artifact, dict) or set(artifact) != {"sha256", "path"}:
        raise ValueError("author artifact digest/path record absent")
    artifact_hash = _digest(artifact["sha256"], "author artifact")
    artifact_integrity = "MISSING"
    if artifact["path"] is not None:
        if _file_sha256(root, artifact["path"]) != artifact_hash:
            raise ValueError("author artifact bytes differ from report")
        artifact_integrity = "PASS"
    if role == "dstack":
        if (report.get("measurement_relation") != "oci_manifest_digest_in_quote_compose"
                or _digest(report.get("registry_manifest_digest"), "registry manifest") !=
                measured_artifact):
            raise ValueError("dstack image/compose report differs from quote digest")
        assumption = "author-published source-to-OCI image mapping; compilation not independently reproduced"
    else:
        if (report.get("measurement_relation") != "operator_observed_signed_image_arot"
                or _digest(report.get("signed_image_sha256"), "signed image") != artifact_hash):
            raise ValueError("SiLabs signed-image/ARoT relation absent or differs")
        assumption = "operator-observed signed-image to ARoT mapping; derivation not independently replayed"
    return ProfileResult(role, measured_artifact, "PASS", "CONSISTENT",
                         artifact_integrity, "MISSING", assumption)
