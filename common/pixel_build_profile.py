"""Pixel author-build provenance against an independently selected boot digest.

The record binds source and named build inputs to an authored OTA claim. It
does not prove that those inputs produced the OTA or that its AVB digest was
derived correctly; raw artifact and independent rebuild are separate gates.
"""

from __future__ import annotations

import hashlib
from pathlib import Path
import re
from urllib.parse import urlparse
try:
    import tomllib
except ModuleNotFoundError:  # Python 3.10 reviewer environment.
    import tomli as tomllib

from common.measured_profile import (
    ProfileResult, _digest, _file, _file_sha256, _json, _read,
)


SCHEMA = "no-oem-measured-peer-profile-v1"
REPORT_SCHEMA = "no-oem-peer-author-build-v1"
RELATION = "operator_observed_signed_ota_vbmeta"
FIXED_SOURCE = frozenset((
    "pixel/build_apk.sh", "pixel/app/canon_zip.py", "pixel/ota/ota_patch.sh",
    "pixel/repro/privapp-permissions-edgetee.xml",
    "pixel/supervisor/AndroidManifest.xml", "pixel/supervisor/USES_WASM",
    "pixel/supervisor/res/xml/device_admin.xml",
    "pixel/supervisor/assets/module.js", "pixel/supervisor/assets/qrcode.min.js",
    "pixel/light-client/android/Cargo.toml", "pixel/light-client/android/Cargo.lock",
    "pixel/light-client/android/src/lib.rs",
    "pixel/light-client/proof-gate/Cargo.toml", "pixel/light-client/proof-gate/Cargo.lock",
    "pixel/light-client/proof-gate/src/lib.rs",
    "pixel/light-client/proof-gate/src/demo_v1.rs",
    "pixel/loader/tools/build_engine.sh", "pixel/loader/tools/engine.c",
))
JARS = ("runtime-1.7.5.jar", "wasm-1.7.5.jar", "wasi-1.7.5.jar",
        "log-1.7.5.jar", "rustls-platform-verifier-android-0.1.1.jar",
        "kotlin-stdlib-2.0.21.jar")


def required_sources(root: Path) -> frozenset[str]:
    """Mirror Java, Rust, resource and asset globs actually packaged by build."""
    java = {p.relative_to(root).as_posix() for p in
            (root / "pixel/supervisor/src/com/edgetee/supervisor").glob("*.java")}
    proof = {p.relative_to(root).as_posix() for p in
             (root / "pixel/light-client/proof-gate/src").glob("*.rs")}
    assets = {p.relative_to(root).as_posix() for p in
              (root / "pixel/supervisor/assets").rglob("*")
              if p.is_file() and
              p != root / "pixel/supervisor/assets/engine.wasm"}
    resources = {p.relative_to(root).as_posix() for p in
                 (root / "pixel/supervisor/res").rglob("*") if p.is_file()}
    if not java or not proof or not assets or not resources:
        raise ValueError("Pixel compiled source tree absent")
    return FIXED_SOURCE | java | proof | assets | resources


def _hash(value: object, label: str) -> bytes:
    return _digest(value, label)


def _size(value: object, label: str) -> int:
    if type(value) is not int or not 0 < value < 8_000_000_000:
        raise ValueError(label + " size invalid")
    return value


def _nonempty(value: object, label: str) -> str:
    if not isinstance(value, str) or not value.strip() or len(value) > 1024:
        raise ValueError(label + " missing")
    return value


def _artifact(root: Path, value: object, label: str) -> tuple[bytes, str]:
    if not isinstance(value, dict) or set(value) != {"sha256", "size", "path"}:
        raise ValueError(label + " artifact record invalid")
    digest = _hash(value["sha256"], label)
    size = _size(value["size"], label)
    path = value["path"]
    if path is None:
        return digest, "MISSING"
    file = _file(root, path)
    if file.stat().st_size != size or _file_sha256(root, path) != digest:
        raise ValueError(label + " artifact bytes differ from report")
    return digest, "PASS"


def _rpc(value: object, label: str) -> None:
    url = urlparse(_nonempty(value, label))
    if (url.scheme not in ("http", "https") or not url.netloc or url.username
            or url.password or url.query or url.fragment):
        raise ValueError(label + " URL invalid or contains credentials")


def check_pixel_build_profile(root: Path, profile_path: str, profile_sha256: str,
                              *, measured_artifact: bytes,
                              admitted_signer_digest: bytes) -> ProfileResult:
    """Validate selected Pixel source/report and optional raw artifact bytes.

    `measured_artifact` must come from a separately replayed fresh Android
    admission proof, never from this author report or its profile.
    """
    if not isinstance(measured_artifact, bytes) or len(measured_artifact) != 32:
        raise ValueError("independently selected Pixel boot digest required")
    if not isinstance(admitted_signer_digest, bytes) or len(admitted_signer_digest) != 32:
        raise ValueError("independently admitted Pixel APK signer digest required")
    root = root.resolve()
    profile_raw = _read(root, profile_path)
    if hashlib.sha256(profile_raw).digest() != _hash(profile_sha256, "selected profile"):
        raise ValueError("Pixel profile differs from selected digest")
    profile = _json(profile_raw, "Pixel profile")
    if (profile.get("schema") != SCHEMA or profile.get("role") != "pixel"
            or _hash(profile.get("measurement"), "profile measurement") != measured_artifact):
        raise ValueError("Pixel profile differs from selected boot measurement")
    sources = profile.get("source_sha256")
    if not isinstance(sources, dict) or not required_sources(root) <= set(sources):
        raise ValueError("Pixel compiled source closure absent")
    for path, expected in sources.items():
        if hashlib.sha256(_read(root, path)).digest() != _hash(expected, "source " + path):
            raise ValueError("Pixel source differs: " + path)
    reference = profile.get("author_build")
    if not isinstance(reference, dict) or set(reference) != {"path", "sha256"}:
        raise ValueError("Pixel authored build report reference absent")
    report_raw = _read(root, reference["path"])
    if hashlib.sha256(report_raw).digest() != _hash(reference["sha256"], "build report"):
        raise ValueError("Pixel authored build report differs from selected digest")
    report = _json(report_raw, "Pixel author build")
    if (report.get("schema") != REPORT_SCHEMA or report.get("role") != "pixel"
            or report.get("source_sha256") != sources
            or _hash(report.get("measured_output"), "author measured output") != measured_artifact
            or report.get("measurement_relation") != RELATION
            or _hash(report.get("verified_boot_digest"), "author boot digest") != measured_artifact):
        raise ValueError("Pixel author record differs from selected boot/source")
    _nonempty(report.get("command"), "Pixel build command")
    _nonempty(report.get("toolchain"), "Pixel toolchain")
    build_time = _nonempty(report.get("ota_build_time_utc"), "OTA package-rescan build time")
    if not re.fullmatch(r"20[0-9]{10}", build_time):
        raise ValueError("OTA package-rescan build time invalid")
    _nonempty(report.get("supervisor_version"), "supervisor image version")

    base = report.get("upstream_base")
    if not isinstance(base, dict):
        raise ValueError("Pixel upstream OS base absent")
    _nonempty(base.get("build_id"), "upstream build ID")
    _nonempty(base.get("source_reference"), "upstream OTA source reference")
    _hash(base.get("sha256"), "upstream OTA")
    _size(base.get("size"), "upstream OTA")

    dependencies = report.get("dependencies")
    if not isinstance(dependencies, dict):
        raise ValueError("Pixel dependency manifest absent")
    revision = _nonempty(dependencies.get("helios_revision"), "Helios revision")
    if not re.fullmatch(r"[0-9a-f]{40}", revision):
        raise ValueError("Helios revision invalid")
    try:
        cargo = tomllib.loads(_read(root, "pixel/light-client/android/Cargo.toml").decode("utf-8"))
        pinned = cargo["dependencies"]["helios-ethereum"]["rev"]
    except (UnicodeError, ValueError, KeyError, TypeError) as exc:
        raise ValueError("Helios Cargo dependency revision absent") from exc
    if pinned != revision:
        raise ValueError("Helios revision differs from compiled Cargo.toml")
    if (_hash(dependencies.get("cargo_lock_sha256"), "Android Cargo lock") !=
            _hash(sources["pixel/light-client/android/Cargo.lock"], "source Cargo lock")):
        raise ValueError("Android Cargo lock reference differs")
    for field in ("ndk_version", "rustc_version", "android_build_tools",
                  "quickjs_revision", "wasi_sdk_version"):
        _nonempty(dependencies.get(field), field)
    for field in ("android_platform_jar_sha256", "ndk_clang_sha256",
                  "avbroot_sha256", "quickjs_source_sha256", "wasi_clang_sha256"):
        _hash(dependencies.get(field), field)
    jars = dependencies.get("jars")
    if not isinstance(jars, dict) or set(jars) != set(JARS):
        raise ValueError("Pixel packaged JAR dependency closure incomplete")
    for name, digest in jars.items():
        wanted = _hash(digest, name)
        vendor = root / "pixel/light-client/android/vendor" / name
        if vendor.is_file() and _file_sha256(root, vendor.relative_to(root).as_posix()) != wanted:
            raise ValueError(name + " vendored bytes differ from dependency reference")
    engine = _hash(dependencies.get("engine_wasm_sha256"), "engine WASM")
    engine_path = root / "pixel/supervisor/assets/engine.wasm"
    if (engine_path.is_file() and
            _file_sha256(root, "pixel/supervisor/assets/engine.wasm") != engine):
        raise ValueError("engine WASM bytes differ from dependency reference")

    compiled = report.get("compile_time")
    if not isinstance(compiled, dict):
        raise ValueError("Pixel native compile-time pins absent")
    _hash(compiled.get("checkpoint"), "compiled checkpoint")
    _rpc(compiled.get("consensus_rpc"), "consensus RPC")
    _rpc(compiled.get("execution_rpc"), "execution RPC")

    outputs = report.get("outputs")
    if not isinstance(outputs, dict):
        raise ValueError("Pixel build outputs absent")
    native, _ = _artifact(root, outputs.get("native_library"), "native library")
    signed_apk, _ = _artifact(root, outputs.get("signed_apk"), "one-shot signed APK")
    embedded_apk, _ = _artifact(root, outputs.get("embedded_apk"), "embedded system APK")
    _artifact(root, outputs.get("unsigned_aligned_apk"), "unsigned aligned APK")
    _artifact(root, outputs.get("vbmeta_image"), "vbmeta image")
    if native != _hash(outputs.get("native_entry_sha256"), "APK native entry"):
        raise ValueError("APK native entry differs from native library")
    if signed_apk != embedded_apk:
        raise ValueError("development APK cannot stand in for one-shot embedded APK")
    if outputs["signed_apk"]["size"] != outputs["embedded_apk"]["size"]:
        raise ValueError("embedded system APK size differs from one-shot signed APK")
    if (_hash(outputs.get("apk_signer_certificate_sha256"), "one-shot APK signer") !=
            admitted_signer_digest):
        raise ValueError("one-shot APK signer differs from independently admitted certificate")
    ota, ota_integrity = _artifact(root, report.get("artifact"), "signed OTA")
    if ota != _hash(outputs.get("signed_ota_sha256"), "signed OTA output"):
        raise ValueError("signed OTA artifact reference differs")
    avb = report.get("avb")
    if not isinstance(avb, dict) or _hash(avb.get("vbmeta_digest"), "AVB digest") != measured_artifact:
        raise ValueError("AVB digest differs from selected boot digest")
    _hash(avb.get("ota_certificate_sha256"), "OTA signer certificate")
    _hash(avb.get("avb_public_key_sha256"), "AVB public key")
    for name in ("ota_verify", "avbtool_digest"):
        command = avb.get(name)
        if (not isinstance(command, dict) or set(command) != {"command", "exit_code"}
                or type(command["exit_code"]) is not int or command["exit_code"] != 0):
            raise ValueError(name + " authored verification record absent")
        _nonempty(command["command"], name + " command")
    return ProfileResult(
        "pixel", measured_artifact, "PASS", "CONSISTENT", ota_integrity,
        "MISSING", "author-observed signed OTA to vbmeta and embedded APK mapping; "
        "source-to-image compilation and independent rebuild not replayed")
