"""Synthetic Pixel author-profile wiring; no final OTA or phone result."""

import hashlib
import json
from pathlib import Path
import tempfile
import unittest

from common.pixel_build_profile import (
    FIXED_SOURCE, JARS, check_pixel_build_profile, required_sources,
)


BOOT = bytes.fromhex("12" * 32)
SIGNER = bytes.fromhex("36" * 32)


def digest(raw):
    return "0x" + hashlib.sha256(raw).hexdigest()


def write_json(path, value):
    raw = (json.dumps(value, sort_keys=True) + "\n").encode()
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(raw)
    return digest(raw)


class PixelBuildProfileTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        rev = "89ac422fdf989ac9637bfa646f258316c06fb17d"
        for relative in FIXED_SOURCE | {
                "pixel/supervisor/src/com/edgetee/supervisor/PeerTransportService.java"}:
            path = self.root / relative
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_bytes(("fixture " + relative).encode())
        (self.root / "pixel/light-client/android/Cargo.toml").write_text(
            '[dependencies]\nhelios-ethereum = { rev = "' + rev + '" }\n')
        self.sources = {name: digest((self.root / name).read_bytes())
                        for name in required_sources(self.root)}
        self.report = {
            "schema": "no-oem-peer-author-build-v1", "role": "pixel",
            "source_sha256": self.sources, "measured_output": "0x" + BOOT.hex(),
            "verified_boot_digest": "0x" + BOOT.hex(),
            "measurement_relation": "operator_observed_signed_ota_vbmeta",
            "command": "synthetic build; never deployed", "toolchain": "synthetic toolchain",
            "ota_build_time_utc": "202609231900", "supervisor_version": "fixture-v1",
            "upstream_base": {"build_id": "fixture-bluejay",
                              "source_reference": "fixture upstream archive",
                              "sha256": "0x" + "21" * 32,
                              "size": 1500000000},
            "dependencies": {
                "helios_revision": rev,
                "cargo_lock_sha256": self.sources["pixel/light-client/android/Cargo.lock"],
                "ndk_version": "27.2", "rustc_version": "1.89", "android_build_tools": "34.0.0",
                "quickjs_revision": "fixture-quickjs", "wasi_sdk_version": "33",
                "android_platform_jar_sha256": "0x" + "26" * 32,
                "ndk_clang_sha256": "0x" + "27" * 32,
                "avbroot_sha256": "0x" + "28" * 32,
                "quickjs_source_sha256": "0x" + "29" * 32,
                "wasi_clang_sha256": "0x" + "2a" * 32,
                "jars": {name: "0x" + "23" * 32 for name in JARS},
                "engine_wasm_sha256": "0x" + "24" * 32,
            },
            "compile_time": {"checkpoint": "0x" + "25" * 32,
                             "consensus_rpc": "https://example.org/consensus",
                             "execution_rpc": "http://127.0.0.1:18889"},
            "outputs": {
                "native_library": self.artifact("31"),
                "unsigned_aligned_apk": self.artifact("32"),
                "signed_apk": self.artifact("33"),
                "embedded_apk": self.artifact("33"),
                "vbmeta_image": self.artifact("34"),
                "native_entry_sha256": "0x" + "31" * 32,
                "signed_ota_sha256": "0x" + "35" * 32,
                "apk_signer_certificate_sha256": "0x" + "36" * 32,
            },
            "artifact": self.artifact("35"),
            "avb": {"vbmeta_digest": "0x" + BOOT.hex(),
                    "ota_certificate_sha256": "0x" + "37" * 32,
                    "avb_public_key_sha256": "0x" + "38" * 32,
                    "ota_verify": {"command": "fixture avbroot ota verify", "exit_code": 0},
                    "avbtool_digest": {"command": "fixture avbtool digest", "exit_code": 0}},
        }

    @staticmethod
    def artifact(octet):
        return {"sha256": "0x" + octet * 32, "size": 123, "path": None}

    def check(self):
        report_hash = write_json(self.root / "report.json", self.report)
        profile = {"schema": "no-oem-measured-peer-profile-v1", "role": "pixel",
                   "measurement": "0x" + BOOT.hex(), "source_sha256": self.sources,
                   "author_build": {"path": "report.json", "sha256": report_hash}}
        selected = write_json(self.root / "profile.json", profile)
        return check_pixel_build_profile(self.root, "profile.json", selected,
                                         measured_artifact=BOOT,
                                         admitted_signer_digest=SIGNER)

    def test_consistent_author_record_still_reports_build_gap(self):
        result = self.check()
        self.assertEqual((result.source_integrity, result.author_records),
                         ("PASS", "CONSISTENT"))
        self.assertEqual((result.artifact_byte_integrity, result.independent_rebuild),
                         ("MISSING", "MISSING"))
        self.assertIn("author-observed", result.assumption)

    def test_raw_ota_hash_checks_bytes_separately(self):
        raw = b"synthetic-ota-payload"
        (self.root / "candidate.zip").write_bytes(raw)
        self.report["artifact"] = {"sha256": digest(raw), "size": len(raw),
                                   "path": "candidate.zip"}
        self.report["outputs"]["signed_ota_sha256"] = digest(raw)
        self.assertEqual(self.check().artifact_byte_integrity, "PASS")
        (self.root / "candidate.zip").write_bytes(b"changed")
        with self.assertRaisesRegex(ValueError, "artifact bytes differ"):
            self.check()

    def test_missing_compiled_java_or_changed_source_fails(self):
        missing = "pixel/supervisor/src/com/edgetee/supervisor/PeerTransportService.java"
        self.sources.pop(missing)
        self.report["source_sha256"] = self.sources
        with self.assertRaisesRegex(ValueError, "source closure absent"):
            self.check()
        self.sources[missing] = digest((self.root / missing).read_bytes())
        (self.root / missing).write_bytes(b"changed")
        with self.assertRaisesRegex(ValueError, "source differs"):
            self.check()

    def test_new_packaged_asset_or_resource_cannot_be_omitted(self):
        extra_asset = self.root / "pixel/supervisor/assets/new-policy.js"
        extra_asset.write_bytes(b"new")
        with self.assertRaisesRegex(ValueError, "source closure absent"):
            self.check()
        self.sources[extra_asset.relative_to(self.root).as_posix()] = digest(b"new")
        extra_res = self.root / "pixel/supervisor/res/raw/new-policy.xml"
        extra_res.parent.mkdir(parents=True, exist_ok=True)
        extra_res.write_bytes(b"<new/>")
        with self.assertRaisesRegex(ValueError, "source closure absent"):
            self.check()

    def test_old_ota_cannot_be_paired_with_new_apk_or_boot_digest(self):
        self.report["outputs"]["embedded_apk"]["sha256"] = "0x" + "40" * 32
        with self.assertRaisesRegex(ValueError, "development APK cannot stand in"):
            self.check()
        self.report["outputs"]["embedded_apk"]["sha256"] = "0x" + "33" * 32
        self.report["outputs"]["signed_ota_sha256"] = "0x" + "41" * 32
        with self.assertRaisesRegex(ValueError, "signed OTA artifact reference differs"):
            self.check()
        self.report["outputs"]["signed_ota_sha256"] = "0x" + "35" * 32
        self.report["avb"]["vbmeta_digest"] = "0x" + "42" * 32
        with self.assertRaisesRegex(ValueError, "AVB digest differs"):
            self.check()

    def test_missing_signer_or_wrong_helios_revision_fails(self):
        self.report["outputs"].pop("apk_signer_certificate_sha256")
        with self.assertRaisesRegex(ValueError, "one-shot APK signer"):
            self.check()
        self.report["outputs"]["apk_signer_certificate_sha256"] = "0x" + "36" * 32
        self.report["dependencies"]["helios_revision"] = "00" * 20
        with self.assertRaisesRegex(ValueError, "Helios revision differs"):
            self.check()

    def test_independent_admitted_signer_and_cargo_dependency_required(self):
        self.check()
        report_hash = write_json(self.root / "report.json", self.report)
        profile = {"schema": "no-oem-measured-peer-profile-v1", "role": "pixel",
                   "measurement": "0x" + BOOT.hex(), "source_sha256": self.sources,
                   "author_build": {"path": "report.json", "sha256": report_hash}}
        selected = write_json(self.root / "profile.json", profile)
        with self.assertRaisesRegex(ValueError, "independently admitted"):
            check_pixel_build_profile(self.root, "profile.json", selected,
                                      measured_artifact=BOOT, admitted_signer_digest=b"")
        with self.assertRaisesRegex(ValueError, "differs from independently admitted"):
            check_pixel_build_profile(self.root, "profile.json", selected,
                                      measured_artifact=BOOT,
                                      admitted_signer_digest=bytes.fromhex("99" * 32))
        cargo = self.root / "pixel/light-client/android/Cargo.toml"
        cargo.write_text("# " + self.report["dependencies"]["helios_revision"] +
                         "\n[dependencies]\nhelios-ethereum = { rev = \"" + "00" * 20 + "\" }\n")
        self.sources[cargo.relative_to(self.root).as_posix()] = digest(cargo.read_bytes())
        with self.assertRaisesRegex(ValueError, "Helios revision differs"):
            self.check()

    def test_packaged_dependency_bytes_and_rpc_reference_fail_closed(self):
        engine = self.root / "pixel/supervisor/assets/engine.wasm"
        engine.write_bytes(b"engine")
        with self.assertRaisesRegex(ValueError, "engine WASM bytes differ"):
            self.check()
        self.report["dependencies"]["engine_wasm_sha256"] = digest(b"engine")
        jar = self.root / "pixel/light-client/android/vendor/kotlin-stdlib-2.0.21.jar"
        jar.parent.mkdir(parents=True, exist_ok=True)
        jar.write_bytes(b"jar")
        with self.assertRaisesRegex(ValueError, "vendored bytes differ"):
            self.check()
        self.report["dependencies"]["jars"][jar.name] = digest(b"jar")
        self.report["compile_time"]["execution_rpc"] = "https://example.org/?key=secret"
        with self.assertRaisesRegex(ValueError, "URL invalid or contains credentials"):
            self.check()

    def test_wrong_selected_measurement_or_self_asserted_relation_fails(self):
        with self.assertRaisesRegex(ValueError, "selected boot measurement"):
            report_hash = write_json(self.root / "report.json", self.report)
            profile = {"schema": "no-oem-measured-peer-profile-v1", "role": "pixel",
                       "measurement": "0x" + "45" * 32, "source_sha256": self.sources,
                       "author_build": {"path": "report.json", "sha256": report_hash}}
            selected = write_json(self.root / "profile.json", profile)
            check_pixel_build_profile(self.root, "profile.json", selected,
                                      measured_artifact=BOOT,
                                      admitted_signer_digest=SIGNER)
        self.report["measurement_relation"] = "self_asserted_verified"
        with self.assertRaisesRegex(ValueError, "author record differs"):
            self.check()

    def test_upstream_base_reference_required(self):
        self.report["upstream_base"].pop("source_reference")
        with self.assertRaisesRegex(ValueError, "upstream OTA source reference"):
            self.check()


if __name__ == "__main__":
    unittest.main()
