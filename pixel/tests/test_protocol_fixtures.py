#!/usr/bin/env python3
"""Compare Pixel's v1 Java codec with both integration-owned JSON fixtures."""

import json
from pathlib import Path
import subprocess
import tempfile


ROOT = Path(__file__).resolve().parents[2]
SRC = ROOT / "pixel/supervisor"
protocol = json.loads((ROOT / "fixtures/protocol-v1.json").read_text())
application = json.loads((ROOT / "fixtures/application-v1.json").read_text())
deployment = json.loads((ROOT / "config/deployments/application.json").read_text())

with tempfile.TemporaryDirectory(prefix="pixel-protocol-v1-") as directory:
    subprocess.run([
        "javac", "-d", directory,
        str(SRC / "src/com/edgetee/supervisor/PixelProtocolV1.java"),
        str(SRC / "src/com/edgetee/supervisor/Keccak256.java"),
        str(SRC / "src/com/edgetee/supervisor/DemoV1RequestCodec.java"),
        str(SRC / "test/ProtocolFixtureProbe.java"),
        str(SRC / "test/DemoFixtureProbe.java"),
    ], check=True)
    result = subprocess.run([
        "java", "-cp", directory, "ProtocolFixtureProbe",
        protocol["encoded_hex"], protocol["test_only_scope_seed_hex"],
        protocol["test_only_nonce_hex"],
        str(protocol["test_only_sender_ephemeral_scalar"]),
        str(protocol["test_only_recipient_ephemeral_scalar"]),
        protocol["graffiti_raw_hex"], protocol["possession_context_hash_hex"],
        application["context_hash"].removeprefix("0x"),
        application["request"][7].removeprefix("0x"),
        protocol["identity_p256_public_hex"],
        protocol["identity_p256_signature_der_hex"],
        protocol["identity_p256_signature_raw_hex"],
        application["forbidden_raw"].removeprefix("0x"),
        protocol["identity_k1_public_hex"],
        protocol["identity_k1_signature_der_hex"],
    ], check=True, text=True, capture_output=True)
    demo = subprocess.run([
        "java", "-cp", directory, "DemoFixtureProbe",
        application["application"], *map(str, application["request"]),
    ], check=True, text=True, capture_output=True)
actual = dict(line.split("=", 1) for line in result.stdout.splitlines())
actual["application_context_hash"] = demo.stdout.strip()
expected = {
    "encoded": protocol["encoded_hex"],
    "transcript_hash": protocol["transcript_sha256"],
    "envelope": protocol["envelope_hex"],
    "opened_seed": protocol["test_only_scope_seed_hex"],
    "custody_public": protocol["custody_public_hex"],
    "application_public": protocol["application_public_hex"],
    "graffiti_digest": protocol["graffiti_digest_hex"],
    "possession_raw": protocol["possession_raw_hex"],
    "possession_digest": protocol["possession_digest_hex"],
    "application_fixture_digest": application["possession_digest"].removeprefix("0x"),
    "forbidden_raw_digest": application["forbidden_digest"].removeprefix("0x"),
    # Read-only eth_call of deployed DemoV1.applicationDigest at `finalized`.
    "deployed_application_digest": "2d4d045591d207f208cbd42d50b55234a179f29cd3cab147cf082f9f580298a3",
    "application_context_hash": application["context_hash"].removeprefix("0x"),
    "deployed_application": deployment["address"].lower().removeprefix("0x"),
    "deployed_runtime_hash": deployment["runtime_keccak"].lower().removeprefix("0x"),
    "tampered_parcel_rejected": "true",
    "changed_challenge_rejected": "true",
    "wrong_recipient_key_rejected": "true",
    "wrong_epoch_rejected": "true",
    "zero_seed_rejected": "true",
    "identity_p256_der_verified": "true",
    "identity_p256_raw_verified": "true",
    "identity_changed_recipient_rejected": "true",
    "identity_k1_der_verified": "true",
    "identity_k1_changed_recipient_rejected": "true",
    "identity_k1_bad_signature_rejected": "true",
    "identity_k1_off_curve_rejected": "true",
}
for name, wanted in expected.items():
    got = actual.get(name)
    if got != wanted:
        raise AssertionError(f"{name}: got {got}, expected {wanted}")
print(f"PASS Pixel protocol v1: {len(expected)} deployed/peer/application fixture fields")
