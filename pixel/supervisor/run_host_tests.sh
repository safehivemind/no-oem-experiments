#!/bin/bash
# Ring 1: pure-Java gate logic on the JVM. No device needed.
set -euo pipefail
cd "$(dirname "$0")"
rm -rf build/host && mkdir -p build/host
javac -d build/host src/com/edgetee/supervisor/AppHash.java \
                    src/com/edgetee/supervisor/Canon.java \
                    src/com/edgetee/supervisor/ContentId.java \
                    src/com/edgetee/supervisor/GraffitiMessage.java \
                    src/com/edgetee/supervisor/PeerPolicyGate.java \
                    src/com/edgetee/supervisor/PeerTranscriptGate.java \
                    src/com/edgetee/supervisor/PeerProposalBinding.java \
                    src/com/edgetee/supervisor/PeerImportGate.java \
                    src/com/edgetee/supervisor/PeerSessionDeadline.java \
                    src/com/edgetee/supervisor/PixelProtocolV1.java \
                    src/com/edgetee/supervisor/ParcelReceiptV1.java \
                    src/com/edgetee/supervisor/ExactParcelCache.java \
                    src/com/edgetee/supervisor/ProcessPeerKey.java \
                    src/com/edgetee/supervisor/Keccak256.java \
                    src/com/edgetee/supervisor/DemoV1RequestCodec.java \
                    src/com/edgetee/supervisor/ApplicationGraffitiSigner.java \
                    src/com/edgetee/supervisor/PolicyRoute.java \
                    src/com/edgetee/supervisor/Transcript.java
javac -d build/host -cp build/host test/HostTest.java
java -cp build/host HostTest
javac -d build/host -cp build/host test/ParcelReceiptFixtureTest.java
python3 - <<'PY'
import json
import pathlib
import subprocess

fixture = pathlib.Path('../../fixtures/parcel-receipt-v1.json')
for case in json.loads(fixture.read_text())['cases']:
    subprocess.run([
        'java', '-cp', 'build/host',
        'com.edgetee.supervisor.ParcelReceiptFixtureTest',
        case['transcript'], case['envelope'],
        case['recipient_acceptance_signature'], case['parcel_signature'],
        case['sender_public_key'], case['preimage'],
    ], check=True)
PY
