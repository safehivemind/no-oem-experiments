#!/bin/bash
# compile.sh -> build/CheckIn.app/Contents/MacOS/checkin, unsigned apart from the linker's ad hoc signature.
# The output path is part of the build: ld derives LC_UUID (page 0) from it.
set -euo pipefail
cd "$(dirname "$0")"
export DEVELOPER_DIR=/Applications/Xcode.app/Contents/Developer
mkdir -p build/CheckIn.app/Contents/MacOS
xcrun swiftc -O -parse-as-library -target arm64-apple-macos27.0 -framework DeviceCheck -framework IOKit App.swift -o build/CheckIn.app/Contents/MacOS/checkin
