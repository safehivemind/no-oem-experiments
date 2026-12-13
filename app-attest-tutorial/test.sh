#!/bin/bash
# Contract tests, IssueOps on anvil, and compare.py on the released approved executable against the notarized release.
set -euo pipefail
cd "$(dirname "$0")"
export FOUNDRY_DISABLE_NIGHTLY_WARNING=1
(cd contracts && forge test)
python3 -m pytest -q tests
python3 compare.py release/approved-guestbook release/Guestbook-macos-arm64.zip
