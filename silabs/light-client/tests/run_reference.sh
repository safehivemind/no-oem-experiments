#!/usr/bin/env bash
set -euo pipefail
ROOT=$(cd "$(dirname "$0")/.." && pwd)
: "${HELIOS_ROOT:?Set HELIOS_ROOT to the existing Helios checkout}"
export ROOT HELIOS_ROOT
python3 - <<'PY'
import os,json,shutil
from pathlib import Path
r=Path(os.environ['ROOT']);h=Path(os.environ['HELIOS_ROOT']).resolve();p=r/'build/helios-reference'
(p/'src').mkdir(parents=True,exist_ok=True)
shutil.copyfile(r/'tests/helios-reference/src/main.rs',p/'src/main.rs')
(p/'Cargo.toml').write_text('[package]\nname="chip-helios-reference"\nversion="0.1.0"\nedition="2021"\n[dependencies]\nhelios-consensus-core={path='+json.dumps(str(h/'ethereum/consensus-core'))+'}\nserde_json="1"\n')
if not (p/'Cargo.lock').exists():shutil.copyfile(h/'Cargo.lock',p/'Cargo.lock')
PY
cargo run --release --manifest-path "$ROOT/build/helios-reference/Cargo.toml" -- \
  "${1:-$ROOT/build/live}"
