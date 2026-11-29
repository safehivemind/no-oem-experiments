#!/usr/bin/env bash
# Isolated prototype build atop the already-generated RPC SDK project. No flash.
set -euo pipefail
ROOT=$(cd "$(dirname "$0")" && pwd)
: "${BLST_ROOT:?Set BLST_ROOT to blst source directory containing src/server.c}"
export ROOT BLST_ROOT
python3 - <<'PY'
import os,shutil
from pathlib import Path
r=Path(os.environ['ROOT']);g=r/'build/generated';b=Path(os.environ['BLST_ROOT']).resolve()
base=r.parent/'rpc-client/build/generated'
if not (base/'rpc_client.Makefile').exists():raise SystemExit('First run ../rpc-client/build.sh to generate the SDK project')
if not g.exists():shutil.copytree(base,g,ignore=shutil.ignore_patterns('build','lst'))
for f in (r/'fw').iterdir():
    if f.is_file():shutil.copy2(f,g/f.name)
if (r/'build/live/network.h').exists():shutil.copy2(r/'build/live/network.h',g/'network.h')
cfg=g/'config/sl_memory_manager_region_config.h'
import re
cfg.write_text(re.sub(r'#define SL_STACK_SIZE \d+','#define SL_STACK_SIZE 65536',cfg.read_text()))
p=g/'rpc_client.project.mak'
text=(base/'rpc_client.project.mak').read_text()
text+='\n# Embedded light-client additions (isolated build)\n'
text+=f'INCLUDES += -I{b}/bindings\n'
text+='C_DEFS += -D__BLST_NO_ASM__ -D__BLST_NO_CPUID__\n'
text+='C_FLAGS += -fstack-usage\n'
text+=f'C_SOURCE_FILES += {b}/src/server.c bls_verify.c\n'
text+='$(OUTPUT_DIR)/server.o: C_FLAGS += -Os\n'
text+='$(OUTPUT_DIR)/bls_verify.o: C_FLAGS += -Os\n'
if (g/'consensus.c').exists():text+='C_SOURCE_FILES += consensus.c\n'
p.write_text(text)
PY
make -C "$ROOT/build/generated" -f rpc_client.Makefile -j"${JOBS:-8}"
if [ "${SIGN_FIRMWARE:-0}" = 1 ]; then
  : "${SIGNING_KEY:?Set SIGNING_KEY to the existing board signing key}"
  "${SILABS_COMMANDER:-commander}" convert "$ROOT/build/generated/build/debug/rpc_client.s37" \
    --secureboot --keyfile "$SIGNING_KEY" -o "$ROOT/build/light_client_signed.s37"
fi
