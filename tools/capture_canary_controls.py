"""Capture reproducible local-EVM DemoV1 canary detector controls.

This fixture-key test exercises the actual contract bytecode in Forge. It does
not claim a live Sepolia transaction or a compromised measured application.
"""

from __future__ import annotations

import argparse
import hashlib
import json
from pathlib import Path
import subprocess

from eth_utils import keccak


ROOT = Path(__file__).resolve().parents[1]
TEST_KEY = "tests/application/DemoV1.t.sol:DemoV1Test"
TEST_NAME = "test_CanaryValidUnprefixedHighSAndDeduplicated()"
COMMAND = ["forge", "test", "--match-path", "tests/application/DemoV1.t.sol",
           "--match-test", "test_CanaryValidUnprefixedHighSAndDeduplicated", "--json"]
ARTIFACTS = ("out/DemoV1.sol/DemoV1.json", "out/DemoV1.t.sol/DemoV1Test.json")


def sha(path: Path) -> str:
    return "0x" + hashlib.sha256(path.read_bytes()).hexdigest()


def capture() -> dict:
    run = subprocess.run(COMMAND, cwd=ROOT, text=True, capture_output=True, check=True)
    result = json.loads(run.stdout)
    if set(result) != {TEST_KEY}:
        raise ValueError("Forge did not execute exactly the selected test contract")
    tests = result[TEST_KEY]["test_results"]
    if set(tests) != {TEST_NAME} or tests[TEST_NAME]["status"] != "Success":
        raise ValueError("selected canary control test did not pass")
    sources = {}
    artifacts = {}
    compiler = None
    deployed_runtime = None
    for relative in ARTIFACTS:
        path = ROOT / relative
        artifact = json.loads(path.read_text())
        metadata = artifact["metadata"]
        if compiler is None:
            compiler = metadata["compiler"]["version"]
        elif compiler != metadata["compiler"]["version"]:
            raise ValueError("contract/test compiler differs")
        for source, info in metadata["sources"].items():
            source_path = ROOT / source
            raw = source_path.read_bytes()
            if info.get("keccak256") != "0x" + keccak(raw).hex():
                raise ValueError("compiler source hash differs: " + source)
            sources[source] = "0x" + hashlib.sha256(raw).hexdigest()
        artifacts[relative] = sha(path)
        if relative == ARTIFACTS[0]:
            init = artifact["bytecode"]["object"]
            template = bytes.fromhex(artifact["deployedBytecode"]["object"][2:])
            creates = [node["trace"] for trace in tests[TEST_NAME]["traces"]
                       for node in trace[1]["arena"]
                       if node["trace"]["kind"] == "CREATE"
                       and node["trace"]["data"].startswith(init)]
            if len(creates) != 1 or not creates[0]["success"]:
                raise ValueError("exact selected DemoV1 deployment missing from Forge trace")
            created = creates[0]
            runtime = bytes.fromhex(created["output"][2:])
            if len(runtime) != len(template):
                raise ValueError("deployed runtime length differs from compiler artifact")
            immutable = set()
            for refs in artifact["deployedBytecode"]["immutableReferences"].values():
                for ref in refs:
                    immutable.update(range(ref["start"], ref["start"] + ref["length"]))
            if any(i not in immutable and left != right
                   for i, (left, right) in enumerate(zip(runtime, template))):
                raise ValueError("deployed runtime differs outside compiler immutable slots")
            deployed_runtime = {
                "address": created["address"].lower(),
                "keccak256": "0x" + keccak(runtime).hex(),
                "compiler_template_keccak256": "0x" + keccak(template).hex(),
                "immutable_references": artifact["deployedBytecode"]["immutableReferences"],
                "relation": "Forge CREATE output matches compiler runtime outside declared immutable slots",
            }
    sources["foundry.toml"] = sha(ROOT / "foundry.toml")
    sources["tools/capture_canary_controls.py"] = sha(Path(__file__))
    version = subprocess.run(["forge", "--version"], cwd=ROOT, text=True,
                             capture_output=True, check=True).stdout.strip()
    return {
        "schema": "no-oem-canary-fixture-controls-v1",
        "origin": "synthetic_fixture_key_local_evm",
        "claim": "DemoV1 detector control behavior only; no live device compromise or Sepolia inclusion",
        "command": " ".join(COMMAND),
        "forge_version": version,
        "compiler": compiler,
        "test": {"contract": TEST_KEY, "name": TEST_NAME,
                 "status": "Success", "gas": tests[TEST_NAME]["kind"]["Unit"]["gas"]},
        "assertions": ["valid unprefixed P-256 signature emits exact Canary event",
                       "duplicate raw hash reverts InvalidRequest",
                       "valid prefixed message reverts InvalidRequest without report",
                       "invalid P-256 signature reverts InvalidProof without report"],
        "artifacts_sha256": artifacts,
        "deployed_runtime": deployed_runtime,
        "source_sha256": dict(sorted(sources.items())),
    }


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--out", type=Path, required=True)
    args = parser.parse_args()
    report = capture()
    args.out.parent.mkdir(parents=True, exist_ok=True)
    args.out.write_text(json.dumps(report, indent=2, sort_keys=True) + "\n")
    print(str(args.out) + ": " + sha(args.out))


if __name__ == "__main__":
    main()
