#!/usr/bin/env python3
"""Signing gate: only firmware pins matching the selected run manifest pass."""
import importlib.util
from pathlib import Path
import tempfile
import unittest

HERE = Path(__file__).resolve().parent
spec = importlib.util.spec_from_file_location("validate_live_policy", HERE / "validate_live_policy.py")
module = importlib.util.module_from_spec(spec)
spec.loader.exec_module(module)


class LivePolicy(unittest.TestCase):
    def test_committed_policy_matches_manifest(self):
        module.validate(module.DEFAULT_POLICY, module.DEFAULT_MANIFEST)

    def test_superseded_application_fails(self):
        with tempfile.NamedTemporaryFile('w', suffix='.h') as policy:
            policy.write(module.DEFAULT_POLICY.read_text().replace(
                "6aa1136a52ec5f556834e35bf8b558a53a0581a4", "21b45162c8016ef9faf90e79ef0e7def87ec9568"))
            policy.flush()
            with self.assertRaisesRegex(ValueError, "RPC_APPLICATION does not match"):
                module.validate(Path(policy.name), module.DEFAULT_MANIFEST)


if __name__ == "__main__":
    unittest.main()
