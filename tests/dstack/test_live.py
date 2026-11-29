import hashlib
import json
import tempfile
import threading
import time
import types
import unittest
from pathlib import Path
from unittest.mock import patch

from eth_keys import keys
from eth_utils import keccak
from web3 import Web3
from flask import Flask, jsonify, request

from dstack.live import CATEGORY, FAMILY, POLICY, _sdk_hex, check_adapter_template, check_kms_policy, create_live_app, create_supervised_app, load_config
from dstack.participant import Denied


APP = b"\x11" * 20
COMPOSE = b"\x22" * 32


def config():
    return {
        "schema": 1, "sepolia_rpc": "https://sepolia.example.invalid",
        "base_rpc": "https://base.example.invalid", "application": "0x" + (b"\x33" * 20).hex(),
        "application_runtime_keccak": "0x" + (b"\x44" * 32).hex(),
        "owner": "0x" + (b"\x55" * 20).hex(), "run_id": "0x" + (b"\x66" * 32).hex(),
        "kms_root": "0x" + keys.PrivateKey((99).to_bytes(32, "big")).public_key.to_canonical_address().hex(),
        "kms_manager": "0x" + (b"\x77" * 20).hex(),
        "kms_device_id": "0x" + (b"\xaa" * 32).hex(),
        "kms_manager_runtime_keccak": "0x" + (b"\x88" * 32).hex(),
        "kms_app_implementation_runtime_keccak": "0x" + (b"\x99" * 32).hex(),
        "overall_eligible": True,
    }


class SDK:
    def info(self):
        return types.SimpleNamespace(app_id="0x" + APP.hex(), compose_hash="0x" + COMPOSE.hex())

    def get_key(self, path, purpose):
        assert (path, purpose) == ("/bridge", "ethereum")
        derived = keys.PrivateKey((1).to_bytes(32, "big"))
        app = keys.PrivateKey((2).to_bytes(32, "big"))
        kms = keys.PrivateKey((99).to_bytes(32, "big"))
        derived_pub = derived.public_key.to_compressed_bytes()
        app_pub = app.public_key.to_compressed_bytes()
        app_sig = app.sign_msg_hash(keccak(b"ethereum:" + derived_pub.hex().encode()))
        kms_sig = kms.sign_msg_hash(keccak(b"dstack-kms-issued:" + APP + app_pub))
        # SDKs may encode v as 27/28. The loader normalizes it before recovery.
        def eth_sig(sig):
            raw = bytearray(bytes(sig)); raw[-1] += 27
            return "0x" + raw.hex()
        return types.SimpleNamespace(key="0x" + (1).to_bytes(32, "big").hex(),
                                     signature_chain=[eth_sig(app_sig), eth_sig(kms_sig)])


class LiveTests(unittest.TestCase):
    def test_candidate_v3_category_is_fixed(self):
        self.assertEqual(POLICY.hex(),
                         "355479e59b847dd52b6118b3ceba3655496311c5e6b8548d9feb1e93cc2ae75c")
        self.assertEqual(CATEGORY.hex(),
                         "05cc86f61a146fa97d00b1bd881b8577de6ea079a6e8d9709afa7f4079319c69")

    def test_sdk_identifier_hex_accepts_bare_or_prefixed(self):
        self.assertEqual(_sdk_hex(APP.hex(), 20, "app"), APP)
        self.assertEqual(_sdk_hex("0x" + APP.hex(), 20, "app"), APP)

    def test_measured_config_rejects_circular_and_host_fields(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "live-policy.json"
            value = config()
            path.write_text(json.dumps(value))
            parsed = load_config(path)
            self.assertEqual(parsed["application"], b"\x33" * 20)
            value["kms_device_id"] = "0x" + hashlib.sha256(b"").hexdigest()
            path.write_text(json.dumps(value))
            with self.assertRaisesRegex(Denied, "empty-hash device"):
                load_config(path)
            value["kms_device_id"] = "0x" + (b"\xaa" * 32).hex()
            for field in ("app_id", "compose_hash", "adapter"):
                value[field] = "0x" + APP.hex()
                path.write_text(json.dumps(value))
                with self.assertRaisesRegex(Denied, "schema"):
                    load_config(path)
                del value[field]
            value["base_rpc"] = "http://base.example.invalid"
            path.write_text(json.dumps(value))
            with self.assertRaisesRegex(Denied, "HTTPS"):
                load_config(path)
            path.unlink()
            path.symlink_to(Path(tmp) / "other")
            with self.assertRaises(Denied):
                load_config(path)

    def test_adapter_template_rejects_nonimmutable_change(self):
        template = json.loads(Path("dstack/adapter-runtime.json").read_text())
        code = bytearray.fromhex(template["object"].removeprefix("0x"))
        check_adapter_template(bytes(code))
        code[100] ^= 1
        with self.assertRaisesRegex(Denied, "outside immutables"):
            check_adapter_template(bytes(code))

    def test_live_loader_validates_before_service(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "live-policy.json"
            path.write_text(json.dumps(config()))
            observed = []
            def kms_check(cfg, info):
                observed.append("kms")
                self.assertEqual(info.app_id, "0x" + APP.hex())
                return APP, COMPOSE
            def policy_factory(*args, **kwargs):
                observed.append("policy")
                self.assertEqual(args[4], CATEGORY)
                self.assertEqual(kwargs["family"], FAMILY)
                self.assertEqual(kwargs["category_policy"], POLICY)
                self.assertEqual(len(args), 6)
                return types.SimpleNamespace(chain_id=11155111, application=args[1],
                                             run_id=args[3], category=args[4])
            def adapter_check(_policy, _cfg, app_id, compose, *, template_path):
                observed.append("adapter")
                self.assertEqual((app_id, compose), (APP, COMPOSE))
            app = create_live_app(config_path=path, sdk_factory=SDK,
                                  policy_factory=policy_factory, kms_check=kms_check,
                                  adapter_check=adapter_check, on_stage=observed.append)
            self.assertEqual(observed, ["configuration", "guest_info", "kms_identity",
                                        "base_policy", "kms", "sepolia_policy", "policy",
                                        "sepolia_adapter", "adapter", "participant"])
            self.assertEqual(app.test_client().get("/info").status_code, 200)
            with self.assertRaises(Denied):
                create_live_app(config_path=path, sdk_factory=SDK,
                                kms_check=lambda *_: (_ for _ in ()).throw(Denied("KMS denied")))

    def test_startup_gate_fails_closed_then_serves_one_participant(self):
        attempts = []
        retry = threading.Event()
        service = Flask("ready-participant")
        service.config["MAX_CONTENT_LENGTH"] = 32768

        @service.post("/scope/bootstrap")
        def bootstrap():
            request.get_data()  # Exercise the original Flask body-size limit.
            return jsonify({"accepted": True})

        @service.get("/info")
        def info():
            return jsonify({"member": "admitted"})

        def initialize(stage):
            attempts.append(1)
            stage("base_policy")
            if len(attempts) == 1:
                raise Denied("KMS app governance not locked")
            return service

        app = create_supervised_app(initializer=initialize, retry_seconds=15,
                                    sleeper=lambda _seconds: retry.wait())
        client = app.test_client()
        deadline = time.monotonic() + 2
        denied = client.get("/health")
        while denied.json["reason"] == "INITIALIZING" and time.monotonic() < deadline:
            time.sleep(0.01)
            denied = client.get("/health")
        self.assertEqual(denied.status_code, 503)
        self.assertEqual(denied.json, {"status": "waiting", "stage": "base_policy",
                                       "reason": "APP_GOVERNANCE"})
        for method, path in (("get", "/info"), ("post", "/scope/bootstrap"),
                             ("post", "/graffiti/sign"), ("delete", "/unknown")):
            response = getattr(client, method)(path)
            self.assertEqual(response.status_code, 503)
        self.assertEqual(len(attempts), 1)

        retry.set()
        deadline = time.monotonic() + 2
        while client.get("/health").json["status"] != "ready" and time.monotonic() < deadline:
            time.sleep(0.01)
        self.assertEqual(client.get("/health").json["status"], "ready")
        self.assertEqual(client.get("/info").json, {"member": "admitted"})
        self.assertEqual(client.post("/scope/bootstrap").json, {"accepted": True})
        self.assertEqual(client.post("/scope/bootstrap", data=b"x" * 32769).status_code, 413)
        self.assertEqual(client.get("/scope/bootstrap").status_code, 405)
        self.assertEqual(client.delete("/unknown").status_code, 404)
        self.assertEqual(client.get("/health").status_code, 200)
        self.assertEqual(len(attempts), 2)

    def test_unknown_startup_error_has_fixed_safe_status(self):
        def initialize(stage):
            stage("kms_identity")
            raise RuntimeError("private key deadbeef")
        app = create_supervised_app(initializer=initialize)
        client = app.test_client()
        deadline = time.monotonic() + 2
        response = client.get("/health")
        while response.json["reason"] == "INITIALIZING" and time.monotonic() < deadline:
            time.sleep(0.01)
            response = client.get("/health")
        self.assertEqual(response.status_code, 503)
        self.assertEqual(response.json, {"status": "waiting", "stage": "kms_identity",
                                         "reason": "UNAVAILABLE"})
        self.assertNotIn(b"deadbeef", response.data)
        app.startup_stop()

    def test_health_responds_while_sdk_call_is_blocked(self):
        entered = threading.Event()
        release = threading.Event()
        service = Flask("after-blocked-sdk")

        def initialize(stage):
            stage("kms_identity")
            entered.set()
            release.wait(2)
            return service

        app = create_supervised_app(initializer=initialize)
        self.assertTrue(entered.wait(1))
        client = app.test_client()
        started = time.monotonic()
        self.assertEqual(client.get("/health").json,
                         {"status": "waiting", "stage": "kms_identity",
                          "reason": "INITIALIZING"})
        self.assertEqual(client.post("/scope/bootstrap").status_code, 503)
        self.assertLess(time.monotonic() - started, 0.25)
        release.set()
        app.startup_stop()

    def test_live_kms_policy_checks_sdk_compose_pinned_device_and_owner(self):
        raw=config()
        raw["kms_manager_runtime_keccak"]="0x"+Web3.keccak(b"manager").hex()
        raw["kms_app_implementation_runtime_keccak"]="0x"+Web3.keccak(b"implementation").hex()
        with tempfile.TemporaryDirectory() as tmp:
            path=Path(tmp)/"policy.json";path.write_text(json.dumps(raw))
            cfg=load_config(path)
        implementation=b"\xab"*20
        class Eth:
            chain_id=8453
            def get_block(self,_tag):return types.SimpleNamespace(number=100,timestamp=int(time.time()))
            def get_code(self,address,*,block_identifier):
                return b"manager" if bytes.fromhex(address[2:])==cfg["kms_manager"] else b"implementation"
            def get_storage_at(self,_address,_slot,*,block_identifier):
                return b"\x00"*12+implementation
        w3=types.SimpleNamespace(eth=Eth())
        state={"allowed":True,"device_allowed":True,"owner":"0x"+"00"*20}
        def fake_call(_w3,_address,signature,_args,_types,_outputs,_block):
            if signature=="kmsInfo()":
                return (keys.PrivateKey((99).to_bytes(32,"big")).public_key.to_compressed_bytes(),b"",b"",b"")
            if signature=="owner()":return (state["owner"],)
            if signature=="allowedComposeHashes(bytes32)":return (state["allowed"],)
            if signature=="allowAnyDevice()":return (False,)
            if signature=="allowedDeviceIds(bytes32)":
                self.assertEqual(_args, [cfg["kms_device_id"]])
                return (state["device_allowed"],)
            raise AssertionError(signature)
        info=types.SimpleNamespace(app_id=APP.hex(),compose_hash=COMPOSE.hex(),
                                   device_id=hashlib.sha256(b"").hexdigest())
        with patch("dstack.live._call",side_effect=fake_call):
            self.assertEqual(check_kms_policy(cfg,info,web3_factory=lambda _provider:w3),(APP,COMPOSE))
            info.device_id = (b"\xbb" * 32).hex()
            with self.assertRaisesRegex(Denied,"conflicts"):
                check_kms_policy(cfg,info,web3_factory=lambda _provider:w3)
            info.device_id = hashlib.sha256(b"").hexdigest()
            state["device_allowed"]=False
            with self.assertRaisesRegex(Denied,"pinned device"):
                check_kms_policy(cfg,info,web3_factory=lambda _provider:w3)
            state["device_allowed"]=True
            state["allowed"]=False
            with self.assertRaisesRegex(Denied,"compose"):
                check_kms_policy(cfg,info,web3_factory=lambda _provider:w3)
            state["allowed"]=True;state["owner"]="0x"+"01"*20
            with self.assertRaisesRegex(Denied,"governance"):
                check_kms_policy(cfg,info,web3_factory=lambda _provider:w3)


if __name__ == "__main__":
    unittest.main()
