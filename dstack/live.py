"""Measured-image dstack startup. No host-supplied admission pins or simulator."""
from __future__ import annotations

import json
import hashlib
import threading
import time
from pathlib import Path
from urllib.parse import urlsplit

from eth_abi import encode as abi_encode
from eth_keys import keys
from eth_utils import keccak
from web3 import Web3
from flask import Flask
from werkzeug.wrappers import Response

from dstack.participant import Denied, DstackIdentity
from dstack.policy import Web3ChainPolicy


FAMILY = keccak(text="NO_OEM_DSTACK_KMS_FAMILY_V1")
POLICY = keccak(text="NO_OEM_DSTACK_KMS_MEASURED_LOCKED_V3")
CATEGORY = keccak(abi_encode(["uint256", "bytes32", "bytes32"], [1, FAMILY, POLICY]))
CONFIG_PATH = Path("/app/dstack/live-policy.json")
TEMPLATE_PATH = Path(__file__).with_name("adapter-runtime.json")
ZERO = b"\x00" * 20
EMPTY_SDK_DEVICE_ID = hashlib.sha256(b"").digest()
EIP1967_IMPLEMENTATION_SLOT = int.from_bytes(keccak(text="eip1967.proxy.implementation"), "big") - 1


def _hex(value, size: int, name: str) -> bytes:
    if not isinstance(value, str) or not value.startswith("0x"):
        raise Denied(f"{name} must be 0x-prefixed hex")
    try:
        result = bytes.fromhex(value[2:])
    except ValueError as exc:
        raise Denied(f"invalid {name}") from exc
    if len(result) != size or not any(result):
        raise Denied(f"invalid {name} width or zero value")
    return result


def _sdk_hex(value, size: int, name: str) -> bytes:
    # dstack SDK versions expose these identifiers as either bare or 0x hex.
    return _hex("0x" + value.removeprefix("0x") if isinstance(value, str) else value,
                size, name)


def _https(value: str, name: str) -> str:
    if not isinstance(value, str):
        raise Denied(f"invalid {name}")
    parsed = urlsplit(value)
    if parsed.scheme != "https" or not parsed.hostname or parsed.username or parsed.password or parsed.fragment:
        raise Denied(f"{name} must be an HTTPS endpoint")
    return value


def _load_json(path: Path) -> dict:
    if path.is_symlink() or not path.is_file() or path.stat().st_size > 32768:
        raise Denied("packaged policy/template missing or unsafe")
    try:
        def unique_pairs(pairs):
            result = {}
            for key, item in pairs:
                if key in result:
                    raise ValueError("duplicate policy field")
                result[key] = item
            return result
        value = json.loads(path.read_text(encoding="utf-8"), object_pairs_hook=unique_pairs)
    except (OSError, UnicodeError, ValueError) as exc:
        raise Denied("packaged policy/template unreadable") from exc
    if not isinstance(value, dict):
        raise Denied("packaged policy/template must be an object")
    return value


def load_config(path: Path = CONFIG_PATH) -> dict:
    """Only image-packaged predeployment anchors; no app ID/compose/adapter address."""
    raw = _load_json(path)
    names = {"schema", "sepolia_rpc", "base_rpc", "application", "application_runtime_keccak",
             "owner", "run_id", "kms_root", "kms_manager", "kms_manager_runtime_keccak",
             "kms_app_implementation_runtime_keccak", "kms_device_id", "overall_eligible"}
    if set(raw) != names or raw["schema"] != 1 or type(raw["overall_eligible"]) is not bool:
        raise Denied("wrong measured live-policy schema")
    result = {name: _hex(raw[name], size, name) for name, size in (
        ("application", 20), ("application_runtime_keccak", 32), ("owner", 20),
        ("run_id", 32), ("kms_root", 20), ("kms_manager", 20),
        ("kms_device_id", 32),
        ("kms_manager_runtime_keccak", 32),
        ("kms_app_implementation_runtime_keccak", 32))}
    result.update(schema=1, overall_eligible=raw["overall_eligible"],
                  sepolia_rpc=_https(raw["sepolia_rpc"], "Sepolia RPC"),
                  base_rpc=_https(raw["base_rpc"], "Base RPC"))
    if result["kms_device_id"] == EMPTY_SDK_DEVICE_ID:
        raise Denied("empty-hash device cannot be policy pin")
    return result


def _call(w3: Web3, address: bytes, signature: str, args: list, types: list,
          outputs: list, block: int):
    from eth_abi import decode as abi_decode
    data = keccak(text=signature)[:4] + abi_encode(types, args)
    try:
        return abi_decode(outputs, w3.eth.call({"to": Web3.to_checksum_address(address), "data": data}, block_identifier=block))
    except Exception as exc:
        raise Denied("pinned KMS policy read failed") from exc


def check_kms_policy(config: dict, info, *, web3_factory=Web3) -> tuple[bytes, bytes]:
    """Check Base policy; the measured device pin comes from quote review.

    dstack 0.5.8 get_info hashes an empty local GetDeviceId, so its SDK device
    field is not a physical-device claim. The KMS-signed key chain is checked
    separately before this call. The locked KMS policy and reviewed complete
    issuance history establish that the selected app key could only be issued
    for this one allowed physical device and compose.
    """
    app_id = _sdk_hex(info.app_id, 20, "SDK app ID")
    compose = _sdk_hex(info.compose_hash, 32, "SDK compose hash")
    device = config["kms_device_id"]
    sdk_device = _sdk_hex(info.device_id, 32, "SDK device ID")
    if sdk_device not in (EMPTY_SDK_DEVICE_ID, device):
        raise Denied("SDK device conflicts with pinned KMS device")
    w3 = web3_factory(Web3.HTTPProvider(config["base_rpc"], request_kwargs={"timeout": 10}))
    try:
        if w3.eth.chain_id != 8453:
            raise Denied("wrong KMS policy chain")
        block = w3.eth.get_block("finalized")
        if time.time() - block.timestamp > 1200 or block.timestamp > time.time() + 30:
            raise Denied("KMS policy finalized view stale or future")
        number = block.number
        manager_code = w3.eth.get_code(Web3.to_checksum_address(config["kms_manager"]), block_identifier=number)
        if Web3.keccak(manager_code) != config["kms_manager_runtime_keccak"]:
            raise Denied("KMS manager runtime differs")
        root_public = _call(w3, config["kms_manager"], "kmsInfo()", [], [],
                            ["bytes", "bytes", "bytes", "bytes"], number)[0]
        if keys.PublicKey.from_compressed_bytes(root_public).to_canonical_address() != config["kms_root"]:
            raise Denied("KMS manager root differs")
        proxy = Web3.to_checksum_address(app_id)
        implementation = bytes(w3.eth.get_storage_at(proxy, EIP1967_IMPLEMENTATION_SLOT,
                                                       block_identifier=number))[-20:]
        if implementation == ZERO:
            raise Denied("KMS app implementation missing")
        code = w3.eth.get_code(Web3.to_checksum_address(implementation), block_identifier=number)
        if Web3.keccak(code) != config["kms_app_implementation_runtime_keccak"]:
            raise Denied("KMS app implementation differs")
        if _call(w3, app_id, "owner()", [], [], ["address"], number)[0].lower() != "0x" + ZERO.hex():
            raise Denied("KMS app governance not locked")
        if not _call(w3, app_id, "allowedComposeHashes(bytes32)", [compose], ["bytes32"], ["bool"], number)[0]:
            raise Denied("SDK compose not authorized by KMS app")
        if _call(w3, app_id, "allowAnyDevice()", [], [], ["bool"], number)[0]:
            raise Denied("KMS app permits any device")
        if not _call(w3, app_id, "allowedDeviceIds(bytes32)", [device], ["bytes32"], ["bool"], number)[0]:
            raise Denied("pinned device not authorized by KMS app")
    except Denied:
        raise
    except Exception as exc:
        raise Denied("KMS policy unavailable") from exc
    return app_id, compose


def check_adapter_template(code: bytes, path: Path = TEMPLATE_PATH) -> None:
    """Compare every runtime byte except compiler-declared immutable slots."""
    template = _load_json(path)
    if set(template) != {"schema", "compiler", "source_sha256", "object", "immutable_references"} \
            or template["schema"] != 1 or not isinstance(template["object"], str):
        raise Denied("invalid adapter template")
    try:
        expected = bytes.fromhex(template["object"].removeprefix("0x"))
    except ValueError as exc:
        raise Denied("invalid adapter template bytes") from exc
    if len(code) != len(expected) or len(code) < 100:
        raise Denied("adapter runtime size differs")
    allowed = bytearray(len(code))
    refs = template["immutable_references"]
    if not isinstance(refs, dict) or len(refs) != 4:
        raise Denied("adapter immutable layout differs")
    for locations in refs.values():
        for item in locations:
            start, length = item["start"], item["length"]
            if type(start) is not int or length != 32 or start < 0 or start + length > len(code):
                raise Denied("invalid adapter immutable slot")
            allowed[start:start + length] = b"\x01" * length
    if any(actual != wanted for actual, wanted, mutable in zip(code, expected, allowed) if not mutable):
        raise Denied("adapter runtime differs outside immutables")


ADAPTER_ABI = [{'type': 'function', 'name': name, 'stateMutability': 'view', 'inputs': [],
                'outputs': [{'type': output}]}
               for name, output in (("application", "address"), ("kmsRoot", "address"),
                                    ("appId", "bytes20"), ("approvedComposeHash", "bytes32"))]


def check_category_adapter(policy: Web3ChainPolicy, config: dict, app_id: bytes,
                           compose: bytes, *, template_path: Path = TEMPLATE_PATH) -> None:
    block = policy._finalized()
    category = policy._category(block)
    adapter = Web3.to_checksum_address(category[0])
    try:
        code = policy.w3.eth.get_code(adapter, block_identifier=block.number)
        if Web3.keccak(code) != bytes(category[1]):
            raise Denied("registry adapter code hash differs")
        check_adapter_template(bytes(code), template_path)
        contract = policy.w3.eth.contract(address=adapter, abi=ADAPTER_ABI)
        values = [policy._call(getattr(contract.functions, name)(), block) for name in
                  ("application", "kmsRoot", "appId", "approvedComposeHash")]
    except Denied:
        raise
    except Exception as exc:
        raise Denied("category adapter unavailable") from exc
    if bytes.fromhex(values[0][2:]) != config["application"] or bytes.fromhex(values[1][2:]) != config["kms_root"] \
            or bytes(values[2]) != app_id or bytes(values[3]) != compose:
        raise Denied("adapter immutable policy differs from SDK/KMS")


def create_live_app(*, config_path: Path = CONFIG_PATH, template_path: Path = TEMPLATE_PATH,
                    sdk_factory=None, policy_factory=Web3ChainPolicy,
                    kms_check=check_kms_policy, adapter_check=check_category_adapter,
                    on_stage=None):
    """Complete every startup check before creating the protocol application."""
    from dstack.agent import create_app
    from dstack_sdk import DstackClient
    stage = on_stage or (lambda _name: None)
    stage("configuration")
    config = load_config(config_path)
    # Explicit socket path prevents DSTACK_SIMULATOR_ENDPOINT from redirecting
    # production key retrieval through an environment override.
    stage("guest_info")
    client = (sdk_factory or (lambda: DstackClient(endpoint="/var/run/dstack.sock")))()
    info = client.info()
    # Validate the SDK key chain before Base governance is locked. This local
    # object has no request handler or scope store until every gate below passes.
    stage("kms_identity")
    identity = DstackIdentity.from_sdk(client, _sdk_hex(info.app_id, 20, "SDK app ID"),
                                      config["kms_root"])
    stage("base_policy")
    app_id, compose = kms_check(config, info)
    if app_id != identity.app_id:
        raise Denied("SDK and Base app identities differ")
    stage("sepolia_policy")
    policy = policy_factory(config["sepolia_rpc"], config["application"],
                            config["application_runtime_keccak"], config["run_id"],
                            CATEGORY, config["owner"], family=FAMILY,
                            category_policy=POLICY,
                            overall_eligible=config["overall_eligible"])
    stage("sepolia_adapter")
    adapter_check(policy, config, app_id, compose, template_path=template_path)
    stage("participant")
    return create_app(identity, policy)


STARTUP_STAGES = frozenset(("configuration", "guest_info", "base_policy", "kms_identity",
                            "sepolia_policy", "sepolia_adapter", "participant"))

# Only these source-owned messages become public health reason codes. No RPC
# response, exception text, address, key or signature is serialized.
DENIAL_REASONS = {
    "KMS app governance not locked": "APP_GOVERNANCE",
    "KMS policy finalized view stale or future": "FINALITY_AGE",
    "pinned device not authorized by KMS app": "DEVICE_ALLOWLIST",
    "SDK device conflicts with pinned KMS device": "DEVICE_ID_MISMATCH",
    "SDK compose not authorized by KMS app": "COMPOSE_ALLOWLIST",
    "KMS signature chain does not match pinned root": "KEY_CHAIN",
    "unexpected KMS key or signature chain": "KEY_CHAIN",
    "unexpected KMS signature format": "KEY_CHAIN",
    "CVM app ID differs from policy": "APP_ID",
    "SDK and Base app identities differ": "APP_ID",
    "KMS manager runtime differs": "MANAGER_RUNTIME",
    "KMS manager root differs": "MANAGER_ROOT",
    "KMS app implementation missing": "APP_IMPLEMENTATION",
    "KMS app implementation differs": "APP_IMPLEMENTATION",
    "KMS app permits any device": "ANY_DEVICE",
    "wrong KMS policy chain": "BASE_CHAIN",
    "pinned KMS policy read failed": "BASE_READ",
    "KMS policy unavailable": "BASE_READ",
    "registry adapter code hash differs": "ADAPTER_HASH",
    "adapter runtime differs outside immutables": "ADAPTER_RUNTIME",
    "adapter immutable policy differs from SDK/KMS": "ADAPTER_IMMUTABLES",
    "category adapter unavailable": "ADAPTER_READ",
}


def create_supervised_app(*, initializer=None, retry_seconds: float = 15.0,
                          sleeper=None) -> Flask:
    """Expose a safe health status while the original measured startup retries.

    Only the original create_live_app result can serve protocol requests. A
    successful participant and its in-memory scope store are kept for this
    process lifetime; failed attempts never become request handlers.
    """
    if retry_seconds <= 0:
        raise ValueError("retry_seconds must be positive")
    shell = Flask(__name__)
    shell.config["MAX_CONTENT_LENGTH"] = 32768
    lock = threading.Lock()
    stopped = threading.Event()
    state = {"app": None, "stage": "waiting", "reason": "PENDING"}
    make_app = initializer or (lambda on_stage: create_live_app(on_stage=on_stage))

    def on_stage(name):
        with lock:
            if state["app"] is None:
                state["stage"] = name if name in STARTUP_STAGES else "configuration"

    def initialize_loop():
        while not stopped.is_set():
            with lock:
                state["stage"] = "configuration"
                state["reason"] = "INITIALIZING"
            try:
                candidate = make_app(on_stage)
                if not isinstance(candidate, Flask):
                    raise TypeError("initializer did not produce a Flask application")
            except Denied as exc:
                with lock:
                    state["reason"] = DENIAL_REASONS.get(str(exc), "DENIED_UNKNOWN")
            except Exception:
                with lock:
                    state["reason"] = "UNAVAILABLE"
            else:
                with lock:
                    state["app"] = candidate
                    state["stage"] = "ready"
                    state["reason"] = "READY"
                return
            (sleeper or stopped.wait)(retry_seconds)

    def guarded_wsgi(environ, start_response):
        with lock:
            ready = state["app"]
            stage = state["stage"]
            reason = state["reason"]
        if environ.get("PATH_INFO") == "/health":
            if environ.get("REQUEST_METHOD") not in ("GET", "HEAD"):
                return Response(status=405, headers={"Allow": "GET, HEAD"})(environ, start_response)
            payload = json.dumps({"status": "ready" if ready else "waiting",
                                  "stage": stage, "reason": reason})
            return Response(payload, status=200 if ready else 503,
                            content_type="application/json")(environ, start_response)
        if ready is None:
            unavailable = Response('{"error":"service not ready"}', status=503,
                                   content_type="application/json",
                                   headers={"Retry-After": str(max(1, int(retry_seconds)))})
            return unavailable(environ, start_response)
        return ready.wsgi_app(environ, start_response)

    shell.wsgi_app = guarded_wsgi
    shell.startup_stop = stopped.set
    threading.Thread(target=initialize_loop, name="dstack-startup", daemon=True).start()
    return shell
