"""Review a pinned Base KMS app history without signing or sending transactions.

An offline archive can be internally consistent but cannot establish that its
eth_getLogs response is complete or canonical. `check_live` makes that claim only
after comparing every log in the creation-to-checkpoint range with a TLS Base RPC.
The selected pins are arguments, so a replacement app needs no code change.
"""

from eth_abi import decode, encode
from eth_keys import keys
from eth_utils import keccak
from web3 import Web3


EVENTS = {keccak(text=s): name for name, s in {
    "ComposeHashAdded": "ComposeHashAdded(bytes32)",
    "ComposeHashRemoved": "ComposeHashRemoved(bytes32)",
    "DeviceAdded": "DeviceAdded(bytes32)",
    "DeviceRemoved": "DeviceRemoved(bytes32)",
    "Upgraded": "Upgraded(address)",
    "OwnershipTransferred": "OwnershipTransferred(address,address)",
    "AllowAnyDeviceSet": "AllowAnyDeviceSet(bool)",
    "UpgradesDisabled": "UpgradesDisabled()",
    "Initialized": "Initialized(uint64)",
}.items()}
FACTORY = keccak(text="deployAndRegisterApp(address,bool,bool,bytes32,bytes32)")[:4]
DISABLE = keccak(text="disableUpgrades()")[:4]
RENOUNCE = keccak(text="renounceOwnership()")[:4]
ZERO = bytes(20)
EIP1967 = int.from_bytes(keccak(text="eip1967.proxy.implementation"), "big") - 1


class MissingHistory(Exception):
    """The selected RPC cannot supply a required historical observation."""


def require(ok, message):
    if not ok:
        raise ValueError(message)


def raw(value, size, label):
    require(isinstance(value, str) and value.startswith("0x") and len(value) == 2 + 2 * size,
            label + " has wrong width")
    try:
        return bytes.fromhex(value[2:])
    except ValueError as exc:
        raise ValueError(label + " is not hex") from exc


def _hex(value):
    return (value if isinstance(value, str) else "0x" + bytes(value).hex()).lower()


def _integer(value, label):
    if isinstance(value, str) and value.startswith("0x"):
        value = int(value, 16)
    require(type(value) is int and value >= 0, label + " is not an unsigned integer")
    return value


def _log(log):
    return (_integer(log["blockNumber"], "log block"),
            _integer(log["transactionIndex"], "transaction index"),
            _integer(log["logIndex"], "log index"),
            _hex(log["blockHash"]), _hex(log["transactionHash"]),
            _hex(log["address"]), tuple(_hex(t) for t in log["topics"]), _hex(log["data"]))


def _event(log):
    topic = raw(log[6][0], 32, "event topic") if log[6] else None
    name = EVENTS.get(topic)
    require(name is not None, "unreviewed KMS app event")
    topics = tuple(raw(t, 32, "event topic") for t in log[6])
    data = bytes.fromhex(log[7][2:])
    if name in {"ComposeHashAdded", "ComposeHashRemoved", "DeviceAdded", "DeviceRemoved"}:
        require(len(topics) == 1 and len(data) == 32, name + " encoding differs")
        value = data
    elif name == "Upgraded":
        require(len(topics) == 2 and len(data) == 0 and topics[1][:12] == bytes(12),
                "Upgraded encoding differs")
        value = topics[1][-20:]
    elif name == "OwnershipTransferred":
        require(len(topics) == 3 and len(data) == 0 and
                topics[1][:12] == topics[2][:12] == bytes(12), "ownership encoding differs")
        value = (topics[1][-20:], topics[2][-20:])
    elif name == "AllowAnyDeviceSet":
        require(len(topics) == 1 and len(data) == 32, "any-device encoding differs")
        value = decode(["bool"], data)[0]
    elif name == "Initialized":
        require(len(topics) == 1 and len(data) == 32, "initialization encoding differs")
        value = decode(["uint64"], data)[0]
    else:
        require(len(topics) == 1 and not data, "upgrade-lock encoding differs")
        value = True
    return name, value


def check_offline(pins, archive):
    """Replay raw supplied evidence; return MISSING for independent completeness.

    Archive schema 1: chain_id, from_block, to_block, checkpoint_hash, logs
    (the entire eth_getLogs address response), transactions and receipts keyed
    by lowercase tx hash. Each transaction has hash/from/to/input/chainId/value;
    each receipt has transactionHash/blockHash/blockNumber/status/logs. The
    archive also carries creation_prior_code, creation_code,
    implementation_runtime and manager_runtime. It is untrusted.
    """
    state = pins.get("expected_state", "locked")
    require(state in {"locked", "prelock"}, "unsupported Base policy state")
    require(pins["chain_id"] == archive["chain_id"] == 8453, "wrong Base chain")
    app = raw(pins["app_id"], 20, "app")
    manager = raw(pins["kms_manager"], 20, "manager")
    raw(pins["kms_root"], 20, "KMS root")
    manager_hash = raw(pins["kms_manager_runtime_keccak"], 32, "manager runtime hash")
    compose = raw(pins["compose_hash"], 32, "compose")
    device = raw(pins["device_id"], 32, "device")
    impl = raw(pins["app_implementation"], 20, "implementation")
    runtime_hash = raw(pins["app_implementation_runtime_keccak"], 32, "implementation runtime hash")
    implementation_runtime = archive["implementation_runtime"]
    require(isinstance(implementation_runtime, str) and implementation_runtime.startswith("0x") and
            len(implementation_runtime) > 2 and
            keccak(bytes.fromhex(implementation_runtime[2:])) == runtime_hash,
            "implementation runtime differs from pin")
    manager_runtime = archive["manager_runtime"]
    require(isinstance(manager_runtime, str) and manager_runtime.startswith("0x") and
            len(manager_runtime) > 2 and keccak(bytes.fromhex(manager_runtime[2:])) == manager_hash,
            "manager runtime differs from pin")
    creation_hash = _hex(pins["creation_txid"])
    raw(creation_hash, 32, "creation tx")
    start, end = pins["creation_block"], pins["checkpoint_block"]
    require(type(start) is int and type(end) is int and 0 < start <= end,
            "invalid creation/checkpoint range")
    require((archive["from_block"], archive["to_block"]) == (start, end),
            "archive range differs from pins")
    require(_hex(archive["checkpoint_hash"]) == _hex(pins["checkpoint_hash"]),
            "checkpoint differs from pins")
    raw(archive["checkpoint_hash"], 32, "checkpoint hash")
    require(archive["creation_prior_code"] == "0x" and archive["creation_code"] != "0x",
            "creation code boundary missing")
    logs = [_log(item) for item in archive["logs"]]
    require(logs == sorted(logs) and len(logs) == len(set(logs)), "logs out of order or duplicated")
    require(all(start <= log[0] <= end and raw(log[5], 20, "log address") == app for log in logs),
            "foreign or out-of-range log")
    require(logs and logs[0][0] == start and logs[0][4] == creation_hash,
            "creation is not first app event")
    txs, receipts = archive["transactions"], archive["receipts"]
    require(set(txs) == set(receipts) == {log[4] for log in logs},
            "transaction/receipt set differs from app logs")
    for txid in txs:
        tx, receipt = txs[txid], receipts[txid]
        require(txid == _hex(tx["hash"]) == _hex(receipt["transactionHash"]),
                "transaction identity mismatch")
        require(_integer(tx["chainId"], "chain") == 8453 and
                _integer(tx["value"], "value") == 0 and
                _integer(receipt["status"], "status") == 1,
                "transaction context or receipt status differs")
        own_logs = [_log(item) for item in receipt["logs"] if _hex(item["address"]) == _hex(pins["app_id"])]
        require(own_logs == [log for log in logs if log[4] == txid],
                "receipt logs differ from selected app logs")
        require(all(log[0] == _integer(receipt["blockNumber"], "receipt block") and
                    log[3] == _hex(receipt["blockHash"]) for log in own_logs),
                "receipt block differs from app log")
    creation = txs[creation_hash]
    calldata = bytes.fromhex(_hex(creation["input"])[2:])
    require(raw(creation["to"], 20, "creation target") == manager and
            calldata[:4] == FACTORY and len(calldata) == 4 + 32 * 5,
            "creation is not pinned factory call")
    initial_owner, initial_lock, any_device, initial_device, initial_compose = decode(
        ["address", "bool", "bool", "bytes32", "bytes32"], calldata[4:])
    require(not any_device and initial_device == device and initial_compose == compose,
            "creation policy differs from pins")
    require(logs[0][0] == _integer(receipts[creation_hash]["blockNumber"], "creation block") and
            logs[0][0] == start and _event(logs[0]) == ("Upgraded", impl),
            "initial upgrade differs")
    owner, composes, devices = None, set(), set()
    upgrades = locks = initialized = 0
    for log in logs:
        name, value = _event(log)
        txid = log[4]
        tx = txs[txid]
        sender = raw(tx["from"], 20, "sender")
        if name == "Upgraded":
            require(value == impl and (owner is None or sender == owner),
                    "foreign or unauthorized historical upgrade")
            upgrades += 1
        elif name == "OwnershipTransferred":
            previous, successor = value
            require(previous == (owner if owner is not None else ZERO),
                    "ownership history discontinuity")
            if owner is None:
                require(txid == creation_hash and successor == raw(initial_owner, 20, "initial owner"),
                        "initial owner differs from factory call")
            else:
                require(sender == owner and successor == ZERO and
                        bytes.fromhex(_hex(tx["input"])[2:]) == RENOUNCE,
                        "unreviewed ownership transfer")
            owner = successor
        elif name in {"ComposeHashAdded", "ComposeHashRemoved"}:
            require(value == compose, "foreign compose was ever allowed")
            (composes.add if name.endswith("Added") else composes.discard)(value)
        elif name in {"DeviceAdded", "DeviceRemoved"}:
            require(value == device, "foreign device was ever allowed")
            (devices.add if name.endswith("Added") else devices.discard)(value)
        elif name == "AllowAnyDeviceSet":
            require(value is False, "any-device policy was ever enabled")
        elif name == "UpgradesDisabled":
            require(owner is not None and owner != ZERO and sender == owner and
                    bytes.fromhex(_hex(tx["input"])[2:]) == DISABLE,
                    "upgrade lock calldata or authority differs")
            locks += 1
        elif name == "Initialized":
            require(value == 1 and txid == creation_hash and initialized == 0,
                    "unexpected KMS app initialization")
            initialized += 1
        if txid != creation_hash:
            require(raw(tx["to"], 20, "policy target") == app,
                    "policy transaction targets another app")
    expected_owner = ZERO if state == "locked" else raw(initial_owner, 20, "initial owner")
    expected_locks = 1 if state == "locked" else 0
    require(owner == expected_owner and composes == {compose} and devices == {device} and
            upgrades == 1 and locks == expected_locks and initialized == 1,
            "final policy or lock history incomplete")
    require([_event(log)[0] for log in logs[:5]] ==
            ["Upgraded", "DeviceAdded", "ComposeHashAdded", "OwnershipTransferred", "Initialized"] and
            all(log[4] == creation_hash for log in logs[:5]) and
            all(log[4] != creation_hash for log in logs[5:]),
            "creation event sequence differs")
    return {"status": "MISSING", "detail": "offline " + state + " archive replay is consistent; canonical complete-history coverage requires TLS RPC comparison",
            "event_count": len(logs), "creation_block": start, "checkpoint_block": end}


def check_live(w3, pins, archive, *, chunk_size=1000):
    """Compare complete address log range and canonical boundary via Base TLS RPC."""
    check_offline(pins, archive)
    endpoint = getattr(w3.provider, "endpoint_uri", "")
    require(isinstance(endpoint, str) and endpoint.startswith("https://"), "Base RPC must use TLS")
    require(w3.eth.chain_id == 8453, "RPC is not Base")
    start, end = pins["creation_block"], pins["checkpoint_block"]
    def read(fn, *args, **kwargs):
        try:
            return fn(*args, **kwargs)
        except Exception as exc:
            raise MissingHistory("Base RPC could not provide required historical data: " + str(exc)) from exc

    finalized = read(w3.eth.get_block, "finalized")
    try:
        require(finalized["number"] >= end, "checkpoint is not finalized")
        require(_hex(read(w3.eth.get_block, end)["hash"]) == _hex(pins["checkpoint_hash"]),
                "checkpoint is not canonical")
        app = Web3.to_checksum_address(pins["app_id"])
        require(_hex(read(w3.eth.get_code, app, block_identifier=start - 1)) == "0x" and
                _hex(read(w3.eth.get_code, app, block_identifier=start)) == _hex(archive["creation_code"]),
                "creation code boundary differs")
        require(_hex(read(w3.eth.get_code, app, block_identifier=end)) == _hex(archive["creation_code"]),
                "app proxy runtime changed")
        observed = []
        for first in range(start, end + 1, chunk_size):
            observed.extend(read(w3.eth.get_logs, {"address": app, "fromBlock": first,
                                                  "toBlock": min(end, first + chunk_size - 1)}))
        require([_log(x) for x in observed] == [_log(x) for x in archive["logs"]],
                "canonical app history differs from archive")
        for txid, saved in archive["transactions"].items():
            actual = read(w3.eth.get_transaction, txid)
            require(all(_hex(actual[key]) == _hex(saved[key]) for key in
                        ("hash", "from", "to", "input")) and
                    _integer(actual["chainId"], "chain") == 8453 and
                    _integer(actual["value"], "value") == 0,
                    "canonical transaction differs")
            receipt = read(w3.eth.get_transaction_receipt, txid)
            require(_hex(receipt["blockHash"]) == _hex(archive["receipts"][txid]["blockHash"]) and
                    _integer(receipt["status"], "status") == 1 and
                    [_log(x) for x in receipt["logs"] if _hex(x["address"]) == _hex(app)] ==
                    [_log(x) for x in archive["receipts"][txid]["logs"] if _hex(x["address"]) == _hex(app)],
                    "canonical receipt differs")
        # Historical state must be available; a node's inability to serve it is MISSING.
        impl = Web3.to_checksum_address(pins["app_implementation"])
        manager = Web3.to_checksum_address(pins["kms_manager"])
        require(_hex(read(w3.eth.get_code, manager, block_identifier=end)) ==
                _hex(archive["manager_runtime"]), "manager runtime differs")
        slot = read(w3.eth.get_storage_at, app, EIP1967, block_identifier=end)
        require(bytes(slot)[-20:] == raw(impl, 20, "implementation"),
                "app proxy implementation slot differs")
        require(_hex(read(w3.eth.get_code, impl, block_identifier=start)) ==
                _hex(archive["implementation_runtime"]), "implementation runtime differs at creation")
        require(_hex(keccak(read(w3.eth.get_code, impl, block_identifier=end))) ==
                _hex(pins["app_implementation_runtime_keccak"]), "implementation runtime differs")
        creation_input = bytes.fromhex(_hex(archive["transactions"][_hex(pins["creation_txid"])]["input"])[2:])
        initial_owner = decode(["address", "bool", "bool", "bytes32", "bytes32"], creation_input[4:])[0]
        kms_info = read(w3.eth.call, {"to": manager, "data": _hex(keccak(text="kmsInfo()")[:4])},
                        block_identifier=end)
        root_public = decode(["bytes", "bytes", "bytes", "bytes"], kms_info)[0]
        require(keys.PublicKey.from_compressed_bytes(root_public).to_canonical_address() ==
                raw(pins["kms_root"], 20, "KMS root"), "KMS root differs")
        registered = read(w3.eth.call,
                          {"to": manager, "data": _hex(keccak(text="registeredApps(address)")[:4] +
                                                        encode(["address"], [app]))}, block_identifier=end)
        require(decode(["bool"], registered)[0], "app is not KMS registered")
        manager_impl = read(w3.eth.call,
                            {"to": manager, "data": _hex(keccak(text="appImplementation()")[:4])},
                            block_identifier=end)
        require(raw(decode(["address"], manager_impl)[0], 20, "factory implementation") ==
                raw(impl, 20, "implementation"), "factory implementation differs")
        for sig, types, args, out, expected in (
            ("owner()", [], [], "address", "0x" + (ZERO if pins.get("expected_state", "locked") == "locked"
                                              else raw(initial_owner, 20, "initial owner")).hex()),
            ("allowAnyDevice()", [], [], "bool", False),
            ("allowedComposeHashes(bytes32)", ["bytes32"], [raw(pins["compose_hash"], 32, "compose")], "bool", True),
            ("allowedDeviceIds(bytes32)", ["bytes32"], [raw(pins["device_id"], 32, "device")], "bool", True),
        ):
            result = read(w3.eth.call,
                          {"to": app, "data": "0x" + (keccak(text=sig)[:4] + encode(types, args)).hex()},
                          block_identifier=end)
            actual = decode([out], result)[0]
            require(actual.lower() == expected if out == "address" else actual is expected,
                    "historical pinned getter differs: " + sig)
    except MissingHistory:
        raise
    return {"status": "PASS", "detail": "TLS Base RPC reports complete canonical app logs, receipts, creation boundary and pinned historical state",
            "event_count": len(observed), "checkpoint_block": end}


def main():
    """Reviewer CLI: offline output is always MISSING until --rpc succeeds."""
    import argparse
    import json
    from pathlib import Path

    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("pins", type=Path)
    parser.add_argument("archive", type=Path)
    parser.add_argument("--rpc", help="read-only HTTPS Base JSON-RPC endpoint")
    args = parser.parse_args()
    pins = json.loads(args.pins.read_text())
    archive = json.loads(args.archive.read_text())
    try:
        result = check_offline(pins, archive)
        if args.rpc:
            from web3 import Web3
            require(args.rpc.startswith("https://"), "Base RPC must use TLS")
            result = check_live(Web3(Web3.HTTPProvider(args.rpc, request_kwargs={"timeout": 25})),
                                pins, archive)
    except MissingHistory as exc:
        result = {"status": "MISSING", "detail": str(exc)}
    except (ValueError, KeyError, TypeError) as exc:
        result = {"status": "FAIL", "detail": str(exc)}
    print(json.dumps(result, sort_keys=True))
    return {"PASS": 0, "MISSING": 2, "FAIL": 1}[result["status"]]


if __name__ == "__main__":
    raise SystemExit(main())
