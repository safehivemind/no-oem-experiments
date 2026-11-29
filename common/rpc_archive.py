"""Bounded JSON-RPC call tape for offline TLS-RPC observation replay.

Only the six methods used by TlsHistoricalPeerView are supported. A tape
replays exact method/parameter/result-or-error tuples (transport IDs are
normalized); it does not prove canonicality,
provider honesty, receipt inclusion, or a device's own chain view.
"""
from __future__ import annotations

import copy
import json
import re
from web3.providers.base import BaseProvider


SCHEMA = "no-oem-tls-rpc-archive-v1"
METHODS = frozenset(("eth_chainId", "eth_getBlockByNumber",
                     "eth_getTransactionByHash", "eth_getTransactionReceipt",
                     "eth_call", "eth_getCode"))
MAX_TAPE = 16 * 1024 * 1024
MAX_ENTRIES = 4096
MAX_REQUEST = 64 * 1024
MAX_RESPONSE = 2 * 1024 * 1024
_HEX = re.compile(r"0x(?:[0-9a-f]{2})*\Z")
_HASH = re.compile(r"0x[0-9a-f]{64}\Z")
_ADDRESS = re.compile(r"0x[0-9a-fA-F]{40}\Z")
_QUANTITY = re.compile(r"0x(?:0|[1-9a-f][0-9a-f]*)\Z")


def _json(value, *, limit: int, label: str) -> bytes:
    try:
        raw = json.dumps(value, sort_keys=True, separators=(",", ":"),
                         ensure_ascii=True, allow_nan=False).encode("ascii")
        if json.loads(raw) != value or len(raw) > limit:
            raise ValueError(label + " is oversized or not canonical JSON data")
    except (TypeError, OverflowError, ValueError, RecursionError) as exc:
        raise ValueError(label + " is oversized or not JSON data") from exc
    return raw


def _unique(pairs):
    value = {}
    for key, item in pairs:
        if key in value:
            raise ValueError("duplicate archive JSON key")
        value[key] = item
    return value


def _request(method: str, params: list | tuple) -> bytes:
    if isinstance(params, tuple):
        params = list(params)
    if not isinstance(method, str) or method not in METHODS or not isinstance(params, list):
        raise ValueError("unsupported archived RPC method or parameters")
    if method == "eth_chainId":
        valid = not params
    elif method == "eth_getBlockByNumber":
        valid = (len(params) == 2 and params[1] is False and isinstance(params[0], str)
                 and (params[0] == "finalized" or bool(_QUANTITY.fullmatch(params[0]))))
    elif method in ("eth_getTransactionByHash", "eth_getTransactionReceipt"):
        valid = len(params) == 1 and isinstance(params[0], str) and bool(_HASH.fullmatch(params[0]))
    elif method == "eth_call":
        valid = (len(params) == 2 and isinstance(params[0], dict)
                 and set(params[0]) in ({"to", "data"}, {"data"})
                 and isinstance(params[0].get("data"), str)
                 and bool(_HEX.fullmatch(params[0]["data"]))
                 and ("to" not in params[0] or
                      (isinstance(params[0]["to"], str) and bool(_ADDRESS.fullmatch(params[0]["to"]))))
                 and isinstance(params[1], dict)
                 and set(params[1]) == {"blockHash", "requireCanonical"}
                 and isinstance(params[1]["blockHash"], str)
                 and bool(_HASH.fullmatch(params[1]["blockHash"]))
                 and params[1]["requireCanonical"] is True)
    else:  # eth_getCode
        valid = (len(params) == 2 and isinstance(params[0], str)
                 and bool(_ADDRESS.fullmatch(params[0])) and isinstance(params[1], dict)
                 and set(params[1]) == {"blockHash", "requireCanonical"}
                 and isinstance(params[1]["blockHash"], str)
                 and bool(_HASH.fullmatch(params[1]["blockHash"]))
                 and params[1]["requireCanonical"] is True)
    if not valid:
        raise ValueError("RPC request outside TlsHistoricalPeerView profile")
    return _json({"method": method, "params": params}, limit=MAX_REQUEST, label="RPC request")


def _response(reply) -> bytes:
    if (not isinstance(reply, dict) or ("result" in reply) == ("error" in reply)
            or not set(reply) <= {"jsonrpc", "id", "result", "error"}
            or ("jsonrpc" in reply and reply["jsonrpc"] != "2.0")
            or ("id" in reply and (type(reply["id"]) not in (int, str) and reply["id"] is not None))):
        raise ValueError("malformed archived RPC response")
    return _json(reply, limit=MAX_RESPONSE, label="RPC response")


def _semantic_reply(reply) -> dict:
    _response(reply)
    # A request ID is transport framing, not a change in the chain answer.
    return {key: copy.deepcopy(value) for key, value in reply.items() if key != "id"}


def _chain_id(reply) -> int:
    if "error" in reply or not isinstance(reply.get("result"), str) or not _QUANTITY.fullmatch(reply["result"]):
        raise ValueError("archive chain ID response invalid")
    return int(reply["result"], 16)


class RecordingProvider(BaseProvider):
    """Wrap an existing Web3 provider during an explicitly authorized capture."""

    def __init__(self, delegate, *, chain_id: int = 11155111):
        super().__init__()
        if type(chain_id) is not int or chain_id <= 0:
            raise ValueError("selected chain ID invalid")
        self.delegate = delegate
        self.chain_id = chain_id
        self.entries: dict[bytes, dict] = {}

    def is_connected(self, show_traceback: bool = False) -> bool:
        return self.delegate.is_connected(show_traceback=show_traceback)

    def make_request(self, method: str, params: list):
        key = _request(method, params)
        reply = self.delegate.make_request(method, params)
        semantic = _semantic_reply(reply)
        if method == "eth_chainId" and _chain_id(reply) != self.chain_id:
            raise ValueError("RPC chain ID differs from selected chain")
        prior = self.entries.get(key)
        if prior is not None and prior != semantic:
            raise ValueError("conflicting repeated RPC response")
        if prior is None:
            if len(self.entries) >= MAX_ENTRIES:
                raise ValueError("RPC archive entry bound exceeded")
            self.entries[key] = semantic
        return reply

    def to_bytes(self) -> bytes:
        key = _request("eth_chainId", [])
        if key not in self.entries or _chain_id(self.entries[key]) != self.chain_id:
            raise ValueError("RPC archive lacks matching chain ID query")
        entries = [{**json.loads(key), "response": self.entries[key]}
                   for key in sorted(self.entries)]
        data = _json({"schema": SCHEMA, "chain_id": self.chain_id, "entries": entries},
                     limit=MAX_TAPE, label="RPC archive")
        return data + b"\n"


class ReplayProvider(BaseProvider):
    """Offline exact lookup; unknown calls never fall through to a network."""

    def __init__(self, entries: dict[bytes, dict], *, chain_id: int):
        super().__init__()
        self.entries = entries
        self.chain_id = chain_id
        self.used: set[bytes] = set()

    def is_connected(self, show_traceback: bool = False) -> bool:
        return True

    @classmethod
    def from_bytes(cls, data: bytes, *, expected_chain_id: int = 11155111):
        if type(expected_chain_id) is not int or expected_chain_id <= 0:
            raise ValueError("selected chain ID invalid")
        if not isinstance(data, bytes) or len(data) > MAX_TAPE + 1:
            raise ValueError("RPC archive absent or oversized")
        try:
            tape = json.loads(data, object_pairs_hook=_unique)
        except (UnicodeError, json.JSONDecodeError, RecursionError) as exc:
            raise ValueError("RPC archive malformed JSON") from exc
        if (not isinstance(tape, dict) or set(tape) != {"schema", "chain_id", "entries"}
                or tape["schema"] != SCHEMA or type(tape["chain_id"]) is not int
                or tape["chain_id"] != expected_chain_id
                or not isinstance(tape["entries"], list)
                or len(tape["entries"]) > MAX_ENTRIES):
            raise ValueError("RPC archive schema or chain differs")
        canonical = _json(tape, limit=MAX_TAPE, label="RPC archive") + b"\n"
        if data != canonical:
            raise ValueError("RPC archive must use canonical serialization")
        entries = {}
        for item in tape["entries"]:
            if not isinstance(item, dict) or set(item) != {"method", "params", "response"}:
                raise ValueError("RPC archive entry shape invalid")
            key = _request(item["method"], item["params"])
            _response(item["response"])
            if "id" in item["response"]:
                raise ValueError("RPC archive contains transport request ID")
            if key in entries and entries[key] != item["response"]:
                raise ValueError("conflicting duplicate RPC archive entry")
            if key in entries:
                raise ValueError("duplicate RPC archive entry")
            entries[key] = item["response"]
        key = _request("eth_chainId", [])
        if key not in entries or _chain_id(entries[key]) != expected_chain_id:
            raise ValueError("RPC archive chain ID query missing or mismatched")
        replay = cls(entries, chain_id=expected_chain_id)
        if replay.to_bytes() != data:
            raise ValueError("RPC archive entries are not in canonical order")
        return replay

    def make_request(self, method: str, params: list):
        key = _request(method, params)
        if key not in self.entries:
            raise ValueError("RPC archive missing exact request")
        self.used.add(key)
        reply = copy.deepcopy(self.entries[key])
        if reply.get("jsonrpc") == "2.0":
            reply["id"] = 0  # stable local framing for Web3's response validator
        return reply

    def assert_all_used(self) -> None:
        if self.used != set(self.entries):
            raise ValueError("RPC archive contains unused selected requests")

    def to_bytes(self) -> bytes:
        entries = [{**json.loads(key), "response": self.entries[key]}
                   for key in sorted(self.entries)]
        return _json({"schema": SCHEMA, "chain_id": self.chain_id, "entries": entries},
                     limit=MAX_TAPE, label="RPC archive") + b"\n"
