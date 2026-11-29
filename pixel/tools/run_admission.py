#!/usr/bin/env python3
"""ADB byte relay and owner-wallet handoff for a 60-second Pixel DemoV1 request.

Keys stay on this host, in named environment variables. The phone returns a
fresh v2 proof over loopback; the local builder validates it before broadcast.
Run only after the Pixel adapter/category are finalized and DemoV1 is active.
"""

import argparse
import json
import os
import socket
import subprocess
import time
from pathlib import Path

from eth_abi import encode
from eth_account import Account
from eth_account.messages import encode_defunct
from eth_utils import keccak
from web3 import Web3
from web3.exceptions import TransactionNotFound

from build_admission_calldata import APPLICATION, build

PIXEL_CLAIMANT_OWNER = "0x694F0eC048A40DF1e377ef828e04Fa9b8dDaddB3"


def require_pixel_claimant(action, owner_address):
    if action in (0, 1) and owner_address.lower() != PIXEL_CLAIMANT_OWNER.lower():
        raise ValueError("Pixel Join/Claim owner must be the selected experiment wallet")


def relay(request, port):
    wire = json.dumps(request, separators=(",", ":")).encode() + b"\n"
    with socket.create_connection(("127.0.0.1", port), timeout=10) as connection:
        connection.settimeout(250)
        connection.sendall(wire)
        response = bytearray()
        while not response.endswith(b"\n"):
            part = connection.recv(4096)
            if not part or len(response) + len(part) > 131072:
                raise RuntimeError("Pixel relay response absent or oversized")
            response.extend(part)
    decoded = json.loads(response)
    if not decoded.get("ok"):
        raise RuntimeError(decoded.get("error", "Pixel refused request"))
    return decoded


def save_record(path, record):
    temporary = path.with_name(path.name + ".tmp")
    temporary.write_text(json.dumps(record, indent=2) + "\n")
    temporary.replace(path)


def wait_finalized_receipt(web3, tx_hash, timeout_seconds, poll_seconds):
    deadline = time.monotonic() + timeout_seconds
    while time.monotonic() < deadline:
        try:
            receipt = web3.eth.get_transaction_receipt(tx_hash)
        except TransactionNotFound:
            receipt = None
        if receipt is not None:
            if receipt.status != 1:
                raise RuntimeError("admission transaction reverted")
            finalized = web3.eth.get_block("finalized")
            if finalized.number >= receipt.blockNumber:
                canonical = web3.eth.get_block(receipt.blockNumber)
                if canonical.hash != receipt.blockHash:
                    raise RuntimeError("admission receipt is not canonical")
                return receipt, finalized
        time.sleep(min(poll_seconds, max(0, deadline - time.monotonic())))
    raise TimeoutError("admission transaction did not finalize before timeout")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--rpc-url", required=True)
    parser.add_argument("--action", type=int, choices=(0, 1, 2, 3), required=True)
    parser.add_argument("--scope", default="0x" + "00" * 32)
    parser.add_argument("--owner-key-env", default="NO_OEM_OWNER_KEY")
    parser.add_argument("--member-key-env", default="NO_OEM_MEMBER_KEY")
    parser.add_argument("--adb", default="adb")
    parser.add_argument("--serial")
    parser.add_argument("--port", type=int, default=18741)
    parser.add_argument("--gas-limit", type=int, required=True,
                        help="reviewed complete execute gas limit")
    parser.add_argument("--out", type=Path, required=True)
    parser.add_argument("--finality-timeout", type=int, default=1800)
    parser.add_argument("--poll-interval", type=int, default=12)
    args = parser.parse_args()
    owner_secret = os.environ.get(args.owner_key_env)
    member_secret = os.environ.get(args.member_key_env, owner_secret)
    if not owner_secret or not member_secret:
        raise ValueError("owner and member signing keys are required on the host")
    owner = Account.from_key(owner_secret)
    member = Account.from_key(member_secret)
    require_pixel_claimant(args.action, owner.address)
    if args.gas_limit <= 0 or args.gas_limit > 30_000_000:
        raise ValueError("reviewed gas limit must be 1..30000000")
    if args.finality_timeout <= 0 or args.poll_interval <= 0:
        raise ValueError("positive finality timeout and poll interval required")
    if len(args.scope) != 66 or not args.scope.startswith("0x"):
        raise ValueError("scope must be 32-byte hex")
    bytes.fromhex(args.scope[2:])
    web3 = Web3(Web3.HTTPProvider(args.rpc_url, request_kwargs={"timeout": 15}))
    if web3.eth.chain_id != 11155111:
        raise ValueError("RPC is not Sepolia")
    call = keccak(text="nonces(address)")[:4] + encode(["address"], [owner.address])
    app_nonce = int.from_bytes(web3.eth.call({"to": APPLICATION, "data": call}), "big")
    tx_nonce = web3.eth.get_transaction_count(owner.address, "pending")
    latest = web3.eth.get_block("latest")
    tip = web3.to_wei(1, "gwei")
    fee = max(int(latest.get("baseFeePerGas", web3.eth.gas_price)) * 2 + tip,
              web3.to_wei(2, "gwei"))
    adb = [args.adb] + (["-s", args.serial] if args.serial else [])
    subprocess.run(adb + ["shell", "am", "start", "-n",
                          "com.edgetee.supervisor/.MainActivity"], check=True,
                   stdout=subprocess.DEVNULL)
    subprocess.run(adb + ["forward", f"tcp:{args.port}", "tcp:18741"], check=True)
    response = relay({"op": "admission_prepare", "action": args.action,
                      "owner": owner.address, "member_signer": member.address,
                      "nonce": str(app_nonce), "scope": args.scope}, args.port)
    export = response["export"]
    context = bytes.fromhex(export["context"][2:])
    signature = Account.sign_message(encode_defunct(primitive=context),
                                     member.key).signature
    checked = build(export, "0x" + signature.hex())
    if checked["owner"].lower() != owner.address.lower():
        raise ValueError("phone request names another owner")
    if time.time() >= checked["valid_until"]:
        raise RuntimeError("proof expired before transaction signing")
    transaction = {"chainId": 11155111, "to": APPLICATION,
                   "nonce": tx_nonce, "gas": args.gas_limit,
                   "maxFeePerGas": fee, "maxPriorityFeePerGas": tip,
                   "value": 0, "data": checked["calldata"]}
    signed = owner.sign_transaction(transaction)
    if time.time() >= checked["valid_until"]:
        raise RuntimeError("proof expired before broadcast")
    tx_hash = web3.eth.send_raw_transaction(signed.raw_transaction).hex()
    record = {"transaction_hash": tx_hash, "phone_export_path": response["path"],
              "action": args.action, "scope": args.scope, "member": checked["member_id"],
              "context": checked["context"], "valid_until": checked["valid_until"],
              "owner": owner.address, "member_signer": member.address,
              "gas_limit": args.gas_limit, "calldata": checked["calldata"],
              "phone_export": export}
    save_record(args.out, record)
    receipt, finalized = wait_finalized_receipt(web3, tx_hash,
            args.finality_timeout, args.poll_interval)
    record.update(receipt_block=receipt.blockNumber,
                  receipt_block_hash=receipt.blockHash.hex(),
                  gas_used=receipt.gasUsed,
                  finalized_block=finalized.number,
                  finalized_block_hash=finalized.hash.hex())
    save_record(args.out, record)
    if args.action == 2:
        confirmed = relay({"op": "bootstrap_confirm", "scope": args.scope,
                           "context": checked["context"]}, args.port)
        if (not confirmed.get("stored_in_process")
                or confirmed.get("scope", "").lower() != args.scope.lower()
                or confirmed.get("context", "").lower() != checked["context"].lower()):
            raise RuntimeError("Pixel did not confirm exact finalized bootstrap")
        record["bootstrap_custody_confirmed"] = True
        save_record(args.out, record)
    print(f"finalized {tx_hash}; record {args.out}")


if __name__ == "__main__":
    main()
