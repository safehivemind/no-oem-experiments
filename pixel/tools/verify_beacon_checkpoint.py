#!/usr/bin/env python3
"""Verify an OTA checkpoint is a Beacon finalized root with bootstrap data.

Run this against the same consensus endpoint selected for the image before
compiling the Android library. Execution block hashes are not Beacon roots.
"""

import argparse
import json
import re
import urllib.error
import urllib.parse
import urllib.request


def get_json(url: str) -> dict:
    with urllib.request.urlopen(url, timeout=20) as response:
        if response.status != 200:
            raise ValueError(f"{url}: HTTP {response.status}")
        return json.load(response)


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("checkpoint", help="0x-prefixed Beacon finalized root")
    parser.add_argument("--consensus-url", required=True)
    args = parser.parse_args()
    root = args.checkpoint.lower()
    if not re.fullmatch(r"0x[0-9a-f]{64}", root):
        parser.error("checkpoint must be a 32-byte hex root")
    base = args.consensus_url.rstrip("/")
    try:
        header = get_json(base + "/eth/v1/beacon/headers/" + root)
        if header.get("data", {}).get("root", "").lower() != root:
            raise ValueError("Beacon header root does not match checkpoint")
        if not header.get("data", {}).get("canonical", False):
            raise ValueError("Beacon header is not canonical")
        bootstrap = get_json(base + "/eth/v1/beacon/light_client/bootstrap/" + root)
        beacon = bootstrap.get("data", {}).get("header", {}).get("beacon", {})
        header_slot = header["data"]["header"]["message"]["slot"]
        if beacon.get("slot") != header_slot:
            raise ValueError("bootstrap header slot differs from Beacon header slot")
    except (KeyError, ValueError, urllib.error.URLError) as exc:
        parser.exit(1, f"invalid Beacon checkpoint {root}: {exc}\n")
    print(json.dumps({"beacon_root": root, "slot": header_slot,
                      "bootstrap_version": bootstrap.get("version"),
                      "bootstrap": "available"}, sort_keys=True))


if __name__ == "__main__":
    main()
