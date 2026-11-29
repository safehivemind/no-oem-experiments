#!/usr/bin/env python3
"""Carry one untrusted JSON peer request over the Pixel loopback transport.

Start the measured app, then `adb forward tcp:18741 tcp:18741`. The host
relays bytes only; the phone checks finalized policy and signs or rejects.
"""

import argparse
import json
import socket
from pathlib import Path


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("request", type=Path)
    parser.add_argument("--out", type=Path, required=True)
    parser.add_argument("--host", default="127.0.0.1")
    parser.add_argument("--port", type=int, default=18741)
    args = parser.parse_args()
    request = json.loads(args.request.read_text())
    wire = json.dumps(request, separators=(",", ":")).encode() + b"\n"
    if len(wire) > 65536:
        raise ValueError("peer request exceeds 64 KiB")
    with socket.create_connection((args.host, args.port), timeout=10) as connection:
        connection.settimeout(250)
        connection.sendall(wire)
        response = bytearray()
        while not response.endswith(b"\n"):
            part = connection.recv(4096)
            if not part or len(response) + len(part) > 131072:
                raise ValueError("peer response absent or oversized")
            response.extend(part)
    decoded = json.loads(response)
    args.out.write_text(json.dumps(decoded, indent=2) + "\n")
    if not decoded.get("ok"):
        raise RuntimeError(decoded.get("error", "Pixel refused request"))
    print(args.out)


if __name__ == "__main__":
    main()
