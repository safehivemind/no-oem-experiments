#!/usr/bin/env python3
"""Temporary untrusted Sepolia JSON-RPC relay for Android proof testing."""

import http.server
import json
import os
import subprocess
import time
import uuid
from pathlib import Path

UPSTREAM = "https://ethereum-sepolia-rpc.blockreq.com/v1/rpc/public"


class Handler(http.server.BaseHTTPRequestHandler):
    def do_POST(self):
        length = int(self.headers.get("content-length", "0"))
        if self.path != "/" or length < 1 or length > 100_000:
            self.send_error(400)
            return
        request_bytes = self.rfile.read(length)
        result = subprocess.run(
            ["curl", "-fsS", "--max-time", "30", "-H", "content-type: application/json",
             "--data-binary", "@-", UPSTREAM],
            input=request_bytes, capture_output=True, timeout=35,
        )
        if result.returncode or len(result.stdout) > 2_000_000:
            self.send_error(502)
            return
        body = result.stdout
        capture_dir = os.environ.get("NO_OEM_EXECUTION_CAPTURE_DIR")
        if capture_dir:
            capture = Path(capture_dir)
            capture.mkdir(mode=0o700, parents=True, exist_ok=True)
            prefix = f"{time.time_ns()}-{uuid.uuid4().hex}"
            (capture / f"{prefix}.request.json").write_bytes(request_bytes)
            (capture / f"{prefix}.response.json").write_bytes(body)
        if os.path.exists("/tmp/no_oem_tamper_proof"):
            try:
                request_json = json.loads(request_bytes)
                response_json = json.loads(body)
                if request_json.get("method") == "eth_getProof":
                    response_json["result"]["storageProof"][0]["value"] = "0x1"
                    body = json.dumps(response_json, separators=(",", ":")).encode()
            except (ValueError, KeyError, IndexError, TypeError):
                pass
        self.send_response(200)
        self.send_header("content-type", "application/json")
        self.send_header("content-length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)


http.server.ThreadingHTTPServer(("127.0.0.1", 18889), Handler).serve_forever()
