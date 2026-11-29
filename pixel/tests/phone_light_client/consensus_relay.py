#!/usr/bin/env python3
"""Temporary untrusted Beacon API relay for the unlocked Pixel test."""

import http.server
import subprocess

UPSTREAM = "https://lodestar-sepolia.chainsafe.io"


class Handler(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        if (not self.path.startswith(("/eth/v1/", "/eth/v2/"))
                or ".." in self.path or len(self.path) > 2048):
            self.send_error(400)
            return
        result = subprocess.run(
            ["curl", "-fsS", "--max-time", "30", UPSTREAM + self.path],
            capture_output=True, timeout=35,
        )
        if result.returncode or len(result.stdout) > 5_000_000:
            self.send_error(502)
            return
        self.send_response(200)
        self.send_header("content-type", "application/json")
        self.send_header("content-length", str(len(result.stdout)))
        self.end_headers()
        self.wfile.write(result.stdout)


http.server.ThreadingHTTPServer(("127.0.0.1", 18887), Handler).serve_forever()
