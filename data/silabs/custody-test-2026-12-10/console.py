#!/usr/bin/env python3
"""Reset the board, wait for READY, send one-char commands, print the console transcript.
Usage: console.py COMMANDER CMDS  (e.g. "IR")"""
import serial, subprocess, sys, time
commander, cmds = sys.argv[1], sys.argv[2]
s = serial.Serial("/dev/ttyACM0", 115200, timeout=1)
s.reset_input_buffer()
subprocess.run([commander, "device", "reset", "--serialno", "440360992"], check=True)

def until(token, limit=60):
    buf, t0 = b"", time.time()
    while token not in buf:
        assert time.time() - t0 < limit, f"timeout waiting for {token!r}; got {buf!r}"
        buf += s.read(4096)
    sys.stdout.write(buf.decode()); sys.stdout.flush()

until(b"READY\n")
for c in cmds:
    s.write(c.encode()); until(f"DONE {c}".encode())
print()
