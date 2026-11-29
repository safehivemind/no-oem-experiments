#!/usr/bin/env python3
"""Untrusted, pull-based serial/TCP relay. TLS and every decision run on the MCU."""
import os
from pathlib import Path
import socket
import struct
import subprocess
import time

import serial

NET_OPEN, NET_IN, NET_OUT, NET_CLOSE, NET_READ = 2, 3, 4, 5, 6
TOKEN, ERROR, READY, CANCEL = 7, 10, 11, 36
ROOT = Path(__file__).resolve().parents[1]
COMMANDER = os.environ.get('SILABS_COMMANDER', 'commander')


class Board:
    def __init__(self, port, baud=921600, reset=True, serial_number=None,
                 connect_host=None, connect_port=None):
        self.ser = serial.Serial(port, baud, timeout=0.2, write_timeout=5)
        self.sock = None
        self.connect_host, self.connect_port = connect_host, connect_port
        self.stats = {'tls_in': 0, 'tls_out': 0, 'connections': 0}
        if reset:
            subprocess.run([str(COMMANDER), 'device', 'reset'] + (['--serialno', serial_number or os.environ['SILABS_SERIAL']] if serial_number or os.environ.get('SILABS_SERIAL') else []),
                           check=True, stdout=subprocess.DEVNULL)
            # SDK startup logs precede the framed protocol. Sync only at reset.
            buf, deadline = bytearray(), time.monotonic() + 15
            while b'\x0b\x00\x00' not in buf:
                if time.monotonic() > deadline:
                    self.close()
                    raise TimeoutError('firmware READY not received after reset')
                buf += self.ser.read(1)

    def close(self):
        if self.sock:
            self.sock.close()
        self.ser.close()

    def send(self, typ, payload=b''):
        self.ser.write(struct.pack('>BH', typ, len(payload)) + payload)

    def exact(self, n, deadline):
        data = bytearray()
        while len(data) < n:
            if time.monotonic() > deadline:
                raise TimeoutError('chip frame timeout')
            data += self.ser.read(n - len(data))
        return bytes(data)

    def receive(self, timeout=180):
        deadline = time.monotonic() + timeout
        while True:
            typ, n = struct.unpack('>BH', self.exact(3, deadline))
            if n > 8192:
                raise ValueError('oversized chip frame')
            data = self.exact(n, deadline)
            if typ == NET_OPEN:
                if self.sock:
                    self.sock.close()
                port = int.from_bytes(data[:2], 'big')
                host = data[2:].decode('ascii')
                # Redirection is an explicit hostile-relay test option. Firmware
                # still authenticates its compiled-in DNS name and trust root.
                self.sock = socket.create_connection(
                    (self.connect_host or host, self.connect_port or port), timeout=15)
                self.stats['connections'] += 1
            elif typ == NET_OUT:
                if not self.sock:
                    raise RuntimeError('TLS output without socket')
                self.sock.sendall(data)
                self.stats['tls_out'] += len(data)
            elif typ == NET_READ:
                if not self.sock:
                    self.send(NET_CLOSE)
                    continue
                data = self.sock.recv(1024)
                self.stats['tls_in'] += len(data)
                self.send(NET_IN if data else NET_CLOSE, data)
            elif typ == NET_CLOSE:
                if self.sock:
                    self.sock.close()
                    self.sock = None
            else:
                return typ, data
