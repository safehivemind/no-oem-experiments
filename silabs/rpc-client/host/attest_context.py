#!/usr/bin/env python3
"""Capture a chip IAT whose signed nonce is one 32-byte admission context."""
import argparse
import json
from pathlib import Path

from client import Board, ERROR, READY, TOKEN

ATTEST_CONTEXT = 37


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--context', required=True, help='exact 32-byte context hex')
    parser.add_argument('--port', default='/dev/ttyACM0')
    parser.add_argument('--baud', type=int, default=921600)
    parser.add_argument('--serial-number')
    parser.add_argument('--output', required=True)
    args = parser.parse_args()
    context = bytes.fromhex(args.context.removeprefix('0x'))
    if len(context) != 32:
        parser.error('--context must contain exactly 32 bytes')
    board = Board(args.port, args.baud, serial_number=args.serial_number)
    token = None
    try:
        board.send(ATTEST_CONTEXT, context)
        while True:
            kind, data = board.receive(timeout=30)
            if kind == TOKEN:
                if token is not None:
                    raise ValueError('duplicate token')
                token = data
            elif kind == ERROR:
                raise RuntimeError(data.decode('ascii', errors='replace'))
            elif kind == READY:
                break
            else:
                raise ValueError(f'unexpected chip frame {kind}')
    finally:
        board.close()
    if token is None:
        raise RuntimeError('chip returned no token')
    result = {'version': 1, 'context_hex': context.hex(),
              'token_hex': token.hex(), 'admitted': False}
    Path(args.output).write_text(json.dumps(result, indent=2) + '\n')


if __name__ == '__main__':
    main()
