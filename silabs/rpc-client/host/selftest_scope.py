#!/usr/bin/env python3
"""Ask the SiMG301 to exercise volatile PSA ECDH/HKDF/AES-GCM."""
import argparse
from client import Board, ERROR, READY

SCOPE_CRYPTO_SELFTEST = 38
SCOPE_CRYPTO_RESULT = 39


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--port', default='/dev/ttyACM0')
    parser.add_argument('--baud', type=int, default=921600)
    parser.add_argument('--serial-number')
    args = parser.parse_args()
    board = Board(args.port, args.baud, serial_number=args.serial_number)
    result = None
    try:
        board.send(SCOPE_CRYPTO_SELFTEST)
        while True:
            kind, data = board.receive(timeout=30)
            if kind == SCOPE_CRYPTO_RESULT:
                if result is not None or len(data) != 1:
                    raise ValueError('invalid or duplicate self-test result')
                result = data[0]
            elif kind == ERROR:
                raise RuntimeError(data.decode('ascii', errors='replace'))
            elif kind == READY:
                break
            else:
                raise ValueError(f'unexpected chip frame {kind}')
    finally:
        board.close()
    if result != 1:
        raise SystemExit(f'chip PSA transfer self-test failed (stage {result})')
    print('chip PSA transfer self-test passed')


if __name__ == '__main__':
    main()
