#!/usr/bin/env python3
"""Hardware rehearsal of chip-side DemoV1 Join validation (test key only).

The category/owner are synthetic and the deployed application is paused. The
resulting IAT must not be submitted as a live admission request.
"""
import argparse
import json
from pathlib import Path
import urllib.request

from coincurve import PrivateKey
from Crypto.Hash import keccak
from eth_abi import encode
from client import Board, ERROR, READY, TOKEN

TYPES = ['uint8','bytes32','address','address','bytes32','uint256','uint64',
         'bytes32','uint64','uint256','uint256','bytes32','uint256','uint256']
APPLICATION = bytes.fromhex('6aa1136a52ec5f556834e35bf8b558a53a0581a4')


def latest_time():
    """Host view of the chain clock; the chip checks validUntil against its own read."""
    body = json.dumps({'jsonrpc': '2.0', 'id': 1, 'method': 'eth_getBlockByNumber',
                       'params': ['latest', False]}).encode()
    request = urllib.request.Request('https://ethereum-sepolia-rpc.publicnode.com', body,
                                     {'Content-Type': 'application/json', 'User-Agent': 'chip-host'})
    return int(json.load(urllib.request.urlopen(request, timeout=20))['result']['timestamp'], 16)


def kh(data):
    return keccak.new(digest_bits=256, data=data).digest()


def response(board, wanted):
    got = None
    while True:
        kind, data = board.receive(timeout=30)
        if kind == wanted:
            if got is not None:
                raise ValueError('duplicate response')
            got = data
        elif kind == ERROR:
            raise RuntimeError(data.decode('ascii', errors='replace'))
        elif kind == READY:
            if got is None:
                raise ValueError('missing response')
            return got
        else:
            raise ValueError(f'unexpected frame {kind}')


def expect_rejection(board):
    rejected = None
    while True:
        kind, data = board.receive(timeout=30)
        if kind == ERROR:
            rejected = data.decode('ascii', errors='replace')
        elif kind == READY:
            if not rejected:
                raise ValueError('expected firmware rejection')
            return rejected
        else:
            raise ValueError(f'unexpected frame {kind} during rejection')


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument('--port', default='/dev/ttyACM0')
    ap.add_argument('--serial-number', default='440360992')
    ap.add_argument('--no-reset', action='store_true',
                    help='use the VCOM protocol without a debugger reset')
    ap.add_argument('--output', type=Path, required=True)
    args = ap.parse_args()
    board = Board(args.port, 921600, reset=not args.no_reset,
                  serial_number=args.serial_number)
    try:
        board.send(40)
        session_public = response(board, 41)
        if len(session_public) != 65 or session_public[0] != 4:
            raise ValueError('bad session public key')
        signer = PrivateKey.from_int(3)  # deterministic test key; never live
        signer_public = signer.public_key.format(compressed=False)
        signer_address = kh(signer_public[1:])[-20:]
        request = (0, bytes.fromhex('882c0c9ef17a6cfbbc7feaa449da7f92d32d13e64875614de503a9af5febfb89'), bytes.fromhex('33'*20),
                   signer_address, kh(session_public), 0, latest_time() + 50,
                   bytes(32), 1, 0, 0, bytes(32), 0, 0)
        request_bytes = encode(TYPES, request)
        context = kh(encode(['string','uint256','address','('+','.join(TYPES)+')'],
                            ['NO_OEM_APPLICATION_V1', 11155111, APPLICATION,
                             request]))
        signature = signer.sign_recoverable(
            kh(b'\x19Ethereum Signed Message:\n32' + context), hasher=None)[:64]
        changed_signature = bytes((signature[0] ^ 1,)) + signature[1:]
        board.send(42, request_bytes + signer_public + changed_signature)
        wrong_signature_error = expect_rejection(board)
        wrong_request = bytearray(request_bytes)
        wrong_request[128] ^= 1
        board.send(42, bytes(wrong_request) + signer_public + signature)
        wrong_session_error = expect_rejection(board)
        board.send(37, context)
        raw_context_error = expect_rejection(board)
        board.send(42, request_bytes + signer_public + signature)
        token = response(board, TOKEN)
    finally:
        board.close()
    args.output.write_text(json.dumps({
        'test_only': True, 'admitted': False,
        'application': '0x'+APPLICATION.hex(),
        'request_abi_hex': request_bytes.hex(),
        'session_public_hex': session_public.hex(),
        'context_hex': context.hex(), 'token_hex': token.hex(),
        'wrong_signature_error': wrong_signature_error,
        'wrong_session_error': wrong_session_error,
        'raw_context_error': raw_context_error,
    }, indent=2)+'\n')
    print(f'test-only request IAT: {len(token)} bytes, context {context.hex()}')


if __name__ == '__main__':
    main()
