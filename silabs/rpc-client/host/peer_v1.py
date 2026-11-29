#!/usr/bin/env python3
"""Serial courier for the chip's v1 identity, peer and scope-custody commands.

One operation per call: JSON inputs/outputs use the PEER-EVIDENCE field names
with 0x hex. The host is untrusted; the chip reads DemoV1 itself through its
pinned TLS RPC. Do not pass --reset after admission: a reboot discards the
retained identity key, so the member must be re-admitted.
"""
import argparse
import json

from client import Board, ERROR, READY, TOKEN

# op: (command, reply, input fields, output fields with byte widths)
OPS = {
    'identity': (40, 41, [], [('public_key', 65)]),
    'admission': (42, None, ['request_abi', 'signer_public', 'member_signature'], []),
    'prepare': (45, 46, ['member'], [('session_id', 32), ('challenge', 32), ('ephemeral', 65),
                                     ('member', 32)]),
    'propose': (47, 48, ['session_id', 'transcript', 'peer_public_key'],
                [('transcript_hash', 32), ('signature', 64)]),
    'accept': (49, 50, ['session_id', 'transcript', 'peer_public_key', 'peer_signature'],
               [('transcript_hash', 32), ('signature', 64), ('acceptance_signature', 64)]),
    'transfer': (51, 52, ['transcript', 'acceptance_signature'],
                 [('envelope', 60), ('digest', 32), ('parcel_signature', 64)]),
    'receive': (53, 54, ['transcript', 'envelope', 'parcel_signature'], [('envelope_digest', 32)]),
    'bootstrap': (55, 56, ['member', 'scope'], [('custody_public', 65), ('application_public', 65)]),
    'scope_action': (57, 58, ['member', 'request_abi', 'signer_public', 'member_signature'],
                     [('context', 32), ('custody_signature', 64), ('application_signature', 64)]),
    'graffiti': (59, 60, ['member', 'suffix'], [('category_signature', 64), ('overall_signature', 64)]),
}


def payload(op, fields):
    parts = []
    for name in OPS[op][2]:
        value = fields[name]
        raw = value.encode('utf-8') if name == 'suffix' else bytes.fromhex(value.removeprefix('0x'))
        if op == 'accept' and name == 'peer_public_key':
            raw = bytes([len(raw)]) + raw
        parts.append(raw)
    return b''.join(parts)


def call(board, op, fields):
    command, reply, _, outputs = OPS[op]
    board.send(command, payload(op, fields))
    result, error = {}, None
    while True:
        kind, data = board.receive()
        if kind == ERROR:
            error = data.decode('ascii', errors='replace')
        elif kind == TOKEN:
            result['token'] = '0x' + data.hex()
        elif kind == reply:
            if len(data) != sum(n for _, n in outputs):
                raise ValueError(f'{op}: reply is {len(data)} bytes')
            for name, n in outputs:
                result[name], data = '0x' + data[:n].hex(), data[n:]
        elif kind == READY:
            if error:
                raise RuntimeError(error)
            return result
        else:
            raise ValueError(f'unexpected frame {kind}')


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument('op', choices=OPS)
    ap.add_argument('--json', default='{}', help='input fields')
    ap.add_argument('--port', default='/dev/ttyACM0')
    ap.add_argument('--reset', action='store_true', help='reboot first (discards identity)')
    ap.add_argument('--renew-identity', action='store_true',
                    help='required for identity command 40; destroys the current volatile identity and parcel caches')
    ap.add_argument('--serial-number')
    args = ap.parse_args()
    if args.op == 'identity' and not args.renew_identity:
        ap.error('identity sends renewal command 40; pass --renew-identity explicitly')
    board = Board(args.port, 921600, reset=args.reset, serial_number=args.serial_number)
    try:
        print(json.dumps(call(board, args.op, json.loads(args.json)), indent=2))
    finally:
        board.close()


if __name__ == '__main__':
    main()
