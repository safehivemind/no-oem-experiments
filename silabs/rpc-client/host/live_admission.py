#!/usr/bin/env python3
"""Fresh DemoV1 Join, Claim or category Bootstrap for the locked SiMG301, one phase per call.

Plan-only by default. With --apply it creates the chip identity once (never
renews it), gets a request-bound SE token from the chip, simulates execute(),
records every exact byte in the private state file, then broadcasts at most one
transaction for the phase. A recorded phase is never re-sent; rerunning only
reports its receipt.
"""
import argparse
import json
from pathlib import Path
import subprocess
import sys

from dotenv import dotenv_values
from eth_abi import encode
from eth_account import Account
from eth_account.messages import encode_defunct
from web3 import Web3

from client import Board
from peer_v1 import call

HERE = Path(__file__).resolve().parent
WORKSPACE = HERE.parents[2]
RPC = 'https://ethereum-sepolia-rpc.publicnode.com'
CATEGORY = bytes.fromhex('882c0c9ef17a6cfbbc7feaa449da7f92d32d13e64875614de503a9af5febfb89')
ARoT = '0xdedb3511e0736a81277cec03530735d6eb07fd119a465b4da1762cd0da1ea2af'
TYPES = ['uint8', 'bytes32', 'address', 'address', 'bytes32', 'uint256', 'uint64',
         'bytes32', 'uint64', 'uint256', 'uint256', 'bytes32', 'uint256', 'uint256']
ACTIONS = {'join': 0, 'claim': 1, 'category-bootstrap': 2, 'overall-receipt': 3}


def fail(message):
    sys.exit(f'refused: {message}')


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument('phase', choices=ACTIONS)
    ap.add_argument('--owner-env', type=Path, required=True, help='dotenv file with PRIVATE_KEY')
    ap.add_argument('--state', type=Path, required=True, help='private state JSON (created if absent)')
    ap.add_argument('--port', default='/dev/ttyACM0')
    ap.add_argument('--receipt-digest', help='exact imported overall envelope SHA-256 for Receipt')
    ap.add_argument('--apply', action='store_true')
    args = ap.parse_args()
    if (args.phase == 'overall-receipt') != (args.receipt_digest is not None):
        ap.error('--receipt-digest is required only for overall-receipt')
    digest = bytes.fromhex(args.receipt_digest.removeprefix('0x')) if args.receipt_digest else bytes(32)
    if len(digest) != 32 or (args.phase == 'overall-receipt' and not any(digest)):
        ap.error('receipt digest must be nonzero bytes32 hex')
    state = json.loads(args.state.read_text()) if args.state.exists() else {}
    save = lambda: args.state.write_text(json.dumps(state, indent=2) + '\n')

    config = json.loads((WORKSPACE / 'config/experiment.json').read_text())
    deployment = json.loads((WORKSPACE / 'config/deployments/application.json').read_text())
    w3 = Web3(Web3.HTTPProvider(RPC, request_kwargs={'timeout': 30}))
    app = Web3.to_checksum_address(deployment['address'])
    demo = w3.eth.contract(address=app, abi=json.loads(
        (WORKSPACE / 'out/DemoV1.sol/DemoV1.json').read_text())['abi'])
    account = Account.from_key(dotenv_values(args.owner_env)['PRIVATE_KEY'])
    owner = account.address

    done = state.get(args.phase)
    if done and done.get('transaction_hash'):
        receipt = w3.eth.get_transaction_receipt(done['transaction_hash'])
        print(json.dumps({'phase': args.phase, 'transaction_hash': done['transaction_hash'],
                          'status': receipt.status, 'block': receipt.blockNumber,
                          'member': done.get('member')}, indent=2))
        return
    if w3.eth.chain_id != config['chain_id'] or \
            w3.keccak(w3.eth.get_code(app)).hex().removeprefix('0x') != deployment['runtime_keccak'][2:]:
        fail('wrong chain or application runtime')
    category = demo.functions.categories(CATEGORY).call()
    if demo.functions.paused().call() or not category[5]:
        fail('application paused or Silicon Labs V2 category disabled')
    if w3.eth.get_transaction_count(owner, 'pending') != w3.eth.get_transaction_count(owner, 'latest'):
        fail('owner has a pending transaction')
    print(json.dumps({'phase': args.phase, 'owner': owner, 'adapter': category[0],
                      'identity': state.get('identity_public_key', 'to be created once')}, indent=2))
    if not args.apply:
        return

    board = Board(args.port, 921600, reset=False)
    try:
        if 'identity_public_key' not in state:
            state['identity_public_key'] = call(board, 'identity', {})['public_key']
            save()
        public = bytes.fromhex(state['identity_public_key'][2:])
        scope, points, scope_out = bytes(32), (0, 0, 0, 0), {}
        if args.phase == 'category-bootstrap':
            if state.get('claim', {}).get('status') != 1:
                fail('category bootstrap needs the included Claim member')
            member = state['claim']['member']
            scope_out = call(board, 'bootstrap', {'member': member, 'scope': '0x' + CATEGORY.hex()})
            state['category_scope_public'] = scope_out
            save()
            c, a = (bytes.fromhex(scope_out[k][2:]) for k in ('custody_public', 'application_public'))
            scope = CATEGORY
            points = tuple(int.from_bytes(p[i:i + 32], 'big') for p in (c, a) for i in (1, 33))
        elif args.phase == 'overall-receipt':
            if state.get('join', {}).get('status') != 1:
                fail('overall receipt needs the renewed included Join')
            member = state['join']['member']
            finalized = w3.eth.get_block('finalized')
            if finalized.number < state['join']['block']:
                fail('renewed Join is not finalized')
            custody = demo.functions.sharedKeys(bytes(32)).call(block_identifier=finalized.number)
            application = demo.functions.applicationKeys(bytes(32)).call(block_identifier=finalized.number)
            if not custody[3] or not application[4]:
                fail('overall commitment is not finalized')
            points = custody[0], custody[1], application[0], application[1]
        latest = w3.eth.get_block('latest')
        request = (ACTIONS[args.phase], CATEGORY, owner, owner, w3.keccak(public),
                   demo.functions.nonces(owner).call(block_identifier='latest'),
                   latest.timestamp + 55, scope, 1, points[0], points[1], digest, points[2], points[3])
        context = bytes(demo.functions.contextHash(request).call())
        signed_context = account.sign_message(encode_defunct(primitive=context))
        member_signature = signed_context.signature
        fields = {'request_abi': encode(TYPES, request).hex(),
                  'signer_public': (b'\x04' + account._key_obj.public_key.to_bytes()).hex(),
                  'member_signature': member_signature[:64].hex()}
        if args.phase in ('category-bootstrap', 'overall-receipt'):
            out = call(board, 'scope_action', dict(fields, member=member))
            if bytes.fromhex(out['context'][2:]) != context:
                fail('chip context differs from DemoV1.contextHash')
            group, app_signature = (bytes.fromhex(out[k][2:]) for k in
                                    ('custody_signature', 'application_signature'))
        else:
            out, group, app_signature = call(board, 'admission', fields), b'', b''
        token = out['token']
    finally:
        board.close()
    capture = args.state.with_name(f'{args.state.stem}-{args.phase}-capture.json')
    capture.write_text(json.dumps({'token_hex': token[2:], 'context_hex': context.hex()}) + '\n')
    proof_file = capture.with_suffix('.proof.json')
    subprocess.run([sys.executable, str(WORKSPACE / 'silabs/build_proof.py'), '--capture', str(capture),
                    '--out', str(proof_file)], check=True)
    proof = bytes.fromhex(json.loads(proof_file.read_text())['proof'][2:])
    tx = demo.functions.execute(request, proof, member_signature, group, app_signature).build_transaction(
        {'from': owner, 'nonce': w3.eth.get_transaction_count(owner, 'latest'), 'chainId': 11155111})
    tx['gas'] = tx['gas'] * 6 // 5
    signed = account.sign_transaction(tx)
    state[args.phase] = {
        'request_abi': '0x' + encode(TYPES, request).hex(), 'context': '0x' + context.hex(),
        'member_signature': '0x' + member_signature.hex(), 'token': token,
        'proof': '0x' + proof.hex(), 'expected_arot': ARoT, 'calldata': tx['data'],
        'custody_signature': '0x' + group.hex(), 'application_signature': '0x' + app_signature.hex(),
        'owner': owner, 'transaction_hash': signed.hash.to_0x_hex()}
    save()
    w3.eth.send_raw_transaction(signed.raw_transaction)
    receipt = w3.eth.wait_for_transaction_receipt(signed.hash, timeout=180)
    checked = demo.events.Checked().process_receipt(receipt)
    state[args.phase].update(status=receipt.status, block=receipt.blockNumber,
                             member='0x' + bytes(checked[0].args.member).hex() if checked else None)
    save()
    print(json.dumps({k: state[args.phase][k] for k in ('transaction_hash', 'status', 'block', 'member')},
                     indent=2))


if __name__ == '__main__':
    main()
