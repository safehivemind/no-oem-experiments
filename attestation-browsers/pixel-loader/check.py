#!/usr/bin/env python3
"""Check the Pixel measured-loader page and its evidence in place.

python3 check.py           page consistency: embedded model, hashes, annotations, source excerpts, and
                           re-decoding of every object into the displayed tree (standard library only).
python3 check.py --crypto  also: run A (2026-07-24 sideloaded loader) resolve transactions (hash from
                           fields, block position, selector, event), its recovered chain to the Google
                           root, rootOfTrust, challenge, key time, transcript signatures, auction #0 vs
                           #2, the unchanged verify_workload.py against the session-log excerpt and
                           synthetic controls; run B (2026-09-20 measured supervisor) chains, vbmeta
                           digest and owner key, node<->img link, capture head and transcript;
                           negative controls.
"""
import argparse
import base64
from datetime import datetime, timezone
import hashlib
import json
from pathlib import Path
import re
import subprocess
import sys

sys.dont_write_bytecode = True
HERE = Path(__file__).resolve().parent
PIXEL6A = HERE.parent / 'pixel6a'
sys.path[:0] = [str(HERE), str(HERE.parent / 'common'), str(PIXEL6A)]
import importlib.util  # noqa: E402
import check_page  # noqa: E402
import decode  # noqa: E402  (../pixel6a/decode.py, the Key Attestation decoder)
import loader_decode  # noqa: E402

_spec = importlib.util.spec_from_file_location('pixel6a_check', PIXEL6A / 'check.py')
pixel6a_check = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(pixel6a_check)

B, E = '../../data/pixel/measured-supervisor/', 'evidence/'
FILES = {'img_chain': B + 'img_chain.pem', 'node_chain': B + 'chain.pem', 'attestation': B + 'attestation.json',
         'head_signed': B + 'head.signed', 'head_sig': B + 'head.sig', 'head_txt': B + 'head.txt',
         'link_signed': B + 'link.signed', 'link_sig': B + 'link.sig', 'transcript': B + 'transcript.json',
         'build_facts': B + 'build-facts.txt', 'vbmeta': E + 'vbmeta-v7.img', 'pkmd': '../pixel6a/evidence/avb_pkmd.bin',
         'workload': E + 'auction.js', 'verify_workload': 'sources/verify_workload.py',
         'avbtool': '../pixel6a/sources/avbtool.py', 'roots': '../../data/pixel/roots.json',
         'a_chain': 'decoded/run-a-chain.pem', 'a_log': E + 'session-log-auction0-verify.json',
         'a_fetch': E + 'onchain/fetch.json', 'a_pruned': E + 'onchain/auction0-block-pruned-sepolia.base.org.json',
         **{f'a_{n}{i}': f'{E}onchain/auction{i}-{f}.json' for i in (0, 2) for n, f in (('tx', 'tx'), ('rc', 'receipt'), ('blk', 'block'))}}
SRC = 'sources/'
RECORDS = ('run_workload.sh', 'console_bridge-cbcb126.py', 'repro-MANIFEST.md', 'SealedBidAuction-cbcb126.sol')
RESOLVED = 'Resolved(uint256,uint256,uint256)'
RUN_DATE = '2026-07-24'

KIOSK = 'fa7ba3c6e6680c9970a7a826cfa54c35d8d6da821f8b07537d5dc86b251c8a5e'
NODE_BOOT = '485bd4400c97422c3b5c9a748e2336298fb2ad1031bb7ebfa626102917a79856'
LINK_DOMAIN, HEAD_DOMAIN = 'edgetee-img-link-v1', 'edgetee-capture-head-v1'
PACKAGE, V7_SIGNER = 'com.edgetee.supervisor', '764720bf6ab570ad122aa3e99e3eb2cbeba641a5252366f2926d3e480d02940c'
VBMETA_DIGEST_CMD = pixel6a_check.VBMETA_DIGEST_CMD


def read(root, key):
    return (root / FILES[key]).read_bytes()


def texts(root):
    return {n: (root / SRC / n).read_text() for n in RECORDS}


def nonce(root):
    return json.loads(re.search(r'\nAUCTION_NONCE = ("07")', texts(root)['console_bridge-cbcb126.py']).group(1))


def rpc(root, key):
    return json.loads(read(root, key))['result']


def resolve_record(root, i):
    return json.loads(loader_decode.resolve_args(bytes.fromhex(rpc(root, f'a_tx{i}')['input'][2:]))[4])


def avbtool_text(root):
    run = lambda *a: subprocess.run([sys.executable, str(root / FILES['avbtool']), *a, '--image', str(root / FILES['vbmeta'])],
                                    capture_output=True, text=True, check=True).stdout
    return run('info_image') + '\f\n' + VBMETA_DIGEST_CMD + '\n' + run('calculate_vbmeta_digest', '--hash_algorithm', 'sha256')


def chain_tree(root, output, key):
    parts = (root / output).read_text().split('\f\n')
    ders = decode.pem_ders(read(root, key).decode())
    ext = decode.leaf_extension(ders[0])
    kd = decode.keydesc_tree(ext, decode.ext_node_path(0))
    if parts[-1] != '\n'.join(decode.diag_text({'p': '', 'o': 'SEQUENCE {', 'e': '}', 'c': kd})) + '\n':
        raise ValueError('KeyDescription decoder output differs from re-decoded extension')
    names = [re.search(r'^        Subject: (.*)$', t, re.M).group(1) for t in parts[:-1]]
    return decode.chain_tree(parts[:-1], names, ext)


def trees(root, model):
    """Re-derive every displayed tree from packaged bytes and packaged decoder output."""
    objs = {o['id']: o for o in model['objects']}
    t = texts(root)
    if read(root, 'a_chain').decode() != resolve_record(root, 0)['chain_pem']:
        raise ValueError('run-a-chain.pem differs from chain_pem in the auction #0 resolve calldata')
    out = {'chain-a': chain_tree(root, objs['chain-a']['decoder']['output'], 'a_chain'),
           'resolve-0': loader_decode.resolve_tree(rpc(root, 'a_tx0'), rpc(root, 'a_rc0')),
           'workload': loader_decode.workload_tree('workloads/auction/auction.js', read(root, 'workload'), nonce(root)),
           'image-a': loader_decode.record_tree(t, loader_decode.IMAGE_A_ROWS, objs['image-a']['tree']['m']),
           'img-chain': chain_tree(root, objs['img-chain']['decoder']['output'], 'img_chain')}
    text = avbtool_text(root)
    if (root / objs['vbmeta-b']['decoder']['output']).read_text() != text:
        raise ValueError('avbtool output differs from the packaged vbmeta decoder output')
    out['vbmeta-b'] = pixel6a_check.vbmeta_tree(text)
    for k, tree in out.items():
        if tree != objs[k]['tree']:
            raise ValueError('Displayed tree differs from re-decoded object: ' + k)
        if k not in ('img-chain', 'chain-a', 'vbmeta-b') and (root / objs[k]['decoder']['output']).read_text() != '\n'.join(decode.diag_text(tree)) + '\n':
            raise ValueError('Decoder output differs from re-decoded object: ' + k)
    return out


def validate(root):
    model, summary = check_page.validate(root)
    trees(root, model)
    return model, summary


def crypto(root):
    from cryptography import x509
    from cryptography.exceptions import InvalidSignature
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import ec, padding, rsa
    sys.path.insert(0, str(root / Path(FILES['avbtool']).parent))
    import avbtool

    spki = lambda pub: pub.public_bytes(serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo)
    canon = pixel6a_check.canon

    def require(ok, msg):
        if not ok:
            raise ValueError(msg)

    def rejects(fn):
        try:
            fn()
        except (ValueError, InvalidSignature, KeyError, IndexError) as exc:
            return f'rejected: {type(exc).__name__} {exc}'.strip()
        raise ValueError('Negative control was accepted')

    def flip(b, i):
        b = bytearray(b)
        b[i] ^= 1
        return bytes(b)

    def chain_check(ders, anchor, when):
        certs = [x509.load_der_x509_certificate(d) for d in ders]
        for child, parent in zip(certs, certs[1:] + certs[-1:]):
            require(child.issuer == parent.subject, 'Issuer/subject link broken')
            pub = parent.public_key()
            if isinstance(pub, rsa.RSAPublicKey):
                pub.verify(child.signature, child.tbs_certificate_bytes, padding.PKCS1v15(), child.signature_hash_algorithm)
            else:
                pub.verify(child.signature, child.tbs_certificate_bytes, ec.ECDSA(child.signature_hash_algorithm))
        require(spki(certs[-1].public_key()) == anchor, 'Chain root key is not the pinned published Google root key')
        for c in certs[:-1]:
            require(c.not_valid_before_utc <= when <= c.not_valid_after_utc, 'Certificate not valid at capture time')
        return certs

    def keydesc(der):
        fields = {n['k']: n for n in decode.keydesc_tree(decode.leaf_extension(der), '')}
        hw = {n['k']: n for n in fields['hardwareEnforced']['c']}
        sw = {n['k']: n for n in fields['softwareEnforced']['c']}
        return fields, hw, {n['k']: n for n in hw['rootOfTrust']['c']}, sw

    octet = lambda node: bytes.fromhex(node['v'][1:-2])

    def vbmeta_check(blob, expected_hash, expected_key_hash):
        h = avbtool.AvbVBMetaHeader(blob[:256])
        struct_bytes = blob[:256 + h.authentication_data_block_size + h.auxiliary_data_block_size]
        require(avbtool.verify_vbmeta_signature(h, struct_bytes), 'vbmeta signature does not verify under its embedded key')
        aux = 256 + h.authentication_data_block_size
        key = struct_bytes[aux + h.public_key_offset:aux + h.public_key_offset + h.public_key_size]
        require(hashlib.sha256(key).digest() == expected_key_hash, 'vbmeta signing key hash differs from verifiedBootKey')
        require(hashlib.sha256(struct_bytes).digest() == expected_hash, 'SHA-256 of the vbmeta struct differs from verifiedBootHash')
        chained = [d for d in avbtool.parse_descriptors(struct_bytes[aux + h.descriptors_offset:][:h.descriptors_size])
                   if isinstance(d, avbtool.AvbChainPartitionDescriptor)]
        require(not chained, 'vbmeta has chained partitions; the digest would need their structs too')
        return len(struct_bytes), key

    # ---- Run B: 2026-09-20 measured-supervisor capture ----
    att = json.loads(read(root, 'attestation'))
    img = att['img']
    entries = json.loads(read(root, 'transcript'))['entries']
    t0, t1 = entries[0]['t'], entries[-1]['t']
    when = datetime.fromtimestamp(t0 / 1000, timezone.utc)
    roots = [x509.load_pem_x509_certificate(p.encode()) for p in json.loads(read(root, 'roots'))]
    google = spki(roots[0].public_key())
    img_ders = decode.pem_ders(read(root, 'img_chain').decode())
    node_ders = decode.pem_ders(read(root, 'node_chain').decode())
    img_certs, node_certs = chain_check(img_ders, google, when), chain_check(node_ders, google, when)
    f, hw, rot, sw = keydesc(img_ders[0])
    nf, _, nrot, nsw = keydesc(node_ders[0])
    boot_hash, boot_key = octet(rot['verifiedBootHash']), octet(rot['verifiedBootKey'])
    require(f['attestationSecurityLevel']['v'] == 'StrongBox' and rot['deviceLocked']['v'] == 'TRUE'
            and rot['verifiedBootState']['v'] == 'SelfSigned', 'img key: not StrongBox/locked/SelfSigned')
    require(octet(f['attestationChallenge']) == img['vbmeta_digest'].encode() == boot_hash.hex().encode(),
            'img key challenge is not the running digest it attests')
    app = sw['attestationApplicationId']['c']
    require(octet(app[0]['c'][0]['c'][0]) == PACKAGE.encode() and octet(app[1]['c'][0]).hex() == V7_SIGNER,
            'img key application is not com.edgetee.supervisor under the v7 one-shot signer')
    created = int(sw['creationDateTime']['v'])
    require(t0 <= created <= t1 + 1000, 'img key was not created during this capture')
    require(V7_SIGNER in read(root, 'build_facts').decode() and boot_hash.hex() in read(root, 'build_facts').decode(),
            'build facts do not name this digest and signer')
    pkmd, vbmeta = read(root, 'pkmd'), read(root, 'vbmeta')
    require(hashlib.sha256(pkmd).digest() == boot_key == octet(nrot['verifiedBootKey']), 'owner key differs between pkmd, img and node keys')
    n_struct, embedded = vbmeta_check(vbmeta, boot_hash, boot_key)
    require(embedded == pkmd, 'vbmeta embedded key differs from the extracted pkmd')

    node_pub, img_pub = base64.b64decode(img['node_pubkey']), base64.b64decode(img['img_pubkey'])
    link = canon(LINK_DOMAIN, node_pub, img_pub, img['vbmeta_digest'])
    link_sig = read(root, 'link_sig')

    def link_check(msg, sig, pub, npub, ipub):
        require(npub == spki(node_certs[0].public_key()) and ipub == spki(img_certs[0].public_key()), 'link keys are not the two chains\' leaves')
        require(msg == read(root, 'link_signed'), 'link.signed differs from the recomputed link message')
        pub.verify(sig, msg, ec.ECDSA(hashes.SHA256()))

    require(img['link_domain'] == LINK_DOMAIN and base64.b64decode(img['link_sig']) == link_sig, 'link records disagree')
    link_check(link, link_sig, node_certs[0].public_key(), node_pub, img_pub)
    head_hex, counts = pixel6a_check.transcript_links(entries)
    message = canon(HEAD_DOMAIN, att['session'], att['challenge'], bytes.fromhex(head_hex))
    require(att['domain'] == HEAD_DOMAIN and att['session'] == entries[0]['session'] and att['head'] == head_hex
            and read(root, 'head_txt').decode().strip() == head_hex and base64.b64decode(att['sig']) == read(root, 'head_sig')
            and message == read(root, 'head_signed'), 'capture head records disagree')
    head_check = lambda msg, sig, pub: pub.verify(sig, msg, ec.ECDSA(hashes.SHA256()))
    head_check(message, read(root, 'head_sig'), node_certs[0].public_key())
    node_boot = octet(nrot['verifiedBootHash']).hex()
    require(node_boot == NODE_BOOT != boot_hash.hex(), 'node key boot digest is not the older 485bd440… image')

    # ---- Run A: 2026-07-23/24 sideloaded loader; auction #0 and #2 objects recovered from resolve calldata ----
    from Crypto.Hash import keccak
    from cryptography.x509.oid import NameOID
    import datetime as dt
    import tempfile

    t = texts(root)
    js = read(root, 'workload')
    w = hashlib.sha256(js).digest()
    n = bytes.fromhex(nonce(root))
    require(KIOSK in t['repro-MANIFEST.md'], 'records do not name the kiosk digest')
    require(len({KIOSK, boot_hash.hex(), NODE_BOOT}) == 3, 'run A and run B boot digests coincide')
    require('com.edgetee.loader' not in t['repro-MANIFEST.md'], 'kiosk manifest lists the loader')
    auction = re.search(r'\nAUCTION = "(0x[0-9a-fA-F]{40})"', t['console_bridge-cbcb126.py']).group(1).lower()
    sol = t['SealedBidAuction-cbcb126.sol']
    require('function resolve(uint256 id, uint256 winner, uint256 price, bytes calldata record)' in sol
            and 'event Resolved(uint256 indexed id, uint256 winner, uint256 price);' in sol, 'contract source does not declare this ABI')
    k256 = lambda b: keccak.new(digest_bits=256, data=b).digest()
    word = lambda v: '0x' + v.to_bytes(32, 'big').hex()

    def rlp(x):
        body = b''.join(rlp(i) for i in x) if isinstance(x, list) else x
        if not isinstance(x, list) and len(x) == 1 and x[0] < 0x80:
            return x
        base = 0xc0 if isinstance(x, list) else 0x80
        ln = len(body).to_bytes(8, 'big').lstrip(b'\0')
        return (bytes([base + len(body)]) if len(body) < 56 else bytes([base + 55 + len(ln)]) + ln) + body

    def tx_hash(tx):
        """EIP-1559: keccak256(0x02 || rlp([chainId, nonce, tip, maxFee, gas, to, value, data, accessList, yParity, r, s]))."""
        q = lambda k: int(tx[k], 16).to_bytes(32, 'big').lstrip(b'\0')
        require(tx['type'] == '0x2' and tx['accessList'] == [], 'not a type-2 transaction with an empty access list')
        return k256(b'\x02' + rlp([q('chainId'), q('nonce'), q('maxPriorityFeePerGas'), q('maxFeePerGas'), q('gas'), bytes.fromhex(tx['to'][2:]),
                                   q('value'), bytes.fromhex(tx['input'][2:]), [], q('yParity'), q('r'), q('s')]))

    def inclusion(tx, rc, blk, aid, fn=loader_decode.RESOLVE, event=RESOLVED):
        require(tx_hash(tx).hex() == tx['hash'][2:], 'transaction fields do not hash to the transaction hash')
        require(rc['transactionHash'] == tx['hash'] and rc['blockHash'] == tx['blockHash'] == blk['hash']
                and rc['blockNumber'] == tx['blockNumber'] == blk['number'] and blk['transactions'][int(tx['transactionIndex'], 16)] == tx['hash'],
                'transaction is not at the stated position of the stated block')
        require(rc['status'] == '0x1' and tx['to'] == rc['to'] == auction and tx['chainId'] == '0x14a34', 'not a successful Base Sepolia call to the auction contract')
        sel, aid_, winner, price, record = loader_decode.resolve_args(bytes.fromhex(tx['input'][2:]))
        require(sel == k256(fn.encode())[:4] and aid_ == aid, 'selector or auction id differs')
        log = rc['logs'][0]
        require(len(rc['logs']) == 1 and log['address'] == auction and log['topics'] == ['0x' + k256(event.encode()).hex(), word(aid)]
                and log['data'] == word(winner) + word(price)[2:], 'Resolved event does not match the call')
        return json.loads(record), int(blk['timestamp'], 16), winner, price

    fetched = json.loads(read(root, 'a_fetch'))
    require({f['file']: f['sha256'] for f in fetched} == {Path(FILES[k]).name: hashlib.sha256(read(root, k)).hexdigest()
                                                           for k in FILES if k.startswith(('a_tx', 'a_rc', 'a_blk', 'a_pruned'))},
            'fetch log does not match the packaged RPC responses')
    onchain = {i: (rpc(root, f'a_tx{i}'), rpc(root, f'a_rc{i}'), rpc(root, f'a_blk{i}')) for i in (0, 2)}
    (rec0, ts0, win0, price0), (rec2, ts2, _, _) = inclusion(*onchain[0], 0), inclusion(*onchain[2], 2)
    a_ders = decode.pem_ders(rec0['chain_pem'])
    a_when = datetime.fromtimestamp(ts0, timezone.utc)
    a_certs = chain_check(a_ders, google, a_when)

    def a_key(der, expected_boot, challenge, before_s):
        af, _, arot, asw = keydesc(der)
        require(af['attestationSecurityLevel']['v'] == 'StrongBox' and arot['deviceLocked']['v'] == 'TRUE'
                and arot['verifiedBootState']['v'] == 'SelfSigned', 'Run A key: not StrongBox/locked/SelfSigned')
        require(octet(arot['verifiedBootHash']).hex() == expected_boot, 'verifiedBootHash is not the expected image digest')
        require(octet(af['attestationChallenge']) == challenge, 'challenge is not SHA-256(auction.js) || nonce')
        created = int(asw['creationDateTime']['v'])
        require(datetime.fromtimestamp(created / 1000, timezone.utc).date().isoformat() == RUN_DATE and created < before_s * 1000,
                'key was not created on the run date before the resolve block')
        require(octet(asw['attestationApplicationId']['c'][0]['c'][0]['c'][0]) == b'com.edgetee.loader', 'application is not com.edgetee.loader')
        return created, octet(arot['verifiedBootKey']), octet(asw['attestationApplicationId']['c'][1]['c'][0]).hex()

    a_created, a_boot_key, a_signer = a_key(a_ders[0], KIOSK, w + n, ts0)
    require(rec0['workloadId'] == rec2['workloadId'] == w.hex() and rec0['nonce'] == rec2['nonce'] == nonce(root), 'record workloadId/nonce differ')
    transcript = lambda rec, sig, pub: pub.verify(bytes.fromhex(sig), w + rec['input'].encode() + rec['output'].encode(), ec.ECDSA(hashes.SHA256()))
    transcript(rec0, rec0['transcriptSig'], a_certs[0].public_key())
    transcript(rec2, rec2['transcriptSig'], a_certs[0].public_key())
    require(set(rec0) == set(rec2) and rec0['chain_pem'] == rec2['chain_pem'], 'auction #0 and #2 records differ in shape or chain')
    same = sorted(k for k in rec0 if rec0[k] == rec2[k])
    differ = sorted(k for k in rec0 if rec0[k] != rec2[k])

    def vw_onchain(rec, js_bytes=js):
        """The unchanged verify_workload.py, invoked as console_bridge.auction_verify (cbcb126) invoked it."""
        with tempfile.TemporaryDirectory() as d:
            d = Path(d)
            (d / 'chain.pem').write_text(rec['chain_pem'])
            (d / 'w.js').write_bytes(js_bytes)
            (d / 'rec.json').write_text(json.dumps({k: v for k, v in rec.items() if k != 'chain_pem'}))
            return subprocess.run([sys.executable, str(root / FILES['verify_workload']), str(d / 'chain.pem'), str(d / 'w.js'),
                                   '--nonce', rec['nonce'], '--record', str(d / 'rec.json')], capture_output=True, text=True)

    vw0, vw2 = vw_onchain(rec0), vw_onchain(rec2)
    require(vw0.returncode == vw2.returncode == 0, 'verify_workload.py rejected an on-chain record')
    excerpt = json.loads(read(root, 'a_log'))
    log_out = excerpt['result']['output']

    require(hashlib.sha256(log_out.encode()).hexdigest() == excerpt['result']['sha256'], 'excerpt differs from the hash recorded at extraction')

    def log_check(text, report):
        require(text.split('--- transcript report ---\n')[1] == report.rstrip('\n'), 'session-log report differs from the re-run on calldata')
        require(f'winner = {win0}\nprice = {price0}\n' in text and '"id":0' in excerpt['request']['command'], 'session log is not auction #0')

    log_check(log_out, vw0.stdout + vw0.stderr)
    log_after = datetime.fromisoformat(excerpt['request']['timestamp'].replace('Z', '+00:00')).timestamp() - ts0
    require(0 < log_after < 60, 'verify request is not shortly after the auction #0 resolve block')
    root_expired = a_certs[-1].not_valid_after_utc < a_when

    def der_tlv(tag, body):
        n_ = len(body)
        ln = bytes([n_]) if n_ < 128 else bytes([0x80 | ((n_.bit_length() + 7) // 8)]) + n_.to_bytes((n_.bit_length() + 7) // 8, 'big')
        return tag + ln + body

    def fake_keydesc(challenge, locked, vbhash):
        rot_ = der_tlv(b'\x30', der_tlv(b'\x04', bytes(32)) + der_tlv(b'\x01', b'\xff' if locked else b'\x00')
                       + der_tlv(b'\x0a', b'\x01') + der_tlv(b'\x04', vbhash))
        hw_ = der_tlv(b'\x30', der_tlv(b'\xbf\x85\x40', rot_))
        return der_tlv(b'\x30', der_tlv(b'\x02', b'\x01\x2c') + der_tlv(b'\x0a', b'\x02') + der_tlv(b'\x02', b'\x01\x2c')
                       + der_tlv(b'\x0a', b'\x02') + der_tlv(b'\x04', challenge) + der_tlv(b'\x04', b'')
                       + der_tlv(b'\x30', b'') + hw_)

    def synthetic(challenge, locked=True, vbhash=bytes.fromhex(KIOSK)):
        """Two self-made certificates, no Google key anywhere. Ephemeral; nothing is packaged."""
        rk, lk = ec.generate_private_key(ec.SECP256R1()), ec.generate_private_key(ec.SECP256R1())
        name = lambda cn: x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, cn)])
        start = dt.datetime(2026, 1, 1, tzinfo=timezone.utc)
        base = lambda subj, iss, pub: (x509.CertificateBuilder().subject_name(name(subj)).issuer_name(name(iss)).public_key(pub)
                                       .serial_number(1).not_valid_before(start).not_valid_after(start + dt.timedelta(days=3650)))
        rc = base('synthetic root', 'synthetic root', rk.public_key()).sign(rk, hashes.SHA256())
        lc = base('synthetic leaf', 'synthetic root', lk.public_key()).add_extension(
            x509.UnrecognizedExtension(x509.ObjectIdentifier(decode.EXT_OID), fake_keydesc(challenge, locked, vbhash)), False).sign(rk, hashes.SHA256())
        return lk, [lc, rc]

    inp, out_ = '{"phase":"announce"}', '{"phase":"announce","rules":"synthetic"}\n'

    def run_verify_workload(certs, key, js_bytes, extra, record_out=out_):
        with tempfile.TemporaryDirectory() as d:
            d = Path(d)
            (d / 'chain.pem').write_bytes(b''.join(c.public_bytes(serialization.Encoding.PEM) for c in certs))
            (d / 'workload.js').write_bytes(js_bytes)
            sig = key.sign(w + inp.encode() + out_.encode(), ec.ECDSA(hashes.SHA256()))
            (d / 'record.json').write_text(json.dumps({'input': inp, 'output': record_out, 'transcriptSig': sig.hex()}))
            return subprocess.run([sys.executable, str(root / FILES['verify_workload']), str(d / 'chain.pem'), str(d / 'workload.js'),
                                   '--nonce', n.hex(), '--record', str(d / 'record.json'), *extra], capture_output=True, text=True)

    def vw_rejects_rec(rec):
        proc = vw_onchain(rec)
        require(proc.returncode != 0, 'verify_workload.py accepted an altered on-chain record')
        return 'rejected: ' + proc.stderr.strip().splitlines()[0]

    def vw_rejects(*a, **k):
        proc = run_verify_workload(*a, **k)
        require(proc.returncode != 0, 'verify_workload.py accepted an altered input')
        return 'rejected: ' + proc.stderr.strip().splitlines()[0]

    key, fake = synthetic(w + n)
    accepted = run_verify_workload(fake, key, js, ['--loader-hash', KIOSK])
    require(accepted.returncode == 0 and 'OK: workload' in accepted.stdout, 'synthetic control did not behave as expected')
    fake_ders = [c.public_bytes(serialization.Encoding.DER) for c in fake]
    unlocked_key, unlocked = synthetic(w + n, locked=False)

    img_hash_at = img_ders[0].index(boot_hash) + 5
    aux_at = 256 + avbtool.AvbVBMetaHeader(vbmeta[:256]).authentication_data_block_size + avbtool.AvbVBMetaHeader(vbmeta[:256]).descriptors_offset + 40
    negative = {
        'runB_img_leaf_verifiedBootHash_byte_flipped': rejects(lambda: chain_check([flip(img_ders[0], img_hash_at)] + img_ders[1:], google, when)),
        'runB_other_published_google_root_as_anchor': rejects(lambda: chain_check(img_ders, spki(roots[1].public_key()), when)),
        'runB_expected_digest_is_runA_kiosk_image': rejects(lambda: vbmeta_check(vbmeta, bytes.fromhex(KIOSK), boot_key)),
        'runB_expected_digest_is_node_key_image': rejects(lambda: vbmeta_check(vbmeta, bytes.fromhex(NODE_BOOT), boot_key)),
        'runB_vbmeta_descriptor_byte_flipped': rejects(lambda: vbmeta_check(flip(vbmeta, aux_at), boot_hash, boot_key)),
        'runB_link_signature_byte_flipped': rejects(lambda: link_check(link, flip(link_sig, len(link_sig) - 2), node_certs[0].public_key(), node_pub, img_pub)),
        'runB_link_checked_with_img_key': rejects(lambda: link_check(link, link_sig, img_certs[0].public_key(), node_pub, img_pub)),
        'runB_link_img_key_swapped_for_node_key': rejects(lambda: link_check(canon(LINK_DOMAIN, node_pub, node_pub, img['vbmeta_digest']),
                                                                             link_sig, node_certs[0].public_key(), node_pub, node_pub)),
        'runB_head_signature_byte_flipped': rejects(lambda: head_check(message, flip(read(root, 'head_sig'), 8), node_certs[0].public_key())),
        'runB_transcript_action_field_altered': rejects(lambda: pixel6a_check.transcript_links([entries[0], dict(entries[1], by='someone-else')] + entries[2:])),
        'runA_resolve0_calldata_record_byte_flipped': rejects(lambda: inclusion(dict(onchain[0][0], input=onchain[0][0]['input'][:3000] + format(int(onchain[0][0]['input'][3000], 16) ^ 1, 'x') + onchain[0][0]['input'][3001:]), *onchain[0][1:], 0)),
        'runA_resolve0_tx_claimed_in_auction2_block': rejects(lambda: inclusion(*onchain[0][:2], onchain[2][2], 0)),
        'runA_resolve0_selector_of_later_contract_revision': rejects(lambda: inclusion(*onchain[0], 0, fn='resolve(uint256,uint256,uint256,bytes,bytes,bytes32,bytes32)')),
        'runA_resolve0_event_of_later_contract_revision': rejects(lambda: inclusion(*onchain[0], 0, event='Resolved(uint256,uint256,uint256,bytes)')),
        'runA_resolve2_checked_as_auction0': rejects(lambda: inclusion(*onchain[2], 0)),
        'runA_chain_leaf_challenge_byte_flipped': rejects(lambda: chain_check([flip(a_ders[0], a_ders[0].index(w + n) + 3)] + a_ders[1:], google, a_when)),
        'runA_chain_other_published_google_root_as_anchor': rejects(lambda: chain_check(a_ders, spki(roots[1].public_key()), a_when)),
        'runA_expected_boot_digest_is_runB_image': rejects(lambda: a_key(a_ders[0], boot_hash.hex(), w + n, ts0)),
        'runA_expected_challenge_nonce_00': rejects(lambda: a_key(a_ders[0], KIOSK, w + b'\x00', ts0)),
        'runA_expected_challenge_from_altered_auction_js': rejects(lambda: a_key(a_ders[0], KIOSK, hashlib.sha256(flip(js, 10)).digest() + n, ts0)),
        'runA_key_time_predicate_on_runB_img_key': rejects(lambda: a_key(img_ders[0], boot_hash.hex(), octet(f['attestationChallenge']), ts0)),
        'runA_auction2_signature_over_auction0_transcript': rejects(lambda: transcript(rec0, rec2['transcriptSig'], a_certs[0].public_key())),
        'runA_transcript_checked_with_runB_img_key': rejects(lambda: transcript(rec0, rec0['transcriptSig'], img_certs[0].public_key())),
        'runA_onchain_record_output_altered_verify_workload': vw_rejects_rec(dict(rec0, output=rec0['output'].replace('"price":35', '"price":42'))),
        'runA_session_log_boot_digest_altered': rejects(lambda: log_check(log_out.replace('fa7ba3c6e668', 'fa7ba3c6e669', 1), vw0.stdout)),
        'runA_session_log_against_auction2_rerun': rejects(lambda: log_check(log_out, vw2.stdout)),
        'runA_synthetic_chain_under_google_root_pin': rejects(lambda: chain_check(fake_ders, google, dt.datetime(2026, 7, 24, tzinfo=timezone.utc))),
        'runA_verify_workload_workload_byte_flipped': vw_rejects(fake, key, flip(js, 10), []),
        'runA_verify_workload_other_workload_file': vw_rejects(fake, key, js + b'\n', []),
        'runA_verify_workload_expects_other_boot_digest': vw_rejects(fake, key, js, ['--loader-hash', boot_hash.hex()]),
        'runA_verify_workload_record_output_altered': vw_rejects(fake, key, js, [], record_out='{"phase":"announce","rules":"other"}\n'),
        'runA_verify_workload_device_unlocked': vw_rejects(unlocked, unlocked_key, js, []),
    }
    shape = pixel6a_check.classify(img_certs)
    return {
        'runB_img_chain': (f'pass: {len(img_certs)} certificates to the published Google root (roots.json[0] SPKI); valid at '
                           f'{when:%Y-%m-%dT%H:%MZ}; StrongBox, deviceLocked TRUE, SelfSigned; {shape}'),
        'runB_node_chain': f'pass: {len(node_certs)} certificates to the same root; node key rootOfTrust names {node_boot[:8]}…, not the running image',
        'runB_img_key_binding': (f'pass: challenge = ASCII of the running digest = verifiedBootHash {boot_hash.hex()}; application '
                                 f'{PACKAGE} under signer {V7_SIGNER[:8]}… (= build-facts one-shot signer)'),
        'runB_img_key_created_in_capture': f'pass: creationDateTime {created} in [{t0}, {t1}] + 1 s',
        'runB_vbmeta': (f'pass: vbmeta-v7.img struct ({n_struct} bytes) signed by the owner key; SHA-256 = verifiedBootHash; '
                        'SHA-256(avb_pkmd.bin) = verifiedBootKey of both img and node keys; no chained partitions'),
        'runB_link': 'pass: link.signed = canon(edgetee-img-link-v1, node SPKI, img SPKI, digest); node leaf key signs it',
        'runB_capture_head': 'pass: head.signed = canon(domain, session, challenge, head); node leaf key signs it',
        'runB_transcript': dict(counts, final_head=head_hex),
        'runA_resolve_transactions': {
            f'auction{i}': (f"pass: {tx['hash'][:10]}… = keccak256 of its type-2 fields incl. calldata; block {int(blk['number'], 16)} "
                            f"({datetime.fromtimestamp(int(blk['timestamp'], 16), timezone.utc):%Y-%m-%dT%H:%M:%SZ}) lists it at index "
                            f"{int(tx['transactionIndex'], 16)}; receipt status 1; selector = keccak256('{loader_decode.RESOLVE}')[:4]; "
                            f"one {RESOLVED} log with id {i}")
            for i, (tx, _, blk) in onchain.items()},
        'runA_rpc': (f"transactions and receipts from {fetched[0]['rpc']}, blocks from {fetched[-1]['rpc']} ({fetched[0]['rpc']} "
                     f"refused them as pruned); fetched {fetched[0]['fetched_at']}; hashes match fetch.json"),
        'runA_chain': (f"pass: {len(a_certs)} certificates from auction #0 calldata to the published Google root (roots.json[0] SPKI); "
                       f"intermediates valid at the resolve block; StrongBox, deviceLocked TRUE, SelfSigned; the chain's self-signed root "
                       f"certificate {'expired ' + a_certs[-1].not_valid_after_utc.date().isoformat() + ', before the run (key pinned, not certificate)' if root_expired else 'valid'}"),
        'runA_rootOfTrust': (f'pass: verifiedBootHash = {KIOSK} (kiosk image, records); verifiedBootKey = SHA-256(avb_pkmd.bin), '
                             f"the same owner key as Run B: {a_boot_key == hashlib.sha256(pkmd).digest()}"),
        'runA_challenge': f'pass: attestationChallenge = SHA-256(auction.js) || {nonce(root)} = {(w + n).hex()}; record workloadId and nonce agree',
        'runA_key_time': (f'pass: creationDateTime {a_created} = {datetime.fromtimestamp(a_created / 1000, timezone.utc):%Y-%m-%dT%H:%M:%S.%fZ}'[:-4] + 'Z, '
                          f'{ts0 - a_created / 1000:.0f} s before the auction #0 resolve block and {ts2 - a_created / 1000:.0f} s before auction #2\'s'),
        'runA_application': f'observed: com.edgetee.loader, signing-certificate digest {a_signer}; no reference for it here',
        'runA_transcripts': 'pass: both transcriptSig values verify under the chain leaf key over SHA-256(auction.js) || input || output',
        'runA_auction0_vs_auction2': {'same': same, 'different': differ,
                                      'note': 'one key (identical chain_pem, one creationDateTime) served both auctions; inputs (bid ciphertexts) and signatures differ; outputs are the same text'},
        'runA_verify_workload_on_calldata': 'pass: unchanged verify_workload.py exits 0 on both records (invoked as console_bridge cbcb126 did, without --loader-hash)',
        'runA_session_log_coherence': (f"pass: the excerpt's transcript report equals the re-run on auction #0 calldata, line for line; its winner/price "
                                       f"match the call; the verify request is {log_after:.0f} s after the resolve block"),
        'runA_shared_with_runB': (f'observed: the StrongBox intermediate (serial 06842f84…) is byte-identical in Run A and both Run B chains: '
                                  f'{a_ders[1] == img_ders[1] == node_ders[1]}; the verifiedBootKey is the same owner key'),
        'runA_records': 'pass: kiosk digest fa7ba3c6… named by the kiosk manifest and the run caveat; manifest lists no com.edgetee.loader; boot digests of run A, run B and the node key all differ',
        'runA_workload_hash': f'pass: SHA-256(auction.js) = {w.hex()} = the challenge prefix and record workloadId (file choice is the auction operator\'s)',
        'runA_verify_workload_accepts_unrooted_chain': ('accepted (exit 0, prints "OK: workload … ran under loader fa7ba3c6…"): '
                                                        'a two-certificate synthetic chain with no Google key; verify_workload.py '
                                                        'checks len(chain) >= 2, not the issuer signatures or root its docstring lists'),
        'negative_controls': negative,
        'not_checked': ['block inclusion beyond the RPC responses: no block-header hash, transactions-trie proof or consensus/L1 check; '
                        'the block list comes from one public operator, the transaction and receipt from another',
                        'the transaction sender signature (secp256k1 recovery of from) and the deployed contract bytecode (no eth_getCode call)',
                        'the bid ciphertexts in the record input against the on-chain bid transactions (the bridge did this; not fetched here)',
                        'the loader APK behind signing-certificate digest ' + a_signer[:8] + '… (not retained); whether it matched LoaderActivity.java at ff0613a',
                        'freshness: the challenge nonce is the constant 07 and one key served both auctions',
                        'run B partition images named by vbmeta-v7 (system etc.; not extracted), so the supervisor APK inside a51e0cd9… is not opened here',
                        'Google revocation status list (not fetched)', 'on-chain allowlist state',
                        'rebuild of either OS image or APK from source'],
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument('--crypto', action='store_true')
    args = parser.parse_args()
    _, summary = validate(HERE)
    if args.crypto:
        summary['crypto'] = crypto(HERE)
    print(json.dumps(summary, indent=2))


if __name__ == '__main__':
    main()
