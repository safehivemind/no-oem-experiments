#!/usr/bin/env python3
"""Check what the admitted SiMG301 image does with its scope seeds.

1. Source: silabs/rpc-client/fw/scope_custody_v1.c imports the scope seeds
   (0x7120 category, 0x7121 overall) and signers as persistent PSA keys in
   SL_PSA_KEY_LOCATION_WRAPPED, the seeds with PSA_KEY_USAGE_EXPORT, and reads
   the seeds back with psa_export_key.
2. Image (--image): the ARoT, computed as the Secure Engine does (SHA-256 from
   the flash base to ApplicationProperties.signatureLocation, which excludes the
   64-byte signature; ApplicationProperties is vector-table entry 13), equals the
   admitted pin in data/run/silabs-measured-pins-v4.json, and the image holds the
   slot tables {0x7120,0x7130,0x7140} and {0x7121,0x7131,0x7141}. --unsigned takes
   the unsigned build.sh output and writes the two fields commander patches.
3. ELF (--elf): its flash bytes equal the image apart from those two fields, and
   it defines the scope_custody_v1 entry points. Needs arm-none-eabi binutils.
"""
import argparse, hashlib, json, re, struct, subprocess
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SRC = ROOT / 'silabs/rpc-client/fw/scope_custody_v1.c'
PIN = json.loads((ROOT / 'data/run/silabs-measured-pins-v4.json').read_text())['pins']['firmware_measurement'][2:]
PERSISTENT_WRAPPED = 'PSA_KEY_LIFETIME_FROM_PERSISTENCE_AND_LOCATION(PSA_KEY_PERSISTENCE_DEFAULT,SL_PSA_KEY_LOCATION_WRAPPED)'
IDS = {'CATEGORY_SEED': 0x7120, 'OVERALL_SEED': 0x7121, 'CATEGORY_CUSTODY': 0x7130,
       'OVERALL_CUSTODY': 0x7131, 'CATEGORY_APPLICATION': 0x7140, 'OVERALL_APPLICATION': 0x7141}
SLOT_TABLES = ((0x7120, 0x7130, 0x7140), (0x7121, 0x7131, 0x7141))
SYMBOLS = {'scope_custody_v1_bootstrap', 'scope_custody_v1_import', 'scope_custody_v1_export',
           'scope_custody_v1_seal', 'scope_custody_v1_possession', 'scope_custody_v1_graffiti'}


def require(ok, msg):
    if not ok:
        raise ValueError(msg)


def body(src, name):
    m = re.search(r'static int %s\([^)]*\)\s*\{' % name, src)
    require(m, 'function not found: ' + name)
    depth, i = 1, m.end()
    while depth:
        depth += {'{': 1, '}': -1}.get(src[i], 0); i += 1
    return re.sub(r'\s+', '', src[m.end():i])


def check_source(src_path=SRC):
    src = src_path.read_text()
    for fn, usage in (('import_seed', 'PSA_KEY_USAGE_SIGN_MESSAGE|PSA_KEY_USAGE_EXPORT'),
                      ('import_signer', 'PSA_KEY_USAGE_SIGN_HASH')):
        b = body(src, fn)
        require(f'psa_set_key_lifetime(&a,{PERSISTENT_WRAPPED});' in b, fn + ': not persistent+wrapped')
        require(f'psa_set_key_usage_flags(&a,{usage});' in b, fn + ': usage is not ' + usage)
    ids = {k: int(v, 16) for k, v in re.findall(r'(\w+_(?:SEED|CUSTODY|APPLICATION))\s*=\s*(0x[0-9a-fA-F]+)', src)}
    require(ids == IDS, f'key IDs {ids}')
    require('psa_export_key(s.seed' in re.sub(r'\s+', '', src), 'no psa_export_key of the seed')
    return 'seeds 0x7120/0x7121 persistent+wrapped+EXPORT, signers 0x7130/0x7131/0x7140/0x7141 persistent+wrapped, seed read back by psa_export_key'


def s37(path):
    mem = {}
    for line in Path(path).read_text().split():
        if line[1] in '123':
            b = bytes.fromhex(line[2:]); n = {'1': 2, '2': 3, '3': 4}[line[1]]
            a = int.from_bytes(b[1:1 + n], 'big')
            mem.update((a + i, x) for i, x in enumerate(b[1 + n:-1]))
    lo = min(mem)
    return lo, bytes(mem.get(a, 0xFF) for a in range(lo, max(mem) + 1))


def check_image(path, unsigned=False):
    lo, img = s37(path)
    props = struct.unpack_from('<I', img, 13 * 4)[0] - lo
    if unsigned:
        img = bytearray(img); struct.pack_into('<II', img, props + 0x14, 1, lo + len(img)); img = bytes(img) + bytes(64)
    sig_type, sig_loc = struct.unpack_from('<II', img, props + 0x14)
    require(sig_type == 1 and sig_loc - lo == len(img) - 64, 'not a commander-signed ECDSA-P256 image')
    arot = hashlib.sha256(img[:sig_loc - lo]).hexdigest()
    require(arot == PIN, f'ARoT {arot} != admitted {PIN}')
    for t in SLOT_TABLES:
        require(struct.pack('<3I', *t) in img, 'slot table missing: ' + str([hex(x) for x in t]))
    return lo, img, props, arot


def check_elf(elf, lo, img, props):
    raw = subprocess.check_output(['arm-none-eabi-objcopy', '-O', 'binary', elf, '/dev/stdout'])
    patched = bytearray(img[:len(raw)]); patched[props + 0x14:props + 0x1C] = raw[props + 0x14:props + 0x1C]
    require(bytes(patched) == raw, 'ELF flash bytes differ from the image')
    syms = {l.split()[-1] for l in subprocess.check_output(['arm-none-eabi-nm', elf], text=True).splitlines()}
    require(SYMBOLS <= syms, f'missing symbols {SYMBOLS - syms}')


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument('--image', help='signed S37 of the admitted build (any signing key; the signature is outside the ARoT)')
    ap.add_argument('--unsigned', action='store_true', help='--image is the unsigned build.sh output')
    ap.add_argument('--elf', help='rpc_client.out from the same build')
    a = ap.parse_args()
    print('source PASS:', check_source())
    if not a.image:
        print('image MISSING: no --image given; the admitted S37 is listed in data/index.json external_pending_archive')
        return
    lo, img, props, arot = check_image(a.image, a.unsigned)
    print('image PASS: ARoT', arot, '= admitted pin; slot tables 0x7120/0x7130/0x7140 and 0x7121/0x7131/0x7141 present')
    if a.elf:
        check_elf(a.elf, lo, img, props)
        print('elf PASS: flash bytes match the image; defines', ', '.join(sorted(SYMBOLS)))


if __name__ == '__main__':
    main()
