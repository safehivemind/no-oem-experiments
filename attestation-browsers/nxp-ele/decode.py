"""Repository decoders for the NXP ELE browser (not NXP tools).

report_tree: 272-byte ELE DEVICE ATTESTATION response data -> node tree. Layout is
  struct sab_cmd_dev_attest_rsp_w_data_v2 without its MU header and rsp_code
  (imx-secure-enclave sab_dev_attest.h, sab_dev_getinfo.h): struct dev_info (92) +
  struct dev_addn_info (68) + nounce[16] + signature[96]. uint16 fields are little-endian.
pkey_tree: `openssl pkey -pubin -text -noout` output -> node tree.
diag_text, json_tree: shared helpers from tree.py.
A node is {p: path, k: key, v: scalar | c: children, o/e: open/close, m: comment, n: bytes}.
"""
from tree import diag_text, json_tree  # noqa: F401

# (struct member, name, offset, size); size 1/2 are integers, larger sizes are byte arrays.
FIELDS = [('d_info', 'cmd', 0, 1), ('d_info', 'ver', 1, 1), ('d_info', 'length', 2, 2), ('d_info', 'soc_id', 4, 2),
          ('d_info', 'soc_rev', 6, 2), ('d_info', 'lmda_val', 8, 2), ('d_info', 'ssm_state', 10, 1), ('d_info', 'reserved', 11, 1),
          ('d_info', 'uid', 12, 16), ('d_info', 'sha_rom_patch', 28, 32), ('d_info', 'sha_fw', 60, 32),
          ('d_addn_info', 'oem_srkh', 92, 64), ('d_addn_info', 'trng_state', 156, 1), ('d_addn_info', 'csal_state', 157, 1),
          ('d_addn_info', 'imem_state', 158, 1), ('d_addn_info', 'reserved2', 159, 1),
          (None, 'nounce', 160, 16), (None, 'signature', 176, 96)]
STRUCTS = {'d_info': 'struct dev_info, bytes [0, 92)', 'd_addn_info': 'struct dev_addn_info, bytes [92, 160)'}
COMMENTS = {'nounce': 'DEV_ATTEST_NOUNCE_SIZE_V2', 'signature': 'DEV_ATTEST_SIGN_SIZE'}
LMDA = {0x10: 'HSM_LMDA_OEM_OPEN', 0x40: 'HSM_LMDA_OEM_CLOSED', 0x200: 'HSM_LMDA_OEM_LOCKED'}
SIGNED = 176


def fields(raw):
    if len(raw) != 272:
        raise ValueError(f'Expected a 272-byte v2 DEVICE ATTESTATION response, got {len(raw)} bytes')
    out = {}
    for _, name, off, size in FIELDS:
        b = raw[off:off + size]
        out[name] = int.from_bytes(b, 'little') if size <= 2 else b
    if out['ver'] != 2 or out['length'] != len(raw):
        raise ValueError(f"Unexpected ver/length {out['ver']}/{out['length']}")
    return out


def leaf(name, value, size):
    node = {'p': name, 'k': name.rsplit('/', 1)[1]}
    if size <= 2:
        node['v'] = f'0x{value:0{2 * size}x}'
    else:
        node.update(v=value.hex(), n=size)
    return node


def report_tree(raw):
    f = fields(raw)
    kids, groups = [], {}
    for struct, name, _, size in FIELDS:
        node = leaf(f"/{struct}/{name}" if struct else f'/{name}', f[name], size)
        if name in COMMENTS:
            node['m'] = COMMENTS[name]
        if name == 'lmda_val' and f[name] in LMDA:
            node['m'] = LMDA[f[name]]
        if struct:
            if struct not in groups:
                groups[struct] = {'p': f'/{struct}', 'k': struct, 'o': '{', 'e': '}', 'm': STRUCTS[struct], 'c': []}
                kids.append(groups[struct])
            groups[struct]['c'].append(node)
        else:
            kids.append(node)
    return {'p': '', 'o': '{', 'e': '}', 'm': 'sab_cmd_dev_attest_rsp_w_data_v2 after rsp, 272 bytes', 'c': kids}


def pkey_tree(text, path):
    """Keep openssl's labels; join the indented hex lines under `pub:` into one value."""
    kids, pub = [], None
    for line in text.splitlines():
        if line.startswith('    ') and pub is not None:
            pub['v'] += line.strip()
            continue
        label, _, value = line.partition(':')
        node = {'p': f'{path}/{label}', 'k': label, 'v': value.strip()}
        if label == 'pub':
            pub = node
        kids.append(node)
    if pub is None or len(bytes.fromhex(pub['v'].replace(':', ''))) != 97:
        raise ValueError('Expected an uncompressed P-384 public point')
    pub['n'] = 97
    return kids
