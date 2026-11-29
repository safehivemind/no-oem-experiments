"""Repository decoder: the PCK certificates carried by the archived TDX v4 quote (no trust decision).

The quote itself is decoded by dcap-qvl-cli 0.6.3 (evidence/dcap-qvl-decode.json); this module only
extracts and describes the nested type-5 PEM chain, naming Intel SGX extension fields.
"""

import re
import struct

from cryptography import x509
from cryptography.hazmat.primitives.asymmetric import ec, rsa


SGX_OID = '1.2.840.113741.1.13.1'
SGX_NAMES = {
    SGX_OID + '.1': 'PPID', SGX_OID + '.2': 'TCB',
    SGX_OID + '.2.17': 'PCE SVN', SGX_OID + '.2.18': 'CPU SVN',
    SGX_OID + '.3': 'PCE ID', SGX_OID + '.4': 'FMSPC',
    SGX_OID + '.5': 'SGX type', SGX_OID + '.6': 'Platform instance ID',
    SGX_OID + '.7': 'Configuration', SGX_OID + '.7.1': 'Dynamic platform',
    SGX_OID + '.7.2': 'Cached keys', SGX_OID + '.7.3': 'SMT enabled',
}
SGX_NAMES.update({SGX_OID + '.2.' + str(i): f'SGX TCB component {i:02d} SVN' for i in range(1, 17)})
PEM = re.compile(rb'-----BEGIN CERTIFICATE-----\r?\n(?:[A-Za-z0-9+/=]+\r?\n)+-----END CERTIFICATE-----\r?\n?')


def _u16(raw, start, end):
    if start + 2 > end:
        raise ValueError('Truncated quote certification length')
    return struct.unpack_from('<H', raw, start)[0]


def _u32(raw, start, end):
    if start + 4 > end:
        raise ValueError('Truncated quote certification length')
    return struct.unpack_from('<I', raw, start)[0]


def _certificate_payload(raw):
    if len(raw) < 834 or struct.unpack_from('<HHI', raw) != (4, 2, 0x81):
        raise ValueError('Expected archived TDX v4 ECDSA quote')
    quote_end = 636 + _u32(raw, 632, len(raw))
    if quote_end > len(raw) or quote_end < 764 or raw[quote_end:] != bytes(70):
        raise ValueError('Invalid archived quote length or suffix')
    outer = 764
    if _u16(raw, outer, quote_end) != 6:
        raise ValueError('Expected QE report certification data (type 6)')
    outer_length = _u32(raw, outer + 2, quote_end)
    if outer + 6 + outer_length != quote_end:
        raise ValueError('QE report certification length mismatch')
    # Quote certification type 6: QE report body (384), QE report signature
    # (64), authentication data length and bytes, then nested cert data.
    p = outer + 6 + 384 + 64
    auth_length = _u16(raw, p, quote_end)
    p += 2 + auth_length
    if p + 6 > quote_end or _u16(raw, p, quote_end) != 5:
        raise ValueError('Expected nested PCK PEM chain (type 5)')
    chain_length = _u32(raw, p + 2, quote_end)
    if chain_length == 0 or p + 6 + chain_length != quote_end:
        raise ValueError('PCK chain length mismatch')
    return raw[p + 6:quote_end]


def _oid(data):
    if not data:
        raise ValueError('Empty DER OID')
    arcs = []
    n = 0
    for byte in data:
        n = (n << 7) | (byte & 127)
        if not byte & 128:
            arcs.append(n); n = 0
    if byte & 128 or not arcs:
        raise ValueError('Incomplete DER OID')
    first = arcs.pop(0)
    return '.'.join(map(str, [min(first // 40, 2), first - min(first // 40, 2) * 40, *arcs]))


def _der_node(data, pos=0, limit=None):
    """Small, strict DER reader for the Intel SGX extension's primitive types."""
    if limit is None:
        limit = len(data)
    if pos + 2 > limit:
        raise ValueError('Truncated SGX extension DER')
    tag = data[pos]; length = data[pos + 1]; p = pos + 2
    if length & 128:
        count = length & 127
        if count == 0 or count > 4 or p + count > limit or data[p] == 0:
            raise ValueError('Invalid SGX extension DER length')
        length = int.from_bytes(data[p:p + count], 'big'); p += count
        if length < 128:
            raise ValueError('Nonminimal SGX extension DER length')
    end = p + length
    if end > limit:
        raise ValueError('Truncated SGX extension DER value')
    payload = data[p:end]
    if tag == 0x30:
        children = []
        cursor = p
        while cursor < end:
            child, cursor = _der_node(data, cursor, end)
            children.append(child)
        value = children
    elif tag == 0x06:
        value = _oid(payload)
    elif tag == 0x04:
        value = payload.hex()
    elif tag in (0x02, 0x0a):
        value = str(int.from_bytes(payload, 'big', signed=True))
    elif tag == 0x01:
        if length != 1 or payload[0] not in (0, 255):
            raise ValueError('Invalid DER boolean')
        value = 'true' if payload[0] else 'false'
    else:
        value = f'DER tag 0x{tag:02x}: {payload.hex()}'
    return value, end


def _sgx_value(data):
    tree, end = _der_node(data)
    if end != len(data) or not isinstance(tree, list):
        raise ValueError('Invalid SGX extension sequence')
    def describe(node):
        if isinstance(node, list) and len(node) == 2 and isinstance(node[0], str) and node[0].startswith(SGX_OID):
            oid, value = node
            name = SGX_NAMES.get(oid, oid)
            if isinstance(value, list):
                value = ', '.join(describe(item) for item in value)
            return f'{name}: {value}'
        if isinstance(node, list):
            return ', '.join(describe(item) for item in node)
        return str(node)
    return '; '.join(describe(item) for item in tree)


def _extension(ext):
    value = ext.value
    if isinstance(value, x509.UnrecognizedExtension):
        rendered = _sgx_value(value.value) if ext.oid.dotted_string == SGX_OID else value.value.hex()
    elif isinstance(value, x509.BasicConstraints):
        rendered = f'CA={value.ca}; path length={value.path_length if value.path_length is not None else "none"}'
    elif isinstance(value, x509.KeyUsage):
        flags = ['digital_signature', 'content_commitment', 'key_encipherment', 'data_encipherment',
                 'key_agreement', 'key_cert_sign', 'crl_sign']
        rendered = ', '.join(name for name in flags if getattr(value, name)) or 'no listed usage bits'
    elif isinstance(value, x509.SubjectKeyIdentifier):
        rendered = value.digest.hex()
    elif isinstance(value, x509.AuthorityKeyIdentifier):
        rendered = 'key ID ' + (value.key_identifier.hex() if value.key_identifier else 'absent')
    elif isinstance(value, x509.CRLDistributionPoints):
        rendered = '; '.join(str(name.value) for point in value for name in (point.full_name or []))
    elif isinstance(value, x509.ExtendedKeyUsage):
        rendered = ', '.join(oid.dotted_string for oid in value)
    else:
        rendered = str(value)
    return {'oid': ext.oid.dotted_string, 'name': SGX_NAMES.get(ext.oid.dotted_string, ext.oid._name),
            'critical': ext.critical, 'value': rendered}


def decode_quote_certificates(raw):
    """Return decoded X.509 fields; no chain, revocation, or TCB verification."""
    payload = _certificate_payload(raw)
    # Intel's type-5 PEM chain in this capture includes one C-string NUL.
    if payload.endswith(b'\x00'):
        payload = payload[:-1]
    certificates = []
    pos = 0
    while pos < len(payload):
        match = PEM.match(payload, pos)
        if not match:
            raise ValueError('Unexpected bytes in bounded PCK certificate chain')
        cert = x509.load_pem_x509_certificate(match.group())
        key = cert.public_key()
        if isinstance(key, ec.EllipticCurvePublicKey):
            key_text = f'EC {key.curve.name}, {key.key_size} bits'
        elif isinstance(key, rsa.RSAPublicKey):
            key_text = f'RSA {key.key_size} bits'
        else:
            key_text = type(key).__name__
        certificates.append({
            'subject': cert.subject.rfc4514_string(), 'issuer': cert.issuer.rfc4514_string(),
            'serial': hex(cert.serial_number),
            'not_before': cert.not_valid_before_utc.isoformat(),
            'not_after': cert.not_valid_after_utc.isoformat(),
            'signature_algorithm': cert.signature_algorithm_oid._name,
            'public_key': key_text,
            'extensions': [_extension(ext) for ext in cert.extensions],
        })
        pos = match.end()
    if len(certificates) != 3:
        raise ValueError('Expected three PCK chain certificates')
    return certificates
