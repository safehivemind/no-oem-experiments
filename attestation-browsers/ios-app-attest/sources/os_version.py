"""Print the OS fields Apple puts in each App Attest leaf certificate (extension 1.2.840.113635.100.8.7)."""
import base64
import json
import sqlite3
import sys

import cbor2
from cryptography import x509

# Context tags inside the extension. Apple does not document them; the four names describe the observed values, other tags print by number.
NAMES = {1400: 'os_version', 1403: 'os_build', 1029: 'release_type', 1026: 'os_family'}


def der(data, i):
    tag, i = data[i], i + 1
    if tag & 0x1f == 0x1f:
        number = 0
        while data[i] & 0x80:
            number, i = number << 7 | data[i] & 0x7f, i + 1
        number, i = number << 7 | data[i], i + 1
    else:
        number = tag & 0x1f
    size, i = data[i], i + 1
    if size & 0x80:
        n = size & 0x7f
        size, i = int.from_bytes(data[i:i + n], 'big'), i + n
    return tag, number, data[i:i + size], i + size


def os_fields(leaf):
    ext = leaf.extensions.get_extension_for_oid(x509.ObjectIdentifier('1.2.840.113635.100.8.7')).value.value
    _, _, body, _ = der(ext, 0)
    fields, i = {}, 0
    while i < len(body):
        _, number, inner, i = der(body, i)
        kind, _, value, _ = der(inner, 0)
        fields[NAMES.get(number, str(number))] = value.decode() if kind == 0x04 else int.from_bytes(value, 'big')
    return fields


for database in sys.argv[1:]:
    for row, request in sqlite3.connect(database).execute(
            "SELECT id, request_json FROM evidence WHERE endpoint = 'attestation' ORDER BY id"):
        statement = cbor2.loads(base64.b64decode(json.loads(request)['attestation']))['attStmt']
        print(json.dumps(dict(database=database.split('/')[-1], row=row,
                              **os_fields(x509.load_der_x509_certificate(statement['x5c'][0])))))
