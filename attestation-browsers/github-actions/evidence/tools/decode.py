"""Decode a GitHub attestation bundle: subject digest + Fulcio certificate claims."""
import sys, json, base64
from cryptography import x509
from cryptography.hazmat.primitives.serialization import Encoding

OIDS = {
 "1.3.6.1.4.1.57264.1.3":"sha (legacy)", "1.3.6.1.4.1.57264.1.5":"repo (legacy)",
 "1.3.6.1.4.1.57264.1.8":"issuer", "1.3.6.1.4.1.57264.1.9":"build signer uri",
 "1.3.6.1.4.1.57264.1.10":"build signer digest", "1.3.6.1.4.1.57264.1.11":"runner_environment",
 "1.3.6.1.4.1.57264.1.12":"source repo uri", "1.3.6.1.4.1.57264.1.13":"source repo digest",
 "1.3.6.1.4.1.57264.1.14":"source repo ref", "1.3.6.1.4.1.57264.1.15":"repository id",
 "1.3.6.1.4.1.57264.1.16":"repo owner uri", "1.3.6.1.4.1.57264.1.17":"repo owner id",
 "1.3.6.1.4.1.57264.1.18":"build config uri", "1.3.6.1.4.1.57264.1.19":"build config digest",
 "1.3.6.1.4.1.57264.1.20":"build trigger", "1.3.6.1.4.1.57264.1.21":"run invocation uri",
 "1.3.6.1.4.1.57264.1.22":"repository visibility", "1.3.6.1.4.1.57264.1.23":"deployment environment",
 "1.3.6.1.4.1.57264.1.24":"token subject",
}

def der_utf8(v: bytes) -> str:
    # values >= .8 are DER UTF8String; the legacy ones are raw
    if len(v) >= 2 and v[0] == 0x0c:
        n = v[1]
        if n & 0x80:
            k = n & 0x7f
            n = int.from_bytes(v[2:2+k], "big")
            return v[2+k:2+k+n].decode()
        return v[2:2+n].decode()
    return v.decode(errors="replace")

def decode(path):
    d = json.load(open(path))
    atts = d["attestations"] if "attestations" in d else [{"bundle": d}]
    for a in atts:
        b = a["bundle"]
        st = json.loads(base64.b64decode(b["dsseEnvelope"]["payload"]))
        for s in st["subject"]:
            print(f"subject: {s['name']} sha256:{s['digest']['sha256']}")
        print(f"predicate: {st['predicateType']}")
        cert = x509.load_der_x509_certificate(
            base64.b64decode(b["verificationMaterial"]["certificate"]["rawBytes"]))
        for ext in cert.extensions:
            oid = ext.oid.dotted_string
            if oid in OIDS:
                print(f"  {OIDS[oid]:24s} {der_utf8(ext.value.value)}")
        print("-" * 60)

for p in sys.argv[1:]:
    print("==", p)
    decode(p)
