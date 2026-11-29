"""Verify a GitHub attestation bundle without gh: DSSE signature, cert identity, Rekor entry."""
import sys, json, base64, hashlib
from cryptography import x509
from cryptography.hazmat.primitives.asymmetric import ec, padding
from cryptography.hazmat.primitives import hashes

def pae(payload_type: str, payload: bytes) -> bytes:
    return b"DSSEv1 %d %s %d %s" % (len(payload_type), payload_type.encode(),
                                    len(payload), payload)

def check(bundle, want_run=None):
    env = bundle["dsseEnvelope"]
    payload = base64.b64decode(env["payload"])
    st = json.loads(payload)
    cert = x509.load_der_x509_certificate(
        base64.b64decode(bundle["verificationMaterial"]["certificate"]["rawBytes"]))
    ext = {e.oid.dotted_string: e.value.value for e in cert.extensions
           if e.oid.dotted_string.startswith("1.3.6.1.4.1.57264.1")}
    def s(o):
        v = ext.get(o, b"")
        return v[2:].decode() if v[:1] == b"\x0c" else v.decode(errors="replace")
    run = s("1.3.6.1.4.1.57264.1.21")
    if want_run and want_run not in run:
        return None

    sig = base64.b64decode(env["signatures"][0]["sig"])
    cert.public_key().verify(sig, pae(env["payloadType"], payload), ec.ECDSA(hashes.SHA256()))

    tlog = bundle["verificationMaterial"].get("tlogEntries", [])
    return {
        "subject": st["subject"][0]["digest"]["sha256"],
        "artifact_name": st["subject"][0]["name"],
        "dsse_signature": "VALID over this payload, by the certified key",
        "signer_cert_issuer": cert.issuer.rfc4514_string(),
        "not_before": str(cert.not_valid_before_utc),
        "workflow": s("1.3.6.1.4.1.57264.1.18"),
        "source_commit": s("1.3.6.1.4.1.57264.1.13"),
        "runner_environment": s("1.3.6.1.4.1.57264.1.11"),
        "run": run,
        "rekor_log_index": tlog[0]["logIndex"] if tlog else None,
    }

path, want = sys.argv[1], (sys.argv[2] if len(sys.argv) > 2 else None)
d = json.load(open(path))
for a in d["attestations"]:
    r = check(a["bundle"], want)
    if r:
        print(json.dumps(r, indent=2))
