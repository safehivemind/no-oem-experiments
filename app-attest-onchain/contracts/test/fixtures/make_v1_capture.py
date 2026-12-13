"""v1-capture.json from a v1 attest-nft key directory (mini ~/attest-nft/key2, enrolled 2026-11-24 by build b24b66b4).
python3 make_v1_capture.py KEYDIR > v1-capture.json"""
import base64, json, sys
from pathlib import Path
import cbor2
from cryptography import x509
sys.path.insert(0, str(Path(__file__).resolve().parents[3] / "tools"))
from blob import proof

d = Path(sys.argv[1])
att = (d / "attestation.cbor").read_bytes()
a = cbor2.loads(att)
cert, auth, client_data = a["attStmt"]["x5c"][0], a["authData"], (d / "clientData.bin").read_bytes()
kid = base64.b64decode((d / "keyId.txt").read_text().strip(), validate=True)
h = lambda b: "0x" + b.hex()
json.dump({"cert": h(cert), "auth": h(auth), "clientData": h(client_data), "intermediate": h(cbor2.loads(att)["attStmt"]["x5c"][1]),
           "kid": h(kid), "proof": h(proof(kid, (d / "assertion.cbor").read_bytes())),
           "context": "0x" + json.loads((d / "claim.json").read_text())["context"].removeprefix("0x"),
           "at": int(x509.load_der_x509_certificate(cert).not_valid_before_utc.timestamp()) + 3600}, sys.stdout, indent=1)
