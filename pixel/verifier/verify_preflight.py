#!/usr/bin/env python3
"""Verify a phone-produced No-OEM preflight HTML file and its raw CID.

This verifies signatures, Android attestation chains, image-link binding and
the recorded boot posture. It deliberately cannot make a policy/peer-action
verdict: a preflight file contains neither a light-client proof nor that action.
"""
import argparse
import base64
import hashlib
from html.parser import HTMLParser
import json
from pathlib import Path
import re
import struct

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec

import verify as android

DOMAIN = "no-oem-pixel-preflight-v1"
IMG_DOMAIN = "edgetee-img-link-v1"
PACKAGE = "com.edgetee.supervisor"


class Fields(HTMLParser):
    def __init__(self):
        super().__init__(convert_charrefs=True)
        self.fields = {}
        self.current = None

    def handle_starttag(self, tag, attrs):
        field_id = dict(attrs).get("id")
        if tag == "pre" and field_id in {"record", "node-chain", "image-chain"}:
            if field_id in self.fields:
                raise ValueError(f"duplicate field {field_id}")
            self.current = field_id
            self.fields[field_id] = ""

    def handle_data(self, data):
        if self.current:
            self.fields[self.current] += data

    def handle_endtag(self, tag):
        if tag == "pre":
            self.current = None


def canon(*parts):
    result = b""
    for part in parts:
        if isinstance(part, str):
            part = part.encode()
        result += struct.pack(">I", len(part)) + part
    return result


def cid(data):
    raw = b"\x01\x55\x12\x20" + hashlib.sha256(data).digest()
    return "b" + base64.b32encode(raw).decode().lower().rstrip("=")


def certs(pem):
    blocks = re.findall(r"-----BEGIN CERTIFICATE-----.*?-----END CERTIFICATE-----", pem, re.S)
    if not blocks:
        raise ValueError("missing certificate chain")
    return [x509.load_pem_x509_certificate(block.encode()) for block in blocks]


def boot_hash(att):
    rot = att["hardwareEnforced"]["rootOfTrust"]
    return base64.b64decode(rot["verifiedBootHash"]).hex(), rot


def check(path, require_locked=False, expected_apk=None, expected_vbmeta=None):
    payload = path.read_bytes()
    address = cid(payload)
    if path.stem.startswith("baf") and path.stem != address:
        raise ValueError("file name CID differs from file bytes")
    parser = Fields()
    parser.feed(payload.decode("utf-8"))
    record = json.loads(parser.fields["record"])
    if record["domain"] != DOMAIN or record["status"] != "preflight_only":
        raise ValueError("wrong document domain/status")
    if record["policy_authority"] != "none" or record["online_action"] != "not_performed":
        raise ValueError("preflight document falsely claims a policy or action")
    if expected_apk and record["supervisor_apk_sha256"] != expected_apk.lower():
        raise ValueError("unexpected supervisor APK hash")
    if expected_vbmeta and record["vbmeta_digest"] != expected_vbmeta.lower():
        raise ValueError("unexpected vbmeta digest")
    if record["bootloader_locked"] not in ("0", "1"):
        raise ValueError("unknown bootloader posture")
    if not re.fullmatch(r"[0-9a-f]{64}", record["vbmeta_digest"]):
        raise ValueError("malformed vbmeta digest")
    if not re.fullmatch(r"[0-9a-f]{64}", record["supervisor_apk_sha256"]):
        raise ValueError("malformed APK digest")

    node = certs(parser.fields["node-chain"])
    image = certs(parser.fields["image-chain"])
    roots = android.load_google_roots()
    android.verify_chain(node, roots)
    android.verify_chain(image, roots)
    node_att = android.parse_attestation_ext(node[0])
    img_att = android.parse_attestation_ext(image[0])
    for label, att in (("node", node_att), ("image", img_att)):
        if att["attestationSecurityLevel"] != "StrongBox":
            raise ValueError(f"{label} certificate is not StrongBox")
        apps = att["softwareEnforced"].get("attestationApplicationId") or \
               att["hardwareEnforced"].get("attestationApplicationId") or {}
        if PACKAGE not in [x["name"] for x in apps.get("packages", [])]:
            raise ValueError(f"{label} certificate names another package")
    if base64.b64decode(node_att["attestationChallenge"]) != b"edgetee-supervisor-v1":
        raise ValueError("node key attestation challenge differs from supervisor domain")

    d = lambda s: base64.b64decode(record[s], validate=True)
    node_pub = node[0].public_key().public_bytes(
        serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo)
    img_pub = image[0].public_key().public_bytes(
        serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo)
    if d("node_pubkey_der_b64") != node_pub or d("image_pubkey_der_b64") != img_pub:
        raise ValueError("document public keys do not match certificates")
    signed = canon(DOMAIN, bytes.fromhex(record["nonce_hex"]),
                   record["bootloader_locked"], record["verified_boot_state"],
                   record["vbmeta_digest"], record["supervisor_apk_sha256"],
                   record["device_owner"], record["lock_task_active"])
    if signed != d("signed_message_b64"):
        raise ValueError("signed message differs from recorded fields")
    node[0].public_key().verify(d("signature_der_b64"), signed, ec.ECDSA(hashes.SHA256()))
    link = canon(IMG_DOMAIN, node_pub, img_pub, record["vbmeta_digest"])
    if link != d("image_link_message_b64"):
        raise ValueError("image link differs from recorded keys/digest")
    node[0].public_key().verify(d("image_link_signature_der_b64"), link,
                                ec.ECDSA(hashes.SHA256()))

    img_hash, rot = boot_hash(img_att)
    challenge = base64.b64decode(img_att["attestationChallenge"]).decode()
    version = record.get("image_challenge_version", "1")
    if version == "1":
        expected_challenge = record["vbmeta_digest"]
    elif version == "2":
        expected_challenge = (record["vbmeta_digest"] + "/"
                              + record["bootloader_locked"] + "/"
                              + record["verified_boot_state"])
    else:
        raise ValueError("unknown image challenge version")
    if challenge != expected_challenge:
        raise ValueError("image key challenge differs from reported image and boot state")
    locked = record["bootloader_locked"] == "1"
    if require_locked and not locked:
        raise ValueError("bootloader is not reported locked")
    if locked:
        if not rot["deviceLocked"] or rot["verifiedBootState"] not in ("Verified", "SelfSigned"):
            raise ValueError("StrongBox does not attest a locked verified boot")
        if img_hash != record["vbmeta_digest"]:
            raise ValueError("attested image hash differs from recorded digest")
        if require_locked and not expected_vbmeta:
            raise ValueError("locked verification requires --expected-vbmeta-digest")
    else:
        if rot["deviceLocked"]:
            raise ValueError("property says unlocked but StrongBox says locked")

    return {"cid": address, "status": "PREFLIGHT_ONLY", "locked": locked,
            "device_owner": record["device_owner"] == "true",
            "lock_task_active": record["lock_task_active"] == "true",
            "image_digest": record["vbmeta_digest"], "apk_sha256": record["supervisor_apk_sha256"]}


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("html", type=Path)
    p.add_argument("--require-locked", action="store_true")
    p.add_argument("--expected-apk-sha256")
    p.add_argument("--expected-vbmeta-digest", help="pin the reviewed image digest for a locked candidate")
    args = p.parse_args()
    print(json.dumps(check(args.html, args.require_locked, args.expected_apk_sha256,
                           args.expected_vbmeta_digest), indent=2))


if __name__ == "__main__":
    main()
