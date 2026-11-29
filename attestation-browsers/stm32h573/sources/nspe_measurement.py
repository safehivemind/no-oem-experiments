#!/usr/bin/env python3
"""Compute the expected NSPE measurement for an H573 Secure Manager app.

This is the golden hash. Without it the EAT's `SW_COMPONENTS[NSPE].measurement`
proves only that *something* was measured; with it, a third party can check that
the measured thing is a specific published application binary.

The packaged image `appli_enc_sign.bin` is MCUboot-format (magic 0x96f3b83d):

    [ header  hdr_size ][ payload  img_size ][ protected TLVs ][ TLVs ]
                          ^ ENCRYPTED                            ^ carries
                                                                   SHA256 TLV

SMuRoT measures the *plaintext* image, so hashing the packaged file directly does
not reproduce the claim. The digest covers header + plaintext payload (zero-padded
to img_size) + the protected TLV block, i.e. everything MCUboot signs:

    SHA256( header || app.bin || 0x00 * (img_size - len(app.bin)) || protected_tlvs )

Verified 2026-08-23 against a live token from die ...1005c2 (see FINDINGS.md).

    python3 nspe_measurement.py appli_enc_sign.bin STM32H573I-DK_SMAK_Appli.bin
"""
import argparse
import hashlib
import struct
import sys

IMAGE_MAGIC = 0x96F3B83D
TLV_INFO_MAGIC = 0x6907
TLV_PROT_INFO_MAGIC = 0x6908
TLV_SHA256 = 0x10


def parse_header(image: bytes) -> dict:
    magic, load_addr, hdr_size, prot_tlv_size, img_size, flags = struct.unpack(
        "<IIHHII", image[:20])
    if magic != IMAGE_MAGIC:
        raise SystemExit(f"not an MCUboot image: magic {magic:#010x}")
    return dict(load_addr=load_addr, hdr_size=hdr_size,
                prot_tlv_size=prot_tlv_size, img_size=img_size, flags=flags)


def embedded_sha256(image: bytes, h: dict) -> str | None:
    """The SHA256 TLV the packaging step wrote into the image trailer."""
    off = h["hdr_size"] + h["img_size"] + h["prot_tlv_size"]
    if off + 4 > len(image):
        return None
    magic, _total = struct.unpack("<HH", image[off:off + 4])
    if magic not in (TLV_INFO_MAGIC, TLV_PROT_INFO_MAGIC):
        return None
    pos = off + 4
    while pos + 4 <= len(image):
        tlv_type, tlv_len = struct.unpack("<HH", image[pos:pos + 4])
        if tlv_type == TLV_SHA256 and tlv_len == 32:
            return image[pos + 4:pos + 36].hex()
        pos += 4 + tlv_len
    return None


def measurement(image: bytes, payload: bytes) -> str:
    h = parse_header(image)
    if len(payload) > h["img_size"]:
        raise SystemExit(f"payload {len(payload)} exceeds img_size {h['img_size']}")
    header = image[:h["hdr_size"]]
    prot_start = h["hdr_size"] + h["img_size"]
    prot_tlvs = image[prot_start:prot_start + h["prot_tlv_size"]]
    padded = payload + b"\x00" * (h["img_size"] - len(payload))
    return hashlib.sha256(header + padded + prot_tlvs).hexdigest()


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__,
                                 formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("image", help="appli_enc_sign.bin (packaged, from postbuild)")
    ap.add_argument("payload", help="raw application .bin (from the linker)")
    args = ap.parse_args()

    image = open(args.image, "rb").read()
    payload = open(args.payload, "rb").read()
    h = parse_header(image)

    print(f"image   : load {h['load_addr']:#010x}  hdr {h['hdr_size']}  "
          f"img {h['img_size']}  prot_tlv {h['prot_tlv_size']}  flags {h['flags']:#x}")
    print(f"payload : {len(payload)} bytes, zero-padded by {h['img_size'] - len(payload)}")

    computed = measurement(image, payload)
    print(f"\nexpected NSPE measurement:\n  {computed}")

    embedded = embedded_sha256(image, h)
    if embedded:
        agree = "agrees" if embedded == computed else "DISAGREES"
        print(f"\nimage's own SHA256 TLV {agree}:\n  {embedded}")
        if embedded != computed:
            return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
