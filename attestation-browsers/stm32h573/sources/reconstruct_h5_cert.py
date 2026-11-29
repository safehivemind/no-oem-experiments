#!/usr/bin/env python3
"""Reconstruct an STM32H5 DUA X.509 leaf off-chip from a raw PACK dump.

Same trick as the U3 path (../../stm32u3-dua/host/reconstruct_cert.py): the chip
stores no whole certificate, only the per-die fields, and ST's firmware utility
`UTIL_CERT_GetCertificate` merges them into a fixed DER template. This is a port
of that merge, so a 512-byte SWD read of the PACK region is enough — no firmware,
no Secure Manager, no CubeProgrammer.

H5 exposes TWO certs, unlike U3:
  user        PACK2 0x0BF9FC00 -> issuer "ST CA 01 for STM32 User", root PUBLISHED
  initattest  PACK1 0x0BF9FE00 -> issuer is the init-attestation CA, NDA-gated

Templates and offsets come from the X-CUBE-SEC-M-H5 package (stm32_cert.c) and
stm32h573xx.h, so they cannot drift from ST's source.
"""
import argparse
import re
from pathlib import Path

from cryptography import x509
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.utils import encode_dss_signature

PKG = Path(__file__).resolve().parent.parent / "x-cube-sec-m-h5/X-CUBE-SEC-M-H5_V2.1.0"
CERT_C = PKG / "Utilities/Certificates/stm32_cert.c"

# (template symbol, blob pubkey/sign/serial offsets, template offsets)
# blob offsets   : stm32h573xx.h CERT_ST_DUA_*_OFFSET
# template offset: stm32_cert.c CERT_TEMP_OFFSET_* (serial, ca_nb, val_start, val_end, subject, pub)
KINDS = {
    "user": dict(
        symbol="CertDuaUser",
        blob=(12, 76, 140),
        tmpl=(15, 101, 122, 139, 225, 272),
    ),
    "initattest": dict(
        symbol="CertDuaInitAttest",
        blob=(152, 216, 484),
        tmpl=(15, 101, 137, 154, 255, 302),
    ),
}

SERIAL_LEN, COORD, VALIDITY_YEARS = 10, 32, 30
X509_EXT_NO_CA = bytes.fromhex("a310300e300c0603551d130101ff04023000")
X509_SIG_OID = bytes.fromhex("300a06082a8648ce3d040302")
NIBBLE = b"0123456789abcdef"


def load_template(symbol: str) -> bytes:
    src = CERT_C.read_text()
    body = re.search(rf"{symbol}\[\]\s*=\s*\{{(.*?)\}}", src, re.S).group(1)
    return bytes(int(b, 16) for b in re.findall(r"0x([0-9a-fA-F]{2})", body))


def reconstruct(pack: bytes, kind: str) -> bytes:
    k = KINDS[kind]
    pub_off, sig_off, ser_off = k["blob"]
    t_serial, t_ca_nb, t_val_start, t_val_end, t_subject, t_pub = k["tmpl"]
    template = load_template(k["symbol"])
    assert len(template) == t_pub + 2 * COORD, (
        f"{k['symbol']} is {len(template)} bytes, expected {t_pub + 2 * COORD}"
    )

    serial = pack[ser_off:ser_off + SERIAL_LEN]
    pub = pack[pub_off:pub_off + 2 * COORD]
    raw_sig = pack[sig_off:sig_off + 2 * COORD]

    cert = bytearray(template)
    cert[t_serial:t_serial + SERIAL_LEN] = serial
    cert[t_ca_nb] = NIBBLE[serial[0] >> 4]
    cert[t_ca_nb + 1] = NIBBLE[serial[0] & 0xF]
    yr = serial[1]
    cert[t_val_start] = (yr // 10) + 0x30
    cert[t_val_start + 1] = (yr % 10) + 0x30
    ey = yr + VALIDITY_YEARS
    cert[t_val_end] = (ey // 10) + 0x30
    cert[t_val_end + 1] = (ey % 10) + 0x30
    j = t_subject
    for b in serial:
        cert[j] = NIBBLE[b >> 4]
        cert[j + 1] = NIBBLE[b & 0xF]
        j += 2
    cert[t_pub:t_pub + 2 * COORD] = pub

    der_sig = encode_dss_signature(
        int.from_bytes(raw_sig[:COORD], "big"), int.from_bytes(raw_sig[COORD:], "big")
    )
    out = bytearray(bytes(cert) + X509_EXT_NO_CA + X509_SIG_OID
                    + bytes([0x03, len(der_sig) + 1, 0x00]) + der_sig)
    out[2] = ((len(out) - 4) >> 8) & 0xFF
    out[3] = (len(out) - 4) & 0xFF
    return bytes(out)


def main() -> None:
    ap = argparse.ArgumentParser(description=__doc__,
                                 formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--pack", required=True, help="512-byte PACK dump")
    ap.add_argument("--kind", required=True, choices=sorted(KINDS))
    ap.add_argument("--out", required=True, help="output leaf PEM")
    args = ap.parse_args()

    pack = Path(args.pack).read_bytes()
    assert len(pack) >= 0x200, f"need >= 512 bytes, got {len(pack)}"
    c = x509.load_der_x509_certificate(reconstruct(pack, args.kind))
    Path(args.out).write_bytes(c.public_bytes(serialization.Encoding.PEM))
    print(f"reconstructed {args.kind} leaf -> {args.out}")
    print(f"  subject: {c.subject.rfc4514_string()}")
    print(f"  issuer : {c.issuer.rfc4514_string()}")
    print(f"  serial : {c.serial_number:x}")


if __name__ == "__main__":
    main()
