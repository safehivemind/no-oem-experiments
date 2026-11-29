#!/usr/bin/env python3
"""Reconstruct an STM32U3 DUA_USER_FU X.509 leaf cert off-chip.

The chip stores no whole cert. ST stores only the per-die fields (public key,
signature, serial) in non-secure system flash at CERT_CHIP_PACK2_ADDR =
0x0BF9FC00; the firmware util `UTIL_CERT_GetCertificate` (STM32CubeU3
Utilities/Certificates/stm32_cert.c) rebuilds the DER by merging those into a
fixed template. This is a faithful port of that merge for DUA_USER_FU, so we
can rebuild the exact bytes ST signed from a 512-byte SWD dump of PACK2 — no
firmware, no CubeProgrammer. Offsets verified against ST's stm32u3c5xx.h.

The DER template is loaded directly from stm32_cert.c (CertDuaUserFU) rather
than re-transcribed, so it cannot drift from ST's source.
"""
import argparse
import re
from pathlib import Path

from cryptography import x509
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.utils import encode_dss_signature

PACK2_ADDR, PACK2_SIZE = 0x0BF9FC00, 0x200
# DUA_USER_FU field offsets within PACK2 (stm32u3c5xx.h)
FU_PUBKEY_OFF, FU_SIGN_OFF, FU_SERIAL_OFF = 12, 76, 140
# Template offsets the util overwrites (stm32_cert.c OffsetsTempDuaUser)
T_SERIAL, T_CA_NB, T_VAL_START, T_VAL_END, T_SUBJECT, T_PUB = 15, 101, 122, 139, 225, 272
SERIAL_LEN, COORD, VALIDITY_YEARS = 10, 32, 30

X509_EXT_NO_CA = bytes.fromhex("a310300e300c0603551d130101ff04023000")
X509_SIG_OID = bytes.fromhex("300a06082a8648ce3d040302")
NIBBLE = b"0123456789abcdef"

_DEFAULT_CERT_C = (
    Path(__file__).resolve().parent.parent
    / "refs/STM32CubeU3/Utilities/Certificates/stm32_cert.c"
)


def load_template_fu(cert_c: Path = _DEFAULT_CERT_C) -> bytes:
    src = cert_c.read_text()
    body = re.search(r"CertDuaUserFU\[\]\s*=\s*\{(.*?)\}", src, re.S).group(1)
    tmpl = bytes(int(b, 16) for b in re.findall(r"0x([0-9a-fA-F]{2})", body))
    assert len(tmpl) == T_PUB + 2 * COORD, f"template is {len(tmpl)} bytes, expected 336"
    return tmpl


def reconstruct_fu(pack2: bytes, template: bytes) -> bytes:
    serial = pack2[FU_SERIAL_OFF:FU_SERIAL_OFF + SERIAL_LEN]
    pub = pack2[FU_PUBKEY_OFF:FU_PUBKEY_OFF + 2 * COORD]
    raw_sig = pack2[FU_SIGN_OFF:FU_SIGN_OFF + 2 * COORD]

    cert = bytearray(template)
    cert[T_SERIAL:T_SERIAL + SERIAL_LEN] = serial
    cert[T_CA_NB] = NIBBLE[serial[0] >> 4]
    cert[T_CA_NB + 1] = NIBBLE[serial[0] & 0xF]
    yr = serial[1]
    cert[T_VAL_START] = (yr // 10) + 0x30
    cert[T_VAL_START + 1] = (yr % 10) + 0x30
    ey = yr + VALIDITY_YEARS
    cert[T_VAL_END] = (ey // 10) + 0x30
    cert[T_VAL_END + 1] = (ey % 10) + 0x30
    j = T_SUBJECT
    for b in serial:
        cert[j] = NIBBLE[b >> 4]
        cert[j + 1] = NIBBLE[b & 0xF]
        j += 2
    cert[T_PUB:T_PUB + 2 * COORD] = pub

    der_sig = encode_dss_signature(
        int.from_bytes(raw_sig[:COORD], "big"), int.from_bytes(raw_sig[COORD:], "big")
    )
    out = bytearray(bytes(cert) + X509_EXT_NO_CA + X509_SIG_OID
                    + bytes([0x03, len(der_sig) + 1, 0x00]) + der_sig)
    out[2] = ((len(out) - 4) >> 8) & 0xFF
    out[3] = (len(out) - 4) & 0xFF
    return bytes(out)


def main() -> None:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--pack2", help="binary dump of PACK2 (>=512 bytes from 0x0BF9FC00)")
    ap.add_argument("--out", default="dua_fu_leaf.pem", help="output leaf cert PEM")
    ap.add_argument("--template", type=Path, default=_DEFAULT_CERT_C,
                    help="ST source holding CertDuaUserFU[] (stm32_cert.c, or cert_stm32u3c5xx.h for U3C5)")
    ap.add_argument("--selftest", action="store_true", help="assemble from synthetic data, check DER parses")
    args = ap.parse_args()

    template = load_template_fu(args.template)

    if args.selftest:
        import os
        blob = bytearray(PACK2_SIZE)
        blob[FU_PUBKEY_OFF:FU_PUBKEY_OFF + 64] = os.urandom(64)
        blob[FU_SIGN_OFF:FU_SIGN_OFF + 64] = (1).to_bytes(32, "big") * 2
        blob[FU_SERIAL_OFF:FU_SERIAL_OFF + 10] = bytes([1]) + bytes(range(1, 10))
        c = x509.load_der_x509_certificate(reconstruct_fu(bytes(blob), template))
        print("SELFTEST OK — DER parses")
        print(f"  subject: {c.subject.rfc4514_string()}")
        print(f"  issuer : {c.issuer.rfc4514_string()}")
        return

    pack2 = Path(args.pack2).read_bytes()
    assert len(pack2) >= PACK2_SIZE, f"need >= {PACK2_SIZE} bytes, got {len(pack2)}"
    c = x509.load_der_x509_certificate(reconstruct_fu(pack2, template))
    Path(args.out).write_bytes(c.public_bytes(serialization.Encoding.PEM))
    print(f"reconstructed leaf -> {args.out}")
    print(f"  subject: {c.subject.rfc4514_string()}")
    print(f"  issuer : {c.issuer.rfc4514_string()}")


if __name__ == "__main__":
    main()
