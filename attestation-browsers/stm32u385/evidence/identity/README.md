# Publicly-rooted device identity — STM32U385, captured on real silicon

**Claim demonstrated:** the device-unique attestation (DUA) key inside a stock
NUCLEO-U385RG-Q chains to a certificate authority that **STMicroelectronics
publishes openly** — `CN=ST CA 01 for STM32 User`. Anyone can verify a specific
physical chip's identity back to a public ST trust anchor, with no NDA, no vendor
portal, and no datacenter-TEE assumption.

Read from the real chip over SWD on 2026-05-27. Reproducible offline from the
files here — no hardware, no network, no project tooling.

## Verify it yourself

```
pip install cryptography
python3 verify.py
```

Output (`verification_output.txt`):

```
CHAIN OK  — device leaf is signed by ST's published root

  device serial : 01180000000000105f3e
  leaf subject  : CN=stm32u3xx-usfu-01180000000000105f3e,O=STMicroelectronics nv,C=NL
  leaf issuer   : CN=ST CA 01 for STM32 User,O=STMicroelectronics nv,C=NL
  device pubkey : 046fbcbde5...788aa9b841
  leaf sig alg  : ecdsa-with-SHA256
  root subject  : CN=ST CA 01 for STM32 User,O=STMicroelectronics nv,C=NL
  root SHA-256  : d2d059252ac5ddc49f8c17df89bdce8cb7f42475985c2e36e8c7924af70481c5
  chain depth   : 2 (device leaf -> ST root)
```

## What each file is

| File | What it is | Provenance |
|---|---|---|
| `pack2_u385.bin` | 512 B raw DUA material | read from the live U385 over SWD at `CERT_CHIP_PACK2_ADDR=0x0BF9FC00` (per ST's `stm32u3c5xx.h`), via pyOCD — **no firmware on the chip** |
| `dua_fu_leaf_u385.pem` | the device's X.509 DUA_USER_FU leaf | reconstructed off-chip from `pack2_u385.bin` by porting ST's `UTIL_CERT_GetCertificate` (`Utilities/Certificates/stm32_cert.c`) |
| `st_ca_01_root.pem` | ST's published DUA root CA | `STM32CubeU3/Utilities/Certificates/stm32u375xx-u385xx_st_ca_01_dua_user_FU_certificate.pem` — shipped by ST on GitHub/st.com |
| `verify.py` | self-contained chain verifier | re-encodes ST's raw `r‖s` ECDSA sigs to DER, then verifies leaf→root |
| `verification_output.txt` | captured run | the CHAIN OK result above |

## What this proves (and what it doesn't)

- **Proven:** this exact physical die (serial `01180000000000105f3e`) carries an
  ST-provisioned P-256 identity whose certificate is signed by ST's *published*
  root. The trust anchor is pinned independently (ST's GitHub), never taken from
  the chip. That is a publicly-verifiable hardware identity.
- **Not in this package:** a *fresh* challenge→response signature from the DUA key
  (live possession/freshness proof). That step needs the on-device firmware, which
  is blocked on a separate option-byte recovery on this unit. The identity-rooting
  claim above stands on its own and is independent of that step.

## Why it matters

Field-deployed TEEs (SGX/Nitro/SEV) assume datacenter physical security. A
PSA-Certified MCU whose identity roots to a *public* ST CA is verifiable by anyone,
anywhere, from a ~$26 part — the smallest complete instance of a publicly-rooted
hardware root of trust.
