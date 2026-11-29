# SiMG301 attestation token

`index.html` shows a PSA initial attestation token that a Silicon Labs SiMG301
Secure Engine signed on 2026-06-12, after the owner enabled secure boot and
flashed a signed application. Below the paper's microcontroller figure come the
token in CBOR diagnostic notation, the signed image that supplies the expected
ARoT hash, the security configuration token from the same serial session, and
the device certificate chain.

Three authorities are separate. Silicon Labs endorses the device key through
Device → Batch → Factory → Device Root CA. The owner's OTP key decides what may
boot; the configuration token reports it. The verifier compares ARoT with the
SHA-256 of the signed image up to its appended signature, which does not
depend on the signing key.

## Sample

| Item | Value |
| --- | --- |
| Board | SiXG301 Explorer Kit BRD2719A, SiMG301M104LIL rev B0, EUI 20A716FFFEB31DAE |
| Firmware | Simplicity SDK 2025.6.3 `se_manager_attestation` example, Arm GCC 12.2, signed with Commander |
| Post-provisioning session | 2026-06-12 ~15:40 local. The serial log holds two boots: a PSA token (64-byte nonce), then a PSA token (32-byte nonce) and a configuration token |
| Pre-provisioning token | 2026-06-12T02:55Z, secure boot off; matched to its verification transcript |

State visible in the signed claims: lifecycle -75002 = 0x4001 (the
NON_PSA_ROT_DEBUG band), and the configuration token's SE status shows the
debug port lock not applied and device erase enabled. A valid signature here is
not evidence of a locked production device. The example application generated
both nonces on the device, so the capture does not show freshness.

## Files

| Path | Origin in the research repository |
| --- | --- |
| `../../data/silabs/identity/token-iat-AROT.hex` | `silabs-secure-vault/hw/evidence/token-iat-AROT.hex` (byte-identical to `token-iat.hex` there, which is not duplicated here) |
| `../../data/silabs/identity/{se,batch,factory-prod,device-root-prod}.pem` | `silabs-secure-vault/hw/evidence/` |
| `../../data/silabs/identity/token-verification.txt` | pre-provisioning verification transcript |
| `evidence/vcom-session.txt` | `silabs-secure-vault/hw/evidence/vcom-session.txt` |
| `evidence/config-token.hex` | derived: the third `Raw token:` line of `vcom-session.txt`; `build.py` and `check.py` compare it with the log |
| `evidence/psa-iat-preprovisioning.hex` | `experiment-workspace/fixtures/silabs/preburn-token.hex` |
| `evidence/commander-attestation.txt` | `silabs-secure-vault/hw/evidence/attestation.txt` (Commander decode before provisioning) |
| `evidence/se_manager_attestation-signed.s37` | `silabs-secure-vault/hw/provision/` |
| `evidence/secureboot_20a716fffeb31dae_pub.pem` | `silabs-secure-vault/hw/keys/` (owner public key) |
| `evidence/verify_token.py` | `silabs-secure-vault/hw/verify_token.py`, unchanged |

`sources/` holds hash-pinned documentation and code excerpts
(`sources.json` gives origin, URL and revision); `decoded/` holds the unchanged
decoder output that the page displays.

Naming mismatch in the research repository: `token-config.hex` there is the
second post-provisioning PSA IAT (32-byte nonce), not a configuration token.
`pull_tokens.py` labelled the first two raw tokens in a log that held three.
It is stored here as `../../data/silabs/identity/token-iat-AROT-2.hex`.

Excluded: the owner private signing key
(`secureboot_20a716fffeb31dae_priv.pem`, never read or copied), and later
SiMG301 runs (zkTLS, light client, RPC client, 2026-09-23 lock rehearsal),
which are separate captures. The finality receipt run has its own page,
[`../silabs-finality/`](../silabs-finality/index.html).

## Checks

```sh
python3 check.py            # needs cbor2 and cryptography
python3 check.py --crypto
```

The baseline checks the page against its files: embedded model, figure,
decoder-output and evidence hashes, annotation paths, pinned source excerpts,
and re-decoding the two tokens, the chain and the image into the displayed
trees. It also confirms the tokens equal the raw tokens in the serial log.

`--crypto` executes:

- the chain SE leaf → Batch → Factory → Device Root CA (signatures, issuer
  links, CA flags, validity at 2026-06-12, root SHA-256 pin);
- ES256 signatures of all three tokens (post-provisioning PSA, configuration,
  pre-provisioning) under the SE leaf key;
- UEID = 0x01 ‖ SHA-256(SE key X‖Y) in all three tokens;
- ARoT = SHA-256 of the image over [0x01000000, signature) and the version;
- the owner's appended image signature, OTP boot key = owner public key, OTP
  flags = the owner configuration file, SE status (secure boot on, same
  application version);
- the pre-provisioning token's nonce and boot seed against its transcript;
- the unchanged `evidence/verify_token.py` on all three tokens;
- a SECURED-lifecycle predicate, which rejects both PSA tokens (0x4001).

Negative controls (each must be rejected): token payload byte, token signature
byte, token checked with the Batch key, configuration token boot-key byte, leaf
certificate public-key byte, a different root pin, an image byte against ARoT,
an image byte against the owner signature, an altered expected ARoT, the image
signature checked with the SE key, the owner key substituted with the SE key,
ARoT required of the pre-provisioning token, and `verify_token.py` on an
altered token.

Build-time only: none. Source-level only: the `SilabsVerifier` and
`SilabsAdmissionV1` contract behavior (the annotations quote them; neither ran).

Not checked: certificate revocation (the Silicon Labs CRL was not fetched),
freshness, a rebuild of the application image from SDK source, and the PRoT
hash against a Silicon Labs SE firmware image.

`decode.py` is a repository decoder, not a Silicon Labs tool. The SE-status and
OTP-configuration readings follow the word layouts in SDK v2025.6.3
`sl_se_manager_util.c`; the page labels them as interpretations.

## Rebuild

```sh
python3 build.py                              # regenerate index.html and decoded/ from these files
python3 build.py --paper ../../../paper       # also re-resolve the figure from the manuscript
```
