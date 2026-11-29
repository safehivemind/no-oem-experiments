# STM32H573 Secure Manager token

`index.html` shows a PSA initial attestation token that ST's Secure Manager
signed on our STM32H573I-DK on 2026-08-23, in product state Closed, over a
challenge the host supplied. Below the paper's microcontroller figure come the
token in CBOR diagnostic notation, the installed application image that gives
the expected NSPE measurement, the device initial-attestation certificate
beside the one printed in ST's UM3254, and the recovery of the issuer public
key.

Secure Manager measures the application itself: the NSPE measurement equals
SHA-256 over the installed image header, plaintext code, zero padding and
protected TLVs. The image signer is a different thing. Its key is the default
key shipped in ST's X-CUBE-SEC-M-H5 package, private half included, so it
identifies nothing about the code.

The device key is endorsed by ST's initial-attestation CA, whose certificate ST
delivers under license. It is not held here. The leaf is checked against a
public key recovered from two certificate signatures (this board's leaf and a
different die's certificate printed in UM3254 Rev 8 Figure 7). That key lets
the signatures be checked locally. It does not supply the CA certificate's name
binding, validity, usage or revocation policy.

## Sample

| Item | Value |
| --- | --- |
| Board | STM32H573I-DK; die serial 011700000000001005c2 (initial attestation) / 011700000000000b718f (user) |
| Firmware | X-CUBE-SEC-M-H5 v2.1.0 Secure Manager (Large profile), SMAK_Appli NS example; the nonced token comes from our patched build |
| Nonced token (shown) | ~19:45 local, Closed, patched app, host challenge. How the rebuilt app was installed on the Closed board is not recorded |
| Closed token (file only) | ~18:05 local, after PRODUCT_STATE=0x72 Closed, earlier app, all-zero challenge |
| TZ-Closed token (file only) | ~17:50 local, lifecycle 0x4000, same earlier app, all-zero challenge |
| Times | file mtimes in `stm32h5-stirot/host/`; no serial log retained |
| Image build | build host A, 2026-08-23 19:43, copied read-only on 2026-09-23. It measures 92a7e9ee…, the nonced token. An earlier 17:30 build on the laptop measures c0710bf4…, which matches no retained token; the build for 0effd524… (the two earlier tokens) was overwritten |

The two earlier tokens are no longer displayed. `check.py --crypto` still
verifies them: same signer, only lifecycle and boot seed differ between them,
their NSPE measurement differs from the retained image, and they fail the
SECURED / host-nonce / expected-image predicates.

Configurations not shown: no IDE-loaded token was retained, so the IDE case
(no NSPE entry) is documented, not shown. Closed still lets the
debug-authentication key holder reopen debug or regress, so this is not a
locked state.

## Files

| Path | Origin in the research repository |
| --- | --- |
| `../../data/stm32h573/eat_{nonced,closed,live}_20260823.hex` | `experiment-workspace/data/stm32h573/` |
| `../../data/stm32h573/h573_dua_initattest_leaf.pem`, `h573_dua_user_leaf.pem` | same |
| `../../data/stm32h573/manual-reference-leaf.pem` | = `stm32h5-stirot/host/um3254_fig7_initattest_leaf.pem` (UM3254 Figure 7, reconstructed) |
| `../../data/stm32h573/recovered-issuer.pem` | = `stm32h5-stirot/host/st_ca_01_initattest_recovered_pub.pem` |
| `../../data/stm32h573/h573_pack{1_initattest,2_user}.bin` | system-flash reads |
| `evidence/st_ca_01_dua_user_certificate.pem` | X-CUBE-SEC-M-H5 v2.1.0 `Utilities/Certificates/` (= `stm32u3-dua/host/h5_ca.pem`). ST distributes the package from the STM32TRUSTEE-SM product page, <https://www.st.com/en/embedded-software/stm32trustee-sm.html> (UM3254 Rev 8 bibliography: "[X-CUBE-SEC-M-H5] STM32Cube Expansion Package for Secure Manager (refer to STM32TRUSTEE-SM)"); the download needs an st.com login |
| `evidence/appli_enc_sign.header-and-tlvs.bin` | derived: header (1024 bytes) and TLV areas of `SMAK_Appli/Binary/appli_enc_sign.bin` from the build host A build; the 69248-byte encrypted payload is omitted. Full file SHA-256 `6ce4dc7b3bd83cd24e448ff86e238552cfad0cffc72c2977e3041976beffcc99` (recorded, not checkable here) |
| `evidence/plaintext-measurement.json` | build-time record of the plaintext measurement and its controls |
| `evidence/{nonced,closed,live}.st-iat-verifier.txt` | ST IAT_Verifier `check_iat <token.cbor> -p` output (decode only, no key), run at the original build on the full retained hex |
| `evidence/um3254-rev8-fig7.png` | `pdfimages -f 22 -l 22 -png` of UM3254 Rev 8 (PDF SHA-256 86504299…), image 0 of page 22; public ST documentation |

`sources/` holds hash-pinned excerpts (`sources.json`): UM3254 text, MCUboot
`image.h`/`boot_record.c`, ST iat-verifier constants, `FINDINGS.md`, our
nonce patch, and the unchanged research tools `verify_chain.py`,
`recover_issuer.py`, `reconstruct_h5_cert.py`, `nspe_measurement.py`, which
`check.py` runs in place. `decoded/` holds the decoder output the page shows.

Naming notes: `verify_chain.py` labels -75008 as UEID and -75005 as
CERTIFICATION_REFERENCE; `decode.py` uses ST IAT_Verifier names.

Excluded:

- the plaintext linker output `STM32H573I-DK_SMAK_Appli.bin`: it embeds two PEM
  RSA private keys (ST crypto self-test vectors);
- the encrypted payload of `appli_enc_sign.bin` and its `postbuild.log`: the
  payload is encrypted to the package-default `SM_Encryption` key, whose
  private half ships in ST's package, so it is effectively the plaintext;
- every private key file of the X-CUBE-SEC-M-H5 package (never read), ST's
  Secure Manager and SMuRoT images and `stm32_cert.c` (licensed; compared at
  build time only);
- synthetic test vectors (`testvec_h573`, `make_h573_testvector.py`) and the
  `anointing_*.json` ceremony records (separate experiment).

## Checks

```sh
python3 check.py            # needs cbor2 and cryptography
python3 check.py --crypto
```

The baseline checks the page against its files (embedded model, figure,
evidence hashes, annotation paths, pinned source excerpts) and re-derives the
token, certificate, image and recovery trees.

`--crypto` executes:

- all three COSE_Sign1 (ES256) signatures under the IAK in the board leaf;
- board leaf and UM3254 Figure 7 leaf under the recovered issuer key (board
  leaf valid at 2026-08-23);
- issuer recovery: two candidates per leaf, intersection = the pinned key;
  one leaf alone cannot choose; positive control: ST's user CA key is recovered
  from the H573 DUA user leaf, which verifies under it;
- PACK1/PACK2 bytes = leaf public key, signature and serial;
- INSTANCE_ID = 0x01 ‖ SHA-256(IAK);
- IMAGE_TLV_SHA256 = nonced NSPE measurement = recorded build-time measurement;
  boot record TLV = the NSPE entry except the measurement; SIGNER_ID =
  SHA-256(IMAGE_TLV_PUBKEY); image ECDSA signature over the digest;
- closed/live tokens differ only in lifecycle and boot seed; nonced challenge
  = the host nonce recorded in `FINDINGS.md`;
- the SECURED + exact NSPE + fresh-challenge policy for the nonced token;
- ST IAT_Verifier output = this decoder for all three tokens;
- the unchanged `verify_chain.py` (all three tokens; full policy for the
  nonced one) and `recover_issuer.py`.

Negative controls (17, each must be rejected): token payload byte, token
signature byte, token checked with the Figure 7 leaf key, leaf public-key
byte, ST user CA key substituted for the recovered issuer, Figure 7 leaf
signature byte (breaks the intersection), PACK1 public-key byte, recorded
measurement altered against the image TLV, altered expected NSPE reference,
image signature over an altered digest, image public-key TLV byte against
SIGNER_ID, closed token against the retained image reference, TZ-Closed token
against the SECURED predicate, closed token against the host nonce, and
`verify_chain.py` on an altered token, on the TZ-Closed token with
`--require-secured`, and on the closed token with `--expect-nspe`.

Build-time at the original bundle build (not rerunnable here): the plaintext
NSPE measurement with `nspe_measurement.py` and its two controls (a flipped
plaintext byte, 0xFF padding); ST IAT_Verifier decoding; SPE measurement =
IMAGE_TLV_SHA256 of ST's `SecureManagerCore_H573_PROD_FWU_Large_v2.1.0.bin`;
SPE signer at offset 217120 of that file; BL signer at offsets 73343/73462 of
`SecureManagerSMuRoT_H573_PROD_FWU_Large_v2.0.0.bin` (no BL measurement
reference found); NSPE signer key = `SM_Authentication_pub.pem`, byte-identical
in the package ZIP, whose private half ships beside it; PACK1 reconstructs the
leaf via `reconstruct_h5_cert.py`.

Source-level only: the `Stm32SecureManagerVerifier` contract (interop-repo
404be6b), which checks two P-256 signatures over builder-supplied digests and
does not tie the IAK to the leaf or parse the payload.

Not checked: revocation (no CRL or status service is known for this CA); the
official ST CA certificate, its validity, usage and name; IMPLEMENTATION_ID and
HARDWARE_ID against ST reference values; freshness beyond equality with the
recorded nonce (no host log); the installed image for the two earlier tokens;
the full `appli_enc_sign.bin` hash.

## Gaps

The official ST CA certificate is licensed and not held. No IDE-loaded token
was retained. The image is hashed as built, not rebuilt from source.

## Rebuild

```sh
python3 build.py                              # regenerate index.html and decoded/ from these files
python3 build.py --paper ../../../paper       # also re-resolve the figure from the manuscript
```
