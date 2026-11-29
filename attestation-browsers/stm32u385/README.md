# STM32U385 DUA-signed token

`index.html` shows a token that a NUCLEO-U385RG-Q signed on 2026-06-04 with its
ST-provisioned DUA_USER_FU key. Below the paper's microcontroller figure (U385
panel outlined) come the token in CBOR diagnostic notation, the retained
firmware build whose hash the token reports, the device certificate and ST's
CA certificate, the PACK2 system-flash record the certificate is rebuilt from,
and an identity-only package from a second die.

Two things are separate. ST's CA certificate authenticates the device key, so
a verifier can tell that an STM32U375/U385 die signed the token. The software
hash in claim 396 was computed by `measure_firmware()` in our responder
(`stm32u3-dua/firmware-eat/app/Src/main.c`, lines 141–148, called at 197,
written at 104) and handed to the signing call with the rest of the claim map.
It equals the SHA-256 of the retained build, but a program with access to the
same key context could report the same value. No row is green: nothing in this
path measures the application independently of the application.

## Sample

| Item | Value |
| --- | --- |
| EAT die | …105f3a ("board1", UID 100040000f50364343313000). PACK2 and leaf read 2026-06-04 14:31 EDT; EAT, nonce and `proof_bundle.json` written 21:27 EDT; `attest.elf` linked 21:23 EDT |
| Identity-only die | …105f3e, an earlier NUCLEO-U385RG-Q. PACK2 read over SWD 2026-05-27 with no firmware on the chip; no token |

The EAT verifies only under the …105f3a key. The identity package's README
statement that no fresh signature exists applies to die …105f3e only.

What the signature shows: code on die …105f3a, in the security context the
wrapped key was exported for, asked the Key Wrap Engine to sign these bytes.
ST's context binding covers security state, privilege, key usage and read
protection level; it does not name a program. Not shown by this capture: an
independent measurement of the application, the OEMiRoT boot configuration,
option bytes, or who chose the nonce and when (the host program that chose it
and the serial transcript were not retained).

## Files

| Path | Origin in the research repository |
| --- | --- |
| `../../data/stm32u3/{eat_board1.hex,nonce_board1.hex,proof_bundle.json,pack2_board1.bin,dua_fu_leaf_board1.pem}` | same bytes as `stm32u3-dua/host/` |
| `../../data/stm32u3/st_ca_01_root.pem` | ST CA 01 for STM32 User; byte-identical to the STM32CubeU3 file pinned in `sources/` |
| `../../data/stm32u3/{pack2_u385.bin,dua_fu_leaf_u385.pem}` | same bytes as `stm32u3-dua/evidence/` (die …105f3e) |
| `evidence/proof_onchain_fields.json`, `evidence/board1_uid.txt` | `stm32u3-dua/host/` |
| `evidence/firmware/attest-measured-prefix.bin` | derived: `stm32u3-dua/firmware-eat/attest.bin` bytes [0, 62080) = flash [0x08000000, 0x0800f280), the range `measure_firmware()` hashes |
| `evidence/firmware/attest.elf.nm.txt` | derived: `arm-none-eabi-nm attest.elf`, lines for `_sidata`, `_sdata`, `_edata`, `__wrapped_keys_start__` |
| `evidence/firmware/attest.elf.sections.txt` | derived: `arm-none-eabi-objdump -h attest.elf`; the absolute local path objdump printed in its header line is shortened to the repository path |
| `evidence/host/{verify_eat.py,verify_dua.py,reconstruct_cert.py}` | `stm32u3-dua/host/`, unchanged |
| `evidence/identity/{README.md,verify.py,verification_output.txt}` | `stm32u3-dua/evidence/`, unchanged (the 2026-05-27 identity package) |

The whole `attest.bin` has SHA-256
`7be64892e0c096b852cd4f9774e669427fff7d20c29f44c9a698c11df0c977ce`; `check.py`
holds it as a constant. `sources/` holds hash-pinned documentation and code
excerpts (`sources.json` gives origin, URL and revision); `decoded/` holds the
decoder output the page displays.

Excluded: `attest.bin` beyond the measured prefix (the `.wrapped_keys` section
at 0x080ff000 holds the DHUK-wrapped DUA key blob) and `attest.elf` (same
section); all `Wrapped_Keys/` directories and `oemirot_keys_*` (never read);
`data/stm32u3/{dua_fu_leaf_u3c5.pem,u3c5-root.pem}` (STM32U3C5, a different
part and CA); `stm32u3-dua/host/dua_fu_leaf.pem` (die …afa2, the U3C5, rebuilt
with the U375/U385 template; not a U385 certificate).

## Checks

```sh
python3 check.py            # needs cbor2, cryptography and openssl
python3 check.py --crypto
```

The baseline checks the page against its files (embedded model, figure,
decoder-output and evidence hashes, annotation paths, pinned source excerpts)
and re-decodes the EAT, PACK2 record, image prefix and both certificate views
into the displayed trees.

`--crypto` executes:

- rebuild of both leaves from their PACK2 dumps with the unchanged
  `reconstruct_cert.py` and the pinned `stm32_cert.c` template, byte for byte;
- both leaves → ST CA 01 for STM32 User (raw r‖s signatures re-encoded, issuer
  links, CA flags, validity at the capture dates, root SHA-256 pin, root bytes
  = STM32CubeU3 file);
- the EAT's ES256 signature under the …105f3a key; claim 10 = the retained
  nonce; claim 256 = `board1_uid.txt`;
- claim 396 = SHA-256 of the retained measured prefix;
- the unchanged `verify_eat.py`, which must reproduce `proof_bundle.json`, and
  the identity package's unchanged `verify.py` (run with `../../data/stm32u3/`
  as its working directory), whose output must equal `verification_output.txt`;
- `proof_onchain_fields.json` against the EAT and PACK2;
- a Python rendering of `Stm32DuaVerifier._verifyProof`, plus three gap
  demonstrations: it accepts a substituted measurement, a substituted nonce,
  and a non-ST key under an allowed root fingerprint.

Negative controls (14, each rejected): EAT payload byte, EAT signature byte,
EAT checked with the …105f3e key, EAT checked with board1's DUA_USER_LU key,
leaf public-key byte, PACK2 public-key byte then rebuilt, different root pin,
altered expected nonce, image-prefix byte against the measurement, altered
expected measurement, `verify_eat.py` on an altered token, `verify_eat.py` with
a wrong nonce, contract emulation with a flipped signature, contract emulation
with an unlisted root.

Build-time at the original bundle build (not rerunnable here, because
`attest.bin`/`attest.elf` are not kept): slicing the measured prefix and
extracting the symbol and section lines; confirming the `stm32u3-dua/host/`
copies are byte-identical to the `data/stm32u3/` files.

Source-level only: `Stm32DuaVerifier` and `TEEBridge` Solidity (quoted; the EVM
was not run).

Not checked: EVM execution of `Stm32DuaVerifier`/`TEEBridge`; freshness (who
chose `nonce_board1.hex`); a rebuild of `attest.bin` from source; which code
actually ran (the claim is self-reported); OEMiRoT configuration and RDP/TZEN
option bytes; the DUA_USER_LU chain; revocation (neither certificate names a
CRL or OCSP location).

`decode.py` is a repository decoder, not an ST tool.

## Rebuild

```sh
python3 build.py                              # regenerate index.html and decoded/ from these files
python3 build.py --paper ../../../paper       # also re-resolve the figure from the manuscript
```
