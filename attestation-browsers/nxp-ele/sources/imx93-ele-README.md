# i.MX93 ELE device attestation — live capture

FRDM-IMX93 (i.MX93 rev A1). Mainline U-Boot v2026.04 + our `ele_info`/`ele_attest`
commands (`drivers/misc/imx_ele/ele_api.c` on build host A `<build-dir>/u-boot`).

## Captured 2026-08-26 on real silicon
- `imx93_deadbeef.hex`, `imx93_cafe1234.hex` — two 272-byte ELE device-attestation
  blobs (v2 wire format: `db 02 10 01`, dev_info 92 + dev_addn_info 68 + nonce 16 +
  P-384 sig 96). Same payload, different nonce, different signature. ELE status 0xd6.
- Device: soc_id 0x9300, soc_rev 0xa1, UID 495b294a60864d24… (== ROM SDPS serial),
  oem_srkh all-zero (NXP-open lifecycle), sha_fw non-zero (ELE firmware measured).
- `imx93_ele_signer_p384.pem` — attestation signer pubkey, recovered by ECDSA
  public-key recovery from the two blobs; BOTH signatures verify against it.

## Result: i.MX93 signer != RT1180 signer
The recovered i.MX93 key differs from the RT1180-EVK key
(`rt1180-se051/refs/ca-roots/nxp_ele_attest_root_p384.pem`). Two different NXP ELE
parts → two different token-signing keys ⇒ the key that signs the token is
per-die (or per-family), NOT a single universal root. Chain depth ≥ 2: the
NXP root signs a per-die cert delivered out-of-band (E2GO/product DB), which a
permissionless verifier cannot fetch. Matches the depth-≥2 lean from the
2026-05-20 RT1180 analysis and NXP's own tech-day architecture slide.

## Reproduce
`./recover_verify.py <harness_log_with_two_blobs>` — parses the blobs, recovers
the signer, verifies, compares to RT1180. Validated against the RT1180 captures
in `rt1180-se051/refs/scratch/ele_attest_nonce01_*.hex`.
