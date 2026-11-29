# Code-identity manifest — kiosk image `fa7ba3c6…` (flashed 2026-07-23)

The on-chain `codeId` IS a code hash; this manifest publishes the links from it
down to the APK binary and source. Every hash below was independently
recomputed on 2026-07-24 (not taken from the app's self-report).

## The chain

```
on-chain codeId / verifiedBootHash (Titan M2-signed, allowlisted)
  = fa7ba3c6e6680c9970a7a826cfa54c35d8d6da821f8b07537d5dc86b251c8a5e
  = sha256(vbmeta_a partition bytes)                        [verified: sha256sum vbmeta.img]
      vbmeta commits to the system_a dm-verity hashtree root (SHA256, salt
      31e9460b…, our RSA4096 AVB key) -> every byte of system_a
        system_a contains /system/priv-app/com.edgetee.attest/base.apk
          sha256(base.apk extracted FROM the image via debugfs)
          = b8e1aa42a591561221694556c001ddae50d5b852b47e16fc743781c4832422de
            [matches the apk_hash the app self-reports -- now corroborated]
```

## Inputs (rebuild = `repro/build_image.sh`; 15/15 runs reproduce the hash)

| artifact | sha256 |
|---|---|
| base OS: `bluejay-install-2026052400.zip` (GrapheneOS factory) | `98546e818fa10bce99d7e8f522f40d53251482d14bcf28bd683efea42f923f30` |
| APK: `com.edgetee.attest` base.apk (29,204 B) | `b8e1aa42a591561221694556c001ddae50d5b852b47e16fc743781c4832422de` |
| AVB public key `our_avb_pkmd.bin` (flashed to `avb_custom_key`) | `8cc41c74f9e9c4597ae04f476047c7de40327001c92f03bc8f7a180e57c5de67` |
| output `vbmeta.img` | `fa7ba3c6…` (= the boot hash itself) |

## Source

- APK source: tag **`kiosk-fa7ba3c6`** = commit `590bac0` ("kiosk: attested
  notary UI + loopback TCP API"). Later commits `4380209` + `bde586f` fix the
  ::1-loopback blank kiosk and the UTF-8 body hang — NOT in the flashed image;
  they land with the next rebake (which gets a NEW boot hash + allowlist tx).
- CAVEAT (open item): APK-from-source reproducibility is not yet proven — the
  build signs with the local debug keystore, so third parties verify down to
  the pinned APK *binary*, not source. Closing it needs a deterministic,
  published signing step.

## On-chain

- Verifier `0x78c8c36EbAC7E2c46aF788558141d050Fb823bE8` (Base Sepolia),
  `addAllowedBootHash(0xfa7ba3c6…)` tx
  `cd2bcceba68ba4a2f7f6a4a1d0dfcf10392e123a17518073109e2daff5c58e93`.

## Verify it yourself

```sh
sha256sum out/vbmeta.img                                  # = the on-chain codeId
debugfs -R "dump /system/priv-app/com.edgetee.attest/base.apk /tmp/a.apk" out/system_a.img
sha256sum /tmp/a.apk                                      # = the APK hash
bash build_image.sh <factory_system_a> <apk> <avb_key.pem> <factory_vbmeta> out2/
cmp out/system_a.img out2/system_a.img                    # deterministic rebake
```
