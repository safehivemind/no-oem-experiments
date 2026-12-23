# Paper claims and their evidence

Generated from [claims.json](claims.json) by `tools/claims_md.py`; edit the JSON, not this file. Claims of *No-OEM: Decentralized Confidential Computing with Commodity Devices* (FC 2027, paper #241); source: author Overleaf repository, camera-ready commit 0f4f29d (0f4f29dfed3a8e61fd7b2d41523cbcf8e22f2eb4); short = main.tex (FC 2027 short paper), full = full.tex; file:line refer to that tree. Section numbers: full version. The FC 2027 short paper has §1 Introduction, §2 Background, §3 The No-OEM framework, §4 Smartphones, §5 Microcontrollers (§5.3 Other microcontrollers), §6 Implementation, §7 Conclusion and Discussion, and no appendices; it omits the full version's §4.3 and §6.

## The 17 devices and instances our captures come from, with their recorded versions

Every value below is read from the file named in the last column; a blank cell means the repository records no value. Serial numbers are omitted.

| Device | Model | Silicon | Firmware / OS | Captured | Data | Recorded in |
|---|---|---|---|---|---|---|
| Google Pixel 6a, run phone | bluejay |  | owner-signed image, boot hash d22a2cf7…, verified boot yellow, locked; KeyDescription osPatchLevel 2026-09 | 2026-09-24 | `data/run/` `data/pixel/runtime-v4/` `data/pixel/helios-gate-v4-run/` | `data/pixel/helios-gate-v4-run/transcript-excerpt.json` (line 43: getprop "1 / 1 / yellow / d22a2cf7…"); `data/run/pixel-measured-admission-v4.json` (admission.proof: Key Attestation chains (KeyDescription decoded: osVersion 170000, osPatchLevel 202609)) |
| Google Pixel 6a, §4.1 capture | bluejay |  | owner-signed image on GrapheneOS 2026081300 (CP2A.260705.006), VBMeta digest 485bd440…, yellow, locked; osPatchLevel 2026-08 | 2026-09-03 | `data/pixel/measured-supervisor/` `attestation-browsers/pixel6a/` | `attestation-browsers/pixel6a/decoded/vbmeta-v4.avbtool.txt` (line 13: boot fingerprint); `data/pixel/measured-supervisor/chain.pem` (KeyDescription (decoded): osPatchLevel 202608, creationDateTime 2026-09-03T19:23:51Z) |
| Google Pixel phones, earlier captures (challenges name a Pixel 6 and a Pixel 6a; stock green, GrapheneOS yellow and orange) |  |  | Android 16, patch levels 2025-07 to 2026-06 per KeyDescription; units are not distinguished in the evidence | 2026-05-20, 2026-07-12 | `data/pixel/certificates/` | `data/pixel/certificates/` (KeyDescription osVersion/osPatchLevel per chain (decoded)) |
| Google Pixel 6a, MEE benchmark | bluejay |  | stock Android 16, google/bluejay/bluejay:16/CP1A.260305.018/14887507:user/release-keys | 2026-12-10 | `data/pixel/mee-bench2/` | `data/pixel/mee-bench2/2026-12-10-pixel6a/env.txt` (lines 2-3: ro.product.device, ro.build.fingerprint) |
| Google Pixel 9 Pro | caiman |  | Android 16, flash.locked = 1, verifiedbootstate = green; host build not recorded | 2026-06-02 | `data/pixel/pvm-pixel9pro/` | `data/pixel/pvm-pixel9pro/transcript-excerpt.json` (line 18: getprop output) |
| Silicon Labs SiXG301 Explorer Kit (BRD2719A, README) | SiMG301M104LIL | die revision B0 | SE firmware 3.3.2 (token PRoT version 30030302), SE ROM 5.3; lifecycle 0x4001 (June, 22 Sept, 10 Dec) and 0x3001 (run) | 2026-06-12, 2026-08-09, 2026-09-22, 2026-09-24, 2026-12-10 | `data/silabs/` `attestation-browsers/silabs-simg301/` `attestation-browsers/silabs-finality/` | `data/silabs/identity/device-info.txt` (lines 1-2); `data/silabs/identity/security-status.txt` (lines 1-2); `attestation-browsers/silabs-simg301/decoded/psa-iat.diag.txt` (line 12: lifecycle 16385; line 18: PRoT version "30030302"); `data/run/silabs-measured-pins-v4.json` (line 6: "lifecycle": 12289); `attestation-browsers/silabs-simg301/README.md` (line 20: board) |
| NXP MIMXRT1180-EVK (RT1189) | i.MX RT1189 | soc_id 0x1180, soc_rev 0xC000 | ELE FWVER 9010010 | 2026-05-17, 2026-09-24 | `data/nxp/evk/` `data/nxp/key-export/` | `attestation-browsers/nxp-ele/decoded/rt1189.txt` (lines 6-7); `data/nxp/key-export/evk-pubexp.log` (line 33); `attestation-browsers/nxp-ele/README.md` (line 33: board, date) |
| NXP FRDM-IMXRT1186 | i.MX RT1186 | soc_id 0x1180, soc_rev 0xC000 (report bytes 4-7) | ELE FWVER 9010010 | 2026-09-13, 2026-09-24 | `data/nxp/frdm-rt1186/` `data/nxp/key-export/` | `data/nxp/frdm-rt1186/a.hex` (bytes 4-7); `data/nxp/key-export/frdm-pubexp.log` (line 33); `attestation-browsers/nxp-ele/README.md` (line 34: board, date) |
| NXP FRDM-IMX93 | i.MX 93 | soc_id 0x9300, soc_rev 0xA100 (README: rev A1) | ELE sha_fw = firmware container record (no version number in the report) | 2026-08-26 | `data/nxp/imx93/` | `attestation-browsers/nxp-ele/decoded/imx93.txt` (lines 6-7); `attestation-browsers/nxp-ele/README.md` (line 32) |
| ST NUCLEO-U385RG-Q (two STM32U385 dies) | STM32U385 |  | our attest.bin responder; no ST firmware or ROM version recorded | 2026-05-27, 2026-06-04 | `data/stm32u3/` `attestation-browsers/stm32u385/` | `data/stm32u3/u385_identity_bundle.json` (line 2: "NUCLEO-U385RG-Q, read over SWD 2026-05-27"); `attestation-browsers/stm32u385/README.md` (lines 23-24) |
| ST STM32H573I-DK | STM32H573 |  | Secure Manager SPE 2.1.0, bootloader 2.0.0, NSPE 1.0.0 (signed token) | 2026-08-23 | `data/stm32h573/` `attestation-browsers/stm32h573/` | `attestation-browsers/stm32h573/evidence/nonced.st-iat-verifier.txt` (lines 13, 20, 27: SW_COMPONENT_VERSION); `attestation-browsers/stm32h573/README.md` (line 28: board) |
| Mac mini, M4 Pro (README prose; not in the signed evidence) |  |  | macOS 27.0 (26A428), App Attest leaf extension 1.2.840.113635.100.8.7 | 2026-09-16, 2026-09-22 | `data/macos/` `attestation-browsers/macos-app-attest/` `attestation-browsers/macos-custody/` `attestation-browsers/mac-dstack-transfer/` | `attestation-browsers/macos-app-attest/decoded/certificate-chain.openssl.txt` (lines 41-55); `attestation-browsers/macos-app-attest/README.md` (line 27) |
| iPhone (model not recorded) |  |  | iOS 27.2 beta, build 24B5089g (signed leaf) | 2026-09-23, 2026-09-24 | `data/ios/iphone-20260923/` `attestation-browsers/ios-app-attest/` | `data/ios/os_version-output.jsonl` (lines 1-5) |
| iPhone XS (iPhone11,2, RESULTS prose) | iPhone11,2 |  | iOS 18.5, build 22F75 (signed leaf) | 2026-10-05 | `data/ios/iphone-20261005-xs18/` | `data/ios/os_version-output.jsonl` (line 6); `data/ios/iphone-20261005-xs18/RESULTS.md` (line 22) |
| dstack TDX CVM on Phala Cloud (prod7, US-WEST-1, tdx.small) |  | FMSPC 20A06F000000; one PCK certificate across the four quotes | dstack 0.5.8, OS image hash 6427f4f5… | 2026-09-16, 2026-09-23, 2026-09-24 | `data/dstack/` `attestation-browsers/intel-tdx/` | `data/dstack/tdx-sample-20260923/capture.json` (line 14: instance_type; line 15: os_image; line 16: node); `data/dstack/live-20260923/intel-collateral.json` (tcb_info fmspc); `data/run/dstack-measured-pins-v4.json` (line 18: os_image_hash) |
| SGX server (host not recorded), Gramine demo |  | FMSPC 00906EA10000 | quote v3, ECDSA P-256; PCK certificate notBefore 2023-11-10 | 2024-08 | `data/sgx/gramine-rsademo-2024/` | `data/sgx/gramine-rsademo-2024/quote.hex` (embedded PCK leaf certificate: notBefore 2023-11-10 17:17:04 UTC); `data/index.json` (data/sgx/gramine-rsademo-2024/* origin and scope) |
| GitHub Actions organization larger runners (Team plan), ordinary hosted pool as baseline |  |  | GitHub ubuntu-latest / ubuntu-24.04 images, custom images shimB and the daemon variant | 2026-08-20, 2026-08-21, 2026-08-23 | `attestation-browsers/github-actions/` | `attestation-browsers/github-actions/README.md` (lines 4, 31-37: runs, plan, dates) |

## 46 of 143 claims are checked by a script; 3 rest on observations with no file here

| Status | Claims | Meaning |
|---|---|---|
| checked-by-script | 46 | a committed script, run for this ledger on 2026-12-10, verifies the stated value against device-signed evidence or the SHA-256-pinned RPC tape of the run (tape consistency, not canonical inclusion) |
| recorded-log | 40 | retained host-side logs, transcript excerpts, result tables, build notes or source code show the value; a script may parse or recompute them, but nothing device-signed or hash-pinned to the chain authenticates the observation |
| documentation-cited | 43 | rests on the cited vendor or third-party documents |
| reported-without-artifact | 3 | an observation with no retained file in this repository |
| argued-only | 11 | design, proposal or limitation; nothing was run |

| Basis | Claims | Meaning |
|---|---|---|
| device | 47 | captured from a device or instance we held (devices[]) |
| documentation | 38 | vendor documentation (references{}) |
| both | 28 | a device capture read against vendor documentation |
| none | 30 | neither (a design statement or a count over our own records) |

Check commands run from the repository root in the venvs of README.md (`tools/requirements-verify.txt`, `tools/requirements-data.txt`, `attestation-browsers/requirements.txt`). `verify.py` exits 2 (INCOMPLETE) and `verify_data.py` exits 2 (PARTIAL) by design; read the named check lines.

## Observations that would refute the headline claims

- **H1** (checked-by-script): A capture from the stated configuration (owner-keyed relocked Pixel; SiMG301 with owner boot key) whose chain does not verify to the published Google or Silicon Labs root, or whose reported boot or ARoT hash differs from the hash recomputed from the retained image.
- **H2** (documentation-cited): A public, unlicensed download of the ST initial-attestation CA certificate for the H573, or an NXP-published certificate or record authenticating the ELE report signer, or an ELE report field that measures the host image.
- **H3** (checked-by-script): tools/verify.py reports FAIL on any listed check, or a re-read with --live --rpc through an independent Sepolia provider disagrees with the recorded tape.
- **H4** (recorded-log): A device listed in CLAIMS.md whose captures in data/ are not signed by that device class (a certificate chain to another vendor root, or a token that fails its page check).
- **H5** (argued-only): Not falsifiable as written; it states a limitation.

## Headline claims (abstract, introduction, conclusion)

| Id | Where | Claim (verbatim, first location) | Status | Basis | Check |
|---|---|---|---|---|---|
| H1 | both: `sections/abstract.tex:5`<br>both: `sections/introduction.tex:65`<br>full: `sections/discussion.tex:28` | there are several promising options, including Pixel phones and Silicon Labs microcontrollers | checked-by-script | both: pixel6a-capture, simg301 · android-attestation, android-avb, silabs-series3-eat, silabs-ca | `python3 attestation-browsers/pixel6a/check.py --crypto`<br>`python3 attestation-browsers/silabs-simg301/check.py --crypto`<br>`python3 tools/verify_data.py` (`pixel.capture-bindings`, `silabs.identity`) |
| H2 | both: `sections/abstract.tex:5`<br>both: `sections/introduction.tex:64` | others have barriers such as certificates kept behind an NDA or other license | documentation-cited | both: h573dk, rt1189-evk, frdm-rt1186, frdm-imx93, u385 · st_um3254, nxp_rm00284, nxp-rt1180-sesip, st-u385-iat | `python3 attestation-browsers/stm32h573/check.py --crypto`<br>`python3 attestation-browsers/nxp-ele/check.py --crypto`<br>`python3 attestation-browsers/stm32u385/check.py --crypto` |
| H3 | both: `sections/abstract.tex:6`<br>full: `sections/discussion.tex:32` | a Pixel phone, a Silicon Labs microcontroller, and a TDX virtual machine can join | checked-by-script | device: pixel6a-run, simg301, tdx-phala | `python3 tools/verify.py` (`run.archive.run_identity`, `run.archive.six_directed_transcripts`, `run.archive.peer[*]_signature`, `run.archive.peer[*]_acceptance_math`, `run.archive.claim[*]`, `run.archive.scope_action[*]`, `run.archive.graffiti[*]_signatures`) |
| H4 | both: `sections/introduction.tex:63` | trying out the attestation features on development boards and used phones | recorded-log | device: pixel6a-run, pixel6a-capture, pixel-earlier, pixel6a-mee, pixel9pro, simg301, rt1189-evk, frdm-rt1186, frdm-imx93, u385, h573dk, mac, iphone-27, iphone-xs, tdx-phala, sgx-2024 | `python3 tools/verify_data.py` (`inventory`) |
| H5 | full: `sections/discussion.tex:34-35` | The remaining gap is protection against an operator with physical custody, which we compare across platforms but do not prove | argued-only | none | — |

## §3 No-OEM requirements and threat model

| Id | Where | Claim (verbatim, first location) | Status | Basis | Check |
|---|---|---|---|---|---|
| F1 | both: `sections/no-oem-framework.tex:23` | These limits translate into four requirements for an attestation platform. | argued-only | none | — |
| F2 | full: `sections/no-oem-framework.tex:40-41`<br>full: `sections/no-oem-framework.tex:42-44` | Intel licenses the output of its provisioning service | documentation-cited | documentation · intel-pcs-terms, st-cubeu3-certs-license | — |
| F3 | full: `sections/no-oem-framework.tex:68-69`<br>full: `sections/no-oem-framework.tex:70-71`<br>full: `sections/no-oem-framework.tex:71-72` | memory-bus interposers have recovered secrets from SGX, TDX, and SEV-SNP | documentation-cited | documentation · seto2025wiretap, chuang2026tee, demeulemeester2026batteringram, intel-memprot | — |
| F4 | full: `sections/no-oem-framework.tex:102-103` | The network key is meant to remain in volatile memory; after a restart, a member needs fresh admission and a surviving holder to recover it | argued-only | none | `contracts/application/DemoV1.sol` |
| F5 | short: `sections/intel-progression.tex:75`<br>full: `sections/no-oem-framework.tex:134-135` | In some cases, software efforts can make up for limitations in the original provider. | argued-only | none · automata-pccs, kelkar2024completeknowledge, austgen2024liquefaction | — |

## §3 Intel SGX and TDX history and memory protection

| Id | Where | Claim (verbatim, first location) | Status | Basis | Check |
|---|---|---|---|---|---|
| I1 | short: `sections/intel-progression.tex:32-34`<br>full: `sections/intel-progression.tex:6` | Intel's Data Center Attestation Primitives (DCAP) now let third parties verify SGX and TDX quotes against Intel-issued collateral without … | documentation-cited | both: tdx-phala, sgx-2024 · costan2016intel, scarlata2018supporting, intel-tdx-dcap-quote | `python3 tools/verify_sgx_quote.py --verified-at 1790267200`<br>`python3 tools/verify.py` (`participants.dstack.quote`) |
| I2 | short: `sections/intel-progression.tex:72`<br>full: `sections/intel-progression.tex:59-60` | Interposers on the memory bus have broken TDX's deterministic memory encryption | documentation-cited | documentation · chuang2026tee, seto2025wiretap | — |
| I3 | full: `sections/intel-progression.tex:68`<br>short: `sections/intel-progression.tex:72` | Intel's Platform Ownership Endorsement offers | documentation-cited | documentation · rezabek2025proof, intel-platform-ownership | — |

## Table 1 cells, one or two claims per configuration row

| Id | Where | Claim (verbatim, first location) | Status | Basis | Check |
|---|---|---|---|---|---|
| T1a | both: `table/table.tex:30` | TDX DCAP & \ctxYes & \ctxYes | checked-by-script | both: tdx-phala · intel-tdx-dcap-quote | `python3 attestation-browsers/intel-tdx/check.py --crypto`<br>`python3 tools/verify.py` (`participants.dstack.quote`)<br>`python3 tools/verify_data.py` (`dstack.identity-chain`) |
| T1b | both: `table/table.tex:30` | TDX DCAP & \ctxYes & \ctxYes | documentation-cited | documentation · docs-intel-tdx-module-15, intel-tdx-dcap-quote, chuang2026tee | — |
| T2a | both: `table/table.tex:31` | Pixel 6a custom OS & \ctxYes & \ctxYes | checked-by-script | both: pixel6a-capture, pixel6a-run · android-attestation, android-avb | `python3 attestation-browsers/pixel6a/check.py --crypto`<br>`python3 tools/verify_data.py` (`pixel.capture-bindings`)<br>`python3 tools/verify.py` (`run.archive.claim[pixel]`) |
| T2b | both: `table/table.tex:31` | Pixel 6a custom OS & \ctxYes & \ctxYes | documentation-cited | documentation · android-devicepolicy, android-keystore, nscib-2300073-01, google-pixel-certs, android-keyattestation-verify | `data/pixel/roots.json` |
| T3a | both: `table/table.tex:32` | SiMG301 & \ctxYes & \ctxYes | checked-by-script | both: simg301 · silabs-series3-eat | `python3 attestation-browsers/silabs-simg301/check.py --crypto`<br>`python3 tools/verify_data.py` (`silabs.identity`)<br>`python3 tools/verify.py` (`run.archive.claim[silabs]`) |
| T3b | both: `table/table.tex:32` | SiMG301 & \ctxYes & \ctxYes | recorded-log | both: simg301 · psa-series3-secure-vault, sesip-silabs-series3, silabs-an1504, silabs-ca | `data/silabs/identity/security-status.txt`, `attestation-browsers/silabs-simg301/decoded/psa-iat.diag.txt` |
| T4a | both: `table/table.tex:48`<br>both: `table/table.tex:33` | HW, hardware tested | checked-by-script | both: sgx-2024 · intel-tdx-dcap-quote | `python3 tools/verify_sgx_quote.py --verified-at 1790267200` |
| T4b | both: `table/table.tex:33` | Server SGX DCAP & \ctxYes & | documentation-cited | documentation · scarlata2018supporting, chuang2026tee | — |
| T5 | both: `table/table.tex:34` | SEV-SNP VCEK & & | documentation-cited | documentation · docs-amd-snp-abi, docs-amd-vcek-kds, cmvp-5085 | — |
| T6 | both: `table/table.tex:35` | AMD Pluton TPM & & | documentation-cited | documentation · docs-ms-pluton-tpm, docs-ms-pluton-blog, docs-ms-tpm-roots, docs-ms-tpm-attestation | — |
| T7a | both: `table/table.tex:36` | STM32H573 SM & \ctxYes & | checked-by-script | both: h573dk · st_um3254 | `python3 attestation-browsers/stm32h573/check.py --crypto`<br>`python3 tools/verify_data.py` (`stm32h573.signatures`) |
| T7b | full: `table/table.tex:55`<br>both: `table/table.tex:36` | H573, certified with Secure Manager | recorded-log | both: h573dk · psa-st-secure-manager, st_um3254 | `attestation-browsers/stm32h573/evidence/nonced.st-iat-verifier.txt` |
| T8a | both: `table/table.tex:37` | STM32U385 DUA & \ctxYes & | checked-by-script | both: u385 · st-u385-iat, st_an6278 | `python3 attestation-browsers/stm32u385/check.py --crypto`<br>`python3 tools/verify_data.py` (`stm32u3.signatures`) |
| T8b | full: `table/table.tex:55`<br>both: `table/table.tex:37` | U385, a hardware-only certificate for silicon revision X whose scope excludes attestation code | documentation-cited | both: u385 · psa-st-u385, sesip-st-u385-st | — |
| T9a | both: `table/table.tex:39` | macOS 27 App Attest & \ctxYes & | checked-by-script | both: mac · apple-appattest | `python3 attestation-browsers/macos-app-attest/check.py --crypto`<br>`python3 tools/verify_data.py` (`macos.cdhash`)<br>`python3 attestation-browsers/mac-dstack-transfer/check.py --crypto` |
| T9b | both: `table/table.tex:39` | macOS 27 App Attest & \ctxYes & | documentation-cited | documentation · docs-apple-platform-security, cmvp-5305, cmvp-5306 | — |
| T10 | both: `table/table.tex:40` | iOS 27 App Attest & \ctxYes & | checked-by-script | both: iphone-27 · apple-appattest | `python3 attestation-browsers/ios-app-attest/check.py --crypto`<br>`python3 -I data/ios/iphone-20260923/replay.py --at-time 1790209000` |
| T11 | both: `table/table.tex:41` | Client SGX EPID & & | documentation-cited | documentation · scarlata2018supporting, docs-intel-ias-api | — |
| T12 | both: `table/table.tex:42` | Play Integrity & & | documentation-cited | documentation · docs-play-integrity-classic, play-integrity-verdicts | — |
| T13 | both: `table/table.tex:43` | Sphere MT3620 & & | documentation-cited | documentation · docs-ms-sphere-retirement, docs-ms-sphere-certs | — |

## §4.1 Google Pixel: attestation of an owner-keyed boot image

| Id | Where | Claim (verbatim, first location) | Status | Basis | Check |
|---|---|---|---|---|---|
| P1 | full: `sections/exposition-pixel.tex:9` | Android Verified Boot then reports yellow for that owner-signed image | documentation-cited | documentation · android-verifiedboot, grapheneos-install | — |
| P2 | short: `sections/exposition-pixel.tex:66`<br>full: `sections/exposition-pixel.tex:15` | The boot hash does not cover apps installed after boot | documentation-cited | documentation · android-avb, docs-aosp-avb-readme | — |
| P3 | full: `sections/exposition-pixel.tex:35`<br>short: `sections/exposition-pixel.tex:46-47` | appraising a chain offline needs no per-check manufacturer call | documentation-cited | both: pixel6a-capture · android-attestation, android-keyattestation-verify | `python3 attestation-browsers/pixel6a/check.py --crypto` |
| P4 | full: `sections/exposition-pixel.tex:35` | Our phones' chains end in Google's 2016 root certificate, which expired on 24 May 2026, before our run | checked-by-script | both: pixel6a-run, pixel6a-capture · android-keyattestation-verify | `python3 attestation-browsers/pixel6a/check.py --crypto`<br>`python3 tools/verify.py` (`run.archive.claim[pixel]`) |
| P5 | full: `sections/exposition-pixel.tex:61` | Our Pixel~6a ran an image we built, signed with our own AVB key, then relocked. The attestation we captured reported a StrongBox key | checked-by-script | device: pixel6a-capture | `python3 attestation-browsers/pixel6a/check.py --crypto`<br>`python3 tools/verify_data.py` (`pixel.capture-bindings`) |
| P6 | full: `sections/exposition-pixel.tex:78-79` | its attestation call returned unsupported on our stock Pixel~9~Pro | recorded-log | device: pixel9pro | `python3 tools/verify_data.py` (`pixel.pvm-log`) |
| P7 | full: `sections/exposition-pixel.tex:93` | our custom-OS capture did not exercise that path | documentation-cited | documentation · android-devicepolicy | — |
| P8 | full: `sections/exposition-pixel.tex:99`<br>short: `sections/exposition-pixel.tex:68` | bytes: replacement code admitted under the same identity can retain access | documentation-cited | documentation · android-keystore | — |
| P4b | full: `sections/exposition-pixel.tex:35` | Our verifiers pin the key and check revocation against the status list fetched on the day of the run | recorded-log | both: pixel6a-run · android-keyattestation-verify | `python3 tools/verify.py --live --rpc YOUR-SEPOLIA-RPC` (`participants.pixel.admission`) |

## §4.3 Google Play Integrity: no code hash in the verdict

| Id | Where | Claim (verbatim, first location) | Status | Basis | Check |
|---|---|---|---|---|---|
| P9 | full: `sections/outline.tex:40-41` | Play Integrity reports an app's signing certificate and version, but no code hash | documentation-cited | documentation · play-integrity-verdicts | — |
| P10 | full: `sections/outline.tex:41-42` | A TEE that already meets our admission requirements could bootstrap this interface | argued-only | none | — |

## §4.2 Apple App Attest: the CDHash in iOS 27 and macOS 27 evidence

| Id | Where | Claim (verbatim, first location) | Status | Basis | Check |
|---|---|---|---|---|---|
| A1 | full: `sections/exposition-app-attest.tex:23` | current code-directory hash (CDHash) to enrollment and assertions | checked-by-script | device: iphone-27, mac | `python3 attestation-browsers/ios-app-attest/check.py --crypto`<br>`python3 attestation-browsers/macos-app-attest/check.py --crypto`<br>`python3 tools/verify_data.py` (`macos.cdhash`) |
| A2 | full: `sections/exposition-app-attest.tex:19` | one iPhone on an iOS~27.2 beta, build 24B5089g, and | checked-by-script | device: iphone-27, mac | `python3 -I data/ios/os_version.py`<br>`python3 attestation-browsers/ios-app-attest/check.py --crypto` |
| A3 | full: `sections/exposition-app-attest.tex:21` | with value \texttt{CDhash}, read from our profile | checked-by-script | device: iphone-27, mac | `python3 attestation-browsers/macos-app-attest/check.py --crypto` |
| A4 | full: `sections/exposition-app-attest.tex:26-27` | established that the value is the full SHA-256 hash of the CodeDirectory | checked-by-script | device: mac, iphone-27 · apple-codesigning-hashes, hellas-appattest-code | `python3 attestation-browsers/macos-app-attest/check.py --crypto`<br>`python3 attestation-browsers/ios-app-attest/check.py --crypto` |
| A5 | full: `sections/exposition-app-attest.tex:33-34` | a replacement build reused the key, while its next assertion reported the replacement CDHash; an approved-hash policy rejected it | checked-by-script | device: iphone-27, mac | `python3 attestation-browsers/ios-app-attest/check.py --crypto`<br>`python3 attestation-browsers/macos-app-attest/check.py --crypto`<br>`python3 -I data/ios/iphone-20260923/replay.py --at-time 1790209000` |
| A6 | full: `sections/exposition-app-attest.tex:35` | On iOS~18.5 the reported cdHash lies outside the signed data | checked-by-script | device: iphone-xs | `python3 attestation-browsers/ios-app-attest/check.py --crypto`<br>`python3 -I data/ios/iphone-20261005-xs18/replay.py --at-time 1791227400` |
| A7 | full: `sections/exposition-app-attest.tex:24` | Apple's public validation guide does not describe these fields | documentation-cited | documentation · hellas-appattest-code | — |
| A8 | full: `sections/exposition-app-attest.tex:44-45` | The Team ID identifies the signer but need not decide admission. | argued-only | none · apple-registered-devices | — |
| A9 | full: `sections/exposition-app-attest.tex:46` | that ticket identifies code hashes but does not replace a fresh App Attest assertion | documentation-cited | documentation · apple-notarization, apple-codesigning-hashes | — |

## §5.1 Silicon Labs SiMG301: a measured application under a public chain

| Id | Where | Claim (verbatim, first location) | Status | Basis | Check |
|---|---|---|---|---|---|
| S1 | full: `sections/exposition-silabs.tex:4`<br>short: `sections/exposition-silabs.tex:39` | at the same Secure Engine firmware version as our board, was certified at Level~4 | recorded-log | both: simg301 · psa-series3-secure-vault | `python3 attestation-browsers/silabs-simg301/check.py --crypto` |
| S2 | full: `sections/exposition-silabs.tex:10`<br>short: `sections/exposition-silabs.tex:53` | That certificate is the first of four X.509 certificates in a chain | checked-by-script | both: simg301 · silabs-series3-identity, silabs-ca | `python3 attestation-browsers/silabs-simg301/check.py --crypto`<br>`python3 tools/verify_data.py` (`silabs.identity`) |
| S3 | full: `sections/exposition-silabs.tex:10` | but our board's tokens carried 0x01 followed by the SHA-256 of the certified public key | checked-by-script | both: simg301 · silabs-series3-eat | `python3 attestation-browsers/silabs-simg301/check.py --crypto` |
| S4 | full: `sections/exposition-silabs.tex:17` | are irreversible one-time-programmable settings~\cite{silabs-boot-process}; after setting them | documentation-cited | both: simg301 · silabs-boot-process | `python3 attestation-browsers/silabs-simg301/check.py --crypto` |
| S5 | full: `sections/exposition-silabs.tex:26`<br>short: `sections/exposition-silabs.tex:60` | AN1504 describes the wrapping key as device-unique and names no dependence on the application image | documentation-cited | documentation · silabs-an1504 | — |
| S6 | full: `sections/exposition-silabs.tex:31`<br>full: `sections/exposition-silabs.tex:31`<br>short: `sections/exposition-silabs.tex:52` | whose tokens report lifecycle 0x4001, a debug state | checked-by-script | device: simg301 | `python3 attestation-browsers/silabs-simg301/check.py --crypto`<br>`python3 tools/verify_data.py` (`silabs.identity`) |
| S7 | full: `sections/exposition-silabs.tex:29` | The application notes and certificates are public downloads | documentation-cited | documentation · silabs-ca, silabs-an1268 | — |
| S8 | full: `sections/no-oem-framework.tex:107-108`<br>full: `sections/exposition-silabs.tex:26`<br>short: `sections/exposition-silabs.tex:60` | Our Silicon Labs firmware departed from this: it kept its keys in persistent storage wrapped by the Secure Engine | recorded-log | both: simg301 · silabs-an1504 | `python3 tools/check_silabs_custody.py [--image <admitted or rebuilt s37> [--unsigned] [--elf <out>]]`<br>`python3 tools/verify.py` (`builds.silabs.custody_source`, `run.graffiti[2]_signatures`, `run.graffiti[2]_category_commitment`, `run.graffiti[2]_overall_commitment`)<br>`python3 tools/verify.py --silabs-image <s37> (PASS with the admitted or a matching rebuilt image; MISSING without one)` (`builds.silabs.admitted_image`) |

## §5.2 NXP EdgeLock: signer-only reports with no published endorsement

| Id | Where | Claim (verbatim, first location) | Status | Basis | Check |
|---|---|---|---|---|---|
| N1 | full: `sections/exposition-nxp.tex:12`<br>short: `sections/exposition-nxp.tex:30` | The report therefore identifies the authorized code signer but contains no measurement of the OEM application image | checked-by-script | both: rt1189-evk, frdm-rt1186, frdm-imx93 · nxp_rm00284, nxp-rt1180-sesip | `python3 attestation-browsers/nxp-ele/check.py --crypto` |
| N2 | full: `sections/exposition-nxp.tex:17`<br>short: `sections/exposition-nxp.tex:36` | We recovered the signer public keys from reports on all three boards and verified the signatures | checked-by-script | device: rt1189-evk, frdm-rt1186, frdm-imx93 | `python3 attestation-browsers/nxp-ele/check.py --crypto`<br>`python3 tools/verify_data.py` (`nxp.signer-recovery`) |
| N3 | full: `sections/exposition-nxp.tex:21` | tried public-key export on both RT1180 boards | recorded-log | device: rt1189-evk, frdm-rt1186 · nxp-ele-source, nxp-spsdk | `python3 tools/verify_data.py` (`nxp.key-export-logs`) |
| N4 | full: `sections/exposition-nxp.tex:21` | the device-specific documentation routes led to FAE or sales contacts | documentation-cited | documentation · nxp-ug10189 | `attestation-browsers/nxp-ele/sources/database-access-investigation.md` |
| N5 | full: `sections/exposition-nxp.tex:25` | do not establish a binding to one exact host application image | documentation-cited | documentation · nxp_rm00284 | — |

## §5.3 STMicroelectronics: U385 self-reported hash, H573 licensed CA

| Id | Where | Claim (verbatim, first location) | Status | Basis | Check |
|---|---|---|---|---|---|
| ST1 | full: `sections/outline.tex:72` | reports shipping over 13 billion STM32 microcontrollers | documentation-cited | documentation · st-stm32-family | — |
| ST2 | full: `sections/outline.tex:74-76`<br>short: `sections/outline.tex:88-89` | we verified a token and a public device-certificate chain, but application code supplies the reported hash | checked-by-script | both: u385 · st-u385-iat, st_an6278 | `python3 attestation-browsers/stm32u385/check.py --crypto`<br>`python3 tools/verify_data.py` (`stm32u3.signatures`) |
| ST3 | full: `sections/outline.tex:77-78`<br>short: `sections/outline.tex:92` | Secure Manager reported a hash matching our installed image | checked-by-script | device: h573dk · st_um3254 | `python3 attestation-browsers/stm32h573/check.py --crypto` |
| ST4 | full: `sections/outline.tex:78-79`<br>short: `sections/outline.tex:92-94` | ST distributes the CA certificate needed to authenticate its signing key under license | documentation-cited | documentation · st_um3254 | `attestation-browsers/stm32h573/` |
| ST5 | full: `sections/outline.tex:80`<br>full: `sections/exposition-st.tex:63-64` | We recovered the H573 issuer's public key from two certificate signatures | checked-by-script | device: h573dk · st_um3254 | `python3 attestation-browsers/stm32h573/check.py --crypto`<br>`python3 tools/verify_data.py` (`stm32h573.signatures`) |

## App. D STM32 details: measurement, issuer-key recovery and key derivation

| Id | Where | Claim (verbatim, first location) | Status | Basis | Check |
|---|---|---|---|---|---|
| ST6 | full: `sections/exposition-st.tex:17` | Our responder follows that arrangement and hashes its own flash. | checked-by-script | both: u385 · st-u385-iat | `python3 attestation-browsers/stm32u385/check.py --crypto` |
| ST7 | full: `sections/exposition-st.tex:36-37` | We verified a signed token on one U385 and device-certificate chains on two dies. | checked-by-script | device: u385 | `python3 attestation-browsers/stm32u385/check.py --crypto`<br>`python3 tools/verify_data.py` (`stm32u3.signatures`) |
| ST8 | full: `sections/exposition-st.tex:34-35` | the derivation does not include the application hash | documentation-cited | documentation · st-rm0487, st_an6278 | — |
| ST9 | full: `sections/exposition-st.tex:47-49` | our admission policy consequently requires the NSPE component and the PSA secured lifecycle | checked-by-script | both: h573dk · st_um3254 | `python3 attestation-browsers/stm32h573/check.py --crypto` |
| ST10 | full: `sections/exposition-st.tex:71-72` | but not the application hash | documentation-cited | documentation · st-rm0481 | — |

## §6 Darkbloom: Mac admission by signer identity

| Id | Where | Claim (verbatim, first location) | Status | Basis | Check |
|---|---|---|---|---|---|
| W1 | full: `sections/workarounds.tex:28-30`<br>short: `sections/exposition-app-attest.tex:48` | Its earlier admission check, an Apple Push Notification service challenge, authenticated only Darkbloom's Developer ID, an … | documentation-cited | documentation · darkbloom-apns, darkbloom-alpha | — |
| W3 | full: `sections/workarounds.tex:9-10` | admits each provider only by an App Attest assertion carrying the CodeDirectory hash of the running build | documentation-cited | documentation · darkbloom-appattest | — |

## §6 GitHub Actions: provenance omits the runner image

| Id | Where | Claim (verbatim, first location) | Status | Basis | Check |
|---|---|---|---|---|---|
| W4 | full: `sections/workarounds.tex:51` | the Sigstore artifact does not have any fields that indicate this | checked-by-script | device: gh-runner · github-artifact-attestations, docs-gh-custom-images, docs-fulcio-oid | `python3 attestation-browsers/github-actions/check.py --crypto` |
| W5 | full: `sections/workarounds.tex:52` | Given a run ID, the GitHub Actions jobs API reports each job's runner name and group | documentation-cited | both: gh-runner · docs-gh-workflow-jobs | `attestation-browsers/github-actions/evidence/runs/` |

## §6 NVIDIA H100: reference measurements exclude tenant code

| Id | Where | Claim (verbatim, first location) | Status | Basis | Check |
|---|---|---|---|---|---|
| W6 | full: `sections/workarounds.tex:56` | none of which is the tenant's CUDA program | documentation-cited | documentation · nvidia-rim | — |

## App. E GitHub Actions artifact-substitution experiment

| Id | Where | Claim (verbatim, first location) | Status | Basis | Check |
|---|---|---|---|---|---|
| G1 | full: `sections/appendix-github.tex:17` | The first two produced the expected artifact. In the third | checked-by-script | device: gh-runner | `python3 attestation-browsers/github-actions/check.py --crypto` |
| G2 | full: `sections/appendix-github.tex:26` | remained \texttt{github-hosted} for both | checked-by-script | device: gh-runner · docs-fulcio-oid | `python3 attestation-browsers/github-actions/check.py --crypto` |
| G3 | full: `sections/appendix-github.tex:30-31` | A second image-side substitution through a daemon produced the same kind of result. | reported-without-artifact | device: gh-runner | `attestation-browsers/github-actions/sources/substitution-RESULTS.md` |
| G4 | full: `sections/appendix-github.tex:36` | it does not independently recheck that root | checked-by-script | none | `python3 attestation-browsers/github-actions/check.py --crypto` |

## Implementation: the three-device Sepolia run and its measurements

| Id | Where | Claim (verbatim, first location) | Status | Basis | Check |
|---|---|---|---|---|---|
| R1 | full: `sections/testnet-faucet.tex:7` | We implemented Solidity verifier adapters for the Pixel and Silicon Labs attestation protocols. | recorded-log | none: pixel6a-run, simg301, tdx-phala | `python3 tools/verify.py --live --rpc YOUR-SEPOLIA-RPC` (`participants.pixel.admission`, `participants.silabs.admission`, `participants.dstack.admission`)<br>`python3 tools/verify.py` (`participants.dstack.quote`, `run.measured_evidence_selection`) |
| R2 | both: `sections/testnet-faucet.tex:16`<br>full: `sections/application-sketches.tex:121-122`<br>full: `sections/application-sketches.tex:39` | we adapted the consensus checks of Helios into an ARM64 library | recorded-log | device: pixel6a-run · helios | `python3 tools/verify.py` (`run.pixel_consensus`) |
| R4 | both: `sections/testnet-faucet.tex:20`<br>both: `sections/testnet-faucet.tex:23`<br>full: `sections/application-sketches.tex:58-59`<br>full: `sections/application-sketches.tex:35`<br>full: `sections/appendix-faucet-design.tex:251` | 27 seconds, and a finality update with a retained committee about 1.4 seconds | recorded-log | device: simg301 · ethereum-light-client-spec | `python3 -I tools/recompute/light_client.py`<br>`python3 attestation-browsers/silabs-finality/check.py --crypto` |
| R5 | full: `sections/testnet-faucet.tex:34` | each of the two committee-rotation updates took 28.7\,s | recorded-log | device: simg301 | `python3 -I tools/recompute/light_client.py` |
| R6 | full: `sections/testnet-faucet.tex:40` | The archived Sepolia run records Pixel, SiMG301, and dstack claims and signed peer operations | checked-by-script | device: pixel6a-run, simg301, tdx-phala | `python3 tools/verify.py` (`run.archive.claim[*]`, `run.archive.peer[*]_signature`, `run.archive.six_directed_transcripts`, `run.archive.graffiti_outputs`) |
| R7 | full: `sections/testnet-faucet.tex:40` | the locked phone refused to bootstrap with a failed membership proof until finality covered its claim | recorded-log | device: pixel6a-run | `python3 tools/verify_data.py` (`pixel.helios-gate-log`) |
| R8 | full: `sections/testnet-faucet.tex:42`<br>short: `sections/testnet-faucet.tex:45` | This provides a vulnerability canary | checked-by-script | none | `python3 tools/verify.py --canary-controls` (`run.canary_controls`) |
| R9 | full: `sections/testnet-faucet.tex:52`<br>full: `sections/testnet-faucet.tex:52`<br>full: `sections/testnet-faucet.tex:52`<br>full: `sections/appendix-faucet-design.tex:253` | The run took place on 2026-09-24 | checked-by-script | device: pixel6a-run, simg301, tdx-phala | `python3 -I tools/recompute/run_facts.py`<br>`python3 tools/verify.py` (`run.archive.run_identity`, `run.measured_evidence_selection`, `participants.dstack.quote`) |
| R10 | full: `sections/testnet-faucet.tex:52`<br>full: `sections/testnet-faucet.tex:52`<br>full: `sections/appendix-faucet-design.tex:253` | The claim transactions used 387,669 (dstack), 1,043,234 (SiMG301), and 3,471,639 (Pixel) gas | checked-by-script | device: pixel6a-run, simg301, tdx-phala | `python3 -I tools/recompute/run_facts.py`<br>`python3 tools/verify.py` (`run.archive.claim[*]`) |
| R11 | full: `sections/testnet-faucet.tex:59` | a Base Sepolia precursor transferred a shared key between a Mac mini and a dstack TDX VM | checked-by-script | device: mac, tdx-phala | `python3 attestation-browsers/mac-dstack-transfer/check.py --crypto` |
| R12 | full: `sections/testnet-faucet.tex:64`<br>full: `sections/testnet-faucet.tex:64`<br>full: `sections/testnet-faucet.tex:64`<br>full: `sections/testnet-faucet.tex:64`<br>full: `sections/application-sketches.tex:124`<br>full: `sections/application-sketches.tex:39` | random reads over a 64\,MiB region ran at 635\,MB/s against 5.4\,GB/s unprotected | recorded-log | device: pixel6a-mee | `grep -E '^(67108864,1024,8,6\|8192,1024,8,1),ce,random,(read\|write),7,' data/pixel/mee-bench2/2026-12-10-pixel6a/summary.csv` |
| R13 | full: `sections/testnet-faucet.tex:64` | read at 47\,MB/s; that run | reported-without-artifact | device | — |
| R14 | full: `sections/testnet-faucet.tex:6`<br>short: `sections/testnet-faucet.tex:11`<br>short: `sections/introduction.tex:84` | each platform plugs in a Solidity verifier with a common interface, which takes attestation evidence and returns the admitted code identity | recorded-log | documentation · erc733, tee-interop | `forge test` |
| R15 | short: `sections/testnet-faucet.tex:13`<br>short: `sections/introduction.tex:84` | Our artifact includes all Solidity code and the attestation chains of our three test nodes: a Pixel~6a running our owner-signed OS image, a … | checked-by-script | device: pixel6a-run, simg301, tdx-phala | `python3 tools/verify.py` (`run.archive.claim[*]`, `run.archive.peer[*]_signature`, `run.archive.six_directed_transcripts`, `run.archive.graffiti_outputs`) |

## §7.2 Deployment scenarios: zkTLS bench timings and projections

| Id | Where | Claim (verbatim, first location) | Status | Basis | Check |
|---|---|---|---|---|---|
| D1 | short: `sections/testnet-faucet.tex:28`<br>full: `sections/application-sketches.tex:54`<br>full: `sections/application-sketches.tex:35` | A SiMG301 verifies a P-256 signature in 6.0\,ms | documentation-cited | documentation · li2024ratel, silabs-simg301-datasheet | — |
| D2 | full: `sections/application-sketches.tex:85-86`<br>full: `sections/application-sketches.tex:89`<br>full: `sections/application-sketches.tex:37`<br>full: `sections/appendix-faucet-design.tex:257` | Over 13 GET and POST fetches at two serial settings, the host observed 41 to 61\,ms (median 50\,ms) | recorded-log | device: simg301 | `python3 tools/verify_data.py` (`silabs.zktls-bench-log`) |
| D4 | full: `sections/application-sketches.tex:91`<br>full: `sections/appendix-faucet-design.tex:257`<br>full: `sections/application-sketches.tex:91`<br>full: `sections/application-sketches.tex:37` | 64\,KiB response took 1.93\,s | recorded-log | device: simg301 | `python3 tools/verify_data.py` (`silabs.zktls-bench-log`) |
| D3 | full: `sections/application-sketches.tex:102-103` | roughly 0.2\,s of device-path work | documentation-cited | documentation: simg301 · silabs-simg301-datasheet, silabs-ug626 | `data/silabs/zktls-bench/` |

## App. G Faucet design and chip light-client measurements

| Id | Where | Claim (verbatim, first location) | Status | Basis | Check |
|---|---|---|---|---|---|
| MS1 | full: `sections/appendix-faucet-design.tex:251`<br>full: `sections/appendix-faucet-design.tex:251`<br>full: `sections/appendix-faucet-design.tex:251` | committee load 26.97\,s in each of 6 loads of an earlier BLS test | recorded-log | device: simg301 | `data/silabs/finality/bls-hardware.json`, `data/silabs/finality/consensus-final-image.json` |
| FD1 | full: `sections/appendix-faucet-design.tex:51`<br>full: `sections/appendix-faucet-design.tex:224` | Only one commitment wins for each scope and epoch. | recorded-log | none: pixel6a-run, simg301, tdx-phala | `python3 tools/verify.py` (`run.archive.scope_action[*]`, `run.archive.scope_actions`) |
| FD2 | full: `sections/appendix-faucet-design.tex:74` | If no valid delivery commitment appears within one hour | argued-only | none | `python3 tools/verify.py` (`run.recovery`) |
| FD3 | full: `sections/appendix-faucet-design.tex:33` | The proposed integration covers five kinds of participants | argued-only | none | — |
| FD4 | full: `sections/appendix-faucet-design.tex:92`<br>full: `sections/appendix-faucet-design.tex:96`<br>full: `sections/appendix-faucet-design.tex:251` | Simplicity SDK 2025.6.3, generated with SLC 5.11 and compiled with Arm GCC 12.2 | recorded-log | device: simg301 | `attestation-browsers/silabs-finality/sources/light-client-README.md`, `data/silabs/identity/token-verification.txt`, `silabs/light-client/build.sh`, `silabs/light-client/evidence/consensus-blst-v0.3.16/` |
| FD5 | full: `sections/appendix-faucet-design.tex:98-99` | The chip has 4\,MiB of flash and 512\,KiB of SRAM | documentation-cited | documentation: simg301 · silabs-ug626 | — |
| FD6 | full: `sections/appendix-faucet-design.tex:100`<br>full: `sections/appendix-faucet-design.tex:101`<br>full: `sections/application-sketches.tex:12-13` | 113,800 bytes; its static zero-initialized data occupied 231,828 bytes | recorded-log | device: simg301 | `python3 -I tools/recompute/light_client.py` |
| FD7 | full: `sections/appendix-faucet-design.tex:114` | A captured sequence matched Helios 0.11.0 | checked-by-script | device: simg301 | `python3 attestation-browsers/silabs-finality/check.py --crypto`<br>`python3 tools/verify_data.py` (`silabs.finality-receipt`)<br>`python3 -I tools/recompute/light_client.py` |
| FD8 | full: `sections/appendix-faucet-design.tex:120-121` | this prototype pins one selected by the operator from a public Beacon API at build time | checked-by-script | device: simg301 | `python3 attestation-browsers/silabs-finality/check.py --crypto` |
| FD9 | full: `sections/appendix-faucet-design.tex:264`<br>full: `sections/appendix-faucet-design.tex:264` | it records no rejection controls from the run | recorded-log | device: simg301 | `python3 tools/verify.py` (`run.negative_controls`) |
| FD7a | full: `sections/appendix-faucet-design.tex:105` | run per case on 2026-09-22, at the configured 38\,MHz CPU clock | recorded-log | device: simg301 | `python3 -I tools/recompute/light_client.py` |

## Discussion: scope of PSA certification

| Id | Where | Claim (verbatim, first location) | Status | Basis | Check |
|---|---|---|---|---|---|
| X1 | short: `sections/exposition-silabs.tex:43` | although the certificate only covers the vault itself | argued-only | none | — |

## App. F Mirroring Intel collateral

| Id | Where | Claim (verbatim, first location) | Status | Basis | Check |
|---|---|---|---|---|---|
| C1 | full: `sections/appendix-collateral.tex:5` | PCS v3 required a subscription key | documentation-cited | documentation · intel-pcs-migration, intel-pcs-api | — |
| C2 | full: `sections/appendix-collateral.tex:22` | Its contract holds one current value per collateral key | documentation-cited | documentation · automata-pccs | — |
| C3 | full: `sections/appendix-collateral.tex:37-38` | This historical-admission rule has not been implemented here | argued-only | none | — |

## App. H What the run artifact establishes and what it does not

| Id | Where | Claim (verbatim, first location) | Status | Basis | Check |
|---|---|---|---|---|---|
| AH1 | full: `sections/faucet-artifact.tex:5` | does not establish every local peer decision or a complete Pixel consensus-to-admission trace | checked-by-script | none | `python3 tools/verify.py` (`run.peer[*]_local_decision`, `run.pixel_consensus`) |
| AH2 | full: `sections/faucet-artifact.tex:22` | correspondence between ciphertext parcels and on-chain commitments | checked-by-script | device: pixel6a-run, simg301, tdx-phala | `python3 tools/verify.py` (`run.archive.scope_action[*]`) |

## App. I AI-use token and prompt counts

| Id | Where | Claim (verbatim, first location) | Status | Basis | Check |
|---|---|---|---|---|---|
| AI1 | full: `sections/appendix-ai-use.tex:12-13` | The agents produced 36.9M output tokens: 9.1M for writing and 27.8M for evidence. | recorded-log | none | `python3 -I tools/recompute/ai_usage.py` |
| AI2 | full: `sections/appendix-ai-use.tex:14`<br>full: `sections/appendix-ai-use.tex:14` | We typed 3,037 prompts | recorded-log | none | `python3 -I tools/recompute/ai_usage.py` |
| AI3 | full: `sections/appendix-ai-use.tex:13-14` | the finished paper is about 23k tokens, 9k of them in Sections~1--8 | reported-without-artifact | none | — |

## App. C A secondhand Pixel 6a listing

| Id | Where | Claim (verbatim, first location) | Status | Basis | Check |
|---|---|---|---|---|---|
| PC1 | full: `figures/pixel-resale/listing.tex:11` | An example used Pixel 6a (GX7AS) sold for \$165 | documentation-cited | documentation · swappa-LZFZ36982 | — |

## App. G Security argument: one broken device exposes its family key and the network key (overall key in the artifact)

| Id | Where | Claim (verbatim, first location) | Status | Basis | Check |
|---|---|---|---|---|---|
| SA1 | full: `sections/appendix-faucet-design.tex:168-169` | In the run the Pixel, SiMG301, and dstack members each signed with the same overall key | checked-by-script | device: pixel6a-run, simg301, tdx-phala | `python3 tools/verify.py` (`run.archive.graffiti[*]_overall_commitment`, `run.archive.graffiti[*]_signatures`) |
| SA2 | full: `sections/appendix-faucet-design.tex:193-194`<br>full: `sections/appendix-faucet-design.tex:188` | The chip source in the artifact instead stores them as persistent keys wrapped by the Secure Engine | recorded-log | none | `silabs/rpc-client/fw/scope_custody_v1.c`, `contracts/application/DemoV1.sol` |
| SA3 | full: `sections/appendix-faucet-design.tex:128` | one broken device exposes its family | argued-only | none | — |
| SA4 | full: `sections/appendix-faucet-design.tex:195-199`<br>full: `sections/appendix-faucet-design.tex:199-201` | On a debug-unlocked board of the same part, an image stored two keys with the run firmware's import attributes; we then flashed a different … | recorded-log | both: simg301 · silabs-an1504 | `python3 tools/verify_data.py` (`silabs.custody-test`) |
| SA5 | full: `sections/appendix-faucet-design.tex:131-134` | each category key and the overall key is a 32-byte seed from which the approved program derives two P-256 keys: a custody key, which proves … | recorded-log | none | `python3 tools/verify.py` (`builds.silabs.custody_source`) |
| SA6 | full: `sections/appendix-faucet-design.tex:134-135` | In the run these keys signed only possession and graffiti messages. | recorded-log | device: pixel6a-run, simg301, tdx-phala | `python3 tools/verify.py` (`run.archive.scope_action[*]`, `run.archive.graffiti[*]_signatures`) |
| SA7 | full: `sections/appendix-faucet-design.tex:139-140` | since that adapter checks a KMS signature over the app identity rather than a TDX quote | recorded-log | none: tdx-phala | `python3 tools/verify.py` (`contracts.dstack_adapter.archive`) |
| SA8 | full: `sections/appendix-faucet-design.tex:141-143`<br>full: `sections/appendix-faucet-design.tex:253` | the Pixel checks finality and storage proofs with Helios from a checkpoint in its measured image, while the chip trusts one RPC endpoint … | recorded-log | none: pixel6a-run, simg301, tdx-phala | `silabs/rpc-client/fw/tls_pin.c`, `silabs/rpc-client/fw/peer_exchange_v1.c`, `dstack/policy.py`, `pixel/light-client/` |
| SA9 | full: `sections/appendix-faucet-design.tex:149-152` | A holder releases a key only after reading, at a finalized block, that the recipient's member key belongs to an active member of an … | recorded-log | none: pixel6a-run, simg301, tdx-phala | `python3 tools/verify.py` (`run.archive.peer[*]_authority`, `run.archive.peer[*]_acceptance_authority`, `run.archive.scope_action[*]`) |
| SA10 | full: `sections/appendix-faucet-design.tex:152-154` | A member key enters the registry only through the category's adapter, which checks fresh evidence bound to the request against the pinned … | recorded-log | none: pixel6a-run, simg301, tdx-phala | `python3 tools/verify.py` (`contracts.application.archive`, `participants.pixel.admission`, `participants.silabs.admission`, `participants.dstack.admission`) |
| SA11 | full: `sections/appendix-faucet-design.tex:163-164`<br>full: `sections/appendix-faucet-design.tex:211-212`<br>full: `sections/appendix-faucet-design.tex:214` | Holders release a category key only to a member of the same category | recorded-log | none: pixel6a-run, simg301, tdx-phala | `dstack/policy.py`, `silabs/rpc-client/fw/peer_exchange_v1.c`, `pixel/supervisor/src/com/edgetee/supervisor/PixelPeerExchange.java`, `pixel/supervisor/src/com/edgetee/supervisor/PeerTranscriptGate.java` |
| SA12 | full: `sections/appendix-faucet-design.tex:165`<br>full: `sections/appendix-faucet-design.tex:178`<br>full: `sections/appendix-faucet-design.tex:183` | The deployed contract has a single key epoch | recorded-log | none | `python3 tools/verify.py` (`contracts.application.archive`) |
| SA13 | full: `sections/appendix-faucet-design.tex:191-192`<br>full: `sections/appendix-faucet-design.tex:210`<br>full: `sections/appendix-faucet-design.tex:216-217`<br>full: `sections/appendix-faucet-design.tex:222` | Revoking a member stops its future registry-authorized actions and leaves any key it already holds usable. | recorded-log | none | `python3 tools/verify.py` (`contracts.application.archive`) |
| SA14 | full: `sections/appendix-faucet-design.tex:192-193` | The Pixel and dstack sources keep these keys in process memory. | recorded-log | none: pixel6a-run, tdx-phala | `pixel/supervisor/src/com/edgetee/supervisor/ProcessScopeSeeds.java`, `dstack/participant.py` |

## App. G Measurement setup: device, image, date, configuration and repetitions behind each measured figure

| Id | Where | Claim (verbatim, first location) | Status | Basis | Check |
|---|---|---|---|---|---|
| MS2 | full: `sections/appendix-faucet-design.tex:251` | SiMG301 on BRD2719A; prototype image \texttt{ARoT} \texttt{6a0fcb9b\ldots}, debug unlocked; 2026-09-22 | checked-by-script | device: simg301 | `python3 tools/verify_data.py` (`silabs.finality-receipt`) |
| MS3 | full: `sections/appendix-faucet-design.tex:253` | one run, one member per family, one claim each | checked-by-script | device: pixel6a-run, simg301, tdx-phala | `python3 tools/verify.py` (`run.archive.run_identity`, `run.archive.claim[dstack]`, `run.archive.claim[pixel]`, `run.archive.claim[silabs]`) |
| MS4 | full: `sections/appendix-faucet-design.tex:255`<br>full: `sections/appendix-faucet-design.tex:255`<br>full: `sections/appendix-faucet-design.tex:255` | stock Pixel~6a, Android~16 \texttt{CP1A.260305.018}; 2026-12-10 | recorded-log | device: pixel6a-mee | `python3 -I -c "import csv;r=list(csv.DictReader(open('data/pixel/mee-bench2/2026-12-10-pixel6a/summary.csv')));[print(k,sorted({x[k] for x in r})) for k in ('region_bytes','block','arity','iters','reps','impl','cpu')]"` |
| MS5 | full: `sections/appendix-faucet-design.tex:257`<br>full: `sections/appendix-faucet-design.tex:257`<br>full: `sections/application-sketches.tex:83-85` | SiMG301 on BRD2719A, development zkTLS firmware; 2026-08-09 | recorded-log | device: simg301 | `python3 tools/verify_data.py` (`silabs.zktls-bench-log`) |
| MS6 | full: `sections/appendix-faucet-design.tex:236` | The recorded outputs are in the artifact | recorded-log | none | `data/silabs/finality/consensus-final-image.json`, `data/silabs/finality/bls-hardware.json`, `data/run/live-v4-20260924.json`, `data/pixel/mee-bench2/2026-12-10-pixel6a/summary.csv`, `data/silabs/zktls-bench/transcript-excerpt.json`, `data/index.json` |

Falsification conditions, notes and full evidence lists are in claims.json.
