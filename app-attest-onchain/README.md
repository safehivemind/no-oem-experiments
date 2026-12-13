# App Attest on chain: accept any signer's copy of one public build

An App Attest verifier, an open build registry (`CDRegistry`) and the tools to check a build, with a small example: a Mac app signs a GitHub handle with its App Attest key, and a contract on Base Sepolia accepts the signature only if Apple's evidence names a copy of one approved build. Anyone can sign such a copy under their own Apple team and register it without asking the deployer. The contracts come from dsmack at commit `3d5a11a` (`contracts/src/CDRegistry.sol`, `AppleAttestRegistryV1.sol`, and `app-attest/contracts/src` as `contracts/src/attest/`), with the CDRegistry changes described below (bundle-file templates and `revokeBuild`).

Everything here runs on Base Sepolia (addresses below) and needs an Apple-silicon Mac on macOS 27 with Full Security. There are three ways in, in order of how much you check yourself.

## Run the notarized app

Download [`release/CheckIn-macos-arm64.zip`](release/CheckIn-macos-arm64.zip), unzip it and open `CheckIn.app`. Type your GitHub handle and, if you want the token, an address, then click **Check in**. The app makes an App Attest key if it has none, signs the check-in (and the claim), copies the blob to the clipboard and opens a prefilled issue in this repository; submit it. A GitHub Action checks the blob, sends enroll, check-in and claim from a relayer key, comments the transactions and adds your Mac to the [check-in page](https://safehivemind.github.io/no-oem-experiments/). The app must be started from Finder or with `open`: started from a shell, App Attest reports itself unsupported.

## Rebuild it and compare, without an Apple account

With Xcode 27.2 (Swift 6.4.2, macOS SDK 27.2), run `./compile.sh`, then `python3 compare.py build/CheckIn.app/Contents/MacOS/checkin release/CheckIn-macos-arm64.zip`. It compares what the registry compares that a build can control: the code pages, the code limit and page 0. The compile must write to that exact path, because the linker derives the binary's UUID from the output path. Two clean builds on the Mac mini were bit-identical and match the notarized release. Then run the notarized app as above.

## Sign your own copy, with a paid Apple account

Create an App ID with the App Attest capability and a provisioning profile for it, then re-sign the approved executable unchanged and register the copy:

```sh
./build.sh "Apple Development: You (XXXXXXXXXX)" you.provisionprofile TEAMID com.you.checkin release/approved-checkin
cd contracts && CDS=0x7E033A054E02eB1393EBC83ADa9698d8232A38E1 COPY=../build/cd-args.json forge script script/Register.s.sol --rpc-url https://sepolia.base.org --account me --broadcast
open ../build/CheckIn.app
```

`registerBuild` admits the copy because its code, entitlement keys, CodeDirectory flags and bundle files match the approved build; your team and bundle ID are recorded against its CDHash. Check in from your copy as above. To submit yourself instead of through the issue, `python3 tools/blob.py BLOB_FILE 0xb4fb420570c9ae811939c8953a785ed10beeca40453a89404f36e87a12b88d90` prints the enroll, checkIn and claim calldata for `cast send`.

## What CDRegistry pins in a re-signed copy

`setBuild` measures the approved build. `registerBuild` admits any copy with the same measurement and records its CDHash, its App ID hash (the App Attest RP ID), team and bundle ID. Pinned:

- code pages, the code limit, and page 0 with the three signature-size fields masked;
- the CodeDirectory header fields that change execution (version, flags, hash and page parameters, exec segment, runtime version);
- the DER entitlements, key for key, except the values of application-identifier, team-identifier and keychain-access-groups;
- Info.plist (slot -1) as `infoPrefix ‖ bundleId ‖ infoSuffix`, where the bundle ID must be `[A-Za-z0-9.-]+` and equal the bundle part of the application-identifier;
- `_CodeSignature/CodeResources` (slot -3) as `resPrefix ‖ base64(sha256(embedded.provisionprofile)) ‖ resSuffix`.

The two templates exist because neither file is the same across signers. Comparing the v1 attest-nft copies on the Mac mini, CodeResources differs between the Apple Development and Developer ID copies in one field, the `hash2` of `embedded.provisionprofile`, and an ad hoc re-sign with the same profile reproduces the Apple Development bytes exactly. So the file depends on the profile and the rules, not the signing identity, and with the profile hash left open the rest of it (the rules, and the absence of any other sealed file) can be pinned. Info.plist is written by `build.sh` in plutil's own serialization (sorted keys, tab-indented), so a re-signer who sets the bundle ID with `plutil -replace` and one who substitutes the text get the same bytes.

Free: the CD identifier and team ID, slot -5 (XML entitlements), the profile's contents, the CMS signature, and slot -2 (requirements). The designated requirement names the signer, so it differs between any two copies; the v1 copies show three values under one team and one bundle ID: Apple Development `4738569a…`, Developer ID before export `49aa7302…`, notarized `f6e01c96…`.

## What the registry's owner can and cannot change

`setBuild` approves a new build and makes it the current one; earlier approved builds stay approved. `revokeBuild` withdraws an approved build, for one later found unsafe: copies of it can no longer register, the verifier refuses to enroll their keys, and `MacCheckIn` refuses their check-ins and claims. The owner can approve the same build again with `setBuild`. `MacCheckIn` has no owner and pins one build ID at deployment, so the owner can stop it from accepting anything, but cannot make it accept code other than that build.

## Messages

The app signs two kinds of message, and nothing else:

- check-in: `sha256("app-attest-onchain/checkin/1" ‖ chainid ‖ contract ‖ handle ‖ chip ‖ chipId ‖ device)`, repeatable, emits `CheckIn`;
- claim: `sha256("app-attest-onchain/claim/1" ‖ chainid ‖ contract ‖ to ‖ chip ‖ chipId ‖ device)`, one non-transferable token per device.

`device = sha256(domain ‖ contract ‖ ECID)`; the ECID never leaves the app. The verifier enforces the assertion counter, so each assertion is used once.

## Files

- `contracts/` Foundry project: `CDRegistry`, the verifier, `MacCheckIn`, `script/Deploy.s.sol`. Tests use the real v1 copies and a real v1 key from the mini.
- `tools/cd_args.py APP` prints `setBuild`/`registerBuild` arguments for a signed .app; `tools/blob.py` turns the app's blob into calls; `tools/issueops.py` is what the Action runs.
- `compile.sh` compiles `App.swift` to `build/CheckIn.app/Contents/MacOS/checkin` with no Apple account; the output path is fixed because ld derives the binary's UUID from it. `build.sh` signs.
- `compare.py MINE RELEASE_ZIP` applies the registry's rule in Python. It needs no Apple account: an unsigned or ad hoc build is compared on its code, and a signed copy with a profile on every field.
- `.github/` issue form and workflow: simulate, then send enroll (for a new key), check-in and the optional claim from a relayer key; comment, close, and rebuild the check-in page from chain state.
- `./test.sh` runs the forge tests, the IssueOps tests on anvil, and compare.py on the v1 copies.

## Base Sepolia deployment, 2026-12-13

Approved build: the Apple Development copy of `release/approved-checkin`, CDHash `0xe09ed53cc651c2312ab2ead21e28d0a6edc5d7ab4c33d50256848637480451aa`, build id `0x5a74d63ab5a895c0e3c547acef871c9b5bf77687889b099e7e8f75276bca1b12`. The notarized Developer ID copy in `release/` (CDHash `0x5ba134fddadc093807f60994ff15544b8402c27e3abe9f7700fde07f14bd2272`, ticket stapled) is registered as a copy of it. Both were built on a Mac mini (M4 Pro) with Xcode 27.2, and a clean `./compile.sh` in another directory matches the release under `compare.py`.

| Contract or step | Address | Tx |
|---|---|---|
| CDRegistry | `0xBD3A3A51c17A9685C5c74756481147f7B92Cc901` | `0xc8ea5397484d2467967c8b084d0cb77d49630d334124f9c9eedb03e8348b89e6` |
| `setBuild` (approved build) | | `0x17303a985afae95d502152f533d5ad0284cc3c1fc5146d826761245dfed48798` |
| `registerBuild` (approved copy) | | `0x8fdfeea5f60defc1737840535b5343f2e2a136281323b9ec268105be10b30261` |
| `registerBuild` (notarized copy) | | `0x61bd8b19fba37a57a63755c9886d718a792424e25f3d474900d314f4f9b2f0da` |
| AppleAttestAnyBuildV1 (`registry` = MacCheckIn) | `0x24635072461a3847f2589908fd9beb8C9246034B` | `0xd4417d063c426024d3cbc6ff94bb8afa65921780314fce286e5d30ee1c16c251` |
| MacCheckIn | `0x4Fd29e3d07A1A21F41602d333BD347A85A05687A` | `0x2ab17f11b6ead1e98df014cb1c102795a0c84e0557bb7785ca279c60374e6a2e` |

The verifier uses the existing AppleEndorsements `0xb3263f9B42F42d0F8cCABB7014b2EE189580dd81` and its endorsement of Apple's App Attestation CA 1 (`0xb4fb4205…8d90`). The Action's relayer is `0xD7dC459Efa83D24900f21cB1d69FD743Ba71eC4e`.

An earlier deployment of the same contracts without `revokeBuild`, used by a build of this app under the name Guestbook, is at CDRegistry `0x7E033A054E02eB1393EBC83ADa9698d8232A38E1` and Guestbook `0x2bcC9fD3b0BC2F04712b7f1319A7cb9C28AEA844`; it is no longer used.
