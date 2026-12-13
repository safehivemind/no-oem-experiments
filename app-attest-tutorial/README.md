# App Attest tutorial: a Mac guestbook

A small Mac app signs a GitHub handle with its App Attest key, and a contract on Base Sepolia accepts the signature only if Apple's evidence names a copy of one approved build. Anyone can sign such a copy under their own Apple team and register it without asking the deployer. The contracts come from dsmack at commit `3d5a11a` (`contracts/src/CDRegistry.sol`, `AppleAttestRegistryV1.sol`, and `app-attest/contracts/src` as `contracts/src/attest/`), with the CDRegistry change described below.

Everything here runs on Base Sepolia (addresses below) and needs an Apple-silicon Mac on macOS 27 with Full Security. There are three ways in, in order of how much you check yourself.

## Run the notarized app

Download [`release/Guestbook-macos-arm64.zip`](release/Guestbook-macos-arm64.zip), unzip it and open `Guestbook.app`. Type your GitHub handle and, if you want the token, an address, then click **Check in**. The app makes an App Attest key if it has none, signs the check-in (and the claim), copies the blob to the clipboard and opens a prefilled issue in this repository; submit it. A GitHub Action checks the blob, sends enroll, check-in and claim from a relayer key, comments the transactions and adds your Mac to the [guestbook page](https://safehivemind.github.io/no-oem-experiments/). The app must be started from Finder or with `open`: started from a shell, App Attest reports itself unsupported.

## Rebuild it and compare, without an Apple account

With Xcode 27.2 (Swift 6.4.2, macOS SDK 27.2), run `./compile.sh`, then `python3 compare.py build/Guestbook.app/Contents/MacOS/guestbook release/Guestbook-macos-arm64.zip`. It compares what the registry compares that a build can control: the code pages, the code limit and page 0. The compile must write to that exact path, because the linker derives the binary's UUID from the output path. Two clean builds on the Mac mini were bit-identical and match the notarized release. Then run the notarized app as above.

## Sign your own copy, with a paid Apple account

Create an App ID with the App Attest capability and a provisioning profile for it, then re-sign the approved executable unchanged and register the copy:

```sh
./build.sh "Apple Development: You (XXXXXXXXXX)" you.provisionprofile TEAMID com.you.guestbook release/approved-guestbook
cd contracts && CDS=0x7E033A054E02eB1393EBC83ADa9698d8232A38E1 COPY=../build/cd-args.json forge script script/Register.s.sol --rpc-url https://sepolia.base.org --account me --broadcast
open ../build/Guestbook.app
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

## Messages

The app signs two kinds of message, and nothing else:

- check-in: `sha256("app-attest-tutorial/guestbook/checkin/1" ‖ chainid ‖ guestbook ‖ handle ‖ chip ‖ chipId ‖ device)`, repeatable, emits `CheckIn`;
- claim: `sha256("app-attest-tutorial/guestbook/claim/1" ‖ chainid ‖ guestbook ‖ to ‖ chip ‖ chipId ‖ device)`, one non-transferable token per device.

`device = sha256(domain ‖ guestbook ‖ ECID)`; the ECID never leaves the app. The verifier enforces the assertion counter, so each assertion is used once.

## Files

- `contracts/` Foundry project: `CDRegistry`, the verifier, `Guestbook`, `script/Deploy.s.sol`. Tests use the real v1 copies and a real v1 key from the mini.
- `tools/cd_args.py APP` prints `setBuild`/`registerBuild` arguments for a signed .app; `tools/blob.py` turns the app's blob into calls; `tools/issueops.py` is what the Action runs.
- `compile.sh` compiles `App.swift` to `build/Guestbook.app/Contents/MacOS/guestbook` with no Apple account; the output path is fixed because ld derives the binary's UUID from it. `build.sh` signs.
- `compare.py MINE RELEASE_ZIP` applies the registry's rule in Python. It needs no Apple account: an unsigned or ad hoc build is compared on its code, and a signed copy with a profile on every field.
- `.github/` issue form and workflow: simulate, then send enroll (for a new key), check-in and the optional claim from a relayer key; comment, close, and rebuild the guestbook page from chain state.
- `./test.sh` runs the forge tests, the IssueOps tests on anvil, and compare.py on the v1 copies.

## Base Sepolia deployment, 2026-12-13

Approved build: the Apple Development copy of `release/approved-guestbook`, CDHash `0xf4a7849f916dbeed776e7f5e86670c73cc4fa3e0de1c2573f69cb8e71e019803`, build id `0x15bfeff246c4f8e93026ccf692b1db8f5c183018ecd26301215f9870c31ffaa2`. The notarized Developer ID copy in `release/` (CDHash `0x4c83de8f282862662f073f1a31b1bfe34f139d1b207910b0052814190dd95626`, notarization `F3607890-6765-4EA2-8F32-11A9F975EBB6`) is registered as a copy of it. Both were built on a Mac mini (M4 Pro) with Xcode 27.2.

| Contract or step | Address | Tx |
|---|---|---|
| CDRegistry | `0x7E033A054E02eB1393EBC83ADa9698d8232A38E1` | `0x782db3df676bd53e8daf401cd582ffb2c9a8cd99da946069b5e93093508248e2` |
| `setBuild` (approved build) | | `0x99107b2f229e8a81b5fd9fd1623b5a16f5dba111cc5493c65def8aa4b6a10623` |
| `registerBuild` (approved copy) | | `0x4d52b28162165c27b09070107a741348c55a774ef06730d14cadca284fbc94de` |
| `registerBuild` (notarized copy) | | `0xd1f7d0724b160a25998c51594f689493453501f4596dc7bcc9e4c19550e0bfe3` |
| AppleAttestAnyBuildV1 (`registry` = Guestbook) | `0x34Cf6a69174E10527DD2f72cab8C284066961A6f` | `0xd9e580bd3a63381823c632d952d4f3f61418c977e37812aea03a9eab1c5a3a23` |
| Guestbook | `0x2bcC9fD3b0BC2F04712b7f1319A7cb9C28AEA844` | `0xd0e4c33729847355094fe18d4a034d86b7ec2fdbe218a0fe5bf3205253b012b0` |

The verifier uses the existing AppleEndorsements `0xb3263f9B42F42d0F8cCABB7014b2EE189580dd81` and its endorsement of Apple's App Attestation CA 1 (`0xb4fb4205…8d90`). The Action's relayer is `0xD7dC459Efa83D24900f21cB1d69FD743Ba71eC4e`.
