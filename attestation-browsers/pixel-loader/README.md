# Pixel measured loader: companion page

`index.html` is a companion to the [Pixel 6a Key Attestation page](../pixel6a/index.html),
which annotates the certificate fields in full. This page annotates only what a
measured loader adds: the workload hash, the challenge that carries it, and
which key, certificate or boot digest vouches for the code that computed that
hash. It shows two runs and keeps them apart.

**Run A** is the run the 2026-09-22 manuscript reported (workarounds.tex,
"Binding software and releasing secrets"); that passage is commented out of
the full version. A loader app, `com.edgetee.loader`, hashed a JavaScript
workload and requested a StrongBox key whose attestation challenge was
SHA-256(workload) ‖ nonce. The loader was installed with `adb install` into
/data/app. The phone ran the kiosk image fa7ba3c6…, whose manifest lists one
added app, `com.edgetee.attest`, and not the loader. Titan M2 signs whatever
challenge the app requests, so Google's chain shows the key is in StrongBox on
a locked phone running that image, while nothing Google or the bootloader
signed identifies the code that computed the hash.

**Run B** is a later, separate run (2026-09-20, capture cap-1789936300869): the
supervisor app, built into /system of owner-signed image v7. Its per-image
StrongBox key names a51e0cd9…, recomputed here from the vbmeta extracted from
the retained v7 OTA. It shows an app inside the measured image, but it runs no
workload and reports no workload hash.

The page shows Run A's chain, the auction #0 resolve transaction it was
recovered from, the workload file and challenge, and the kiosk-image manifest
record; then Run B's per-image chain and the v7 vbmeta.

## Runs

| | Run A | Run B |
| --- | --- | --- |
| Date | 2026-07-23 control run; 2026-07-24 sealed-bid auctions #0 and #2 | 2026-09-20, cap-1789936300869 (entries 1789936300869–1789936309929 ms; img key creationDateTime 1789936310035) |
| Image | kiosk fa7ba3c6… | owner-signed v7 a51e0cd9… |
| App | `com.edgetee.loader` (sideloaded, /data/app) | `com.edgetee.supervisor` (/system/priv-app), one-shot signer 764720bf… |
| Key | per-workload; one key (creationDateTime 2026-07-24T12:57:44.121Z) served both auctions | per-image key; the node key predates v7 (names 485bd440…) |
| Challenge | SHA-256(auction.js) ‖ 07 (constant nonce) | ASCII of the running digest |
| Signed objects | recovered 2026-09-23 from Base Sepolia `SealedBidAuction.resolve` calldata | captured directly |

Both runs' chains pass through the same StrongBox intermediate certificate
(serial 06842f84…) and name the same owner AVB key (verifiedBootKey
8cc41c74…), which is consistent with one phone. That the intermediate key is
unique to one device is not shown. The runs differ in boot digest, package,
signing certificate and key.

One key, two auctions, no freshness: auctions #0 and #2 carry the same
certificate chain, minted about five minutes before the first resolve block,
and the nonce is the constant 07. The challenge names the workload, not a
moment or a request, so the "fresh attestation challenge" wording in
the 2026-09-22 workarounds.tex did not hold for this run.

## Files

| Path | Origin in the research repository |
| --- | --- |
| `evidence/onchain/auction{0,2}-{tx,receipt,block}.json` | read-only `eth_getTransactionByHash` / `eth_getTransactionReceipt` / `eth_getBlockByNumber` on 2026-09-23 (`fetch_run_a.py`); auction #0 tx 0x5b9ce764…, #2 tx 0x5f9776d0… |
| `evidence/onchain/auction0-block-pruned-sepolia.base.org.json` | the error 4444 (pruned history) answer from sepolia.base.org for these blocks; blocks were then fetched from base-sepolia-public.nodies.app |
| `evidence/onchain/fetch.json` | RPC URLs, requests, times and hashes of the responses |
| `decoded/run-a-chain.pem` | derived: `record.chain_pem` of the auction #0 calldata, written unchanged; `check.py` compares it with the calldata |
| `evidence/session-log-auction0-verify.json` | two fields of the private session log 64b96610…: line 1151 `input.command` and line 1152 tool-result content, unchanged (the approved excerpt); only its `source.file` path was replaced by a "path withheld" note on 2026-09-23 |
| `evidence/auction.js` | `pixel-workspace/loader/workloads/auction/auction.js` |
| `evidence/vbmeta-v7.img` | extracted 2026-09-23 with `avbroot ota extract -p vbmeta --public-key-avb` from `~/pixel-staging/ota-work/edgetee-ota-v7.zip` (sha256 e185aeb1…, = build-facts.txt) |
| `../../data/pixel/measured-supervisor/*` | Run B capture files (img_chain.pem, chain.pem, attestation.json, head.*, link.*, transcript.json, build-facts.txt), byte-identical to `pixel-workspace/ota/evidence/v7-capture-cap-1789936300869/` |
| `../../data/pixel/roots.json` | Google's published attestation roots |
| `../pixel6a/evidence/avb_pkmd.bin`, `../pixel6a/sources/avbtool.py` | owner AVB public key and AOSP avbtool, shared with the Pixel 6a page |
| `sources/verify_workload.py` | `pixel-workspace/loader/verifier/verify_workload.py`, unchanged; run by `check.py --crypto` |

`sources/` holds the other hash-pinned records and code excerpts
(`sources.json`): `run_workload.sh`,
`console_bridge-cbcb126.py`, `LoaderActivity-ff0613a.java`,
`SealedBidAuction-cbcb126.sol`, `repro-MANIFEST.md`, and others. In
`console_bridge-cbcb126.py` (three `Path(...)` constants) and
`v7-capture-verify.txt` (its first line) local home-directory paths were
replaced by "withheld" placeholders on 2026-09-23; their pins are of the
redacted text.

This page depends on `../pixel6a/`: it imports that page's `decode.py` (Key
Attestation decoder) and `check.py` (transcript, vbmeta and chain-shape
helpers), and reads its avbtool and owner key.

Code revision caveat: `LoaderActivity.java` at ff0613a and `console_bridge.py`
at cbcb126 are the commits made with the auction work; the APK that ran was not
retained, and the deployed contract bytecode was not compared with the cbcb126
source.

Excluded: everything else in the private session log (only two fields of lines
1151–1152 are included); the bid transactions of auctions #0 and #2 (not
fetched); `tasks/supervisor-todo.md` and
`pixel-workspace/ota/evidence/c1-device-2026-09-19.md` (carry device serials); the
v7 OTA zip and its partition images; the owner AVB private key, OTA keys,
one-shot signer and deployer key (never read).

Not shown on the page (audit material, still checked by `check.py --crypto`):
the auction #2 resolve transaction, the session-log excerpt of what
`verify_workload.py` printed at the time, and Run B's signed capture head and
node↔image link (`attestation.json`).

## Checks

```sh
python3 check.py            # stdlib only; needs ../pixel6a
python3 check.py --crypto   # needs cryptography, pycryptodome (Keccak-256) and openssl
```

The baseline checks the page against its files (embedded model, figure,
decoder-output and evidence hashes, annotation paths, pinned source excerpts),
confirms `decoded/run-a-chain.pem` equals the calldata's `chain_pem`, and
re-decodes every displayed object, rerunning avbtool on the v7 vbmeta.

`--crypto` executes, for Run A:

- the resolve transactions: each transaction hash = keccak256 of its type-2
  fields including calldata; block position; receipt status; function
  selector; the `Resolved` event; RPC responses match `fetch.json`;
- the auction #0 chain to the published Google root key (intermediates valid
  at the resolve block; the chain's self-signed root certificate expired
  2026-05-24 and is anchored by its key); StrongBox, deviceLocked TRUE,
  SelfSigned;
- verifiedBootHash = fa7ba3c6…, compared with the digest recorded in the kiosk
  manifest (not recomputed: the image is not retained); verifiedBootKey = the
  owner key of Run B;
- challenge = SHA-256(auction.js) ‖ 07; key created on the run date before the
  resolve block; application `com.edgetee.loader` (signer digest observed, no
  reference);
- both transcript signatures under the chain leaf key; auction #0 vs #2 (same
  chain, different inputs);
- the unchanged `verify_workload.py` on both on-chain records, invoked as the
  console bridge invoked it (without `--loader-hash`), and its output equals the
  session-log excerpt line for line; the verify request came 6 s after the block;
- `verify_workload.py` also accepts a synthetic two-certificate chain with no
  Google key (it checks only `len(chain) >= 2`); this is reported, not hidden.

For Run B: the per-image and node chains to the Google root; img key binding
(challenge = running digest = verifiedBootHash, package and one-shot signer =
build facts); img key created within the capture; vbmeta-v7 signature, digest
and owner key; the node↔image link and capture-head signatures; all 15
transcript links.

Negative controls (32, each must be rejected): Run B — img leaf
verifiedBootHash byte, other Google root as anchor, Run A's kiosk digest as
expected, the node key's image as expected, vbmeta descriptor byte, link
signature byte, link checked with the img key, link with img and node keys
swapped, head signature byte, altered transcript field. Run A — calldata record
byte, tx claimed in the auction #2 block, selector and event of a later
contract revision, resolve #2 checked as #0, leaf challenge byte, other Google
root, Run B's digest as expected, nonce 00, challenge from an altered
auction.js, key-time predicate on Run B's key, auction #2 signature over #0's
transcript, transcript checked with Run B's key, `verify_workload.py` on an
altered on-chain output, altered boot digest in the session log, session log
against the auction #2 re-run, synthetic chain under the Google root pin, and
`verify_workload.py` with a workload byte flipped, another workload file, another
expected boot digest, an altered record output, and an unlocked device.

Build-time only: none rerunnable here beyond what `--crypto` runs. The kiosk
image digest fa7ba3c6… was recomputed on 2026-07-24 per the manifest
(15/15 reproducible rebuilds), outside this page.

Source-level only: the SealedBidAuction contract at cbcb126 (stores the record,
checks only that winner indexes a bid); LoaderActivity.java at ff0613a.

Not checked: block inclusion beyond the RPC responses (no block-header hash,
transactions-trie proof or consensus/L1 check; blocks and transactions come
from two public operators); the transaction sender signature and the deployed
contract bytecode; the bid ciphertexts against the on-chain bid transactions;
the loader APK behind its signing-certificate digest; freshness (constant
nonce, reused key); Run B's partition images (so the supervisor APK inside
a51e0cd9… is not opened); Google's revocation status list; the on-chain
allowlist state; a rebuild of either OS image or APK from source.

`loader_decode.py` quotes repository records, hashes the workload and
ABI-decodes the resolve calldata; it is a repository decoder, not a Google
tool.

## Rebuild

```sh
python3 build.py                              # regenerate index.html and decoded/ from these files
python3 build.py --paper ../../../paper       # also re-resolve the figure from the manuscript
```
