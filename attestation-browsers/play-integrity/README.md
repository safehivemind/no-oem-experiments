# Play Integrity, standard request

`index.html` shows one standard Play Integrity token and the verdict Google
returned for it. A sideloaded app, `computer.teleport.tracedemo`, ran on a
stock, locked Pixel 6a. It signed a receipt with a StrongBox key and asked Play
Integrity for a token whose request hash is base64url(SHA-256(receipt)). The
phone got back ciphertext. The app's backend, running in a dstack TDX CVM,
sent the token to Google's `decodeIntegrityToken` endpoint with an OAuth token
for the Google Cloud project linked to the app, and Google returned the verdict
as plain JSON. A third party cannot decode the token: it is encrypted for
Google, and Google decodes it only for the linked project.

The page shows the verdict field by field (every field is a Google claim), the
phone's submission with the token folded, the request hash that binds the two,
the StrongBox Key Attestation chain from the same capture, and the TDX quote
that sealed the backend's result. The verdict's `certificateSha256Digest` and
the key attestation's `signature_digests[0]` are the same 32 bytes, written as
unpadded base64url text in one and as a hex OCTET STRING in the other.

## Sample

| Item | Value |
| --- | --- |
| Device | Pixel 6a, stock image, locked, verifiedBootState Verified (serial not recorded here) |
| App | `computer.teleport.tracedemo` 0.1.0, versionCode 1, sideloaded; APK signed inside the CVM with certificate SHA-256 6fe5ce3d…2e6b |
| Capture | e93114ac…5685, 2026-09-27; token requested 17:39:12.693Z (timestampMillis), decoded 17:39:12.835Z (backend clock) |
| Verdict | UNRECOGNIZED_VERSION, MEETS_DEVICE_INTEGRITY, licensing UNEVALUATED |
| Earlier pair | capture 809337b5 (17:27Z), rejected by the backend for an expired certificate before its token was decoded; the project owner decoded that token separately (`first-play-decode.json`, in Google's `tokenPayloadExternal` envelope) |

## Files

| Path | Origin in the research repository |
| --- | --- |
| `evidence/capture-e93114ac.json` | `demos/pixel-trace/evidence/27221JEGR05744/proof.json` (identical to `capture-e93114ac….json`): the phone's submission and the backend's response, with both TDX quotes |
| `evidence/independent-verification.json` | same directory: the 2026-09-27 re-verification record (phone evidence, DCAP appraisal of the quote with TCB UpToDate) |
| `evidence/first-play-decode.json`, `evidence/capture-809337b5.json` | same directory: the earlier token's decode and submission |
| `decoded/key-attestation-chain.pem` | written by `build.py` from the capture's `certificate_chain` |
| `../../data/pixel/roots.json` | Google's published attestation roots |
| `sources/server-excerpt.ts` | `demos/pixel-trace/webhost/server.ts`, lines 36-40 (`quote`) and 77-107 (`playVerdict`), unchanged |
| `sources/ReceiptEncoding.java` | `demos/pixel-trace/android/.../ReceiptEncoding.java`; its SHA-256 equals the entry in the sealed release manifest |
| `sources/play-integrity-*-2026-12-10.txt` | `paper/refs/mobile-attestation/`, Google's verdict and standard-request pages |

`decode.py` from `../pixel6a` decodes the Key Attestation chain.
`pi_decode.py` (this directory) folds the JSON and splits the TDX quote at
fixed offsets.

Excluded: `full-server-evidence.json` and `server-capture-772f85ac….json`,
which carry the CVM event log (hex-encoded deploy records of other apps on the
same host); the screenshots (`screen.png`, `result-screen.png`,
`retry-screen.png`, `success-screen.png`); `capture-772f85ac….json`, a separate
run. The OAuth access token used for the decode is in no evidence file. Kept:
the Cloud project number, which the live server printed on its own landing
page, and the backend host name, which sits inside the signed receipt and
cannot be removed without breaking the signature and the request hash.
`server.ts` was copied from a local file modified 16 minutes after the
capture. The deployed tree is identified only by
`capture_verifier_source_tree_sha256` in the recorded appraisal, which this
excerpt is not compared with.

## Checks

```sh
python3 check.py            # stdlib only (needs ../pixel6a/decode.py)
python3 check.py --crypto   # needs cryptography
```

The baseline checks the page against its files and re-decodes the verdict,
submission, chain and quote into the displayed trees.

`--crypto` executes:

- request hash: base64url(SHA-256(receipt)) = the phone's `request_hash` =
  the verdict's `requestDetails.requestHash`, for this capture and for the
  earlier pair;
- the Key Attestation chain: issuer links and signatures, root key = the
  published Google root, leaf and intermediates valid at the token time;
  StrongBox, deviceLocked, verifiedBootState Verified; attestationChallenge =
  the receipt's challenge;
- the receipt signature under the leaf key, and the receipt's SPKI = the leaf's;
- signer digest: `signature_digests[0]` = base64url-decoded
  `certificateSha256Digest` = SHA-256 of the signing certificate in the sealed
  release statement; package and version code against the release;
- `sources/ReceiptEncoding.java` against the sealed release manifest;
- TDX: report_data = SHA-256(result bytes) followed by 32 zero bytes, the
  quote signature under its embedded key, the same for the release quote over
  the release statement, `release_sha256` in the result = SHA-256(statement),
  MRTD and RTMR0-2 = the recorded DCAP appraisal, and the recorded verdict =
  the sealed one.

Negative controls (each must be rejected): a receipt byte flipped against the
request hash and against the signature, the earlier verdict paired with this
receipt, a leaf signature byte flipped, the other published Google root as
anchor, a verdict digest byte flipped, the base64url text compared with the hex
text, a sealed result byte flipped, the release statement checked against the
result quote, and a report_data byte flipped against the quote signature.

Recorded once, not rerun: the DCAP appraisal of the quote with Intel
collateral (TCB UpToDate, no advisories) in `independent-verification.json`.

Source-level only: the backend's handling of the verdict (`playVerdict`). It
rejects a request-hash, package or five-minute timestamp mismatch, and it
reports UNRECOGNIZED_VERSION without rejecting it.

## Gaps

- The token cannot be decoded here. Only Google can decrypt it, only for the
  linked Cloud project, and repeated decodes of one token return cleared
  verdicts.
- Nothing shows that Google wrote the verdict JSON. The decode response is
  unsigned, so the page can show only that the TDX CVM sealed these bytes.
- The code that called Google is not measured here. The evidence's own scope
  says the backend is vouched for by the dstack daemon and the operator is
  trusted, and the event log needed for RTMR3 replay was excluded.
- Intel collateral, Google's key-attestation revocation list and the
  challenge's freshness are not checked.
- The verdict names a signing certificate, not APK bytes.

## Rebuild

```sh
python3 build.py    # regenerate index.html and decoded/ from these files
```
