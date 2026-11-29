# Google Android attestation roots for Pixel review

Source: [Android's published root certificates](https://developer.android.com/privacy-and-security/security-key-attestation), retrieved 2026-09-23. Each hash is over the complete DER certificate; the Keccak value is the `PixelIssuerCacheV1` constructor input. Review the source again immediately before deployment.

| Published root | DER bytes | SHA-256 | Keccak-256 |
| --- | ---: | --- | --- |
| Current RSA root (expires 2042-03-15) | 1312 | `cedb1cb6dc896ae5ec797348bce9286753c2b38ee71ce0fbe34a9a1248800dfc` | `0x36680d82c3ad8afdf3e175e2c65b5d762bdaf6d6156e88f3a8894c6e97902a00` |
| New P-384 root (expires 2035-07-15) | 550 | `6d9db4ce6c5c0b293166d08986e05774a8776ceb525d9e4329520de12ba4bcc0` | `0x2a63aade633eaa04381862c1d433d7ebe4fdb1bb4f4ed4fcdeee1b3d635b042b` |
| Historical RSA root in Pixel fixture (expired 2026-05-24) | 1380 | `c1984a3ef45c1e2a918551de10603c86f7051b2249c4891cae3230eabd0c97d5` | `0xeb1790842e5b2793a33c103e57d1e58fdadf2c393bc5f74606292525234ddc7a` |

Google recommends continuing to trust factory-key chains ending at the historical root with subject serial `f92009e853b6b045` despite certificate validity periods, provided revocation status is checked. RKP certificates require normal validity checks. The historical Pixel fixture's four serials were absent from [Google's status list](https://android.googleapis.com/attestation/status) when checked on 2026-09-23. A later retrieval the same day contained 1755 entries (179011 bytes), SHA-256 `78a5bfe0e67008d78e5196f75c185963d1971ba5ff444810f930cbcdfcd822e7`, and `Cache-Control: public, max-age=86400`. The count changed during this work, so the deployment reviewer must fetch and record a new snapshot. This is a point-in-time observation, not an on-chain proof of future nonrevocation. `PixelIssuerCacheV1` anchors a reviewed list snapshot hash and supports irreversible on-chain serial revocation; its operator cannot grant membership or reverse a revocation.

The final locked phone must supply a fresh chain. Select its actual reviewed Google root and chain profile before deploying the cache and adapter. The historical fixture alone does not determine that root.
