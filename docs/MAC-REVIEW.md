# What the Mac experiment established

Reviewed against the saved September 16 code-substitution captures, the custody
replay, and the later Mac/dstack contract implementation. This is supporting
paper data, not an extra participant in the new L1 demonstration.

## Current code was actually checked

The six-step capture has honest enrollment/assertion, modified enrollment,
modified assertions under both a fresh key and the original honest key, and
restoration of the honest binary. The modified old-key assertion has a valid
signature and advances the counter, but carries the modified CodeDirectory hash.
The approved-code policy rejects it. App-ID/key-only policy accepts it.

`tools/data/apple/replay_matrix.py --at-time 1789567200` reproduces these decisions
from the archived Apple-rooted inputs and the retained CodeDirectory blobs
(`attestation-browsers/macos-app-attest/evidence/codedirectory/`). The probe
executables are not in this repository, so the code-page hashes behind each
CodeDirectory are not re-checked here.
The historical time is explicit because certificate validity at capture time is
not current admission. Missing or unsupported CDHash fields are rejected when the
code policy is selected. The experiment used macOS 27.0 (26A428) on one M4 Pro Mac.

The later historical Base-Sepolia Mac adapter also checks `approvedCDHash` at
both enrollment and subsequent assertions, with counter/context checks. Its
`appHash` policy remains separately pinned. That older adapter has not been
imported or redeployed as part of the new three-platform L1 run.

## Signer independence is still unproven

There are three different questions:

| Question | Finding |
| --- | --- |
| Can the approved developer substitute arbitrary different code under the same app identity/key? | The tested per-assertion CDHash policy rejects the substitution. |
| Can an independent developer sign the same program and satisfy this exact policy? | Not demonstrated. The policy pins Team ID/app ID as well as the signed-build CDHash. |
| Can a different transaction sender/operator participate? | Historical `execute` binds `msg.sender` to each request's `owner`, while the contract's admin `owner` controls category configuration. There is no one globally permitted transaction sender for member operations. The actual demo used one laboratory wallet, so independent operators were not tested. |

The captured honest CodeDirectory bytes themselves contain both the Team ID and
bundle ID, and SHA-256 of those exact bytes is the attested digest
`67dfc08f0eca771ae2787870ab3bffc7dfb39a7fac4db6b0c087e58c2f488d70`.
Therefore this experiment's digest is not a signer-neutral source-code hash.
Changing those bytes changes its hashed input. This inspection is not a second-
developer signing/attestation experiment.

The next bounded milestone is an independent-developer, independent-wallet Mac
join. Have a second Apple team build and sign the reviewed program, capture its
CodeDirectory, entitlements, app identity, enrollment and assertion, and compare
the measured inputs with the first build. Define an explicit admission policy for
both verified `(app identity, CDHash)` pairs, then exercise a fresh assertion and
registry join from that developer's wallet, plus changed-code and wrong-pair
rejections. This establishes participation by two specified signed builds; it
does not establish a signer-independent hash of source-equivalent programs.
Simply dropping the app-ID check does not establish that equivalence.

## Admission and custody had different results

Modified same-identity code could read the tested Keychain item and use an earlier
secret despite failing current-code admission. The subsequent memory-only receiver
bound a new ephemeral transport key to fresh attestation after restart. Replaying
old delivery failed; fresh approved delivery restored the same category key.
Run `tools/data/apple/verify_custody.py data/macos/custody --at-time 1789581600`.
Without the executables and ciphertexts it takes each CDHash from the
coordinator's `summary.json` (checked against each attestation), and checks the
parcel-authority signatures over the digests recorded in
`attestation-browsers/macos-custody/evidence/public-parcels.json`. CDHash
extraction from the executables, the authority key inside them, and the
ciphertext-to-session link are no longer re-runnable from this repository.

This tests a particular Keychain configuration and restart/delivery protocol.
It does not prove protection against a hostile kernel, memory extraction, all
other Keychain ACLs, or dynamic-dependency attacks. The standalone custody run's
Python coordinator was not an attested peer; the later Mac/dstack peer run is a
separate historical experiment.
