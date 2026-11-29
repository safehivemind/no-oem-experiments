# Mac admission across signing identities: runbook

This is a proposed **new** experiment, not a result in the current corpus. Run A
uses a second bundle ID under the original Apple team. Run B asks a separate
Apple team to build and sign the same reviewed `Probe.swift` source. Each run
needs a fresh App Attest key, enrollment challenge, assertion challenge, and
captured signed executable. The earlier six-step substitution capture used one
team and one bundle ID; replay it first with
`python3 tools/data/apple/replay_matrix.py --at-time 1789567200` from this
repository. See [MAC-REVIEW.md](MAC-REVIEW.md) for its bounded conclusions.
These steps test whether **two curated `(app ID, CDHash)` pairs** can be
admitted. They do not by themselves satisfy the stronger goal of admitting
independently signed copies by a signer-neutral code rule; that requires the
new normalized verifier described below.

The capture program and operator scripts live in the source workspace at
`../apple-workspace/macos/{Probe.swift,build.sh,run_step.sh}` relative to this
repository. They are **templates**, not a general cross-team harness. Work in
separate copies on the participating Macs; preserve the originals and do not
copy signing keys, profiles, or keychain passwords into this repository. The
offline verifier is `tools/data/apple/core.py` and its fixed-identity wrapper
is `tools/data/apple/check_evidence.py`. The wrapper pins the historical
`DC9JH5DRMY.dev.dsmack.provider` and cannot validate a new app ID unchanged.
The current parser cannot implement a signer-independent code predicate: it
checks one full CodeDirectory digest and executable pages, not all signed
special-slot contents or bundle resources.

## Decide the identities and controls before either launch

Record a reviewed source revision and SHA-256 of `Probe.swift`, the Mac model,
macOS/Xcode versions, both full app IDs (`TEAMID.signing-identifier`), the intended
production/development App Attest environment, each signing certificate's
public identity, and who generated each challenge. Select two distinct new
signing identifiers: one registered under the original team, one under the friend's
separate team. The second team must use its **own** valid signing identity and
provisioning profile with App Attest enabled. Availability and entitlement
approval are Apple-account conditions to check before proceeding; this
repository cannot grant them. Do not reuse the old profile, entitlement plist,
or App Attest key ID across app IDs.

For the controlled comparison, compile the reviewed source **once** on the
original Mac. Make two copies of that compiled executable and sign them as
separate app identities under the same team, with their own valid profiles and
entitlements. Use the same compiled executable as the input to the friend's
separate-team signing step if transfer and their provisioning rules permit;
otherwise record their independent build and treat source-to-binary equivalence
as an additional unproven question. Record the SHA-256 of the unsigned input
and of each signed executable. Re-signing may change Mach-O layout or pages, so
compare the parser-validated signed page hashes empirically; do not mask bytes
to manufacture equality. Changed signing identifier, Team ID, profile or
signature can change the CodeDirectory. Expect separate full 32-byte digest
measurements and never ask the friend to reproduce the original digest. Use
separate capture directories and record the identity-to-directory mapping.

The historical `build.sh` compiles and signs in one invocation. It fixes
`dev.dsmack.provider`, a profile and entitlement
path under `~/dsmack-signing`, a personal Apple Development identity/keychain,
and an arm64 macOS 27 target. Split its `xcrun swiftc` output from its bundle
assembly/signing stage in local working copies; keep a recorded copy of the
exact compiler command. In each signing copy, replace hard-coded literals with
the participating team's actual signing identifier, profile, entitlement path
and signing identity/keychain. Make `CFBundleIdentifier` and signed entitlements
agree with the selected app identity and profile. On macOS, confirm the App
Attest RP ID's signing identifier from the signed artifact; do not infer it
from the display name or assume every signing identifier equals the bundle ID.
Retain the required App Attest CDHash opt-in and the intended Mac key ACL; verify
the signed result instead of assuming that editing the plist was sufficient.
Select the expected Apple validation category before capture and enforce it on
enrollment and assertion. Current `Policy.categories` only permits values 2–5;
the historical wrapper leaves categories unchecked. Extend and test it for the
chosen Mac category (for example, 3 for Apple Development or 6 for Developer
ID, according to the actual signing path) before claiming admission. An
unexpected category is a failure, not a prompt to broaden the policy.
The copied `run_step.sh` and `Probe.swift` can retain their `a-enroll`/`a-assert`
mode names because each working directory has its own `a.keyId.txt` and
`captures/`. The script refuses to overwrite captures.

## Capture each identity on its own Mac

For each prepared copy of `apple-workspace/macos`, use the existing runner. The
reviewer supplies **new, independent, unpredictable** challenge bytes
for each call, records their issuance time and intended `{app ID, key ID or new
key, action, session}`, and checks the exact bytes again at verification. The
probe accepts opaque challenge files and hashes their bytes with SHA-256 before
calling App Attest. Run this generation step in a reviewer-controlled directory,
then deliver the two files to the Mac copy and compare their SHA-256 values
before launch and after capture. This example creates two distinct 32-byte
challenges; wrap
them in an agreed canonical request encoding if admission must bind an action,
recipient or contract context. Store that encoding as the challenge file and
verify those fields independently before accepting an operation.

```sh
python3 - <<'PY'
from pathlib import Path
import secrets
for step in ('a-enroll', 'a-assert'):
    path = Path(step + '.challenge')
    with path.open('xb') as out:
        out.write(secrets.token_bytes(32))
PY
```

Once the challenge files are present in that Mac's prepared working directory,
run there:

```sh
# Before these commands: assemble/sign build/honest/CodeBindingProbe.app from
# the frozen compiled executable using this identity's profile and entitlements.
# The original build.sh is a reference for the exact compiler/signing operations;
# it must be split/parameterized for this comparison.
bash run_step.sh a-enroll
bash run_step.sh a-assert
cp a-enroll.challenge a-assert.challenge captures/
```

The Mac needs the matching Xcode SDK, App Attest capability and signing assets.
If `isSupported` is false or `generateKey`, `attestKey` or
`generateAssertion` fails, record that outcome; do not relabel it as a policy
rejection. `run_step.sh` invokes the signed app with `open -n -W`, copies the
executable, Info.plist and chosen entitlement input, captures `codesign` output,
and waits for `done.txt`. Keep the app bundle and the exact signed executable
until independent verification finishes. Check on the Mac:

```sh
codesign --verify --strict --verbose=2 active/CodeBindingProbe.app
codesign -d --verbose=4 active/CodeBindingProbe.app
codesign -d --entitlements :- active/CodeBindingProbe.app
```

Save the displayed signed entitlements separately from the input plist. Check
the actual Team ID, application identifier, bundle ID, profile, App Attest
entitlement, hardened-runtime/debug settings and Apple signature chain. The
offline Mach-O function validates executable code-page hashes and extracts its
primary CodeDirectory; it does **not** validate the whole bundle seal/CMS or
prove source-to-binary equivalence. Preserve `attestation.cbor`,
`assertion.cbor`, both `clientData.bin` files, challenge files, `keyId.txt`,
`probe`, Info.plist, signed-entitlement output, codesign output and runtime/error
files. Record SHA-256 and provenance for every copied file. Private signing keys
and profiles remain with their owner.

## Replay each enrollment and assertion

Copy public captures into separate reviewer directories. Run the following from
this repository with the paths and **independently expected** app ID set for
one identity at a time. This uses the same pinned Apple root, Mac ACL, current
certificate-time check, code-page/CDHash parser, key binding and assertion
counter logic as the historical replay. No `--at-time` override belongs in a
fresh admission decision.

```sh
APP_ID='TEAMID.example.bundle' CAPTURE='/path/to/public/captures' python3 -E - <<'PY'
import os
from pathlib import Path
from tools.data.apple.check_evidence import code_directory_hash, root
from tools.data.apple.core import Policy, verify_attestation, verify_assertion

base = Path(os.environ['CAPTURE'])
app_id = os.environ['APP_ID']
enroll, assertion = base / 'a-enroll', base / 'a-assert'
for step, folder in (('a-enroll', enroll), ('a-assert', assertion)):
    challenge = (base / (step + '.challenge')).read_bytes()
    if challenge != (folder / 'clientData.bin').read_bytes():
        raise ValueError('challenge mismatch')
digest_enroll = code_directory_hash((enroll / 'probe').read_bytes())
digest_assert = code_directory_hash((assertion / 'probe').read_bytes())
if digest_enroll != digest_assert:
    raise ValueError('signed executable changed between calls')
policy = Policy(app_id, environment='production', cdhashes=(digest_enroll,), require_macos_acl=True)
key_id = (enroll / 'keyId.txt').read_text().strip()
if key_id != (assertion / 'keyId.txt').read_text().strip():
    raise ValueError('key changed')
attested = verify_attestation((enroll / 'attestation.cbor').read_bytes(), key_id,
    (enroll / 'clientData.bin').read_bytes(), policy, root())
checked = verify_assertion((assertion / 'assertion.cbor').read_bytes(),
    (assertion / 'clientData.bin').read_bytes(), attested['public_key'], 0, policy)
print('app_id:', app_id, 'cdhash:', digest_enroll.hex(),
      'assertion_counter:', checked['counter'], 'enrollment_and_assertion: verified')
PY
```

The archived Apple-root fingerprint is pinned in `check_evidence.py`. If the
new capture uses a development App Attest environment, set the verifier's
`environment` to `development` **because that was preselected and recorded**;
do not switch it until a sample passes. Compare the assertion counter against
the stored counter for that exact key; `0` is valid only for its first
assertion. Store the new counter atomically upon acceptance. Check challenge
uniqueness, expiry and request-context fields outside this sample script. The
sample verifies attestation and assertion cryptography; it does not perform a
registry transaction or admit a member. It also leaves validation category
unchecked; the category policy change above is a required admission gate.

## Evaluate policy, then try deliberate failures

First verify each capture under its **own** independently chosen `(app ID,
CDHash)` pair. Then evaluate the proposed admission rule: accept only those two
reviewed pairs, with the enrolled key and fresh assertion checks still required
on every operation. The current single-pair `Policy` has one app ID; it cannot
represent two app IDs as one unchecked digest list. Dispatch by the expected
app ID and choose its exact digest **before** calling `verify_attestation` or
`verify_assertion`. The app ID must come from the reviewer request/policy, not
from an untrusted `runtime.json` or the claimant's own evidence. If actual
on-chain admission is desired, its adapter and registry policy need a separate
review and fresh deployment; the standalone replay is not that test.

A stronger signer-independent code claim requires new verifier work beyond
this exact-pair dispatch. Bind a supplied raw CodeDirectory to its freshly
attested full SHA-256 digest first. Compare validated executable page hashes,
code limits and flags, then inspect its security-relevant special slots. If an
identity change alters a slot digest, require the exact signed companion blob
(Info.plist, requirements, resource seal, and XML/DER entitlements as
applicable), verify its digest, and allow only reviewed identity-derived
differences. Reject unknown nonzero slots or unsupported formats. The present
thin arm64 primary-CodeDirectory parser cannot do this normalization. Retain
the Apple chain, Mac ACL, expected RP ID/category, fresh request context and
counter checks throughout.

Record the following decisions with the raw verifier error and counter, not
just a green/red label:

| Input/control | Required result |
| --- | --- |
| Each identity with its own expected app ID, full CDHash, fresh challenge and key | Authentic evidence; eligible under an explicitly selected pair |
| A's authentic capture evaluated as B's app ID (and vice versa) | Reject `wrong_app_id` |
| Each authentic capture evaluated with the other build's CDHash | Reject `cdhash_policy_failed` |
| Assertion with modified client-data bytes or another challenge | Reject signature verification |
| Reuse an assertion with its stored counter already advanced | Reject `counter_replay` |
| Alter a captured executable page | Reject the offline code-page check |
| Changed program signed by either team | Authentic evidence may exist, but reject unless its new CDHash was separately reviewed and admitted |

Do not count a failed App Attest API call, an invalid signature, or a missing
entitlement as proof that the admission policy rejected an otherwise authentic
different signer. For A, the question is whether another bundle ID under the
**same** team can be explicitly admitted; it does not isolate team effects. For
B, the useful observation is whether a separate team can produce authentic Mac
evidence and pass a policy that deliberately lists **its own** app ID and CDHash.
The original single-pair policy should reject both new identities by design.

## Interpret the result

A successful pair of runs would establish two specified signed builds and
fresh key-bound operations under a policy that lists both identities. It would
not establish a signer-neutral hash for source-equivalent programs: the attested
digest is of the entire signed CodeDirectory, whose identity/signing inputs and
executable page hashes may differ. Compare source revisions, compiler flags,
entitlements, profile, CodeDirectory fields and executable pages separately;
any equivalence claim needs a reviewed source-to-build mapping and dependency
inspection. App Attest does not itself provide that mapping. It also does not
settle hostile-kernel, memory-custody, dynamic-library, or independent-wallet
behavior. Those claims require separate experiments and evidence.
