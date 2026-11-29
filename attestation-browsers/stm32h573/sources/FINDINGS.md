# no-OEM attestation on STM32: Secure Manager (H5/U5) PASSES; U3 FAILS

Question: which STM32 supports **no-OEM / devproof** attestation (developer in the attacker set) — an
SGX-like coprocessor where a vendor-immutable stage measures the OEM app and binds it into a vendor-rooted
attestation the OEM cannot forge (EREPORT property). Source: UM3254 (Secure Manager for STM32H573),
an6007 (STiRoT H5), an5156 — in refs/. Captured 2026-06-06.

## Verdict
- **U3 (U385/U3C5): FAILS.** No Secure Manager / STiRoT in the family (OEMiROT only). DUA/`Initial_Attestation_KWE`
  SELF-REPORTS the measurement (app hashes itself). Proves genuine silicon, not ST-rooted code identity.
- **H573 via the CLOSED STM32 Secure Manager (X-CUBE-SEC-M-H5 / STM32Trustee-SM): PASSES.** Bare STiRoT alone is
  just secure boot; the **closed Secure Manager** is the mechanism.
- **U585 / U5: FAILS for no-OEM as available.** U585 has PSA attestation but ONLY via **TF-M** (open-source
  secure firmware the OEM builds+signs → OEM controls/forges the measurement = same hole as U3). No closed
  X-CUBE-SEC-M for U5 found (Secure Manager appears H573-specific). TRAP: "supports PSA initial attestation" ≠
  no-OEM — TF-M-based attestation is OEM-controlled. U585+external STSAFE-A110 doesn't help (separate die
  attests itself, not the U585 app). N6/H7: confirm the closed-SM package per part, don't assume.

## Evidence (UM3254)
- EAT `Software components` (Table 4): `Measurement value = "hash of the invariant software component in
  memory at startup time" (32B SHA256)`. Changelog adds **"The NSPE measurement type"** → the OEM NON-SECURE
  app is measured into the token.
- Measurer = **immutable SMiRoT** (ST ROM-rooted first-stage secure boot). `Implementation ID` = ST ROM
  version ‖ **SMiRoT hash**.
- Secure world at **PSA isolation level 3** (sandboxed); "each secure service … can only access its own
  resources." OEM NS app / OEM secure modules (SMDK) are isolated → **cannot read the IAK or forge the token.**
- ST pre-provisions a **unique ECC keypair + certificate** ("DUA initial attestation key"); the SM alone signs
  the EAT with it → ST-rooted, verifier-checkable (SAME DUA/ST-root path we verified for the U385).
- Internal tamper on SAES/AES/PKA/TRNG (Tamper 9/15); SESIP3/PSA-L3 class → edge physical model addressed to
  the strongest commercial MCU level (not lab-proof).

## Why this is the SGX analog
`Software components[NSPE].Measurement value` ≈ MRENCLAVE; SMiRoT+SM ≈ the immutable measurer; the L3-isolated
attestation service signing with the ST-provisioned IAK ≈ EREPORT + the Intel-rooted quote. Developer holds the
NS-app signing key but is locked out of the secure domain, so they can boot code but not forge its measurement.

## Verifier policy (what a relying party checks)
ST cert chain on the IAK + `Implementation ID` (expected ROM ver + SMiRoT hash) + `Software components` NSPE
`Measurement value` ∈ allowedCode + `Security life cycle` = Locked + fresh `Auth challenge` (nonce).

## Confirm-for-rigor — CLOSED 2026-06-06
1. ✅ NSPE measured: UM3254 Table 4 "Measurement type" = "NSPE" for a nonsecure application; example token's
   installed components list "Nonsecure application ('NSPE')". Measurement = SHA256 of the NS image at startup.
   CAVEAT: present ONLY when the NS app is installed by SMuRoT (production path) — NOT in IDE/dev download mode
   (footnote: "not installed by SMuRoT"). So verifier MUST require Security life cycle = Locked/Closed AND the
   NSPE component present. In dev mode the lifecycle claim exposes it → verifier rejects. = full-image, immutable-
   stage measurement = MRENCLAVE-equivalent. CONFIRMED.
2. ⚠️ IAK cert: UM3254 §4.2.3 — two ST certs provisioned in system flash (DUA initial-attestation + DUA user),
   X.509, issued by a CA, retrievable from device. **CORRECTION 2026-06-06 (deeper dig):** NOT the same root we
   chained for U385. The U385 chain was the DUA *USER* cert → openly-published `ST CA 01 for STM32 User`. H573
   attestation uses a SEPARATE **"ST CA DUA initial attestation" CA that ST "delivers under license, must be
   requested from STMicroelectronics"** (UM3254 §6) — NOT openly published (STM32CubeH5 has no Certificates
   folder; STM32CubeU3 publishes the user root only, and U3 has no init-attest cert). So the attestation trust
   anchor is license-gated → public verifiability hinges on whether that CA may be redistributed. Full analysis:
   `h5-trust-anchor-and-verification-chain.md`. THIS IS NOW THE #1 OPEN ITEM, not a confirmed nicety.
3. ✅ Parts: "STM32H573xx are the FIRST products to support" the Secure Manager; only package = X-CUBE-SEC-M-H5
   (H573, NOT H56x). NO closed Secure Manager package found for N6 / H7 / WBA / U5 — those families only ship
   TF-M (OEM-built = NOT no-OEM). So as of 2026-06, **H573 is the ONLY no-OEM-capable STM32.** ("First" implies
   ST may add more — recheck ST's STM32TRUSTEE-SM "Part numbers" tab over time; couldn't load it live, Akamai.)

## Next steps (no-OEM coprocessor on H5/U5)
- Acquire a board: NUCLEO-H563ZI / STM32H573I-DK (Secure Manager supported), or U585 (B-U585I-IOT02A).
- Install the ST Secure Manager package; build a minimal NS app; provision to Locked; pull a live EAT.
- Verify the EAT off-chain (extend the U385 verify_eat.py — same COSE/CBOR + ST-root chain) and on-chain
  (a Secure-Manager IVerifier analogous to Stm32DuaVerifier in interop-repo).
- Then the shared-key coprocessor: admission gated by the NSPE measurement (true no-OEM), peering via the
  trust-the-sequencer light client (seq-lightclient/), sealing via the SM's PSA ITS (encrypted, device-bound).

---

## 2026-08-18 — first light on real H573 silicon, and an NDA-free route to the anchor

Read both DUA packs off the STM32H573I-DK over SWD (board on build host A, pyOCD,
`connect_mode=halt`). **Gotcha: the core must be halted first** — an idle app
sitting in WFI makes every AP read return zeros instead of erroring, which looks
exactly like an empty/protected region. Halting turned all-zeros into real data.

    PACK1 0x0BF9FE00  init-attest  tag 48402011   (ST's H56x/H573 perso-data tag)
    PACK2 0x0BF9FC00  user         tag 48403011

`host/reconstruct_h5_cert.py` ports `UTIL_CERT_GetCertificate` for H5 (templates
from the X-CUBE-SEC-M-H5 package, blob offsets from `stm32h573xx.h`; the user
offsets 12/76/140 are identical to U3's, init-attest is 152/216/484 with its own
template offsets). Both leaves reconstruct:

    user        CN=stm32h5xx-user-011700000000000b718f
                issuer CN=ST CA 01 for STM32 User                  -> CHAIN OK, depth 2
    initattest  CN=stm32h5xx-initial_attestation-011700000000001005c2
                issuer CN=ST CA 01 for STM32 Initial Attestation    -> anchor is NDA-gated

The user leaf verifying against the **published** root is the milestone: ST-rooted
device identity on the H573, no firmware, no Secure Manager, no CubeProgrammer.

### The anchor may be derivable rather than obtainable

ST licences the init-attestation CA, but a P-256 signature plus its message
determines the signing key up to two candidates, and the leaf carries both.
`host/recover_issuer.py` does the recovery.

**Positive control (this is what makes it credible):** run the same machinery on
the *user* leaf, whose real root IS published. Recovered candidates:

    047c564b87af81f35c3b267d4a8e74a4ac…
    048ccc92f8d5dec192fddff4b50234e1f6…   <- exactly the published ST H5 root key

So the reconstruction is byte-exact and the recovery is sound on this part. This
control is precisely what the U3C5 attempt lacked, where a wrong CN template made
the recovered candidates meaningless.

Applied to the init-attest leaf (`host/initattest_candidates.txt`):

    0408643f8ca87a29398ef9b05de953630d…
    04e2a0eda50a72a00249d658c8c147f2d8…

One of these is the public key of `ST CA 01 for STM32 Initial Attestation`. With
one die that is a prediction, not an anchor — verifying a leaf against a key
recovered from that leaf is circular and both candidates work by construction.
**Two independently purchased dies signed by the same CA give two candidate pairs
whose intersection is a single key**, which is a determination rather than a
circularity; `recover_issuer.py` takes several leaves and intersects. Cost of
deciding it: one more H573 die.

Note this yields the CA *public key*, which is all a verifier needs — the signed
CA certificate was never the requirement. Whether relying on a key derived from
silicon you own sits inside or outside the licence is a question for counsel, not
for this file.

### Can the user leaf be "lifted" to the init-attest one? (2026-08-18)

Two separate questions: is there a binding to exploit, and can the user key sign
at all on this part.

**ST does not cross-bind the two certificates.** Checked against the real die's
packs: the serials differ (`011700000000001005c2` init-attest vs
`011700000000000b718f` user) and the longest common byte-run between PACK1 and
PACK2 is 16 bytes of padding. No shared die UID, no shared serial, nothing an
outside verifier could use to tie one leaf to the other. (Also noted: PACK1 holds
two records — tag `48402011` at +0 and `48402111` at +140 — which is why the
init-attest pubkey/sign offsets 152/216 are 12/76 within the *second* record.)

**The user key CAN sign, via the Secure Manager, not via RSSe.** X-CUBE-RSSe
v2.1.0 ships `RSSe_KW` for H553 and H5Fx only — there is **no key-wrap binary for
H56x/H573**. The reason is that the Secure Manager exposes the DUA user private
key to the non-secure app directly as a built-in PSA key:

    Middlewares/ST/secure_manager_api/.../psa/crypto_values.h:2099
        #define PSA_KEY_ID_ST_DUA_USER  ((psa_key_id_t)0x3ffffffe)
    Projects/STM32H573I-DK/Applications/ROT/SMAK_Appli/Src/cryp.c:156
        FW_APP_CRYPTO_EcdsaSignMsg(PSA_KEY_ID_ST_DUA_USER);

So application code can sign arbitrary messages with a key whose certificate
chains to ST's **published** root. That is the capability a lift would need.

**But the naive lift fails.** Because *any* non-secure application can use that
key, a statement it signs is only as trustworthy as the code running when it was
signed. Malicious firmware can sign "my init-attest key is X" for an X it
controls, or relay a genuine EAT from a different die — the classic cuckoo
attack. The user key proves genuine silicon; it never proves truthful software.
Nothing carries the measurement except the EAT, whose CA is licence-gated. There
is no purely cryptographic path from one leaf to the other.

**The lift that does work: bind the boot configuration, not the IAK.** During the
provisioning window, while the anointing enclave controls the part and before it
is locked:

  1. challenge the device -> user-key signature over a nonce, verified to ST's
     published root  => genuine ST silicon, die S
  2. flash image H, provision `hash(P)` as the boot trust anchor, lock the part
  3. device signs, with the same user key, a statement binding
     (die S, anchor `hash(P)`, lifecycle Locked)
  4. the enclave emits its TDX quote over the whole transcript

A third party then checks: ST's public root gives genuine die S; the enclave quote
gives "published ceremony code anointed image H under key P, and P is destroyed";
the device's own signature gives "die S committed to anchor hash(P)". Therefore
die S can only ever run H — with no NDA anywhere in the chain.

Residual: step 3 is trustworthy only because it happened while trusted code ran,
so the enclave must know the die it is talking to is the die it just provisioned.
That is the ordinary provisioning-line assumption, now held by an enclave that
leaves a receipt rather than by a person who promises. After locking, the device
cannot run anything else, so the statement stays true.

## 2026-08-23 — live EAT on real H573, whole chain verified with no NDA material

End-to-end, on the DK attached to build host A:

    EAT (COSE_Sign1, ES256)
      -> signature verifies against the IAK               [1]
         in CN=stm32h5xx-initial_attestation-011700000000001005c2
      -> that leaf verifies against                       [2]
         CN=ST CA 01 for STM32 Initial Attestation
         whose public key was RECOVERED, never licensed

Reproduce: `host/verify_chain.py host/eat_live_20260823.hex host/h573_dua_initattest_leaf.pem`.

### The anchor: second sample was already on disk

`recover_issuer.py` needs two leaves from the same CA; one die is circular. The
second leaf did not require buying a die — **UM3254 Rev 8 Figure 7 prints a
complete example DUA init-attest certificate from a different die**, serial
`01170000000000014b28` vs our `011700000000001005c2`. The figure is a raster
image (`pdftotext` yields nothing); `pdfimages -f 22` gives a 604x500 PNG, and
crop + 6x LANCZOS makes the openssl dump legible.

Rather than OCR the base64, substitute that die's serial / CN-text / 65-byte
pubkey into OUR leaf's `tbs_certificate_bytes` — equal-length swaps, same fixed
ST template — then recover from the figure's printed signature. 2x2 candidates
intersect to exactly one key:

    04e2a0eda50a72a00249d658c8c147f2d8204ec4d83ed5b304a5d71e861e2ddc96
    1b3015abaa48096df0f2fea52af6566acb9d4355d3b0694dfe38e152bbcebae0

**The intersection self-validates the transcription**: one wrong byte changes the
SHA-256, changes the recovered keys, and the sets go disjoint. False positive
~2^-256. Saved to `host/st_ca_01_initattest_recovered_pub.pem`; the reconstructed
figure leaf is `host/um3254_fig7_initattest_leaf.pem`.

### Provisioning round-trip is safe and reversible

    0xED Open / TZEN 0xC3  --SFI-->  0xC6 TZ-Closed / TZEN 0xB4  --regression-->  0xED Open

Ran it three times. **LOCKED is the only unrecoverable state** — ST's `DA/da.py`
raises `ProductStateLocked` for it and regresses everything else; regression
itself calls `disable_trustzone()`. Stock `Option_Bytes.csv` targets 0xC6 and
never writes LOCKED. DUA cert packs survive regression **byte-identical**
(system flash, not user flash) — verified by re-reading and comparing hashes.

### Build/flash order (the thing that cost the most time)

ST's SMAK_Appli readme is explicit and I got it backwards twice. Correct order:

1. provision Secure Manager FIRST (SFI with `SMAK_Appli/Binary/` empty)
2. THEN build the NS app — its prebuild reads the provisioned config
3. THEN `python project.py download` — a separate firmware-update flash

Baking the app into the SFI produces a board that boots SM (General Info prints)
then hangs in `HAL_RCCEx_GetPeriphCLKFreq`, or boot-loops. Symptom is silence on
the VCOM; `pyocd` PC sampling + `addr2line` against the ELF is how to see it.

Toolchain notes: system `arm-none-eabi-gcc` rejects ST's `-fcyclomatic-complexity`
(diagnostic-only; safe to `sed` out of the generated `*.mk`). `pre-build` calls
`python`, not `python3`, and needs colorlog+click — the shim must be a wrapper
**script**, not a symlink, or venv detection breaks. `post-build` needs
CubeProgrammer at `~/STMicroelectronics/STM32Cube/STM32CubeProgrammer/...`, an
extra path level the Linux installer does not create. Built in Docker on build host A
against the package at an identical absolute path so the generated makefiles
resolve.

### What this does and does not establish

Establishes: an ST-held key, in ST's closed Secure Manager, signs a token
carrying a **SHA-256 measurement of our own non-secure application**
(`SW_COMPONENTS[NSPE]`), and a third party can check the whole chain with only
public material plus a key derivable from silicon they own. That is
MRENCLAVE-shaped — a code measurement, not a signer identity — which is the
property U3 lacks and the one the paper's empty quadrant needs.

Two gaps before it is usable as a verifier:

- **lifecycle is `0x4000` NON_PSA_ROT_DEBUG**, not `0x3000` SECURED. Note the
  NSPE measurement is present anyway, which is better than the earlier note
  predicted — but the lifecycle claim honestly exposes the non-production state,
  so `verify_chain.py --require-secured` correctly rejects it. Production tokens
  need CLOSED/LOCKED.
- **the golden hash — SOLVED, same day, see below.**

### The golden hash: NSPE measurement reproduced offline

`host/nspe_measurement.py` computes the expected claim from build output alone.

`appli_enc_sign.bin` is MCUboot format (magic `0x96f3b83d`, hdr 1024, img 68592,
prot_tlv 108, load `0x0805e000`). Hashing that file gets you nowhere because its
payload is **encrypted** — SMuRoT measures the *plaintext* image. The claim is

    SHA256( header || app.bin || 0x00 * (img_size - len(app.bin)) || protected_tlvs )

i.e. exactly the region MCUboot signs. Zero padding, not 0xFF (checked both).
The 12 padding bytes matter. This reproduces
`0effd5249cc2e3d18c2e8b52b6b2502f727893b6e1392330d4457ad5574b070f` exactly, and
independently agrees with the `IMAGE_TLV_SHA256` (type `0x10`) the packaging step
writes into the image's own TLV trailer at offset 69732.

So the loop closes with no secrets: publish the app `.bin` and the packaged
image, and any third party computes the expected measurement and compares it to
what an ST-held key attested.

    python3 nspe_measurement.py appli_enc_sign.bin STM32H573I-DK_SMAK_Appli.bin
    python3 verify_chain.py eat_live_20260823.hex h573_dua_initattest_leaf.pem \
            --expect-nspe <that hash>          # chain OK
    # negative control: flip the last nibble -> REJECTED, exit 1

**Remaining gap is now only the lifecycle**, and it is not a one-way door:
RM0481 "Transition to Open state" — *"This transition is a full regression. The
starting state is any except Open and Locked."* So CLOSED regresses; only LOCKED
does not. (Caveat from the same page: if the debug unlock policy is set to
"locked", no regression is accepted regardless — stock config does not set it.)

### Production posture reached: PRODUCT_STATE Closed, lifecycle SECURED

Authoritative product-state encoding, from CubeProgrammer's own device DB for
0x484 (`Data_Base/STM32_Prog_DB_0x484.xml`) — note ST annotates 0x72 itself:

    0xED Open | 0x17 Provisioning | 0x2E iRoT-provisioned
    0xC6 TZ-Closed | 0x72 "Closed, Debug disabled, regression is possible" | 0x5C Locked

`PRODUCT_STATE` is Access=R in FLASH_OPTSR_CUR but Access=W in the PRG register
at `0x40022054`, so progressing is a one-liner from TZ-Closed with the app
already installed and working:

    STM32_Programmer_CLI -c port=SWD mode=HOTPLUG -ob PRODUCT_STATE=0x72

It then reports `Error: Unable to reconnect after setting the Option Bytes` —
**this is success, not failure**: Closed disables debug, so the reconnect can't
happen. The app keeps running and the UART menu stays responsive.

Resulting token (`host/eat_closed_20260823.hex`) with the full policy enforced:

    verify_chain.py eat_closed_20260823.hex h573_dua_initattest_leaf.pem \
        --expect-nspe 0effd524…4b070f --require-secured
    -> SECURITY_LIFECYCLE: 0x3000 (SECURED)
    -> NSPE v1.0.0  0effd524…4b070f
    -> chain OK

Order matters: install the app while still TZ-Closed, then progress to Closed.
`project.py download` needs the bootloader/debug path that Closed shuts off.

**The exit is confirmed present without spending it.** `da.py --discovery` from
Closed returns `PSA lifecycle: ST_LIFECYCLE_CLOSED`, `Debug Authentication:
Discovery Success`, and lists `(a/14) ==> Full Regression` among the authorized
permissions. So the board in its production posture still has a documented,
credential-gated way back to Open.

### Freshness: host-supplied nonce, and the measurement proven to track code

`SMAK_Appli` signs a hard-coded all-zero `AuthChallenge`, so its token is a
constant and replays forever — fine for a bring-up demo, useless for remote
attestation. `firmware/0001-eat-host-supplied-nonce.patch` adds menu option `2`
to `eat.c`: read 32 bytes as 64 hex chars off the console into `AuthChallenge`,
then emit the token. (The ST package is gitignored, so the change lives here as a
patch against the pristine v2.1.0 source.)

Live, from the Closed board:

    host nonce   07ca9f122b1882939e63ac253bb07ec939f5118a3daa4b0d4743d396b4a48339
    token -75008 07ca9f122b1882939e63ac253bb07ec939f5118a3daa4b0d4743d396b4a48339

**The reflash also produced the demonstration the static check could not.**
Rebuilding with the nonce support changed the application, so the measurement
moved with it:

    old app (fixed challenge)  0effd5249cc2e3d18c2e8b52b6b2502f727893b6e1392330d4457ad5574b070f
    new app (host nonce)       92a7e9ee73c8465e707b3c21fc1c0b09fb605319216a358279ede807f485e071

`verify_chain.py --expect-nspe <old>` **rejected** the new token, and
`nspe_measurement.py` reproduces the new value exactly from the new build output
(and agrees with the new image's own `IMAGE_TLV_SHA256`). So the claim is not
merely "a hash is present" — change the code, and the attested measurement
follows, checkably, offline.

Evidence: `host/eat_nonced_20260823.hex` (fresh nonce, lifecycle SECURED).
