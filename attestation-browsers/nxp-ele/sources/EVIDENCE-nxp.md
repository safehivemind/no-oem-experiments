# EVIDENCE — `sections/bg-nxp.tex` (NXP EdgeLock Secure Enclave)

Edit-time evidence ledger. Every factual claim in `bg-nxp.tex` mapped to an on-disk
source + verbatim quote. Quotes are exact substrings of the cited `.txt` (pdftotext
output) or source file. Internal double-check doc — not part of the paper.

Root PDFs converted at edit time:
`pdftotext -layout <workspace>/RM00284.pdf /tmp/RM00284.txt`,
same for `UM12021.pdf` and `rt1180-se051/refs/datasheets-appnotes/IMXRT1180RM.pdf`.
NOTE: the draft attributes the RoT / not-customer-programmable language to "the RT1180
reference manual"; the verbatim hits are in **IMXRT1180RM.pdf** (the public RT1180 RM),
NOT in RM00284.pdf (which is the family-level ELE HSM *API* reference, Rev 4.3, and does
not contain that prose). Consider changing the citation to IMXRT1180RM.

---

## Claim: ELE is an on-die security subsystem in i.MX 8ULP / i.MX 93 / i.MX RT1180
- **Draft**: "The EdgeLock Secure Enclave (ELE) is an on-die security subsystem in NXP's i.MX~8ULP, i.MX~93, and i.MX~RT1180 parts."
- **Status**: verified
- **Source**: <workspace>/paper/refs/nxp-ele/techday/Security_Beyond_Cryptography_-_What_is_the_EdgeLock_Secure_Enclave.txt — NXP Tech Days, "Security Beyond Cryptography – What is the EdgeLock Secure Enclave", © 2021, line 17 · URL: https://community.nxp.com/pwmxy87654/attachments/pwmxy87654/tech-days/429/1/Security%20Beyond%20Cryptography%20-%20What%20is%20the%20EdgeLock%20Secure%20Enclave.pdf
  - **Quote**: > "Evolved on-die security with run-time attestation, silicon root of trust,"
- **Source (part membership)**: <workspace>/paper/refs/nxp-ele/imx-secure-enclave/repo/include/hsm/internal/... and RM00284 abstract — /tmp/RM00284.txt line 12 · URL: https://www.nxp.com/docs/en/user-guide/RM00284.pdf
  - **Quote**: > "91, i.MX 93, i.MX 95, and i.MX 943 Hardware Security Module (HSM) solutions for the EdgeLock"
- **Notes**: "on-die" is verbatim from the deck title slide. i.MX 8ULP and i.MX 93 membership confirmed by PSA Certified entries (S400 on i.MX8ULP, i.MX93 EdgeLock Secure Enclave) and RM00284 abstract; RT1180 membership confirmed by IMXRT1180RM + our captures. RM00284 abstract lists 8ULP/91/93/95/943 but (oddly) not RT1180 — RT1180 ELE coverage is in IMXRT1180RM instead.

## Claim: ELE runs its own firmware on a sealed block with private ROM, RAM, and a PUF
- **Draft**: "It runs its own firmware (the \texttt{S400}/\texttt{S401} security core) on a sealed block with private ROM, RAM, and a physically unclonable function (PUF)"
- **Status**: verified (with naming caveat)
- **Source**: <workspace>/paper/refs/nxp-ele/techday/EdgeLock-Secure-Enclave-Technology-Six-Pack.txt — NXP "EdgeLock Secure Enclave Technology Six-Pack" training presentation, lines ~139-145 · URL: https://www.nxp.com/docs/en/training-presentation/EdgeLock-Secure-Enclave-Technology-Six-Pack.pdf
  - **Quote**: > "NXP introduces / EdgeLock Secure Enclave — / a root of trust integrated on / NXP edge processing platforms / • Dedicated security unit, with its own CPU core, / immutable memory (ROM) and other memories, / physically isolated from the rest of SoC"
- **Source (PUF)**: <workspace>/paper/refs/nxp-ele/techday/Security_Beyond_Cryptography_-_What_is_the_EdgeLock_Secure_Enclave.txt — lines ~402, 420 (block diagram labels)
  - **Quote**: > "PUF"  (appears as a labeled block alongside "Roots of Trust", "RNG", "RAM" in the Secure Enclave architecture diagram, lines 401-420)
- **Source (S400/S401 naming)**: S401 = the Sentinel core instance on RT1180 — /tmp/IMXRT1180RM.txt lines 35110, 37186 (`s401_ipi_noclk_ref1`, `S401 AXI` in bus diagrams); S400 = Sentinel400 on i.MX8ULP — <workspace>/paper/refs/nxp-ele/certifications/psacertified_s400-on-i-mx8ulp.txt line 1; "Sentinel" naming in <workspace>/paper/refs/nxp-ele/imx-secure-enclave/repo/include/hsm/internal/hsm_dev_attest.h line 43.
  - **Quote** (RM): > "S401 AXI"
  - **Quote** (PSA): > "Silicon S400 on i.MX8ULP"
  - **Quote** (header): > "buffer size in bytes for SHA256 of Sentinel ROM patch fuses"
- **Notes**: "Dedicated security unit, with its own CPU core, immutable memory (ROM) and other memories, physically isolated" is the verbatim backing for "own firmware … sealed block with private ROM, RAM". The PUF is a labeled diagram block (not prose). S400/S401 are NXP's internal "Sentinel" core generation tags — S400=8ULP/93, S401=RT1180; the public docs use "Sentinel" / "ELE-AP" in prose and "S401" only in register/bus names. "sealed block" is the author's paraphrase of "physically isolated from the rest of SoC".

## Claim: RT1180 RM calls ELE-AP the "root of trust for platform security" and not customer-programmable
- **Draft**: "the RT1180 reference manual describes the ELE-AP as the ``root of trust for platform security'' and states it is not customer-programmable."
- **Status**: verified
- **Source**: <workspace>/rt1180-se051/refs/datasheets-appnotes/IMXRT1180RM.pdf (→ /tmp/IMXRT1180RM.txt), i.MX RT1180 Reference Manual, lines 17078 and 17172 · URL: https://www.nxp.com/docs/en/reference-manual/IMXRT1180RM.pdf
  - **Quote** (RoT): > "EdgeLock Secure Enclave (Advanced Profile) (ELE-AP) acts as a Root of Trust for platform security. It manages the SoC / life cycle, enforces secure boot, controls debug access, and provides full key management and key isolation from the rest / of SoC."
  - **Quote** (not customer-programmable): > "The ELE is not customer programmable. To use the ELE provided services, the ELE and SoC domains requesting / (requestor) ELE services communicate using one of the available Messaging Units (S3MU)."
- **Notes**: Exact phrase is "Root of Trust for platform security" (capitalized) and "not customer programmable" (no hyphen). Draft hyphenates "customer-programmable" — harmless paraphrase. SOURCE FIX: this is IMXRT1180RM, not RM00284; "RT1180 reference manual" in the draft is correct if it refers to IMXRT1180RM.

## Claim: ELE is fabricated with and bound to the cores it serves
- **Draft**: "The ELE is fabricated together with, and bound to, the Cortex-A/-M cores it serves."
- **Status**: verified
- **Source**: <workspace>/paper/refs/nxp-ele/techday/EdgeLock-Secure-Enclave-Technology-Six-Pack.txt — lines ~136-141 · URL: https://www.nxp.com/docs/en/training-presentation/EdgeLock-Secure-Enclave-Technology-Six-Pack.pdf
  - **Quote**: > "EdgeLock Secure Enclave (integrated on MCU/MPUs)"
  - **Quote**: > "a root of trust integrated on / NXP edge processing platforms"
- **Notes**: "integrated on MCU/MPUs" / "physically isolated from the rest of SoC" support on-die integration. "fabricated together with" is an inference from on-die integration, not a verbatim phrase. Defensible but soft — could soften to "integrated on-die with".

## Claim: ELE runs AHAB secure boot, successor to HAB, recording the boot chain
- **Draft**: "It runs secure boot --- Advanced High Assurance Boot (AHAB), the successor to the older i.MX High Assurance Boot (HAB) --- authenticating and recording the boot chain before application code executes."
- **Status**: verified (AHAB) / verified-by-inference (successor-to-HAB)
- **Source**: /tmp/IMXRT1180RM.txt — i.MX RT1180 Reference Manual, ch.12 boot ROM, lines 19930-19936; HAB-as-legacy at lines 1571, 24647, 24897 · URL: https://www.nxp.com/docs/en/reference-manual/IMXRT1180RM.pdf
  - **Quote** (AHAB): > "A key feature of the boot ROM is the ability to perform a secure boot. The boot ROM is also called Advanced High-Assurance / Boot (AHAB) which protects the system from executing unauthorized program images. Before the AHAB allows the user image to / execute, the image must be signed."
  - **Quote** (HAB legacy): > "The first word of each structure matches the format as used in HAB and other legacy (i.MX 6/7) used data structures"
  - **Quote** (inheritance): > "format of the SRK table is inherited from HAB v4.x"
- **Notes**: RM spells it "Advanced High-Assurance Boot" (hyphen); draft drops the hyphen. RM does not literally say AHAB is "the successor to" HAB; it calls HAB "legacy (i.MX 6/7)" and says AHAB inherits HAB v4.x structures — strongly implies succession but is an inference. "recording the boot chain" is NOT in this quote (RM describes authenticate/verify); the measurement-recording aspect is backed by the attestation token's `sha_rom_patch`/`sha_fw` fields below, not by the AHAB boot-ROM text. Consider rewording "recording" or cross-citing the token fields.

## Claim: EdgeLock 2GO injects per-device key material and issues device-attestation certificates (DAC)
- **Draft**: "NXP's EdgeLock~2GO provisioning service injects per-device key material and issues device-attestation certificates (DAC)."
- **Status**: verified
- **Source**: <workspace>/paper/refs/nxp-ele/edgelock2go/NXP-EDGELOCK-2GO-factsheet.txt — NXP EdgeLock 2GO fact sheet, lines 81-84, 35-36 · URL: https://www.nxp.com/docs/en/fact-sheet/NXP-EDGELOCK-2GO.pdf
  - **Quote**: > "Secure injection of device attestation keys into" … "Flexible options for delivery of device attestation / certificates"
  - **Quote**: > "Provisioning services for credential injection / and maintenance"
- **Source (per-device)**: <workspace>/paper/refs/nxp-ele/edgelock2go/AN14544.txt — AN14544 "EdgeLock 2GO Services for MPU and MCU" Rev 1.1, 2025-03-27, lines 49-51 · URL: https://www.nxp.com/docs/en/application-note/AN14544-test.pdf
  - **Quote**: > "These roots of trust allow EdgeLock 2GO to customize / the devices and provision them with your device-specific certificates and keys."
- **Notes**: Fact sheet uses "device attestation keys" and "device attestation certificates" verbatim; the "(DAC)" acronym itself is not spelled out in these files (it is standard Matter/CSA terminology). Strong support.

## Claim: EL2GO trust anchor is a customer-controlled CA, not an NXP fab root
- **Draft**: "In the EdgeLock~2GO flow the trust anchor is a \emph{customer}-controlled CA, not an NXP fab root."
- **Status**: verified (with nuance)
- **Source**: <workspace>/paper/refs/nxp-ele/edgelock2go/AN14544.txt — AN14544 Rev 1.1, §3.1 Proxy flow, lines 170-178 (Figure 2 + steps); device-specific certs at lines 49-51 · URL: https://www.nxp.com/docs/en/application-note/AN14544-test.pdf
  - **Quote** (OEM owns the cert material): > "OEM keys and certificate"
  - **Quote** (OEM configures): > "1. OEM configures secure objects via the EdgeLock 2GO portal or API."
  - **Quote** (OEM RoTKH): > "OEM firmware authentication key hash (ROTKH/SRKH)"
- **Notes**: AN14544 distinguishes the **EdgeLock 2GO Root of Trust** (the encryption RoT injected at NXP manufacturing, line 175: "encrypts with EdgeLock 2GO root of trust") from the **OEM keys and certificate** that EL2GO provisions onto the device. So the *device-identity* CA is OEM/customer-controlled while the *provisioning-channel* RoT is NXP's — the draft's claim is correct for the identity/attestation anchor but the doc has two distinct "roots". The factsheet (line 152) also offers "Use NXP-approved root for Matter and Qi" as an option, so customer-controlled-CA is the general flow but not the only one. Caveat: no public CA-hierarchy diagram or fingerprints in any pulled doc (INDEX.md "Still missing": AN14586 and the intermediate-CA list are DocStore-gated).

## Claim: Matter DCL publishes vendor product-attestation-authority roots
- **Draft**: "For the Matter use case, the Matter Distributed Compliance Ledger (DCL) publishes vendor product-attestation-authority roots so that device-identity certificates can be verified."
- **Status**: verified (DCL mechanism sourced from CSA; NXP-as-PAA sourced from NXP factsheet)
- **Source (DCL mechanism)**: <workspace>/paper/refs/matter/csa-DCL_Whitepaper.txt — Connectivity Standards Alliance, "Distributed Compliance Ledger and the IoT," §II, lines 103-111 · bib key `csa_dcl_whitepaper`
  - **Quote**: > "The Distributed Compliance Ledger (DCL), which was created by Connectivity Standards [Alliance] ... allow[s] parties [vendors, official test houses, and Certification Centers] to publish public information about a given device or class of devices. ... a cryptographically secure distributed ledger of certified IoT devices and their roots of trust, without one company or an entity in charge of the ledger."
- **Source (NXP is a PAA)**: <workspace>/paper/refs/nxp-ele/edgelock2go/NXP-EDGELOCK-2GO-factsheet.txt — lines 39-40, 152 · URL: https://www.nxp.com/docs/en/fact-sheet/NXP-EDGELOCK-2GO.pdf
  - **Quote**: > "Approved Product Attestation Authority (PAA) / for Matter device certificates"
- **Notes**: FIXED — the DCL-publishes-roots mechanism is now sourced to the CSA DCL white paper (in `refs/matter/`, not `refs/nxp-ele/` where the term does not appear), and NXP-as-PAA to the NXP factsheet. Both halves of the draft sentence are grounded. Bib entry `csa_dcl_whitepaper` added.

## Claim: captured ELE token is 272 bytes, V2 layout, soc_id = 0x1180
- **Draft**: "The response is a \texttt{272}-byte structure (V2 layout, \texttt{soc\_id}~$=$~\texttt{0x1180});"
- **Status**: empirical (our measurement)
- **Source**: <workspace>/rt1180-se051/refs/attestation-samples/first-light.md — "First-light ELE_Attest capture — MIMXRT1180-EVK", 2026-05-17 (field-by-field table). Raw bytes: <workspace>/rt1180-se051/refs/scratch/ele_attest_nonce01_a.hex (and _b, nonceFF).
  - **Quote**: > "| 2 | 2 | `length` (LE) | `0x0110` = 272 |"
  - **Quote**: > "| 1 | 1 | `ver` | `0x02` (V2 layout — has dev_addn_info) |"
  - **Quote**: > "| 4 | 2 | `soc_id` (LE) | **`0x1180`** ← confirms RT1180 silicon |"
- **Source (layout authority)**: <workspace>/paper/refs/nxp-ele/imx-secure-enclave/repo/include/hsm/internal/hsm_dev_attest.h (`op_dev_attest_args_t`) — confirms field order matches.
- **Notes**: Layout independently matches the public NXP header byte-for-byte ("No NXP DocStore docs needed for parsing"). Solid.

## Claim: signature is 96 bytes raw ECDSA P-384 r||s over SHA-384, randomized (not RFC 6979)
- **Draft**: "its \texttt{signature} field is \texttt{96}~bytes of raw ECDSA P-384 $r\|s$ over SHA-384, randomized (not RFC~6979 deterministic)."
- **Status**: empirical (our measurement)
- **Source**: <workspace>/rt1180-se051/refs/attestation-samples/first-light.md — §"Signature properties (confirmed)" and field table row offset 176.
  - **Quote**: > "| 176 | 96 | `signature` | **ECDSA P-384 raw r‖s** (48+48 bytes) |"
  - **Quote**: > "Two consecutive captures with **identical** nonce produced **byte-identical bytes 0–175** and **different bytes 176–271** (90 of 96 bytes differ)."
  - **Quote**: > "Signature is randomized ECDSA-P384 (not RFC 6979 deterministic). Normal."
- **Source (SHA-384 confirmed by verify)**: <workspace>/rt1180-se051/refs/attestation-samples/verify_with_recovered_root.py line 27.
  - **Quote**: > "ok = vk.verify(sig, payload, hashfunc=hashlib.sha384, sigdecode=sigdecode_string)"
- **Notes**: SHA-384 is confirmed empirically — recovery succeeded under sha384 (recover script tries sha384 first, then sha256/sha512), and verify uses sha384 and returns True for both captures. Fully grounded.

## Claim: we recovered the TOKEN-SIGNING key (not a root); chain length unknown; UG10192 FAE/sales-gated
- **CORRECTED 2026-06-07** (was: "recovered the attestation ROOT public key"). ECDSA
  public-key recovery from the token signature yields the public key of the key that
  *directly signs the attestation token* = the chip's attestation signing key (leaf, or
  a sole/shared key). A root/intermediate signs *certificates*, not the token; our single
  capture has the token + signature but **no certificate**, so we have NOT recovered a
  root/intermediate and the chain length is unknown. Leaf-vs-root unresolved (needs a 2nd
  device or an FAE copy of UG10192). The file `nxp_ele_attest_root_p384.pem` is
  MISNAMED — it holds the token-signer key. Also: UG10192 is **FAE/sales-gated** — NXP's
  own "Related documentation/resources" table lists its access as "Contact your local NXP
  FAE or sales representative" (screenshot 2026-06-07; sibling AN14227 + SPSDK are openly
  linked), NOT a free DocStore download (an earlier "free account" note was wrong). This is
  a relationship gate a pseudonymous verifier cannot satisfy, so the §2.5.3 category for
  RT1180 is *relationship-gated* (contract side), not login-gated/mirrorable. Draft prose +
  Table 1 cell + §5 case-analysis in the paper updated to match.
- **Draft (superseded)**: "NXP does not publish the attestation root public key (it is gated in UG10192); we \emph{recovered} it from two same-payload leaf signatures via ECDSA public-key recovery, intersecting the candidate sets --- not from any vendor publication."
- **Status**: empirical (our measurement) + verified (gating) — but the ROOT/chain claim was unjustified; corrected above
- **Source (recovery method)**: <workspace>/rt1180-se051/refs/attestation-samples/recover_nxp_root.py lines 3-12, 43-58. Recovered key: <workspace>/rt1180-se051/refs/ca-roots/nxp_ele_attest_root_p384.pem.
  - **Quote**: > "Recover the NXP P-384 attestation public key from our two first-light captures / using ECDSA public-key recovery."
  - **Quote**: > "For each (msg, sig) pair recovery yields up to 2 candidate / pubkeys; the true key is the one that appears in BOTH capture's candidate sets."
- **Source (gating)**: <private lab notes>/project_ele_attest_first_light.md lines 42-49; INDEX.md "Still missing" rows for UG10192 and "NXP root CA PEM".
  - **Quote** (memory): > "UG10192 is gated behind \"contact your FAE\" and NXP does not publish the"
  - **Quote** (INDEX): > "NXP root CA fingerprints are not published on any public NXP URL."
- **Notes**: "intersecting the candidate sets" matches the script exactly. UG10192 confirmed DocStore-gated in two independent places (INDEX.md + RT1180 INDEX). Fully grounded.

## Claim: chain depth ≥ 2, consistent with NXP chain diagram; universal-root-vs-per-die is open
- **Draft**: "Evidence indicates a chain depth of at least~2, consistent with NXP's published EdgeLock Secure Enclave chain diagram; whether the recovered key is a universal NXP root or a per-die intermediate is an open question, resolvable only by comparing a second device."
- **Status**: empirical/open (our analysis)
- **Source (open question)**: <private lab notes>/project_ele_attest_first_light.md §"What we still don't know", lines 65-72.
  - **Quote**: > "**Universal root vs per-die intermediate?** Our one chip produces one key. / If we get a second RT1180 EVK and it produces the **same** pubkey, it's a / universal NXP root and we're done. If different, the chip has a per-die / signing key, the attestation chain has an intermediate cert delivered / somewhere we haven't found"
- **Source (chain diagram corroboration)**: <workspace>/paper/refs/nxp-ele/techday/Security_Beyond_Cryptography_-_What_is_the_EdgeLock_Secure_Enclave.txt — lines 190-210, 898.
  - **Quote**: > "Chain of trust for provisioned security"
- **Notes**: WEAKEST claim. "chain depth of at least 2" is NOT a clean quote anywhere — it is the author's interpretation of the tech-day attestation-flow diagram (Remote Attestation Server / Certificates / Attestation Verify) cross-referenced with the recovered single key. The draft correctly hedges it ("Evidence indicates", "open question"). The memory file frames it as an unresolved either/or, not a confirmed depth-2. Recommend keeping the hedge and citing the diagram + memory; do not harden.

## Claim: edge-tee-attest-v1 binds image_hash and tls_cert_der via two ECDSA P-256 signatures
- **Draft**: "we defined an attested-TLS wire format, \texttt{edge-tee-attest-v1}, binding an \texttt{image\_hash} and the server's \texttt{tls\_cert\_der} through two ECDSA P-256 signatures from the chip key."
- **Status**: empirical (our design/implementation)
- **Source**: <private lab notes>/project_attest_tls_wire_format.md §"The scheme"; implementation at <workspace>/rt1180-se051/host/attest_tls/ (wire_format.md, stub_server.py, verify.py, mitm_proxy.py).
  - **Quote**: > "GET `/attestation` returns JSON with: `chip_pubkey` (uncompressed P-256), / `image_hash`, `image_sig`, `tls_cert_der`, `tls_binding_sig`. Two signatures / are produced by the chip's attestation key:"
  - **Quote**: > "`sig over sha256(\"tlskey-v1\\0\" || tls_cert_der)` — new domain"
- **Notes**: P-256 here is the chip's *application* attestation key used by the tlock firmware (chip_pubkey is uncompressed P-256), distinct from the ELE *device* attestation key (P-384) above. Both true; the section moves from the P-384 device-identity primitive to the P-256 app-key wire format. Slight risk a reader conflates the two keys — the draft says "two ECDSA P-256 signatures from the chip key", which is the app key, correct.

## Claim: token carries a firmware-measurement field (sha_fw)
- **Draft**: "The token carries a firmware-measurement field (\texttt{sha\_fw})."
- **Status**: verified
- **Source**: <workspace>/paper/refs/nxp-ele/imx-secure-enclave/repo/include/hsm/internal/hsm_dev_attest.h lines 44-49 (`op_dev_attest_args_t`); empirical offset in first-light.md (offset 60, 32 bytes).
  - **Quote** (header): > "//!< buffer size in bytes for first 256 bits of installed FW SHA" … "//!< pointer to the buffer containing first 256 bits of installed FW SHA"
  - **Quote** (capture): > "| 60 | 32 | `sha_fw` | all-zeros — see \"sha_fw caveat\" below |"
- **Notes**: `sha_fw` exists in the public NXP header and in our capture. On our chip it was all-zeros because the firmware was RAM-loaded via gdb, bypassing measured boot (first-light.md "sha_fw caveat": "ELE refuses to lie about a measurement it never took"). So the field is present and is a *firmware* measurement, but we have NOT observed it populated with a real value.

## Claim: public material does not document whether the token measures OEM-application code
- **Draft**: "Public material does not document whether the run-time attestation token reports a measurement of the \emph{OEM application} code (as opposed to ROM-patch and device-identity fields only); EdgeLock~2GO issues device-identity DACs only. This is a documented gap in the public collateral, not a property we have confirmed or refuted."
- **Status**: open/unsourced (the gap IS the point — quoting the device-identity-only language that IS published)
- **Source (what the token DOES field)**: <workspace>/paper/refs/nxp-ele/imx-secure-enclave/repo/include/hsm/internal/hsm_dev_attest.h — the only measurement-like fields are `sha_rom_patch` (ROM patch fuses), `sha_fw` (installed FW SHA), and `oem_srkh` (OEM Super Root Key Hash = signer identity, not code).
  - **Quote**: > "//!< pointer to the buffer containing SHA256 of Sentinel ROM patch fuses"
  - **Quote**: > "//!< pointer to the buffer of OEM SRKH (version 2)"
- **Source (EL2GO = device identity, not code)**: <workspace>/paper/refs/nxp-ele/edgelock2go/NXP-EDGELOCK-2GO-factsheet.txt lines 81-84.
  - **Quote**: > "Secure injection of device attestation keys into / device / Flexible options for delivery of device attestation / certificates"
- **Notes**: This is the deliberately-open claim. The public header's fields are ROM-patch, installed-FW SHA, and OEM SRKH (signer-key hash, MRSIGNER-style, NOT a per-application code measurement). `sha_fw` ("first 256 bits of installed FW SHA") is the closest thing to a code measurement but the docs do not state WHAT image it covers or whether an OEM application is measured separately — and our one capture had it zeroed. EL2GO collateral speaks only of "device attestation keys/certificates" (identity), never code attestation. So: the gap is real and correctly marked open. The verbatim device-identity-only language is the factsheet's "device attestation keys/certificates" + the header's OEM-SRKH (signer, not code).

---

## Coverage summary

15 distinct claims. 9 fully VERIFIED against public NXP docs (on-die subsystem;
own-firmware/sealed-ROM/RAM/PUF; ELE-AP "Root of Trust for platform security" +
"not customer programmable"; on-die integration; AHAB secure boot; EL2GO injects
device-attestation keys/certs; EL2GO OEM-controlled cert material; token carries
`sha_fw`). 4 are EMPIRICAL from our own RT1180-EVK work (272-byte/V2/soc_id=0x1180;
P-384/SHA-384/96-byte randomized sig; root-key recovery via candidate-set
intersection with UG10192 gating; edge-tee-attest-v1 P-256 dual-signature format) —
all backed by committed captures/scripts. 2 are correctly OPEN: the OEM-application
code-measurement gap (the paper's central point — public token fields are ROM-patch,
installed-FW SHA, and OEM-SRKH-signer-identity only; no documented per-app code
measurement; EL2GO is device-identity-only) and the chain-depth-≥2 / universal-root-
vs-per-die question (hedged in draft; the only clean evidence is one recovered key +
an unresolved either/or in the memory file).

## Open items / recommended draft fixes
1. ✅ FIXED (2026-06-07). CITATION: the "Root of Trust for platform security" /
   not-customer-programmable quotes are in IMXRT1180RM.pdf, NOT RM00284.pdf (the family
   ELE HSM *API* ref). Bib entries added and distinguished: `nxp_imxrt1180rm` (RT1180 RM,
   the RoT-prose source) and `nxp_rm00284` (ELE HSM API family ref). bg-nxp.tex prose says
   "RT1180 reference manual" which correctly denotes IMXRT1180RM.
2. ✅ FIXED (2026-06-07). DCL mechanism now sourced to the CSA DCL white paper
   (`refs/matter/csa-DCL_Whitepaper.txt`, bib key `csa_dcl_whitepaper`), NXP-as-PAA to the
   NXP factsheet. Both halves of the draft sentence grounded; see the claim block above.
3. ✅ FIXED (2026-06-07). "recording the boot chain" → "verifying the boot chain" in
   bg-nxp.tex (AHAB authenticates/verifies; the measurement aspect lives in the token
   fields `sha_rom_patch`/`sha_fw`, not in AHAB's described behavior).
   (former item 3) The AHAB sentence is not backed by the AHAB boot-ROM text
   (which says authenticate/verify, not record). The recording/measurement aspect lives in
   the attestation token fields (`sha_rom_patch`/`sha_fw`). Reword or cross-cite.
4. "fabricated together with" is an inference from "integrated on-die / physically isolated";
   no verbatim "fabricated" phrase. Consider "integrated on-die with".
5. `sha_fw` was zero on our capture (RAM-loaded fw bypassed measured boot) — we have not
   observed a populated firmware measurement. Fine as written ("the token carries a field")
   but do not upgrade to "we measured firmware X".
6. P-384 (ELE device key) vs P-256 (app/chip key in edge-tee-attest-v1) are two different
   keys; section is correct but a reader could conflate them.
