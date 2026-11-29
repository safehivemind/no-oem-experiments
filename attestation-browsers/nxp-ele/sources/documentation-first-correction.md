# Correction: introduce the architecture, then corroborate it

The author corrected the B-development direction after the three paragraph variants:

> i dunno why are we talking about 1180 in the first place? i thought we were mainly going to talk about the im93 or something. didn't we try several nxp?

The author wants a walkthrough of the structure of the NXP platforms before any report of a verification attempt. The i.MX 93 should be the starting point; the RT1180 must be introduced as another examined platform, not appear without context.

The author then clarified:

> In other words, it's obvious from the documentation that we would run into the problem. So I don't want to phase this as like an experiment, like we looked at our board and then discovered how it worked. At some level, that is chronologically how it happened. I mean, we got the board really to confirm our understanding of what we could learn from the documentation.

This supersedes the proposed discovery narrative. Earlier feedback that B had narrative movement remains valid at that limited level; it is not approval to organize the section around laboratory chronology. Do not convert corroborative hardware work into a surprise or discovery.

## Inventory checked

- **i.MX 93:** retained FRDM-IMX93 live captures, dated August 26, in `imx93-ele/imx93_deadbeef.hex` and `imx93_cafe1234.hex`. Application-processor example, with Cortex-A55 application cores and an M33 alongside ELE. The README's claimed chain-depth implications are superseded by the bounded audit.
- **i.MX RT1180:** retained MIMXRT1180-EVK live captures, dated May 17, in `rt1180-se051/refs/scratch/ele_attest_nonce01_a.hex` and related files. MCU family using Cortex-M7/M33 and ELE.
- **RT1186 (CORRECTED after author challenged incomplete search):** tested September 13. `rt1180-se051/refs/scratch/board2_frdm1186_signing_key.txt` records the setup and recovered key; `board2_a.hex` and `board2_b.hex` retain the actual signed reports. These ignored .txt/.hex files were missed by the earlier search. The original EVK uses an RT1189 (identified by tlock_demo's chip/part strings). On September 22, both signatures from each board were reverified with cryptography using P-384/SHA-384 and the recorded keys. The two boards have different UIDs and signing keys. Results are saved in `rt1189-rt1186-signature-check.json` beside this note. The glossary's RT1189/RT1186 comparison is supported; my earlier dismissal was incorrect. Different keys alone do not establish per-die uniqueness or any issuer hierarchy.
- **SE051:** also investigated in the project, but a separate secure-element product; do not merge it into the on-die ELE or imply its key attestation identifies host application code.

## Structure for the section

Author response to the public-source walkthrough: "This is actually a really good one" and acceptable as a middle paragraph. Specifically approved following public repository code and describing the missing endorsement linking NXP to the attestation signer. This is approval of that local passage/direction, not the entire section. Subsequent clarification: the remark about middleware output named "certificate" has an unclear implication (does it accuse NXP of a mistake?). Omit that naming aside in narrative prose unless explaining the API terminology is necessary; state directly that the returned report and signature do not themselves supply a manufacturer endorsement of the signing key. The API label alone is not evidence of an NXP error.

Further author direction: name the documents that require requesting access and describe the resources in NXP's public repositories. These resources should enter the walkthrough where they answer a concrete implementation or verification question, rather than forming a generic complaint about closed documentation.

Fresh check on September 22: NXP's official security-collateral page lists UG10186 (i.MX93 A1) under Secure Resources; that route redirects to login. Its ELE API Reference Guide link uses document code IMX93ELEAPI and also redirects to login. These observations establish access paths, not the contents of the inaccessible guides or their endorsement-distribution policy. Existing evidence records an FAE/sales request instruction for UG10192 (RT1180); do not collapse these different routes into one universal NDA requirement.

Concrete public source anchors: imx-secure-enclave's include/hsm/internal/hsm_dev_attest.h specifies report fields, test/common/test_dev_attest.c requests and prints a report, and imx-smw's core/subsystems/ele/devmgr/attestation.c concatenates report information and signature into the output named certificate. Explain what these permit an independent developer to implement, then identify the still-unacquired manufacturer endorsement of the report signer. Hardware captures corroborate that account.

Introduce the i.MX93 as an application processor with a dedicated security subsystem, then locate RT1180 in the same architectural discussion. Explain what runs on the application cores and what the NXP-controlled enclave does. Next explain the OEM's authority over boot images and provisioning. Then state which manufacturer endorsements and application measurements a remote peer needs to appraise independently. Locate the documented OEM workflow and the public-evidence gaps at those exact points. Captures and signature checks follow as corroboration, retaining the unresolved provenance and measurement scope.

Do not infer from OEM-centric provisioning that all native ELE attestation requires EdgeLock 2GO, or that restricted manuals prove restricted verification-key access. The actual missing native signer endorsement remains unacquired. The architecture can motivate the expected obstacle without inventing a distribution policy.

Primary sources freshly read or located: NXP i.MX93 family fact sheet (`https://www.nxp.com/docs/en/fact-sheet/iMX93FAMFS.pdf`); EdgeLock overview (`https://www.nxp.com/products/nxp-product-information/nxp-product-programs/edgelock-secure-enclave:EDGELOCK-SECURE-ENCLAVE`); RT1180 product page (`https://www.nxp.com/products/i.MX-RT1180`); EdgeLock 2GO AN14544 (`https://www.nxp.com/docs/en/application-note/AN14544-test.pdf`); NXP Secure Provisioning Tool processor workflows (`https://mcuxpresso.nxp.com/secure/26.03/06_processor_specific_workflow.html`). Public source support for the application's processor/boot architecture is distinct from an endorsement of our captured attestation signer.
