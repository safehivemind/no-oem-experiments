# ELE attestation database access investigation — 2026-09-22

Question: Does the "NXP Database" referenced for obtaining NXP DIE ATTEST AUTH public keys expose individual-device lookup, a downloadable database, or some other access mechanism? Can an independent verifier obtain an authenticated binding for our RT1189, RT1186, and i.MX 93 report signers?

Status: No endpoint, enrollment procedure, database export, or authenticated response for these native ELE signers was acquired. Do not call the database public, OEM-only, downloadable, or unavailable as an established vendor policy. Do not equate the device key with a CA key or infer certificate-chain depth from different device signing keys.

## Primary sources followed

1. **UG10189 (i.MX 91 A0), Rev. 1.0, 16 December 2024, §5.1.12, p.194.** Search-index extraction from the official PDF describes DEVICE ATTESTATION (0xDB) signing with NXP DIE ATTEST AUTH, then acquiring the public key from NXP Database (preferred) or ELE HSM public-key export (0x32). This passage specifies no endpoint, access scope, response authentication, certificate format, or bulk export. It concerns i.MX 91; applicability to our other parts requires confirmation.
   URL: https://www.nxp.com/docs/en/user-guide/UG10189.pdf#page=194

2. **NXP Tech Day, March 2021, Security Beyond Cryptography: What Is the EdgeLock Secure Enclave?, slide 8.** Diagram labels device certificates and a product database during manufacturing and remote verification. It gives no deployment/distribution protocol or certificate-chain structure. A cylinder adjacent to the verifier is not proof that customers receive a database copy.
   URL: https://community.nxp.com/pwmxy87654/attachments/pwmxy87654/tech-days/429/1/Security%20Beyond%20Cryptography%20-%20What%20is%20the%20EdgeLock%20Secure%20Enclave.pdf#page=9

3. **i.MX RT1180 SESIP Security Target, Rev. 1.3, 11 December 2025, §3.3.1.3, p.15.** Explicitly identifies the report signer as ECDSA P-384 NXP DIE ATTEST AUTH and places payload preparation/signing inside ELE-AP. This independently connects the key name to RT1180. It references UG10192 §3.31 for DEVICE ATTESTATION. Bibliography identifies UG10192 Rev. 1.2, 19 November 2025, firmware v1.1.0 d5a78cba. No database access mechanism found in the security target.
   URL: https://trustcb.com/download/?wpdmdl=6082

4. **Secure Provisioning Tool 25.09, generic workflows, Create database with secure objects for EdgeLock 2GO per product type.** This is an actual database-download procedure: specify batch counts, generate, download; database used for offline provisioning. Its objects are OEM provisioning assets. No evidence it distributes the native ELE report-signing public keys or their endorsements. Do not mistake this positive database-download finding for the answer to the native attestation question.
   URL: https://docs.mcuxpresso.nxp.com/secure/25.09/07_generic_workflows.html

5. **Public code actually present:** SPSDK's `spsdk/apps/nxpele.py` has `public-key-export`, taking keystore handle and key ID and writing public-key bytes. `spsdk/ele/ele_message.py` implements `EleMessagePublicKeyExport`. These are device-command implementations, not an NXP database client. The separate `export-nxp-prod-ka-puk` concerns a production key-agreement key; do not substitute it for the attestation signer. No board command was run in this pass.
   Local paths: `paper/refs/nxp-ele/spsdk-docs/repo/spsdk/apps/nxpele.py:1885` and `paper/refs/nxp-ele/spsdk-docs/repo/spsdk/ele/ele_message.py:2908`.

## Search scope and exclusions

Searched exact key-name variants, NXP Database, product database, UG10186/UG10192 verification terms, NXP support discussions about ELE/i.MX93/RT1180 attestation, public GitHub references, and local NXP source trees (including ignored source files). Searches repeatedly returned the i.MX91 manual without a service URL. Other results concerned SE05x, Matter, LPC55 trust provisioning, or MCX DICE enrollment; those are separate flows and do not authenticate our ELE signers.

UG10186 and IMX93ELEAPI access routes were previously observed to redirect to MyNXP login. The retained evidence records an FAE/sales request route for UG10192. Access restrictions on manuals do not establish access restrictions on the database. No vendor communication was sent.

## Concrete vendor question prepared, not sent

We have captured native ELE DEVICE ATTESTATION (0xDB) reports on RT1189, RT1186, and i.MX 93. Our recovered P-384 keys verify the captured signatures, but we need NXP-authenticated provenance for those keys. UG10189 §5.1.12 names NXP Database as the preferred source of NXP DIE ATTEST AUTH public keys; the RT1180 SESIP Security Target §3.3.1.3 uses the same key name and cites UG10192 §3.31.

Please identify the database/service and the acquisition procedure for these parts. Is access per UID, per purchased batch, or by database export? What credentials or customer relationship are required? Does the result include an NXP-signed certificate or signed record binding UID and public key, or is authenticity supplied only by the delivery channel? Can a third party verify and redistribute the result offline? Please also identify the corresponding public-key-export key ID and supported firmware versions, and whether any device API returns the manufacturer endorsement itself.
